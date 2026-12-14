// SPDX-License-Identifier: GPL-2.0-only
/*
 * errinj.c — loader for errinj.bpf.c. [LAB ONLY] [ROOT REQUIRED: CAP_BPF +
 * CAP_PERFMON (kprobe attach, kernel >= 5.8);
 * bpf_override_return needs a kernel with CONFIG_BPF_KPROBE_OVERRIDE=y]
 *
 *   errinj --i-understand-this-is-lab-only -p PID
 *
 * Makes unshare(2) fail with EPERM for thread-group PID until SIGINT.
 * Demonstrates why error injection is not an enforcement mechanism; see
 * README.md and docs/12-ftrace-tracing/12.7-network-observation-vs-enforcement.md.
 */
#include <getopt.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include "fw_user.h"
#include "errinj.skel.h"

int main(int argc, char **argv)
{
	static const struct option longopts[] = {
		{ "i-understand-this-is-lab-only", no_argument, NULL, 'L' },
		{ "pid", required_argument, NULL, 'p' },
		{ NULL, 0, NULL, 0 },
	};
	struct errinj_bpf *skel;
	long pid = 0;
	int opt, ack = 0, err = 1;

	while ((opt = getopt_long(argc, argv, "p:", longopts, NULL)) != -1) {
		switch (opt) {
		case 'L': ack = 1; break;
		case 'p': pid = strtol(optarg, NULL, 10); break;
		default:
			fprintf(stderr, "usage: %s --i-understand-this-is-lab-only -p PID\n",
				argv[0]);
			return 1;
		}
	}
	if (!ack || pid <= 0) {
		fprintf(stderr,
			"refusing to run: this is a LAB-ONLY counter-example.\n"
			"usage: %s --i-understand-this-is-lab-only -p PID\n", argv[0]);
		return 1;
	}
	libbpf_set_print(fw_libbpf_print);
	if (fw_install_signals())
		return 1;
	skel = errinj_bpf__open();
	if (!skel) {
		fprintf(stderr, "open: %s\n", strerror(errno));
		return 1;
	}
	skel->rodata->target_tgid = (__u32)pid;
	if (errinj_bpf__load(skel)) {
		fprintf(stderr, "load failed (CONFIG_BPF_KPROBE_OVERRIDE missing?)\n");
		goto out;
	}
	if (errinj_bpf__attach(skel)) {
		fprintf(stderr, "attach failed: %s\n", strerror(errno));
		goto out;
	}
	fprintf(stderr, "unshare(2) now returns EPERM for tgid %ld; Ctrl-C to stop\n",
		pid);
	while (!fw_exiting) {
		__u32 k = 0;
		__u64 n = 0;

		sleep(2);
		if (!bpf_map_lookup_elem(bpf_map__fd(skel->maps.overrides), &k, &n))
			printf("overridden calls: %llu\n", (unsigned long long)n);
		fflush(stdout);
	}
	err = 0;
out:
	errinj_bpf__destroy(skel);
	return err;
}
