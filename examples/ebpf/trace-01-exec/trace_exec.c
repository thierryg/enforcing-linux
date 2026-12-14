// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * trace_exec.c — loader for trace_exec.bpf.c.
 *
 *   trace_exec [-u UID]
 *
 * Prints one line per successful exec until SIGINT/SIGTERM.
 * [ROOT REQUIRED: CAP_BPF + CAP_PERFMON (tracepoint attach); kernel >= 5.8]
 */
#include <getopt.h>
#include <time.h>
#include <unistd.h>
#include "fw_user.h"
#include "trace_exec.h"
#include "trace_exec.skel.h"

static int handle_event(void *ctx, void *data, size_t len)
{
	const struct exec_event *e = data;

	(void)ctx;
	if (len < sizeof(*e))
		return 0;
	printf("%-8u %-8u uid=%-6u euid=%-6u auid=%-10d cg=%-8llu %-16s %s%s\n",
	       e->pid, e->ppid, e->uid, e->euid, (int)e->loginuid,
	       (unsigned long long)e->cgroup_id, e->comm, e->filename,
	       e->old_pid != e->pid ? " (exec from non-leader thread)" : "");
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv)
{
	struct trace_exec_bpf *skel;
	struct ring_buffer *rb = NULL;
	long uid = -1;
	int opt, err = 1;

	while ((opt = getopt(argc, argv, "u:h")) != -1) {
		switch (opt) {
		case 'u':
			uid = strtol(optarg, NULL, 10);
			if (uid < 0) {
				fprintf(stderr, "invalid uid\n");
				return 1;
			}
			break;
		default:
			fprintf(stderr, "usage: %s [-u UID]\n", argv[0]);
			return 1;
		}
	}
	libbpf_set_print(fw_libbpf_print);
	if (fw_install_signals())
		return 1;

	skel = trace_exec_bpf__open();
	if (!skel) {
		fprintf(stderr, "open skeleton: %s\n", strerror(errno));
		return 1;
	}
	if (uid >= 0)
		skel->rodata->filter_uid = (__u32)uid;
	if (trace_exec_bpf__load(skel)) {
		fprintf(stderr, "load failed (verifier log above)\n");
		goto out;
	}
	if (trace_exec_bpf__attach(skel)) {
		fprintf(stderr, "attach failed: %s\n", strerror(errno));
		goto out;
	}
	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
	if (!rb) {
		fprintf(stderr, "ring_buffer__new: %s\n", strerror(errno));
		goto out;
	}
	printf("%-8s %-8s %-11s %-11s %-15s %-11s %-16s %s\n", "PID", "PPID",
	       "UID", "EUID", "AUID", "CGROUP", "COMM", "FILENAME");
	while (!fw_exiting) {
		int n = ring_buffer__poll(rb, 250);

		if (n < 0 && n != -EINTR) {
			fprintf(stderr, "ring_buffer__poll: %s\n", strerror(-n));
			goto out;
		}
	}
	err = 0;
out:
	ring_buffer__free(rb);
	trace_exec_bpf__destroy(skel);
	return err;
}
