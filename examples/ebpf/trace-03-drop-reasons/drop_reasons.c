// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * drop_reasons.c — loader for drop_reasons.bpf.c.
 *
 *   drop_reasons [-i SECONDS] [-n]
 *     -i  print interval (default 5)
 *     -n  ignore SKB_DROP_REASON_NOT_SPECIFIED
 *
 * Reason names come from the running kernel's BTF (enum skb_drop_reason).
 * [ROOT REQUIRED: CAP_BPF + CAP_PERFMON (tracepoint attach)]
 */
#include <getopt.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include "fw_user.h"
#include "drop_reasons.h"
#include "drop_reasons.skel.h"

static const char *reason_names[DROP_HIST_SLOTS];

static void load_reason_names(void)
{
	struct btf *btf = btf__load_vmlinux_btf();
	const struct btf_type *t;
	const struct btf_enum *e;
	int id, i, n;

	if (!btf) {
		fprintf(stderr, "warning: no vmlinux BTF, numeric reasons only\n");
		return;
	}
	id = btf__find_by_name_kind(btf, "skb_drop_reason", BTF_KIND_ENUM);
	if (id < 0) {
		btf__free(btf);
		return;
	}
	t = btf__type_by_id(btf, id);
	e = btf_enum(t);
	n = btf_vlen(t);
	for (i = 0; i < n; i++) {
		const char *name = btf__name_by_offset(btf, e[i].name_off);

		if (e[i].val >= 0 && e[i].val < DROP_HIST_SLOTS && name) {
			/* Strip the common prefix for readability. */
			if (!strncmp(name, "SKB_DROP_REASON_", 16))
				name += 16;
			reason_names[e[i].val] = strdup(name);
		}
	}
	btf__free(btf);
}

static void dump(int fd)
{
	int ncpu = libbpf_num_possible_cpus();
	__u64 *vals;
	__u32 k;

	if (ncpu <= 0)
		return;
	vals = calloc((size_t)ncpu, sizeof(*vals));
	if (!vals)
		return;
	printf("---- drops by reason ----\n");
	for (k = 0; k < DROP_HIST_SLOTS; k++) {
		__u64 sum = 0;
		int c;

		if (bpf_map_lookup_elem(fd, &k, vals))
			continue;
		for (c = 0; c < ncpu; c++)
			sum += vals[c];
		if (sum)
			printf("%10llu  %3u  %s\n", (unsigned long long)sum, k,
			       reason_names[k] ? reason_names[k] : "?");
	}
	fflush(stdout);
	free(vals);
}

int main(int argc, char **argv)
{
	struct drop_reasons_bpf *skel;
	int opt, interval = 5, skip = 0, err = 1;

	while ((opt = getopt(argc, argv, "i:nh")) != -1) {
		switch (opt) {
		case 'i':
			interval = atoi(optarg);
			if (interval <= 0)
				interval = 5;
			break;
		case 'n': skip = 1; break;
		default:
			fprintf(stderr, "usage: %s [-i SECONDS] [-n]\n", argv[0]);
			return 1;
		}
	}
	libbpf_set_print(fw_libbpf_print);
	if (fw_install_signals())
		return 1;
	load_reason_names();

	skel = drop_reasons_bpf__open();
	if (!skel) {
		fprintf(stderr, "open: %s\n", strerror(errno));
		return 1;
	}
	skel->rodata->skip_not_specified = (__u8)skip;
	if (drop_reasons_bpf__load(skel) || drop_reasons_bpf__attach(skel)) {
		fprintf(stderr, "load/attach failed: %s\n", strerror(errno));
		goto out;
	}
	while (!fw_exiting) {
		sleep((unsigned int)interval);
		dump(bpf_map__fd(skel->maps.reason_hist));
	}
	err = 0;
out:
	drop_reasons_bpf__destroy(skel);
	return err;
}
