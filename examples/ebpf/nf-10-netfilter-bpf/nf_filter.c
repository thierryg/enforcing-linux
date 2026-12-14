// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * nf_filter.c — attach nf_filter.bpf.c at NF_INET_LOCAL_IN through a BPF
 * netfilter link (libbpf >= 1.3: bpf_program__attach_netfilter()).
 *
 *   nf_filter [-p PORT] [-r PRIORITY]
 *
 * Priority semantics are the netfilter ones (lower runs first): -150 runs
 * before an nftables chain at "priority filter" (0); conntrack is -200.
 * The kernel rejects priorities NF_IP_PRI_FIRST and NF_IP_PRI_LAST
 * (net/netfilter/nf_bpf_link.c: bpf_nf_check_pf_and_hooks()).
 *
 * The hook shows up in `nft list hooks` (nftables >= 1.0.5 [VERIFY]) and in
 * `bpftool link`. [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]
 */
#include <getopt.h>
#include <unistd.h>
#include "fw_user.h"
#include "nf_filter.skel.h"

/* From <linux/netfilter.h>; not included because it drags <linux/in.h>,
 * which conflicts with glibc's <netinet/in.h> pulled in by fw_user.h. */
#define NFPROTO_IPV4		2
#define NF_INET_LOCAL_IN	1

int main(int argc, char **argv)
{
	DECLARE_LIBBPF_OPTS(bpf_netfilter_opts, nopts,
		.pf = NFPROTO_IPV4,
		.hooknum = NF_INET_LOCAL_IN,
		.priority = -128);
	struct nf_filter_bpf *skel;
	struct bpf_link *link = NULL;
	long port = 23;
	int opt, err = 1;

	while ((opt = getopt(argc, argv, "p:r:h")) != -1) {
		switch (opt) {
		case 'p': port = strtol(optarg, NULL, 10); break;
		case 'r': nopts.priority = (int)strtol(optarg, NULL, 10); break;
		default:
			fprintf(stderr, "usage: %s [-p PORT] [-r PRIORITY]\n", argv[0]);
			return 1;
		}
	}
	if (port < 1 || port > 65535) {
		fprintf(stderr, "invalid port\n");
		return 1;
	}
	if (fw_install_signals())
		return 1;
	libbpf_set_print(fw_libbpf_print);

	skel = nf_filter_bpf__open();
	if (!skel)
		return 1;
	skel->rodata->blocked_port = (__u16)port;
	if (nf_filter_bpf__load(skel)) {
		fprintf(stderr, "load failed (verifier log above)\n");
		goto out;
	}
	link = bpf_program__attach_netfilter(skel->progs.nf_block_port, &nopts);
	if (!link) {
		fprintf(stderr, "attach netfilter hook: %s\n", strerror(errno));
		goto out;
	}
	fprintf(stderr, "dropping inbound IPv4 TCP to port %ld at LOCAL_IN prio %d\n",
		port, nopts.priority);
	while (!fw_exiting)
		pause();
	err = 0;
out:
	bpf_link__destroy(link);
	nf_filter_bpf__destroy(skel);
	return err;
}
