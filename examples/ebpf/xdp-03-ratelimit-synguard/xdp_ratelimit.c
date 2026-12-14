// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * xdp_ratelimit.c — loader for xdp_ratelimit.bpf.c.
 *
 *   xdp_ratelimit -i IFACE [-m native|skb] [-p PPS] [-s SYN_PPS] [-g GLOBAL_SYN_PPS]
 *
 * [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]
 */
#include <getopt.h>
#include <unistd.h>
#include <linux/if_link.h>
#include "fw_user.h"
#include "xdp_ratelimit.h"
#include "xdp_ratelimit.skel.h"

static int parse_u64(const char *s, __u64 *out)
{
	char *end;
	unsigned long long v;

	errno = 0;
	v = strtoull(s, &end, 10);
	if (errno || *end || v == 0) {
		fprintf(stderr, "invalid positive number '%s'\n", s);
		return -1;
	}
	*out = v;
	return 0;
}

int main(int argc, char **argv)
{
	static const char *const names[RL_STAT_MAX] = {
		"pass", "drop_src_rate", "drop_src_syn", "drop_global_syn",
		"drop_bad_flags", "drop_malformed",
	};
	__u32 flags = XDP_FLAGS_UPDATE_IF_NOEXIST | XDP_FLAGS_DRV_MODE;
	__u64 pps = 2000, syn = 20, gsyn = 10000;
	struct xdp_ratelimit_bpf *skel;
	const char *ifname = NULL;
	int opt, ifindex, err = 1, attached = 0;

	while ((opt = getopt(argc, argv, "i:m:p:s:g:h")) != -1) {
		switch (opt) {
		case 'i': ifname = optarg; break;
		case 'm':
			flags = XDP_FLAGS_UPDATE_IF_NOEXIST |
				(!strcmp(optarg, "skb") ? XDP_FLAGS_SKB_MODE
							: XDP_FLAGS_DRV_MODE);
			break;
		case 'p': if (parse_u64(optarg, &pps)) return 1; break;
		case 's': if (parse_u64(optarg, &syn)) return 1; break;
		case 'g': if (parse_u64(optarg, &gsyn)) return 1; break;
		default:
			fprintf(stderr, "usage: %s -i IFACE [-m native|skb] [-p PPS] "
				"[-s SYN_PPS] [-g GLOBAL_SYN_PPS]\n", argv[0]);
			return 1;
		}
	}
	if (!ifname) {
		fprintf(stderr, "-i IFACE is required\n");
		return 1;
	}
	ifindex = fw_ifindex(ifname);
	if (ifindex < 0 || fw_install_signals())
		return 1;
	libbpf_set_print(fw_libbpf_print);

	skel = xdp_ratelimit_bpf__open();
	if (!skel) {
		fprintf(stderr, "open skeleton: %s\n", strerror(errno));
		return 1;
	}
	skel->rodata->src_pps = pps;
	skel->rodata->src_syn_pps = syn;
	skel->rodata->global_syn_pps = gsyn;
	if (xdp_ratelimit_bpf__load(skel)) {
		fprintf(stderr, "load failed (verifier log above)\n");
		goto out;
	}
	if (bpf_xdp_attach(ifindex, bpf_program__fd(skel->progs.xdp_ratelimit),
			   flags, NULL)) {
		fprintf(stderr, "attach to %s: %s\n", ifname, strerror(errno));
		goto out;
	}
	attached = 1;
	while (!fw_exiting) {
		sleep(2);
		fw_print_percpu_stats(bpf_map__fd(skel->maps.rlstats), names,
				      RL_STAT_MAX);
	}
	err = 0;
out:
	if (attached && bpf_xdp_detach(ifindex, flags, NULL))
		fprintf(stderr, "warning: detach failed\n");
	xdp_ratelimit_bpf__destroy(skel);
	return err;
}
