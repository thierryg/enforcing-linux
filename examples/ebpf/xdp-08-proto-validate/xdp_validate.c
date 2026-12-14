// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * xdp_validate.c — loader for xdp_validate.bpf.c; prints per-reason counters.
 *
 *   xdp_validate -i IFACE [-m native|skb]
 *
 * [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]
 */
#include <getopt.h>
#include <unistd.h>
#include <linux/if_link.h>
#include "fw_user.h"
#include "xdp_validate.h"
#include "xdp_validate.skel.h"

int main(int argc, char **argv)
{
	static const char *const names[V_REASON_MAX] = {
		"pass", "truncated", "ip_version", "ip_ihl", "ip_totlen", "ttl0",
		"martian_src", "land", "tiny_frag", "ip6_plen", "ip6_rh0",
		"ip6_exthdr", "tcp_doff", "tcp_flags", "tcp_port0", "udp_len",
		"udp_port0",
	};
	__u32 flags = XDP_FLAGS_UPDATE_IF_NOEXIST | XDP_FLAGS_DRV_MODE;
	struct xdp_validate_bpf *skel;
	const char *ifname = NULL;
	int opt, ifindex, err = 1, attached = 0;

	while ((opt = getopt(argc, argv, "i:m:h")) != -1) {
		switch (opt) {
		case 'i': ifname = optarg; break;
		case 'm':
			flags = XDP_FLAGS_UPDATE_IF_NOEXIST |
				(!strcmp(optarg, "skb") ? XDP_FLAGS_SKB_MODE
							: XDP_FLAGS_DRV_MODE);
			break;
		default:
			fprintf(stderr, "usage: %s -i IFACE [-m native|skb]\n", argv[0]);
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
	skel = xdp_validate_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "open/load failed (verifier log above)\n");
		return 1;
	}
	if (bpf_xdp_attach(ifindex, bpf_program__fd(skel->progs.xdp_validate),
			   flags, NULL)) {
		fprintf(stderr, "attach to %s: %s\n", ifname, strerror(errno));
		goto out;
	}
	attached = 1;
	while (!fw_exiting) {
		sleep(2);
		fw_print_percpu_stats(bpf_map__fd(skel->maps.vstats), names,
				      V_REASON_MAX);
	}
	err = 0;
out:
	if (attached && bpf_xdp_detach(ifindex, flags, NULL))
		fprintf(stderr, "warning: detach failed\n");
	xdp_validate_bpf__destroy(skel);
	return err;
}
