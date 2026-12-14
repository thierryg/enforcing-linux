// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * xdp_port_filter.c — loader for xdp_port_filter.bpf.c.
 *
 *   xdp_port_filter -i IFACE [-m native|skb] [-t PORTS] [-u PORTS] [-r PORTS] [-F]
 *     -t  TCP ports to open, comma separated (e.g. 22,443)
 *     -u  UDP ports to open
 *     -r  UDP *source* ports whose replies are accepted (e.g. 53,123)
 *     -F  pass IPv4/IPv6 fragments instead of dropping them
 *
 * Runs in the foreground, prints per-reason counters every 2 s, detaches on
 * SIGINT/SIGTERM. [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]
 */
#include <getopt.h>
#include <unistd.h>
#include <linux/if_link.h>
#include <bpf/bpf.h>
#include "fw_user.h"
#include "xdp_port_filter.h"
#include "xdp_port_filter.skel.h"

/* Calls fn(port, arg) for every port of a comma-separated list. */
static int for_each_port(const char *list, int (*fn)(__u16, void *), void *arg)
{
	char *dup, *tok, *save = NULL, *end;
	int ret = 0;

	dup = strdup(list);
	if (!dup)
		return -1;
	for (tok = strtok_r(dup, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		long p;

		errno = 0;
		p = strtol(tok, &end, 10);
		if (errno || *end || p < 1 || p > 65535) {
			fprintf(stderr, "invalid port '%s'\n", tok);
			ret = -1;
			break;
		}
		if (fn((__u16)p, arg)) {
			ret = -1;
			break;
		}
	}
	free(dup);
	return ret;
}

struct policy_arg {
	int fd;
	__u8 bit;
};

static int set_policy(__u16 port, void *arg)
{
	struct policy_arg *pa = arg;
	__u32 key = port;
	__u8 val = 0;

	if (bpf_map_lookup_elem(pa->fd, &key, &val))
		return -1;
	val |= pa->bit;
	if (bpf_map_update_elem(pa->fd, &key, &val, BPF_EXIST)) {
		fprintf(stderr, "update port %u: %s\n", port, strerror(errno));
		return -1;
	}
	return 0;
}

static int set_reply(__u16 port, void *arg)
{
	int fd = *(int *)arg;
	__u8 one = 1;

	if (bpf_map_update_elem(fd, &port, &one, BPF_ANY)) {
		fprintf(stderr, "update reply port %u: %s\n", port, strerror(errno));
		return -1;
	}
	return 0;
}

static void print_stats(int fd)
{
	static const char *const names[PSTAT_MAX] = {
		"pass", "drop_tcp", "drop_udp", "drop_frag", "pass_non_ip",
	};
	int ncpu = libbpf_num_possible_cpus();
	__u64 *vals;
	__u32 k;

	if (ncpu <= 0)
		return;
	vals = calloc((size_t)ncpu, sizeof(*vals));
	if (!vals)
		return;
	for (k = 0; k < PSTAT_MAX; k++) {
		__u64 sum = 0;
		int c;

		if (bpf_map_lookup_elem(fd, &k, vals))
			continue;
		for (c = 0; c < ncpu; c++)
			sum += vals[c];
		printf("%s=%llu ", names[k], (unsigned long long)sum);
	}
	printf("\n");
	fflush(stdout);
	free(vals);
}

int main(int argc, char **argv)
{
	const char *ifname = NULL, *tcp = NULL, *udp = NULL, *reply = NULL;
	__u32 flags = XDP_FLAGS_UPDATE_IF_NOEXIST | XDP_FLAGS_DRV_MODE;
	struct xdp_port_filter_bpf *skel;
	struct policy_arg pa;
	int opt, ifindex, fd, err = 1, attached = 0, pass_frag = 0;

	while ((opt = getopt(argc, argv, "i:m:t:u:r:Fh")) != -1) {
		switch (opt) {
		case 'i': ifname = optarg; break;
		case 'm':
			flags = XDP_FLAGS_UPDATE_IF_NOEXIST |
				(!strcmp(optarg, "skb") ? XDP_FLAGS_SKB_MODE
							: XDP_FLAGS_DRV_MODE);
			break;
		case 't': tcp = optarg; break;
		case 'u': udp = optarg; break;
		case 'r': reply = optarg; break;
		case 'F': pass_frag = 1; break;
		default:
			fprintf(stderr, "usage: %s -i IFACE [-m native|skb] [-t PORTS] "
				"[-u PORTS] [-r PORTS] [-F]\n", argv[0]);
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

	skel = xdp_port_filter_bpf__open();
	if (!skel) {
		fprintf(stderr, "open skeleton: %s\n", strerror(errno));
		return 1;
	}
	skel->rodata->drop_fragments = pass_frag ? 0 : 1;
	if (xdp_port_filter_bpf__load(skel)) {
		fprintf(stderr, "load failed (verifier log above)\n");
		goto out;
	}
	pa.fd = bpf_map__fd(skel->maps.port_policy);
	pa.bit = PORT_ALLOW_TCP;
	if (tcp && for_each_port(tcp, set_policy, &pa))
		goto out;
	pa.bit = PORT_ALLOW_UDP;
	if (udp && for_each_port(udp, set_policy, &pa))
		goto out;
	fd = bpf_map__fd(skel->maps.udp_reply_ports);
	if (reply && for_each_port(reply, set_reply, &fd))
		goto out;
	/* The policy is complete: freeze nothing (it is meant to be dynamic),
	 * but attach only now so that no packet sees a half-built policy. */
	if (bpf_xdp_attach(ifindex, bpf_program__fd(skel->progs.xdp_port_filter),
			   flags, NULL)) {
		fprintf(stderr, "attach to %s: %s\n", ifname, strerror(errno));
		goto out;
	}
	attached = 1;
	while (!fw_exiting) {
		sleep(2);
		print_stats(bpf_map__fd(skel->maps.pstats));
	}
	err = 0;
out:
	if (attached && bpf_xdp_detach(ifindex, flags, NULL))
		fprintf(stderr, "warning: detach failed\n");
	xdp_port_filter_bpf__destroy(skel);
	return err;
}
