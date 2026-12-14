// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * Lab 13 - XDP source-address firewall.  [LAB ONLY]
 *
 * Drops IPv4/IPv6 packets whose source address is in a hash map that user
 * space edits at run time (bpftool map update/delete), and counts verdicts
 * in a per-CPU array (lock-free: each CPU increments its own slot).
 *
 * Everything that is not IPv4 or IPv6 (ARP, LLDP, ...) is passed: this is a
 * blocklist, not a default-deny policy.  VLAN-tagged frames are passed too
 * (see README section 13 for the 802.1Q exercise).
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/* Not in vmlinux.h: these are #defines in include/uapi/linux/if_ether.h. */
#define ETH_P_IP	0x0800
#define ETH_P_IPV6	0x86DD

char LICENSE[] SEC("license") = "Dual BSD/GPL";

enum fw_stat {
	STAT_PASS = 0,
	STAT_DROP_V4,
	STAT_DROP_V6,
	STAT_MALFORMED,
	STAT_MAX,
};

/* Key: IPv4 source address in network byte order. Value: unused flag. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u8);
} blocklist_v4 SEC(".maps");

/* Key: the 16 bytes of the IPv6 source address. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct in6_addr);
	__type(value, __u8);
} blocklist_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} xdp_stats SEC(".maps");

static __always_inline int verdict(__u32 stat, int action)
{
	__u64 *cnt = bpf_map_lookup_elem(&xdp_stats, &stat);

	if (cnt)
		(*cnt)++;	/* per-CPU slot: no atomic needed */
	return action;
}

SEC("xdp")
int xdp_fw(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	__u16 proto;

	/* Every access must be proven in bounds, or the verifier rejects us. */
	if ((void *)(eth + 1) > data_end)
		return verdict(STAT_MALFORMED, XDP_DROP);
	proto = bpf_ntohs(eth->h_proto);

	if (proto == ETH_P_IP) {
		struct iphdr *ip4 = (void *)(eth + 1);

		if ((void *)(ip4 + 1) > data_end)
			return verdict(STAT_MALFORMED, XDP_DROP);
		if (bpf_map_lookup_elem(&blocklist_v4, &ip4->saddr))
			return verdict(STAT_DROP_V4, XDP_DROP);
	} else if (proto == ETH_P_IPV6) {
		struct ipv6hdr *ip6 = (void *)(eth + 1);

		if ((void *)(ip6 + 1) > data_end)
			return verdict(STAT_MALFORMED, XDP_DROP);
		if (bpf_map_lookup_elem(&blocklist_v6, &ip6->saddr))
			return verdict(STAT_DROP_V6, XDP_DROP);
	}
	return verdict(STAT_PASS, XDP_PASS);
}
