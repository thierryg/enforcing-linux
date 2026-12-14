// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * cgroup_egress.bpf.c — per-service egress policy with BPF_PROG_TYPE_CGROUP_SKB.
 *
 * Attached at BPF_CGROUP_INET_EGRESS of a cgroup v2 directory (for example a
 * systemd service's cgroup), the program sees every IPv4/IPv6 packet sent by
 * sockets that belong to processes of that cgroup (net/ipv4/ip_output.c:
 * ip_finish_output() -> BPF_CGROUP_RUN_PROG_INET_EGRESS(), and
 * net/ipv6/ip6_output.c). Return 1 = allow, 0 = drop; the sender gets EPERM
 * for locally generated packets (kernel/bpf/cgroup.c:
 * __cgroup_bpf_run_filter_skb()).
 *
 * Policy: the destination address must match the allowlist (LPM tries,
 * IPv4/IPv6). Loopback is allowed unless `allow_loopback` is cleared.
 *
 * This is the mechanism behind systemd's IPAddressAllow=/IPAddressDeny=
 * (src/core/bpf-firewall.c), which also uses LPM tries on cgroup_skb hooks.
 *
 * The skb data of a cgroup_skb program starts at the network header, not at
 * the Ethernet header (there is no L2 header on the local output path).
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "fw_common.h"
#include "fw_shared.h"
#include "cgroup_egress.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

const volatile __u8 allow_loopback = 1;

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__type(key, struct lpm_v4_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} allow_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__type(key, struct lpm_v6_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} allow_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, CG_STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} cgstats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 * 1024);
} denials SEC(".maps");

static __always_inline int ret(__u32 idx, int verdict)
{
	__u64 *v = bpf_map_lookup_elem(&cgstats, &idx);

	if (v)
		*v += 1;
	return verdict;
}

static __always_inline void report(__u16 l3, const void *daddr, int alen, __u8 l4)
{
	struct fw_event *e = bpf_ringbuf_reserve(&denials, sizeof(*e), 0);

	if (!e)
		return;
	__builtin_memset(e, 0, sizeof(*e));
	e->ts_ns = bpf_ktime_get_ns();
	e->l3_proto = l3;
	e->l4_proto = l4;
	e->verdict = 0;
	if (alen == 4)
		__builtin_memcpy(e->daddr, daddr, 4);
	else
		__builtin_memcpy(e->daddr, daddr, 16);
	bpf_ringbuf_submit(e, 0);
}

SEC("cgroup_skb/egress")
int cg_egress(struct __sk_buff *skb)
{
	/* bpf_skb_load_bytes() rather than direct packet access: it works for
	 * every skb layout (including non-linear skbs whose headers are not in
	 * the linear area) and under BPF_PROG_TEST_RUN, which does not set up
	 * data/data_end for cgroup_skb programs (net/bpf/test_run.c). */
	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		struct lpm_v4_key k = { .prefixlen = 32 };
		__u8 proto;

		if (bpf_skb_load_bytes(skb, offsetof(struct iphdr, daddr), &k.addr, 4) ||
		    bpf_skb_load_bytes(skb, offsetof(struct iphdr, protocol), &proto, 1))
			return ret(CG_DENY, 0);		/* fail closed */
		if (allow_loopback && (k.addr & bpf_htonl(0xff000000)) ==
				      bpf_htonl(0x7f000000))
			return ret(CG_ALLOW_LOOPBACK, 1);
		if (bpf_map_lookup_elem(&allow_v4, &k))
			return ret(CG_ALLOW_LIST, 1);
		report(ETH_P_IP, &k.addr, 4, proto);
		return ret(CG_DENY, 0);
	}
	if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		struct lpm_v6_key k = { .prefixlen = 128 };
		__u32 *a = (__u32 *)k.addr;
		__u8 nexthdr;

		if (bpf_skb_load_bytes(skb, offsetof(struct ipv6hdr, daddr), k.addr, 16) ||
		    bpf_skb_load_bytes(skb, offsetof(struct ipv6hdr, nexthdr), &nexthdr, 1))
			return ret(CG_DENY, 0);
		if (allow_loopback && !a[0] && !a[1] && !a[2] && a[3] == bpf_htonl(1))
			return ret(CG_ALLOW_LOOPBACK, 1);
		if (bpf_map_lookup_elem(&allow_v6, &k))
			return ret(CG_ALLOW_LIST, 1);
		report(ETH_P_IPV6, k.addr, 16, nexthdr);
		return ret(CG_DENY, 0);
	}
	return ret(CG_ALLOW_NON_IP, 1);
}
