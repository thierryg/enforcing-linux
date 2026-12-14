// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * xdp_port_filter.bpf.c — stateless XDP L4 destination-port allowlist.
 *
 * Policy (for traffic arriving on the interface the program is attached to):
 *   - TCP segments that OPEN a connection (SYN set, ACK clear) are passed only
 *     if the destination port has PORT_ALLOW_TCP in `port_policy`.
 *   - TCP segments with ACK set are passed: XDP has no conntrack, so this is
 *     the classic stateless approximation of "established". It lets a remote
 *     peer probe with ACK scans (nmap -sA) and reach the host's TCP stack,
 *     which answers with RST — pair this program with nftables/conntrack or
 *     tc-04-conntrack if that matters.
 *   - UDP datagrams are passed only if the destination port has PORT_ALLOW_UDP,
 *     or the SOURCE port is in `udp_reply_ports` (e.g. 53, 123) so that
 *     replies to the host's own DNS/NTP queries are not dropped.
 *   - IPv4 non-first fragments carry no L4 header: dropped when
 *     `drop_fragments` is set (default), because a port policy cannot be
 *     applied to them.
 *   - Everything else (ICMP, ICMPv6, ARP, other EtherTypes) is passed: ND and
 *     PMTUD must not be broken by a port filter.
 *
 * `port_policy` is a BPF_MAP_TYPE_ARRAY with 65536 entries: lookups are a
 * bounds check plus an index, O(1) and cache friendly, and array maps cannot
 * have elements deleted, so the policy cannot be "holed" by a delete.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "fw_common.h"
#include "xdp_port_filter.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

const volatile __u8 drop_fragments = 1;

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u8);
} port_policy SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u16);	/* source port, host order */
	__type(value, __u8);
} udp_reply_ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, PSTAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} pstats SEC(".maps");

static __always_inline int verdict(__u32 idx, int action)
{
	__u64 *v = bpf_map_lookup_elem(&pstats, &idx);

	if (v)
		*v += 1;
	return action;
}

static __always_inline __u8 policy_for(__u16 port_host)
{
	__u32 key = port_host;
	__u8 *p = bpf_map_lookup_elem(&port_policy, &key);

	return p ? *p : 0;
}

static __always_inline int filter_l4(struct hdr_cursor *nh, void *data_end,
				     int l4)
{
	if (l4 == IPPROTO_TCP) {
		struct tcphdr *th;

		if (parse_tcphdr(nh, data_end, &th) < 0)
			return verdict(PSTAT_DROP_TCP, XDP_DROP);
		if (th->syn && !th->ack &&
		    !(policy_for(bpf_ntohs(th->dest)) & PORT_ALLOW_TCP))
			return verdict(PSTAT_DROP_TCP, XDP_DROP);
		return verdict(PSTAT_PASS, XDP_PASS);
	}
	if (l4 == IPPROTO_UDP) {
		struct udphdr *uh;
		__u16 sport;

		if (parse_udphdr(nh, data_end, &uh) < 0)
			return verdict(PSTAT_DROP_UDP, XDP_DROP);
		if (policy_for(bpf_ntohs(uh->dest)) & PORT_ALLOW_UDP)
			return verdict(PSTAT_PASS, XDP_PASS);
		sport = bpf_ntohs(uh->source);
		if (bpf_map_lookup_elem(&udp_reply_ports, &sport))
			return verdict(PSTAT_PASS, XDP_PASS);
		return verdict(PSTAT_DROP_UDP, XDP_DROP);
	}
	return verdict(PSTAT_PASS, XDP_PASS);
}

SEC("xdp")
int xdp_port_filter(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct hdr_cursor nh = { .pos = data };
	struct ethhdr *eth;
	int l3, l4;

	l3 = parse_ethhdr(&nh, data_end, &eth);
	if (l3 == ETH_P_IP) {
		struct iphdr *iph;

		l4 = parse_iphdr(&nh, data_end, &iph);
		if (l4 < 0)
			return verdict(PSTAT_DROP_TCP, XDP_DROP);
		if (ipv4_is_later_fragment(iph))
			return drop_fragments ? verdict(PSTAT_DROP_FRAG, XDP_DROP)
					      : verdict(PSTAT_PASS, XDP_PASS);
		return filter_l4(&nh, data_end, l4);
	}
	if (l3 == ETH_P_IPV6) {
		struct ipv6hdr *ip6h;
		int frag;

		l4 = parse_ip6hdr(&nh, data_end, &ip6h, &frag);
		if (l4 < 0)
			return verdict(PSTAT_DROP_TCP, XDP_DROP);
		/* parse_ip6hdr() does not distinguish first/later fragments;
		 * fragmented IPv6 is rare and suspicious on most hosts. */
		if (frag)
			return drop_fragments ? verdict(PSTAT_DROP_FRAG, XDP_DROP)
					      : verdict(PSTAT_PASS, XDP_PASS);
		return filter_l4(&nh, data_end, l4);
	}
	return verdict(PSTAT_PASS_NON_IP, XDP_PASS);
}
