// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * xdp_blocklist.bpf.c — XDP source-address blocklist for IPv4 and IPv6.
 *
 * Security property: packets whose source address matches a blocked CIDR are
 * dropped in the driver, before an sk_buff is allocated, before GRO, tc,
 * netfilter, conntrack and the socket layer (net/core/dev.c:
 * netif_receive_generic_xdp() for generic mode; the driver's NAPI poll for
 * native mode). Longest-prefix matching is done by BPF_MAP_TYPE_LPM_TRIE
 * (kernel/bpf/lpm_trie.c, kernel 4.11).
 *
 * Maps (pinned by the loader so that a control plane can update them at
 * runtime without reloading the program):
 *   blocklist_v4 / blocklist_v6 : LPM trie, value = hit counter
 *   stats                       : per-CPU counters (lock-free)
 *   events                      : ring buffer (kernel 5.8) for drop events
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "fw_common.h"
#include "fw_shared.h"
#include "xdp_blocklist.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Set by the loader before load (lives in .rodata, so the verifier treats it
 * as a known constant and prunes the dead branch). */
const volatile __u8 emit_events = 1;
/* Drop packets whose L3 header is truncated or malformed. */
const volatile __u8 drop_malformed = 1;

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, BLOCKLIST_MAX_ENTRIES);
	__type(key, struct lpm_v4_key);
	__type(value, __u64);
	__uint(map_flags, BPF_F_NO_PREALLOC);	/* mandatory for LPM tries */
} blocklist_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, BLOCKLIST_MAX_ENTRIES);
	__type(key, struct lpm_v6_key);
	__type(value, __u64);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} blocklist_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);	/* power of 2, multiple of page size */
} events SEC(".maps");

static __always_inline void count(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &idx);

	if (v)
		*v += 1;	/* per-CPU slot: no atomic needed */
}

static __always_inline void emit(struct xdp_md *ctx, __u16 l3, __u8 reason,
				 const void *saddr, int alen)
{
	struct fw_event *e;

	if (!emit_events)
		return;
	/* Reserve/submit never blocks; under a flood the reservation simply
	 * fails and the event is lost (the stats counter is still exact). */
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return;
	__builtin_memset(e, 0, sizeof(*e));
	e->ts_ns = bpf_ktime_get_ns();
	e->ifindex = ctx->ingress_ifindex;
	e->l3_proto = l3;
	e->reason = reason;
	e->verdict = XDP_DROP;
	if (alen == 4)
		__builtin_memcpy(e->saddr, saddr, 4);
	else
		__builtin_memcpy(e->saddr, saddr, 16);
	bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
}

SEC("xdp")
int xdp_blocklist(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct hdr_cursor nh = { .pos = data };
	struct ethhdr *eth;
	__u64 *hits;
	int l3;

	l3 = parse_ethhdr(&nh, data_end, &eth);
	if (l3 < 0)
		goto malformed;

	if (l3 == ETH_P_IP) {
		struct lpm_v4_key key = { .prefixlen = 32 };
		struct iphdr *iph;

		if (parse_iphdr(&nh, data_end, &iph) < 0)
			goto malformed;
		key.addr = iph->saddr;
		hits = bpf_map_lookup_elem(&blocklist_v4, &key);
		if (hits) {
			__sync_fetch_and_add(hits, 1);
			count(STAT_DROP_V4);
			emit(ctx, ETH_P_IP, REASON_BLOCKED_V4, &iph->saddr, 4);
			return XDP_DROP;
		}
	} else if (l3 == ETH_P_IPV6) {
		struct lpm_v6_key key = { .prefixlen = 128 };
		struct ipv6hdr *ip6h = nh.pos;

		/* Only the fixed header is needed for a source match, so do
		 * not walk extension headers here. */
		if ((void *)(ip6h + 1) > data_end)
			goto malformed;
		__builtin_memcpy(key.addr, &ip6h->saddr, 16);
		hits = bpf_map_lookup_elem(&blocklist_v6, &key);
		if (hits) {
			__sync_fetch_and_add(hits, 1);
			count(STAT_DROP_V6);
			emit(ctx, ETH_P_IPV6, REASON_BLOCKED_V6, &ip6h->saddr, 16);
			return XDP_DROP;
		}
	}
	count(STAT_PASS);
	return XDP_PASS;

malformed:
	count(STAT_MALFORMED);
	return drop_malformed ? XDP_DROP : XDP_PASS;
}
