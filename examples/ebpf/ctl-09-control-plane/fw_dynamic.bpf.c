// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * fw_dynamic.bpf.c — XDP rule engine whose whole policy lives in maps, so a
 * user-space control plane (fwctl) can change it at runtime without
 * reloading or re-verifying the program.
 *
 *   1. source blocklist (LPM tries, v4/v6) with optional expiry, for
 *      fail2ban/CrowdSec-style temporary bans;
 *   2. per-(protocol, destination port) rules: ALLOW or DROP;
 *   3. a default action for NEW inbound TCP (SYN without ACK) and UDP that
 *      matched no rule. Non-SYN TCP and ICMP are passed (stateless XDP: see
 *      xdp-02-port-filter for the trade-off).
 *
 * Drop events are exported either through a BPF ring buffer (default,
 * kernel 5.8: one shared buffer, ordered, reserve/commit without copies) or,
 * when compiled with -DFW_USE_PERFBUF, through a BPF_MAP_TYPE_PERF_EVENT_ARRAY
 * (kernel 4.3: one buffer per CPU, copied with bpf_perf_event_output()).
 * The Makefile builds both objects from this single source.
 *
 * Atomicity: each map update is atomic per element (RCU-protected hash and
 * trie updates), but a multi-element policy change is NOT a transaction.
 * For an atomic policy swap, build the new rules in a second map and switch
 * an index in `fw_cfg`, or use BPF_MAP_TYPE_ARRAY_OF_MAPS / HASH_OF_MAPS.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "fw_common.h"
#include "fw_shared.h"
#include "fw_dynamic.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct fw_config);
} fw_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 65536);
	__type(key, struct lpm_v4_key);
	__type(value, struct fw_block);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} block_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 65536);
	__type(key, struct lpm_v6_key);
	__type(value, struct fw_block);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} block_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct fw_port_key);
	__type(value, struct fw_port_rule);
} port_rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, FWS_MAX);
	__type(key, __u32);
	__type(value, __u64);
} fwstats SEC(".maps");

#ifdef FW_USE_PERFBUF
struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} events SEC(".maps");
#else
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");
#endif

static __always_inline void stat(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&fwstats, &idx);

	if (v)
		*v += 1;
}

struct meta {
	__u16 l3;
	__u8  l4;
	__u8  saddr[16];
	__u8  daddr[16];
	__u16 sport, dport;	/* host order */
};

static __always_inline void log_drop(struct xdp_md *ctx, const struct fw_config *cfg,
				     const struct meta *m, __u8 reason)
{
	struct fw_event ev = {}, *e = &ev;

	if (!cfg || !cfg->log_drops)
		return;
#ifndef FW_USE_PERFBUF
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return;
	__builtin_memset(e, 0, sizeof(*e));
#endif
	e->ts_ns = bpf_ktime_get_ns();
	e->ifindex = ctx->ingress_ifindex;
	e->l3_proto = m->l3;
	e->l4_proto = m->l4;
	e->reason = reason;
	__builtin_memcpy(e->saddr, m->saddr, 16);
	__builtin_memcpy(e->daddr, m->daddr, 16);
	e->sport = m->sport;
	e->dport = m->dport;
	e->verdict = XDP_DROP;
#ifdef FW_USE_PERFBUF
	bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, e, sizeof(*e));
#else
	bpf_ringbuf_submit(e, 0);
#endif
}

/* Returns 1 if the block entry is live (and counts the hit). */
static __always_inline int block_live(struct fw_block *b, __u64 now)
{
	if (!b)
		return 0;
	if (b->expires_ns && now > b->expires_ns) {
		stat(FWS_EXPIRED_BLOCK);	/* control plane garbage-collects */
		return 0;
	}
	__sync_fetch_and_add(&b->hits, 1);
	return 1;
}

SEC("xdp")
int fw_dynamic(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct hdr_cursor nh = { .pos = data };
	struct meta m = {};
	struct fw_config *cfg;
	struct fw_port_key pk = {};
	struct fw_port_rule *rule;
	struct ethhdr *eth;
	__u64 now = bpf_ktime_get_ns();
	__u32 zero = 0;
	int l3, l4, frag = 0, is_new = 0;

	cfg = bpf_map_lookup_elem(&fw_cfg, &zero);
	l3 = parse_ethhdr(&nh, data_end, &eth);
	if (l3 == ETH_P_IP) {
		struct lpm_v4_key k = { .prefixlen = 32 };
		struct iphdr *iph;

		l4 = parse_iphdr(&nh, data_end, &iph);
		if (l4 < 0)
			goto malformed;
		m.l3 = ETH_P_IP;
		__builtin_memcpy(m.saddr, &iph->saddr, 4);
		__builtin_memcpy(m.daddr, &iph->daddr, 4);
		k.addr = iph->saddr;
		if (block_live(bpf_map_lookup_elem(&block_v4, &k), now))
			goto drop_src;
		frag = ipv4_is_later_fragment(iph);
	} else if (l3 == ETH_P_IPV6) {
		struct lpm_v6_key k = { .prefixlen = 128 };
		struct ipv6hdr *ip6h;

		l4 = parse_ip6hdr(&nh, data_end, &ip6h, &frag);
		if (l4 < 0)
			goto malformed;
		m.l3 = ETH_P_IPV6;
		__builtin_memcpy(m.saddr, &ip6h->saddr, 16);
		__builtin_memcpy(m.daddr, &ip6h->daddr, 16);
		__builtin_memcpy(k.addr, &ip6h->saddr, 16);
		if (block_live(bpf_map_lookup_elem(&block_v6, &k), now))
			goto drop_src;
	} else {
		stat(FWS_PASS);
		return XDP_PASS;
	}
	m.l4 = l4;
	if (frag) {
		stat(FWS_PASS);
		return XDP_PASS;	/* leave reassembly + policy to netfilter */
	}

	if (l4 == IPPROTO_TCP) {
		struct tcphdr *th;

		if (parse_tcphdr(&nh, data_end, &th) < 0)
			goto malformed;
		m.sport = bpf_ntohs(th->source);
		m.dport = bpf_ntohs(th->dest);
		is_new = th->syn && !th->ack;
	} else if (l4 == IPPROTO_UDP) {
		struct udphdr *uh;

		if (parse_udphdr(&nh, data_end, &uh) < 0)
			goto malformed;
		m.sport = bpf_ntohs(uh->source);
		m.dport = bpf_ntohs(uh->dest);
		is_new = 1;
	} else {
		stat(FWS_PASS);
		return XDP_PASS;
	}

	pk.proto = l4;
	pk.port = m.dport;
	rule = bpf_map_lookup_elem(&port_rules, &pk);
	if (rule) {
		__sync_fetch_and_add(&rule->hits, 1);
		if (rule->action == FW_ACT_DROP) {
			stat(FWS_DROP_RULE);
			log_drop(ctx, cfg, &m, FWR_PORT_RULE);
			return XDP_DROP;
		}
		stat(FWS_PASS);
		return XDP_PASS;
	}
	if (is_new && cfg && cfg->default_action == FW_ACT_DROP) {
		stat(FWS_DROP_DEFAULT);
		log_drop(ctx, cfg, &m, FWR_DEFAULT);
		return XDP_DROP;
	}
	stat(FWS_PASS);
	return XDP_PASS;

drop_src:
	stat(FWS_DROP_SRC);
	log_drop(ctx, cfg, &m, FWR_SRC_BLOCKED);
	return XDP_DROP;
malformed:
	stat(FWS_DROP_MALFORMED);
	return XDP_DROP;
}
