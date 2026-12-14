// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * xdp_ratelimit.bpf.c — per-source rate limiting and a SYN-flood guard in XDP.
 *
 * Algorithm: fixed one-second windows per source (IPv4 /32, IPv6 /64) kept in
 * a BPF_MAP_TYPE_LRU_HASH, so that a spoofed-source flood evicts the least
 * recently used entries instead of failing inserts (kernel/bpf/bpf_lru_list.c).
 * Counters are incremented with atomic adds; the window reset is a plain store
 * and may race between CPUs, which can over-admit by at most one window's
 * budget per CPU — acceptable for DDoS mitigation, documented in README.md.
 *
 * Checks, in order:
 *   1. TCP flag sanity: NULL, SYN+FIN, SYN+RST, FIN+PSH+URG without ACK
 *      ("XMAS") are never valid and are dropped (classic scan/evasion probes).
 *   2. Global SYN budget (all sources): protects the listen queue when the
 *      flood uses random spoofed sources (each of which is under its own
 *      per-source limit).
 *   3. Per-source SYN budget.
 *   4. Per-source packet budget (all protocols).
 *
 * This does NOT complete the TCP handshake on behalf of the server (that is
 * SYNPROXY: nftables `synproxy`, or the XDP synproxy in the kernel selftests
 * tools/testing/selftests/bpf/progs/xdp_synproxy_kern.c, which uses
 * bpf_tcp_raw_gen_syncookie_ipv4(), kernel 6.0). Keep net.ipv4.tcp_syncookies=1
 * as the last line of defence behind this program.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "fw_common.h"
#include "xdp_ratelimit.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define NSEC_PER_SEC 1000000000ULL

const volatile __u64 src_pps = 2000;	/* packets per second per source */
const volatile __u64 src_syn_pps = 20;	/* SYNs per second per source */
const volatile __u64 global_syn_pps = 10000;

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 131072);
	__type(key, struct rl_key);
	__type(value, struct rl_val);
} src_rate SEC(".maps");

struct global_syn {
	__u64 win_start_ns;
	__u64 syns;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct global_syn);
} gsyn SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, RL_STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} rlstats SEC(".maps");

static __always_inline int out(__u32 idx, int action)
{
	__u64 *v = bpf_map_lookup_elem(&rlstats, &idx);

	if (v)
		*v += 1;
	return action;
}

/* Returns 1 for an impossible flag combination. */
static __always_inline int tcp_flags_invalid(const struct tcphdr *th)
{
	if (!th->syn && !th->ack && !th->rst && !th->fin && !th->psh && !th->urg)
		return 1;			/* NULL scan */
	if (th->syn && (th->fin || th->rst))
		return 1;			/* SYN+FIN, SYN+RST */
	if (th->fin && th->psh && th->urg && !th->ack)
		return 1;			/* XMAS */
	return 0;
}

static __always_inline int global_syn_exceeded(__u64 now)
{
	__u32 zero = 0;
	struct global_syn *g = bpf_map_lookup_elem(&gsyn, &zero);

	if (!g)
		return 0;
	if (now - g->win_start_ns > NSEC_PER_SEC) {
		g->win_start_ns = now;	/* racy reset, see header comment */
		g->syns = 0;
	}
	return __sync_fetch_and_add(&g->syns, 1) >= global_syn_pps;
}

static __always_inline int account(struct rl_key *key, __u64 now, int is_syn)
{
	struct rl_val *v, init = { .win_start_ns = now, .pkts = 1, .syns = is_syn };

	v = bpf_map_lookup_elem(&src_rate, key);
	if (!v) {
		/* BPF_NOEXIST: if another CPU inserted concurrently, we simply
		 * do not count this first packet. */
		bpf_map_update_elem(&src_rate, key, &init, BPF_NOEXIST);
		return RL_PASS;
	}
	if (now - v->win_start_ns > NSEC_PER_SEC) {
		v->win_start_ns = now;
		v->pkts = 0;
		v->syns = 0;
	}
	if (is_syn && __sync_fetch_and_add(&v->syns, 1) >= src_syn_pps)
		return RL_DROP_SRC_SYN;
	if (__sync_fetch_and_add(&v->pkts, 1) >= src_pps)
		return RL_DROP_SRC_RATE;
	return RL_PASS;
}

SEC("xdp")
int xdp_ratelimit(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct hdr_cursor nh = { .pos = data };
	struct rl_key key = {};
	struct ethhdr *eth;
	struct tcphdr *th;
	__u64 now = bpf_ktime_get_ns();
	int l3, l4 = -1, is_syn = 0, frag = 0, r;

	l3 = parse_ethhdr(&nh, data_end, &eth);
	if (l3 == ETH_P_IP) {
		struct iphdr *iph;

		l4 = parse_iphdr(&nh, data_end, &iph);
		if (l4 < 0)
			return out(RL_DROP_MALFORMED, XDP_DROP);
		key.family = 4;
		__builtin_memcpy(key.addr, &iph->saddr, 4);
		frag = ipv4_is_later_fragment(iph);
	} else if (l3 == ETH_P_IPV6) {
		struct ipv6hdr *ip6h;

		l4 = parse_ip6hdr(&nh, data_end, &ip6h, &frag);
		if (l4 < 0)
			return out(RL_DROP_MALFORMED, XDP_DROP);
		key.family = 6;
		__builtin_memcpy(key.addr, &ip6h->saddr, 8);	/* /64 */
	} else {
		return out(RL_PASS, XDP_PASS);
	}

	if (l4 == IPPROTO_TCP && !frag) {
		if (parse_tcphdr(&nh, data_end, &th) < 0)
			return out(RL_DROP_MALFORMED, XDP_DROP);
		if (tcp_flags_invalid(th))
			return out(RL_DROP_BAD_FLAGS, XDP_DROP);
		is_syn = th->syn && !th->ack;
		if (is_syn && global_syn_exceeded(now))
			return out(RL_DROP_GLOBAL_SYN, XDP_DROP);
	}

	r = account(&key, now, is_syn);
	return out(r, r == RL_PASS ? XDP_PASS : XDP_DROP);
}
