// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * tc_conntrack.bpf.c — a stateful host firewall in tc (clsact or TCX) with a
 * deliberately simple connection-tracking map.
 *
 *   egress  (ct_egress):  every outbound TCP/UDP flow and ICMP echo request
 *                         creates or refreshes an entry keyed by the expected
 *                         reply tuple.
 *   ingress (ct_ingress): a packet is accepted if it matches a live entry
 *                         (reply traffic), if it targets an allowed local
 *                         service port (`service_ports`), or if it is an ICMP
 *                         control message the stack needs (errors, NDP).
 *                         Everything else is dropped (TC_ACT_SHOT).
 *
 * Differences from nf_conntrack (net/netfilter/nf_conntrack_core.c), stated so
 * that nobody mistakes this for a replacement:
 *   - no TCP window tracking (nf_conntrack_proto_tcp.c: tcp_in_window()), so a
 *     blind attacker who guesses the 4-tuple can inject segments;
 *   - ICMP errors are accepted by type, not matched against the embedded
 *     header (nf_conntrack does match them: "related");
 *   - no helpers (FTP/SIP), no NAT awareness, no zones;
 *   - entries expire lazily on lookup; the LRU map evicts under pressure, so a
 *     flood of outbound flows can evict live entries (fail-closed for replies).
 * The upside: it runs before netfilter on ingress, costs one hash lookup, and
 * its state is an inspectable BPF map (bpftool map dump).
 *
 * Attach points: net/core/dev.c sch_handle_ingress()/sch_handle_egress(); with
 * TCX (kernel 6.6) the programs are run by tcx_run() via bpf_mprog.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "fw_common.h"
#include "tc_conntrack.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define NS 1000000000ULL
const volatile __u64 tcp_est_timeout_ns = 3600 * NS;
const volatile __u64 tcp_new_timeout_ns = 30 * NS;
const volatile __u64 tcp_closing_timeout_ns = 30 * NS;
const volatile __u64 udp_timeout_ns = 60 * NS;
const volatile __u64 icmp_timeout_ns = 30 * NS;

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct ct_key);
	__type(value, struct ct_val);
} ct_table SEC(".maps");

/* Inbound services (index = destination port, value = CT_PORT_* bits). */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u8);
} service_ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, CTS_MAX);
	__type(key, __u32);
	__type(value, __u64);
} ctstats SEC(".maps");

static __always_inline void stat(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&ctstats, &idx);

	if (v)
		*v += 1;
}

struct pkt {
	struct ct_key k;	/* filled "as seen on the wire" */
	__u8 tcp_flags_syn, tcp_flags_ack, tcp_flags_fin, tcp_flags_rst;
	__u8 icmp_type;
};

/* Parse L2..L4 into p->k (src/dst exactly as in the packet).
 * Returns 0 on success, 1 for "not IP / not interesting", -1 malformed. */
static __always_inline int parse(struct __sk_buff *skb, struct pkt *p)
{
	void *data_end = (void *)(long)skb->data_end;
	void *data = (void *)(long)skb->data;
	struct hdr_cursor nh = { .pos = data };
	struct ethhdr *eth;
	int l3, l4, frag = 0;

	l3 = parse_ethhdr(&nh, data_end, &eth);
	if (l3 == ETH_P_IP) {
		struct iphdr *iph;

		l4 = parse_iphdr(&nh, data_end, &iph);
		if (l4 < 0)
			return -1;
		if (ipv4_is_later_fragment(iph))
			return 1;	/* see README: rely on defrag upstream */
		p->k.family = 4;
		__builtin_memcpy(p->k.saddr, &iph->saddr, 4);
		__builtin_memcpy(p->k.daddr, &iph->daddr, 4);
	} else if (l3 == ETH_P_IPV6) {
		struct ipv6hdr *ip6h;

		l4 = parse_ip6hdr(&nh, data_end, &ip6h, &frag);
		if (l4 < 0)
			return -1;
		if (frag)
			return 1;
		p->k.family = 6;
		__builtin_memcpy(p->k.saddr, &ip6h->saddr, 16);
		__builtin_memcpy(p->k.daddr, &ip6h->daddr, 16);
	} else {
		return 1;
	}
	p->k.proto = l4;

	if (l4 == IPPROTO_TCP) {
		struct tcphdr *th;

		if (parse_tcphdr(&nh, data_end, &th) < 0)
			return -1;
		p->k.sport = th->source;
		p->k.dport = th->dest;
		p->tcp_flags_syn = th->syn;
		p->tcp_flags_ack = th->ack;
		p->tcp_flags_fin = th->fin;
		p->tcp_flags_rst = th->rst;
	} else if (l4 == IPPROTO_UDP) {
		struct udphdr *uh;

		if (parse_udphdr(&nh, data_end, &uh) < 0)
			return -1;
		p->k.sport = uh->source;
		p->k.dport = uh->dest;
	} else if (l4 == IPPROTO_ICMP || l4 == IPPROTO_ICMPV6) {
		/* type(1) code(1) csum(2) id(2) seq(2) */
		__u8 *icmp = nh.pos;

		if ((void *)(icmp + 8) > data_end)
			return -1;
		p->icmp_type = icmp[0];
		__builtin_memcpy(&p->k.sport, icmp + 4, 2);	/* echo id */
		p->k.dport = 0;
	} else {
		return 1;
	}
	return 0;
}

static __always_inline void reverse(const struct ct_key *in, struct ct_key *out)
{
	out->family = in->family;
	out->proto = in->proto;
	out->pad = 0;
	__builtin_memcpy(out->saddr, in->daddr, 16);
	__builtin_memcpy(out->daddr, in->saddr, 16);
	out->sport = in->dport;
	out->dport = in->sport;
}

static __always_inline __u64 timeout_for(const struct ct_val *v, __u8 proto)
{
	if (proto == IPPROTO_TCP) {
		if (v->state == CT_ESTABLISHED)
			return tcp_est_timeout_ns;
		if (v->state == CT_CLOSING)
			return tcp_closing_timeout_ns;
		return tcp_new_timeout_ns;
	}
	if (proto == IPPROTO_UDP)
		return udp_timeout_ns;
	return icmp_timeout_ns;
}

SEC("tc")
int ct_egress(struct __sk_buff *skb)
{
	struct pkt p = {};
	struct ct_key rk;
	struct ct_val *v, nv = {};
	__u64 now = bpf_ktime_get_ns();
	int r = parse(skb, &p);

	if (r)
		return TC_ACT_OK;	/* egress policy is not this program's job */
	/* ICMP: only echo requests create state (8 = v4 echo, 128 = v6 echo). */
	if ((p.k.proto == IPPROTO_ICMP && p.icmp_type != 8) ||
	    (p.k.proto == IPPROTO_ICMPV6 && p.icmp_type != 128))
		return TC_ACT_OK;
	/* TCP: create state only on an initial SYN; other segments refresh. */
	reverse(&p.k, &rk);
	v = bpf_map_lookup_elem(&ct_table, &rk);
	if (v) {
		v->last_seen_ns = now;
		__sync_fetch_and_add(&v->packets_out, 1);
		if (p.k.proto == IPPROTO_TCP) {
			if (p.tcp_flags_rst)
				bpf_map_delete_elem(&ct_table, &rk);
			else if (p.tcp_flags_fin)
				v->state = CT_CLOSING;
		}
		return TC_ACT_OK;
	}
	if (p.k.proto == IPPROTO_TCP && !(p.tcp_flags_syn && !p.tcp_flags_ack))
		return TC_ACT_OK;	/* mid-stream: inbound service traffic */
	nv.last_seen_ns = now;
	nv.packets_out = 1;
	nv.state = CT_NEW;
	bpf_map_update_elem(&ct_table, &rk, &nv, BPF_ANY);
	stat(CTS_EGRESS_TRACKED);
	return TC_ACT_OK;
}

static __always_inline int icmp_control_allowed(const struct pkt *p)
{
	if (p->k.proto == IPPROTO_ICMP)
		/* 3 dest-unreach (incl. frag-needed for PMTUD), 11 time-exceeded,
		 * 12 parameter-problem */
		return p->icmp_type == 3 || p->icmp_type == 11 || p->icmp_type == 12;
	if (p->k.proto == IPPROTO_ICMPV6)
		/* RFC 4890 §4.3.1: 1-4 errors; 133-137 NDP (RS/RA/NS/NA/Redirect
		 * — hop-limit 255 is enforced by the stack itself, ndisc.c). */
		return (p->icmp_type >= 1 && p->icmp_type <= 4) ||
		       (p->icmp_type >= 133 && p->icmp_type <= 136);
	return 0;
}

SEC("tc")
int ct_ingress(struct __sk_buff *skb)
{
	struct pkt p = {};
	struct ct_val *v;
	__u64 now = bpf_ktime_get_ns();
	__u32 port;
	__u8 *svc;
	int r = parse(skb, &p);

	if (r < 0) {
		stat(CTS_MALFORMED);
		return TC_ACT_SHOT;
	}
	if (r > 0)
		return TC_ACT_OK;	/* ARP, non-first fragments, other L4 */

	if (icmp_control_allowed(&p)) {
		stat(CTS_INGRESS_ICMP_ALLOWED);
		return TC_ACT_OK;
	}
	/* Echo: parse() put the identifier in sport; egress stored the
	 * reversed key, i.e. identifier in dport and sport = 0. */
	if (p.k.proto == IPPROTO_ICMP || p.k.proto == IPPROTO_ICMPV6) {
		struct ct_key ek = p.k;

		ek.dport = p.k.sport;
		ek.sport = 0;
		v = bpf_map_lookup_elem(&ct_table, &ek);
		if (v && (p.icmp_type == 0 || p.icmp_type == 129) &&
		    now - v->last_seen_ns <= icmp_timeout_ns) {
			stat(CTS_INGRESS_CT_HIT);
			return TC_ACT_OK;
		}
		stat(CTS_INGRESS_DROP);
		return TC_ACT_SHOT;
	}

	v = bpf_map_lookup_elem(&ct_table, &p.k);
	if (v) {
		if (now - v->last_seen_ns > timeout_for(v, p.k.proto)) {
			bpf_map_delete_elem(&ct_table, &p.k);
			stat(CTS_INGRESS_EXPIRED);
		} else {
			v->last_seen_ns = now;
			__sync_fetch_and_add(&v->packets_in, 1);
			if (p.k.proto == IPPROTO_TCP) {
				if (p.tcp_flags_rst) {
					bpf_map_delete_elem(&ct_table, &p.k);
				} else if (p.tcp_flags_fin) {
					v->state = CT_CLOSING;
				} else if (v->state == CT_NEW &&
					   p.tcp_flags_syn && p.tcp_flags_ack) {
					v->state = CT_ESTABLISHED;
				}
			} else if (v->state == CT_NEW) {
				v->state = CT_ESTABLISHED;
			}
			stat(CTS_INGRESS_CT_HIT);
			return TC_ACT_OK;
		}
	}

	port = bpf_ntohs(p.k.dport);
	svc = bpf_map_lookup_elem(&service_ports, &port);
	if (svc && ((p.k.proto == IPPROTO_TCP && (*svc & CT_PORT_TCP)) ||
		    (p.k.proto == IPPROTO_UDP && (*svc & CT_PORT_UDP)))) {
		stat(CTS_INGRESS_SERVICE);
		return TC_ACT_OK;
	}
	stat(CTS_INGRESS_DROP);
	return TC_ACT_SHOT;
}
