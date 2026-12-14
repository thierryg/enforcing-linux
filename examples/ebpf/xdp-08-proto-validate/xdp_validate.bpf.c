// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * xdp_validate.bpf.c — protocol validation ("packet sanitiser") in XDP.
 *
 * Drops packets that are malformed or that no legitimate stack emits, before
 * they reach the kernel's own parsers. The kernel stack validates most of this
 * itself (net/ipv4/ip_input.c: ip_rcv_core() checks version/IHL/tot_len/csum),
 * so the value here is (1) dropping earlier and cheaper during floods,
 * (2) accounting every anomaly per reason, and (3) checks the stack does not
 * make by default (LAND, port 0, RH0 is already rejected by the stack since
 * 2.6.22 / RFC 5095, tiny fragments per RFC 1858).
 *
 * Each check maps to a counter in `vstats` (enum val_reason).
 * Checksums are NOT verified: that would require touching the whole payload
 * (bpf_csum_diff over variable lengths) and NIC offload usually did it.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "fw_common.h"
#include "xdp_validate.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, V_REASON_MAX);
	__type(key, __u32);
	__type(value, __u64);
} vstats SEC(".maps");

static __always_inline int verdict(__u32 reason)
{
	__u64 *v = bpf_map_lookup_elem(&vstats, &reason);

	if (v)
		*v += 1;
	return reason == V_PASS ? XDP_PASS : XDP_DROP;
}

static __always_inline int martian_v4(__be32 a)
{
	__u32 h = bpf_ntohl(a);

	return (h >> 24) == 0 || (h >> 24) == 127 || (h >> 28) == 0xe ||
	       h == 0xffffffff;
}

static __always_inline __u32 check_tcp(void *l4, void *data_end)
{
	struct tcphdr *th = l4;

	if ((void *)(th + 1) > data_end)
		return V_TRUNCATED;
	if (th->doff < 5 || l4 + th->doff * 4 > data_end)
		return V_TCP_DOFF;
	if (!th->source || !th->dest)
		return V_TCP_PORT0;
	if (!(th->syn | th->ack | th->rst | th->fin | th->psh | th->urg))
		return V_TCP_FLAGS;			/* NULL */
	if (th->syn && (th->fin || th->rst))
		return V_TCP_FLAGS;			/* SYN+FIN / SYN+RST */
	if (th->fin && !th->ack)
		return V_TCP_FLAGS;			/* FIN without ACK (FIN/XMAS scans) */
	return V_PASS;
}

static __always_inline __u32 check_udp(void *l4, void *data_end, __u32 l4len)
{
	struct udphdr *uh = l4;
	__u32 ulen;

	if ((void *)(uh + 1) > data_end)
		return V_TRUNCATED;
	ulen = bpf_ntohs(uh->len);
	if (ulen < sizeof(*uh) || ulen > l4len)
		return V_UDP_LEN;
	if (!uh->source || !uh->dest)
		return V_UDP_PORT0;
	return V_PASS;
}

static __always_inline __u32 check_ipv4(void *l3, void *data_end)
{
	struct iphdr *iph = l3;
	__u32 ihl, tot, off;

	if ((void *)(iph + 1) > data_end)
		return V_TRUNCATED;
	if (iph->version != 4)
		return V_IP_VERSION;
	ihl = iph->ihl * 4;
	if (ihl < sizeof(*iph))
		return V_IP_IHL;
	tot = bpf_ntohs(iph->tot_len);
	/* Compare lengths, not pointers: after the be16 byte swap the
	 * verifier (6.8) no longer knows tot <= 0xffff, and pointer + unbounded
	 * scalar is rejected ("math between pkt pointer and register with
	 * unbounded min value is not allowed"). pkt_end - pkt is a scalar. */
	if (tot < ihl || tot > (__u32)(data_end - l3))
		return V_IP_TOTLEN;
	if (iph->ttl == 0)
		return V_IP_TTL0;
	if (martian_v4(iph->saddr))
		return V_IP_MARTIAN_SRC;
	if (iph->saddr == iph->daddr)
		return V_IP_LAND;

	off = bpf_ntohs(iph->frag_off) & FW_IP_OFFMASK;
	if (iph->protocol == IPPROTO_TCP) {
		/* RFC 1858 §3.2: drop offset==1 (overlaps TCP flags); also drop
		 * a first fragment too short to contain the TCP flags. */
		if (off == 1)
			return V_IP_TINY_FRAG;
		if (off == 0 && (bpf_ntohs(iph->frag_off) & FW_IP_MF) &&
		    tot - ihl < 20)
			return V_IP_TINY_FRAG;
	}
	if (off)
		return V_PASS;		/* later fragment: no L4 header */
	if (l3 + ihl > data_end)
		return V_TRUNCATED;
	if (iph->protocol == IPPROTO_TCP)
		return check_tcp(l3 + ihl, data_end);
	if (iph->protocol == IPPROTO_UDP)
		return check_udp(l3 + ihl, data_end, tot - ihl);
	return V_PASS;
}

static __always_inline int ipv6_martian(const struct in6_addr *a)
{
	if (a->in6_u.u6_addr8[0] == 0xff)
		return 1;				/* multicast source */
	if (!a->in6_u.u6_addr32[0] && !a->in6_u.u6_addr32[1] &&
	    !a->in6_u.u6_addr32[2] &&
	    (a->in6_u.u6_addr32[3] == bpf_htonl(1)))
		return 1;				/* ::1 */
	/* :: (unspecified) is legitimate for DAD (NS from ::), so allowed. */
	return 0;
}

static __always_inline __u32 check_ipv6(void *l3, void *data_end)
{
	struct ipv6hdr *ip6h = l3;
	void *pos = ip6h + 1;
	__u32 plen;
	__u8 nh;
	int i;

	if ((void *)(ip6h + 1) > data_end)
		return V_TRUNCATED;
	if (ip6h->version != 6)
		return V_IP_VERSION;
	plen = bpf_ntohs(ip6h->payload_len);
	if (plen > (__u32)(data_end - pos))	/* see check_ipv4() */
		return V_IP6_PLEN;
	if (ip6h->hop_limit == 0)
		return V_IP_TTL0;
	if (ipv6_martian(&ip6h->saddr))
		return V_IP_MARTIAN_SRC;

	nh = ip6h->nexthdr;
#pragma unroll
	for (i = 0; i < FW_MAX_EXTHDR; i++) {
		struct ipv6_opt_hdr *opt = pos;

		if (nh == FW_NEXTHDR_HOP || nh == FW_NEXTHDR_DEST ||
		    nh == FW_NEXTHDR_ROUTING) {
			if ((void *)(opt + 1) > data_end)
				return V_TRUNCATED;
			if (nh == FW_NEXTHDR_ROUTING) {
				/* struct ipv6_rt_hdr: nexthdr, hdrlen, type, segleft */
				__u8 *rt = pos;

				if ((void *)(rt + 4) > data_end)
					return V_TRUNCATED;
				if (rt[2] == 0)
					return V_IP6_RH0;
			}
			nh = opt->nexthdr;
			pos += (opt->hdrlen + 1) * 8;
		} else if (nh == FW_NEXTHDR_FRAGMENT) {
			struct frag_hdr *fh = pos;

			if ((void *)(fh + 1) > data_end)
				return V_TRUNCATED;
			if (bpf_ntohs(fh->frag_off) & ~7)
				return V_PASS;	/* later fragment */
			nh = fh->nexthdr;
			pos = fh + 1;
		} else {
			break;
		}
	}
	if (nh == FW_NEXTHDR_HOP || nh == FW_NEXTHDR_DEST ||
	    nh == FW_NEXTHDR_ROUTING || nh == FW_NEXTHDR_FRAGMENT)
		return V_IP6_EXTHDR;	/* chain longer than FW_MAX_EXTHDR */
	if (pos > data_end)
		return V_TRUNCATED;
	if (nh == IPPROTO_TCP)
		return check_tcp(pos, data_end);
	if (nh == IPPROTO_UDP)
		return check_udp(pos, data_end, (__u32)(data_end - pos));
	return V_PASS;
}

SEC("xdp")
int xdp_validate(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct hdr_cursor nh = { .pos = data };
	struct ethhdr *eth;
	int l3 = parse_ethhdr(&nh, data_end, &eth);

	if (l3 < 0)
		return verdict(V_TRUNCATED);
	if (l3 == ETH_P_IP)
		return verdict(check_ipv4(nh.pos, data_end));
	if (l3 == ETH_P_IPV6)
		return verdict(check_ipv6(nh.pos, data_end));
	return verdict(V_PASS);
}
