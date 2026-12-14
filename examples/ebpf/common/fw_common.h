/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * fw_common.h — packet-parsing helpers shared by the XDP/tc firewall examples.
 *
 * BPF-side only (needs vmlinux.h). Every accessor performs the explicit
 * "pointer + size <= data_end" comparison that the verifier requires before a
 * packet byte may be read (see kernel/bpf/verifier.c: find_good_pkt_pointers()).
 *
 * Constants such as ETH_P_IP are preprocessor macros in the UAPI headers and
 * therefore do NOT appear in vmlinux.h (which only carries BTF types), so they
 * are redefined here.
 */
#ifndef FW_COMMON_H
#define FW_COMMON_H

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef ETH_P_IP
#define ETH_P_IP	0x0800
#endif
#ifndef ETH_P_IPV6
#define ETH_P_IPV6	0x86DD
#endif
#ifndef ETH_P_ARP
#define ETH_P_ARP	0x0806
#endif
#ifndef ETH_P_8021Q
#define ETH_P_8021Q	0x8100
#endif
#ifndef ETH_P_8021AD
#define ETH_P_8021AD	0x88A8
#endif
#ifndef ETH_HLEN
#define ETH_HLEN	14
#endif

#ifndef IPPROTO_ICMP
#define IPPROTO_ICMP	1
#endif
#ifndef IPPROTO_TCP
#define IPPROTO_TCP	6
#endif
#ifndef IPPROTO_UDP
#define IPPROTO_UDP	17
#endif
#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6	58
#endif
#define FW_NEXTHDR_HOP		0
#define FW_NEXTHDR_ROUTING	43
#define FW_NEXTHDR_FRAGMENT	44
#define FW_NEXTHDR_AUTH		51
#define FW_NEXTHDR_NONE		59
#define FW_NEXTHDR_DEST		60

/* IPv4 fragment field bits (network order is handled by the caller). */
#define FW_IP_MF	0x2000
#define FW_IP_OFFMASK	0x1FFF

/* TC verdicts are #defines in <linux/pkt_cls.h>, not BTF types. */
#ifndef TC_ACT_OK
#define TC_ACT_UNSPEC	(-1)
#define TC_ACT_OK	0
#define TC_ACT_SHOT	2
#endif

/* Max IPv6 extension headers we are willing to walk. Bounded so that the
 * loop is trivially provable by the verifier (bounded loops: kernel 5.3). */
#define FW_MAX_EXTHDR	4

struct hdr_cursor {
	void *pos;
};

/* Parse Ethernet, skipping up to two VLAN tags (802.1Q / 802.1ad).
 * Returns the L3 EtherType in host order, or -1 if truncated. */
static __always_inline int parse_ethhdr(struct hdr_cursor *nh, void *data_end,
					struct ethhdr **ethhdr)
{
	struct ethhdr *eth = nh->pos;
	__u16 h_proto;
	int i;

	if ((void *)(eth + 1) > data_end)
		return -1;
	nh->pos = eth + 1;
	*ethhdr = eth;
	h_proto = eth->h_proto;

#pragma unroll
	for (i = 0; i < 2; i++) {
		struct vlan_hdr *vh = nh->pos;

		if (h_proto != bpf_htons(ETH_P_8021Q) &&
		    h_proto != bpf_htons(ETH_P_8021AD))
			break;
		if ((void *)(vh + 1) > data_end)
			return -1;
		h_proto = vh->h_vlan_encapsulated_proto;
		nh->pos = vh + 1;
	}
	return bpf_ntohs(h_proto);
}

/* Parse IPv4. Rejects ihl < 5 (malformed) — returns the L4 protocol or -1. */
static __always_inline int parse_iphdr(struct hdr_cursor *nh, void *data_end,
				       struct iphdr **iphdr)
{
	struct iphdr *iph = nh->pos;
	int hdrsize;

	if ((void *)(iph + 1) > data_end)
		return -1;
	hdrsize = iph->ihl * 4;
	if (hdrsize < (int)sizeof(*iph))
		return -1;
	if (nh->pos + hdrsize > data_end)
		return -1;
	nh->pos += hdrsize;
	*iphdr = iph;
	return iph->protocol;
}

/* Parse IPv6 and walk a bounded number of extension headers.
 * Returns the upper-layer protocol, or -1 if truncated / too many headers.
 * *frag is set to 1 if a Fragment header was seen (L4 may be absent). */
static __always_inline int parse_ip6hdr(struct hdr_cursor *nh, void *data_end,
					struct ipv6hdr **ip6hdr, int *frag)
{
	struct ipv6hdr *ip6h = nh->pos;
	__u8 nexthdr;
	int i;

	*frag = 0;
	if ((void *)(ip6h + 1) > data_end)
		return -1;
	nh->pos = ip6h + 1;
	*ip6hdr = ip6h;
	nexthdr = ip6h->nexthdr;

#pragma unroll
	for (i = 0; i < FW_MAX_EXTHDR; i++) {
		struct ipv6_opt_hdr *opt = nh->pos;

		switch (nexthdr) {
		case FW_NEXTHDR_HOP:
		case FW_NEXTHDR_ROUTING:
		case FW_NEXTHDR_DEST:
			if ((void *)(opt + 1) > data_end)
				return -1;
			nh->pos += (opt->hdrlen + 1) * 8;
			nexthdr = opt->nexthdr;
			break;
		case FW_NEXTHDR_AUTH:
			if ((void *)(opt + 1) > data_end)
				return -1;
			nh->pos += (opt->hdrlen + 2) * 4;
			nexthdr = opt->nexthdr;
			break;
		case FW_NEXTHDR_FRAGMENT: {
			struct frag_hdr *fh = nh->pos;

			if ((void *)(fh + 1) > data_end)
				return -1;
			*frag = 1;
			nh->pos = fh + 1;
			nexthdr = fh->nexthdr;
			break;
		}
		default:
			return nexthdr;
		}
	}
	/* Too many extension headers: treat as unparseable. */
	return -1;
}

static __always_inline int parse_tcphdr(struct hdr_cursor *nh, void *data_end,
					struct tcphdr **tcphdr)
{
	struct tcphdr *th = nh->pos;
	int len;

	if ((void *)(th + 1) > data_end)
		return -1;
	len = th->doff * 4;
	if (len < (int)sizeof(*th))
		return -1;
	if (nh->pos + len > data_end)
		return -1;
	nh->pos += len;
	*tcphdr = th;
	return len;
}

static __always_inline int parse_udphdr(struct hdr_cursor *nh, void *data_end,
					struct udphdr **udphdr)
{
	struct udphdr *uh = nh->pos;

	if ((void *)(uh + 1) > data_end)
		return -1;
	nh->pos = uh + 1;
	*udphdr = uh;
	return (int)bpf_ntohs(uh->len) - (int)sizeof(*uh);
}

/* True if this IPv4 packet is a non-first fragment (no L4 header present). */
static __always_inline int ipv4_is_later_fragment(const struct iphdr *iph)
{
	return (bpf_ntohs(iph->frag_off) & FW_IP_OFFMASK) != 0;
}

#endif /* FW_COMMON_H */
