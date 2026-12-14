// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * syn_filter.bpf.c — BPF_PROG_TYPE_SOCKET_FILTER that keeps only TCP SYN
 * segments (connection attempts) and truncates them to the headers.
 *
 * A socket filter does not drop traffic from the host: it decides what a
 * single socket RECEIVES (net/core/filter.c: sk_filter_trim_cap()). The
 * return value is the number of bytes to keep (0 = discard for this socket).
 * Uses: kernel-side filtering for packet sockets (tcpdump/libpcap compile
 * cBPF for the same hook), reducing what a sniffer process ever sees
 * (data minimisation), and SO_LOCK_FILTER so a compromised process cannot
 * widen its own view.
 *
 * For an AF_PACKET/SOCK_DGRAM socket the skb data starts at the network
 * header; __sk_buff->protocol carries the EtherType.
 * Socket filters cannot use direct packet access; bpf_skb_load_bytes()
 * copies bytes with an implicit bounds check.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "fw_common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define SNAPLEN 128

/* TCP flags byte (offset 13 of the TCP header): SYN = 0x02, ACK = 0x10. */
#define TCP_FLAGS_OFF 13

static __always_inline int is_syn_at(struct __sk_buff *skb, __u32 l4off)
{
	__u8 flags;

	if (bpf_skb_load_bytes(skb, l4off + TCP_FLAGS_OFF, &flags, 1))
		return 0;
	return (flags & 0x12) == 0x02;	/* SYN set, ACK clear */
}

SEC("socket")
int syn_only(struct __sk_buff *skb)
{
	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		__u8 vihl, proto;
		__u16 frag;

		if (bpf_skb_load_bytes(skb, 0, &vihl, 1) ||
		    bpf_skb_load_bytes(skb, 9, &proto, 1) ||
		    bpf_skb_load_bytes(skb, 6, &frag, 2))
			return 0;
		if (proto != IPPROTO_TCP ||
		    (bpf_ntohs(frag) & FW_IP_OFFMASK) || (vihl & 0x0f) < 5)
			return 0;
		return is_syn_at(skb, (vihl & 0x0f) * 4) ? SNAPLEN : 0;
	}
	if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		__u8 nexthdr;

		/* Only the common case without extension headers. */
		if (bpf_skb_load_bytes(skb, 6, &nexthdr, 1) || nexthdr != IPPROTO_TCP)
			return 0;
		return is_syn_at(skb, 40) ? SNAPLEN : 0;
	}
	return 0;
}
