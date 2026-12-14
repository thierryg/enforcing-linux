/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#ifndef TC_CONNTRACK_H
#define TC_CONNTRACK_H

/* Flow key, always stored in the direction in which the REPLY arrives:
 * saddr/sport = remote peer, daddr/dport = this host. For ICMP echo the
 * identifier is stored in dport and sport is 0. */
struct ct_key {
	__u8  family;		/* 4 or 6 */
	__u8  proto;		/* IPPROTO_TCP / UDP / ICMP / ICMPV6 */
	__u16 pad;
	__u8  saddr[16];
	__u8  daddr[16];
	__u16 sport;		/* network order */
	__u16 dport;		/* network order */
};

enum ct_state {
	CT_NEW = 1,		/* we sent SYN / first datagram */
	CT_ESTABLISHED = 2,	/* we saw a reply */
	CT_CLOSING = 3,		/* FIN seen in either direction */
};

struct ct_val {
	__u64 last_seen_ns;
	__u64 packets_in;
	__u64 packets_out;
	__u8  state;
	__u8  pad[7];
};

enum ct_stat {
	CTS_EGRESS_TRACKED = 0,
	CTS_INGRESS_CT_HIT,
	CTS_INGRESS_SERVICE,
	CTS_INGRESS_ICMP_ALLOWED,
	CTS_INGRESS_DROP,
	CTS_INGRESS_EXPIRED,
	CTS_MALFORMED,
	CTS_MAX,
};

#define CT_PORT_TCP 0x1
#define CT_PORT_UDP 0x2

#endif
