/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#ifndef XDP_VALIDATE_H
#define XDP_VALIDATE_H

/* One counter per drop reason (index into the per-CPU array). */
enum val_reason {
	V_PASS = 0,
	V_TRUNCATED,		/* header does not fit in the frame */
	V_IP_VERSION,		/* version field does not match EtherType */
	V_IP_IHL,		/* IPv4 IHL < 5 */
	V_IP_TOTLEN,		/* tot_len < IHL*4 or > frame */
	V_IP_TTL0,		/* TTL / hop limit 0 */
	V_IP_MARTIAN_SRC,	/* 0/8, 127/8, 224/4, 255.255.255.255, ::, ::1, ff00::/8 */
	V_IP_LAND,		/* saddr == daddr (LAND attack) */
	V_IP_TINY_FRAG,		/* RFC 1858: offset 1 or first fragment too small for TCP */
	V_IP6_PLEN,		/* payload_len > frame */
	V_IP6_RH0,		/* Routing Header type 0 (deprecated by RFC 5095) */
	V_IP6_EXTHDR,		/* too many / malformed extension headers */
	V_TCP_DOFF,		/* data offset < 5 or beyond frame */
	V_TCP_FLAGS,		/* impossible flag combination */
	V_TCP_PORT0,		/* source or destination port 0 */
	V_UDP_LEN,		/* UDP length inconsistent */
	V_UDP_PORT0,
	V_REASON_MAX,
};

#endif
