/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * pkt.h — tiny packet builder for BPF_PROG_TEST_RUN inputs.
 * Builds Ethernet + IPv4/IPv6 + TCP/UDP/ICMP frames with valid lengths.
 * Checksums are left at zero: none of the programs under test verify them.
 */
#ifndef VMTEST_PKT_H
#define VMTEST_PKT_H

#include <arpa/inet.h>
#include <stdint.h>
#include <string.h>

#define PKT_MAX 256

#define TH_FIN 0x01
#define TH_SYN 0x02
#define TH_RST 0x04
#define TH_PSH 0x08
#define TH_ACK 0x10
#define TH_URG 0x20

struct pkt_spec {
	int v6;			/* 0 = IPv4, 1 = IPv6 */
	const char *src, *dst;
	uint8_t proto;		/* 6 TCP, 17 UDP, 1 ICMP, 58 ICMPv6 */
	uint16_t sport, dport;	/* TCP/UDP ports; for ICMP: dport = echo id */
	uint8_t tcp_flags;
	uint8_t icmp_type;
	/* deliberate corruption knobs for validation tests */
	int ihl_override;	/* if > 0, IPv4 IHL value */
	int totlen_delta;	/* added to IPv4 tot_len / IPv6 payload_len */
	int udplen_delta;	/* added to UDP length */
	uint16_t frag_off;	/* IPv4 frag_off field (host order, incl. MF) */
	int rh0;		/* IPv6: insert a type-0 routing header */
	int ttl;		/* if > 0 use it, if < 0 use 0 */
};

static inline size_t pkt_build(const struct pkt_spec *s, unsigned char *b)
{
	unsigned char *p = b, *l3, *l4;
	size_t l4len, l3hdr;
	uint16_t v16;

	memset(b, 0, PKT_MAX);
	/* Ethernet: dst 02:00:00:00:00:01, src 02:00:00:00:00:02 */
	b[0] = 0x02; b[5] = 0x01; b[6] = 0x02; b[11] = 0x02;
	v16 = htons(s->v6 ? 0x86DD : 0x0800);
	memcpy(b + 12, &v16, 2);
	p = l3 = b + 14;

	if (!s->v6) {
		l3hdr = 20;
		p[0] = (uint8_t)(0x40 | (s->ihl_override > 0 ? s->ihl_override : 5));
		p[8] = s->ttl < 0 ? 0 : (s->ttl > 0 ? (uint8_t)s->ttl : 64);
		p[9] = s->proto;
		v16 = htons(s->frag_off);
		memcpy(p + 6, &v16, 2);
		inet_pton(AF_INET, s->src, p + 12);
		inet_pton(AF_INET, s->dst, p + 16);
	} else {
		l3hdr = 40;
		p[0] = 0x60;
		p[6] = s->rh0 ? 43 : s->proto;
		p[7] = s->ttl < 0 ? 0 : (s->ttl > 0 ? (uint8_t)s->ttl : 64);
		inet_pton(AF_INET6, s->src, p + 8);
		inet_pton(AF_INET6, s->dst, p + 24);
		if (s->rh0) {
			/* 8-byte routing header: nexthdr, hdrlen=0, type=0, segleft=0 */
			p[40] = s->proto;
			p[41] = 0;
			p[42] = 0;
			p[43] = 0;
			l3hdr += 8;
		}
	}
	l4 = l3 + l3hdr;
	switch (s->proto) {
	case 6:
		v16 = htons(s->sport); memcpy(l4, &v16, 2);
		v16 = htons(s->dport); memcpy(l4 + 2, &v16, 2);
		l4[12] = 5 << 4;		/* doff = 5 */
		l4[13] = s->tcp_flags;
		v16 = htons(65535); memcpy(l4 + 14, &v16, 2);
		l4len = 20;
		break;
	case 17:
		v16 = htons(s->sport); memcpy(l4, &v16, 2);
		v16 = htons(s->dport); memcpy(l4 + 2, &v16, 2);
		l4len = 8 + 4;			/* 4 bytes of payload */
		v16 = htons((uint16_t)(l4len + s->udplen_delta)); memcpy(l4 + 4, &v16, 2);
		break;
	default:			/* ICMP / ICMPv6 echo-style header */
		l4[0] = s->icmp_type;
		v16 = htons(s->dport); memcpy(l4 + 4, &v16, 2);	/* id */
		l4len = 8;
		break;
	}
	if (!s->v6) {
		v16 = htons((uint16_t)(l3hdr + l4len + s->totlen_delta));
		memcpy(l3 + 2, &v16, 2);
	} else {
		v16 = htons((uint16_t)(l3hdr - 40 + l4len + s->totlen_delta));
		memcpy(l3 + 4, &v16, 2);
	}
	return (size_t)(l4 + l4len - b);
}

#endif
