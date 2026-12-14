/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#ifndef XDP_RATELIMIT_H
#define XDP_RATELIMIT_H

enum rl_stat {
	RL_PASS = 0,
	RL_DROP_SRC_RATE,	/* per-source packet budget exceeded */
	RL_DROP_SRC_SYN,	/* per-source SYN budget exceeded */
	RL_DROP_GLOBAL_SYN,	/* global SYN budget exceeded */
	RL_DROP_BAD_FLAGS,	/* invalid TCP flag combination */
	RL_DROP_MALFORMED,
	RL_STAT_MAX,
};

/* Source key: IPv4 address or IPv6 /64 prefix (an attacker usually controls
 * a whole /64, so limiting per /128 is trivially evaded). */
struct rl_key {
	__u8  family;		/* 4 or 6 */
	__u8  pad[3];
	__u8  addr[16];
};

struct rl_val {
	__u64 win_start_ns;
	__u64 pkts;
	__u64 syns;
};

#endif
