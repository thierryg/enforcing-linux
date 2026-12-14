/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
#ifndef CONNECT_GUARD_H
#define CONNECT_GUARD_H

#define CG_MAX_RULES 1024

/* LPM trie keys: prefixlen first, then the address in network byte order. */
struct cg_v4_key {
	__u32 prefixlen;
	__u8 addr[4];
};

struct cg_v6_key {
	__u32 prefixlen;
	__u8 addr[16];
};

struct cg_event {
	__u64 cgroup_id;
	__u32 pid;
	__u32 uid;
	__u16 family;
	__u16 port;		/* host byte order */
	__u8 addr[16];		/* v4 in the first 4 bytes */
	char comm[16];
};

#endif
