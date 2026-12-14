/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#ifndef CONNECT_ALLOWLIST_H
#define CONNECT_ALLOWLIST_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

/* Allowlist key. port == 0 means "any port" for that address. */
struct dest_key {
	__u8  family;		/* 4 or 6 */
	__u8  proto;		/* IPPROTO_TCP / IPPROTO_UDP, 0 = any */
	__u16 port;		/* network order, 0 = any */
	__u32 addr[4];		/* IPv4 in addr[0], network order */
};

struct deny_event {
	__u64 ts_ns;
	__u32 pid;
	__u8  family;
	__u8  proto;
	__u16 port;		/* network order */
	__u32 addr[4];
	__u8  hook;		/* 0 connect, 1 sendmsg */
	char  comm[16];
};

#endif
