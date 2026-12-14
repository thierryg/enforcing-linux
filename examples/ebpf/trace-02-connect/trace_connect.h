/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#ifndef TRACE_CONNECT_H
#define TRACE_CONNECT_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

struct connect_event {
	__u64 ts_ns;
	__u64 cgroup_id;
	__u32 pid;
	__u32 uid;
	__u16 family;		/* AF_INET / AF_INET6 */
	__u16 dport;		/* host order */
	__u16 sport;		/* host order (0 if not yet bound) */
	__u16 pad;
	__u8  saddr[16];
	__u8  daddr[16];
	char  comm[16];
};

#endif
