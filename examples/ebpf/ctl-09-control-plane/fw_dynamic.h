/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#ifndef FW_DYNAMIC_H
#define FW_DYNAMIC_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

enum fw_action {
	FW_ACT_NONE = 0,
	FW_ACT_ALLOW = 1,
	FW_ACT_DROP = 2,
};

/* Runtime configuration: ONE element of a BPF_MAP_TYPE_ARRAY, updated by
 * the control plane at runtime (unlike .rodata, which is frozen at load). */
struct fw_config {
	__u32 default_action;	/* applied to NEW inbound TCP/UDP without rule */
	__u32 log_drops;	/* 0/1 */
};

/* Value of the source blocklist LPM tries. */
struct fw_block {
	__u64 expires_ns;	/* CLOCK_MONOTONIC deadline, 0 = permanent */
	__u64 hits;
};

struct fw_port_key {
	__u8  proto;		/* IPPROTO_TCP / IPPROTO_UDP */
	__u8  pad;
	__u16 port;		/* host order */
};

struct fw_port_rule {
	__u32 action;		/* enum fw_action */
	__u32 pad;
	__u64 hits;
};

enum fw_reason {
	FWR_SRC_BLOCKED = 1,
	FWR_PORT_RULE = 2,
	FWR_DEFAULT = 3,
	FWR_MALFORMED = 4,
};

enum fw_stat {
	FWS_PASS = 0,
	FWS_DROP_SRC,
	FWS_DROP_RULE,
	FWS_DROP_DEFAULT,
	FWS_DROP_MALFORMED,
	FWS_EXPIRED_BLOCK,
	FWS_MAX,
};

#endif
