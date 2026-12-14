/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * fw_shared.h — types shared between BPF programs and their user-space
 * control planes. Must compile both against vmlinux.h (BPF side) and against
 * the UAPI <linux/types.h> (user side).
 */
#ifndef FW_SHARED_H
#define FW_SHARED_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

/* Key layout required by BPF_MAP_TYPE_LPM_TRIE: a __u32 prefix length
 * followed by the data in network byte order (kernel/bpf/lpm_trie.c). */
struct lpm_v4_key {
	__u32 prefixlen;
	__u32 addr;		/* network byte order */
};

struct lpm_v6_key {
	__u32 prefixlen;
	__u8  addr[16];		/* network byte order */
};

/* Generic drop/pass event emitted through a ring buffer or perf buffer. */
struct fw_event {
	__u64 ts_ns;		/* bpf_ktime_get_ns() */
	__u32 ifindex;
	__u16 l3_proto;		/* ETH_P_IP / ETH_P_IPV6, host order */
	__u8  l4_proto;		/* IPPROTO_* */
	__u8  reason;		/* example-specific reason code */
	__u8  saddr[16];	/* IPv4 uses the first 4 bytes */
	__u8  daddr[16];
	__u16 sport;		/* host order */
	__u16 dport;		/* host order */
	__u32 verdict;		/* XDP_* / TC_ACT_* / 0-1 for cgroup */
};

#endif /* FW_SHARED_H */
