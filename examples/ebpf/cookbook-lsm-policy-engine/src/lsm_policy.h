/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * lsm_policy.h - types shared by the BPF LSM policy engine (kernel side,
 * lsm_policy.bpf.c) and its control plane (user side, lsmctl.c).
 *
 * Every structure here is a map key, a map value or a ring-buffer record,
 * so its layout is ABI between the two halves: use fixed-width types only,
 * keep explicit padding, and never reorder fields without rebuilding both.
 *
 * The file is included from BPF C (after vmlinux.h, which already defines
 * __u8..__u64) and from user space (after <linux/types.h>).
 */
#ifndef LSM_POLICY_H
#define LSM_POLICY_H

/* Pin root used by libbpf for LIBBPF_PIN_BY_NAME maps and by lsmctl. */
#define LSMPOL_PIN_ROOT "/sys/fs/bpf/cookbook_lsm"

/* Maximum ports per CIDR rule; 0 ports means "all ports". */
#define LSMPOL_MAX_PORTS 8

/* Identity of a file: the kernel-internal dev_t of the superblock
 * (sb->s_dev, MAJOR << 20 | MINOR) and the inode number.
 * User space must convert stat(2)'s st_dev; see lsmctl.c:kdev_from_st().
 */
struct inode_key {
	__u64 dev;
	__u64 ino;
};

/* Value of the exec_deny and open_deny maps. */
struct file_rule {
	__u64 cgroup_id;	/* 0: rule applies to every cgroup */
};

/* LPM trie keys: prefixlen MUST be the first member (struct bpf_lpm_trie_key
 * layout); the address follows in network byte order.
 */
struct lpm_v4_key {
	__u32 prefixlen;
	__u8 addr[4];
};

struct lpm_v6_key {
	__u32 prefixlen;
	__u8 addr[16];
};

/* Value of the net_deny_v4 / net_deny_v6 tries. */
struct net_rule {
	__u16 ports[LSMPOL_MAX_PORTS];	/* host byte order */
	__u8 nports;			/* 0: deny every port */
	__u8 pad[7];
};

enum lsmpol_mode {
	LSMPOL_MODE_AUDIT = 0,		/* log would-be denials, allow */
	LSMPOL_MODE_ENFORCE = 1,	/* log and deny */
};

enum lsmpol_scope {
	LSMPOL_SCOPE_ALL = 0,		/* connect/kill rules apply to all tasks */
	LSMPOL_SCOPE_CGROUPS = 1,	/* only to tasks in scoped_cgroups */
};

/* Single entry (key 0) of the lsmpol_cfg ARRAY map. (A map named
 * "config" would clash with a typedef of that name in vmlinux.h.)
 */
struct lsmpol_config {
	__u32 mode;	/* enum lsmpol_mode */
	__u32 scope;	/* enum lsmpol_scope */
};

enum lsmpol_hook {
	LSMPOL_HOOK_EXEC = 0,
	LSMPOL_HOOK_OPEN = 1,
	LSMPOL_HOOK_CONNECT = 2,
	LSMPOL_HOOK_KILL = 3,
	LSMPOL_HOOK_MAX = 4,
};

/* Per-CPU counters, index = enum lsmpol_hook. */
struct lsmpol_stats {
	__u64 matched;		/* a rule matched (denied or audited) */
	__u64 denied;		/* -EPERM/-EACCES actually returned */
	__u64 rb_dropped;	/* ring buffer full: event lost */
};

/* Ring-buffer record. */
struct lsmpol_event {
	__u64 ts_ns;		/* bpf_ktime_get_boot_ns() */
	__u64 cgroup_id;
	__u32 pid;		/* thread id */
	__u32 tgid;
	__u32 uid;
	__u32 hook;		/* enum lsmpol_hook */
	__s32 verdict;		/* 0 (audit mode) or -errno returned */
	__u32 pad;
	char comm[16];
	union {
		struct inode_key file;	/* EXEC, OPEN */
		struct {
			__u16 family;	/* AF_INET or AF_INET6 */
			__u16 port;	/* host byte order */
			__u8 addr[16];	/* v4 uses the first 4 bytes */
		} net;			/* CONNECT */
		struct {
			__u32 target_tgid;
			__s32 sig;
		} kill;			/* KILL */
	} u;
};

#endif /* LSM_POLICY_H */
