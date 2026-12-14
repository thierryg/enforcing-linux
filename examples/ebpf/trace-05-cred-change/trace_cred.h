/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#ifndef TRACE_CRED_H
#define TRACE_CRED_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#define CRED_F_UID_CHANGE   0x1
#define CRED_F_EUID_CHANGE  0x2
#define CRED_F_TO_ROOT      0x4	/* euid became 0 from non-zero */
#define CRED_F_CAP_GAIN     0x8	/* effective set gained bits */
#define CRED_F_GID_CHANGE   0x10

struct cred_event {
	__u64 ts_ns;
	__u64 old_cap_eff;
	__u64 new_cap_eff;
	__u32 pid;
	__u32 ppid;
	__u32 old_uid, new_uid;
	__u32 old_euid, new_euid;
	__u32 old_gid, new_gid;
	__u32 flags;
	__u32 pad;
	char comm[16];
};

#endif
