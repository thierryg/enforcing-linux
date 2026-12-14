/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#ifndef TRACE_OPEN_H
#define TRACE_OPEN_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#define OPEN_PATH_LEN   256
#define OPEN_PREFIX_LEN 64

struct open_event {
	__u64 ts_ns;
	__u32 pid;
	__u32 uid;
	__s32 ret;		/* 0 = allowed by all LSMs, <0 = denied (-EACCES...) */
	__u32 f_flags;		/* O_* flags of the struct file */
	char comm[16];
	char path[OPEN_PATH_LEN];
};

#endif
