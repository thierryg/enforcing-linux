/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#ifndef TRACE_EXEC_H
#define TRACE_EXEC_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#define TASK_COMM_LEN_ 16
#define EXEC_PATH_LEN 256

struct exec_event {
	__u64 ts_ns;
	__u64 cgroup_id;
	__u32 pid;		/* tgid of the new image */
	__u32 ppid;
	__u32 uid;
	__u32 euid;
	__u32 loginuid;		/* audit login uid (auid), (u32)-1 if unset */
	__u32 old_pid;		/* differs from pid if a non-leader thread exec'd */
	char comm[TASK_COMM_LEN_];	/* comm AFTER exec (basename of image) */
	char filename[EXEC_PATH_LEN];
};

#endif
