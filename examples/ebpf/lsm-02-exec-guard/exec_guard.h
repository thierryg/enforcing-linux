/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
#ifndef EXEC_GUARD_H
#define EXEC_GUARD_H

#define EG_MAX_FS 16

enum eg_hook {
	EG_HOOK_BPRM_CHECK = 1,	/* execve()/execveat() of the file   */
	EG_HOOK_MMAP_FILE = 2,	/* mmap(PROT_EXEC) of the file       */
	EG_HOOK_MPROTECT = 3,	/* mprotect(+PROT_EXEC) of the file  */
};

struct eg_event {
	__u64 cgroup_id;
	__u64 ino;
	__u32 pid;
	__u32 uid;
	__u32 s_magic;
	__u32 hook;
	__u8 enforced;		/* 0 = audit-only mode */
	char comm[16];
	char filename[128];	/* bprm->filename for EG_HOOK_BPRM_CHECK */
};

#endif
