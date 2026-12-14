/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Event layout shared by execsnoop.bpf.c (kernel) and execsnoop.c (user). */
#ifndef LAB12_EXECSNOOP_H
#define LAB12_EXECSNOOP_H

#define TASK_COMM_LEN	16
#define FILENAME_LEN	256
#define AUID_UNSET	4294967295U	/* (uid_t)-1: no login session */

struct exec_event {
	unsigned long long ts_ns;	/* bpf_ktime_get_boot_ns() */
	unsigned int pid;		/* tgid of the new image */
	unsigned int ppid;		/* tgid of the real parent */
	unsigned int uid;
	unsigned int auid;		/* audit login uid, AUID_UNSET if none */
	char comm[TASK_COMM_LEN];	/* comm after exec */
	char filename[FILENAME_LEN];	/* path passed to execve() */
};

#endif /* LAB12_EXECSNOOP_H */
