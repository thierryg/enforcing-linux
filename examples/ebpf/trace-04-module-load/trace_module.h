/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#ifndef TRACE_MODULE_H
#define TRACE_MODULE_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

enum module_ev_kind {
	MOD_EV_ATTEMPT_INIT = 1,	/* init_module(2) entered */
	MOD_EV_ATTEMPT_FINIT = 2,	/* finit_module(2) entered */
	MOD_EV_LOADED = 3,		/* module:module_load fired */
};

struct module_event {
	__u64 ts_ns;
	__u32 pid;
	__u32 uid;
	__u32 kind;
	__u32 taints;		/* module taint flags (MOD_EV_LOADED only) */
	__s32 fd;		/* finit_module fd (MOD_EV_ATTEMPT_FINIT only) */
	__u32 pad;
	char comm[16];
	char name[56];		/* MODULE_NAME_LEN (64 - sizeof(unsigned long)) */
};

#endif
