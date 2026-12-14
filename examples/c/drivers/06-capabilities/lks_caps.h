/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/* User-space ABI of lab example 06 (lks_caps). */
#ifndef _UAPI_LKS_CAPS_H
#define _UAPI_LKS_CAPS_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define LKS_CAPS_MAGIC	0xBE

/* Result of three CAP_SYS_ADMIN checks evaluated by the driver. */
struct lks_caps_report {
	__u32 capable;		/* capable(): current task, init_user_ns */
	__u32 ns_capable_cur;	/* ns_capable(current_user_ns(), ...) */
	__u32 file_ns_capable;	/* file_ns_capable(file, init_user_ns, ...) */
	__u32 in_init_userns;	/* current_user_ns() == &init_user_ns */
	__u32 opener_euid;	/* file->f_cred->euid in init_user_ns */
	__u32 caller_euid;	/* current_euid() in init_user_ns */
};

#define LKS_CAPS_REPORT	_IOR(LKS_CAPS_MAGIC, 0x20, struct lks_caps_report)
/* Privileged operation, authorized against the opener's credentials. */
#define LKS_CAPS_PRIV_OP	_IO(LKS_CAPS_MAGIC, 0x21)
/* Same operation, (wrongly) authorized against the caller: for contrast. */
#define LKS_CAPS_PRIV_OP_CURRENT _IO(LKS_CAPS_MAGIC, 0x22)

#endif /* _UAPI_LKS_CAPS_H */
