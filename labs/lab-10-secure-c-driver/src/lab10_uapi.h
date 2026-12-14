/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * User-space ABI of the lab 10 misc character driver.
 *
 * Shared by the kernel module (lab10_drv.c) and the test (test_lab10.c).
 * ABI rules:
 *  - fixed-width __u32/__u64 only: identical layout for 32-bit and 64-bit
 *    callers, so compat_ptr_ioctl() is a correct compat handler;
 *  - no implicit padding (every struct is a multiple of 8 bytes);
 *  - reserved fields must be zero, so they can be given a meaning later
 *    without breaking old binaries;
 *  - the magic 'L' + 0xA0.. range is NOT registered in
 *    Documentation/userspace-api/ioctl/ioctl-number.rst: acceptable for an
 *    out-of-tree lab module only.
 */
#ifndef _UAPI_LAB10_H
#define _UAPI_LAB10_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define LAB10_DEVNAME		"lks_lab10"
#define LAB10_ABI_VERSION	1U
#define LAB10_BUF_SIZE		4096U

/* Configuration flags (struct lab10_cfg.flags). */
/* BIT() is kernel-internal (linux/bits.h): not usable in a UAPI header. */
#define LAB10_F_READONLY	(1U << 0)	/* write() returns -EPERM */
#define LAB10_F_ALL		(LAB10_F_READONLY)

struct lab10_info {
	__u32 abi_version;	/* LAB10_ABI_VERSION */
	__u32 buf_size;		/* LAB10_BUF_SIZE */
	__u32 data_len;		/* bytes currently stored */
	__u32 max_len;		/* current write limit */
	__u32 flags;		/* LAB10_F_* */
	__u32 open_count;	/* open file descriptions right now */
};

struct lab10_cfg {
	__u32 flags;		/* LAB10_F_* only, other bits -> -EINVAL */
	__u32 max_len;		/* 1 .. LAB10_BUF_SIZE */
	__u64 reserved;		/* must be zero */
};

#define LAB10_IOC_MAGIC		'L'
/* _IOR: the kernel writes sizeof(struct lab10_info) bytes to user space. */
#define LAB10_IOC_GET_INFO	_IOR(LAB10_IOC_MAGIC, 0xA0, struct lab10_info)
/* _IOW: the kernel reads sizeof(struct lab10_cfg) bytes from user space. */
#define LAB10_IOC_SET_CFG	_IOW(LAB10_IOC_MAGIC, 0xA1, struct lab10_cfg)
/* _IO: no argument; wipes the buffer. */
#define LAB10_IOC_CLEAR		_IO(LAB10_IOC_MAGIC, 0xA2)

#endif /* _UAPI_LAB10_H */
