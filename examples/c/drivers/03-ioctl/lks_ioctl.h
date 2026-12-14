/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * User-space ABI of lab example 03 (shared by the module and the test).
 *
 * ABI rules applied here:
 *  - fixed-width __u32/__u64 types only, no pointers, no long, no enums;
 *  - no implicit padding: every struct is a multiple of 8 bytes and
 *    padding is explicit and must be zero;
 *  - user pointers are carried in __u64 fields, so the layout is identical
 *    for 32-bit and 64-bit callers and compat_ptr_ioctl() is sufficient;
 *  - the magic 0xBE is not registered in
 *    Documentation/userspace-api/ioctl/ioctl-number.rst (checked at v6.18);
 *    it is acceptable for an out-of-tree lab module only.
 */
#ifndef _UAPI_LKS_IOCTL_H
#define _UAPI_LKS_IOCTL_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define LKS_IOC_MAGIC		0xBE
#define LKS_ABI_VERSION		1

/* BIT() is kernel-internal (linux/bits.h) and not usable in a UAPI header. */
#define LKS_CFG_F_ENABLE	(1U << 0)
#define LKS_CFG_F_VERBOSE	(1U << 1)
#define LKS_CFG_F_ALL		(LKS_CFG_F_ENABLE | LKS_CFG_F_VERBOSE)
#define LKS_THRESHOLD_MAX	1000U

struct lks_info {
	__u32 abi_version;
	__u32 flags;		/* current configuration flags */
	__u64 nr_ioctls;	/* successful ioctl calls since load */
};

struct lks_cfg {
	__u32 flags;		/* LKS_CFG_F_* only */
	__u32 threshold;	/* 0 .. LKS_THRESHOLD_MAX */
	__u64 reserved;		/* must be zero */
};

struct lks_xfer {
	__u64 buf;		/* user pointer to a buffer */
	__u32 len;		/* in: buffer size; out: bytes copied */
	__u32 pad;		/* must be zero */
};

#define LKS_IOC_RESET		_IO(LKS_IOC_MAGIC, 0)
#define LKS_IOC_GET_INFO	_IOR(LKS_IOC_MAGIC, 1, struct lks_info)
#define LKS_IOC_SET_CFG		_IOW(LKS_IOC_MAGIC, 2, struct lks_cfg)
#define LKS_IOC_GET_CFG		_IOR(LKS_IOC_MAGIC, 3, struct lks_cfg)
#define LKS_IOC_READ_BUF	_IOWR(LKS_IOC_MAGIC, 4, struct lks_xfer)
/*
 * Extensible variant: the size encoded in the command may be smaller or
 * larger than struct lks_cfg; the kernel uses copy_struct_from_user().
 */
#define LKS_IOC_NR_SET_CFG_EXT	5
#define LKS_IOC_SET_CFG_EXT(sz)	_IOC(_IOC_WRITE, LKS_IOC_MAGIC, \
				     LKS_IOC_NR_SET_CFG_EXT, (sz))

#endif /* _UAPI_LKS_IOCTL_H */
