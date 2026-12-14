/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/* User-space ABI of lab example 09 (lks_ucopy). */
#ifndef _UAPI_LKS_UCOPY_H
#define _UAPI_LKS_UCOPY_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define LKS_UCOPY_MAGIC		0xBE
#define LKS_UCOPY_NAME_MAX	32	/* including the terminating NUL */
#define LKS_UCOPY_PAYLOAD_MAX	4096

struct lks_ucopy_name {
	char name[LKS_UCOPY_NAME_MAX];
};

/* arg: pointer to a NUL-terminated string (not a struct). */
#define LKS_UCOPY_SET_NAME	_IO(LKS_UCOPY_MAGIC, 0x50)
#define LKS_UCOPY_GET_NAME	_IOR(LKS_UCOPY_MAGIC, 0x51, struct lks_ucopy_name)

#endif /* _UAPI_LKS_UCOPY_H */
