/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/* User-space ABI of lab example 08 (lks_conc). */
#ifndef _UAPI_LKS_CONC_H
#define _UAPI_LKS_CONC_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define LKS_CONC_MAGIC		0xBE
#define LKS_CONC_MSG_MAX	128

struct lks_conc_stats {
	__u64 reads;
	__u64 writes;
	__u32 refs;		/* refcount of the device object */
	__u32 generation;	/* incremented by every RECONNECT */
	__u32 dead;		/* 1 once the object was disconnected */
	__u32 pad;
};

#define LKS_CONC_STATS		_IOR(LKS_CONC_MAGIC, 0x40, struct lks_conc_stats)
/* Simulated hot-unplug / re-plug; need CAP_SYS_ADMIN at open() time. */
#define LKS_CONC_DISCONNECT	_IO(LKS_CONC_MAGIC, 0x41)
#define LKS_CONC_RECONNECT	_IO(LKS_CONC_MAGIC, 0x42)

#endif /* _UAPI_LKS_CONC_H */
