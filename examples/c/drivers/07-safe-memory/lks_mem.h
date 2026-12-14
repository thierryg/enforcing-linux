/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/* User-space ABI of lab example 07 (lks_mem). */
#ifndef _UAPI_LKS_MEM_H
#define _UAPI_LKS_MEM_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define LKS_MEM_MAGIC		0xBE
#define LKS_MEM_MAX_BLOB	0x100000U	/* 1 MiB */
#define LKS_MEM_MAX_ENTRIES	4096U

/* Blob = count elements of elem_size bytes each, copied from data. */
struct lks_blob_req {
	__u64 data;		/* user pointer */
	__u32 count;
	__u32 elem_size;
};

/* Read len bytes at offset from the blob into buf. */
struct lks_read_req {
	__u64 buf;		/* user pointer */
	__u32 offset;
	__u32 len;
};

struct lks_entry {
	__u64 key;
	__u64 value;
};

struct lks_entries_req {
	__u64 entries;		/* user pointer to nr struct lks_entry */
	__u32 nr;
	__u32 pad;		/* must be zero */
};

struct lks_mem_info {
	__u64 blob_size;
	__u32 nr_entries;
	__u32 pad;
	__u64 entry_sum;	/* sum of all entry values, for verification */
};

#define LKS_MEM_SET_BLOB	_IOW(LKS_MEM_MAGIC, 0x30, struct lks_blob_req)
#define LKS_MEM_READ_AT		_IOW(LKS_MEM_MAGIC, 0x31, struct lks_read_req)
#define LKS_MEM_SET_ENTRIES	_IOW(LKS_MEM_MAGIC, 0x32, struct lks_entries_req)
#define LKS_MEM_INFO		_IOR(LKS_MEM_MAGIC, 0x33, struct lks_mem_info)

#endif /* _UAPI_LKS_MEM_H */
