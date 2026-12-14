// SPDX-License-Identifier: GPL-2.0
/*
 * lks_mem - size arithmetic and allocation without overflows.
 *
 * Security properties demonstrated:
 *  - every user-controlled size product/sum goes through
 *    check_mul_overflow()/check_add_overflow() or the saturating
 *    array_size()/struct_size() helpers (include/linux/overflow.h);
 *    a saturated SIZE_MAX makes the allocation fail instead of returning
 *    an undersized buffer;
 *  - explicit upper bounds (LKS_MEM_MAX_*) cap memory a caller can pin;
 *  - GFP_KERNEL_ACCOUNT charges user-triggered allocations to the
 *    caller's memory cgroup;
 *  - kvmalloc()/kvzalloc() fall back to vmalloc for large sizes and
 *    must be freed with kvfree();
 *  - zeroed allocations (kvzalloc/__GFP_ZERO) so no stale heap data can
 *    be read back;
 *  - a flexible array annotated with __counted_by() (active only when
 *    CONFIG_CC_HAS_COUNTED_BY, i.e. GCC >= 15 or a recent Clang; a no-op
 *    otherwise, as on the GCC 12 lab build): the counter is set before
 *    the array is touched so FORTIFY_SOURCE/UBSAN bounds checks see it;
 *  - new objects are fully built before being published under the mutex,
 *    and the old object is freed after unlock.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/fs.h>
#include <linux/init.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "lks_mem.h"

#define LKS_NAME "lks_mem"

struct lks_table {
	u32 nr;
	struct lks_entry entries[] __counted_by(nr);
};

static DEFINE_MUTEX(lks_lock);	/* protects lks_blob, lks_blob_size, lks_tbl */
static u8 *lks_blob;
static size_t lks_blob_size;
static struct lks_table *lks_tbl;

static long lks_set_blob(void __user *uarg)
{
	struct lks_blob_req req;
	size_t bytes;
	u8 *blob, *old;

	if (copy_from_user(&req, uarg, sizeof(req)))
		return -EFAULT;

	/* 32 x 32 bits cannot overflow size_t on 64-bit, but can on 32-bit. */
	if (check_mul_overflow((size_t)req.count, (size_t)req.elem_size,
			       &bytes))
		return -EOVERFLOW;
	if (!bytes || bytes > LKS_MEM_MAX_BLOB)
		return -EINVAL;

	/* Equivalent: kvmalloc_array(req.count, req.elem_size, ...). */
	blob = kvzalloc(bytes, GFP_KERNEL_ACCOUNT);
	if (!blob)
		return -ENOMEM;
	if (copy_from_user(blob, u64_to_user_ptr(req.data), bytes)) {
		kvfree(blob);
		return -EFAULT;
	}

	mutex_lock(&lks_lock);
	old = lks_blob;
	lks_blob = blob;
	lks_blob_size = bytes;
	mutex_unlock(&lks_lock);
	kvfree(old);
	return 0;
}

static long lks_read_at(void __user *uarg)
{
	struct lks_read_req req;
	u32 end;
	long ret = 0;

	if (copy_from_user(&req, uarg, sizeof(req)))
		return -EFAULT;
	/* offset + len can wrap a u32: check before comparing with size. */
	if (check_add_overflow(req.offset, req.len, &end))
		return -EOVERFLOW;

	mutex_lock(&lks_lock);
	if (!lks_blob)
		ret = -ENODATA;
	else if (end > lks_blob_size)
		ret = -EINVAL;
	else if (copy_to_user(u64_to_user_ptr(req.buf),
			      lks_blob + req.offset, req.len))
		ret = -EFAULT;
	mutex_unlock(&lks_lock);
	return ret;
}

static long lks_set_entries(void __user *uarg)
{
	struct lks_entries_req req;
	struct lks_table *tbl, *old;

	if (copy_from_user(&req, uarg, sizeof(req)))
		return -EFAULT;
	if (req.pad || !req.nr || req.nr > LKS_MEM_MAX_ENTRIES)
		return -EINVAL;

	/* struct_size() saturates at SIZE_MAX on overflow. */
	tbl = kvzalloc(struct_size(tbl, entries, req.nr), GFP_KERNEL_ACCOUNT);
	if (!tbl)
		return -ENOMEM;
	tbl->nr = req.nr;	/* set the __counted_by() counter first */
	if (copy_from_user(tbl->entries, u64_to_user_ptr(req.entries),
			   array_size(req.nr, sizeof(tbl->entries[0])))) {
		kvfree(tbl);
		return -EFAULT;
	}

	mutex_lock(&lks_lock);
	old = lks_tbl;
	lks_tbl = tbl;
	mutex_unlock(&lks_lock);
	kvfree(old);
	return 0;
}

static long lks_info(void __user *uarg)
{
	struct lks_mem_info info;
	u32 i;

	memset(&info, 0, sizeof(info));
	mutex_lock(&lks_lock);
	info.blob_size = lks_blob_size;
	if (lks_tbl) {
		info.nr_entries = lks_tbl->nr;
		for (i = 0; i < lks_tbl->nr; i++)
			info.entry_sum += lks_tbl->entries[i].value;
	}
	mutex_unlock(&lks_lock);
	return copy_to_user(uarg, &info, sizeof(info)) ? -EFAULT : 0;
}

static long lks_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	switch (cmd) {
	case LKS_MEM_SET_BLOB:
		return lks_set_blob(uarg);
	case LKS_MEM_READ_AT:
		return lks_read_at(uarg);
	case LKS_MEM_SET_ENTRIES:
		return lks_set_entries(uarg);
	case LKS_MEM_INFO:
		return lks_info(uarg);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations lks_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = lks_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
	.llseek = noop_llseek,
};

static struct miscdevice lks_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = LKS_NAME,
	.fops = &lks_fops,
	.mode = 0600,
};

static int __init lks_init(void)
{
	BUILD_BUG_ON(sizeof(struct lks_blob_req) != 16);
	BUILD_BUG_ON(sizeof(struct lks_read_req) != 16);
	BUILD_BUG_ON(sizeof(struct lks_entries_req) != 16);
	BUILD_BUG_ON(sizeof(struct lks_mem_info) != 24);
	return misc_register(&lks_misc);
}

static void __exit lks_exit(void)
{
	misc_deregister(&lks_misc);
	kvfree(lks_blob);
	kvfree(lks_tbl);
}

module_init(lks_init);
module_exit(lks_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Linux Kernel Security & System Hardening authors");
MODULE_DESCRIPTION("Overflow-safe allocation (lab example 07)");
