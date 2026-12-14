// SPDX-License-Identifier: GPL-2.0
/*
 * lks_secure - a hardened variant of the minimal character device.
 *
 * Security properties demonstrated:
 *  - misc device with an explicit, restrictive devtmpfs mode (0600);
 *  - a fixed-size, zero-initialized kernel buffer: reads never return
 *    bytes that were not written (no uninitialized-memory disclosure);
 *  - every user copy goes through simple_{read_from,write_to}_buffer(),
 *    which bound *ppos and count against the buffer size;
 *  - writes past the end fail with -ENOSPC instead of returning 0 (a 0
 *    return makes naive user-space write loops spin forever);
 *  - a mutex serializes all access to the buffer and its length; the lock
 *    is taken with mutex_lock_interruptible() so a blocked task can be
 *    killed;
 *  - the buffer is wiped with kfree_sensitive() on unload;
 *  - .owner = THIS_MODULE pins the module while a file is open.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/fs.h>
#include <linux/init.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>

#define LKS_NAME	"lks_secure"
#define LKS_BUF_SIZE	4096

struct lks_state {
	struct mutex lock;	/* protects data and len */
	char *data;		/* LKS_BUF_SIZE bytes, zeroed at allocation */
	size_t len;		/* high-water mark of valid bytes */
};

static struct lks_state lks;

static ssize_t lks_read(struct file *file, char __user *buf, size_t count,
			loff_t *ppos)
{
	ssize_t ret;

	if (mutex_lock_interruptible(&lks.lock))
		return -ERESTARTSYS;
	/* Only the bytes actually written (lks.len) are readable. */
	ret = simple_read_from_buffer(buf, count, ppos, lks.data, lks.len);
	mutex_unlock(&lks.lock);
	return ret;
}

static ssize_t lks_write(struct file *file, const char __user *buf,
			 size_t count, loff_t *ppos)
{
	ssize_t ret;

	if (!count)
		return 0;
	if (*ppos < 0)
		return -EINVAL;
	if (*ppos >= LKS_BUF_SIZE)
		return -ENOSPC;

	if (mutex_lock_interruptible(&lks.lock))
		return -ERESTARTSYS;
	ret = simple_write_to_buffer(lks.data, LKS_BUF_SIZE, ppos, buf, count);
	if (ret > 0 && *ppos > lks.len)
		lks.len = *ppos;
	mutex_unlock(&lks.lock);
	return ret;
}

static loff_t lks_llseek(struct file *file, loff_t off, int whence)
{
	/* Seeks are clamped to [0, LKS_BUF_SIZE]. */
	return fixed_size_llseek(file, off, whence, LKS_BUF_SIZE);
}

static const struct file_operations lks_fops = {
	.owner = THIS_MODULE,
	.read = lks_read,
	.write = lks_write,
	.llseek = lks_llseek,
	/* No .unlocked_ioctl: ioctl(2) on this file returns -ENOTTY. */
};

static struct miscdevice lks_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = LKS_NAME,
	.fops = &lks_fops,
	.mode = 0600,	/* devtmpfs mode; a udev rule may still override it */
};

static int __init lks_init(void)
{
	int ret;

	mutex_init(&lks.lock);
	lks.data = kzalloc(LKS_BUF_SIZE, GFP_KERNEL);
	if (!lks.data)
		return -ENOMEM;

	ret = misc_register(&lks_misc);
	if (ret) {
		kfree(lks.data);
		return ret;
	}
	pr_info("registered /dev/%s (minor %d)\n", LKS_NAME, lks_misc.minor);
	return 0;
}

static void __exit lks_exit(void)
{
	misc_deregister(&lks_misc);
	/* No file can be open here: .owner pinned the module until release. */
	kfree_sensitive(lks.data);
	mutex_destroy(&lks.lock);
	pr_info("unregistered\n");
}

module_init(lks_init);
module_exit(lks_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Linux Kernel Security & System Hardening authors");
MODULE_DESCRIPTION("Hardened character device (lab example 02)");
