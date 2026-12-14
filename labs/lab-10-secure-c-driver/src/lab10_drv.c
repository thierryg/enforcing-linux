// SPDX-License-Identifier: GPL-2.0
/*
 * A small, deliberately defensive misc character driver.
 *
 * Lab 10 of "Linux Kernel Security & System Hardening".  [LAB ONLY]
 *
 * Security properties demonstrated:
 *  1. Device node created by devtmpfs with mode 0600 (struct miscdevice
 *     .mode), so only root can open it before any code of ours runs.
 *  2. State-changing ioctls require CAP_SYS_ADMIN in the initial user
 *     namespace, checked against the credentials of the *opener*
 *     (file_ns_capable(), f_cred) rather than the caller (current), which
 *     prevents a confused-deputy through a passed file descriptor.
 *  3. Every user copy is bounded by a length validated first; copies are
 *     done into private kernel buffers OUTSIDE the mutex, so a page fault
 *     stalled by userfaultfd or FUSE cannot hold the device lock.
 *  4. ioctl numbers encode direction and size (_IOR/_IOW); unknown commands
 *     return -ENOTTY, unknown flag bits and non-zero reserved fields -EINVAL.
 *  5. Module lifetime is pinned while a file is open (fops.owner); the
 *     per-open state is allocated in open() and freed in release().
 *  6. Kernel memory copied to user space is fully initialized (no padding,
 *     zero-initialized structs), and freed buffers are wiped.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>

#include "lab10_uapi.h"

/* Device-global state; lifetime == module lifetime. */
struct lab10_dev {
	struct mutex lock;		/* protects data, data_len, max_len, flags */
	u8 data[LAB10_BUF_SIZE];
	u32 data_len;
	u32 max_len;
	u32 flags;
	atomic_t open_count;
};

/* Per-open state, owned by one struct file. */
struct lab10_file {
	u64 nr_reads;
	u64 nr_writes;
};

static struct lab10_dev lab10;

static bool lab10_admin(const struct file *filp)
{
	/*
	 * Why CAP_SYS_ADMIN and not a narrower capability: no capability in
	 * capabilities(7) describes "reconfigure an arbitrary character
	 * device"; borrowing CAP_NET_ADMIN or CAP_SYS_RAWIO would grant
	 * unrelated powers to whoever needs this one.  The node is already
	 * 0600 root:root, so the capability check is defence in depth: it
	 * still denies a root process whose bounding set lacks CAP_SYS_ADMIN
	 * (systemd CapabilityBoundingSet=, setpriv, container runtimes).
	 * &init_user_ns: capabilities inside a user namespace must not count,
	 * this is global device state.
	 */
	if (file_ns_capable(filp, &init_user_ns, CAP_SYS_ADMIN))
		return true;
	pr_notice_ratelimited("denied privileged ioctl (pid %d, comm %s)\n",
			      task_pid_nr(current), current->comm);
	return false;
}

static int lab10_open(struct inode *inode, struct file *filp)
{
	struct lab10_file *lf;

	lf = kzalloc(sizeof(*lf), GFP_KERNEL);
	if (!lf)
		return -ENOMEM;
	filp->private_data = lf;	/* misc_open() set it to &lab10_misc */
	atomic_inc(&lab10.open_count);
	return 0;
}

static int lab10_release(struct inode *inode, struct file *filp)
{
	kfree(filp->private_data);
	atomic_dec(&lab10.open_count);
	return 0;
}

static ssize_t lab10_read(struct file *filp, char __user *ubuf, size_t count,
			  loff_t *ppos)
{
	struct lab10_file *lf = filp->private_data;
	size_t len;
	ssize_t ret;
	u8 *tmp;

	if (count == 0)
		return 0;
	tmp = kmalloc(LAB10_BUF_SIZE, GFP_KERNEL);
	if (!tmp)
		return -ENOMEM;

	ret = mutex_lock_interruptible(&lab10.lock);
	if (ret) {
		kfree(tmp);
		return ret;
	}
	len = lab10.data_len;		/* <= LAB10_BUF_SIZE by construction */
	memcpy(tmp, lab10.data, len);
	mutex_unlock(&lab10.lock);

	/*
	 * simple_read_from_buffer() clamps *ppos and count to len and calls
	 * copy_to_user() for at most len - *ppos bytes; it returns 0 at EOF,
	 * so `cat` terminates.
	 */
	ret = simple_read_from_buffer(ubuf, count, ppos, tmp, len);
	kfree_sensitive(tmp);		/* wipe before freeing */
	if (ret > 0)
		lf->nr_reads++;
	return ret;
}

static ssize_t lab10_write(struct file *filp, const char __user *ubuf,
			   size_t count, loff_t *ppos)
{
	struct lab10_file *lf = filp->private_data;
	ssize_t ret;
	u32 limit;
	u8 *tmp;

	if (count == 0)
		return 0;
	/* Cheap upper bound before allocating anything. */
	if (count > LAB10_BUF_SIZE)
		return -EFBIG;

	/* memdup_user(): bounded kmalloc + copy_from_user, outside the lock. */
	tmp = memdup_user(ubuf, count);
	if (IS_ERR(tmp))
		return PTR_ERR(tmp);

	ret = mutex_lock_interruptible(&lab10.lock);
	if (ret)
		goto out_free;
	limit = lab10.max_len;
	if (lab10.flags & LAB10_F_READONLY) {
		ret = -EPERM;
	} else if (count > limit) {
		ret = -EFBIG;
	} else {
		memcpy(lab10.data, tmp, count);
		/* Do not leave stale bytes of a longer previous message. */
		memset(lab10.data + count, 0, LAB10_BUF_SIZE - count);
		lab10.data_len = count;
		ret = count;
	}
	mutex_unlock(&lab10.lock);
	if (ret > 0)
		lf->nr_writes++;
out_free:
	kfree_sensitive(tmp);
	return ret;
}

static long lab10_ioctl_get_info(void __user *uarg)
{
	struct lab10_info info = { };	/* no padding, fully initialized */
	int ret;

	ret = mutex_lock_interruptible(&lab10.lock);
	if (ret)
		return ret;
	info.abi_version = LAB10_ABI_VERSION;
	info.buf_size = LAB10_BUF_SIZE;
	info.data_len = lab10.data_len;
	info.max_len = lab10.max_len;
	info.flags = lab10.flags;
	mutex_unlock(&lab10.lock);
	info.open_count = atomic_read(&lab10.open_count);

	if (copy_to_user(uarg, &info, sizeof(info)))
		return -EFAULT;
	return 0;
}

static long lab10_ioctl_set_cfg(struct file *filp, void __user *uarg)
{
	struct lab10_cfg cfg;
	int ret;

	if (!lab10_admin(filp))
		return -EPERM;
	/* Copy once, then validate the kernel copy only (no double fetch). */
	if (copy_from_user(&cfg, uarg, sizeof(cfg)))
		return -EFAULT;
	if (cfg.flags & ~LAB10_F_ALL)
		return -EINVAL;
	if (cfg.reserved)
		return -EINVAL;
	if (cfg.max_len == 0 || cfg.max_len > LAB10_BUF_SIZE)
		return -EINVAL;

	ret = mutex_lock_interruptible(&lab10.lock);
	if (ret)
		return ret;
	lab10.flags = cfg.flags;
	lab10.max_len = cfg.max_len;
	mutex_unlock(&lab10.lock);
	return 0;
}

static long lab10_ioctl_clear(struct file *filp)
{
	int ret;

	if (!lab10_admin(filp))
		return -EPERM;
	ret = mutex_lock_interruptible(&lab10.lock);
	if (ret)
		return ret;
	memzero_explicit(lab10.data, sizeof(lab10.data));
	lab10.data_len = 0;
	mutex_unlock(&lab10.lock);
	return 0;
}

static long lab10_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	/*
	 * Matching the full command word checks type, number, direction AND
	 * _IOC_SIZE at once: a caller built against a different struct size
	 * gets -ENOTTY instead of a short or long copy.
	 */
	switch (cmd) {
	case LAB10_IOC_GET_INFO:
		return lab10_ioctl_get_info(uarg);
	case LAB10_IOC_SET_CFG:
		return lab10_ioctl_set_cfg(filp, uarg);
	case LAB10_IOC_CLEAR:
		return lab10_ioctl_clear(filp);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations lab10_fops = {
	.owner		= THIS_MODULE,	/* pins the module while a file is open */
	.open		= lab10_open,
	.release	= lab10_release,
	.read		= lab10_read,
	.write		= lab10_write,
	.unlocked_ioctl	= lab10_ioctl,
	.compat_ioctl	= compat_ptr_ioctl,	/* layout is 32/64-bit neutral */
	.llseek		= default_llseek,	/* lets the test rewind with lseek() */
};

static struct miscdevice lab10_misc = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= LAB10_DEVNAME,
	.fops	= &lab10_fops,
	.mode	= 0600,			/* devtmpfs node: crw------- root root */
};

static int __init lab10_init(void)
{
	int ret;

	mutex_init(&lab10.lock);
	lab10.max_len = LAB10_BUF_SIZE;
	atomic_set(&lab10.open_count, 0);

	ret = misc_register(&lab10_misc);
	if (ret) {
		pr_err("misc_register failed: %d\n", ret);
		return ret;
	}
	pr_info("registered /dev/%s (minor %d)\n", LAB10_DEVNAME, lab10_misc.minor);
	return 0;
}

static void __exit lab10_exit(void)
{
	/* No file can be open here: fops.owner holds a module reference. */
	misc_deregister(&lab10_misc);
	memzero_explicit(lab10.data, sizeof(lab10.data));
	mutex_destroy(&lab10.lock);
	pr_info("unregistered\n");
}

module_init(lab10_init);
module_exit(lab10_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Linux Kernel Security & System Hardening - lab 10");
MODULE_DESCRIPTION("Defensive misc character driver (lab only)");
