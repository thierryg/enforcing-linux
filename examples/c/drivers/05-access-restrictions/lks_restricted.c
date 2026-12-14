// SPDX-License-Identifier: GPL-2.0
/*
 * lks_restricted - layered access control on a device node.
 *
 * Layers, from outside in:
 *  1. devtmpfs creates /dev/lks/restricted with mode 0660 root:root
 *     (miscdevice.mode and .nodename);
 *  2. the udev rule 99-lks-restricted.rules sets the group (and may
 *     re-assert the mode) when the device appears;
 *  3. the VFS performs the DAC check and the LSM file_open hook;
 *  4. lks_open() then enforces driver policy that DAC cannot express:
 *       - openers must live in the initial user namespace;
 *       - if allowed_gid is set, the opener must be a member of it
 *         (in_group_p() checks fsgid and supplementary groups);
 *       - write access requires the write_enable module parameter;
 *       - the device is single-open (-EBUSY for concurrent opens);
 *  5. the file is a stream (stream_open()): no shared file position.
 *
 * Module parameters are 0444 in /sys/module/lks_restricted/parameters:
 * they can only be set at load time, never changed at runtime.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/bitops.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>

#define LKS_NAME "lks_restricted"

static int allowed_gid = -1;
module_param(allowed_gid, int, 0444);
MODULE_PARM_DESC(allowed_gid,
		 "GID (initial user namespace) required to open; -1 = no check");

static bool write_enable;
module_param(write_enable, bool, 0444);
MODULE_PARM_DESC(write_enable, "Allow O_WRONLY/O_RDWR opens (default: no)");

static kgid_t lks_kgid;
static unsigned long lks_busy;	/* bit 0: device is open */

static int lks_open(struct inode *inode, struct file *file)
{
	/* Policy checks first: a rejected open must not consume the slot. */
	if (current_user_ns() != &init_user_ns)
		return -EPERM;

	if (gid_valid(lks_kgid) && !in_group_p(lks_kgid))
		return -EACCES;

	if ((file->f_mode & FMODE_WRITE) && !write_enable)
		return -EROFS;

	if (test_and_set_bit(0, &lks_busy))
		return -EBUSY;

	return stream_open(inode, file);
}

static int lks_release(struct inode *inode, struct file *file)
{
	clear_bit(0, &lks_busy);
	return 0;
}

static ssize_t lks_read(struct file *file, char __user *buf, size_t count,
			loff_t *ppos)
{
	char msg[64];
	loff_t pos = 0;
	int len;

	/* Report the opener's credentials, as recorded at open() time. */
	len = scnprintf(msg, sizeof(msg), "opened by uid %u gid %u\n",
			from_kuid(&init_user_ns, file->f_cred->uid),
			from_kgid(&init_user_ns, file->f_cred->gid));
	/* Stream file: each read returns the whole message. */
	return simple_read_from_buffer(buf, count, &pos, msg, len);
}

static ssize_t lks_write(struct file *file, const char __user *buf,
			 size_t count, loff_t *ppos)
{
	return count;	/* discarded; reaching here proves write access */
}

static const struct file_operations lks_fops = {
	.owner = THIS_MODULE,
	.open = lks_open,
	.release = lks_release,
	.read = lks_read,
	.write = lks_write,
	/* no .llseek: stream_open() clears FMODE_LSEEK; no_llseek was removed in 6.12 */
};

static struct miscdevice lks_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = LKS_NAME,
	.nodename = "lks/restricted",	/* /dev/lks/restricted */
	.mode = 0660,
	.fops = &lks_fops,
};

static int __init lks_init(void)
{
	lks_kgid = INVALID_GID;
	if (allowed_gid >= 0) {
		lks_kgid = make_kgid(&init_user_ns, allowed_gid);
		if (!gid_valid(lks_kgid))
			return -EINVAL;
	}
	return misc_register(&lks_misc);
}

static void __exit lks_exit(void)
{
	misc_deregister(&lks_misc);
}

module_init(lks_init);
module_exit(lks_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Linux Kernel Security & System Hardening authors");
MODULE_DESCRIPTION("Device access restrictions (lab example 05)");
