// SPDX-License-Identifier: GPL-2.0
/*
 * lks_ioctl - a character device with a defensive ioctl interface.
 *
 * Security properties demonstrated:
 *  - the full 32-bit command is matched, so a direction or size mismatch
 *    (a caller built against a different struct layout) gets -ENOTTY;
 *  - unknown commands return -ENOTTY (not -EINVAL), as the ioctl(2) ABI
 *    requires;
 *  - every input struct is copied once into kernel memory and then
 *    validated: unknown flag bits, non-zero reserved/padding fields and
 *    out-of-range values are rejected (no double fetch, no silent ignore);
 *  - output structs are zeroed before being filled (no stack leak through
 *    padding);
 *  - state-changing commands require the file to be open for writing
 *    (FMODE_WRITE), i.e. the DAC/LSM decision taken at open() time;
 *  - compat_ptr_ioctl() handles 32-bit callers because the ABI has no
 *    pointer-sized or padding-dependent fields;
 *  - an extensible command uses copy_struct_from_user() (5.4+).
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/uaccess.h>

#include "lks_ioctl.h"

#define LKS_NAME "lks_ioctl"

static const char lks_data[] = "lks-ioctl-data";

static DEFINE_MUTEX(lks_lock);	/* protects lks_cfg and lks_nr_ioctls */
static struct lks_cfg lks_cur_cfg;
static u64 lks_nr_ioctls;

static int lks_validate_cfg(const struct lks_cfg *cfg)
{
	if (cfg->flags & ~LKS_CFG_F_ALL)
		return -EINVAL;
	if (cfg->threshold > LKS_THRESHOLD_MAX)
		return -EINVAL;
	if (cfg->reserved)
		return -EINVAL;
	return 0;
}

static long lks_set_cfg(const struct lks_cfg *cfg)
{
	int ret = lks_validate_cfg(cfg);

	if (ret)
		return ret;
	mutex_lock(&lks_lock);
	lks_cur_cfg = *cfg;
	mutex_unlock(&lks_lock);
	return 0;
}

static long lks_read_buf(void __user *uarg)
{
	struct lks_xfer x;
	size_t n;

	if (copy_from_user(&x, uarg, sizeof(x)))
		return -EFAULT;
	if (x.pad)
		return -EINVAL;

	n = min_t(size_t, x.len, sizeof(lks_data));
	if (copy_to_user(u64_to_user_ptr(x.buf), lks_data, n))
		return -EFAULT;

	x.len = n;
	if (copy_to_user(uarg, &x, sizeof(x)))
		return -EFAULT;
	return 0;
}

static long lks_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;
	struct lks_info info;
	struct lks_cfg cfg;
	long ret;

	/* Cheap first filter; the switch below matches the full command. */
	if (_IOC_TYPE(cmd) != LKS_IOC_MAGIC)
		return -ENOTTY;

	switch (cmd) {
	case LKS_IOC_RESET:
		if (!(file->f_mode & FMODE_WRITE))
			return -EBADF;
		memset(&cfg, 0, sizeof(cfg));
		ret = lks_set_cfg(&cfg);
		break;

	case LKS_IOC_GET_INFO:
		memset(&info, 0, sizeof(info));
		info.abi_version = LKS_ABI_VERSION;
		mutex_lock(&lks_lock);
		info.flags = lks_cur_cfg.flags;
		info.nr_ioctls = lks_nr_ioctls;
		mutex_unlock(&lks_lock);
		ret = copy_to_user(uarg, &info, sizeof(info)) ? -EFAULT : 0;
		break;

	case LKS_IOC_SET_CFG:
		if (!(file->f_mode & FMODE_WRITE))
			return -EBADF;
		if (copy_from_user(&cfg, uarg, sizeof(cfg)))
			return -EFAULT;
		ret = lks_set_cfg(&cfg);
		break;

	case LKS_IOC_GET_CFG:
		mutex_lock(&lks_lock);
		cfg = lks_cur_cfg;
		mutex_unlock(&lks_lock);
		ret = copy_to_user(uarg, &cfg, sizeof(cfg)) ? -EFAULT : 0;
		break;

	case LKS_IOC_READ_BUF:
		ret = lks_read_buf(uarg);
		break;

	default:
		/* Extensible command: same type/nr/dir, any size up to a page. */
		if (_IOC_NR(cmd) == LKS_IOC_NR_SET_CFG_EXT &&
		    _IOC_DIR(cmd) == _IOC_WRITE) {
			if (!(file->f_mode & FMODE_WRITE))
				return -EBADF;
			if (_IOC_SIZE(cmd) > PAGE_SIZE)
				return -E2BIG;
			/*
			 * Older (shorter) callers get the missing tail zeroed;
			 * newer (longer) callers get -E2BIG unless the extra
			 * bytes are all zero.
			 */
			ret = copy_struct_from_user(&cfg, sizeof(cfg), uarg,
						    _IOC_SIZE(cmd));
			if (ret)
				return ret;
			ret = lks_set_cfg(&cfg);
			break;
		}
		return -ENOTTY;
	}

	if (!ret) {
		mutex_lock(&lks_lock);
		lks_nr_ioctls++;
		mutex_unlock(&lks_lock);
	}
	return ret;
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
	BUILD_BUG_ON(sizeof(struct lks_info) != 16);
	BUILD_BUG_ON(sizeof(struct lks_cfg) != 16);
	BUILD_BUG_ON(sizeof(struct lks_xfer) != 16);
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
MODULE_DESCRIPTION("Defensive ioctl interface (lab example 03)");
