// SPDX-License-Identifier: GPL-2.0
/*
 * lks_sysfs - device attributes done the safe way.
 *
 * Attributes appear in /sys/class/misc/lks_sysfs/:
 *   threshold  0644  DEVICE_ATTR_RW        tunable, range-checked
 *   stats      0444  DEVICE_ATTR_RO        one value per file
 *   secret     0400  DEVICE_ATTR_ADMIN_RO  readable by the owner (root) only
 *   reset      0200  DEVICE_ATTR_WO        write "1" to reset counters
 *
 * Security properties demonstrated:
 *  - the attribute group is attached through miscdevice.groups (generated
 *    by ATTRIBUTE_GROUPS()), so the driver core creates the files before
 *    the KOBJ_ADD uevent: udev never sees the device without its
 *    attributes, and no device_create_file() race exists;
 *  - modes are fixed at compile time; VERIFY_OCTAL_PERMISSIONS() makes
 *    world-writable attributes a build error;
 *  - show() uses sysfs_emit(), which knows the buffer is PAGE_SIZE;
 *  - store() parses with kstrtouint() (rejects trailing garbage, signs and
 *    overflow) and range-checks before taking the lock;
 *  - all shared state is protected by a mutex.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/device.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/sysfs.h>

#define LKS_NAME		"lks_sysfs"
#define LKS_THRESHOLD_MAX	1000U

struct lks_dev {
	struct miscdevice misc;
	struct mutex lock;	/* protects the fields below */
	unsigned int threshold;
	unsigned long nr_opens;
	u32 secret;
};

static struct lks_dev lks;

/* misc_register() stores the miscdevice as drvdata of this_device. */
static struct lks_dev *to_lks(struct device *dev)
{
	struct miscdevice *misc = dev_get_drvdata(dev);

	return container_of(misc, struct lks_dev, misc);
}

static ssize_t threshold_show(struct device *dev,
			      struct device_attribute *attr, char *buf)
{
	struct lks_dev *ld = to_lks(dev);
	unsigned int val;

	mutex_lock(&ld->lock);
	val = ld->threshold;
	mutex_unlock(&ld->lock);
	return sysfs_emit(buf, "%u\n", val);
}

static ssize_t threshold_store(struct device *dev,
			       struct device_attribute *attr,
			       const char *buf, size_t count)
{
	struct lks_dev *ld = to_lks(dev);
	unsigned int val;
	int ret;

	ret = kstrtouint(buf, 0, &val);
	if (ret)
		return ret;
	if (val > LKS_THRESHOLD_MAX)
		return -ERANGE;

	mutex_lock(&ld->lock);
	ld->threshold = val;
	mutex_unlock(&ld->lock);
	return count;
}
static DEVICE_ATTR_RW(threshold);

static ssize_t stats_show(struct device *dev, struct device_attribute *attr,
			  char *buf)
{
	struct lks_dev *ld = to_lks(dev);
	unsigned long val;

	mutex_lock(&ld->lock);
	val = ld->nr_opens;
	mutex_unlock(&ld->lock);
	return sysfs_emit(buf, "%lu\n", val);
}
static DEVICE_ATTR_RO(stats);

static ssize_t secret_show(struct device *dev, struct device_attribute *attr,
			   char *buf)
{
	struct lks_dev *ld = to_lks(dev);
	u32 val;

	mutex_lock(&ld->lock);
	val = ld->secret;
	mutex_unlock(&ld->lock);
	return sysfs_emit(buf, "%08x\n", val);
}
static DEVICE_ATTR_ADMIN_RO(secret);

static ssize_t reset_store(struct device *dev, struct device_attribute *attr,
			   const char *buf, size_t count)
{
	struct lks_dev *ld = to_lks(dev);
	bool doit;
	int ret;

	ret = kstrtobool(buf, &doit);
	if (ret)
		return ret;
	if (doit) {
		mutex_lock(&ld->lock);
		ld->nr_opens = 0;
		mutex_unlock(&ld->lock);
	}
	return count;
}
static DEVICE_ATTR_WO(reset);

static struct attribute *lks_attrs[] = {
	&dev_attr_threshold.attr,
	&dev_attr_stats.attr,
	&dev_attr_secret.attr,
	&dev_attr_reset.attr,
	NULL,
};
ATTRIBUTE_GROUPS(lks);	/* defines lks_group and lks_groups[] */

static int lks_open(struct inode *inode, struct file *file)
{
	/* misc_open() sets private_data to the struct miscdevice. */
	struct lks_dev *ld = container_of(file->private_data, struct lks_dev,
					  misc);

	mutex_lock(&ld->lock);
	ld->nr_opens++;
	mutex_unlock(&ld->lock);
	return 0;
}

static const struct file_operations lks_fops = {
	.owner = THIS_MODULE,
	.open = lks_open,
	.llseek = noop_llseek,
};

static int __init lks_init(void)
{
	mutex_init(&lks.lock);
	lks.secret = 0x5ec2e7u;
	lks.misc.minor = MISC_DYNAMIC_MINOR;
	lks.misc.name = LKS_NAME;
	lks.misc.fops = &lks_fops;
	lks.misc.mode = 0600;
	lks.misc.groups = lks_groups;
	return misc_register(&lks.misc);
}

static void __exit lks_exit(void)
{
	/* Removes the attributes; sysfs drains active show()/store() calls. */
	misc_deregister(&lks.misc);
	mutex_destroy(&lks.lock);
}

module_init(lks_init);
module_exit(lks_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Linux Kernel Security & System Hardening authors");
MODULE_DESCRIPTION("Safe sysfs attributes (lab example 04)");
