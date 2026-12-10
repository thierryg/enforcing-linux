// SPDX-License-Identifier: GPL-2.0
/*
 * lks_minimal - the smallest correct character device driver.
 *
 * Demonstrates the classic registration sequence:
 *   alloc_chrdev_region() -> cdev_init()/cdev_add() -> class_create()
 *   -> device_create()  (udev/devtmpfs then creates /dev/lks_minimal)
 * and its exact reverse on unload. read() returns a fixed message,
 * write() accepts and discards data.
 *
 * Baseline: written and compiled against Linux 6.8; class_create() takes a
 * single argument since 6.4 (the THIS_MODULE argument was removed).
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/version.h>

#define LKS_NAME "lks_minimal"

static const char lks_msg[] = "hello from lks_minimal\n";

static dev_t lks_devt;
static struct cdev lks_cdev;
static struct class *lks_class;
static struct device *lks_device;

static ssize_t lks_read(struct file *file, char __user *buf, size_t count,
			loff_t *ppos)
{
	/*
	 * simple_read_from_buffer() validates *ppos against the buffer size,
	 * clamps count, calls copy_to_user() and advances *ppos. Never index
	 * a kernel buffer with an unchecked *ppos yourself.
	 */
	return simple_read_from_buffer(buf, count, ppos, lks_msg,
				       sizeof(lks_msg) - 1);
}

static ssize_t lks_write(struct file *file, const char __user *buf,
			 size_t count, loff_t *ppos)
{
	/* Data is discarded: nothing is copied, so nothing can overflow. */
	*ppos += count;
	return count;
}

static const struct file_operations lks_fops = {
	.owner = THIS_MODULE,	/* pins the module while a file is open */
	.read = lks_read,
	.write = lks_write,
	.llseek = default_llseek,
};

static int __init lks_init(void)
{
	int ret;

	ret = alloc_chrdev_region(&lks_devt, 0, 1, LKS_NAME);
	if (ret)
		return ret;

	cdev_init(&lks_cdev, &lks_fops);
	lks_cdev.owner = THIS_MODULE;
	ret = cdev_add(&lks_cdev, lks_devt, 1);
	if (ret)
		goto err_region;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
	lks_class = class_create(LKS_NAME);
#else
	lks_class = class_create(THIS_MODULE, LKS_NAME);
#endif
	if (IS_ERR(lks_class)) {
		ret = PTR_ERR(lks_class);
		goto err_cdev;
	}

	lks_device = device_create(lks_class, NULL, lks_devt, NULL, LKS_NAME);
	if (IS_ERR(lks_device)) {
		ret = PTR_ERR(lks_device);
		goto err_class;
	}

	pr_info("registered %u:%u\n", MAJOR(lks_devt), MINOR(lks_devt));
	return 0;

err_class:
	class_destroy(lks_class);
err_cdev:
	cdev_del(&lks_cdev);
err_region:
	unregister_chrdev_region(lks_devt, 1);
	return ret;
}

static void __exit lks_exit(void)
{
	device_destroy(lks_class, lks_devt);
	class_destroy(lks_class);
	cdev_del(&lks_cdev);
	unregister_chrdev_region(lks_devt, 1);
	pr_info("unregistered\n");
}

module_init(lks_init);
module_exit(lks_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Linux Kernel Security & System Hardening authors");
MODULE_DESCRIPTION("Minimal character device (lab example 01)");
