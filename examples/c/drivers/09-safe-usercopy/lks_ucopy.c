// SPDX-License-Identifier: GPL-2.0
/*
 * lks_ucopy - user/kernel copies done right, with a hardened-usercopy
 * whitelist.
 *
 * Each open file owns a struct lks_session allocated from a dedicated
 * slab cache created with kmem_cache_create_usercopy(). Only the name[]
 * field is whitelisted (useroffset/usersize). With
 * CONFIG_HARDENED_USERCOPY=y, mm/usercopy.c: __check_object_size() aborts
 * any copy_{to,from}_user() of a *runtime-sized* length that touches the
 * cache outside that window (usercopy_abort() -> BUG()). Copies whose
 * length is a compile-time constant are not checked at runtime.
 *
 * APIs demonstrated:
 *  - strncpy_from_user(): bounded string copy; a return value equal to
 *    the buffer size means "no NUL found" and must be treated as an error
 *    (the destination is then not NUL-terminated);
 *  - memdup_user(): bounded allocation + copy for write() payloads,
 *    returning ERR_PTR(); the size limit is checked first;
 *  - copy_to_user()/copy_from_user(): return the number of bytes NOT
 *    copied; any non-zero value becomes -EFAULT;
 *  - simple_read_from_buffer() for offset handling;
 *  - kfree_sensitive() for payloads that may contain secrets.
 *
 * The [LAB ONLY] build flag -DLKS_USERCOPY_VIOLATION_DEMO adds an ioctl
 * that deliberately copies outside the whitelist to show the kernel
 * aborting the operation. It oopses the calling task: VM only.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/err.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "lks_ucopy.h"

#define LKS_NAME "lks_ucopy"

struct lks_session {
	struct mutex lock;		/* protects name, payload, payload_len */
	u8 kernel_secret[32];		/* never copied to user space */
	char name[LKS_UCOPY_NAME_MAX];	/* the only usercopy-whitelisted field */
	void *payload;			/* kmalloc'ed by memdup_user() */
	size_t payload_len;
};

static struct kmem_cache *lks_cache;

static int lks_open(struct inode *inode, struct file *file)
{
	struct lks_session *s;

	s = kmem_cache_zalloc(lks_cache, GFP_KERNEL_ACCOUNT);
	if (!s)
		return -ENOMEM;
	mutex_init(&s->lock);
	get_random_bytes(s->kernel_secret, sizeof(s->kernel_secret));
	strscpy(s->name, "anonymous", sizeof(s->name));
	file->private_data = s;
	return 0;
}

static int lks_release(struct inode *inode, struct file *file)
{
	struct lks_session *s = file->private_data;

	kfree_sensitive(s->payload);
	memzero_explicit(s->kernel_secret, sizeof(s->kernel_secret));
	mutex_destroy(&s->lock);
	kmem_cache_free(lks_cache, s);
	return 0;
}

/* write(): replace the payload. The whole write is one message. */
static ssize_t lks_write(struct file *file, const char __user *buf,
			 size_t count, loff_t *ppos)
{
	struct lks_session *s = file->private_data;
	void *p, *old;

	if (!count || count > LKS_UCOPY_PAYLOAD_MAX)
		return -EINVAL;	/* bound before allocating */

	p = memdup_user(buf, count);
	if (IS_ERR(p))
		return PTR_ERR(p);

	mutex_lock(&s->lock);
	old = s->payload;
	s->payload = p;
	s->payload_len = count;
	mutex_unlock(&s->lock);
	kfree_sensitive(old);
	return count;
}

/*
 * read(): "<name>: <payload>". The name is copied with a runtime length
 * straight from the slab object, so the whitelist check runs and passes.
 */
static ssize_t lks_read(struct file *file, char __user *buf, size_t count,
			loff_t *ppos)
{
	struct lks_session *s = file->private_data;
	size_t nlen;
	ssize_t ret;

	if (*ppos)
		return 0;	/* one record per open; lseek(0) to re-read */

	mutex_lock(&s->lock);
	nlen = strnlen(s->name, sizeof(s->name));
	ret = -EINVAL;
	if (count < nlen + 2 + s->payload_len)
		goto out;	/* caller's buffer too small for the record */
	ret = -EFAULT;
	if (copy_to_user(buf, s->name, nlen))
		goto out;
	if (copy_to_user(buf + nlen, ": ", 2))
		goto out;
	if (s->payload_len &&
	    copy_to_user(buf + nlen + 2, s->payload, s->payload_len))
		goto out;
	ret = nlen + 2 + s->payload_len;
	*ppos = ret;
out:
	mutex_unlock(&s->lock);
	return ret;
}

static long lks_set_name(struct lks_session *s, const char __user *uname)
{
	char tmp[LKS_UCOPY_NAME_MAX];
	long n;

	/* Copy into a stack buffer first, then publish under the lock. */
	n = strncpy_from_user(tmp, uname, sizeof(tmp));
	if (n < 0)
		return n;		/* -EFAULT */
	if (n == sizeof(tmp))
		return -ENAMETOOLONG;	/* no NUL within the limit */
	if (n == 0)
		return -EINVAL;

	mutex_lock(&s->lock);
	memcpy(s->name, tmp, n + 1);
	mutex_unlock(&s->lock);
	return 0;
}

#ifdef LKS_USERCOPY_VIOLATION_DEMO
#define LKS_UCOPY_VIOLATE _IO(LKS_UCOPY_MAGIC, 0x5f)
/* [LAB ONLY] Runtime-sized copy that starts in kernel_secret[]. */
static noinline long lks_violate(struct lks_session *s, void __user *ubuf,
				 size_t len)
{
	return copy_to_user(ubuf, s->kernel_secret, len) ? -EFAULT : 0;
}
#endif

static long lks_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct lks_session *s = file->private_data;
	struct lks_ucopy_name out;

	switch (cmd) {
	case LKS_UCOPY_SET_NAME:
		return lks_set_name(s, (const char __user *)arg);
	case LKS_UCOPY_GET_NAME:
		/* Zero the whole struct: bytes after the NUL must not leak. */
		memset(&out, 0, sizeof(out));
		mutex_lock(&s->lock);
		strscpy(out.name, s->name, sizeof(out.name));
		mutex_unlock(&s->lock);
		return copy_to_user((void __user *)arg, &out, sizeof(out)) ?
			-EFAULT : 0;
#ifdef LKS_USERCOPY_VIOLATION_DEMO
	case LKS_UCOPY_VIOLATE:
		return lks_violate(s, (void __user *)arg,
				   READ_ONCE(s->payload_len) ?: 16);
#endif
	default:
		return -ENOTTY;
	}
}

static loff_t lks_llseek(struct file *file, loff_t off, int whence)
{
	return fixed_size_llseek(file, off, whence, 0);
}

static const struct file_operations lks_fops = {
	.owner = THIS_MODULE,
	.open = lks_open,
	.release = lks_release,
	.read = lks_read,
	.write = lks_write,
	.unlocked_ioctl = lks_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
	.llseek = lks_llseek,
};

static struct miscdevice lks_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = LKS_NAME,
	.fops = &lks_fops,
	.mode = 0600,
};

static int __init lks_init(void)
{
	int ret;

	lks_cache = kmem_cache_create_usercopy("lks_session",
					       sizeof(struct lks_session), 0,
					       SLAB_HWCACHE_ALIGN | SLAB_ACCOUNT,
					       offsetof(struct lks_session, name),
					       sizeof_field(struct lks_session,
							    name),
					       NULL);
	if (!lks_cache)
		return -ENOMEM;

	ret = misc_register(&lks_misc);
	if (ret)
		kmem_cache_destroy(lks_cache);
	return ret;
}

static void __exit lks_exit(void)
{
	misc_deregister(&lks_misc);
	kmem_cache_destroy(lks_cache);
}

module_init(lks_init);
module_exit(lks_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Linux Kernel Security & System Hardening authors");
MODULE_DESCRIPTION("Safe user copies and usercopy whitelist (lab example 09)");
