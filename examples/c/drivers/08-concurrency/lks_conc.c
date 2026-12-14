// SPDX-License-Identifier: GPL-2.0
/*
 * lks_conc - locking and object lifetime in a driver.
 *
 * The device node (the misc device) and the device *object* (struct
 * lks_dev) have different lifetimes. Open files keep a pointer to the
 * object in file->private_data long after the hardware may have gone
 * away: a USB disconnect, a PCI hot-unplug or, here, the DISCONNECT
 * ioctl. Rules applied:
 *
 *  - refcount_t (saturating, warns on underflow/overflow) counts one
 *    reference for the "bus" plus one per open file; the object is freed
 *    by whichever put drops the last reference, never by the disconnect
 *    path itself;
 *  - open() looks up the current object and takes its reference under
 *    lks_cur_lock, so it cannot race with disconnect;
 *  - after disconnect, the object is marked dead and every file operation
 *    returns -ENODEV, but the memory stays valid until the last close;
 *  - the message is read-mostly: readers use RCU (rcu_read_lock(),
 *    rcu_dereference()) and copy it to a local buffer, because
 *    copy_to_user() may fault and sleep, which is forbidden inside an
 *    RCU read-side critical section; writers are serialized by a mutex,
 *    publish with rcu_replace_pointer() and free with kfree_rcu();
 *  - copy_from_user() happens before any lock is taken;
 *  - statistics updated on the fast path use a spinlock (short critical
 *    sections, no sleeping);
 *  - fops.owner = THIS_MODULE keeps the module text alive while files are
 *    open; it does not keep the device object alive, refcount_t does.
 *
 * Lock order: lks_cur_lock is never held while taking d->lock.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>

#include "lks_conc.h"

#define LKS_NAME "lks_conc"

struct lks_msg {
	struct rcu_head rcu;
	size_t len;
	char text[LKS_CONC_MSG_MAX];
};

struct lks_dev {
	refcount_t ref;			/* bus reference + one per open file */
	struct mutex lock;		/* serializes writers and disconnect */
	spinlock_t stats_lock;		/* protects reads and writes */
	u64 reads;
	u64 writes;
	struct lks_msg __rcu *msg;	/* RCU-protected, updated under lock */
	bool dead;			/* set under lock, read with READ_ONCE */
	u32 generation;
};

static DEFINE_MUTEX(lks_cur_lock);	/* protects lks_cur and lks_gen */
static struct lks_dev *lks_cur;
static u32 lks_gen;

static struct lks_dev *lks_dev_alloc(u32 gen)
{
	struct lks_dev *d;
	struct lks_msg *m;

	d = kzalloc(sizeof(*d), GFP_KERNEL);
	m = kzalloc(sizeof(*m), GFP_KERNEL);
	if (!d || !m) {
		kfree(d);
		kfree(m);
		return NULL;
	}
	m->len = scnprintf(m->text, sizeof(m->text), "generation %u\n", gen);
	refcount_set(&d->ref, 1);	/* the bus reference */
	mutex_init(&d->lock);
	spin_lock_init(&d->stats_lock);
	d->generation = gen;
	RCU_INIT_POINTER(d->msg, m);
	return d;
}

static void lks_dev_put(struct lks_dev *d)
{
	if (!refcount_dec_and_test(&d->ref))
		return;
	/*
	 * Last reference: no open file and no bus reference remain, so no
	 * reader can be inside an RCU section on this object.
	 */
	kfree(rcu_dereference_protected(d->msg, 1));
	mutex_destroy(&d->lock);
	kfree(d);
}

static int lks_open(struct inode *inode, struct file *file)
{
	struct lks_dev *d;

	mutex_lock(&lks_cur_lock);
	d = lks_cur;
	if (d)
		refcount_inc(&d->ref);
	mutex_unlock(&lks_cur_lock);
	if (!d)
		return -ENODEV;

	file->private_data = d;
	return stream_open(inode, file);
}

static int lks_release(struct inode *inode, struct file *file)
{
	lks_dev_put(file->private_data);
	return 0;
}

static ssize_t lks_read(struct file *file, char __user *buf, size_t count,
			loff_t *ppos)
{
	struct lks_dev *d = file->private_data;
	char local[LKS_CONC_MSG_MAX];
	struct lks_msg *m;
	loff_t pos = 0;
	size_t len;

	if (READ_ONCE(d->dead))
		return -ENODEV;

	rcu_read_lock();
	m = rcu_dereference(d->msg);
	len = m->len;
	memcpy(local, m->text, len);
	rcu_read_unlock();

	spin_lock(&d->stats_lock);
	d->reads++;
	spin_unlock(&d->stats_lock);

	return simple_read_from_buffer(buf, count, &pos, local, len);
}

static ssize_t lks_write(struct file *file, const char __user *buf,
			 size_t count, loff_t *ppos)
{
	struct lks_dev *d = file->private_data;
	struct lks_msg *new, *old;

	if (!count || count > LKS_CONC_MSG_MAX)
		return -EINVAL;

	new = kzalloc(sizeof(*new), GFP_KERNEL);
	if (!new)
		return -ENOMEM;
	if (copy_from_user(new->text, buf, count)) {
		kfree(new);
		return -EFAULT;
	}
	new->len = count;

	mutex_lock(&d->lock);
	if (d->dead) {
		mutex_unlock(&d->lock);
		kfree(new);
		return -ENODEV;
	}
	old = rcu_replace_pointer(d->msg, new, lockdep_is_held(&d->lock));
	mutex_unlock(&d->lock);
	kfree_rcu(old, rcu);	/* freed after all current readers finish */

	spin_lock(&d->stats_lock);
	d->writes++;
	spin_unlock(&d->stats_lock);
	return count;
}

static int lks_disconnect(void)
{
	struct lks_dev *d;

	mutex_lock(&lks_cur_lock);
	d = lks_cur;
	lks_cur = NULL;		/* no new open() can find it */
	mutex_unlock(&lks_cur_lock);
	if (!d)
		return -ENODEV;

	mutex_lock(&d->lock);
	WRITE_ONCE(d->dead, true);
	mutex_unlock(&d->lock);
	lks_dev_put(d);		/* drop the bus reference only */
	return 0;
}

static int lks_reconnect(void)
{
	struct lks_dev *d;
	int ret = 0;

	mutex_lock(&lks_cur_lock);
	if (lks_cur) {
		ret = -EBUSY;
	} else {
		d = lks_dev_alloc(lks_gen + 1);
		if (d) {
			lks_gen++;
			lks_cur = d;
		} else {
			ret = -ENOMEM;
		}
	}
	mutex_unlock(&lks_cur_lock);
	return ret;
}

static long lks_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct lks_dev *d = file->private_data;
	struct lks_conc_stats st;

	switch (cmd) {
	case LKS_CONC_STATS:
		memset(&st, 0, sizeof(st));
		spin_lock(&d->stats_lock);
		st.reads = d->reads;
		st.writes = d->writes;
		spin_unlock(&d->stats_lock);
		st.refs = refcount_read(&d->ref);
		st.generation = d->generation;
		st.dead = READ_ONCE(d->dead);
		return copy_to_user((void __user *)arg, &st, sizeof(st)) ?
			-EFAULT : 0;
	case LKS_CONC_DISCONNECT:
		if (!file_ns_capable(file, &init_user_ns, CAP_SYS_ADMIN))
			return -EPERM;
		return lks_disconnect();
	case LKS_CONC_RECONNECT:
		if (!file_ns_capable(file, &init_user_ns, CAP_SYS_ADMIN))
			return -EPERM;
		return lks_reconnect();
	default:
		return -ENOTTY;
	}
}

static const struct file_operations lks_fops = {
	.owner = THIS_MODULE,
	.open = lks_open,
	.release = lks_release,
	.read = lks_read,
	.write = lks_write,
	.unlocked_ioctl = lks_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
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

	ret = lks_reconnect();
	if (ret)
		return ret;
	ret = misc_register(&lks_misc);
	if (ret)
		lks_disconnect();
	return ret;
}

static void __exit lks_exit(void)
{
	misc_deregister(&lks_misc);
	lks_disconnect();
	/*
	 * kfree_rcu() needs no module code after this point. A module that
	 * passes its own callback to call_rcu() must call rcu_barrier() here.
	 */
}

module_init(lks_init);
module_exit(lks_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Linux Kernel Security & System Hardening authors");
MODULE_DESCRIPTION("Locking and lifetime (lab example 08)");
