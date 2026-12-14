// SPDX-License-Identifier: GPL-2.0
/*
 * lks_caps - capable() vs ns_capable() vs file_ns_capable().
 *
 * capable(cap)
 *	Checks the *current* task's effective credentials against the
 *	initial user namespace. Correct for "global" privileged operations
 *	performed in the context of the requesting task (syscalls that are
 *	not tied to an already-open file).
 *
 * ns_capable(ns, cap)
 *	Checks current against an arbitrary user namespace. With
 *	ns = current_user_ns() it is true for "root" inside any user
 *	namespace, which an unprivileged user can create
 *	(unshare -Ur), so it must only guard resources owned by that
 *	namespace, never global/hardware state.
 *
 * file_ns_capable(file, ns, cap)
 *	Checks the credentials captured in file->f_cred at open() time.
 *	This is the right check inside read()/write()/ioctl() handlers:
 *	the caller may be a different, less privileged process that
 *	received the descriptor (fork, SCM_RIGHTS, a setuid program writing
 *	to an inherited stdout/stderr), which is the confused-deputy pattern
 *	behind bugs such as CVE-2012-0056 (/proc/pid/mem). Conversely, a
 *	process that drops privileges after open() keeps the authority it
 *	had when it opened the file, which is the documented contract.
 *
 * The device node is 0666 in this lab so that unprivileged users can run
 * the report; the privileged operation itself is gated.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>

#include "lks_caps.h"

#define LKS_NAME "lks_caps"

static atomic_t lks_priv_ops = ATOMIC_INIT(0);

static long lks_report(struct file *file, void __user *uarg)
{
	struct lks_caps_report r;

	memset(&r, 0, sizeof(r));
	r.capable = capable(CAP_SYS_ADMIN);
	r.ns_capable_cur = ns_capable(current_user_ns(), CAP_SYS_ADMIN);
	r.file_ns_capable = file_ns_capable(file, &init_user_ns,
					    CAP_SYS_ADMIN);
	r.in_init_userns = current_user_ns() == &init_user_ns;
	r.opener_euid = from_kuid_munged(&init_user_ns, file->f_cred->euid);
	r.caller_euid = from_kuid_munged(&init_user_ns, current_euid());
	return copy_to_user(uarg, &r, sizeof(r)) ? -EFAULT : 0;
}

static long lks_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	switch (cmd) {
	case LKS_CAPS_REPORT:
		return lks_report(file, (void __user *)arg);

	case LKS_CAPS_PRIV_OP:
		/* Correct: authority comes from whoever opened the file. */
		if (!file_ns_capable(file, &init_user_ns, CAP_SYS_ADMIN))
			return -EPERM;
		atomic_inc(&lks_priv_ops);
		return 0;

	case LKS_CAPS_PRIV_OP_CURRENT:
		/*
		 * Anti-pattern kept for comparison: authority comes from the
		 * task that happens to issue the ioctl. A privileged helper
		 * fed an attacker-supplied fd becomes a confused deputy.
		 */
		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;
		atomic_inc(&lks_priv_ops);
		return 0;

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
	.mode = 0666,	/* lab only: lets unprivileged users run the report */
};

static int __init lks_init(void)
{
	return misc_register(&lks_misc);
}

static void __exit lks_exit(void)
{
	misc_deregister(&lks_misc);
	pr_info("%d privileged operations performed\n",
		atomic_read(&lks_priv_ops));
}

module_init(lks_init);
module_exit(lks_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Linux Kernel Security & System Hardening authors");
MODULE_DESCRIPTION("Capability checks in drivers (lab example 06)");
