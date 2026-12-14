// SPDX-License-Identifier: GPL-2.0-only
/*
 * kpmon - MONITORING-ONLY kprobe/kretprobe example.
 *
 *  1. kprobe on commit_creds(): reports UID/EUID transitions of the calling
 *     task (setuid binaries, su/sudo, setresuid(), and also kernel exploits
 *     that call commit_creds(prepare_kernel_cred(...)) directly).
 *  2. kretprobe on security_file_open(): reports opens that some LSM denied
 *     (non-zero return value), with the file name and the error.
 *
 * This module never changes a return value or any kernel state. Probes are
 * observation points, not enforcement points: see the README and
 * docs/31-implementation-cookbook/31.3 for why.
 *
 * Kernel baselines: built against 6.8 (Ubuntu HWE) and 6.12 LTS.
 * LAB ONLY: never load this on a production host.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/atomic.h>
#include <linux/cpumask.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>

static int maxactive;
module_param(maxactive, int, 0444);
MODULE_PARM_DESC(maxactive,
		 "Concurrent kretprobe instances (0 = 4 * possible CPUs)");

static atomic64_t cred_events = ATOMIC64_INIT(0);
static atomic64_t open_denials = ATOMIC64_INIT(0);

/* ---------------------------------------------------------------------- */
/* commit_creds(struct cred *new)                                          */
/* ---------------------------------------------------------------------- */

/*
 * Pre-handler: runs before the first instruction of commit_creds(), with
 * preemption disabled. It must not sleep, must be fast, and must not call
 * anything that is itself probed. The argument is fetched with
 * regs_get_kernel_argument(), which hides the calling convention
 * (x86_64: RDI, arm64: X0). Do not read regs->di directly.
 */
static int kpmon_commit_creds_pre(struct kprobe *p, struct pt_regs *regs)
{
	const struct cred *new =
		(const struct cred *)regs_get_kernel_argument(regs, 0);
	const struct cred *old = current_cred();

	if (!new)
		return 0;

	if (uid_eq(old->uid, new->uid) && uid_eq(old->euid, new->euid))
		return 0;

	atomic64_inc(&cred_events);
	pr_info_ratelimited("cred change pid=%d comm=%s uid=%u->%u euid=%u->%u\n",
			    task_pid_nr(current), current->comm,
			    from_kuid(&init_user_ns, old->uid),
			    from_kuid(&init_user_ns, new->uid),
			    from_kuid(&init_user_ns, old->euid),
			    from_kuid(&init_user_ns, new->euid));
	return 0;	/* 0 = continue normal execution */
}

static struct kprobe kpmon_kp = {
	.symbol_name	= "commit_creds",
	.pre_handler	= kpmon_commit_creds_pre,
};

/* ---------------------------------------------------------------------- */
/* int security_file_open(struct file *file)                               */
/* ---------------------------------------------------------------------- */

struct kpmon_open_data {
	const struct file *file;
};

/* Entry handler: save the argument; it is gone from registers at return. */
static int kpmon_open_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct kpmon_open_data *d = (struct kpmon_open_data *)ri->data;

	d->file = (const struct file *)regs_get_kernel_argument(regs, 0);
	return 0;	/* 0 = arm the return probe for this call */
}

/* Return handler: the function has already returned; we can only look. */
static int kpmon_open_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	const struct kpmon_open_data *d = (const struct kpmon_open_data *)ri->data;
	long ret = (long)regs_return_value(regs);

	if (likely(ret == 0) || !d->file)
		return 0;

	atomic64_inc(&open_denials);
	/*
	 * %pD prints the final path component(s) of a struct file without
	 * taking sleeping locks, so it is usable here. The caller of
	 * security_file_open() still holds a reference to the file.
	 */
	pr_info_ratelimited("open denied by LSM pid=%d comm=%s file=%pD err=%ld\n",
			    task_pid_nr(current), current->comm, d->file, ret);
	return 0;
}

static struct kretprobe kpmon_rp = {
	.kp.symbol_name	= "security_file_open",
	.entry_handler	= kpmon_open_entry,
	.handler	= kpmon_open_ret,
	.data_size	= sizeof(struct kpmon_open_data),
};

static int __init kpmon_init(void)
{
	int ret;

	ret = register_kprobe(&kpmon_kp);
	if (ret) {
		pr_err("register_kprobe(%s) failed: %d\n",
		       kpmon_kp.symbol_name, ret);
		return ret;
	}

	/*
	 * maxactive bounds how many calls can be "in flight" (between entry
	 * and return) at once. If it is exhausted, the call is not traced and
	 * rp.nmissed is incremented: a monitor can be blinded by load.
	 */
	kpmon_rp.maxactive = maxactive > 0 ? maxactive : 4 * num_possible_cpus();
	ret = register_kretprobe(&kpmon_rp);
	if (ret) {
		pr_err("register_kretprobe(%s) failed: %d\n",
		       kpmon_rp.kp.symbol_name, ret);
		unregister_kprobe(&kpmon_kp);
		return ret;
	}

	pr_info("probes armed: %s (kprobe), %s (kretprobe, maxactive=%d)\n",
		kpmon_kp.symbol_name, kpmon_rp.kp.symbol_name,
		kpmon_rp.maxactive);
	return 0;
}

static void __exit kpmon_exit(void)
{
	/*
	 * unregister_k*probe() waits (synchronize_rcu) until no CPU is still
	 * running one of our handlers, so the module text can go away safely.
	 */
	unregister_kretprobe(&kpmon_rp);
	unregister_kprobe(&kpmon_kp);

	pr_info("unloaded: cred_events=%lld open_denials=%lld kprobe_nmissed=%lu kretprobe_nmissed=%d\n",
		atomic64_read(&cred_events), atomic64_read(&open_denials),
		kpmon_kp.nmissed, kpmon_rp.nmissed);
}

module_init(kpmon_init);
module_exit(kpmon_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Monitoring-only kprobes on commit_creds and security_file_open");
MODULE_AUTHOR("Linux Kernel Security & System Hardening authors");
