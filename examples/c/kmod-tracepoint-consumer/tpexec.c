// SPDX-License-Identifier: GPL-2.0-only
/*
 * tpexec - attach a probe to the sched_process_exec tracepoint from a module
 * and log every successful execve() (rate-limited). MONITORING ONLY.
 *
 * sched_process_exec is not EXPORT_TRACEPOINT_SYMBOL'd, so the type-checked
 * register_trace_sched_process_exec() helper cannot be linked from a module
 * (__tracepoint_sched_process_exec is not exported). The supported generic
 * route is: look the tracepoint up by name with for_each_kernel_tracepoint()
 * and attach with tracepoint_probe_register() (both EXPORT_SYMBOL_GPL).
 * The probe prototype is still checked at compile time with
 * check_trace_callback_type_sched_process_exec(), an empty inline generated
 * by the TRACE_EVENT() machinery that references no symbol.
 *
 * Kernel baselines: built against 6.8 (Ubuntu HWE) and 6.12 LTS.
 * LAB ONLY: never load this on a production host.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/atomic.h>
#include <linux/binfmts.h>
#include <linux/cred.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#include <trace/events/sched.h>

static struct tracepoint *tpexec_tp;
static atomic64_t tpexec_events = ATOMIC64_INIT(0);

/*
 * Runs after the new image is committed (point of no return passed), with
 * preemption disabled and in the context of the task that just exec'd.
 * The first argument is the private data pointer passed at registration.
 */
static void tpexec_probe(void *data, struct task_struct *p, pid_t old_pid,
			 struct linux_binprm *bprm)
{
	atomic64_inc(&tpexec_events);
	pr_info_ratelimited("exec pid=%d old_pid=%d uid=%u euid=%u file=%s\n",
			    task_pid_nr(p), old_pid,
			    from_kuid(&init_user_ns, task_uid(p)),
			    from_kuid(&init_user_ns, task_euid(p)),
			    bprm->filename);
}

static void tpexec_lookup(struct tracepoint *tp, void *priv)
{
	if (!strcmp(tp->name, "sched_process_exec"))
		*(struct tracepoint **)priv = tp;
}

static int __init tpexec_init(void)
{
	int ret;

	/* Compile-time prototype check; generates no code or relocation. */
	check_trace_callback_type_sched_process_exec(tpexec_probe);

	for_each_kernel_tracepoint(tpexec_lookup, &tpexec_tp);
	if (!tpexec_tp) {
		pr_err("tracepoint sched_process_exec not found\n");
		return -ENOENT;
	}

	ret = tracepoint_probe_register(tpexec_tp, (void *)tpexec_probe, NULL);
	if (ret) {
		pr_err("tracepoint_probe_register failed: %d\n", ret);
		return ret;
	}
	pr_info("attached to sched_process_exec\n");
	return 0;
}

static void __exit tpexec_exit(void)
{
	tracepoint_probe_unregister(tpexec_tp, (void *)tpexec_probe, NULL);
	/*
	 * Unregistering only unpublishes the probe; a CPU may still be inside
	 * it. Wait for those callers before the module text is freed.
	 */
	tracepoint_synchronize_unregister();
	pr_info("detached, %lld exec events seen\n",
		atomic64_read(&tpexec_events));
}

module_init(tpexec_init);
module_exit(tpexec_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("sched_process_exec tracepoint consumer (monitoring only)");
MODULE_AUTHOR("Linux Kernel Security & System Hardening authors");
