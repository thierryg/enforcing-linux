// SPDX-License-Identifier: GPL-2.0
/*
 * lks_audit - reporting security-relevant driver events.
 *
 * Three channels, three purposes:
 *  1. The audit subsystem (audit_log_start()/audit_log_format()/
 *     audit_log_end(), kernel/audit.c): a record of type
 *     AUDIT_KERNEL_OTHER (1316, "for use by 3rd party modules") for every
 *     privileged request, allowed or denied, with the task's identity
 *     (audit_log_task_info(): pid, auid, uid, ..., comm, exe) and the
 *     session's audit context. User-supplied text must never be logged
 *     raw: a value such as "x res=1 auid=0" would forge fields. In-tree
 *     code uses audit_log_untrustedstring(), but that function is NOT
 *     exported to modules (checked in Module.symvers of 6.8 and in
 *     kernel/audit.c at v6.18), so lks_audit_cmd() applies the same rule
 *     itself: quoted if every byte is printable and not a space, a quote
 *     or a backslash, otherwise hex-encoded.
 *  2. The kernel log, rate limited (pr_notice_ratelimited()), so a
 *     caller looping on a denied operation cannot flood dmesg.
 *  3. A tracepoint (lks_audit:lks_audit_op): zero cost when disabled,
 *     consumable by ftrace, perf and eBPF for high-volume telemetry.
 *     Tracepoints are observability, not a tamper-resistant audit trail.
 *
 * Protocol: write "status" (anyone) or "reset" (needs CAP_SYS_ADMIN in
 * the initial user namespace, checked against the opener's credentials).
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/atomic.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>

#define CREATE_TRACE_POINTS
#include "lks_audit_trace.h"

#define LKS_NAME	"lks_audit"
#define LKS_CMD_MAX	32

static atomic_t lks_counter = ATOMIC_INIT(0);

/*
 * Rule of kernel/audit.c: audit_string_contains_control() (quote, bytes
 * < 0x21 or > 0x7e), made slightly stricter by also hex-encoding a
 * backslash.
 */
static void lks_audit_cmd(struct audit_buffer *ab, const char *cmd)
{
	size_t i, len = strlen(cmd);

	for (i = 0; i < len; i++) {
		unsigned char c = cmd[i];

		if (c == '"' || c == '\\' || c < 0x21 || c > 0x7e)
			break;
	}
	if (i == len)
		audit_log_format(ab, " cmd=\"%s\"", cmd);
	else
		audit_log_format(ab, " cmd=%*phN", (int)len, cmd);
}

static void lks_audit_log(const char *cmd, int res)
{
	struct audit_buffer *ab;

	/* audit=0 on the command line or "auditctl -e 0": stay silent. */
	if (!audit_enabled)
		return;
	ab = audit_log_start(audit_context(), GFP_KERNEL, AUDIT_KERNEL_OTHER);
	if (!ab)
		return;	/* filtered out, or allocation failed */
	audit_log_format(ab, "op=lks_audit");
	lks_audit_cmd(ab, cmd);	/* cmd is at most LKS_CMD_MAX - 1 bytes */
	audit_log_format(ab, " res=%d", res);
	audit_log_task_info(ab);
	audit_log_end(ab);
}

static ssize_t lks_write(struct file *file, const char __user *buf,
			 size_t count, loff_t *ppos)
{
	u32 uid = from_kuid_munged(&init_user_ns, current_uid());
	char cmd[LKS_CMD_MAX];
	size_t len;

	if (!count)
		return 0;
	len = min_t(size_t, count, sizeof(cmd) - 1);
	if (copy_from_user(cmd, buf, len))
		return -EFAULT;
	cmd[len] = '\0';
	strim(cmd);	/* drop a trailing newline from echo(1) */

	if (!strcmp(cmd, "status")) {
		trace_lks_audit_op(LKS_OP_STATUS, uid, 0);
		return count;
	}

	if (!strcmp(cmd, "reset")) {
		if (!file_ns_capable(file, &init_user_ns, CAP_SYS_ADMIN)) {
			lks_audit_log(cmd, 0);
			pr_notice_ratelimited("reset denied for uid %u (%s)\n",
					      uid, current->comm);
			trace_lks_audit_op(LKS_OP_RESET, uid, -EPERM);
			return -EPERM;
		}
		atomic_set(&lks_counter, 0);
		lks_audit_log(cmd, 1);
		trace_lks_audit_op(LKS_OP_RESET, uid, 0);
		return count;
	}

	/* Unknown command: record it (escaped) and refuse. */
	lks_audit_log(cmd, 0);
	pr_notice_ratelimited("invalid command from uid %u\n", uid);
	trace_lks_audit_op(LKS_OP_INVALID, uid, -EINVAL);
	return -EINVAL;
}

static ssize_t lks_read(struct file *file, char __user *buf, size_t count,
			loff_t *ppos)
{
	char msg[32];
	int len;

	len = scnprintf(msg, sizeof(msg), "counter=%d\n",
			atomic_inc_return(&lks_counter));
	return simple_read_from_buffer(buf, count, ppos, msg, len);
}

static const struct file_operations lks_fops = {
	.owner = THIS_MODULE,
	.read = lks_read,
	.write = lks_write,
	.llseek = noop_llseek,
};

static struct miscdevice lks_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = LKS_NAME,
	.fops = &lks_fops,
	.mode = 0666,	/* lab only: lets unprivileged users trigger denials */
};

static int __init lks_init(void)
{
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
MODULE_DESCRIPTION("Audit, rate-limited logging and tracepoints (lab example 10)");
