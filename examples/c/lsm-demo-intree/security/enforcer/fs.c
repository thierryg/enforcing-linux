// SPDX-License-Identifier: GPL-2.0-only
/*
 * Enforcer - securityfs interface: /sys/kernel/security/enforcer/
 *
 *   policy  (0600) read: the active policy text; write: replace the policy
 *   mode    (0644) read: "permissive|enforcing[ locked]"
 *                  write: "permissive", "enforcing" or "lock"
 *   stats   (0444) per-operation counters
 *
 * Writers need CAP_MAC_ADMIN in the initial user namespace, both in the
 * credentials that opened the file (file_ns_capable(), defeats "open as
 * unprivileged, write through a setuid helper" confused deputies) and in
 * the current credentials (capable()). Confined tasks can never write.
 * "lock" switches to enforcing and makes policy and mode immutable until
 * reboot.
 */

#define pr_fmt(fmt) "enforcer: " fmt

#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/security.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "enforcer.h"

static int enforcer_may_write(struct file *file)
{
	if (!file_ns_capable(file, &init_user_ns, CAP_MAC_ADMIN) ||
	    !capable(CAP_MAC_ADMIN))
		return -EPERM;
	if (enforcer_cred_confined(current_cred()))
		return -EPERM;
	if (READ_ONCE(enforcer_locked))
		return -EPERM;
	return 0;
}

/* ---- policy ------------------------------------------------------------- */

static ssize_t enforcer_policy_read(struct file *file, char __user *buf,
				    size_t count, loff_t *ppos)
{
	const struct enforcer_policy *pol;
	ssize_t ret;

	/* The mutex (not RCU) keeps the snapshot alive across copy_to_user(). */
	mutex_lock(&enforcer_policy_lock);
	pol = rcu_dereference_protected(enforcer_policy,
					lockdep_is_held(&enforcer_policy_lock));
	ret = pol ? simple_read_from_buffer(buf, count, ppos, pol->text,
					    pol->text_len) : 0;
	mutex_unlock(&enforcer_policy_lock);
	return ret;
}

static ssize_t enforcer_policy_write(struct file *file, const char __user *buf,
				     size_t count, loff_t *ppos)
{
	struct enforcer_policy *pol;
	char *text;
	ssize_t ret;

	ret = enforcer_may_write(file);
	if (ret)
		return ret;
	/* The whole policy must arrive in a single write() at offset 0. */
	if (*ppos != 0)
		return -EINVAL;
	if (count == 0 || count > ENFORCER_MAX_POLICY_SIZE)
		return -E2BIG;

	text = memdup_user_nul(buf, count);
	if (IS_ERR(text))
		return PTR_ERR(text);

	/* Parsing resolves paths and may sleep: do it outside the mutex. */
	pol = enforcer_policy_parse(text, count);
	kfree(text);
	if (IS_ERR(pol)) {
		enforcer_audit_policy_load(NULL, PTR_ERR(pol));
		return PTR_ERR(pol);
	}

	mutex_lock(&enforcer_policy_lock);
	/* Re-check under the lock: "lock" may have raced with us. */
	if (READ_ONCE(enforcer_locked)) {
		mutex_unlock(&enforcer_policy_lock);
		enforcer_policy_free(pol);
		return -EPERM;
	}
	enforcer_policy_replace(pol);
	enforcer_audit_policy_load(pol, 0);
	mutex_unlock(&enforcer_policy_lock);
	return count;
}

static const struct file_operations enforcer_policy_fops = {
	.read = enforcer_policy_read,
	.write = enforcer_policy_write,
	.llseek = generic_file_llseek,
};

/* ---- mode ----------------------------------------------------------------- */

static ssize_t enforcer_mode_read(struct file *file, char __user *buf,
				  size_t count, loff_t *ppos)
{
	char tmp[32];
	int len;

	len = scnprintf(tmp, sizeof(tmp), "%s%s\n",
			enforcer_mode_name(READ_ONCE(enforcer_mode)),
			READ_ONCE(enforcer_locked) ? " locked" : "");
	return simple_read_from_buffer(buf, count, ppos, tmp, len);
}

static ssize_t enforcer_mode_write(struct file *file, const char __user *buf,
				   size_t count, loff_t *ppos)
{
	char tmp[16];
	int old, new;
	bool lock = false;
	ssize_t ret;

	ret = enforcer_may_write(file);
	if (ret)
		return ret;
	if (*ppos != 0 || count == 0 || count >= sizeof(tmp))
		return -EINVAL;
	if (copy_from_user(tmp, buf, count))
		return -EFAULT;
	tmp[count] = '\0';
	strim(tmp);

	if (!strcmp(tmp, "permissive")) {
		new = ENFORCER_MODE_PERMISSIVE;
	} else if (!strcmp(tmp, "enforcing")) {
		new = ENFORCER_MODE_ENFORCING;
	} else if (!strcmp(tmp, "lock")) {
		new = ENFORCER_MODE_ENFORCING;
		lock = true;
	} else {
		return -EINVAL;
	}

	mutex_lock(&enforcer_policy_lock);
	if (enforcer_locked) {
		mutex_unlock(&enforcer_policy_lock);
		return -EPERM;
	}
	old = enforcer_mode;
	WRITE_ONCE(enforcer_mode, new);
	if (lock)
		WRITE_ONCE(enforcer_locked, true);
	enforcer_audit_mode_change(old, new, lock);
	mutex_unlock(&enforcer_policy_lock);
	pr_notice("mode %s -> %s%s\n", enforcer_mode_name(old),
		  enforcer_mode_name(new), lock ? " (locked)" : "");
	return count;
}

static const struct file_operations enforcer_mode_fops = {
	.read = enforcer_mode_read,
	.write = enforcer_mode_write,
	.llseek = generic_file_llseek,
};

/* ---- stats ---------------------------------------------------------------- */

static int enforcer_stats_show(struct seq_file *m, void *v)
{
	u64 checked, denied, would, suppressed = 0;
	const struct enforcer_policy *pol;
	u64 generation;
	int op, cpu;

	seq_printf(m, "%-16s %12s %12s %12s\n", "op", "checked", "denied",
		   "would_deny");
	for (op = 0; op < ENFORCER_OP_MAX; op++) {
		checked = 0;
		denied = 0;
		would = 0;
		for_each_possible_cpu(cpu) {
			const struct enforcer_pcpu_stats *s =
				per_cpu_ptr(&enforcer_stats, cpu);

			checked += READ_ONCE(s->checked[op]);
			denied += READ_ONCE(s->denied[op]);
			would += READ_ONCE(s->would_deny[op]);
		}
		seq_printf(m, "%-16s %12llu %12llu %12llu\n",
			   enforcer_op_name(op), checked, denied, would);
	}
	for_each_possible_cpu(cpu)
		suppressed += READ_ONCE(per_cpu_ptr(&enforcer_stats, cpu)->audit_suppressed);

	rcu_read_lock();
	pol = rcu_dereference(enforcer_policy);
	generation = pol ? pol->generation : 0;
	rcu_read_unlock();

	seq_printf(m, "audit_suppressed %llu\n", suppressed);
	seq_printf(m, "policy_loads %lld\n",
		   (long long)atomic64_read(&enforcer_policy_loads));
	seq_printf(m, "policy_generation %llu\n", generation);
	return 0;
}

static int enforcer_stats_open(struct inode *inode, struct file *file)
{
	return single_open(file, enforcer_stats_show, NULL);
}

static const struct file_operations enforcer_stats_fops = {
	.open = enforcer_stats_open,
	.read = seq_read,
	.llseek = seq_lseek,
	.release = single_release,
};

/* ---- init ------------------------------------------------------------------ */

/*
 * securityfs is registered by core_initcall(securityfs_init); fs_initcall
 * runs later. Skip everything if the LSM was not selected at boot.
 */
static int __init enforcer_securityfs_init(void)
{
	struct dentry *dir, *d;

	if (!enforcer_initialized)
		return 0;

	dir = securityfs_create_dir(ENFORCER_NAME, NULL);
	if (IS_ERR(dir))
		return PTR_ERR(dir);

	d = securityfs_create_file("policy", 0600, dir, NULL,
				   &enforcer_policy_fops);
	if (IS_ERR(d))
		goto err;
	d = securityfs_create_file("mode", 0644, dir, NULL, &enforcer_mode_fops);
	if (IS_ERR(d))
		goto err;
	d = securityfs_create_file("stats", 0444, dir, NULL,
				   &enforcer_stats_fops);
	if (IS_ERR(d))
		goto err;
	return 0;

err:
	securityfs_recursive_remove(dir);
	pr_err("securityfs setup failed (%ld)\n", PTR_ERR(d));
	return PTR_ERR(d);
}
fs_initcall(enforcer_securityfs_init);
