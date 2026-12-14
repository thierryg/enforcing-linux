// SPDX-License-Identifier: GPL-2.0-only
/*
 * Enforcer - decisions, statistics and audit records.
 *
 * Denials are reported through common_lsm_audit() (security/lsm_audit.c),
 * which emits an AUDIT_AVC (1400) record using GFP_ATOMIC, so it is safe
 * from the atomic contexts some hooks run in (task_kill, ptrace).
 * Two limits protect the audit pipeline from a misbehaving task:
 *   - a global token bucket (__ratelimit), and
 *   - a per-task cap kept in the task security blob.
 */

#define pr_fmt(fmt) "enforcer: " fmt

#include <linux/audit.h>
#include <linux/ratelimit.h>
#include <linux/uidgid.h>

#include "enforcer.h"

static const char *const enforcer_op_names[ENFORCER_OP_MAX] = {
	[ENFORCER_OP_EXEC]	= "exec",
	[ENFORCER_OP_OPEN]	= "open",
	[ENFORCER_OP_CONNECT]	= "connect",
	[ENFORCER_OP_SENDMSG]	= "sendmsg",
	[ENFORCER_OP_KILL]	= "kill",
	[ENFORCER_OP_PTRACE]	= "ptrace",
	[ENFORCER_OP_MODREQ]	= "module_request",
};

/* At most 20 records per 5 seconds, system wide. */
static DEFINE_RATELIMIT_STATE(enforcer_audit_rs, 5 * HZ, 20);

const char *enforcer_op_name(enum enforcer_op op)
{
	return op < ENFORCER_OP_MAX ? enforcer_op_names[op] : "?";
}

const char *enforcer_mode_name(int mode)
{
	return mode == ENFORCER_MODE_ENFORCING ? "enforcing" : "permissive";
}

/* pre_audit callback: our fields precede the generic pid=/comm=/path=... */
static void enforcer_pre_audit(struct audit_buffer *ab, void *data)
{
	struct common_audit_data *ad = data;
	struct enforcer_audit *ea = container_of(ad, struct enforcer_audit, ad);

	audit_log_format(ab, "lsm=%s op=%s action=%s", ENFORCER_NAME,
			 enforcer_op_name(ea->op),
			 ea->enforcing ? "denied" : "permissive-allowed");
}

static void enforcer_audit_denial(struct enforcer_audit *ea)
{
	struct enforcer_task *t = enforcer_task(current);

	if (ea->noaudit)
		return;
	if (atomic_inc_return(&t->denials) > ENFORCER_TASK_AUDIT_MAX ||
	    !__ratelimit(&enforcer_audit_rs)) {
		this_cpu_inc(enforcer_stats.audit_suppressed);
		return;
	}
	common_lsm_audit(&ea->ad, enforcer_pre_audit, NULL);
}

/*
 * Common tail of every hook that found a matching rule. Returns @err in
 * enforcing mode and 0 in permissive mode. Safe in atomic context.
 */
int enforcer_decide(struct enforcer_audit *ea, int err)
{
	ea->enforcing = READ_ONCE(enforcer_mode) == ENFORCER_MODE_ENFORCING;
	if (ea->enforcing)
		this_cpu_inc(enforcer_stats.denied[ea->op]);
	else
		this_cpu_inc(enforcer_stats.would_deny[ea->op]);
	enforcer_audit_denial(ea);
	return ea->enforcing ? err : 0;
}

/* Process context only (securityfs writers). */
void enforcer_audit_mode_change(int old_mode, int new_mode, bool locked)
{
	struct audit_buffer *ab;

	ab = audit_log_start(audit_context(), GFP_KERNEL, AUDIT_MAC_STATUS);
	if (!ab)
		return;
	audit_log_format(ab, "lsm=%s mode=%s old_mode=%s locked=%d auid=%u ses=%u",
			 ENFORCER_NAME, enforcer_mode_name(new_mode),
			 enforcer_mode_name(old_mode), locked,
			 from_kuid(&init_user_ns, audit_get_loginuid(current)),
			 audit_get_sessionid(current));
	audit_log_end(ab);
}

void enforcer_audit_policy_load(const struct enforcer_policy *pol, int result)
{
	struct audit_buffer *ab;

	ab = audit_log_start(audit_context(), GFP_KERNEL, AUDIT_MAC_POLICY_LOAD);
	if (!ab)
		return;
	audit_log_format(ab, "lsm=%s res=%d", ENFORCER_NAME, result == 0);
	if (pol) {
		audit_log_format(ab, " generation=%llu", pol->generation);
		audit_log_format(ab, " deny_exec=%u deny_open=%u confine=%u",
				 pol->n_path[ENFORCER_DENY_EXEC],
				 pol->n_path[ENFORCER_DENY_OPEN],
				 pol->n_path[ENFORCER_CONFINE]);
		audit_log_format(ab, " deny_connect=%u", pol->n_net);
	}
	audit_log_format(ab, " auid=%u ses=%u",
			 from_kuid(&init_user_ns, audit_get_loginuid(current)),
			 audit_get_sessionid(current));
	audit_log_end(ab);
}
