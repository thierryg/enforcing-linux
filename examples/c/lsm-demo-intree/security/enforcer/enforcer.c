// SPDX-License-Identifier: GPL-2.0-only
/*
 * Enforcer - an example deny-list Linux Security Module (cookbook demo).
 *
 * Hook implementations and LSM registration. Pinned to Linux 6.12.y; every
 * hook prototype below matches include/linux/lsm_hook_defs.h at 6.12.121.
 *
 * Model:
 *  - "deny_exec" rules apply to every task.
 *  - Executing a file named by a "confine" rule sets ENFORCER_CRED_CONFINED
 *    in the new cred. The flag is inherited by every cred derived from it
 *    and is never cleared (monotonic, like no_new_privs).
 *  - Confined tasks are subject to "deny_open", "deny_connect" and
 *    "deny_modreq confined", may not signal or ptrace unconfined tasks, and
 *    may not change the policy.
 *  - In permissive mode, denials are counted and audited but not enforced.
 */

#define pr_fmt(fmt) "enforcer: " fmt

#include <linux/binfmts.h>
#include <linux/fs.h>
#include <linux/in.h>
#include <linux/init.h>
#include <linux/net.h>
#include <linux/ptrace.h>
#include <linux/socket.h>
#include <linux/string.h>
#include <net/ipv6.h>
#include <net/sock.h>
#include <uapi/linux/lsm.h>

#include "enforcer.h"

static int enforcer_enabled __ro_after_init = 1;
bool enforcer_initialized __ro_after_init;

/*
 * Mode and lock are written from securityfs under enforcer_policy_lock and
 * read locklessly by the hooks with READ_ONCE().
 */
int enforcer_mode = IS_ENABLED(CONFIG_SECURITY_ENFORCER_DEFAULT_ENFORCING) ?
		    ENFORCER_MODE_ENFORCING : ENFORCER_MODE_PERMISSIVE;
bool enforcer_locked;

DEFINE_PER_CPU(struct enforcer_pcpu_stats, enforcer_stats);

static inline void enforcer_count(enum enforcer_op op)
{
	this_cpu_inc(enforcer_stats.checked[op]);
}

/*
 * Boot parameter: enforcer=off|permissive|enforcing
 * __setup() handlers run from start_kernel() -> parse_args(), before
 * security_init(), so "off" is seen before the LSM framework reads
 * *lsm_info.enabled.
 */
static int __init enforcer_setup(char *str)
{
	if (!strcmp(str, "off") || !strcmp(str, "0"))
		enforcer_enabled = 0;
	else if (!strcmp(str, "permissive"))
		enforcer_mode = ENFORCER_MODE_PERMISSIVE;
	else if (!strcmp(str, "enforcing"))
		enforcer_mode = ENFORCER_MODE_ENFORCING;
	else
		pr_warn("ignoring unknown enforcer= value '%s'\n", str);
	return 1;
}
__setup("enforcer=", enforcer_setup);

/* ---- cred blob lifetime ------------------------------------------------ */

/*
 * The framework allocates (zeroed) and frees the blob; we only copy state.
 * cred_prepare runs for every prepare_creds(), including exec, so this is
 * what makes the confined flag inherited.
 */
static int enforcer_cred_prepare(struct cred *new, const struct cred *old,
				 gfp_t gfp)
{
	*enforcer_cred(new) = *enforcer_cred(old);
	return 0;
}

/* keyctl(KEYCTL_SESSION_TO_PARENT) builds a cred via cred_alloc_blank. */
static void enforcer_cred_transfer(struct cred *new, const struct cred *old)
{
	*enforcer_cred(new) = *enforcer_cred(old);
}

/* ---- exec ---------------------------------------------------------------- */

/*
 * Called once per execve() from bprm_execve(), with bprm->cred being the
 * new, not yet committed cred: the only safe place to change our cred blob
 * for the new program. bprm->file is the file named by execve() (the script
 * itself for "#!" scripts, not the interpreter).
 */
static int enforcer_bprm_creds_for_exec(struct linux_binprm *bprm)
{
	const struct enforcer_policy *pol;
	bool confine;

	rcu_read_lock();
	pol = rcu_dereference(enforcer_policy);
	confine = pol && enforcer_policy_match_inode(pol, ENFORCER_CONFINE,
						     file_inode(bprm->file));
	rcu_read_unlock();

	if (confine)
		enforcer_cred(bprm->cred)->flags |= ENFORCER_CRED_CONFINED;
	return 0;
}

/*
 * Called from search_binary_handler() for every binfmt pass: for a "#!"
 * script it runs for the script and again for the interpreter, so denying
 * /usr/bin/python3 also denies scripts that use it.
 */
static int enforcer_bprm_check_security(struct linux_binprm *bprm)
{
	const struct enforcer_policy *pol;
	bool hit;
	struct enforcer_audit ea = {
		.ad.type = LSM_AUDIT_DATA_FILE,
		.ad.u.file = bprm->file,
		.op = ENFORCER_OP_EXEC,
	};

	enforcer_count(ENFORCER_OP_EXEC);
	rcu_read_lock();
	pol = rcu_dereference(enforcer_policy);
	hit = pol && enforcer_policy_match_inode(pol, ENFORCER_DENY_EXEC,
						 file_inode(bprm->file));
	rcu_read_unlock();

	return hit ? enforcer_decide(&ea, -EACCES) : 0;
}

/* ---- files ---------------------------------------------------------------- */

static int enforcer_file_open(struct file *file)
{
	const struct enforcer_policy *pol;
	bool hit;
	struct enforcer_audit ea = {
		.ad.type = LSM_AUDIT_DATA_FILE,
		.ad.u.file = file,
		.op = ENFORCER_OP_OPEN,
	};

	/* Fast path: one load and one test for unconfined openers. */
	if (!enforcer_cred_confined(file->f_cred))
		return 0;

	enforcer_count(ENFORCER_OP_OPEN);
	rcu_read_lock();
	pol = rcu_dereference(enforcer_policy);
	hit = pol && enforcer_policy_match_inode(pol, ENFORCER_DENY_OPEN,
						 file_inode(file));
	rcu_read_unlock();

	return hit ? enforcer_decide(&ea, -EACCES) : 0;
}

/* ---- network --------------------------------------------------------------- */

/*
 * Shared by connect() and sendmsg(). The address comes from user space via
 * move_addr_to_kernel(); the protocol has not validated it yet, so check
 * addrlen before every dereference. Malformed addresses are left to the
 * protocol (which returns -EINVAL/-EAFNOSUPPORT); AF_UNSPEC means
 * "disconnect" for connect() and is always allowed.
 */
static int enforcer_check_sockaddr(struct socket *sock,
				   struct sockaddr *address, int addrlen,
				   enum enforcer_op op)
{
	const struct enforcer_policy *pol;
	struct lsm_network_audit net = {};
	struct enforcer_audit ea = {
		.ad.type = LSM_AUDIT_DATA_NET,
		.ad.u.net = &net,
		.op = op,
	};
	struct in6_addr a;
	struct sock *sk = sock->sk;
	u16 port;
	bool hit;

	if (!enforcer_cred_confined(current_cred()))
		return 0;
	if (!sk || (sk->sk_family != AF_INET && sk->sk_family != AF_INET6))
		return 0;
	if (!address || addrlen < (int)offsetofend(struct sockaddr, sa_family))
		return 0;

	switch (address->sa_family) {
	case AF_INET: {
		const struct sockaddr_in *sin = (struct sockaddr_in *)address;

		if (addrlen < (int)sizeof(*sin))
			return 0;
		/* Normalize to v4-mapped so one rule table serves both. */
		ipv6_addr_set_v4mapped(sin->sin_addr.s_addr, &a);
		port = ntohs(sin->sin_port);
		net.family = AF_INET;
		net.v4info.daddr = sin->sin_addr.s_addr;
		net.dport = sin->sin_port;
		break;
	}
	case AF_INET6: {
		const struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)address;

		/* SIN6_LEN_RFC2133 (24): sin6_scope_id is optional. */
		if (addrlen < SIN6_LEN_RFC2133)
			return 0;
		a = sin6->sin6_addr;	/* may be ::ffff:a.b.c.d - matches v4 rules */
		port = ntohs(sin6->sin6_port);
		net.family = AF_INET6;
		net.v6info.daddr = sin6->sin6_addr;
		net.dport = sin6->sin6_port;
		break;
	}
	default:
		return 0;	/* AF_UNSPEC and anything else */
	}

	enforcer_count(op);
	net.sk = sk;
	rcu_read_lock();
	pol = rcu_dereference(enforcer_policy);
	hit = pol && enforcer_policy_match_net(pol, &a, port);
	rcu_read_unlock();

	return hit ? enforcer_decide(&ea, -EACCES) : 0;
}

static int enforcer_socket_connect(struct socket *sock,
				   struct sockaddr *address, int addrlen)
{
	return enforcer_check_sockaddr(sock, address, addrlen,
				       ENFORCER_OP_CONNECT);
}

/*
 * Unconnected UDP and TCP Fast Open (sendto(MSG_FASTOPEN)) never call
 * connect(); without this hook they would bypass "deny_connect".
 */
static int enforcer_socket_sendmsg(struct socket *sock, struct msghdr *msg,
				   int size)
{
	if (!msg->msg_name)
		return 0;
	return enforcer_check_sockaddr(sock, msg->msg_name, msg->msg_namelen,
				       ENFORCER_OP_SENDMSG);
}

/* ---- tasks ---------------------------------------------------------------- */

/*
 * May be called with rcu_read_lock() held or from atomic context
 * (kill_pid_usb_asyncio() passes @cred): must not sleep. Only reached for
 * user-originated signals (check_kill_permission() skips kernel ones).
 */
static int enforcer_task_kill(struct task_struct *p, struct kernel_siginfo *info,
			      int sig, const struct cred *cred)
{
	const struct cred *sender = cred ? cred : current_cred();
	bool target_confined;
	struct enforcer_audit ea = {
		.ad.type = LSM_AUDIT_DATA_TASK,
		.ad.u.tsk = p,
		.op = ENFORCER_OP_KILL,
	};

	if (!enforcer_cred_confined(sender))
		return 0;

	enforcer_count(ENFORCER_OP_KILL);
	rcu_read_lock();
	target_confined = enforcer_cred_confined(__task_cred(p));
	rcu_read_unlock();
	if (target_confined)
		return 0;

	return enforcer_decide(&ea, -EPERM);
}

/*
 * Called by __ptrace_may_access() with task_lock(child) held: atomic
 * context. Covers ptrace(2) and /proc/<pid>/{mem,environ,maps,...} access
 * (PTRACE_MODE_READ). PTRACE_MODE_NOAUDIT callers (for example procfs
 * permission probes) must not generate audit records.
 */
static int enforcer_ptrace_access_check(struct task_struct *child,
					unsigned int mode)
{
	bool child_confined;
	struct enforcer_audit ea = {
		.ad.type = LSM_AUDIT_DATA_TASK,
		.ad.u.tsk = child,
		.op = ENFORCER_OP_PTRACE,
		.noaudit = mode & PTRACE_MODE_NOAUDIT,
	};

	if (!enforcer_cred_confined(current_cred()))
		return 0;

	enforcer_count(ENFORCER_OP_PTRACE);
	rcu_read_lock();
	child_confined = enforcer_cred_confined(__task_cred(child));
	rcu_read_unlock();
	if (child_confined)
		return 0;

	return enforcer_decide(&ea, -EPERM);
}

/* ---- kernel module autoload --------------------------------------------- */

/*
 * Called from __request_module() in the context of the task that triggered
 * the autoload (for example socket(AF_<rare>, ...)). Reducing who can
 * trigger autoloading shrinks the reachable kernel attack surface.
 */
static int enforcer_kernel_module_request(char *kmod_name)
{
	const struct enforcer_policy *pol;
	enum enforcer_modreq modreq;
	struct enforcer_audit ea = {
		.ad.type = LSM_AUDIT_DATA_KMOD,
		.ad.u.kmod_name = kmod_name,
		.op = ENFORCER_OP_MODREQ,
	};

	enforcer_count(ENFORCER_OP_MODREQ);
	rcu_read_lock();
	pol = rcu_dereference(enforcer_policy);
	modreq = pol ? pol->modreq : ENFORCER_MODREQ_ALLOW;
	rcu_read_unlock();

	if (modreq == ENFORCER_MODREQ_DENY_ALL ||
	    (modreq == ENFORCER_MODREQ_DENY_CONFINED &&
	     enforcer_cred_confined(current_cred())))
		return enforcer_decide(&ea, -EPERM);
	return 0;
}

/* ---- registration ---------------------------------------------------------- */

static struct security_hook_list enforcer_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(cred_prepare, enforcer_cred_prepare),
	LSM_HOOK_INIT(cred_transfer, enforcer_cred_transfer),
	LSM_HOOK_INIT(bprm_creds_for_exec, enforcer_bprm_creds_for_exec),
	LSM_HOOK_INIT(bprm_check_security, enforcer_bprm_check_security),
	LSM_HOOK_INIT(file_open, enforcer_file_open),
	LSM_HOOK_INIT(socket_connect, enforcer_socket_connect),
	LSM_HOOK_INIT(socket_sendmsg, enforcer_socket_sendmsg),
	LSM_HOOK_INIT(task_kill, enforcer_task_kill),
	LSM_HOOK_INIT(ptrace_access_check, enforcer_ptrace_access_check),
	LSM_HOOK_INIT(kernel_module_request, enforcer_kernel_module_request),
};

/*
 * The framework turns each requested size into an offset into the shared
 * blob (security/security.c: lsm_set_blob_size()), so after init these
 * fields hold offsets, not sizes.
 */
struct lsm_blob_sizes enforcer_blob_sizes __ro_after_init = {
	.lbs_cred = sizeof(struct enforcer_cred),
	.lbs_task = sizeof(struct enforcer_task),
};

/* LSM_ID_ENFORCER is a local value: see the patch that adds it. */
static const struct lsm_id enforcer_lsmid = {
	.name = ENFORCER_NAME,
	.id = LSM_ID_ENFORCER,
};

static int __init enforcer_init(void)
{
	security_add_hooks(enforcer_hooks, ARRAY_SIZE(enforcer_hooks),
			   &enforcer_lsmid);
	enforcer_initialized = true;
	pr_info("initialized, mode=%s\n", enforcer_mode_name(enforcer_mode));
	return 0;
}

DEFINE_LSM(enforcer) = {
	.name = ENFORCER_NAME,
	.enabled = &enforcer_enabled,
	.init = enforcer_init,
	.blobs = &enforcer_blob_sizes,
};
