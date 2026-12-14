/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Enforcer - an example deny-list Linux Security Module (cookbook demo).
 *
 * Shared definitions. Pinned to Linux 6.12.y (verified against 6.12.121).
 */
#ifndef _SECURITY_ENFORCER_H
#define _SECURITY_ENFORCER_H

#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/in6.h>
#include <linux/lsm_audit.h>
#include <linux/lsm_hooks.h>
#include <linux/mutex.h>
#include <linux/path.h>
#include <linux/percpu.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/types.h>

#define ENFORCER_NAME			"enforcer"
#define ENFORCER_MAX_PATH_RULES		128
#define ENFORCER_MAX_NET_RULES		128
#define ENFORCER_MAX_POLICY_SIZE	(64 * 1024)
/* After this many denials a task stops producing audit records. */
#define ENFORCER_TASK_AUDIT_MAX		64

enum enforcer_mode {
	ENFORCER_MODE_PERMISSIVE = 0,
	ENFORCER_MODE_ENFORCING = 1,
};

/* Rule kinds that name a file by its inode. */
enum enforcer_path_kind {
	ENFORCER_DENY_EXEC = 0,	/* global: nobody may execute it */
	ENFORCER_DENY_OPEN,	/* confined tasks may not open it */
	ENFORCER_CONFINE,	/* executing it confines the new cred */
	ENFORCER_PATH_KINDS,
};

enum enforcer_modreq {
	ENFORCER_MODREQ_ALLOW = 0,
	ENFORCER_MODREQ_DENY_CONFINED,
	ENFORCER_MODREQ_DENY_ALL,
};

/* Operations, used for statistics and audit records. */
enum enforcer_op {
	ENFORCER_OP_EXEC = 0,
	ENFORCER_OP_OPEN,
	ENFORCER_OP_CONNECT,
	ENFORCER_OP_SENDMSG,
	ENFORCER_OP_KILL,
	ENFORCER_OP_PTRACE,
	ENFORCER_OP_MODREQ,
	ENFORCER_OP_MAX,
};

struct enforcer_path_rule {
	struct path path;		/* holds a reference: pins dentry+mount */
	const struct inode *inode;	/* d_backing_inode(path.dentry) */
};

/* IPv4 rules are stored as v4-mapped IPv6 (::ffff:a.b.c.d/96+n). */
struct enforcer_net_rule {
	struct in6_addr addr;
	u8 prefixlen;			/* 0..128 */
	u16 port;			/* host byte order, 0 = any port */
};

/*
 * One immutable policy snapshot. Readers access it under rcu_read_lock();
 * the writer publishes a new snapshot with rcu_assign_pointer() and frees
 * the old one after synchronize_rcu() (path_put() may sleep, so the old
 * snapshot cannot be released from an RCU callback).
 */
struct enforcer_policy {
	unsigned int n_path[ENFORCER_PATH_KINDS];
	struct enforcer_path_rule path[ENFORCER_PATH_KINDS][ENFORCER_MAX_PATH_RULES];
	unsigned int n_net;
	struct enforcer_net_rule net[ENFORCER_MAX_NET_RULES];
	enum enforcer_modreq modreq;
	u64 generation;
	size_t text_len;
	char *text;			/* the policy as written, for read-back */
};

/* Security blob in struct cred: immutable once the cred is committed. */
struct enforcer_cred {
	u32 flags;
};

#define ENFORCER_CRED_CONFINED	BIT(0)

/* Security blob in struct task_struct: mutable per-task bookkeeping. */
struct enforcer_task {
	atomic_t denials;
};

struct enforcer_pcpu_stats {
	u64 checked[ENFORCER_OP_MAX];
	u64 denied[ENFORCER_OP_MAX];
	u64 would_deny[ENFORCER_OP_MAX];
	u64 audit_suppressed;
};

/* Audit context wrapper: common_lsm_audit() only knows the inner member. */
struct enforcer_audit {
	struct common_audit_data ad;
	enum enforcer_op op;
	bool enforcing;
	bool noaudit;
};

extern struct lsm_blob_sizes enforcer_blob_sizes;
extern struct enforcer_policy __rcu *enforcer_policy;
extern struct mutex enforcer_policy_lock;
extern int enforcer_mode;
extern bool enforcer_locked;
extern bool enforcer_initialized;
extern atomic64_t enforcer_policy_loads;
DECLARE_PER_CPU(struct enforcer_pcpu_stats, enforcer_stats);

static inline struct enforcer_cred *enforcer_cred(const struct cred *cred)
{
	return cred->security + enforcer_blob_sizes.lbs_cred;
}

static inline struct enforcer_task *enforcer_task(const struct task_struct *task)
{
	return task->security + enforcer_blob_sizes.lbs_task;
}

static inline bool enforcer_cred_confined(const struct cred *cred)
{
	return enforcer_cred(cred)->flags & ENFORCER_CRED_CONFINED;
}

/* policy.c */
struct enforcer_policy *enforcer_policy_parse(char *text, size_t len);
void enforcer_policy_free(struct enforcer_policy *pol);
int enforcer_policy_replace(struct enforcer_policy *newpol);
bool enforcer_policy_match_inode(const struct enforcer_policy *pol,
				 enum enforcer_path_kind kind,
				 const struct inode *inode);
bool enforcer_policy_match_net(const struct enforcer_policy *pol,
			       const struct in6_addr *addr, u16 port);

/* audit.c */
const char *enforcer_op_name(enum enforcer_op op);
const char *enforcer_mode_name(int mode);
int enforcer_decide(struct enforcer_audit *ea, int err);
void enforcer_audit_mode_change(int old_mode, int new_mode, bool locked);
void enforcer_audit_policy_load(const struct enforcer_policy *pol, int result);

#endif /* _SECURITY_ENFORCER_H */
