// SPDX-License-Identifier: GPL-2.0-only
/*
 * Enforcer - policy parsing, matching and RCU publication.
 *
 * Policy grammar (one rule per line, '#' starts a comment):
 *
 *   deny_exec    <absolute path>
 *   deny_open    <absolute path>
 *   confine      <absolute path>
 *   deny_connect <IPv4|IPv6>[/<prefix>] [<port>]	(port 0 or absent = any)
 *   deny_modreq  confined|all
 *
 * A write replaces the whole policy atomically. Paths are resolved once, at
 * load time, in the mount namespace and with the credentials of the writer;
 * rules then match the inode, so hard links and bind mounts cannot bypass
 * them, while a copy of the file can (it is a different inode).
 */

#define pr_fmt(fmt) "enforcer: " fmt

#include <linux/ctype.h>
#include <linux/dcache.h>
#include <linux/inet.h>
#include <linux/kernel.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <net/ipv6.h>

#include "enforcer.h"

struct enforcer_policy __rcu *enforcer_policy;
/* Serializes policy/mode/lock writers; hooks never take it (they use RCU). */
DEFINE_MUTEX(enforcer_policy_lock);
atomic64_t enforcer_policy_loads = ATOMIC64_INIT(0);

/* Runs under rcu_read_lock(): no sleeping, no allocation. */
bool enforcer_policy_match_inode(const struct enforcer_policy *pol,
				 enum enforcer_path_kind kind,
				 const struct inode *inode)
{
	unsigned int i;

	for (i = 0; i < pol->n_path[kind]; i++)
		if (pol->path[kind][i].inode == inode)
			return true;
	return false;
}

/* Runs under rcu_read_lock(). */
bool enforcer_policy_match_net(const struct enforcer_policy *pol,
			       const struct in6_addr *addr, u16 port)
{
	const struct enforcer_net_rule *r;
	unsigned int i;

	for (i = 0; i < pol->n_net; i++) {
		r = &pol->net[i];
		if (r->port && r->port != port)
			continue;
		if (ipv6_prefix_equal(&r->addr, addr, r->prefixlen))
			return true;
	}
	return false;
}

void enforcer_policy_free(struct enforcer_policy *pol)
{
	unsigned int k, i;

	if (!pol)
		return;
	for (k = 0; k < ENFORCER_PATH_KINDS; k++)
		for (i = 0; i < pol->n_path[k]; i++)
			path_put(&pol->path[k][i].path);
	kvfree(pol->text);
	kvfree(pol);
}

static int enforcer_parse_path(struct enforcer_policy *pol,
			       enum enforcer_path_kind kind, const char *arg,
			       unsigned int lineno)
{
	struct enforcer_path_rule *r;
	int err;

	if (!arg || arg[0] != '/') {
		pr_warn("line %u: an absolute path is required\n", lineno);
		return -EINVAL;
	}
	if (pol->n_path[kind] >= ENFORCER_MAX_PATH_RULES) {
		pr_warn("line %u: too many rules of this kind\n", lineno);
		return -E2BIG;
	}
	r = &pol->path[kind][pol->n_path[kind]];
	/* May sleep; resolved in the writer's mount namespace. */
	err = kern_path(arg, LOOKUP_FOLLOW, &r->path);
	if (err) {
		pr_warn("line %u: cannot resolve '%s' (%d)\n", lineno, arg, err);
		return err;
	}
	r->inode = d_backing_inode(r->path.dentry);
	pol->n_path[kind]++;
	return 0;
}

static int enforcer_parse_net(struct enforcer_policy *pol, char *addr,
			      const char *portstr, unsigned int lineno)
{
	struct enforcer_net_rule *r;
	char *slash;
	u8 prefix, maxprefix;
	bool v6;
	u8 buf[16];
	int err;

	if (!addr) {
		pr_warn("line %u: deny_connect needs an address\n", lineno);
		return -EINVAL;
	}
	if (pol->n_net >= ENFORCER_MAX_NET_RULES) {
		pr_warn("line %u: too many deny_connect rules\n", lineno);
		return -E2BIG;
	}
	r = &pol->net[pol->n_net];

	slash = strchr(addr, '/');
	if (slash)
		*slash++ = '\0';
	v6 = strchr(addr, ':');
	maxprefix = v6 ? 128 : 32;

	if (v6) {
		if (in6_pton(addr, -1, buf, -1, NULL) != 1)
			goto bad_addr;
		memcpy(&r->addr, buf, sizeof(r->addr));
	} else {
		if (in4_pton(addr, -1, buf, -1, NULL) != 1)
			goto bad_addr;
		ipv6_addr_set_v4mapped(*(__be32 *)buf, &r->addr);
	}

	prefix = maxprefix;
	if (slash) {
		err = kstrtou8(slash, 10, &prefix);
		if (err || prefix > maxprefix) {
			pr_warn("line %u: bad prefix length\n", lineno);
			return -EINVAL;
		}
	}
	r->prefixlen = v6 ? prefix : 96 + prefix;

	r->port = 0;
	if (portstr) {
		err = kstrtou16(portstr, 10, &r->port);
		if (err) {
			pr_warn("line %u: bad port\n", lineno);
			return -EINVAL;
		}
	}
	pol->n_net++;
	return 0;

bad_addr:
	pr_warn("line %u: bad address '%s'\n", lineno, addr);
	return -EINVAL;
}

static int enforcer_parse_line(struct enforcer_policy *pol, char *line,
			       unsigned int lineno)
{
	char *verb, *arg1, *arg2, *extra;

	verb = strsep(&line, " \t");
	if (!verb || !*verb)
		return 0;
	line = line ? skip_spaces(line) : NULL;
	arg1 = line ? strsep(&line, " \t") : NULL;
	line = line ? skip_spaces(line) : NULL;
	arg2 = line ? strsep(&line, " \t") : NULL;
	extra = line ? skip_spaces(line) : NULL;
	if (arg1 && !*arg1)
		arg1 = NULL;
	if (arg2 && !*arg2)
		arg2 = NULL;
	if (extra && *extra) {
		pr_warn("line %u: trailing garbage\n", lineno);
		return -EINVAL;
	}

	if (!strcmp(verb, "deny_exec") && !arg2)
		return enforcer_parse_path(pol, ENFORCER_DENY_EXEC, arg1, lineno);
	if (!strcmp(verb, "deny_open") && !arg2)
		return enforcer_parse_path(pol, ENFORCER_DENY_OPEN, arg1, lineno);
	if (!strcmp(verb, "confine") && !arg2)
		return enforcer_parse_path(pol, ENFORCER_CONFINE, arg1, lineno);
	if (!strcmp(verb, "deny_connect"))
		return enforcer_parse_net(pol, arg1, arg2, lineno);
	if (!strcmp(verb, "deny_modreq") && arg1 && !arg2) {
		if (!strcmp(arg1, "confined")) {
			pol->modreq = ENFORCER_MODREQ_DENY_CONFINED;
			return 0;
		}
		if (!strcmp(arg1, "all")) {
			pol->modreq = ENFORCER_MODREQ_DENY_ALL;
			return 0;
		}
	}
	pr_warn("line %u: unknown or malformed rule '%s'\n", lineno, verb);
	return -EINVAL;
}

/*
 * Parse @text (NUL-terminated, @len bytes, owned by the caller). On success
 * the returned policy owns a private copy of the text. May sleep.
 */
struct enforcer_policy *enforcer_policy_parse(char *text, size_t len)
{
	struct enforcer_policy *pol;
	char *work, *cur, *line, *hash;
	unsigned int lineno = 0;
	int err = 0;

	pol = kvzalloc(sizeof(*pol), GFP_KERNEL);
	if (!pol)
		return ERR_PTR(-ENOMEM);
	pol->text = kvmemdup(text, len + 1, GFP_KERNEL);
	work = kvmemdup(text, len + 1, GFP_KERNEL);
	if (!pol->text || !work) {
		err = -ENOMEM;
		goto out;
	}
	pol->text_len = len;

	cur = work;
	while ((line = strsep(&cur, "\n")) != NULL) {
		lineno++;
		hash = strchr(line, '#');
		if (hash)
			*hash = '\0';
		err = enforcer_parse_line(pol, strim(line), lineno);
		if (err)
			break;
	}
out:
	kvfree(work);
	if (err) {
		enforcer_policy_free(pol);
		return ERR_PTR(err);
	}
	return pol;
}

/*
 * Publish @newpol and release the previous snapshot. Must be called with
 * enforcer_policy_lock held. synchronize_rcu() guarantees that no hook still
 * dereferences the old snapshot before its path references are dropped.
 */
int enforcer_policy_replace(struct enforcer_policy *newpol)
{
	struct enforcer_policy *old;

	lockdep_assert_held(&enforcer_policy_lock);
	old = rcu_dereference_protected(enforcer_policy,
					lockdep_is_held(&enforcer_policy_lock));
	newpol->generation = old ? old->generation + 1 : 1;
	rcu_assign_pointer(enforcer_policy, newpol);
	atomic64_inc(&enforcer_policy_loads);
	if (old) {
		synchronize_rcu();
		enforcer_policy_free(old);
	}
	return 0;
}
