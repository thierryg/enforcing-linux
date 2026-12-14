// SPDX-License-Identifier: GPL-2.0-only
/*
 * nfdeny - per-network-namespace netfilter hook that drops IPv4/IPv6
 * TCP and UDP packets whose destination port is in a deny-list.
 *
 * Teaching example for the "Linux Kernel Security & System Hardening"
 * implementation cookbook (docs/31-implementation-cookbook/31.3).
 *
 * Design summary:
 *  - Two deny-lists (inbound LOCAL_IN, outbound LOCAL_OUT), each a 65536-bit
 *    bitmap, live together in one RCU-protected policy object. A writer
 *    builds a complete new object and publishes it with rcu_assign_pointer(),
 *    so a reader always sees one consistent policy (never a half-updated one).
 *  - The lists are module parameters with custom kernel_param_ops, so they can
 *    be set at load time and rewritten at run time through
 *    /sys/module/nfdeny/parameters/{in_ports,out_ports}.
 *  - Hooks are registered in every network namespace through pernet_operations.
 *    Unregistration happens in .pre_exit; the netns core guarantees a
 *    synchronize_rcu() between .pre_exit and .exit, so .exit may free the
 *    per-netns per-CPU counters without racing in-flight hook invocations.
 *  - Per-netns statistics are exposed in /proc/net/nfdeny (read-only).
 *
 * Kernel baselines: built against 6.8 (Ubuntu HWE) and 6.12 LTS.
 * LAB ONLY: never load this on a production host.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/bitmap.h>
#include <linux/init.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/percpu.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/seq_file.h>
#include <linux/seq_file_net.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>

#define NFDENY_NPORTS	65536

/* One immutable policy snapshot. Replaced as a whole, freed with kfree_rcu(). */
struct nfdeny_policy {
	struct rcu_head rcu;
	DECLARE_BITMAP(in, NFDENY_NPORTS);	/* LOCAL_IN: local service ports */
	DECLARE_BITMAP(out, NFDENY_NPORTS);	/* LOCAL_OUT: remote service ports */
};

/* Per-CPU counters; no atomics or cache-line bouncing on the fast path. */
struct nfdeny_stats {
	u64 inspected;
	u64 dropped_in;
	u64 dropped_out;
	u64 unparsed;	/* truncated or non-first fragments: accepted */
};

/* Per-netns private data, allocated by the netns core (.id/.size). */
struct nfdeny_net {
	struct nfdeny_stats __percpu *stats;
};

static unsigned int nfdeny_net_id __read_mostly;

static struct nfdeny_policy __rcu *nfdeny_policy;
static DEFINE_MUTEX(nfdeny_policy_lock);	/* serializes writers only */

static bool log_drops = true;
module_param(log_drops, bool, 0644);
MODULE_PARM_DESC(log_drops, "Log dropped packets (rate-limited), default Y");

/* ---------------------------------------------------------------------- */
/* Policy update path (process context, may sleep)                         */
/* ---------------------------------------------------------------------- */

enum nfdeny_dir { NFDENY_IN, NFDENY_OUT };

static int nfdeny_set_ports(const char *val, enum nfdeny_dir dir)
{
	struct nfdeny_policy *old, *new;
	unsigned long *dst;
	int ret;

	new = kzalloc(sizeof(*new), GFP_KERNEL);
	if (!new)
		return -ENOMEM;

	mutex_lock(&nfdeny_policy_lock);
	old = rcu_dereference_protected(nfdeny_policy,
					lockdep_is_held(&nfdeny_policy_lock));
	/* Copy-on-write: keep the direction that is not being changed. */
	if (old) {
		bitmap_copy(new->in, old->in, NFDENY_NPORTS);
		bitmap_copy(new->out, old->out, NFDENY_NPORTS);
	}
	dst = (dir == NFDENY_IN) ? new->in : new->out;
	/* "22,23,6000-6063"; an empty string or "\n" clears the list. */
	ret = bitmap_parselist(val, dst, NFDENY_NPORTS);
	if (ret) {
		mutex_unlock(&nfdeny_policy_lock);
		kfree(new);
		return ret;
	}
	rcu_assign_pointer(nfdeny_policy, new);
	mutex_unlock(&nfdeny_policy_lock);

	if (old)
		kfree_rcu(old, rcu);
	pr_info("%s deny-list updated (%u ports)\n",
		dir == NFDENY_IN ? "inbound" : "outbound",
		bitmap_weight(dst, NFDENY_NPORTS));
	return 0;
}

static int nfdeny_get_ports(char *buf, enum nfdeny_dir dir)
{
	const struct nfdeny_policy *p;
	int len = 0;

	rcu_read_lock();
	p = rcu_dereference(nfdeny_policy);
	if (p)
		len = scnprintf(buf, PAGE_SIZE, "%*pbl\n", NFDENY_NPORTS,
				dir == NFDENY_IN ? p->in : p->out);
	else
		len = scnprintf(buf, PAGE_SIZE, "\n");
	rcu_read_unlock();
	return len;
}

static int in_ports_set(const char *val, const struct kernel_param *kp)
{
	return nfdeny_set_ports(val, NFDENY_IN);
}

static int in_ports_get(char *buf, const struct kernel_param *kp)
{
	return nfdeny_get_ports(buf, NFDENY_IN);
}

static int out_ports_set(const char *val, const struct kernel_param *kp)
{
	return nfdeny_set_ports(val, NFDENY_OUT);
}

static int out_ports_get(char *buf, const struct kernel_param *kp)
{
	return nfdeny_get_ports(buf, NFDENY_OUT);
}

static const struct kernel_param_ops in_ports_ops = {
	.set = in_ports_set,
	.get = in_ports_get,
};

static const struct kernel_param_ops out_ports_ops = {
	.set = out_ports_set,
	.get = out_ports_get,
};

/* 0600: only root (with write access to sysfs) may read or change the lists. */
module_param_cb(in_ports, &in_ports_ops, NULL, 0600);
MODULE_PARM_DESC(in_ports, "Inbound destination ports to drop, e.g. 23,6000-6063");
module_param_cb(out_ports, &out_ports_ops, NULL, 0600);
MODULE_PARM_DESC(out_ports, "Outbound destination ports to drop, e.g. 25,4444");

/* ---------------------------------------------------------------------- */
/* Fast path (softirq or process context, under rcu_read_lock)             */
/* ---------------------------------------------------------------------- */

/*
 * Return the L4 header offset and protocol, or -1 if the packet carries no
 * parsable TCP/UDP header (other protocol, malformed, non-first fragment).
 */
static int nfdeny_l4(struct sk_buff *skb, u8 pf, u8 *proto)
{
	if (pf == NFPROTO_IPV4) {
		const struct iphdr *iph = ip_hdr(skb);

		/* Non-first fragments have no L4 header. */
		if (iph->frag_off & htons(IP_OFFSET))
			return -1;
		*proto = iph->protocol;
		return skb_network_offset(skb) + ip_hdrlen(skb);
	}
#if IS_ENABLED(CONFIG_IPV6)
	if (pf == NFPROTO_IPV6) {
		__be16 frag_off;
		u8 nexthdr = ipv6_hdr(skb)->nexthdr;
		int off;

		off = ipv6_skip_exthdr(skb,
				       skb_network_offset(skb) +
				       sizeof(struct ipv6hdr),
				       &nexthdr, &frag_off);
		if (off < 0)
			return -1;
		/* Offset bits are the upper 13 bits; 0 means first fragment. */
		if (frag_off & htons(~0x7))
			return -1;
		*proto = nexthdr;
		return off;
	}
#endif
	return -1;
}

static unsigned int nfdeny_hook(void *priv, struct sk_buff *skb,
				const struct nf_hook_state *state)
{
	struct nfdeny_net *nn = net_generic(state->net, nfdeny_net_id);
	const struct nfdeny_policy *p;
	struct {
		__be16 sport;
		__be16 dport;
	} _ports, *ports;
	const unsigned long *list;
	bool inbound = state->hook == NF_INET_LOCAL_IN;
	u16 dport;
	u8 proto;
	int off;

	this_cpu_inc(nn->stats->inspected);

	/* Caller (nf_hook) holds rcu_read_lock(). */
	p = rcu_dereference(nfdeny_policy);
	if (!p)
		return NF_ACCEPT;

	off = nfdeny_l4(skb, state->pf, &proto);
	if (off < 0 || (proto != IPPROTO_TCP && proto != IPPROTO_UDP))
		goto unparsed;

	/*
	 * TCP and UDP both start with sport/dport. skb_header_pointer() copies
	 * into _ports if the bytes are not in the linear area, and returns NULL
	 * if the packet is too short: never dereference skb->data + off blindly.
	 */
	ports = skb_header_pointer(skb, off, sizeof(_ports), &_ports);
	if (!ports)
		goto unparsed;

	dport = ntohs(ports->dport);
	list = inbound ? p->in : p->out;
	if (likely(!test_bit(dport, list)))
		return NF_ACCEPT;

	if (inbound)
		this_cpu_inc(nn->stats->dropped_in);
	else
		this_cpu_inc(nn->stats->dropped_out);

	if (READ_ONCE(log_drops)) {
		if (state->pf == NFPROTO_IPV4)
			pr_info_ratelimited("drop %s %s %pI4 -> %pI4:%u\n",
					    inbound ? "in" : "out",
					    proto == IPPROTO_TCP ? "tcp" : "udp",
					    &ip_hdr(skb)->saddr,
					    &ip_hdr(skb)->daddr, dport);
		else
			pr_info_ratelimited("drop %s %s %pI6c -> [%pI6c]:%u\n",
					    inbound ? "in" : "out",
					    proto == IPPROTO_TCP ? "tcp" : "udp",
					    &ipv6_hdr(skb)->saddr,
					    &ipv6_hdr(skb)->daddr, dport);
	}
	/*
	 * NF_DROP frees the skb. On LOCAL_OUT the sending syscall sees -EPERM
	 * (nf_hook_slow() maps a plain NF_DROP to -EPERM); on LOCAL_IN the
	 * remote peer sees nothing (silent drop, TCP retransmits until timeout).
	 */
	return NF_DROP;

unparsed:
	this_cpu_inc(nn->stats->unparsed);
	return NF_ACCEPT;
}

/*
 * Priority NF_IP_PRI_FILTER + 1: runs after the default nftables/iptables
 * "filter" chains (priority 0) and after conntrack (-200) and defrag (-400),
 * so it sees reassembled packets and cannot be bypassed by fragmentation.
 * A packet already dropped by nftables never reaches this hook; an nftables
 * "accept" verdict does NOT skip it (accept only ends that base chain).
 */
static const struct nf_hook_ops nfdeny_ops[] = {
	{
		.hook		= nfdeny_hook,
		.pf		= NFPROTO_IPV4,
		.hooknum	= NF_INET_LOCAL_IN,
		.priority	= NF_IP_PRI_FILTER + 1,
	},
	{
		.hook		= nfdeny_hook,
		.pf		= NFPROTO_IPV4,
		.hooknum	= NF_INET_LOCAL_OUT,
		.priority	= NF_IP_PRI_FILTER + 1,
	},
#if IS_ENABLED(CONFIG_IPV6)
	{
		.hook		= nfdeny_hook,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_LOCAL_IN,
		.priority	= NF_IP6_PRI_FILTER + 1,
	},
	{
		.hook		= nfdeny_hook,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_LOCAL_OUT,
		.priority	= NF_IP6_PRI_FILTER + 1,
	},
#endif
};

/* ---------------------------------------------------------------------- */
/* /proc/net/nfdeny (per netns)                                            */
/* ---------------------------------------------------------------------- */

static int nfdeny_stats_show(struct seq_file *m, void *v)
{
	struct net *net = seq_file_single_net(m);
	struct nfdeny_net *nn = net_generic(net, nfdeny_net_id);
	struct nfdeny_stats sum = { };
	int cpu;

	for_each_possible_cpu(cpu) {
		const struct nfdeny_stats *s = per_cpu_ptr(nn->stats, cpu);

		sum.inspected += READ_ONCE(s->inspected);
		sum.dropped_in += READ_ONCE(s->dropped_in);
		sum.dropped_out += READ_ONCE(s->dropped_out);
		sum.unparsed += READ_ONCE(s->unparsed);
	}
	seq_printf(m, "inspected %llu\ndropped_in %llu\ndropped_out %llu\nunparsed %llu\n",
		   sum.inspected, sum.dropped_in, sum.dropped_out, sum.unparsed);
	return 0;
}

/* ---------------------------------------------------------------------- */
/* pernet lifecycle                                                        */
/* ---------------------------------------------------------------------- */

static int __net_init nfdeny_net_init(struct net *net)
{
	struct nfdeny_net *nn = net_generic(net, nfdeny_net_id);
	int ret;

	nn->stats = alloc_percpu(struct nfdeny_stats);
	if (!nn->stats)
		return -ENOMEM;

	if (!proc_create_net_single("nfdeny", 0444, net->proc_net,
				    nfdeny_stats_show, NULL)) {
		ret = -ENOMEM;
		goto err_stats;
	}

	/* Register last: the hook may run as soon as this returns. */
	ret = nf_register_net_hooks(net, nfdeny_ops, ARRAY_SIZE(nfdeny_ops));
	if (ret)
		goto err_proc;
	return 0;

err_proc:
	remove_proc_entry("nfdeny", net->proc_net);
err_stats:
	free_percpu(nn->stats);
	return ret;
}

static void __net_exit nfdeny_net_pre_exit(struct net *net)
{
	/* Stop new invocations; readers already inside may still run. */
	nf_unregister_net_hooks(net, nfdeny_ops, ARRAY_SIZE(nfdeny_ops));
}

static void __net_exit nfdeny_net_exit(struct net *net)
{
	struct nfdeny_net *nn = net_generic(net, nfdeny_net_id);

	/*
	 * The netns core calls synchronize_rcu() between .pre_exit and .exit,
	 * so no hook invocation can still reference nn->stats here.
	 * remove_proc_entry() waits for in-flight readers of the proc file.
	 */
	remove_proc_entry("nfdeny", net->proc_net);
	free_percpu(nn->stats);
}

static struct pernet_operations nfdeny_net_ops = {
	.init		= nfdeny_net_init,
	.pre_exit	= nfdeny_net_pre_exit,
	.exit		= nfdeny_net_exit,
	.id		= &nfdeny_net_id,
	.size		= sizeof(struct nfdeny_net),
};

static int __init nfdeny_init(void)
{
	int ret;

	/* Runs init for init_net and every existing netns, then for new ones. */
	ret = register_pernet_subsys(&nfdeny_net_ops);
	if (ret)
		return ret;
	pr_info("loaded (priority %d, %zu hooks per netns)\n",
		NF_IP_PRI_FILTER + 1, ARRAY_SIZE(nfdeny_ops));
	return 0;
}

static void __exit nfdeny_exit(void)
{
	struct nfdeny_policy *p;

	unregister_pernet_subsys(&nfdeny_net_ops);

	/*
	 * No hook remains registered and unregister_pernet_subsys() went through
	 * synchronize_rcu(): nobody can still dereference the policy. Earlier
	 * snapshots queued with kfree_rcu() are freed by core code, which does
	 * not call back into this module, so no rcu_barrier() is needed.
	 */
	p = rcu_dereference_protected(nfdeny_policy, 1);
	RCU_INIT_POINTER(nfdeny_policy, NULL);
	kfree(p);
	pr_info("unloaded\n");
}

module_init(nfdeny_init);
module_exit(nfdeny_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Per-netns IPv4/IPv6 destination-port deny-list (teaching example)");
MODULE_AUTHOR("Linux Kernel Security & System Hardening authors");
