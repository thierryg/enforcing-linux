// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * nf_filter.bpf.c — a BPF_PROG_TYPE_NETFILTER program (kernel 6.4).
 *
 * The program is attached as a netfilter hook through a BPF link
 * (BPF_LINK_TYPE_NETFILTER, net/netfilter/nf_bpf_link.c), i.e. it is
 * registered with nf_register_net_hook() like any nf_hook_ops and runs from
 * nf_hook_slow() at the chosen family/hook/priority, interleaved with
 * nftables/iptables base chains by priority. It returns a netfilter verdict;
 * the verifier only accepts NF_DROP (0) or NF_ACCEPT (1)
 * (kernel/bpf/verifier.c: check_return_code()).
 *
 * Unlike XDP/tc it runs AFTER defragmentation and, at priority > -200,
 * after conntrack (NF_IP_PRI_CONNTRACK = -200), so it can rely on
 * reassembled packets. The context is struct bpf_nf_ctx { state, skb };
 * at the IPv4/IPv6 hooks skb->data points at the network header. Packet
 * bytes are read through an skb dynptr (bpf_dynptr_from_skb() kfunc,
 * kernel 6.4 for netfilter programs [VERIFY: exact version dynptr-from-skb
 * became available to BPF_PROG_TYPE_NETFILTER]).
 *
 * Policy (demo): drop inbound TCP to `blocked_port` and count verdicts.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "fw_common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define NF_DROP		0
#define NF_ACCEPT	1
#define NFPROTO_IPV4	2

extern int bpf_dynptr_from_skb(struct __sk_buff *skb, __u64 flags,
			       struct bpf_dynptr *ptr__uninit) __ksym;
extern void *bpf_dynptr_slice(const struct bpf_dynptr *ptr, __u32 offset,
			      void *buffer, __u32 buffer__szk) __ksym;

const volatile __u16 blocked_port = 23;	/* telnet, host order */

/* Per-path counters, so that `bpftool map dump name nfstats` explains
 * every verdict. */
enum nf_path {
	NFP_ACCEPT_NOT_IPV4 = 0,
	NFP_ACCEPT_NO_DYNPTR,
	NFP_ACCEPT_NOT_TCP,
	NFP_ACCEPT_OTHER_PORT,
	NFP_DROP_BAD_IHL,
	NFP_DROP_PORT,
	NFP_MAX,
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, NFP_MAX);
	__type(key, __u32);
	__type(value, __u64);
} nfstats SEC(".maps");

static __always_inline int verdict(__u32 path, int v)
{
	__u64 *c = bpf_map_lookup_elem(&nfstats, &path);

	if (c)
		*c += 1;
	return v;
}

SEC("netfilter")
int nf_block_port(struct bpf_nf_ctx *ctx)
{
	struct sk_buff *skb = ctx->skb;
	const struct iphdr *iph;
	const struct tcphdr *th;
	struct bpf_dynptr ptr;
	__u8 ipbuf[sizeof(struct iphdr)];
	__u8 tcpbuf[sizeof(struct tcphdr)];
	__u32 ihl;

	if (ctx->state->pf != NFPROTO_IPV4)
		return verdict(NFP_ACCEPT_NOT_IPV4, NF_ACCEPT);
	if (bpf_dynptr_from_skb((struct __sk_buff *)skb, 0, &ptr))
		return verdict(NFP_ACCEPT_NO_DYNPTR, NF_ACCEPT);
	iph = bpf_dynptr_slice(&ptr, 0, ipbuf, sizeof(ipbuf));
	if (!iph || iph->protocol != IPPROTO_TCP)
		return verdict(NFP_ACCEPT_NOT_TCP, NF_ACCEPT);
	ihl = iph->ihl * 4;
	if (ihl < sizeof(*iph))
		return verdict(NFP_DROP_BAD_IHL, NF_DROP);
	th = bpf_dynptr_slice(&ptr, ihl, tcpbuf, sizeof(tcpbuf));
	if (!th)
		return verdict(NFP_ACCEPT_NOT_TCP, NF_ACCEPT);
	if (bpf_ntohs(th->dest) == blocked_port)
		return verdict(NFP_DROP_PORT, NF_DROP);
	return verdict(NFP_ACCEPT_OTHER_PORT, NF_ACCEPT);
}
