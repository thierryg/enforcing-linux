// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * drop_reasons.bpf.c — histogram of sk_buff drops by drop reason.
 *
 * Attach point: tracepoint skb:kfree_skb (include/trace/events/skb.h). Since
 * kernel 5.17 the event carries `enum skb_drop_reason reason`
 * (include/net/dropreason-core.h in 6.4+), filled by kfree_skb_reason()
 * call sites such as netfilter (SKB_DROP_REASON_NETFILTER_DROP), the TCP
 * stack (TCP_INVALID_SEQUENCE, ...), rp_filter (IP_RPFILTER), XDP generic,
 * tc (TC_INGRESS/TC_EGRESS), etc.
 *
 * Why this matters for security monitoring: it tells you *where* a packet
 * died (firewall vs. checksum vs. socket backlog full vs. no socket) without
 * enabling firewall logging, and without being able to influence the verdict.
 *
 * A per-CPU array indexed by reason keeps the hot path lock-free; a second
 * map counts drops per L3 protocol. Reason names are resolved in user space
 * from the running kernel's BTF (enum skb_drop_reason), so the tool needs no
 * hard-coded table.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "drop_reasons.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Skip SKB_DROP_REASON_NOT_SPECIFIED (2) noise if set by the loader. */
const volatile __u8 skip_not_specified = 0;

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, DROP_HIST_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} reason_hist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 64);
	__type(key, __u16);		/* skb->protocol, network order */
	__type(value, __u64);
} proto_hist SEC(".maps");

SEC("tracepoint/skb/kfree_skb")
int handle_kfree_skb(struct trace_event_raw_kfree_skb *ctx)
{
	__u32 reason = 0;
	__u16 proto;
	__u64 *v, one = 1;

	/* The `reason` field does not exist before 5.17: CO-RE guard. */
	if (bpf_core_field_exists(ctx->reason))
		reason = (__u32)ctx->reason;	/* direct ctx load, CO-RE relocated */
	if (skip_not_specified && reason == 2)
		return 0;
	if (reason >= DROP_HIST_SLOTS)
		reason = DROP_HIST_SLOTS - 1;
	v = bpf_map_lookup_elem(&reason_hist, &reason);
	if (v)
		*v += 1;

	proto = ctx->protocol;
	v = bpf_map_lookup_elem(&proto_hist, &proto);
	if (v)
		*v += 1;
	else
		bpf_map_update_elem(&proto_hist, &proto, &one, BPF_NOEXIST);
	return 0;
}
