// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * connect_allowlist.bpf.c — destination allowlist at connect()/sendmsg() time
 * with BPF_PROG_TYPE_CGROUP_SOCK_ADDR.
 *
 * Hooks (kernel/bpf/cgroup.c: __cgroup_bpf_run_filter_sock_addr()):
 *   cgroup/connect4, cgroup/connect6  : connect(2) on TCP and UDP sockets
 *                                       (kernel 4.17)
 *   cgroup/sendmsg4, cgroup/sendmsg6  : sendmsg/sendto with an explicit
 *                                       destination on UNCONNECTED UDP
 *                                       sockets (kernel 4.18)
 * Without the sendmsg hooks, a process could bypass a connect-only policy
 * simply by calling sendto() on an unconnected UDP socket.
 *
 * Return 1 = allow, 0 = deny: the syscall fails with EPERM before any packet
 * is built. Because the decision is taken on the syscall arguments in the
 * caller's context, the program can attribute it to a PID/comm, which packet
 * hooks (XDP/tc/netfilter) cannot do reliably.
 *
 * Limitations: raw sockets, AF_PACKET and connected UDP sendmsg are not
 * mediated by these hooks (pair with cgroup_skb egress or seccomp/LSM);
 * TCP Fast Open sendmsg(MSG_FASTOPEN) goes through the connect hook path in
 * recent kernels [VERIFY: TFO and BPF_CGROUP_INET4_CONNECT].
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "fw_common.h"
#include "connect_allowlist.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct dest_key);
	__type(value, __u8);
} allowlist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 * 1024);
} deny_events SEC(".maps");

static __always_inline int allowed(struct dest_key *k)
{
	__u16 port = k->port;
	__u8 proto = k->proto;

	if (bpf_map_lookup_elem(&allowlist, k))
		return 1;
	k->port = 0;				/* address, any port */
	if (bpf_map_lookup_elem(&allowlist, k))
		return 1;
	k->port = port;
	k->proto = 0;				/* address+port, any proto */
	if (bpf_map_lookup_elem(&allowlist, k))
		return 1;
	k->proto = proto;
	return 0;
}

static __always_inline int deny(const struct dest_key *k, __u8 hook)
{
	struct deny_event *e = bpf_ringbuf_reserve(&deny_events, sizeof(*e), 0);

	if (e) {
		e->ts_ns = bpf_ktime_get_ns();
		e->pid = bpf_get_current_pid_tgid() >> 32;
		e->family = k->family;
		e->proto = k->proto;
		e->port = k->port;
		e->addr[0] = k->addr[0];
		e->addr[1] = k->addr[1];
		e->addr[2] = k->addr[2];
		e->addr[3] = k->addr[3];
		e->hook = hook;
		bpf_get_current_comm(e->comm, sizeof(e->comm));
		bpf_ringbuf_submit(e, 0);
	}
	return 0;
}

static __always_inline int check4(struct bpf_sock_addr *ctx, __u8 hook)
{
	struct dest_key k = {};

	k.family = 4;
	k.proto = ctx->protocol;
	k.port = (__u16)ctx->user_port;		/* network order in low 16 bits */
	k.addr[0] = ctx->user_ip4;
	return allowed(&k) ? 1 : deny(&k, hook);
}

static __always_inline int check6(struct bpf_sock_addr *ctx, __u8 hook)
{
	struct dest_key k = {};

	k.family = 6;
	k.proto = ctx->protocol;
	k.port = (__u16)ctx->user_port;
	k.addr[0] = ctx->user_ip6[0];
	k.addr[1] = ctx->user_ip6[1];
	k.addr[2] = ctx->user_ip6[2];
	k.addr[3] = ctx->user_ip6[3];
	return allowed(&k) ? 1 : deny(&k, hook);
}

SEC("cgroup/connect4")
int allow_connect4(struct bpf_sock_addr *ctx) { return check4(ctx, 0); }

SEC("cgroup/connect6")
int allow_connect6(struct bpf_sock_addr *ctx) { return check6(ctx, 0); }

SEC("cgroup/sendmsg4")
int allow_sendmsg4(struct bpf_sock_addr *ctx) { return check4(ctx, 1); }

SEC("cgroup/sendmsg6")
int allow_sendmsg6(struct bpf_sock_addr *ctx) { return check6(ctx, 1); }
