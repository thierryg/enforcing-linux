// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * trace_connect.bpf.c — observe outbound TCP connection attempts (IPv4+IPv6).
 *
 * Attach point: fentry on net/ipv4/tcp_output.c: tcp_connect(), which both
 * tcp_v4_connect() and tcp_v6_connect() call after route lookup, source-port
 * selection and the transition to SYN_SENT, right before the SYN is built.
 * At that point the 4-tuple in struct sock_common is final, so there is no
 * user-memory TOCTOU (contrast with a sys_enter_connect probe, which would
 * read a struct sockaddr from user memory that another thread can change).
 *
 * fentry uses a BPF trampoline (kernel 5.5, x86_64; arm64 6.0) and reads
 * arguments as typed BTF pointers — no bpf_probe_read needed for sk fields.
 *
 * OBSERVATION ONLY. To *block* connections use cgroup/connect4|6
 * (examples/ebpf/cgroup-06-connect-allowlist), BPF LSM socket_connect
 * (examples/ebpf/lsm-01-connect-cidr), Landlock ABI v4, or nftables output.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "trace_connect.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define AF_INET_  2
#define AF_INET6_ 10

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

SEC("fentry/tcp_connect")
int BPF_PROG(trace_tcp_connect, struct sock *sk)
{
	struct connect_event *e;
	__u16 family = sk->__sk_common.skc_family;

	if (family != AF_INET_ && family != AF_INET6_)
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->ts_ns = bpf_ktime_get_ns();
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->family = family;
	e->dport = bpf_ntohs(sk->__sk_common.skc_dport);
	e->sport = sk->__sk_common.skc_num;	/* already host order */
	if (family == AF_INET_) {
		__builtin_memcpy(e->saddr, &sk->__sk_common.skc_rcv_saddr, 4);
		__builtin_memcpy(e->daddr, &sk->__sk_common.skc_daddr, 4);
	} else {
		BPF_CORE_READ_INTO(&e->saddr, sk, __sk_common.skc_v6_rcv_saddr);
		BPF_CORE_READ_INTO(&e->daddr, sk, __sk_common.skc_v6_daddr);
	}
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}
