// SPDX-License-Identifier: GPL-2.0
/*
 * connect_guard.bpf.c - BPF LSM program on the socket_connect hook.
 *
 * Denies connect(2) (and the implicit connect of sendto/sendmsg on TCP fast
 * open paths that go through security_socket_connect()) to destination
 * addresses inside a deny list of IPv4/IPv6 CIDRs, optionally only for tasks
 * inside a given cgroup v2 subtree.
 *
 * Hook signature (include/linux/lsm_hook_defs.h):
 *   LSM_HOOK(int, 0, socket_connect, struct socket *sock,
 *            struct sockaddr *address, int addrlen)
 * BPF LSM programs receive the hook arguments plus the return value of the
 * previous BPF LSM program on the same hook ("ret"), see
 * Documentation/bpf/prog_lsm.rst.
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "connect_guard.h"

#define AF_INET		2
#define AF_INET6	10
#define EPERM		1

char LICENSE[] SEC("license") = "GPL";

/* Set by the loader before load (skeleton rodata). */
const volatile bool restrict_to_cgroup = false;

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct cg_v4_key);
	__type(value, __u8);
	__uint(max_entries, CG_MAX_RULES);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} deny_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct cg_v6_key);
	__type(value, __u8);
	__uint(max_entries, CG_MAX_RULES);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} deny_v6 SEC(".maps");

/* Slot 0 holds the target cgroup (an fd written by user space). */
struct {
	__uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 1);
} target_cgroup SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline void report(__u16 family, __u16 port, const void *addr,
				   __u32 alen)
{
	struct cg_event *e;
	__u64 uid_gid = bpf_get_current_uid_gid();

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return;	/* never fail-open on the decision because of logging */
	__builtin_memset(e, 0, sizeof(*e));
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = (__u32)uid_gid;
	e->family = family;
	e->port = port;
	if (alen > sizeof(e->addr))
		alen = sizeof(e->addr);
	bpf_probe_read_kernel(e->addr, alen, addr);
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
}

static __always_inline bool is_v4_mapped(const __u8 *a)
{
	int i;

	for (i = 0; i < 10; i++)
		if (a[i])
			return false;
	return a[10] == 0xff && a[11] == 0xff;
}

SEC("lsm/socket_connect")
int BPF_PROG(guard_connect, struct socket *sock, struct sockaddr *address,
	     int addrlen, int ret)
{
	__u16 family;

	/* An earlier BPF LSM program already denied: keep its verdict. */
	if (ret != 0)
		return ret;

	if (restrict_to_cgroup &&
	    bpf_current_task_under_cgroup(&target_cgroup, 0) != 1)
		return 0;

	family = BPF_CORE_READ(address, sa_family);

	if (family == AF_INET) {
		struct sockaddr_in *sin = (struct sockaddr_in *)address;
		struct cg_v4_key key = { .prefixlen = 32 };

		if (addrlen < (int)sizeof(struct sockaddr_in))
			return 0;	/* the protocol code will reject it */
		bpf_probe_read_kernel(key.addr, sizeof(key.addr),
				      &sin->sin_addr.s_addr);
		if (bpf_map_lookup_elem(&deny_v4, &key)) {
			report(AF_INET, bpf_ntohs(BPF_CORE_READ(sin, sin_port)),
			       key.addr, sizeof(key.addr));
			return -EPERM;
		}
	} else if (family == AF_INET6) {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)address;
		struct cg_v6_key key = { .prefixlen = 128 };

		if (addrlen < (int)sizeof(struct sockaddr_in6))
			return 0;
		bpf_probe_read_kernel(key.addr, sizeof(key.addr),
				      &sin6->sin6_addr);
		/*
		 * IPv4-mapped IPv6 (::ffff:a.b.c.d) on a dual-stack AF_INET6
		 * socket reaches IPv4 destinations: check it against the IPv4
		 * deny list too, otherwise the v4 rules are trivially bypassed.
		 */
		if (is_v4_mapped(key.addr)) {
			struct cg_v4_key k4 = { .prefixlen = 32 };

			__builtin_memcpy(k4.addr, &key.addr[12], 4);
			if (bpf_map_lookup_elem(&deny_v4, &k4)) {
				report(AF_INET6,
				       bpf_ntohs(BPF_CORE_READ(sin6, sin6_port)),
				       key.addr, sizeof(key.addr));
				return -EPERM;
			}
		}
		if (bpf_map_lookup_elem(&deny_v6, &key)) {
			report(AF_INET6,
			       bpf_ntohs(BPF_CORE_READ(sin6, sin6_port)),
			       key.addr, sizeof(key.addr));
			return -EPERM;
		}
	}
	return 0;
}
