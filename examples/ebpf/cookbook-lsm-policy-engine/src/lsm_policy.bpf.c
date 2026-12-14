// SPDX-License-Identifier: GPL-2.0-only
/*
 * lsm_policy.bpf.c - a map-driven BPF LSM policy engine (KRSI, BPF_LSM_MAC).
 *
 * Hooks (signatures verified in include/linux/lsm_hook_defs.h at v6.8 and
 * v6.12; every BPF LSM program receives one extra trailing "int ret"):
 *   lsm/bprm_check_security  deny exec of a file identified by {dev, ino}
 *   lsm/file_open            deny open of a file identified by {dev, ino}
 *   lsm/socket_connect       deny connect() to IPv4/IPv6 CIDR (+ ports)
 *   lsm/task_kill            protect selected TGIDs from user signals
 *
 * Policy lives in pinned maps under /sys/fs/bpf/cookbook_lsm/ and is edited
 * at run time by lsmctl. Verdicts are 0, -EACCES or -EPERM only: since
 * v6.12 the verifier rejects LSM programs whose return value can fall
 * outside [-MAX_ERRNO, 0] (kernel/bpf/bpf_lsm.c:bpf_lsm_get_retval_range()).
 *
 * The license MUST be GPL-compatible: bpf_lsm_verify_prog() refuses others.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#include "lsm_policy.h"

/* UAPI macros are not part of BTF, so vmlinux.h does not carry them. */
#define EPERM		1
#define EACCES		13
#define AF_UNSPEC	0
#define AF_INET		2
#define AF_INET6	10

char LICENSE[] SEC("license") = "GPL";

/* ---------------------------------------------------------------- maps -- */

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct lsmpol_config);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} lsmpol_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct inode_key);
	__type(value, struct file_rule);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} exec_deny SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct inode_key);
	__type(value, struct file_rule);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} open_deny SEC(".maps");

/* LPM tries require BPF_F_NO_PREALLOC. */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__type(key, struct lpm_v4_key);
	__type(value, struct net_rule);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} net_deny_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__type(key, struct lpm_v6_key);
	__type(value, struct net_rule);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} net_deny_v6 SEC(".maps");

/* cgroup v2 ids (kernfs node id == inode number of the cgroup directory). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} scoped_cgroups SEC(".maps");

/* TGIDs that scoped tasks may not signal. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} protected_tgids SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, LSMPOL_HOOK_MAX);
	__type(key, __u32);
	__type(value, struct lsmpol_stats);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);	/* power of two, page multiple */
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} events SEC(".maps");

/* ------------------------------------------------------------- helpers -- */

static __always_inline struct lsmpol_config *get_config(void)
{
	__u32 zero = 0;

	/* ARRAY lookups of an in-range index never return NULL, but the
	 * verifier does not know that: callers still check the pointer.
	 */
	return bpf_map_lookup_elem(&lsmpol_cfg, &zero);
}

/* Is the current task subject to the scoped (connect/kill) rules? */
static __always_inline bool in_scope(const struct lsmpol_config *cfg,
				     __u64 cgid)
{
	if (cfg->scope == LSMPOL_SCOPE_ALL)
		return true;
	return bpf_map_lookup_elem(&scoped_cgroups, &cgid) != NULL;
}

static __always_inline void count(__u32 hook, bool denied, bool dropped)
{
	struct lsmpol_stats *s = bpf_map_lookup_elem(&stats, &hook);

	if (!s)
		return;
	/* Per-CPU value: plain increments are race-free. */
	s->matched++;
	if (denied)
		s->denied++;
	if (dropped)
		s->rb_dropped++;
}

/*
 * Turn a match into a verdict: account it, emit an event, and return the
 * errno only in enforce mode. Each hook fills the union itself after
 * reserving, so nothing large is built on the 512-byte BPF stack.
 */
static __always_inline struct lsmpol_event *
event_start(__u32 hook, __s32 verdict, __u64 cgid)
{
	struct lsmpol_event *e;
	__u64 id;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return NULL;

	id = bpf_get_current_pid_tgid();
	e->ts_ns = bpf_ktime_get_boot_ns();
	e->cgroup_id = cgid;
	e->pid = (__u32)id;
	e->tgid = id >> 32;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->hook = hook;
	e->verdict = verdict;
	e->pad = 0;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	/* Reserved ring-buffer memory is not zeroed: clear the union so the
	 * bytes a given hook does not fill never carry stale record data.
	 */
	__builtin_memset(&e->u, 0, sizeof(e->u));
	return e;
}

static __always_inline int verdict_for(const struct lsmpol_config *cfg,
				       int err)
{
	return cfg->mode == LSMPOL_MODE_ENFORCE ? -err : 0;
}

/* Common path for the two inode-keyed hooks. */
static __always_inline int check_file(void *map, struct file *file,
				      __u32 hook, int err)
{
	struct lsmpol_config *cfg;
	struct file_rule *rule;
	struct lsmpol_event *e;
	struct inode_key key;
	struct inode *inode;
	__u64 cgid;
	int verdict;

	if (!file)
		return 0;

	/* CO-RE reads: offsets are relocated against the running kernel's
	 * BTF at load time (preserve_access_index from vmlinux.h).
	 */
	inode = BPF_CORE_READ(file, f_inode);
	if (!inode)
		return 0;
	key.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	key.ino = BPF_CORE_READ(inode, i_ino);

	rule = bpf_map_lookup_elem(map, &key);
	if (!rule)
		return 0;

	cgid = bpf_get_current_cgroup_id();
	if (rule->cgroup_id && rule->cgroup_id != cgid)
		return 0;

	cfg = get_config();
	if (!cfg)
		return 0;	/* fail-open: see the cookbook, 31.2 */

	verdict = verdict_for(cfg, err);
	e = event_start(hook, verdict, cgid);
	if (e) {
		e->u.file = key;
		bpf_ringbuf_submit(e, 0);
	}
	count(hook, verdict != 0, e == NULL);
	return verdict;
}

/* --------------------------------------------------------------- hooks -- */

SEC("lsm/bprm_check_security")
int BPF_PROG(lsmpol_exec, struct linux_binprm *bprm, int ret)
{
	/* An earlier BPF LSM program on this hook already denied. */
	if (ret != 0)
		return ret;

	/* bprm->file is the binary for the current binfmt pass: for a
	 * "#!" script the hook runs again with the interpreter.
	 */
	return check_file(&exec_deny, BPF_CORE_READ(bprm, file),
			  LSMPOL_HOOK_EXEC, EACCES);
}

SEC("lsm/file_open")
int BPF_PROG(lsmpol_open, struct file *file, int ret)
{
	if (ret != 0)
		return ret;
	return check_file(&open_deny, file, LSMPOL_HOOK_OPEN, EACCES);
}

static __always_inline bool port_match(const struct net_rule *r, __u16 port)
{
	int i;

	if (r->nports == 0)
		return true;
	/* Bounded loop: accepted by the verifier since v5.3. */
	for (i = 0; i < LSMPOL_MAX_PORTS; i++) {
		if (i >= r->nports)
			break;
		if (r->ports[i] == port)
			return true;
	}
	return false;
}

SEC("lsm/socket_connect")
int BPF_PROG(lsmpol_connect, struct socket *sock, struct sockaddr *address,
	     int addrlen, int ret)
{
	struct lsmpol_config *cfg;
	struct lsmpol_event *e;
	struct net_rule *rule = NULL;
	__u8 addr[16] = {};
	__u16 family = 0, port = 0, evfam;
	__u64 cgid;
	int verdict;

	if (ret != 0)
		return ret;

	/* "address" is the kernel copy made by move_addr_to_kernel(), but
	 * its length is caller-controlled: check addrlen before every read.
	 */
	if (addrlen < (int)sizeof(family))
		return 0;
	if (bpf_probe_read_kernel(&family, sizeof(family), &address->sa_family))
		return 0;

	cfg = get_config();
	if (!cfg)
		return 0;
	cgid = bpf_get_current_cgroup_id();
	if (!in_scope(cfg, cgid))
		return 0;

	if (family == AF_INET) {
		struct sockaddr_in sin;
		struct lpm_v4_key k4 = { .prefixlen = 32 };

		if (addrlen < (int)sizeof(sin))
			return 0;	/* the protocol will reject it */
		if (bpf_probe_read_kernel(&sin, sizeof(sin), address))
			return 0;
		__builtin_memcpy(k4.addr, &sin.sin_addr.s_addr, 4);
		__builtin_memcpy(addr, k4.addr, 4);
		port = bpf_ntohs(sin.sin_port);
		rule = bpf_map_lookup_elem(&net_deny_v4, &k4);
		evfam = AF_INET;
	} else if (family == AF_INET6) {
		struct sockaddr_in6 sin6;
		const __u8 *a;

		if (addrlen < (int)sizeof(sin6))
			return 0;
		if (bpf_probe_read_kernel(&sin6, sizeof(sin6), address))
			return 0;
		a = sin6.sin6_addr.in6_u.u6_addr8;
		port = bpf_ntohs(sin6.sin6_port);

		/* ::ffff:a.b.c.d on a dual-stack AF_INET6 socket reaches an
		 * IPv4 peer: evaluate it against the IPv4 rules, otherwise
		 * "deny 10.0.0.0/8" is bypassed by connect(::ffff:10.0.0.1).
		 */
		if (a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0 &&
		    a[4] == 0 && a[5] == 0 && a[6] == 0 && a[7] == 0 &&
		    a[8] == 0 && a[9] == 0 && a[10] == 0xff && a[11] == 0xff) {
			struct lpm_v4_key k4 = { .prefixlen = 32 };

			__builtin_memcpy(k4.addr, &a[12], 4);
			__builtin_memcpy(addr, k4.addr, 4);
			rule = bpf_map_lookup_elem(&net_deny_v4, &k4);
			evfam = AF_INET;
		} else {
			struct lpm_v6_key k6 = { .prefixlen = 128 };

			__builtin_memcpy(k6.addr, a, 16);
			__builtin_memcpy(addr, a, 16);
			rule = bpf_map_lookup_elem(&net_deny_v6, &k6);
			evfam = AF_INET6;
		}
	} else {
		/* AF_UNSPEC (dissolve association), AF_UNIX, AF_NETLINK...
		 * are out of scope and always allowed.
		 */
		return 0;
	}

	if (!rule || !port_match(rule, port))
		return 0;

	verdict = verdict_for(cfg, EACCES);
	e = event_start(LSMPOL_HOOK_CONNECT, verdict, cgid);
	if (e) {
		e->u.net.family = evfam;
		e->u.net.port = port;
		__builtin_memcpy(e->u.net.addr, addr, 16);
		bpf_ringbuf_submit(e, 0);
	}
	count(LSMPOL_HOOK_CONNECT, verdict != 0, e == NULL);
	return verdict;
}

SEC("lsm/task_kill")
int BPF_PROG(lsmpol_kill, struct task_struct *p, struct kernel_siginfo *info,
	     int sig, const struct cred *cred, int ret)
{
	struct lsmpol_config *cfg;
	struct lsmpol_event *e;
	__u32 tgid;
	__u64 cgid;
	int verdict;

	if (ret != 0)
		return ret;

	/* Signal 0 only probes for existence; allowing it keeps tools such as
	 * "kill -0" and pidfd liveness checks working. Kernel-generated
	 * signals never get here: check_kill_permission() returns early when
	 * !si_fromuser(info). This hook may run under rcu_read_lock().
	 */
	if (sig == 0)
		return 0;

	tgid = BPF_CORE_READ(p, tgid);
	if (!bpf_map_lookup_elem(&protected_tgids, &tgid))
		return 0;

	/* A protected process may still signal itself. */
	if ((bpf_get_current_pid_tgid() >> 32) == tgid)
		return 0;

	cfg = get_config();
	if (!cfg)
		return 0;
	cgid = bpf_get_current_cgroup_id();
	if (!in_scope(cfg, cgid))
		return 0;

	verdict = verdict_for(cfg, EPERM);
	e = event_start(LSMPOL_HOOK_KILL, verdict, cgid);
	if (e) {
		e->u.kill.target_tgid = tgid;
		e->u.kill.sig = sig;
		bpf_ringbuf_submit(e, 0);
	}
	count(LSMPOL_HOOK_KILL, verdict != 0, e == NULL);
	return verdict;
}
