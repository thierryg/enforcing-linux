// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * trace_cred.bpf.c — observe privilege transitions.
 *
 * Attach point: fentry on kernel/cred.c: commit_creds(struct cred *new),
 * the single function through which a task installs new credentials
 * (setuid(2) family, setgroups, capset, execve of setuid/file-capability
 * binaries via begin_new_exec(), keyctl session changes, ...).
 * At function entry current->cred is still the OLD credential set.
 *
 * Detection use-case: a classic kernel LPE exploit ends with
 * commit_creds(prepare_kernel_cred(NULL)) (or, since 6.2, prepare_kernel_cred
 * (&init_task)) from a context that never went through a setuid binary.
 * An alert on "euid 1000 -> 0 for comm=exploit" is a strong signal.
 *
 * Limitations (documented, not hidden):
 *  - An exploit that overwrites task->cred fields directly (data-only attack,
 *    e.g. via an arbitrary-write primitive) never calls commit_creds() and
 *    is invisible here. LKRG checks credentials integrity for that reason.
 *  - Observation only: returning from this program cannot veto the change.
 *    Enforcement point candidates: LSM hooks task_fix_setuid / capset /
 *    bprm_creds_from_file, SafeSetID, NoNewPrivileges.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "trace_cred.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 128 * 1024);
} events SEC(".maps");

/* kernel_cap_t is `struct { u64 val; }` since 6.3 and `struct { u32 cap[2]; }`
 * before; on little-endian both are the same 8 bytes, so a raw 8-byte read
 * is layout independent for x86_64/arm64. */
static __always_inline __u64 read_caps(const kernel_cap_t *c)
{
	__u64 v = 0;

	bpf_probe_read_kernel(&v, sizeof(v), c);
	return v;
}

SEC("fentry/commit_creds")
int BPF_PROG(on_commit_creds, struct cred *new)
{
	struct task_struct *task = bpf_get_current_task_btf();
	const struct cred *old = task->cred;
	struct cred_event *e;
	__u32 flags = 0;
	__u32 ou, nu, oe, ne, og, ng;
	__u64 oc, nc;

	ou = BPF_CORE_READ(old, uid.val);
	nu = BPF_CORE_READ(new, uid.val);
	oe = BPF_CORE_READ(old, euid.val);
	ne = BPF_CORE_READ(new, euid.val);
	og = BPF_CORE_READ(old, gid.val);
	ng = BPF_CORE_READ(new, gid.val);
	oc = read_caps(&old->cap_effective);
	nc = read_caps(&new->cap_effective);

	if (ou != nu)
		flags |= CRED_F_UID_CHANGE;
	if (oe != ne)
		flags |= CRED_F_EUID_CHANGE;
	if (oe != 0 && ne == 0)
		flags |= CRED_F_TO_ROOT;
	if (nc & ~oc)
		flags |= CRED_F_CAP_GAIN;
	if (og != ng)
		flags |= CRED_F_GID_CHANGE;
	if (!flags)
		return 0;	/* e.g. keyring-only change: not interesting */

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	e->ts_ns = bpf_ktime_get_ns();
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->ppid = BPF_CORE_READ(task, real_parent, tgid);
	e->old_uid = ou;  e->new_uid = nu;
	e->old_euid = oe; e->new_euid = ne;
	e->old_gid = og;  e->new_gid = ng;
	e->old_cap_eff = oc;
	e->new_cap_eff = nc;
	e->flags = flags;
	e->pad = 0;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}
