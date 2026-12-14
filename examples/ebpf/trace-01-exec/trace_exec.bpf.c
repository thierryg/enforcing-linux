// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * trace_exec.bpf.c — observe every successful execve()/execveat().
 *
 * Attach point: the static tracepoint sched:sched_process_exec, emitted from
 * fs/exec.c: exec_binprm() after the new image has been committed
 * (point of no return). Failed exec attempts are therefore NOT reported;
 * use the syscalls:sys_enter_execve tracepoint or an LSM hook
 * (bprm_check_security) for attempts.
 *
 * This is OBSERVATION ONLY: the program cannot stop the exec. Enforcement
 * belongs to an LSM (see examples/ebpf/lsm-02-exec-guard) or to IPE/IMA.
 *
 * The tracepoint format is a stable ABI-ish contract (TRACE_EVENT in
 * include/trace/events/sched.h); the struct trace_event_raw_* layout is read
 * via BTF + CO-RE, so the object runs unmodified on other kernels.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "trace_exec.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Optional filter set by the loader: report only this uid ((u32)-1 = all). */
const volatile __u32 filter_uid = (__u32)-1;

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u64 uidgid = bpf_get_current_uid_gid();
	struct exec_event *e;
	unsigned int off;

	if (filter_uid != (__u32)-1 && (__u32)uidgid != filter_uid)
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;	/* consumer too slow: event lost, never block */

	e->ts_ns = bpf_ktime_get_ns();
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->ppid = BPF_CORE_READ(task, real_parent, tgid);
	e->uid = (__u32)uidgid;
	e->euid = BPF_CORE_READ(task, cred, euid.val);
	/* loginuid only exists with CONFIG_AUDIT; CO-RE tells us at load. */
	if (bpf_core_field_exists(task->loginuid))
		e->loginuid = BPF_CORE_READ(task, loginuid.val);
	else
		e->loginuid = (__u32)-1;
	e->old_pid = ctx->old_pid;
	bpf_get_current_comm(e->comm, sizeof(e->comm));

	/* __data_loc: low 16 bits = offset from the start of the record,
	 * high 16 bits = length. */
	off = ctx->__data_loc_filename & 0xFFFF;
	bpf_probe_read_kernel_str(e->filename, sizeof(e->filename),
				  (void *)ctx + off);

	bpf_ringbuf_submit(e, 0);
	return 0;
}
