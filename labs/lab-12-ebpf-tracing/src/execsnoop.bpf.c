// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * Lab 12 - CO-RE execve tracer (kernel side).
 *
 * Attach point: the stable tracepoint sched:sched_process_exec, which fires
 * once per successful execve()/execveat() after the new image is installed
 * (failed exec attempts are NOT reported; trace syscalls:sys_enter_execve for
 * those).  Events go to user space through a BPF ring buffer (5.8+).
 *
 * CO-RE: task_struct fields are read with BPF_CORE_READ(), so the object
 * built here runs on any kernel with BTF (CONFIG_DEBUG_INFO_BTF=y) without
 * recompilation; libbpf relocates field offsets at load time.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "execsnoop.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Set by the loader before load (read-only data, constant for the verifier). */
const volatile int filter_uid = -1;	/* -1: all users */

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);	/* bytes, power of two */
} events SEC(".maps");

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	struct task_struct *task;
	struct exec_event *e;
	unsigned int fname_off;
	__u64 uid_gid;

	uid_gid = bpf_get_current_uid_gid();
	if (filter_uid >= 0 && (__u32)uid_gid != (__u32)filter_uid)
		return 0;

	/* Reserve in place: no copy, and a full buffer only drops this event. */
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	task = (struct task_struct *)bpf_get_current_task();
	e->ts_ns = bpf_ktime_get_boot_ns();
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->ppid = BPF_CORE_READ(task, real_parent, tgid);
	e->uid = (__u32)uid_gid;
	e->auid = AUID_UNSET;
	/* loginuid only exists with CONFIG_AUDIT: test for it at load time. */
	if (bpf_core_field_exists(task->loginuid))
		e->auid = BPF_CORE_READ(task, loginuid.val);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	/* __data_loc: low 16 bits = offset of the string inside the record. */
	fname_off = ctx->__data_loc_filename & 0xFFFF;
	bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename),
				  (void *)ctx + fname_off);

	bpf_ringbuf_submit(e, 0);
	return 0;
}
