// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * trace_module.bpf.c — observe kernel module load attempts and successes.
 *
 *  1. syscalls:sys_enter_init_module / sys_enter_finit_module: every attempt,
 *     including those later refused by module signature enforcement
 *     (CONFIG_MODULE_SIG_FORCE / lockdown), LoadPin, IPE or an LSM
 *     kernel_read_file / kernel_module_request hook.
 *  2. module:module_load (kernel/module/main.c: load_module() -> trace point
 *     emitted once the module is linked, before its init function runs):
 *     the name and the taint mask (e.g. 'E' unsigned, 'O' out-of-tree).
 *
 * Comparing (1) with (2) shows refused loads. OBSERVATION ONLY: to prevent
 * loading, use kernel.modules_disabled=1, module signing + lockdown, LoadPin,
 * IPE, or a BPF LSM program on kernel_read_file/kernel_load_data.
 *
 * Note: modules auto-loaded via request_module() are executed by the
 * usermode helper /sbin/modprobe, so `comm` is "modprobe", not the
 * process that triggered the autoload (e.g. a socket(AF_xxx) call).
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "trace_module.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 * 1024);
} events SEC(".maps");

static __always_inline struct module_event *new_event(__u32 kind)
{
	struct module_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e)
		return NULL;
	__builtin_memset(e, 0, sizeof(*e));
	e->ts_ns = bpf_ktime_get_ns();
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->kind = kind;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	return e;
}

SEC("tracepoint/syscalls/sys_enter_init_module")
int enter_init_module(struct trace_event_raw_sys_enter *ctx)
{
	struct module_event *e = new_event(MOD_EV_ATTEMPT_INIT);

	if (e)
		bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_finit_module")
int enter_finit_module(struct trace_event_raw_sys_enter *ctx)
{
	struct module_event *e = new_event(MOD_EV_ATTEMPT_FINIT);

	if (e) {
		e->fd = (__s32)ctx->args[0];
		bpf_ringbuf_submit(e, 0);
	}
	return 0;
}

SEC("tracepoint/module/module_load")
int module_load(struct trace_event_raw_module_load *ctx)
{
	struct module_event *e = new_event(MOD_EV_LOADED);
	unsigned int off;

	if (!e)
		return 0;
	e->taints = ctx->taints;
	off = ctx->__data_loc_name & 0xFFFF;
	bpf_probe_read_kernel_str(e->name, sizeof(e->name), (void *)ctx + off);
	bpf_ringbuf_submit(e, 0);
	return 0;
}
