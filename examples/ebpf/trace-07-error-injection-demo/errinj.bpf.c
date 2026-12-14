// SPDX-License-Identifier: GPL-2.0-only
/*
 * errinj.bpf.c — [LAB ONLY] "enforcement" by error injection with
 * bpf_override_return(). Shipped as a COUNTER-EXAMPLE.
 *
 * What it does: a kprobe on the unshare(2) syscall entry point
 * (__x64_sys_unshare on x86_64, __arm64_sys_unshare on arm64; libbpf's
 * SEC("ksyscall/...") resolves the arch prefix) that makes the syscall
 * return -EPERM for ONE target thread-group, without executing it.
 *
 * Why it works at all: bpf_override_return() (kernel 4.16) is only allowed
 * when (a) the kernel has CONFIG_BPF_KPROBE_OVERRIDE=y, (b) the program is a
 * kprobe at function ENTRY, and (c) the probed function is tagged with
 * ALLOW_ERROR_INJECTION() (include/asm-generic/error-injection.h). On x86
 * every syscall wrapper is tagged via SYSCALL_DEFINE when
 * CONFIG_FUNCTION_ERROR_INJECTION=y (arch/x86/include/asm/syscall_wrapper.h).
 * The check is in kernel/trace/bpf_trace.c / kernel/events/core.c
 * (perf_event_attach_bpf_prog → within_error_injection_list()).
 *
 * Why it is NOT a security control:
 *  1. Kernel-build dependent: CONFIG_BPF_KPROBE_OVERRIDE is off in many
 *     distribution kernels (on in Ubuntu 22.04 HWE 6.8, verified on the lab
 *     host's /boot/config); program load fails where it is off.
 *  2. Bypassable: blocking unshare(2) leaves clone(2)/clone3(2) with
 *     CLONE_NEW* flags and setns(2). Syscall-level denylists always leak; the
 *     LSM hook (userns_create, 6.1) or seccomp is the correct layer.
 *  3. Fail-open: if the loader dies or the kprobe is detached (by anyone
 *     with CAP_SYS_ADMIN/CAP_PERFMON+CAP_BPF), the "policy" silently vanishes.
 *  4. It skips the function entirely — any locking, refcounting or state the
 *     real function would have established is skipped too. On a non-syscall
 *     function this can corrupt kernel state. Upstream treats error injection
 *     as a FAULT-INJECTION TESTING tool.
 *  5. Lockdown does not gate bpf_override_return() itself (no
 *     security_locked_down() call in its helper proto); lockdown
 *     *confidentiality* mode blocks kprobe creation (LOCKDOWN_KPROBES) and so
 *     prevents this program from attaching, while *integrity* mode only blocks
 *     bpf_probe_write_user (LOCKDOWN_BPF_WRITE_USER).
 *     [VERIFY: re-check security/lockdown/lockdown.c lockdown_reasons[] on
 *     the target kernel]
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";	/* bpf_override_return is GPL-only */

#define EPERM_ 1

/* Target thread-group id, set by the loader. 0 = do nothing. */
const volatile __u32 target_tgid = 0;

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} overrides SEC(".maps");

SEC("ksyscall/unshare")
int deny_unshare(struct pt_regs *ctx)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	__u32 k = 0;
	__u64 *cnt;

	if (!target_tgid || tgid != target_tgid)
		return 0;
	cnt = bpf_map_lookup_elem(&overrides, &k);
	if (cnt)
		__sync_fetch_and_add(cnt, 1);
	bpf_override_return(ctx, (unsigned long)-EPERM_);
	return 0;
}
