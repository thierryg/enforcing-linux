// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * trace_open.bpf.c — observe file opens under a watched prefix, and every
 * LSM denial of an open, by attaching fexit to security_file_open().
 *
 * security/security.c: security_file_open() is called from
 * fs/open.c: do_dentry_open() and runs every active LSM's file_open hook
 * (SELinux, AppArmor, Landlock, TOMOYO, Smack, IPE, BPF LSM...) followed by
 * fsnotify_open_perm(). fexit (BPF trampoline, kernel 5.5) sees both the
 * argument and the return value, so `ret != 0` means "some LSM denied this
 * open" — a cheap, LSM-agnostic "security violation" feed that complements
 * AVC/apparmor audit records.
 *
 * bpf_d_path() (5.10) is only callable from an allowlist of attach points;
 * security_file_open is on it (kernel/trace/bpf_trace.c: btf_allowlist_d_path).
 *
 * This is a BPF_PROG_TYPE_TRACING program: it observes the LSM decision, it
 * does NOT take part in it. The equivalent *enforcing* program would be
 * SEC("lsm/file_open") (BPF_PROG_TYPE_LSM, CONFIG_BPF_LSM, "bpf" in lsm=).
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "trace_open.h"

char LICENSE[] SEC("license") = "GPL";	/* bpf_d_path is GPL-only */

/* Set by the loader. Empty prefix = report denials only. */
const volatile char watch_prefix[OPEN_PREFIX_LEN] = "/etc/";
const volatile __u32 watch_prefix_len = 5;

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline int has_prefix(const char *path)
{
	__u32 i;

	if (watch_prefix_len == 0)
		return 0;
	for (i = 0; i < OPEN_PREFIX_LEN; i++) {
		if (i >= watch_prefix_len)
			return 1;
		if (path[i] != watch_prefix[i])
			return 0;
	}
	return 1;
}

SEC("fexit/security_file_open")
int BPF_PROG(on_file_open_exit, struct file *file, int ret)
{
	struct open_event *e;
	long n;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	n = bpf_d_path(&file->f_path, e->path, sizeof(e->path));
	if (n < 0)
		e->path[0] = '\0';
	/* Keep denials always; keep allowed opens only under the prefix. */
	if (ret == 0 && !has_prefix(e->path)) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}
	e->ts_ns = bpf_ktime_get_ns();
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->ret = ret;
	e->f_flags = file->f_flags;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}
