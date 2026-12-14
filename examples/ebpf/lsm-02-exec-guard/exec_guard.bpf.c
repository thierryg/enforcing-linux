// SPDX-License-Identifier: GPL-2.0
/*
 * exec_guard.bpf.c - BPF LSM "no exec from writable scratch filesystems".
 *
 * Denies executing code from files whose superblock magic is in a deny set
 * (by default tmpfs/shmem and ramfs, i.e. /tmp, /dev/shm, /run, memfd), the
 * classic staging area of droppers.  Three hooks are needed, because blocking
 * only execve() is trivially bypassed:
 *
 *   lsm/bprm_check_security  execve("/dev/shm/x")             (the binary)
 *   lsm/mmap_file            /lib64/ld-linux-x86-64.so.2 /dev/shm/x
 *                            (the loader mmap()s the file PROT_EXEC; no
 *                            bprm_check for /dev/shm/x happens)
 *   lsm/file_mprotect        mmap(PROT_READ) then mprotect(PROT_EXEC)
 *
 * memfd_create() files live on the internal shmem mount (TMPFS_MAGIC), so
 * fexecve()/execveat(AT_EMPTY_PATH) of a memfd is covered by the first hook.
 *
 * Hook signatures (include/linux/lsm_hook_defs.h, 6.8 and 7.3):
 *   LSM_HOOK(int, 0, bprm_check_security, struct linux_binprm *bprm)
 *   LSM_HOOK(int, 0, mmap_file, struct file *file, unsigned long reqprot,
 *            unsigned long prot, unsigned long flags)
 *   LSM_HOOK(int, 0, file_mprotect, struct vm_area_struct *vma,
 *            unsigned long reqprot, unsigned long prot)
 *
 * Mode: "enforce" (default) returns -EPERM; "audit" only reports.
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "exec_guard.h"

#define EPERM		1
#define PROT_EXEC	0x4

char LICENSE[] SEC("license") = "GPL";

/* __u32, not bool: see the comment in verdict(). */
const volatile __u32 enforce = 1;
const volatile bool restrict_to_cgroup = false;

/* key: superblock magic (s_magic), value: unused */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, __u8);
	__uint(max_entries, EG_MAX_FS);
} deny_fs SEC(".maps");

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

static __always_inline bool in_scope(void)
{
	if (!restrict_to_cgroup)
		return true;
	return bpf_current_task_under_cgroup(&target_cgroup, 0) == 1;
}

/* Returns -EPERM (enforce) or 0 (audit / allowed). */
static __always_inline int verdict(struct file *file, __u32 hook,
				   const char *filename)
{
	struct inode *inode;
	struct eg_event *e;
	__u32 magic;

	if (!file)
		return 0;
	inode = BPF_CORE_READ(file, f_inode);
	magic = (__u32)BPF_CORE_READ(inode, i_sb, s_magic);
	if (!bpf_map_lookup_elem(&deny_fs, &magic))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (e) {
		__u64 ug = bpf_get_current_uid_gid();

		__builtin_memset(e, 0, sizeof(*e));
		e->cgroup_id = bpf_get_current_cgroup_id();
		e->ino = BPF_CORE_READ(inode, i_ino);
		e->pid = bpf_get_current_pid_tgid() >> 32;
		e->uid = (__u32)ug;
		e->s_magic = magic;
		e->hook = hook;
		e->enforced = enforce;
		bpf_get_current_comm(e->comm, sizeof(e->comm));
		if (filename)
			bpf_probe_read_kernel_str(e->filename,
						  sizeof(e->filename), filename);
		bpf_ringbuf_submit(e, 0);
	}
	/*
	 * enforce is a __u32, not a bool. With a bool, clang knows the value is 0/1
	 * and lowers this to "neg; <<56; s>>56" on the loaded byte. The verifier
	 * only knows the byte is 0..255, derives R0 in [-128, 127] and rejects the
	 * program (LSM programs must return a value in [-4095, 0]). A __u32 forces
	 * a real conditional jump, so R0 is either the constant -EPERM or 0.
	 */
	if (enforce)
		return -EPERM;
	return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(guard_bprm, struct linux_binprm *bprm, int ret)
{
	if (ret != 0)
		return ret;
	if (!in_scope())
		return 0;
	return verdict(BPF_CORE_READ(bprm, file), EG_HOOK_BPRM_CHECK,
		       BPF_CORE_READ(bprm, filename));
}

SEC("lsm/mmap_file")
int BPF_PROG(guard_mmap, struct file *file, unsigned long reqprot,
	     unsigned long prot, unsigned long flags, int ret)
{
	if (ret != 0)
		return ret;
	if (!(prot & PROT_EXEC) || !file || !in_scope())
		return 0;
	return verdict(file, EG_HOOK_MMAP_FILE, NULL);
}

SEC("lsm/file_mprotect")
int BPF_PROG(guard_mprotect, struct vm_area_struct *vma, unsigned long reqprot,
	     unsigned long prot, int ret)
{
	if (ret != 0)
		return ret;
	if (!(prot & PROT_EXEC) || !in_scope())
		return 0;
	return verdict(BPF_CORE_READ(vma, vm_file), EG_HOOK_MPROTECT, NULL);
}
