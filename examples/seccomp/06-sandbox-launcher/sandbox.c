// SPDX-License-Identifier: MIT
/*
 * sandbox.c - a minimal, unprivileged sandbox launcher.
 *
 *   sandbox [-n] [-k|-l] [-v] -- command [args...]
 *
 *   -n   run in a new user + network namespace (no network except a down
 *        loopback). Requires unprivileged user namespaces
 *        (kernel.unprivileged_userns_clone=1 on Debian/Ubuntu kernels and,
 *        on Ubuntu 23.10+, no AppArmor userns restriction for this binary).
 *   -k   deny with SECCOMP_RET_KILL_PROCESS instead of ERRNO(EPERM)
 *   -l   deny with SECCOMP_RET_LOG (audit only, allow) - for profiling
 *   -v   verbose
 *
 * Order of operations (each step is required for the next to be safe):
 *   1. close every fd >= 3 (close_range(2), 5.9; fallback loop)
 *   2. optional: unshare(CLONE_NEWUSER|CLONE_NEWNET) + uid/gid maps
 *   3. drop every capability: bounding set (PR_CAPBSET_DROP), ambient set
 *      (PR_CAP_AMBIENT_CLEAR_ALL), then capset(2) with empty P/E/I
 *   4. RLIMIT_CORE = 0
 *   5. prctl(PR_SET_NO_NEW_PRIVS, 1): setuid/setgid/file-capability bits are
 *      ignored by every later execve(2), and seccomp may be installed
 *      without CAP_SYS_ADMIN
 *   6. install the seccomp filter (arch check, x32 rejection, denylist of
 *      kernel-attack-surface syscalls, argument checks on clone/ioctl/
 *      personality, clone3 -> ENOSYS)
 *   7. execvp(2) the command. The filter, NNP and the dropped capabilities
 *      are inherited across execve and fork and cannot be undone.
 *
 * This is a DENYLIST with default ALLOW (like Docker's default profile it is
 * a kernel-attack-surface baseline). For a single known service, an
 * allowlist (see ../profiles/) is stronger.
 *
 * Kernel reference: kernel/seccomp.c, kernel/capability.c: sys_capset(),
 * security/commoncap.c: cap_task_prctl(), kernel/sys.c: prctl_set_no_new_privs.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/sched.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "seccomp_bpf.h"

#ifndef __NR_clone3
#define __NR_clone3 435
#endif
#ifndef __NR_close_range
#define __NR_close_range 436
#endif
#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#define PR_CAP_AMBIENT_CLEAR_ALL 4
#endif
#ifndef TIOCLINUX
#define TIOCLINUX 0x541C
#endif

static int verbose;

/* Syscalls that expose kernel attack surface or administrative power and
 * that ordinary programs do not need. #ifdef-guarded because the set of
 * __NR_* differs per architecture. */
static const int deny_nrs[] = {
#ifdef __NR_kexec_load
	__NR_kexec_load,
#endif
#ifdef __NR_kexec_file_load
	__NR_kexec_file_load,
#endif
	__NR_init_module, __NR_finit_module, __NR_delete_module,
	__NR_bpf, __NR_perf_event_open, __NR_userfaultfd,
	__NR_ptrace, __NR_process_vm_readv, __NR_process_vm_writev,
	__NR_keyctl, __NR_add_key, __NR_request_key,
#ifdef __NR_io_uring_setup
	/* io_uring operations are NOT individually visible to seccomp: an
	 * allowed io_uring_enter can perform openat/connect/... */
	__NR_io_uring_setup, __NR_io_uring_enter, __NR_io_uring_register,
#endif
	__NR_mount, __NR_umount2, __NR_pivot_root,
#ifdef __NR_open_tree
	__NR_open_tree, __NR_move_mount, __NR_fsopen, __NR_fsconfig, __NR_fsmount,
	__NR_fspick,
#endif
#ifdef __NR_mount_setattr
	__NR_mount_setattr,
#endif
	__NR_unshare, __NR_setns,
	__NR_open_by_handle_at, __NR_name_to_handle_at,
	__NR_reboot, __NR_swapon, __NR_swapoff, __NR_acct,
	__NR_settimeofday, __NR_clock_settime, __NR_clock_adjtime, __NR_adjtimex,
#ifdef __NR_iopl
	__NR_iopl, __NR_ioperm,
#endif
#ifdef __NR_lookup_dcookie
	__NR_lookup_dcookie,
#endif
	__NR_quotactl, __NR_syslog, __NR_vhangup,
#ifdef __NR_uselib
	__NR_uselib,
#endif
#ifdef __NR_fanotify_init
	__NR_fanotify_init,
#endif
#ifdef __NR_kcmp
	__NR_kcmp,
#endif
#ifdef __NR_pidfd_getfd
	__NR_pidfd_getfd,
#endif
};

#define MAXI 512
static struct sock_filter prog[MAXI];
static unsigned short n;

static void emit(struct sock_filter ins)
{
	if (n >= MAXI) {
		fprintf(stderr, "sandbox: filter too long\n");
		exit(125);
	}
	prog[n++] = ins;
}

#define E(x) emit((struct sock_filter)x)

static int build_and_install(uint32_t deny)
{
	size_t i;
	const uint32_t ns_flags = CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER |
				  CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWCGROUP;

	/* arch + x32 */
	E(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SB_ARCH_OFF));
	E(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SB_AUDIT_ARCH, 1, 0));
	E(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
	E(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SB_NR_OFF));
#if defined(__x86_64__)
	E(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, __X32_SYSCALL_BIT, 0, 1));
	E(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
#endif
	/* denylist */
	for (i = 0; i < SB_ARRAY_SIZE(deny_nrs); i++) {
		E(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)deny_nrs[i], 0, 1));
		E(BPF_STMT(BPF_RET | BPF_K, deny));
	}
	/* clone3: flags live in user memory -> make glibc fall back to clone */
	E(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone3, 0, 1));
	E(BPF_STMT(BPF_RET | BPF_K, SB_ERRNO(ENOSYS)));
	/* clone: no namespace flags (arg0 on x86_64/arm64) */
	E(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 4));
	E(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SB_ARG_LO(0)));
	E(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, ns_flags, 0, 1));
	E(BPF_STMT(BPF_RET | BPF_K, deny));
	E(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
	/* ioctl: TIOCSTI and TIOCLINUX (cmd is an unsigned int: check low word only,
	 * so setting high bits cannot dodge the test - cf. CVE-2019-10063) */
	E(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ioctl, 0, 5));
	E(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SB_ARG_LO(1)));
	E(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TIOCSTI, 1, 0));
	E(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TIOCLINUX, 0, 1));
	E(BPF_STMT(BPF_RET | BPF_K, deny));
	E(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
	/* personality: allow only PER_LINUX (0), PER_LINUX32 (8),
	 * UNAME26 (0x20000), PER_LINUX32|UNAME26 and the 0xffffffff query,
	 * as Docker does (blocks e.g. READ_IMPLIES_EXEC, ADDR_NO_RANDOMIZE) */
	E(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_personality, 0, 8));
	E(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SB_ARG_LO(0)));
	E(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0, 4, 0));
	E(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x8, 3, 0));
	E(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x20000, 2, 0));
	E(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x20008, 1, 0));
	E(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0xffffffffU, 0, 1));
	E(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
	E(BPF_STMT(BPF_RET | BPF_K, deny));

	E(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

	if (verbose)
		fprintf(stderr, "sandbox: filter has %u instructions (%zu denied syscalls)\n", n,
			SB_ARRAY_SIZE(deny_nrs));
	/* NNP is set by the caller (step 5); sb_install sets it again, harmless */
	return sb_install(prog, n, 0);
}

static void close_fds(void)
{
	if (syscall(__NR_close_range, 3U, ~0U, 0U) == 0)
		return;
	for (int fd = 3; fd < 1024; fd++)
		close(fd);
}

static int write_file(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	ssize_t len = (ssize_t)strlen(s);
	int ok;

	if (fd < 0)
		return -1;
	ok = write(fd, s, (size_t)len) == len;
	close(fd);
	return ok ? 0 : -1;
}

static int enter_user_net_ns(void)
{
	char map[64];
	uid_t uid = getuid();
	gid_t gid = getgid();

	if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0)
		return -1;
	/* map our own uid/gid only; "deny" setgroups is required before an
	 * unprivileged gid_map write (since 3.19) */
	if (write_file("/proc/self/setgroups", "deny") != 0)
		return -1;
	snprintf(map, sizeof(map), "%u %u 1\n", uid, uid);
	if (write_file("/proc/self/uid_map", map) != 0)
		return -1;
	snprintf(map, sizeof(map), "%u %u 1\n", gid, gid);
	return write_file("/proc/self/gid_map", map);
}

static int drop_all_caps(void)
{
	struct __user_cap_header_struct hdr = { .version = _LINUX_CAPABILITY_VERSION_3 };
	struct __user_cap_data_struct data[2];
	int last = CAP_LAST_CAP, c, fd;
	char buf[16];

	fd = open("/proc/sys/kernel/cap_last_cap", O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		ssize_t r = read(fd, buf, sizeof(buf) - 1);

		if (r > 0) {
			buf[r] = '\0';
			last = atoi(buf);
		}
		close(fd);
	}
	/* Bounding set: needs CAP_SETPCAP (we have it in our own userns with -n;
	 * an unprivileged caller without -n has an empty effective set and the
	 * drop fails with EPERM, which is fine: NNP still blocks regaining). */
	for (c = 0; c <= last; c++)
		if (prctl(PR_CAPBSET_DROP, c, 0, 0, 0) != 0 && errno != EPERM && errno != EINVAL)
			return -1;
	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 && errno != EINVAL)
		return -1;
	memset(data, 0, sizeof(data));
	return (int)syscall(SYS_capset, &hdr, data);
}

static void usage(const char *p)
{
	fprintf(stderr, "usage: %s [-n] [-k|-l] [-v] -- command [args...]\n", p);
	exit(125);
}

int main(int argc, char **argv)
{
	uint32_t deny = SB_ERRNO(EPERM);
	int opt, netns = 0;
	struct rlimit rl = { 0, 0 };

	while ((opt = getopt(argc, argv, "+nklv")) != -1) {
		switch (opt) {
		case 'n': netns = 1; break;
		case 'k': deny = SECCOMP_RET_KILL_PROCESS; break;
		case 'l': deny = SECCOMP_RET_LOG; break;
		case 'v': verbose = 1; break;
		default: usage(argv[0]);
		}
	}
	if (optind >= argc)
		usage(argv[0]);

	close_fds();
	if (netns && enter_user_net_ns() != 0) {
		perror("sandbox: user/net namespace");
		return 125;
	}
	if (drop_all_caps() != 0) {
		perror("sandbox: drop capabilities");
		return 125;
	}
	if (setrlimit(RLIMIT_CORE, &rl) != 0) {
		perror("sandbox: RLIMIT_CORE");
		return 125;
	}
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
		perror("sandbox: PR_SET_NO_NEW_PRIVS");
		return 125;
	}
	if (build_and_install(deny) != 0) {
		perror("sandbox: seccomp");
		return 125;
	}
	if (verbose)
		fprintf(stderr, "sandbox: exec %s\n", argv[optind]);
	execvp(argv[optind], &argv[optind]);
	perror("sandbox: execvp");
	return 127;
}
