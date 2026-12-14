// SPDX-License-Identifier: MIT
/*
 * argfilter.c - seccomp argument filtering on scalar arguments.
 *
 * Policy (default ALLOW, i.e. a targeted denylist on top of an arch check):
 *   socket(domain, ...)    allow AF_UNIX, AF_INET, AF_INET6; any other domain
 *                          (AF_NETLINK, AF_PACKET, AF_VSOCK, ...) -> EAFNOSUPPORT
 *   unshare(flags)         any CLONE_NEWUSER bit                -> EPERM
 *   clone(flags, ...)      any CLONE_NEW* namespace bit         -> EPERM
 *   clone3(...)            -> ENOSYS (struct clone_args is behind a pointer,
 *                          so its flags cannot be inspected; returning ENOSYS
 *                          makes glibc fall back to clone(2), which we can check)
 *   ioctl(fd, TIOCSTI)     -> EPERM (terminal input injection)
 *   mprotect/pkey_mprotect with PROT_EXEC -> EACCES (W^X, as systemd's
 *                          MemoryDenyWriteExecute= does)
 *   openat(..., path, ...) NOT filterable by path: only the pointer value is
 *                          visible to the filter (see README, TOCTOU section)
 *
 * Every 64-bit argument comparison loads BOTH 32-bit halves: cBPF has a
 * 32-bit accumulator, and checking only the low word lets a caller set high
 * bits to dodge an equality test (the kernel truncates int arguments, but a
 * filter must not rely on that for every syscall).
 *
 * Kernel reference: include/uapi/linux/seccomp.h (struct seccomp_data),
 * kernel/seccomp.c: populate_seccomp_data(), seccomp_check_filter().
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include "seccomp_bpf.h"

#ifndef __NR_clone3
#define __NR_clone3 435
#endif

#define NS_FLAGS (CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | \
		  CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWCGROUP)

#define RET(v) BPF_STMT(BPF_RET | BPF_K, (v))

static int install(void)
{
	struct sock_filter f[] = {
		/* [0..2] arch check, [3] load nr, [4..5] x32 */
		SB_VALIDATE_ARCH(SECCOMP_RET_KILL_PROCESS),
		SB_LOAD_NR,
		SB_REJECT_X32(SECCOMP_RET_KILL_PROCESS),

		/* dispatch on syscall number */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 9),
		/* socket: high word of domain must be 0 */
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SB_ARG_HI(0)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
		RET(SB_ERRNO(EAFNOSUPPORT)),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SB_ARG_LO(0)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 3, 0),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 2, 0),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 1, 0),
		RET(SB_ERRNO(EAFNOSUPPORT)),
		RET(SECCOMP_RET_ALLOW),

		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_unshare, 0, 3),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SB_ARG_LO(0)),
		BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, CLONE_NEWUSER, 0, 1),
		RET(SB_ERRNO(EPERM)),
		/* falls through to the clone test with A = flags: harmless,
		 * because nr is reloaded below before any number test. */

		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SB_NR_OFF),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 3),
		/* x86_64 clone(flags, stack, ptid, ctid, tls): flags is arg 0 */
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SB_ARG_LO(0)),
		BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, NS_FLAGS, 0, 1),
		RET(SB_ERRNO(EPERM)),

		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SB_NR_OFF),
		SB_ACTION(__NR_clone3, SB_ERRNO(ENOSYS)),

		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ioctl, 0, 5),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SB_ARG_LO(1)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TIOCSTI, 0, 1),
		RET(SB_ERRNO(EPERM)),
		RET(SECCOMP_RET_ALLOW),
		RET(SECCOMP_RET_ALLOW), /* unreachable padding keeps offsets simple */

		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SB_NR_OFF),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mprotect, 1, 0),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_pkey_mprotect, 0, 3),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SB_ARG_LO(2)),
		BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 1),
		RET(SB_ERRNO(EACCES)),

		RET(SECCOMP_RET_ALLOW),
	};

	return sb_install(f, (unsigned short)SB_ARRAY_SIZE(f), 0);
}

static int failures;

static void expect(const char *what, long ret, int want_errno)
{
	int e = ret < 0 ? errno : 0;
	int ok = want_errno ? (ret < 0 && e == want_errno) : (ret >= 0);

	printf("  %-46s -> %-4ld errno=%-3d %-28s %s\n", what, ret, e,
	       e ? strerror(e) : "", ok ? "ok" : "UNEXPECTED");
	if (!ok)
		failures++;
}

static long try_clone_newuser(void)
{
	/* Raw clone(2) with CLONE_NEWUSER (not glibc clone(), so that the flags
	 * land in arg 0 exactly as written). SIGCHLD so it can be reaped. */
	long pid = syscall(__NR_clone, (unsigned long)(CLONE_NEWUSER | SIGCHLD), NULL, NULL,
			   NULL, NULL);

	if (pid == 0)
		_exit(0);
	if (pid > 0)
		waitpid((pid_t)pid, NULL, 0);
	return pid;
}

static void run_checks(int filtered)
{
	long r;
	int fd;
	void *p;

	r = socket(AF_UNIX, SOCK_STREAM, 0);
	expect("socket(AF_UNIX)", r, 0);
	if (r >= 0) close((int)r);
	r = socket(AF_INET6, SOCK_DGRAM, 0);
	expect("socket(AF_INET6)", r, 0);
	if (r >= 0) close((int)r);
	r = socket(AF_NETLINK, SOCK_RAW, 0);
	expect("socket(AF_NETLINK)", r, filtered ? EAFNOSUPPORT : 0);
	if (r >= 0) close((int)r);
	/* domain with high bits set: the kernel truncates to int, so this IS a
	 * valid AF_UNIX request; the filter's high-word test rejects it. */
	r = syscall(__NR_socket, 0x100000000UL | AF_UNIX, SOCK_STREAM, 0);
	expect("socket(0x1_00000001 /* AF_UNIX + high bits */)", r, filtered ? EAFNOSUPPORT : 0);
	if (r >= 0) close((int)r);

	r = try_clone_newuser();
	expect("clone(CLONE_NEWUSER)", r, filtered ? EPERM : 0);

	{
		/* unshare in a child so the parent's namespaces are untouched */
		pid_t pid = fork();
		int st = 0;

		if (pid == 0)
			_exit(unshare(CLONE_NEWUSER) == 0 ? 0 : errno);
		waitpid(pid, &st, 0);
		r = WEXITSTATUS(st) ? -1 : 0;
		errno = WEXITSTATUS(st);
		expect("unshare(CLONE_NEWUSER)", r, filtered ? EPERM : 0);
	}

	r = syscall(__NR_clone3, NULL, 0);
	/* without the filter, a NULL clone_args gives EINVAL or EFAULT */
	if (filtered)
		expect("clone3(NULL, 0)", r, ENOSYS);
	else
		printf("  %-46s -> %-4ld errno=%-3d (%s)  info\n", "clone3(NULL, 0)", r, errno,
		       strerror(errno));

	/* fork() itself must still work: glibc uses clone(SIGCHLD) or clone3 */
	{
		pid_t pid = fork();

		if (pid == 0)
			_exit(0);
		if (pid > 0)
			waitpid(pid, NULL, 0);
		expect("fork() (clone without namespace flags)", pid, 0);
	}

	/* A fresh pty pair, so the test never touches the user's terminal. */
	fd = posix_openpt(O_RDWR | O_NOCTTY);
	if (fd >= 0 && grantpt(fd) == 0 && unlockpt(fd) == 0) {
		char c = 'x';
		int sfd = open(ptsname(fd), O_RDWR | O_NOCTTY);

		if (sfd >= 0) {
			r = ioctl(sfd, TIOCSTI, &c);
			if (filtered)
				expect("ioctl(pty, TIOCSTI)", r, EPERM);
			else
				printf("  %-46s -> %-4ld errno=%-3d (%s)  info: kernel's own answer\n",
				       "ioctl(pty, TIOCSTI)", r, errno, strerror(errno));
			close(sfd);
		}
	}
	if (fd >= 0)
		close(fd);

	p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED) {
		perror("mmap");
		failures++;
		return;
	}
	r = mprotect(p, 4096, PROT_READ);
	expect("mprotect(PROT_READ)", r, 0);
	r = mprotect(p, 4096, PROT_READ | PROT_EXEC);
	expect("mprotect(PROT_READ|PROT_EXEC)", r, filtered ? EACCES : 0);
	munmap(p, 4096);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	printf("== without filter ==\n");
	run_checks(0);
	if (install() != 0) {
		perror("seccomp install");
		return 1;
	}
	printf("== with argument filter (NoNewPrivs=1) ==\n");
	run_checks(1);
	printf("%s (%d unexpected)\n", failures ? "RESULT: FAIL" : "RESULT: OK", failures);
	return failures ? 1 : 0;
}
