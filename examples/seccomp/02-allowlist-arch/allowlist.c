// SPDX-License-Identifier: MIT
/*
 * allowlist.c - an allowlist seccomp filter with an architecture check,
 * and a demonstration of why the architecture check is mandatory.
 *
 * Each scenario runs in a forked child so the parent can report how it ended.
 * Children call prctl(PR_SET_DUMPABLE, 0) so that SIGSYS kills do not write
 * core files.
 *
 *   errno     allowlist, default action SECCOMP_RET_ERRNO(EPERM)
 *   kill      allowlist, default action SECCOMP_RET_KILL_PROCESS  (SIGSYS)
 *   trap      allowlist, default action SECCOMP_RET_TRAP; a SIGSYS handler
 *             decodes siginfo (si_syscall, si_arch, si_call_addr)
 *   i386      allowlist + arch check, child issues getpid via int $0x80  [x86_64]
 *   x32       allowlist + x32 check, child issues getpid | __X32_SYSCALL_BIT [x86_64]
 *   broken    DENYLIST of getpid WITHOUT arch check; bypassed via int $0x80 [x86_64]
 *   fixed     the same denylist WITH the arch check: the bypass is killed [x86_64]
 *
 * Usage: ./allowlist [scenario ...]     (no argument: run all scenarios)
 *
 * Kernel reference: kernel/seccomp.c: seccomp_run_filters(), __seccomp_filter(),
 * seccomp_send_sigsys(); arch/x86/entry/common.c (do_int80_syscall_32).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include "seccomp_bpf.h"

#ifndef SYS_SECCOMP
#define SYS_SECCOMP 1   /* si_code for seccomp SIGSYS (asm-generic/siginfo.h) */
#endif

/* ------------------------------------------------------------------------- */
/* The allowlist. Only what the demo code needs after the filter is loaded.  */
/* ------------------------------------------------------------------------- */
#define ALLOWLIST_BODY                                     \
	SB_ALLOW(__NR_write),                              \
	SB_ALLOW(__NR_exit_group),                         \
	SB_ALLOW(__NR_exit),                               \
	SB_ALLOW(__NR_rt_sigreturn),                       \
	SB_ALLOW(__NR_rt_sigaction),                       \
	SB_ALLOW(__NR_getpid),                             \
	SB_ALLOW(__NR_brk),                                \
	SB_ALLOW(__NR_mmap),                               \
	SB_ALLOW(__NR_munmap)

static int install_allowlist(uint32_t default_action)
{
	struct sock_filter f[] = {
		SB_VALIDATE_ARCH(SECCOMP_RET_KILL_PROCESS),
		SB_LOAD_NR,
		SB_REJECT_X32(SECCOMP_RET_KILL_PROCESS),
		ALLOWLIST_BODY,
		BPF_STMT(BPF_RET | BPF_K, default_action),
	};

	return sb_install(f, (unsigned short)SB_ARRAY_SIZE(f), 0);
}

#if defined(__x86_64__)
/* getpid through the i386 ABI: int $0x80 with eax = 20 (__NR_getpid on i386).
 * The kernel sets seccomp_data.arch = AUDIT_ARCH_I386 and nr = 20. */
static long getpid_int80(void)
{
	long ret = 20;

	__asm__ volatile("int $0x80" : "+a"(ret) : : "memory");
	return ret;
}

/* Broken: no arch check. Deny x86_64 getpid (39), allow everything else. */
static int install_broken_denylist(int with_arch_check)
{
	struct sock_filter checked[] = {
		SB_VALIDATE_ARCH(SECCOMP_RET_KILL_PROCESS),
		SB_LOAD_NR,
		SB_ACTION(__NR_getpid, SB_ERRNO(EPERM)),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_filter unchecked[] = {
		SB_LOAD_NR,
		SB_ACTION(__NR_getpid, SB_ERRNO(EPERM)),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};

	if (with_arch_check)
		return sb_install(checked, (unsigned short)SB_ARRAY_SIZE(checked), 0);
	return sb_install(unchecked, (unsigned short)SB_ARRAY_SIZE(unchecked), 0);
}
#endif

/* ------------------------------------------------------------------------- */
static void die(const char *what)
{
	perror(what);
	_exit(100);
}

static void sigsys_handler(int sig, siginfo_t *si, void *uctx)
{
	char buf[160];
	int n;

	(void)sig;
	(void)uctx;
	/* snprintf is not formally async-signal-safe; acceptable in a demo that
	 * exits immediately afterwards. si_errno carries SECCOMP_RET_DATA. */
	n = snprintf(buf, sizeof(buf),
		     "    SIGSYS: si_code=%d (SYS_SECCOMP=%d) si_syscall=%d si_arch=0x%x "
		     "si_errno(RET_DATA)=%d si_call_addr=%p\n",
		     si->si_code, SYS_SECCOMP, si->si_syscall, si->si_arch,
		     si->si_errno, si->si_call_addr);
	if (n > 0)
		(void)!write(STDOUT_FILENO, buf, (size_t)n);
	_exit(42);
}

static void scenario_errno(void)
{
	int fd;

	if (install_allowlist(SB_ERRNO(EPERM)) != 0)
		die("install");
	printf("    write(2) allowed, getpid() = %d\n", getpid());
	fd = open("/etc/hostname", O_RDONLY);
	printf("    openat(\"/etc/hostname\") = %d, errno = %d (%s)\n", fd, errno,
	       strerror(errno));
	exit(fd < 0 && errno == EPERM ? 0 : 1);
}

static void scenario_kill(void)
{
	if (install_allowlist(SECCOMP_RET_KILL_PROCESS) != 0)
		die("install");
	printf("    calling openat(2), which is not on the allowlist ...\n");
	(void)open("/etc/hostname", O_RDONLY);
	printf("    NOT REACHED\n");
	exit(1);
}

static void scenario_trap(void)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = sigsys_handler;
	sa.sa_flags = SA_SIGINFO;
	if (sigaction(SIGSYS, &sa, NULL) != 0)
		die("sigaction");
	if (install_allowlist(SECCOMP_RET_TRAP | 0x2a) != 0)
		die("install");
	printf("    calling openat(2) under SECCOMP_RET_TRAP|0x2a ...\n");
	(void)open("/etc/hostname", O_RDONLY);
	printf("    NOT REACHED\n");
	exit(1);
}

#if defined(__x86_64__)
static void scenario_i386(void)
{
	if (install_allowlist(SB_ERRNO(EPERM)) != 0)
		die("install");
	printf("    native getpid() = %d; now getpid via int $0x80 (AUDIT_ARCH_I386) ...\n",
	       getpid());
	(void)getpid_int80();
	printf("    NOT REACHED\n");
	exit(1);
}

static void scenario_x32(void)
{
	long r;

	if (install_allowlist(SB_ERRNO(EPERM)) != 0)
		die("install");
	printf("    syscall(__NR_getpid | __X32_SYSCALL_BIT) ...\n");
	r = syscall(__NR_getpid | __X32_SYSCALL_BIT);
	printf("    NOT REACHED (r=%ld)\n", r);
	exit(1);
}

static void scenario_broken(int fixed)
{
	long r64, r32;

	if (install_broken_denylist(fixed) != 0)
		die("install");
	r64 = syscall(__NR_getpid);
	printf("    x86_64 getpid -> %ld (errno %d: %s)\n", r64, errno, strerror(errno));
	printf("    i386 getpid via int $0x80 ...\n");
	r32 = getpid_int80();
	printf("    i386 getpid -> %ld  %s\n", r32,
	       r32 > 0 ? "<== DENYLIST BYPASSED: the filter only knew x86_64 numbers" : "");
	exit(r32 > 0 ? 3 : 0);
}
#endif

/* ------------------------------------------------------------------------- */
struct scenario {
	const char *name;
	void (*fn)(void);
	int expect_sig;    /* 0: expect exit code expect_code */
	int expect_code;
	const char *desc;
};

#if defined(__x86_64__)
static void scenario_broken0(void) { scenario_broken(0); }
static void scenario_broken1(void) { scenario_broken(1); }
#endif

static const struct scenario scenarios[] = {
	{ "errno",  scenario_errno,  0, 0, "allowlist, default ERRNO(EPERM)" },
	{ "kill",   scenario_kill,   SIGSYS, 0, "allowlist, default KILL_PROCESS" },
	{ "trap",   scenario_trap,   0, 42, "allowlist, default TRAP, SIGSYS handler" },
#if defined(__x86_64__)
	{ "i386",   scenario_i386,   SIGSYS, 0, "arch check vs int $0x80" },
	{ "x32",    scenario_x32,    SIGSYS, 0, "x32 check vs __X32_SYSCALL_BIT" },
	{ "broken", scenario_broken0, 0, 3, "denylist WITHOUT arch check (bypass expected)" },
	{ "fixed",  scenario_broken1, SIGSYS, 0, "denylist WITH arch check" },
#endif
};

static int run(const struct scenario *s)
{
	int status;
	pid_t pid;

	printf("[%s] %s\n", s->name, s->desc);
	pid = fork();
	if (pid < 0) {
		perror("fork");
		return 1;
	}
	if (pid == 0) {
		if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0)
			die("PR_SET_DUMPABLE");
		s->fn();
		_exit(99);
	}
	if (waitpid(pid, &status, 0) < 0) {
		perror("waitpid");
		return 1;
	}
	if (WIFSIGNALED(status)) {
		int sig = WTERMSIG(status);
		int ok = s->expect_sig == sig;

		printf("  -> child killed by signal %d (%s): %s\n\n", sig, strsignal(sig),
		       ok ? "expected" : "UNEXPECTED");
		return !ok;
	}
	if (WIFEXITED(status)) {
		int code = WEXITSTATUS(status);
		int ok = s->expect_sig == 0 && code == s->expect_code;

		printf("  -> child exited with %d: %s\n\n", code, ok ? "expected" : "UNEXPECTED");
		return !ok;
	}
	return 1;
}

int main(int argc, char **argv)
{
	size_t i;
	int rc = 0, ran = 0;

	setvbuf(stdout, NULL, _IONBF, 0);   /* no buffering surprises across fork */
	for (i = 0; i < SB_ARRAY_SIZE(scenarios); i++) {
		int want = argc < 2, a;

		for (a = 1; a < argc; a++)
			if (strcmp(argv[a], scenarios[i].name) == 0)
				want = 1;
		if (!want)
			continue;
		rc |= run(&scenarios[i]);
		ran++;
	}
	if (!ran) {
		fprintf(stderr, "usage: %s [errno|kill|trap|i386|x32|broken|fixed ...]\n", argv[0]);
		return 2;
	}
	printf("%s (%d scenario(s))\n", rc ? "RESULT: FAIL" : "RESULT: OK", ran);
	return rc;
}
