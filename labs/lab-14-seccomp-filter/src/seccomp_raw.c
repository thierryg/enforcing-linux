// SPDX-License-Identifier: GPL-2.0
/*
 * Lab 14 - seccomp-bpf allowlist written as raw classic BPF.
 *
 * Usage: seccomp_raw [--log]
 *   --log  install with SECCOMP_FILTER_FLAG_LOG, so ERRNO verdicts are also
 *          logged (audit type=1326 / "audit: type=1326" in the kernel log).
 *
 * No privilege needed: PR_SET_NO_NEW_PRIVS is set first, which is what lets
 * an unprivileged task install a filter (Documentation/userspace-api/
 * seccomp_filter.rst).
 */
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>

#include "demo_common.h"

#if defined(__x86_64__)
#define ARCH_NR AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ARCH_NR AUDIT_ARCH_AARCH64
#else
#error "lab 14 supports x86_64 and aarch64 only"
#endif

/* Low/high 32-bit halves of a 64-bit syscall argument in seccomp_data. */
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define ARG_LO(n) (offsetof(struct seccomp_data, args[n]))
#define ARG_HI(n) (offsetof(struct seccomp_data, args[n]) + 4)
#else
#define ARG_LO(n) (offsetof(struct seccomp_data, args[n]) + 4)
#define ARG_HI(n) (offsetof(struct seccomp_data, args[n]))
#endif

#define ALLOW(nr) \
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
	BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

static int install_filter(enum demo_mode mode, int log_flag)
{
	struct sock_filter filter[] = {
		/* 1. Architecture: a foreign ABI has different numbers. */
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH_NR, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

		/* 2. Syscall number. */
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#if defined(__x86_64__)
		/* x32 shares AUDIT_ARCH_X86_64: reject nr >= __X32_SYSCALL_BIT. */
		BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
		/* 3. Plain allowlist. */
		ALLOW(__NR_read),
		ALLOW(__NR_close),
#ifdef __NR_fstat
		ALLOW(__NR_fstat),
#endif
		ALLOW(__NR_newfstatat),
		ALLOW(__NR_getpid),
		ALLOW(__NR_rt_sigreturn),
		ALLOW(__NR_exit),
		ALLOW(__NR_exit_group),

		/* 4. write(fd, ...) only for fd 1 and 2 (full 64-bit compare). */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_write, 0, 6),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, ARG_HI(0)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 4),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, ARG_LO(0)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1, 1, 0),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

		/* 5. Default action, patched below. */
		BPF_STMT(BPF_RET | BPF_K, 0),
	};
	const size_t n = sizeof(filter) / sizeof(filter[0]);
	struct sock_fprog prog = {
		.len = (unsigned short)n,
		.filter = filter,
	};
	unsigned int flags = log_flag ? SECCOMP_FILTER_FLAG_LOG : 0;

	filter[n - 1].k = mode == MODE_KILL ? SECCOMP_RET_KILL_PROCESS
					    : SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA);

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
		return -errno;
	if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog) < 0)
		return -errno;
	return 0;
}

int main(int argc, char **argv)
{
	int log_flag = argc > 1 && strcmp(argv[1], "--log") == 0;

	say("seccomp_raw: classic BPF allowlist (%s)\n\n",
	    log_flag ? "SECCOMP_FILTER_FLAG_LOG" : "no log flag");
	return selftest(log_flag);
}
