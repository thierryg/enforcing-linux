// SPDX-License-Identifier: MIT
/*
 * strict.c - SECCOMP_MODE_STRICT demonstration.
 *
 * Strict mode (Linux 2.6.12, 2005) allows exactly read(2), write(2), _exit(2)
 * (the per-thread exit, NOT exit_group) and sigreturn(2). Anything else is
 * answered with SIGKILL. No filter, no no_new_privs requirement.
 *
 * Kernel reference: kernel/seccomp.c: mode1_syscalls[], __secure_computing_strict().
 *
 * Three children are forked so the parent can report how each one ended:
 *   A  enters strict mode, uses write(2) on an fd opened BEFORE the
 *      transition, then leaves with the raw exit(2) syscall      -> exit 0
 *   B  enters strict mode and calls getpid(2)                    -> SIGKILL
 *   C  enters strict mode and returns from main() normally; glibc
 *      calls exit_group(2), which strict mode does not allow     -> SIGKILL
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void raw_write(int fd, const char *s)
{
	/* write(2) is allowed in strict mode. Avoid stdio: it may call
	 * fstat/brk/mmap the first time it is used. */
	size_t len = strlen(s);

	while (len > 0) {
		ssize_t n = write(fd, s, len);

		if (n <= 0)
			return;
		s += n;
		len -= (size_t)n;
	}
}

static void enter_strict(void)
{
	if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT, 0, 0, 0) != 0) {
		perror("prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT)");
		_exit(2);
	}
}

static void child_a(int fd)
{
	enter_strict();
	raw_write(fd, "  [A] in strict mode: write() to a pre-opened fd works\n");
	/* Raw exit(2) (SYS_exit), not exit_group(2). */
	syscall(SYS_exit, 0);
}

static void child_b(void)
{
	enter_strict();
	raw_write(STDOUT_FILENO, "  [B] in strict mode: calling getpid() ...\n");
	(void)syscall(SYS_getpid);
	raw_write(STDOUT_FILENO, "  [B] NOT REACHED\n");
	syscall(SYS_exit, 1);
}

static void child_c(void)
{
	enter_strict();
	raw_write(STDOUT_FILENO, "  [C] in strict mode: calling exit(0) -> exit_group(2) ...\n");
	exit(0);
}

static int report(const char *name, pid_t pid, int expect_sig)
{
	int status;

	if (waitpid(pid, &status, 0) < 0) {
		perror("waitpid");
		return 1;
	}
	if (WIFEXITED(status)) {
		printf("child %s: exited with status %d%s\n", name, WEXITSTATUS(status),
		       expect_sig ? "  (UNEXPECTED)" : "  (expected)");
		return expect_sig ? 1 : WEXITSTATUS(status);
	}
	if (WIFSIGNALED(status)) {
		int sig = WTERMSIG(status);

		printf("child %s: killed by signal %d (%s)%s\n", name, sig, strsignal(sig),
		       sig == expect_sig ? "  (expected)" : "  (UNEXPECTED)");
		return sig == expect_sig ? 0 : 1;
	}
	return 1;
}

int main(void)
{
	int fd, rc = 0;
	pid_t pid;

	/* Resources must be acquired before the transition: open(2) is gone after. */
	fd = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
	if (fd < 0) {
		perror("fcntl(F_DUPFD_CLOEXEC)");
		fd = STDOUT_FILENO;
	}
	setvbuf(stdout, NULL, _IONBF, 0);

	printf("SECCOMP_MODE_STRICT demo (pid %d)\n", getpid());

	pid = fork();
	if (pid < 0) { perror("fork"); return 1; }
	if (pid == 0) child_a(fd);
	rc |= report("A", pid, 0);

	pid = fork();
	if (pid < 0) { perror("fork"); return 1; }
	if (pid == 0) child_b();
	rc |= report("B", pid, SIGKILL);

	pid = fork();
	if (pid < 0) { perror("fork"); return 1; }
	if (pid == 0) child_c();
	rc |= report("C", pid, SIGKILL);

	if (fd != STDOUT_FILENO)
		close(fd);
	printf("%s\n", rc ? "RESULT: FAIL" : "RESULT: OK");
	return rc ? 1 : 0;
}
