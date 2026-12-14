/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Lab 14 - code shared by the raw-BPF and the libseccomp variants.
 *
 * Policy (identical in both variants):
 *   allow   read, close, fstat/newfstatat, getpid, rt_sigreturn, exit,
 *           exit_group
 *   allow   write ONLY when fd (args[0]) is 1 or 2
 *   default DEFAULT_ACTION, chosen at run time: ERRNO(EPERM) or KILL_PROCESS
 *   arch    anything that is not the native ABI (including x32 on x86_64)
 *           is killed, whatever the default action is.
 *
 * Each variant defines install_filter(); this file provides the test
 * harness: one forked child per scenario, so a killed child cannot take the
 * harness down, and the parent checks the wait status.
 */
#ifndef LAB14_DEMO_COMMON_H
#define LAB14_DEMO_COMMON_H

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum demo_mode { MODE_ERRNO, MODE_KILL };

/* Provided by the variant. Returns 0 on success, -errno on failure. */
static int install_filter(enum demo_mode mode, int log_flag);

/* Async-signal-safe and malloc-free output: only write(2) to fd 1. */
static void say(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));
static void say(const char *fmt, ...)
{
	char buf[256];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n > 0) {
		size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1;

		if (write(STDOUT_FILENO, buf, len) < 0)
			_exit(3);
	}
}

/* Runs inside the child, AFTER the filter is installed. */
static void exercise(int try_x32)
{
	long rc;

	say("  child %ld: write(1) allowed\n", (long)getpid());

	rc = syscall(SYS_write, 5, "x", 1);
	say("  write(5, ...)       -> %ld (%s)\n", rc,
	    rc < 0 ? strerror(errno) : "OK");

	rc = syscall(SYS_openat, AT_FDCWD, "/etc/hostname", O_RDONLY | O_CLOEXEC);
	say("  openat(/etc/hostname) -> %ld (%s)\n", rc,
	    rc < 0 ? strerror(errno) : "OK");

#if defined(__x86_64__)
	if (try_x32) {
		/* Same number, x32 ABI: must die even in ERRNO mode. */
		rc = syscall(0x40000000L | SYS_getpid);
		say("  x32 getpid          -> %ld (NOT killed: arch check missing!)\n", rc);
	}
#else
	(void)try_x32;
#endif
	_exit(0);
}

static int run_child(const char *name, enum demo_mode mode, int log_flag,
		     int try_x32, int expect_sig)
{
	int status, err, ok;
	pid_t pid;

	say("[%s]\n", name);
	pid = fork();
	if (pid < 0) {
		perror("fork");
		return 0;
	}
	if (pid == 0) {
		err = install_filter(mode, log_flag);
		if (err) {
			say("  install_filter failed: %s\n", strerror(-err));
			_exit(2);
		}
		exercise(try_x32);
	}
	if (waitpid(pid, &status, 0) < 0) {
		perror("waitpid");
		return 0;
	}
	if (WIFSIGNALED(status)) {
		say("  child terminated by signal %d (%s)\n", WTERMSIG(status),
		    strsignal(WTERMSIG(status)));
		ok = expect_sig && WTERMSIG(status) == SIGSYS;
	} else {
		say("  child exited with status %d\n", WEXITSTATUS(status));
		ok = !expect_sig && WEXITSTATUS(status) == 0;
	}
	say("  => %s\n\n", ok ? "PASS" : "FAIL");
	return ok;
}

static int selftest(int log_flag)
{
	int pass = 0, total = 0;

	total++; pass += run_child("ERRNO(EPERM) default", MODE_ERRNO, log_flag, 0, 0);
	total++; pass += run_child("KILL_PROCESS default", MODE_KILL, log_flag, 0, 1);
#if defined(__x86_64__)
	total++; pass += run_child("x32 ABI under ERRNO default", MODE_ERRNO, log_flag, 1, 1);
#endif
	say("%d/%d scenarios passed\n", pass, total);
	return pass == total ? EXIT_SUCCESS : EXIT_FAILURE;
}

#endif /* LAB14_DEMO_COMMON_H */
