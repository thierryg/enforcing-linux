// SPDX-License-Identifier: MIT
/*
 * tsync.c - seccomp filters are per-thread; SECCOMP_FILTER_FLAG_TSYNC (3.17)
 * applies the calling thread's filter tree to every thread of the process.
 *
 * Two runs, each in a forked child process:
 *   1. no TSYNC : the main thread installs "uname -> EPERM"; a worker thread
 *                 created BEFORE the install still calls uname() successfully.
 *   2. TSYNC    : the same filter with SECCOMP_FILTER_FLAG_TSYNC; the worker
 *                 is now filtered as well.
 *   3. TSYNC failure path: a worker installs its own extra filter first, so
 *                 its filter tree is no longer an ancestor of the main
 *                 thread's; TSYNC then fails and seccomp() returns that
 *                 worker's TID (the documented failure mode), or -1/ESRCH
 *                 with SECCOMP_FILTER_FLAG_TSYNC_ESRCH (5.7).
 *
 * Threads created AFTER a filter is installed always inherit it (clone copies
 * the filter pointer), TSYNC or not.
 *
 * Kernel reference: kernel/seccomp.c: seccomp_can_sync_threads(),
 * seccomp_sync_threads(), is_ancestor().
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#include "seccomp_bpf.h"

static pthread_barrier_t before_install, after_install, worker_done;
static int worker_extra_filter;

static int deny_uname(unsigned int flags)
{
	struct sock_filter f[] = {
		SB_VALIDATE_ARCH(SECCOMP_RET_KILL_PROCESS),
		SB_LOAD_NR,
		SB_ACTION(__NR_uname, SB_ERRNO(EPERM)),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};

	return sb_install(f, (unsigned short)SB_ARRAY_SIZE(f), flags);
}

static int deny_getppid_this_thread(void)
{
	struct sock_filter f[] = {
		SB_VALIDATE_ARCH(SECCOMP_RET_KILL_PROCESS),
		SB_LOAD_NR,
		SB_ACTION(__NR_getppid, SB_ERRNO(EPERM)),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};

	return sb_install(f, (unsigned short)SB_ARRAY_SIZE(f), 0);
}

static void *worker(void *arg)
{
	struct utsname u;
	int r;

	(void)arg;
	if (worker_extra_filter && deny_getppid_this_thread() != 0)
		perror("worker: own filter");
	pthread_barrier_wait(&before_install);   /* main installs now */
	pthread_barrier_wait(&after_install);
	r = uname(&u);
	printf("    worker tid %ld: uname() = %d%s%s\n", (long)gettid(), r,
	       r ? " errno=" : "", r ? strerror(errno) : "");
	pthread_barrier_wait(&worker_done);
	return (void *)(long)r;
}

static int run(int mode)
{
	pthread_t t;
	void *wret;
	long r;
	unsigned int flags = 0;

	worker_extra_filter = (mode == 3 || mode == 4);
	if (mode >= 2)
		flags |= SECCOMP_FILTER_FLAG_TSYNC;
	if (mode == 4)
		flags |= SECCOMP_FILTER_FLAG_TSYNC_ESRCH;

	pthread_barrier_init(&before_install, NULL, 2);
	pthread_barrier_init(&after_install, NULL, 2);
	pthread_barrier_init(&worker_done, NULL, 2);
	if (pthread_create(&t, NULL, worker, NULL) != 0) {
		perror("pthread_create");
		return 1;
	}
	pthread_barrier_wait(&before_install);
	errno = 0;
	r = deny_uname(flags);
	printf("    main  tid %ld: seccomp(SET_MODE_FILTER, flags=0x%x) = %ld%s%s\n",
	       (long)gettid(), flags, r, errno ? " errno=" : "", errno ? strerror(errno) : "");
	if (r > 0)
		printf("    -> TSYNC failed: returned the TID of the thread that could not be synced\n");
	pthread_barrier_wait(&after_install);
	pthread_barrier_wait(&worker_done);
	pthread_join(t, &wret);
	{
		struct utsname u;
		int m = uname(&u);

		printf("    main  tid %ld: uname() = %d%s\n", (long)gettid(), m,
		       m ? " (filtered)" : "");
	}
	switch (mode) {
	case 1: return !((long)wret == 0);          /* worker NOT filtered */
	case 2: return !((long)wret == -1);         /* worker filtered */
	case 3: return !(r > 0 && (long)wret == 0);  /* sync refused, TID returned */
	case 4: return !(r == -1 && (long)wret == 0);
	}
	return 1;
}

int main(void)
{
	static const char *names[] = { "", "no TSYNC", "TSYNC",
		"TSYNC, worker has a divergent filter", "TSYNC|TSYNC_ESRCH, divergent filter" };
	int mode, rc = 0;

	setvbuf(stdout, NULL, _IONBF, 0);
	for (mode = 1; mode <= 4; mode++) {
		int st;
		pid_t pid;

		printf("[%d] %s\n", mode, names[mode]);
		pid = fork();
		if (pid < 0) {
			perror("fork");
			return 1;
		}
		if (pid == 0)
			_exit(run(mode));
		if (waitpid(pid, &st, 0) < 0) {
			perror("waitpid");
			return 1;
		}
		printf("  -> %s\n\n", WIFEXITED(st) && WEXITSTATUS(st) == 0 ? "expected" : "UNEXPECTED");
		rc |= !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
	}
	printf("%s\n", rc ? "RESULT: FAIL" : "RESULT: OK");
	return rc;
}
