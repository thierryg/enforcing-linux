// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * Lab 12 - CO-RE execve tracer (user-space loader).
 *
 * Usage: execsnoop [-u UID] [-d SECONDS]
 * Needs CAP_BPF + CAP_PERFMON (kernel >= 5.8) or root.  [LAB ONLY]
 */
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <bpf/libbpf.h>
#include "execsnoop.h"
#include "execsnoop.skel.h"

static volatile sig_atomic_t stop;

static void on_signal(int sig)
{
	(void)sig;
	stop = 1;
}

static int libbpf_print(enum libbpf_print_level level, const char *fmt,
			va_list args)
{
	if (level == LIBBPF_DEBUG)
		return 0;
	return vfprintf(stderr, fmt, args);
}

static int handle_event(void *ctx, void *data, size_t len)
{
	const struct exec_event *e = data;
	char auid[16];

	(void)ctx;
	if (len < sizeof(*e))
		return 0;
	if (e->auid == AUID_UNSET)
		snprintf(auid, sizeof(auid), "unset");
	else
		snprintf(auid, sizeof(auid), "%u", e->auid);
	printf("%-14.6f %-7u %-7u %-6u %-6s %-16s %s\n",
	       (double)e->ts_ns / 1e9, e->pid, e->ppid, e->uid, auid,
	       e->comm, e->filename);
	fflush(stdout);
	return 0;
}

static long parse_long(const char *s, long min, long max)
{
	char *end;
	long v;

	errno = 0;
	v = strtol(s, &end, 10);
	if (errno || *end || v < min || v > max) {
		fprintf(stderr, "invalid number: %s\n", s);
		exit(EXIT_FAILURE);
	}
	return v;
}

int main(int argc, char **argv)
{
	struct execsnoop_bpf *skel;
	struct ring_buffer *rb = NULL;
	long uid = -1, duration = 0;
	time_t deadline = 0;
	int err, opt;

	while ((opt = getopt(argc, argv, "u:d:h")) != -1) {
		switch (opt) {
		case 'u':
			uid = parse_long(optarg, 0, INT_MAX);
			break;
		case 'd':
			duration = parse_long(optarg, 1, 86400);
			break;
		default:
			fprintf(stderr, "usage: %s [-u UID] [-d SECONDS]\n", argv[0]);
			return opt == 'h' ? EXIT_SUCCESS : EXIT_FAILURE;
		}
	}

	libbpf_set_print(libbpf_print);
	if (signal(SIGINT, on_signal) == SIG_ERR ||
	    signal(SIGTERM, on_signal) == SIG_ERR) {
		perror("signal");
		return EXIT_FAILURE;
	}

	skel = execsnoop_bpf__open();
	if (!skel) {
		fprintf(stderr, "failed to open BPF skeleton: %s\n", strerror(errno));
		return EXIT_FAILURE;
	}
	skel->rodata->filter_uid = (int)uid;	/* must be set before load */

	err = execsnoop_bpf__load(skel);	/* verifier runs here */
	if (err) {
		fprintf(stderr, "failed to load BPF object: %d\n", err);
		goto out;
	}
	err = execsnoop_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "failed to attach: %d\n", err);
		goto out;
	}
	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event,
			      NULL, NULL);
	if (!rb) {
		err = -errno;
		fprintf(stderr, "failed to create ring buffer: %d\n", err);
		goto out;
	}

	if (duration)
		deadline = time(NULL) + duration;
	printf("%-14s %-7s %-7s %-6s %-6s %-16s %s\n",
	       "TIME(s)", "PID", "PPID", "UID", "AUID", "COMM", "FILENAME");
	while (!stop) {
		err = ring_buffer__poll(rb, 100 /* ms */);
		if (err == -EINTR) {
			err = 0;
			break;
		}
		if (err < 0) {
			fprintf(stderr, "ring_buffer__poll: %d\n", err);
			break;
		}
		if (deadline && time(NULL) >= deadline)
			break;
		err = 0;
	}
out:
	ring_buffer__free(rb);
	execsnoop_bpf__destroy(skel);	/* detaches and unloads */
	return err ? EXIT_FAILURE : EXIT_SUCCESS;
}
