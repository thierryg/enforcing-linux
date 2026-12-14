// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * vmtest.c — runs INSIDE the disposable QEMU guest started by run-vm.sh.
 * Never run it on a real host: it loads BPF programs and attaches cgroup
 * programs (to a throw-away cgroup of the guest).
 *
 *   vmtest load DIR       load every *.bpf.o in DIR through the real
 *                         in-kernel verifier; print per-program
 *                         verified_insns / xlated / jited sizes, or the
 *                         verifier log on failure
 *   vmtest test DIR       functional tests (tests.h): BPF_PROG_TEST_RUN with
 *                         crafted packets, and real cgroup attach for the
 *                         sock_addr / cgroup_skb examples
 *   vmtest setuid         trigger helper: setresuid(65534) and exit
 *                         (commit_creds() with a UID change, for trace-05)
 *   vmtest attach OBJ CMD [ARGS...]
 *                         load OBJ, auto-attach every program (SEC-based),
 *                         run CMD, count ring-buffer records
 *
 * Every result line starts with PASS / FAIL / SKIP so run-vm.sh can grep.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

static int n_pass, n_fail, n_skip;

static void result(const char *status, const char *fmt, ...)
{
	va_list ap;

	if (!strcmp(status, "PASS"))
		n_pass++;
	else if (!strcmp(status, "FAIL"))
		n_fail++;
	else
		n_skip++;
	printf("%s ", status);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
	fflush(stdout);
}

static int print_fn(enum libbpf_print_level lvl, const char *fmt, va_list ap)
{
	if (lvl == LIBBPF_DEBUG)
		return 0;
	return vfprintf(stdout, fmt, ap);	/* verifier log goes to the serial console */
}

static const char *base(const char *p)
{
	const char *s = strrchr(p, '/');

	return s ? s + 1 : p;
}

/* ---------------------------------------------------------------- load */

static int load_one(const char *path)
{
	struct bpf_object *obj;
	struct bpf_program *prog;
	int err;

	obj = bpf_object__open_file(path, NULL);
	if (!obj) {
		result("FAIL", "load %s: open: %s", base(path), strerror(errno));
		return -1;
	}
	err = bpf_object__load(obj);
	if (err) {
		result("FAIL", "load %s: %s (verifier log above)", base(path),
		       strerror(-err));
		bpf_object__close(obj);
		return -1;
	}
	bpf_object__for_each_program(prog, obj) {
		struct bpf_prog_info info;
		__u32 len = sizeof(info);

		memset(&info, 0, sizeof(info));
		if (bpf_obj_get_info_by_fd(bpf_program__fd(prog), &info, &len)) {
			result("FAIL", "load %s/%s: get_info: %s", base(path),
			       bpf_program__name(prog), strerror(errno));
			continue;
		}
		result("PASS", "load %s/%s type=%s verified_insns=%u xlated=%uB jited=%uB",
		       base(path), bpf_program__name(prog),
		       libbpf_bpf_prog_type_str(bpf_program__type(prog)),
		       info.verified_insns, info.xlated_prog_len, info.jited_prog_len);
	}
	bpf_object__close(obj);
	return 0;
}

static int cmp_str(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

static int cmd_load(const char *dir)
{
	char *names[512];
	struct dirent *de;
	int n = 0, i;
	DIR *d = opendir(dir);

	if (!d) {
		perror(dir);
		return 1;
	}
	while ((de = readdir(d)) && n < 512) {
		size_t l = strlen(de->d_name);

		if (l > 6 && !strcmp(de->d_name + l - 6, ".bpf.o"))
			names[n++] = strdup(de->d_name);
	}
	closedir(d);
	qsort(names, (size_t)n, sizeof(names[0]), cmp_str);
	for (i = 0; i < n; i++) {
		char path[1024];

		snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
		load_one(path);
		free(names[i]);
	}
	return 0;
}

/* -------------------------------------------------------------- attach */

static int rb_count;

static int rb_cb(void *ctx, void *data, size_t len)
{
	(void)ctx;
	(void)data;
	(void)len;
	rb_count++;
	return 0;
}

static int cmd_attach(const char *path, char **cmd)
{
	struct bpf_object *obj;
	struct bpf_program *prog;
	struct bpf_map *map;
	struct bpf_link *links[32];
	struct ring_buffer *rb = NULL;
	int nl = 0, i, status;
	pid_t pid;

	obj = bpf_object__open_file(path, NULL);
	if (!obj || bpf_object__load(obj)) {
		result("FAIL", "attach %s: load failed", base(path));
		return 1;
	}
	bpf_object__for_each_program(prog, obj) {
		struct bpf_link *l = bpf_program__attach(prog);

		if (!l) {
			result("FAIL", "attach %s/%s: %s", base(path),
			       bpf_program__name(prog), strerror(errno));
			continue;
		}
		if (nl < 32)
			links[nl++] = l;
	}
	bpf_object__for_each_map(map, obj) {
		if (bpf_map__type(map) == BPF_MAP_TYPE_RINGBUF && !rb)
			rb = ring_buffer__new(bpf_map__fd(map), rb_cb, NULL, NULL);
	}
	pid = fork();
	if (pid == 0) {
		execvp(cmd[0], cmd);
		_exit(127);
	}
	waitpid(pid, &status, 0);
	printf("INFO attach %s: '%s' exited with status %d\n", base(path), cmd[0],
	       WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	rb_count = 0;
	if (rb) {
		ring_buffer__poll(rb, 300);
		ring_buffer__consume(rb);
	}
	if (rb && rb_count > 0)
		result("PASS", "attach %s: trigger '%s' produced %d ring-buffer records",
		       base(path), cmd[0], rb_count);
	else if (rb)
		result("FAIL", "attach %s: trigger '%s' produced no record",
		       base(path), cmd[0]);
	else
		result("PASS", "attach %s: %d program(s) attached (no ring buffer)",
		       base(path), nl);
	ring_buffer__free(rb);
	for (i = 0; i < nl; i++)
		bpf_link__destroy(links[i]);
	bpf_object__close(obj);
	return 0;
}

/* --------------------------------------------------------------- tests */

#include "tests.h"

int main(int argc, char **argv)
{
	libbpf_set_print(print_fn);
	if (argc >= 3 && !strcmp(argv[1], "load"))
		cmd_load(argv[2]);
	else if (argc >= 3 && !strcmp(argv[1], "test"))
		run_tests(argv[2]);
	else if (argc >= 2 && !strcmp(argv[1], "setuid"))
		return setresuid(65534, 65534, 65534) ? 1 : 0;
	else if (argc >= 4 && !strcmp(argv[1], "attach"))
		cmd_attach(argv[2], argv + 3);
	else {
		fprintf(stderr, "usage: vmtest load DIR | test DIR | attach OBJ CMD...\n");
		return 2;
	}
	printf("SUMMARY %s pass=%d fail=%d skip=%d\n", argv[1], n_pass, n_fail, n_skip);
	return n_fail ? 1 : 0;
}
