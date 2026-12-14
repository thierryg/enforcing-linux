// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * exec_guard - loader for exec_guard.bpf.c (BPF LSM, no-exec from tmpfs).
 *
 *   exec_guard --check                 unprivileged pre-flight, loads nothing
 *   exec_guard [--audit] [--cgroup /sys/fs/cgroup/PATH] [--fs NAME|0xMAGIC]...
 *       NAME is tmpfs or ramfs (default: both).  --audit reports without
 *       denying (deploy in audit mode first!).
 *       [ROOT REQUIRED: CAP_BPF + CAP_PERFMON to load/attach BPF_PROG_TYPE_LSM]
 *       [LAB ONLY]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/magic.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "exec_guard.h"
#include "exec_guard.skel.h"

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

static bool lsm_list_has(const char *name, char *out, size_t outlen)
{
	char buf[512] = { 0 }, *tok, *save = NULL;
	FILE *f = fopen("/sys/kernel/security/lsm", "re");
	bool found = false;

	if (!f) {
		snprintf(out, outlen, "(unreadable: %s)", strerror(errno));
		return false;
	}
	if (!fgets(buf, sizeof(buf), f))
		buf[0] = '\0';
	fclose(f);
	buf[strcspn(buf, "\n")] = '\0';
	snprintf(out, outlen, "%s", buf);
	for (tok = strtok_r(buf, ",", &save); tok;
	     tok = strtok_r(NULL, ",", &save))
		if (!strcmp(tok, name))
			found = true;
	return found;
}

static int check(void)
{
	char lsm[512];
	bool ok = lsm_list_has("bpf", lsm, sizeof(lsm));

	printf("kernel BTF: %s\n", access("/sys/kernel/btf/vmlinux", R_OK) ?
	       "MISSING" : "present");
	printf("active LSMs: %s\n", lsm);
	printf("BPF LSM: %s\n", ok ? "active" :
	       "NOT active (add \"bpf\" to lsm=, LAB ONLY); programs would never run");
	return ok ? 0 : 3;
}

static const char *hook_name(__u32 h)
{
	switch (h) {
	case EG_HOOK_BPRM_CHECK: return "bprm_check_security";
	case EG_HOOK_MMAP_FILE: return "mmap_file";
	case EG_HOOK_MPROTECT: return "file_mprotect";
	default: return "?";
	}
}

static int on_event(void *ctx, void *data, size_t size)
{
	const struct eg_event *e = data;

	(void)ctx;
	if (size < sizeof(*e))
		return 0;
	printf("%s %s pid=%u uid=%u comm=%.16s ino=%llu s_magic=0x%x cgroup=%llu %s\n",
	       e->enforced ? "DENY " : "AUDIT", hook_name(e->hook), e->pid,
	       e->uid, e->comm, (unsigned long long)e->ino, e->s_magic,
	       (unsigned long long)e->cgroup_id, e->filename);
	fflush(stdout);
	return 0;
}

static int parse_fs(const char *s, __u32 *magic)
{
	char *end;
	unsigned long v;

	if (!strcmp(s, "tmpfs")) {
		*magic = TMPFS_MAGIC;
		return 0;
	}
	if (!strcmp(s, "ramfs")) {
		*magic = RAMFS_MAGIC;
		return 0;
	}
	errno = 0;
	v = strtoul(s, &end, 0);
	if (errno || *end != '\0' || v == 0 || v > 0xffffffffUL) {
		fprintf(stderr, "bad --fs value: %s\n", s);
		return -1;
	}
	*magic = (__u32)v;
	return 0;
}

int main(int argc, char **argv)
{
	struct exec_guard_bpf *skel = NULL;
	struct ring_buffer *rb = NULL;
	__u32 magics[EG_MAX_FS], zero = 0;
	const char *cgroup = NULL;
	int nmagic = 0, i, err = 1, cg_fd = -1;
	bool audit = false;
	char lsm[512];
	__u8 one = 1;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--check"))
			return check();
		else if (!strcmp(argv[i], "--audit"))
			audit = true;
		else if (!strcmp(argv[i], "--cgroup") && i + 1 < argc)
			cgroup = argv[++i];
		else if (!strcmp(argv[i], "--fs") && i + 1 < argc &&
			 nmagic < EG_MAX_FS) {
			if (parse_fs(argv[++i], &magics[nmagic++]))
				return 2;
		} else {
			fprintf(stderr, "usage: %s --check | [--audit] [--cgroup DIR] "
				"[--fs tmpfs|ramfs|0xMAGIC]...\n", argv[0]);
			return 2;
		}
	}
	if (!nmagic) {
		magics[nmagic++] = TMPFS_MAGIC;
		magics[nmagic++] = RAMFS_MAGIC;
	}
	if (!lsm_list_has("bpf", lsm, sizeof(lsm))) {
		fprintf(stderr, "refusing to load: \"bpf\" not in active LSMs (%s)\n",
			lsm);
		return 3;
	}

	libbpf_set_print(libbpf_print);
	skel = exec_guard_bpf__open();
	if (!skel) {
		fprintf(stderr, "open skeleton: %s\n", strerror(errno));
		return 1;
	}
	skel->rodata->enforce = !audit;
	skel->rodata->restrict_to_cgroup = cgroup != NULL;
	if (exec_guard_bpf__load(skel)) {
		fprintf(stderr, "load: %s\n", strerror(errno));
		goto out;
	}
	if (cgroup) {
		cg_fd = open(cgroup, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (cg_fd < 0 ||
		    bpf_map__update_elem(skel->maps.target_cgroup, &zero,
					 sizeof(zero), &cg_fd, sizeof(cg_fd),
					 BPF_ANY)) {
			fprintf(stderr, "cgroup %s: %s\n", cgroup, strerror(errno));
			goto out;
		}
	}
	for (i = 0; i < nmagic; i++)
		if (bpf_map__update_elem(skel->maps.deny_fs, &magics[i],
					 sizeof(magics[i]), &one, sizeof(one),
					 BPF_ANY)) {
			fprintf(stderr, "deny_fs: %s\n", strerror(errno));
			goto out;
		}
	if (exec_guard_bpf__attach(skel)) {
		fprintf(stderr, "attach: %s\n", strerror(errno));
		goto out;
	}
	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event, NULL,
			      NULL);
	if (!rb) {
		fprintf(stderr, "ring buffer: %s\n", strerror(errno));
		goto out;
	}
	if (signal(SIGINT, on_signal) == SIG_ERR ||
	    signal(SIGTERM, on_signal) == SIG_ERR) {
		fprintf(stderr, "signal: %s\n", strerror(errno));
		goto out;
	}
	printf("exec_guard attached in %s mode; Ctrl-C to detach\n",
	       audit ? "AUDIT" : "ENFORCE");
	while (!stop) {
		int n = ring_buffer__poll(rb, 250);

		if (n < 0 && n != -EINTR) {
			fprintf(stderr, "poll: %d\n", n);
			goto out;
		}
	}
	err = 0;
out:
	ring_buffer__free(rb);
	exec_guard_bpf__destroy(skel);
	if (cg_fd >= 0)
		close(cg_fd);
	return err;
}
