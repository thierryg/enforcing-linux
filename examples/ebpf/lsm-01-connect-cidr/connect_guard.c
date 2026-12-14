// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * connect_guard - user-space loader for connect_guard.bpf.c (BPF LSM).
 *
 *   connect_guard --check
 *       Unprivileged pre-flight report: BTF, BPF LSM in the active LSM list,
 *       unprivileged_bpf_disabled.  Loads nothing.
 *   connect_guard [--cgroup /sys/fs/cgroup/PATH] --deny CIDR [--deny CIDR]...
 *       Loads and attaches the program, prints denials until SIGINT/SIGTERM.
 *       [ROOT REQUIRED: CAP_BPF + CAP_PERFMON (kernel/bpf/syscall.c:
 *       is_perfmon_prog_type()); CAP_SYS_ADMIN before 5.8.]  [LAB ONLY]
 *
 * Detaching: the program is attached through a BPF link owned by this
 * process; exiting closes the link and the hook is removed.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "connect_guard.h"
#include "connect_guard.skel.h"

#define MAX_DENY 64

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

static bool bpf_lsm_active(void)
{
	char buf[512] = { 0 };
	FILE *f = fopen("/sys/kernel/security/lsm", "re");
	bool found = false;
	char *tok, *save = NULL;

	if (!f)
		return false;
	if (fgets(buf, sizeof(buf), f)) {
		buf[strcspn(buf, "\n")] = '\0';
		for (tok = strtok_r(buf, ",", &save); tok;
		     tok = strtok_r(NULL, ",", &save))
			if (!strcmp(tok, "bpf"))
				found = true;
	}
	fclose(f);
	return found;
}

static int check(void)
{
	char lsm[512] = "(unreadable)";
	char upriv[16] = "(unreadable)";
	FILE *f;
	int ok = 1;

	f = fopen("/sys/kernel/security/lsm", "re");
	if (f) {
		if (!fgets(lsm, sizeof(lsm), f))
			strcpy(lsm, "(empty)");
		lsm[strcspn(lsm, "\n")] = '\0';
		fclose(f);
	}
	f = fopen("/proc/sys/kernel/unprivileged_bpf_disabled", "re");
	if (f) {
		if (!fgets(upriv, sizeof(upriv), f))
			strcpy(upriv, "?");
		upriv[strcspn(upriv, "\n")] = '\0';
		fclose(f);
	}
	printf("kernel BTF (/sys/kernel/btf/vmlinux): %s\n",
	       access("/sys/kernel/btf/vmlinux", R_OK) == 0 ? "present" : "MISSING");
	printf("active LSMs: %s\n", lsm);
	if (bpf_lsm_active()) {
		printf("BPF LSM: active\n");
	} else {
		printf("BPF LSM: NOT in the active LSM list -> lsm/ programs can "
		       "load and attach but never run (bpf_lsm_* stubs are not\n  registered as hooks).\n"
		       "  Fix (LAB ONLY): CONFIG_BPF_LSM=y and add \"bpf\" to "
		       "lsm= on the kernel command line.\n");
		ok = 0;
	}
	printf("kernel.unprivileged_bpf_disabled: %s "
	       "(BPF_PROG_TYPE_LSM always needs CAP_BPF+CAP_PERFMON)\n",
	       upriv);
	return ok ? 0 : 3;
}

static int parse_cidr(const char *s, struct connect_guard_bpf *skel)
{
	char ip[INET6_ADDRSTRLEN + 1];
	const char *slash = strchr(s, '/');
	size_t len = slash ? (size_t)(slash - s) : strlen(s);
	long plen = -1;
	__u8 one = 1;
	char *end;

	if (len >= sizeof(ip)) {
		fprintf(stderr, "bad CIDR: %s\n", s);
		return -1;
	}
	memcpy(ip, s, len);
	ip[len] = '\0';
	if (slash) {
		errno = 0;
		plen = strtol(slash + 1, &end, 10);
		if (errno || *end != '\0' || plen < 0) {
			fprintf(stderr, "bad prefix length: %s\n", s);
			return -1;
		}
	}
	if (strchr(ip, ':')) {
		struct cg_v6_key k6 = { 0 };

		if (inet_pton(AF_INET6, ip, k6.addr) != 1 || plen > 128) {
			fprintf(stderr, "bad IPv6 CIDR: %s\n", s);
			return -1;
		}
		k6.prefixlen = plen < 0 ? 128 : (__u32)plen;
		if (bpf_map__update_elem(skel->maps.deny_v6, &k6, sizeof(k6),
					 &one, sizeof(one), BPF_ANY)) {
			fprintf(stderr, "update deny_v6: %s\n", strerror(errno));
			return -1;
		}
	} else {
		struct cg_v4_key k4 = { 0 };

		if (inet_pton(AF_INET, ip, k4.addr) != 1 || plen > 32) {
			fprintf(stderr, "bad IPv4 CIDR: %s\n", s);
			return -1;
		}
		k4.prefixlen = plen < 0 ? 32 : (__u32)plen;
		if (bpf_map__update_elem(skel->maps.deny_v4, &k4, sizeof(k4),
					 &one, sizeof(one), BPF_ANY)) {
			fprintf(stderr, "update deny_v4: %s\n", strerror(errno));
			return -1;
		}
	}
	return 0;
}

static int on_event(void *ctx, void *data, size_t size)
{
	const struct cg_event *e = data;
	char addr[INET6_ADDRSTRLEN] = "?";

	(void)ctx;
	if (size < sizeof(*e))
		return 0;
	if (e->family == 2)
		inet_ntop(AF_INET, e->addr, addr, sizeof(addr));
	else
		inet_ntop(AF_INET6, e->addr, addr, sizeof(addr));
	printf("DENY connect pid=%u uid=%u comm=%.16s cgroup=%llu dst=%s port=%u\n",
	       e->pid, e->uid, e->comm, (unsigned long long)e->cgroup_id, addr,
	       e->port);
	fflush(stdout);
	return 0;
}

static void usage(const char *p)
{
	fprintf(stderr,
		"usage: %s --check\n"
		"       %s [--cgroup /sys/fs/cgroup/PATH] --deny CIDR [--deny CIDR]...\n",
		p, p);
}

int main(int argc, char **argv)
{
	const char *deny[MAX_DENY], *cgroup = NULL;
	struct connect_guard_bpf *skel = NULL;
	struct ring_buffer *rb = NULL;
	int ndeny = 0, i, err = 1, cg_fd = -1;
	__u32 zero = 0;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--check"))
			return check();
		else if (!strcmp(argv[i], "--cgroup") && i + 1 < argc)
			cgroup = argv[++i];
		else if (!strcmp(argv[i], "--deny") && i + 1 < argc &&
			 ndeny < MAX_DENY)
			deny[ndeny++] = argv[++i];
		else {
			usage(argv[0]);
			return 2;
		}
	}
	if (!ndeny) {
		usage(argv[0]);
		return 2;
	}
	if (!bpf_lsm_active()) {
		fprintf(stderr, "refusing to load: \"bpf\" is not in "
			"/sys/kernel/security/lsm (run --check)\n");
		return 3;
	}

	libbpf_set_print(libbpf_print);
	skel = connect_guard_bpf__open();
	if (!skel) {
		fprintf(stderr, "open skeleton: %s\n", strerror(errno));
		return 1;
	}
	skel->rodata->restrict_to_cgroup = cgroup != NULL;

	if (connect_guard_bpf__load(skel)) {
		fprintf(stderr, "load (verifier log above): %s\n", strerror(errno));
		goto out;
	}
	if (cgroup) {
		cg_fd = open(cgroup, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (cg_fd < 0) {
			fprintf(stderr, "open %s: %s\n", cgroup, strerror(errno));
			goto out;
		}
		if (bpf_map__update_elem(skel->maps.target_cgroup, &zero,
					 sizeof(zero), &cg_fd, sizeof(cg_fd),
					 BPF_ANY)) {
			fprintf(stderr, "set cgroup: %s\n", strerror(errno));
			goto out;
		}
	}
	/* Populate rules before attaching: no window with an empty deny list. */
	for (i = 0; i < ndeny; i++)
		if (parse_cidr(deny[i], skel))
			goto out;

	if (connect_guard_bpf__attach(skel)) {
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
	printf("connect_guard attached (%d rules%s%s); Ctrl-C to detach\n",
	       ndeny, cgroup ? ", cgroup " : "", cgroup ? cgroup : "");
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
	connect_guard_bpf__destroy(skel);	/* closes links: hook removed */
	if (cg_fd >= 0)
		close(cg_fd);
	return err;
}
