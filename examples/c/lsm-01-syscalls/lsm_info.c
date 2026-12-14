// SPDX-License-Identifier: MIT
/*
 * lsm_info - query the LSM syscalls added in Linux 6.8:
 *   lsm_list_modules(2)   -> active LSM IDs, in hook-call order
 *   lsm_get_self_attr(2)  -> this task's LSM_ATTR_CURRENT for every LSM that
 *                            provides one (SELinux, Smack, AppArmor)
 * and compare with the legacy text interfaces /sys/kernel/security/lsm and
 * /proc/self/attr/current.  Unprivileged, read-only.
 *
 * Builds against old headers: syscall numbers and structs are defined locally
 * when <linux/lsm.h> is missing (glibc has no wrappers as of 2.35).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* include/uapi/linux/lsm.h (6.8+); numbers are identical on all archs
 * that use the generic syscall table and on x86_64. */
#ifndef __NR_lsm_get_self_attr
#define __NR_lsm_get_self_attr 459
#endif
#ifndef __NR_lsm_set_self_attr
#define __NR_lsm_set_self_attr 460
#endif
#ifndef __NR_lsm_list_modules
#define __NR_lsm_list_modules 461
#endif

#define LSM_ATTR_CURRENT 100

struct lsm_ctx_hdr {		/* struct lsm_ctx without the flexible array */
	uint64_t id;
	uint64_t flags;
	uint64_t len;
	uint64_t ctx_len;
};

static const char *lsm_name(uint64_t id)
{
	static const char *const names[] = {
		"capability", "selinux", "smack", "tomoyo", "apparmor", "yama",
		"loadpin", "safesetid", "lockdown", "bpf", "landlock", "ima",
		"evm", "ipe",
	};

	if (id >= 100 && id < 100 + sizeof(names) / sizeof(names[0]))
		return names[id - 100];
	return "unknown";
}

static void print_text_file(const char *label, const char *path)
{
	char buf[512];
	FILE *f = fopen(path, "re");

	if (!f) {
		printf("%-34s (%s)\n", label, strerror(errno));
		return;
	}
	if (fgets(buf, sizeof(buf), f)) {
		buf[strcspn(buf, "\n")] = '\0';
		printf("%-34s %s\n", label, buf);
	} else {
		printf("%-34s (empty)\n", label);
	}
	fclose(f);
}

static int list_modules(void)
{
	uint32_t size = 0;
	uint64_t *ids;
	long n, i;

	/* First call with size 0: -E2BIG and the required size. */
	n = syscall(__NR_lsm_list_modules, NULL, &size, 0);
	if (n < 0 && errno != E2BIG) {
		printf("lsm_list_modules(2):               unavailable (%s; needs Linux >= 6.8)\n",
		       strerror(errno));
		return -1;
	}
	ids = calloc(1, size ? size : sizeof(*ids));
	if (!ids) {
		perror("calloc");
		return -1;
	}
	n = syscall(__NR_lsm_list_modules, ids, &size, 0);
	if (n < 0) {
		printf("lsm_list_modules(2): %s\n", strerror(errno));
		free(ids);
		return -1;
	}
	printf("lsm_list_modules(2):               %ld modules:", n);
	for (i = 0; i < n; i++)
		printf(" %s(%" PRIu64 ")", lsm_name(ids[i]), ids[i]);
	printf("\n");
	free(ids);
	return 0;
}

static int get_current(void)
{
	uint32_t size = 0;
	unsigned char *buf, *p;
	long n, i;

	n = syscall(__NR_lsm_get_self_attr, LSM_ATTR_CURRENT, NULL, &size, 0);
	if (n < 0 && errno != E2BIG) {
		printf("lsm_get_self_attr(CURRENT):        %s\n", strerror(errno));
		return -1;
	}
	if (n == 0 || size == 0) {
		printf("lsm_get_self_attr(CURRENT):        no LSM provides a current context\n");
		return 0;
	}
	buf = calloc(1, size);
	if (!buf) {
		perror("calloc");
		return -1;
	}
	n = syscall(__NR_lsm_get_self_attr, LSM_ATTR_CURRENT, buf, &size, 0);
	if (n < 0) {
		printf("lsm_get_self_attr(CURRENT):        %s\n", strerror(errno));
		free(buf);
		return -1;
	}
	for (i = 0, p = buf; i < n && p < buf + size; i++) {
		const struct lsm_ctx_hdr *h = (const struct lsm_ctx_hdr *)p;
		const char *ctx = (const char *)(p + sizeof(*h));

		if (h->len < sizeof(*h) || p + h->len > buf + size)
			break;	/* malformed: never read past the buffer */
		printf("lsm_get_self_attr(CURRENT)[%ld]:     %s: \"%.*s\"\n", i,
		       lsm_name(h->id), (int)strnlen(ctx, h->ctx_len), ctx);
		p += h->len;
	}
	free(buf);
	return 0;
}

int main(void)
{
	int rc = 0;

	print_text_file("/sys/kernel/security/lsm:", "/sys/kernel/security/lsm");
	print_text_file("/proc/self/attr/current:", "/proc/self/attr/current");
	print_text_file("/proc/self/attr/apparmor/current:",
			"/proc/self/attr/apparmor/current");
	if (list_modules())
		rc = 1;
	if (get_current())
		rc = 1;
	return rc;
}
