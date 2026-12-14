// SPDX-License-Identifier: GPL-2.0
/*
 * test_caps - compare capability checks (lab example 06).
 *
 *   test_caps            report, then try both privileged operations
 *   test_caps --drop     (as root) open, drop to uid/gid 65534 with no
 *                        capabilities, then repeat on the same fd
 *   unshare -Ur test_caps  run as "root" in a new user namespace
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "lks_caps.h"

static int report(int fd, const char *when)
{
	struct lks_caps_report r;
	int a, b;

	memset(&r, 0, sizeof(r));
	if (ioctl(fd, LKS_CAPS_REPORT, &r) < 0) {
		fprintf(stderr, "LKS_CAPS_REPORT: %s\n", strerror(errno));
		return -1;
	}
	a = ioctl(fd, LKS_CAPS_PRIV_OP) == 0 ? 0 : errno;
	b = ioctl(fd, LKS_CAPS_PRIV_OP_CURRENT) == 0 ? 0 : errno;
	printf("== %s\n", when);
	printf("  opener euid=%u caller euid=%u init_userns=%u\n",
	       r.opener_euid, r.caller_euid, r.in_init_userns);
	printf("  capable(CAP_SYS_ADMIN)                     = %u\n",
	       r.capable);
	printf("  ns_capable(current_user_ns, CAP_SYS_ADMIN) = %u\n",
	       r.ns_capable_cur);
	printf("  file_ns_capable(f, init_user_ns, ...)      = %u\n",
	       r.file_ns_capable);
	printf("  PRIV_OP (file_ns_capable)  -> %s\n", a ? strerror(a) : "ok");
	printf("  PRIV_OP_CURRENT (capable)  -> %s\n", b ? strerror(b) : "ok");
	return 0;
}

int main(int argc, char **argv)
{
	int drop = argc > 1 && !strcmp(argv[1], "--drop");
	const char *path = "/dev/lks_caps";
	int fd;

	fd = open(path, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\n", path, strerror(errno));
		return EXIT_FAILURE;
	}
	if (report(fd, "after open") < 0)
		return EXIT_FAILURE;

	if (drop) {
		if (geteuid() != 0) {
			fprintf(stderr, "--drop needs to start as root\n");
			return EXIT_FAILURE;
		}
		/* Order matters: groups, then gid, then uid. */
		if (setgroups(0, NULL) < 0 || setresgid(65534, 65534, 65534) < 0 ||
		    setresuid(65534, 65534, 65534) < 0) {
			fprintf(stderr, "drop privileges: %s\n", strerror(errno));
			return EXIT_FAILURE;
		}
		if (report(fd, "same fd after dropping to uid 65534") < 0)
			return EXIT_FAILURE;
	}
	close(fd);
	return EXIT_SUCCESS;
}
