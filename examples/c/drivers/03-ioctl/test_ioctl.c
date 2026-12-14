// SPDX-License-Identifier: GPL-2.0
/* test_ioctl - exercise /dev/lks_ioctl (lab example 03). */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "lks_ioctl.h"

static int failures;

static void check(int cond, const char *what)
{
	printf("[%s] %s\n", cond ? "ok" : "FAIL", what);
	if (!cond)
		failures++;
}

static int expect_errno(int fd, unsigned long cmd, void *arg, int err)
{
	return ioctl(fd, cmd, arg) < 0 && errno == err;
}

int main(int argc, char **argv)
{
	const char *path = argc > 1 ? argv[1] : "/dev/lks_ioctl";
	struct {
		struct lks_cfg cfg;
		__u64 future;		/* a field a newer ABI might add */
	} ext;
	struct lks_info info;
	struct lks_xfer x;
	struct lks_cfg cfg;
	char small[5];
	int fd, rofd;

	fd = open(path, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\n", path, strerror(errno));
		return EXIT_FAILURE;
	}

	memset(&info, 0, sizeof(info));
	check(ioctl(fd, LKS_IOC_GET_INFO, &info) == 0 &&
	      info.abi_version == LKS_ABI_VERSION, "GET_INFO returns ABI v1");

	memset(&cfg, 0, sizeof(cfg));
	cfg.flags = LKS_CFG_F_ENABLE;
	cfg.threshold = 10;
	check(ioctl(fd, LKS_IOC_SET_CFG, &cfg) == 0, "SET_CFG valid config");

	cfg.flags = 1U << 7;
	check(expect_errno(fd, LKS_IOC_SET_CFG, &cfg, EINVAL),
	      "SET_CFG unknown flag bit -> EINVAL");
	cfg.flags = LKS_CFG_F_ENABLE;
	cfg.threshold = LKS_THRESHOLD_MAX + 1;
	check(expect_errno(fd, LKS_IOC_SET_CFG, &cfg, EINVAL),
	      "SET_CFG threshold out of range -> EINVAL");
	cfg.threshold = 1;
	cfg.reserved = 1;
	check(expect_errno(fd, LKS_IOC_SET_CFG, &cfg, EINVAL),
	      "SET_CFG non-zero reserved -> EINVAL");

	check(expect_errno(fd, LKS_IOC_SET_CFG, (void *)8, EFAULT),
	      "SET_CFG bad user pointer -> EFAULT");
	check(expect_errno(fd, _IOW('x', 2, struct lks_cfg), &cfg, ENOTTY),
	      "wrong magic -> ENOTTY");
	check(expect_errno(fd, _IOW(LKS_IOC_MAGIC, 2, __u32), &cfg, ENOTTY),
	      "right nr, wrong size -> ENOTTY");

	memset(&x, 0, sizeof(x));
	memset(small, 0, sizeof(small));
	x.buf = (__u64)(uintptr_t)small;
	x.len = sizeof(small);
	check(ioctl(fd, LKS_IOC_READ_BUF, &x) == 0 && x.len == sizeof(small) &&
	      !memcmp(small, "lks-i", sizeof(small)),
	      "READ_BUF copies at most the caller's length");

	memset(&ext, 0, sizeof(ext));
	ext.cfg.flags = LKS_CFG_F_VERBOSE;
	check(ioctl(fd, LKS_IOC_SET_CFG_EXT(sizeof(ext)), &ext) == 0,
	      "SET_CFG_EXT larger struct, zero tail -> accepted");
	ext.future = 42;
	check(expect_errno(fd, LKS_IOC_SET_CFG_EXT(sizeof(ext)), &ext, E2BIG),
	      "SET_CFG_EXT larger struct, non-zero tail -> E2BIG");
	check(ioctl(fd, LKS_IOC_SET_CFG_EXT(4), &ext) == 0,
	      "SET_CFG_EXT shorter (old) struct -> accepted, tail zeroed");

	rofd = open(path, O_RDONLY | O_CLOEXEC);
	if (rofd < 0) {
		fprintf(stderr, "open O_RDONLY: %s\n", strerror(errno));
		failures++;
	} else {
		memset(&cfg, 0, sizeof(cfg));
		check(expect_errno(rofd, LKS_IOC_SET_CFG, &cfg, EBADF),
		      "SET_CFG on read-only fd -> EBADF");
		check(ioctl(rofd, LKS_IOC_GET_CFG, &cfg) == 0,
		      "GET_CFG on read-only fd allowed");
		close(rofd);
	}

	check(ioctl(fd, LKS_IOC_RESET) == 0, "RESET");
	if (close(fd) < 0) {
		fprintf(stderr, "close: %s\n", strerror(errno));
		return EXIT_FAILURE;
	}
	puts(failures ? "FAIL" : "PASS");
	return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
