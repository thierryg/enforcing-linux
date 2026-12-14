// SPDX-License-Identifier: GPL-2.0
/*
 * test_lab10.c - exercise every path of the lab 10 driver.
 *
 * Usage: test_lab10 [--no-admin] [device]
 *   --no-admin  expect EPERM from the privileged ioctls (run it under
 *               "setpriv --bounding-set=-sys_admin" as root).
 * Exit status: 0 if every check matched the expected result, 1 otherwise.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "lab10_uapi.h"

static int failures;

static void check(const char *what, int ok)
{
	printf("[%s] %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok)
		failures++;
}

/* Expect rc == -1 with errno == want (want == 0: expect success). */
static void expect(const char *what, long rc, int want)
{
	char buf[160];
	int err = rc < 0 ? errno : 0;

	snprintf(buf, sizeof(buf), "%s -> %s (expected %s)", what,
		 err ? strerror(err) : "OK", want ? strerror(want) : "OK");
	check(buf, want ? (rc < 0 && err == want) : (rc >= 0));
}

int main(int argc, char **argv)
{
	const char *dev = "/dev/" LAB10_DEVNAME;
	struct lab10_info info;
	struct lab10_cfg cfg;
	static char big[LAB10_BUF_SIZE + 1];
	const char msg[] = "hello from user space";
	char rbuf[64];
	int no_admin = 0;
	int want_priv;
	ssize_t n;
	int fd;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--no-admin") == 0)
			no_admin = 1;
		else
			dev = argv[i];
	}
	want_priv = no_admin ? EPERM : 0;

	fd = open(dev, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "open(%s): %s\n", dev, strerror(errno));
		return 1;
	}

	/* Bounded write and read back. */
	n = write(fd, msg, sizeof(msg) - 1);
	expect("write 21 bytes", (long)n, 0);
	check("write returned full length", n == (ssize_t)(sizeof(msg) - 1));
	if (lseek(fd, 0, SEEK_SET) < 0)
		perror("lseek");
	memset(rbuf, 0, sizeof(rbuf));
	n = read(fd, rbuf, sizeof(rbuf) - 1);
	expect("read back", (long)n, 0);
	check("read content matches", n == (ssize_t)(sizeof(msg) - 1) &&
	      memcmp(rbuf, msg, sizeof(msg) - 1) == 0);
	n = read(fd, rbuf, sizeof(rbuf) - 1);
	check("second read returns EOF (0)", n == 0);

	/* Oversized write is rejected before any allocation. */
	memset(big, 'A', sizeof(big));
	expect("write BUF_SIZE+1 bytes", (long)write(fd, big, sizeof(big)), EFBIG);

	/* Bad user pointer: copy_from_user fails cleanly. */
	/* raw syscall: glibc fortify rejects a literal NULL at compile time */
	expect("write from NULL pointer", syscall(SYS_write, fd, NULL, 8), EFAULT);

	/* _IOR info. */
	memset(&info, 0xff, sizeof(info));
	expect("ioctl GET_INFO", ioctl(fd, LAB10_IOC_GET_INFO, &info), 0);
	check("ABI version is 1", info.abi_version == LAB10_ABI_VERSION);
	printf("       info: buf_size=%u data_len=%u max_len=%u flags=%#x open_count=%u\n",
	       info.buf_size, info.data_len, info.max_len, info.flags,
	       info.open_count);

	/* Unknown command, and a known number with the wrong size. */
	expect("ioctl unknown cmd", ioctl(fd, _IO(LAB10_IOC_MAGIC, 0xEE)), ENOTTY);
	expect("ioctl GET_INFO with wrong size",
	       ioctl(fd, _IOR(LAB10_IOC_MAGIC, 0xA0, uint32_t), &info), ENOTTY);

	/* Privileged _IOW: invalid input first (EPERM wins without CAP). */
	memset(&cfg, 0, sizeof(cfg));
	cfg.max_len = 16;
	cfg.reserved = 1;
	expect("SET_CFG reserved!=0", ioctl(fd, LAB10_IOC_SET_CFG, &cfg),
	       no_admin ? EPERM : EINVAL);
	cfg.reserved = 0;
	cfg.flags = 0x80;
	expect("SET_CFG unknown flag", ioctl(fd, LAB10_IOC_SET_CFG, &cfg),
	       no_admin ? EPERM : EINVAL);
	cfg.flags = 0;
	cfg.max_len = LAB10_BUF_SIZE + 1;
	expect("SET_CFG max_len too big", ioctl(fd, LAB10_IOC_SET_CFG, &cfg),
	       no_admin ? EPERM : EINVAL);

	cfg.max_len = 16;
	expect("SET_CFG max_len=16", ioctl(fd, LAB10_IOC_SET_CFG, &cfg), want_priv);
	if (!no_admin)
		expect("write 21 bytes over max_len=16",
		       (long)write(fd, msg, sizeof(msg) - 1), EFBIG);

	cfg.flags = LAB10_F_READONLY;
	cfg.max_len = LAB10_BUF_SIZE;
	expect("SET_CFG READONLY", ioctl(fd, LAB10_IOC_SET_CFG, &cfg), want_priv);
	if (!no_admin)
		expect("write while READONLY", (long)write(fd, "x", 1), EPERM);

	expect("ioctl CLEAR", ioctl(fd, LAB10_IOC_CLEAR), want_priv);

	/* Restore the default configuration when we can. */
	cfg.flags = 0;
	cfg.max_len = LAB10_BUF_SIZE;
	if (!no_admin)
		expect("SET_CFG restore defaults",
		       ioctl(fd, LAB10_IOC_SET_CFG, &cfg), 0);

	if (close(fd) < 0)
		perror("close");
	printf("\n%s: %d failure(s)\n", failures ? "FAILED" : "OK", failures);
	return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
