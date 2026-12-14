// SPDX-License-Identifier: GPL-2.0
/* test_secure - exercise /dev/lks_secure (lab example 02). */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define LKS_BUF_SIZE 4096

static int failures;

static void check(int cond, const char *what)
{
	printf("[%s] %s\n", cond ? "ok" : "FAIL", what);
	if (!cond)
		failures++;
}

int main(int argc, char **argv)
{
	const char *path = argc > 1 ? argv[1] : "/dev/lks_secure";
	static const char msg[] = "secret-payload";
	char buf[64];
	ssize_t n;
	off_t off;
	int fd;

	fd = open(path, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\n", path, strerror(errno));
		return EXIT_FAILURE;
	}

	n = write(fd, msg, sizeof(msg) - 1);
	check(n == (ssize_t)(sizeof(msg) - 1), "write stores the payload");

	off = lseek(fd, 0, SEEK_SET);
	check(off == 0, "lseek to 0");
	memset(buf, 0, sizeof(buf));
	n = read(fd, buf, sizeof(buf) - 1);
	check(n == (ssize_t)(sizeof(msg) - 1) && !strcmp(buf, msg),
	      "read returns exactly the bytes written (no stale data)");

	off = lseek(fd, LKS_BUF_SIZE + 10, SEEK_SET);
	check(off < 0 && errno == EINVAL, "lseek beyond buffer rejected (EINVAL)");

	off = lseek(fd, LKS_BUF_SIZE, SEEK_SET);
	check(off == LKS_BUF_SIZE, "lseek to end of buffer allowed");
	n = write(fd, "x", 1);
	check(n < 0 && errno == ENOSPC, "write at end fails with ENOSPC");

	check(ioctl(fd, 0x1234, 0) < 0 && errno == ENOTTY,
	      "ioctl not implemented (ENOTTY)");

	if (close(fd) < 0) {
		fprintf(stderr, "close: %s\n", strerror(errno));
		return EXIT_FAILURE;
	}
	puts(failures ? "FAIL" : "PASS");
	return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
