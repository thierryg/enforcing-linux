// SPDX-License-Identifier: GPL-2.0
/*
 * User-space test for the lks_rust_misc Rust misc device.
 * Build: make test-prog   (no kernel needed for this part)
 * Run:   [LAB ONLY] in a VM after loading the module (see README.md).
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define LKS_DEV "/dev/lks-rust-misc"
#define LKS_MAX_BUF 4096

/* Must match LKS_MISC_GET_LEN = _IOR::<u64>('L', 0x01) in the module. */
#define LKS_MISC_GET_LEN _IOR('L', 0x01, uint64_t)
/* Same number, wrong argument size: must be rejected with ENOTTY. */
#define LKS_MISC_GET_LEN_BAD _IOR('L', 0x01, uint32_t)

static int failures;

static void check(int cond, const char *what)
{
	printf("[%s] %s\n", cond ? "PASS" : "FAIL", what);
	if (!cond)
		failures++;
}

int main(void)
{
	static const char msg[] = "hello from user space";
	char rbuf[64];
	char *big;
	uint64_t len = 0;
	uint32_t small = 0;
	ssize_t n;
	int fd;

	fd = open(LKS_DEV, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\n", LKS_DEV, strerror(errno));
		return EXIT_FAILURE;
	}

	n = write(fd, msg, strlen(msg));
	check(n == (ssize_t)strlen(msg), "write stores the message");

	memset(rbuf, 0, sizeof(rbuf));
	n = read(fd, rbuf, sizeof(rbuf) - 1);
	check(n == (ssize_t)strlen(msg) && strcmp(rbuf, msg) == 0,
	      "read returns the stored message");

	check(ioctl(fd, LKS_MISC_GET_LEN, &len) == 0 && len == strlen(msg),
	      "LKS_MISC_GET_LEN reports the stored length");

	errno = 0;
	check(ioctl(fd, LKS_MISC_GET_LEN_BAD, &small) == -1 && errno == ENOTTY,
	      "ioctl with a mismatched size is rejected (ENOTTY)");

	big = malloc(LKS_MAX_BUF + 1);
	if (!big) {
		perror("malloc");
		close(fd);
		return EXIT_FAILURE;
	}
	memset(big, 'A', LKS_MAX_BUF + 1);
	errno = 0;
	n = write(fd, big, LKS_MAX_BUF + 1);
	check(n == -1 && errno == EFBIG, "oversized write is rejected (EFBIG)");
	free(big);

	if (close(fd) != 0) {
		perror("close");
		return EXIT_FAILURE;
	}

	printf("%s (%d failure(s))\n", failures ? "FAILED" : "ALL PASSED", failures);
	return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
