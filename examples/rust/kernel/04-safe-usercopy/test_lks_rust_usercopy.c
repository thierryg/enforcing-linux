// SPDX-License-Identifier: GPL-2.0
/*
 * User-space test for the lks_rust_usercopy Rust misc device.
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

#define LKS_DEV "/dev/lks-rust-usercopy"

struct lks_uc_buf {
	uint64_t ptr;
	uint32_t len;
	uint32_t flags;
};

struct lks_uc_info {
	uint32_t name_len;
	uint32_t blob_len;
	uint64_t generation;
};

_Static_assert(sizeof(struct lks_uc_buf) == 16, "ABI: lks_uc_buf is 16 bytes");
_Static_assert(sizeof(struct lks_uc_info) == 16, "ABI: lks_uc_info is 16 bytes");

#define LKS_UC_SET_NAME _IOW('L', 0x10, struct lks_uc_buf)
#define LKS_UC_PUT_BLOB _IOW('L', 0x11, struct lks_uc_buf)
#define LKS_UC_GET_BLOB _IOW('L', 0x12, struct lks_uc_buf)
#define LKS_UC_GET_INFO _IOR('L', 0x13, struct lks_uc_info)

#define LKS_NAME_MAX 32
#define LKS_BLOB_MAX 4096

static int failures;

static void check(int cond, const char *what)
{
	printf("[%s] %s\n", cond ? "PASS" : "FAIL", what);
	if (!cond)
		failures++;
}

static struct lks_uc_buf mkbuf(const void *p, uint32_t len, uint32_t flags)
{
	struct lks_uc_buf b;

	memset(&b, 0, sizeof(b));
	b.ptr = (uint64_t)(uintptr_t)p;
	b.len = len;
	b.flags = flags;
	return b;
}

static int expect_errno(int fd, unsigned long cmd, void *arg, int err)
{
	errno = 0;
	return ioctl(fd, cmd, arg) == -1 && errno == err;
}

int main(void)
{
	static const char name[] = "sensor0";
	static const char badname[] = "bad name";
	unsigned char blob[64], out[64];
	struct lks_uc_info info;
	struct lks_uc_buf b;
	char *huge;
	int fd, i;

	fd = open(LKS_DEV, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\n", LKS_DEV, strerror(errno));
		return EXIT_FAILURE;
	}

	b = mkbuf(name, sizeof(name), 0);
	check(ioctl(fd, LKS_UC_SET_NAME, &b) == 0, "SET_NAME with a valid name");

	b = mkbuf(badname, sizeof(badname), 0);
	check(expect_errno(fd, LKS_UC_SET_NAME, &b, EINVAL),
	      "SET_NAME with a space is rejected (EINVAL)");

	b = mkbuf(name, sizeof(name), 1);
	check(expect_errno(fd, LKS_UC_SET_NAME, &b, EINVAL),
	      "non-zero reserved flags are rejected (EINVAL)");

	b = mkbuf(name, LKS_NAME_MAX + 1, 0);
	check(expect_errno(fd, LKS_UC_SET_NAME, &b, E2BIG),
	      "name length above the limit is rejected (E2BIG)");

	for (i = 0; i < (int)sizeof(blob); i++)
		blob[i] = (unsigned char)i;
	b = mkbuf(blob, sizeof(blob), 0);
	check(ioctl(fd, LKS_UC_PUT_BLOB, &b) == 0, "PUT_BLOB of 64 bytes");

	huge = calloc(1, LKS_BLOB_MAX + 1);
	if (!huge) {
		perror("calloc");
		close(fd);
		return EXIT_FAILURE;
	}
	b = mkbuf(huge, LKS_BLOB_MAX + 1, 0);
	check(expect_errno(fd, LKS_UC_PUT_BLOB, &b, E2BIG),
	      "PUT_BLOB above 4096 bytes is rejected (E2BIG)");
	free(huge);

	b = mkbuf((void *)(uintptr_t)0x10, 16, 0); /* unmapped user address */
	check(expect_errno(fd, LKS_UC_PUT_BLOB, &b, EFAULT),
	      "PUT_BLOB from an unmapped address fails (EFAULT)");

	memset(out, 0, sizeof(out));
	b = mkbuf(out, sizeof(out), 0);
	check(ioctl(fd, LKS_UC_GET_BLOB, &b) == (int)sizeof(blob) &&
	      memcmp(out, blob, sizeof(blob)) == 0,
	      "GET_BLOB returns the stored bytes");

	memset(&info, 0xff, sizeof(info));
	check(ioctl(fd, LKS_UC_GET_INFO, &info) == 0 &&
	      info.name_len == strlen(name) && info.blob_len == sizeof(blob) &&
	      info.generation == 2,
	      "GET_INFO reports name_len=7 blob_len=64 generation=2");

	check(expect_errno(fd, _IOW('L', 0x10, uint32_t), &i, ENOTTY),
	      "unknown or mis-sized command is rejected (ENOTTY)");

	if (close(fd) != 0) {
		perror("close");
		return EXIT_FAILURE;
	}
	printf("%s (%d failure(s))\n", failures ? "FAILED" : "ALL PASSED", failures);
	return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
