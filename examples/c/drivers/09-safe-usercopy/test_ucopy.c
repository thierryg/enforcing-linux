// SPDX-License-Identifier: GPL-2.0
/* test_ucopy - exercise /dev/lks_ucopy (lab example 09). */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "lks_ucopy.h"

static int failures;

/* noipa: keep GCC from seeing the constant and rejecting the call. */
__attribute__((noipa)) static void *bad_pointer(void)
{
	return (void *)16;
}

static void check(int cond, const char *what)
{
	printf("[%s] %s\n", cond ? "ok" : "FAIL", what);
	if (!cond)
		failures++;
}

int main(int argc, char **argv)
{
	const char *path = argc > 1 ? argv[1] : "/dev/lks_ucopy";
	char longname[LKS_UCOPY_NAME_MAX + 8];
	static char big[LKS_UCOPY_PAYLOAD_MAX + 1];
	void *bad = bad_pointer();
	struct lks_ucopy_name nm;
	char buf[128];
	ssize_t n;
	size_t i;
	int fd;

	fd = open(path, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\n", path, strerror(errno));
		return EXIT_FAILURE;
	}

	check(ioctl(fd, LKS_UCOPY_SET_NAME, "alice") == 0, "SET_NAME alice");
	memset(longname, 'x', sizeof(longname) - 1);
	longname[sizeof(longname) - 1] = '\0';
	check(ioctl(fd, LKS_UCOPY_SET_NAME, longname) < 0 &&
	      errno == ENAMETOOLONG, "SET_NAME too long -> ENAMETOOLONG");
	check(ioctl(fd, LKS_UCOPY_SET_NAME, bad) < 0 && errno == EFAULT,
	      "SET_NAME bad pointer -> EFAULT");

	memset(&nm, 0xff, sizeof(nm));
	check(ioctl(fd, LKS_UCOPY_GET_NAME, &nm) == 0 &&
	      !strcmp(nm.name, "alice"), "GET_NAME returns alice");
	for (i = strlen(nm.name); i < sizeof(nm.name); i++)
		if (nm.name[i])
			break;
	check(i == sizeof(nm.name), "GET_NAME tail is zeroed (no leak)");

	check(write(fd, "hello", 5) == 5, "write payload");
	check(write(fd, big, sizeof(big)) < 0 && errno == EINVAL,
	      "write above limit -> EINVAL");
	check(write(fd, bad, 5) < 0 && errno == EFAULT,
	      "write bad pointer -> EFAULT");

	check(lseek(fd, 0, SEEK_SET) == 0, "lseek 0");
	n = read(fd, buf, 4);
	check(n < 0 && errno == EINVAL, "read with short buffer -> EINVAL");
	n = read(fd, buf, sizeof(buf) - 1);
	if (n >= 0)
		buf[n] = '\0';
	check(n == 12 && !strcmp(buf, "alice: hello"), "read record");

	close(fd);
	puts(failures ? "FAIL" : "PASS");
	return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
