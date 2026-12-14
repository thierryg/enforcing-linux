// SPDX-License-Identifier: GPL-2.0
/*
 * test_restricted - exercise /dev/lks/restricted (lab example 05).
 * Usage: test_restricted [path]
 * The exact results depend on how the module was loaded and on the
 * caller's groups; see README.md for the expected matrix.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void try_open(const char *path, int flags, const char *label)
{
	int fd = open(path, flags | O_CLOEXEC);

	if (fd < 0) {
		printf("%-28s -> %s\n", label, strerror(errno));
	} else {
		printf("%-28s -> ok\n", label);
		close(fd);
	}
}

int main(int argc, char **argv)
{
	const char *path = argc > 1 ? argv[1] : "/dev/lks/restricted";
	char buf[80];
	ssize_t n;
	int fd, fd2;

	printf("uid=%u gid=%u\n", (unsigned int)getuid(),
	       (unsigned int)getgid());
	try_open(path, O_RDONLY, "open O_RDONLY");
	try_open(path, O_RDWR, "open O_RDWR");

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\n", path, strerror(errno));
		return EXIT_FAILURE;
	}
	fd2 = open(path, O_RDONLY | O_CLOEXEC);
	if (fd2 < 0) {
		printf("%-28s -> %s\n", "second concurrent open",
		       strerror(errno));
	} else {
		printf("%-28s -> ok (unexpected)\n", "second concurrent open");
		close(fd2);
	}
	n = read(fd, buf, sizeof(buf) - 1);
	if (n < 0) {
		fprintf(stderr, "read: %s\n", strerror(errno));
		close(fd);
		return EXIT_FAILURE;
	}
	buf[n] = '\0';
	printf("read: %s", buf);
	if (lseek(fd, 0, SEEK_SET) < 0)
		printf("%-28s -> %s\n", "lseek on stream", strerror(errno));
	close(fd);
	return EXIT_SUCCESS;
}
