// SPDX-License-Identifier: GPL-2.0
/* test_minimal - exercise /dev/lks_minimal (lab example 01). */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	const char *path = argc > 1 ? argv[1] : "/dev/lks_minimal";
	char buf[128];
	ssize_t n;
	int fd;

	fd = open(path, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\n", path, strerror(errno));
		return EXIT_FAILURE;
	}
	n = read(fd, buf, sizeof(buf) - 1);
	if (n < 0) {
		fprintf(stderr, "read: %s\n", strerror(errno));
		close(fd);
		return EXIT_FAILURE;
	}
	buf[n] = '\0';
	printf("read %zd bytes: %s", n, buf);

	n = read(fd, buf, sizeof(buf) - 1);
	if (n < 0) {
		fprintf(stderr, "second read: %s\n", strerror(errno));
		close(fd);
		return EXIT_FAILURE;
	}
	printf("second read returned %zd (EOF expected)\n", n);

	n = write(fd, "discard me", 10);
	if (n < 0) {
		fprintf(stderr, "write: %s\n", strerror(errno));
		close(fd);
		return EXIT_FAILURE;
	}
	printf("write accepted %zd bytes\n", n);

	if (close(fd) < 0) {
		fprintf(stderr, "close: %s\n", strerror(errno));
		return EXIT_FAILURE;
	}
	puts("PASS");
	return EXIT_SUCCESS;
}
