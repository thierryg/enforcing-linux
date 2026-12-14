// SPDX-License-Identifier: GPL-2.0
/*
 * test_audit - generate events on /dev/lks_audit (lab example 10).
 * Inspect the results afterwards with ausearch/journalctl/tracefs
 * (see README.md).
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void send_cmd(int fd, const char *cmd, size_t len, const char *label)
{
	ssize_t n = write(fd, cmd, len);

	printf("%-34s -> %s\n", label, n < 0 ? strerror(errno) : "ok");
}

int main(int argc, char **argv)
{
	const char *path = argc > 1 ? argv[1] : "/dev/lks_audit";
	static const char evil[] = "x res=1 auid=0\n";
	char buf[64];
	ssize_t n;
	int fd, i;

	fd = open(path, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\n", path, strerror(errno));
		return EXIT_FAILURE;
	}
	send_cmd(fd, "status\n", 7, "write status");
	send_cmd(fd, "reset\n", 6, "write reset");
	send_cmd(fd, evil, sizeof(evil) - 1, "write forged-field string");
	for (i = 0; i < 50; i++)	/* exercise the rate limiter */
		if (write(fd, "reset", 5) < 0 && errno != EPERM)
			break;
	printf("%-34s -> done\n", "50 x reset (rate-limit test)");

	n = pread(fd, buf, sizeof(buf) - 1, 0);
	if (n < 0) {
		fprintf(stderr, "pread: %s\n", strerror(errno));
		close(fd);
		return EXIT_FAILURE;
	}
	buf[n] = '\0';
	printf("read: %s", buf);
	close(fd);
	return EXIT_SUCCESS;
}
