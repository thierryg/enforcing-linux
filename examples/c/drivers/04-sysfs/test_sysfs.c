// SPDX-License-Identifier: GPL-2.0
/*
 * test_sysfs - exercise /sys/class/misc/lks_sysfs (lab example 04).
 * Run once as an unprivileged user and once as root (in the lab VM).
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SYSDIR "/sys/class/misc/lks_sysfs/"

static int failures;

static void check(int cond, const char *what)
{
	printf("[%s] %s\n", cond ? "ok" : "FAIL", what);
	if (!cond)
		failures++;
}

/* Returns 0 or -errno. */
static int attr_read(const char *name, char *buf, size_t len)
{
	char path[128];
	ssize_t n;
	int fd;

	snprintf(path, sizeof(path), SYSDIR "%s", name);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	n = read(fd, buf, len - 1);
	if (n < 0) {
		n = -errno;
		close(fd);
		return (int)n;
	}
	buf[n] = '\0';
	close(fd);
	return 0;
}

static int attr_write(const char *name, const char *val)
{
	char path[128];
	ssize_t n;
	int fd;

	snprintf(path, sizeof(path), SYSDIR "%s", name);
	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	n = write(fd, val, strlen(val));
	if (n < 0) {
		n = -errno;
		close(fd);
		return (int)n;
	}
	close(fd);
	return 0;
}

static unsigned int mode_of(const char *name)
{
	char path[128];
	struct stat st;

	snprintf(path, sizeof(path), SYSDIR "%s", name);
	if (stat(path, &st) < 0)
		return 0;
	return st.st_mode & 07777;
}

int main(void)
{
	int root = geteuid() == 0;
	char buf[64];

	printf("running as %s\n", root ? "root" : "unprivileged user");
	check(mode_of("threshold") == 0644, "threshold mode 0644");
	check(mode_of("stats") == 0444, "stats mode 0444");
	check(mode_of("secret") == 0400, "secret mode 0400");
	check(mode_of("reset") == 0200, "reset mode 0200");

	check(attr_read("stats", buf, sizeof(buf)) == 0, "stats readable");
	check(attr_read("threshold", buf, sizeof(buf)) == 0,
	      "threshold readable");

	if (!root) {
		check(attr_read("secret", buf, sizeof(buf)) == -EACCES,
		      "secret not readable by non-root (EACCES)");
		check(attr_write("threshold", "5") == -EACCES,
		      "threshold not writable by non-root (EACCES)");
	} else {
		check(attr_read("secret", buf, sizeof(buf)) == 0,
		      "secret readable by root");
		check(attr_write("threshold", "5") == 0, "threshold = 5");
		check(attr_write("threshold", "5000") == -ERANGE,
		      "threshold = 5000 -> ERANGE");
		check(attr_write("threshold", "12abc") == -EINVAL,
		      "threshold = 12abc -> EINVAL");
		check(attr_write("threshold", "-1") == -EINVAL,
		      "threshold = -1 -> EINVAL");
		check(attr_write("reset", "1") == 0, "reset = 1");
		check(attr_read("stats", buf, sizeof(buf)) == 0 &&
		      !strcmp(buf, "0\n"), "stats is 0 after reset");
	}
	puts(failures ? "FAIL" : "PASS");
	return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
