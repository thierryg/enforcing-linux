// SPDX-License-Identifier: GPL-2.0-only
/*
 * enforcerctl - user-space control tool for the "enforcer" example LSM.
 *
 *   enforcerctl [-d DIR] check FILE        offline syntax check (no kernel)
 *   enforcerctl [-d DIR] load FILE         check, then replace the policy
 *   enforcerctl [-d DIR] show              print the active policy
 *   enforcerctl [-d DIR] mode              print the mode
 *   enforcerctl [-d DIR] mode permissive|enforcing
 *   enforcerctl [-d DIR] mode lock --yes   irreversible until reboot
 *   enforcerctl [-d DIR] stats             print counters
 *
 * DIR defaults to /sys/kernel/security/enforcer. Pointing -d at a scratch
 * directory with regular files lets you test the tool without the LSM.
 *
 * The grammar checked here mirrors security/enforcer/policy.c. The kernel
 * remains the authority: it re-parses and resolves every path itself.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DEFAULT_DIR		"/sys/kernel/security/enforcer"
#define MAX_POLICY_SIZE		(64 * 1024)	/* ENFORCER_MAX_POLICY_SIZE */
#define MAX_PATH_RULES		128		/* per kind */
#define MAX_NET_RULES		128

static const char *dir = DEFAULT_DIR;

static void usage(FILE *out)
{
	fprintf(out,
		"usage: enforcerctl [-d DIR] check FILE\n"
		"       enforcerctl [-d DIR] load FILE\n"
		"       enforcerctl [-d DIR] show | stats\n"
		"       enforcerctl [-d DIR] mode [permissive|enforcing|lock --yes]\n");
}

/* Read a whole file (at most @max bytes) into a NUL-terminated buffer. */
static char *read_file(const char *path, size_t max, size_t *lenp)
{
	char *buf;
	size_t len = 0;
	ssize_t n;
	int fd;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "enforcerctl: open %s: %s\n", path, strerror(errno));
		return NULL;
	}
	buf = malloc(max + 1);
	if (!buf) {
		fprintf(stderr, "enforcerctl: out of memory\n");
		close(fd);
		return NULL;
	}
	for (;;) {
		n = read(fd, buf + len, max + 1 - len);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, "enforcerctl: read %s: %s\n", path,
				strerror(errno));
			goto fail;
		}
		if (n == 0)
			break;
		len += (size_t)n;
		if (len > max) {
			fprintf(stderr, "enforcerctl: %s is larger than %zu bytes\n",
				path, max);
			goto fail;
		}
	}
	close(fd);
	buf[len] = '\0';
	*lenp = len;
	return buf;
fail:
	free(buf);
	close(fd);
	return NULL;
}

/* Write @len bytes with ONE write() call, as the kernel requires. */
static int write_whole(const char *name, const char *data, size_t len)
{
	char path[PATH_MAX];
	ssize_t n;
	int fd;

	if (snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path)) {
		fprintf(stderr, "enforcerctl: path too long\n");
		return -1;
	}
	fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "enforcerctl: open %s: %s\n", path, strerror(errno));
		return -1;
	}
	n = write(fd, data, len);
	if (n < 0 || (size_t)n != len) {
		fprintf(stderr, "enforcerctl: write %s: %s\n", path,
			n < 0 ? strerror(errno) : "short write");
		close(fd);
		return -1;
	}
	if (close(fd) < 0) {
		fprintf(stderr, "enforcerctl: close %s: %s\n", path, strerror(errno));
		return -1;
	}
	return 0;
}

static int cat(const char *name)
{
	char path[PATH_MAX];
	size_t len;
	char *buf;

	if (snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path))
		return -1;
	buf = read_file(path, MAX_POLICY_SIZE, &len);
	if (!buf)
		return -1;
	if (len && fwrite(buf, 1, len, stdout) != len) {
		free(buf);
		return -1;
	}
	free(buf);
	return 0;
}

static int parse_u(const char *s, unsigned long max, unsigned long *out)
{
	char *end;

	if (!*s || *s == '-' || *s == '+')
		return -1;
	errno = 0;
	*out = strtoul(s, &end, 10);
	if (errno || *end || *out > max)
		return -1;
	return 0;
}

static int check_path(const char *arg, unsigned int lineno)
{
	struct stat st;

	if (!arg || arg[0] != '/') {
		fprintf(stderr, "line %u: an absolute path is required\n", lineno);
		return -1;
	}
	/* Only a hint: the kernel resolves the path in its own context. */
	if (stat(arg, &st) < 0) {
		fprintf(stderr, "line %u: %s: %s\n", lineno, arg, strerror(errno));
		return -1;
	}
	return 0;
}

static int check_net(char *addr, const char *port, unsigned int lineno)
{
	unsigned char buf[sizeof(struct in6_addr)];
	unsigned long prefix, p;
	char *slash;
	int v6;

	if (!addr) {
		fprintf(stderr, "line %u: deny_connect needs an address\n", lineno);
		return -1;
	}
	slash = strchr(addr, '/');
	if (slash)
		*slash++ = '\0';
	v6 = strchr(addr, ':') != NULL;
	if (inet_pton(v6 ? AF_INET6 : AF_INET, addr, buf) != 1) {
		fprintf(stderr, "line %u: bad address '%s'\n", lineno, addr);
		return -1;
	}
	if (slash && parse_u(slash, v6 ? 128 : 32, &prefix)) {
		fprintf(stderr, "line %u: bad prefix length\n", lineno);
		return -1;
	}
	if (port && parse_u(port, 65535, &p)) {
		fprintf(stderr, "line %u: bad port\n", lineno);
		return -1;
	}
	return 0;
}

/* Returns the number of errors found. @text is modified. */
static int check_policy(char *text)
{
	unsigned int lineno = 0, n_exec = 0, n_open = 0, n_conf = 0, n_net = 0;
	char *cur = text, *line, *save, *verb, *a1, *a2, *extra, *hash;
	int errors = 0;

	while ((line = strsep(&cur, "\n")) != NULL) {
		lineno++;
		hash = strchr(line, '#');
		if (hash)
			*hash = '\0';
		verb = strtok_r(line, " \t\r", &save);
		if (!verb)
			continue;
		a1 = strtok_r(NULL, " \t\r", &save);
		a2 = strtok_r(NULL, " \t\r", &save);
		extra = strtok_r(NULL, " \t\r", &save);
		if (extra) {
			fprintf(stderr, "line %u: trailing garbage\n", lineno);
			errors++;
			continue;
		}
		if (!strcmp(verb, "deny_exec") && !a2) {
			errors += check_path(a1, lineno) != 0;
			n_exec++;
		} else if (!strcmp(verb, "deny_open") && !a2) {
			errors += check_path(a1, lineno) != 0;
			n_open++;
		} else if (!strcmp(verb, "confine") && !a2) {
			errors += check_path(a1, lineno) != 0;
			n_conf++;
		} else if (!strcmp(verb, "deny_connect")) {
			errors += check_net(a1, a2, lineno) != 0;
			n_net++;
		} else if (!strcmp(verb, "deny_modreq") && a1 && !a2 &&
			   (!strcmp(a1, "confined") || !strcmp(a1, "all"))) {
			;
		} else {
			fprintf(stderr, "line %u: unknown or malformed rule '%s'\n",
				lineno, verb);
			errors++;
		}
	}
	if (n_exec > MAX_PATH_RULES || n_open > MAX_PATH_RULES ||
	    n_conf > MAX_PATH_RULES || n_net > MAX_NET_RULES) {
		fprintf(stderr, "too many rules of one kind (max %d)\n",
			MAX_PATH_RULES);
		errors++;
	}
	fprintf(stderr, "%u lines: deny_exec=%u deny_open=%u confine=%u deny_connect=%u, %d error(s)\n",
		lineno, n_exec, n_open, n_conf, n_net, errors);
	return errors;
}

static int cmd_check_or_load(const char *file, int load)
{
	char *text, *copy;
	size_t len;
	int errors, ret = 1;

	text = read_file(file, MAX_POLICY_SIZE, &len);
	if (!text)
		return 1;
	if (len == 0) {
		fprintf(stderr, "enforcerctl: empty policy (the kernel rejects empty writes)\n");
		free(text);
		return 1;
	}
	copy = strdup(text);
	if (!copy) {
		free(text);
		return 1;
	}
	errors = check_policy(copy);
	free(copy);
	if (errors == 0) {
		ret = 0;
		if (load) {
			ret = write_whole("policy", text, len) ? 1 : 0;
			if (ret == 0)
				fprintf(stderr, "policy loaded into %s/policy\n", dir);
		}
	}
	free(text);
	return ret;
}

static int cmd_mode(int argc, char **argv)
{
	const char *m;

	if (argc == 0)
		return cat("mode") ? 1 : 0;
	m = argv[0];
	if (!strcmp(m, "lock")) {
		if (argc < 2 || strcmp(argv[1], "--yes")) {
			fprintf(stderr, "enforcerctl: 'lock' is irreversible until reboot; add --yes\n");
			return 2;
		}
	} else if (strcmp(m, "permissive") && strcmp(m, "enforcing")) {
		usage(stderr);
		return 2;
	} else if (argc > 1) {
		usage(stderr);
		return 2;
	}
	return write_whole("mode", m, strlen(m)) ? 1 : 0;
}

int main(int argc, char **argv)
{
	int opt;

	while ((opt = getopt(argc, argv, "+d:h")) != -1) {
		switch (opt) {
		case 'd':
			dir = optarg;
			break;
		case 'h':
			usage(stdout);
			return 0;
		default:
			usage(stderr);
			return 2;
		}
	}
	argc -= optind;
	argv += optind;
	if (argc < 1) {
		usage(stderr);
		return 2;
	}
	if (!strcmp(argv[0], "check") && argc == 2)
		return cmd_check_or_load(argv[1], 0);
	if (!strcmp(argv[0], "load") && argc == 2)
		return cmd_check_or_load(argv[1], 1);
	if (!strcmp(argv[0], "show") && argc == 1)
		return cat("policy") ? 1 : 0;
	if (!strcmp(argv[0], "stats") && argc == 1)
		return cat("stats") ? 1 : 0;
	if (!strcmp(argv[0], "mode"))
		return cmd_mode(argc - 1, argv + 1);
	usage(stderr);
	return 2;
}
