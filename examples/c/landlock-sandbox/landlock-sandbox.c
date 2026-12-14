// SPDX-License-Identifier: MIT
/*
 * landlock-sandbox - unprivileged Landlock sandboxer with ABI probing.
 *
 * Runs a command inside a Landlock domain built from command-line rules:
 *   --ro PATH          allow read/execute beneath PATH
 *   --rw PATH          allow read/write/create/remove beneath PATH
 *   --bind-tcp PORT    allow bind(2) on TCP PORT        (ABI >= 4)
 *   --connect-tcp PORT allow connect(2) to TCP PORT     (ABI >= 4)
 *   --scope            deny abstract-UNIX connect and signals to processes
 *                      outside the sandbox              (ABI >= 6)
 *   --no-net           handle TCP rights even with no port rule (deny all TCP
 *                      bind/connect); implied by --bind-tcp/--connect-tcp
 *   --strict           fail instead of degrading if a requested feature is
 *                      not supported by the running kernel
 *   --abi              print the Landlock ABI version and errata, then exit
 *   -v                 verbose: print the effective handled rights
 *
 * Every access right the binary knows about (up to ABI 11, Linux 7.3) is
 * "handled" (denied by default) and then masked down to what the running
 * kernel supports, following Documentation/userspace-api/landlock.rst.
 *
 * Build: see Makefile.  No privileges are required at any point: Landlock is
 * designed for unprivileged self-sandboxing, but needs no_new_privs (set here
 * with prctl(PR_SET_NO_NEW_PRIVS)) unless the caller has CAP_SYS_ADMIN in its
 * user namespace.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/landlock.h>

/*
 * The build host's <linux/landlock.h> may be older than the running kernel
 * (Ubuntu 22.04 ships 6.8-era headers).  Values below are copied from the
 * Linux 7.3 UAPI header include/uapi/linux/landlock.h; they are ABI and never
 * change once released.
 */
#ifndef LANDLOCK_CREATE_RULESET_ERRATA
#define LANDLOCK_CREATE_RULESET_ERRATA (1U << 1)		/* ABI 7 errata API */
#endif
#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)			/* ABI 2, 5.19 */
#endif
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)		/* ABI 3, 6.2 */
#endif
#ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
#define LANDLOCK_ACCESS_FS_IOCTL_DEV (1ULL << 15)		/* ABI 5, 6.10 */
#endif
#ifndef LANDLOCK_ACCESS_FS_RESOLVE_UNIX
#define LANDLOCK_ACCESS_FS_RESOLVE_UNIX (1ULL << 16)		/* ABI 9, 7.1 */
#endif
#ifndef LANDLOCK_RULE_NET_PORT
#define LANDLOCK_RULE_NET_PORT 2				/* ABI 4, 6.7 */
#endif
#ifndef LANDLOCK_ACCESS_NET_BIND_TCP
#define LANDLOCK_ACCESS_NET_BIND_TCP (1ULL << 0)		/* ABI 4 */
#endif
#ifndef LANDLOCK_ACCESS_NET_CONNECT_TCP
#define LANDLOCK_ACCESS_NET_CONNECT_TCP (1ULL << 1)		/* ABI 4 */
#endif
#ifndef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)	/* ABI 6, 6.12 */
#endif
#ifndef LANDLOCK_SCOPE_SIGNAL
#define LANDLOCK_SCOPE_SIGNAL (1ULL << 1)			/* ABI 6 */
#endif
#ifndef LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS
#define LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS (1U << 4)		/* ABI 11, 7.3 */
#endif

#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif
#ifndef SYS_landlock_add_rule
#define SYS_landlock_add_rule 445
#endif
#ifndef SYS_landlock_restrict_self
#define SYS_landlock_restrict_self 446
#endif

/*
 * Private copies of the UAPI structs, so that the program builds against old
 * headers.  The kernel accepts any size up to its own struct size (extra
 * bytes must be zero), see copy_min_struct_from_user() in
 * security/landlock/syscalls.c.
 */
struct sb_ruleset_attr {
	uint64_t handled_access_fs;
	uint64_t handled_access_net;	/* ABI >= 4 */
	uint64_t scoped;		/* ABI >= 6 */
};

struct sb_path_beneath_attr {
	uint64_t allowed_access;
	int32_t parent_fd;
} __attribute__((packed));

struct sb_net_port_attr {
	uint64_t allowed_access;
	uint64_t port;
};

#define ACCESS_FS_ROUGHLY_READ (LANDLOCK_ACCESS_FS_EXECUTE | \
				LANDLOCK_ACCESS_FS_READ_FILE | \
				LANDLOCK_ACCESS_FS_READ_DIR)

#define ACCESS_FS_ROUGHLY_WRITE (LANDLOCK_ACCESS_FS_WRITE_FILE | \
				 LANDLOCK_ACCESS_FS_REMOVE_DIR | \
				 LANDLOCK_ACCESS_FS_REMOVE_FILE | \
				 LANDLOCK_ACCESS_FS_MAKE_CHAR | \
				 LANDLOCK_ACCESS_FS_MAKE_DIR | \
				 LANDLOCK_ACCESS_FS_MAKE_REG | \
				 LANDLOCK_ACCESS_FS_MAKE_SOCK | \
				 LANDLOCK_ACCESS_FS_MAKE_FIFO | \
				 LANDLOCK_ACCESS_FS_MAKE_BLOCK | \
				 LANDLOCK_ACCESS_FS_MAKE_SYM | \
				 LANDLOCK_ACCESS_FS_REFER | \
				 LANDLOCK_ACCESS_FS_TRUNCATE | \
				 LANDLOCK_ACCESS_FS_IOCTL_DEV | \
				 LANDLOCK_ACCESS_FS_RESOLVE_UNIX)

/* Rights that only make sense on directories (refused on files: EINVAL). */
#define ACCESS_FS_DIR_ONLY (LANDLOCK_ACCESS_FS_READ_DIR | \
			    LANDLOCK_ACCESS_FS_REMOVE_DIR | \
			    LANDLOCK_ACCESS_FS_REMOVE_FILE | \
			    LANDLOCK_ACCESS_FS_MAKE_CHAR | \
			    LANDLOCK_ACCESS_FS_MAKE_DIR | \
			    LANDLOCK_ACCESS_FS_MAKE_REG | \
			    LANDLOCK_ACCESS_FS_MAKE_SOCK | \
			    LANDLOCK_ACCESS_FS_MAKE_FIFO | \
			    LANDLOCK_ACCESS_FS_MAKE_BLOCK | \
			    LANDLOCK_ACCESS_FS_MAKE_SYM | \
			    LANDLOCK_ACCESS_FS_REFER)

#define MAX_RULES 64

struct path_rule {
	const char *path;
	bool writable;
};

struct options {
	struct path_rule paths[MAX_RULES];
	size_t npaths;
	uint64_t bind_ports[MAX_RULES];
	size_t nbind;
	uint64_t connect_ports[MAX_RULES];
	size_t nconnect;
	bool scope;
	bool no_net;
	bool strict;
	bool print_abi;
	bool verbose;
	char **argv;
};

static inline long ll_create_ruleset(const struct sb_ruleset_attr *attr,
				     size_t size, uint32_t flags)
{
	return syscall(SYS_landlock_create_ruleset, attr, size, flags);
}

static inline long ll_add_rule(int ruleset_fd, int rule_type,
			       const void *rule_attr, uint32_t flags)
{
	return syscall(SYS_landlock_add_rule, ruleset_fd, rule_type, rule_attr,
		       flags);
}

static inline long ll_restrict_self(int ruleset_fd, uint32_t flags)
{
	return syscall(SYS_landlock_restrict_self, ruleset_fd, flags);
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"usage: %s [--ro PATH]... [--rw PATH]... [--bind-tcp PORT]...\n"
		"       [--connect-tcp PORT]... [--no-net] [--scope] [--strict] [-v]\n"
		"       -- COMMAND [ARG]...\n"
		"       %s --abi\n", prog, prog);
}

static int parse_port(const char *s, uint64_t *out)
{
	char *end = NULL;
	unsigned long v;

	errno = 0;
	v = strtoul(s, &end, 10);
	if (errno || !end || *end != '\0' || v > 65535) {
		fprintf(stderr, "invalid port: %s\n", s);
		return -1;
	}
	*out = v;
	return 0;
}

static int parse_args(int argc, char **argv, struct options *o)
{
	int i;

	memset(o, 0, sizeof(*o));
	for (i = 1; i < argc; i++) {
		const char *a = argv[i];

		if (!strcmp(a, "--")) {
			o->argv = &argv[i + 1];
			break;
		} else if (!strcmp(a, "--abi")) {
			o->print_abi = true;
		} else if (!strcmp(a, "--scope")) {
			o->scope = true;
		} else if (!strcmp(a, "--no-net")) {
			o->no_net = true;
		} else if (!strcmp(a, "--strict")) {
			o->strict = true;
		} else if (!strcmp(a, "-v")) {
			o->verbose = true;
		} else if ((!strcmp(a, "--ro") || !strcmp(a, "--rw")) &&
			   i + 1 < argc) {
			if (o->npaths == MAX_RULES)
				goto too_many;
			o->paths[o->npaths].path = argv[++i];
			o->paths[o->npaths++].writable = !strcmp(a, "--rw");
		} else if (!strcmp(a, "--bind-tcp") && i + 1 < argc) {
			if (o->nbind == MAX_RULES)
				goto too_many;
			if (parse_port(argv[++i], &o->bind_ports[o->nbind++]))
				return -1;
		} else if (!strcmp(a, "--connect-tcp") && i + 1 < argc) {
			if (o->nconnect == MAX_RULES)
				goto too_many;
			if (parse_port(argv[++i],
				       &o->connect_ports[o->nconnect++]))
				return -1;
		} else {
			usage(argv[0]);
			return -1;
		}
	}
	if (!o->print_abi && (!o->argv || !o->argv[0])) {
		usage(argv[0]);
		return -1;
	}
	return 0;
too_many:
	fprintf(stderr, "too many rules (max %d per kind)\n", MAX_RULES);
	return -1;
}

/* Feature gate: returns 0 if usable, -1 if --strict and unsupported. */
static int need_abi(const struct options *o, int abi, int min,
		    const char *what)
{
	if (abi >= min)
		return 0;
	if (o->strict) {
		fprintf(stderr,
			"error: %s needs Landlock ABI %d, kernel has %d\n",
			what, min, abi);
		return -1;
	}
	fprintf(stderr,
		"warning: %s needs Landlock ABI %d, kernel has %d: NOT enforced\n",
		what, min, abi);
	return 0;
}

static int add_path_rule(int ruleset_fd, const struct path_rule *r,
			 uint64_t handled_fs)
{
	struct sb_path_beneath_attr pb = { 0 };
	struct stat st;
	int fd, err = 0;

	fd = open(r->path, O_PATH | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "open(%s): %s\n", r->path, strerror(errno));
		return -1;
	}
	if (fstat(fd, &st) < 0) {
		fprintf(stderr, "fstat(%s): %s\n", r->path, strerror(errno));
		close(fd);
		return -1;
	}
	pb.parent_fd = fd;
	pb.allowed_access = ACCESS_FS_ROUGHLY_READ;
	if (r->writable)
		pb.allowed_access |= ACCESS_FS_ROUGHLY_WRITE;
	if (!S_ISDIR(st.st_mode))
		pb.allowed_access &= ~ACCESS_FS_DIR_ONLY;
	pb.allowed_access &= handled_fs;

	if (ll_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &pb, 0)) {
		fprintf(stderr, "landlock_add_rule(%s): %s\n", r->path,
			strerror(errno));
		err = -1;
	}
	close(fd);
	return err;
}

static int add_port_rule(int ruleset_fd, uint64_t port, uint64_t access)
{
	struct sb_net_port_attr np = { .allowed_access = access, .port = port };

	if (ll_add_rule(ruleset_fd, LANDLOCK_RULE_NET_PORT, &np, 0)) {
		fprintf(stderr, "landlock_add_rule(port %" PRIu64 "): %s\n",
			port, strerror(errno));
		return -1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	struct sb_ruleset_attr attr = { 0 };
	struct options o;
	size_t attr_size, i;
	uint32_t restrict_flags = 0;
	int abi, ruleset_fd;
	bool want_net;

	if (parse_args(argc, argv, &o))
		return 2;

	abi = (int)ll_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
	if (abi < 0) {
		const int e = errno;

		if (o.print_abi) {
			printf("landlock: unavailable (%s)\n", strerror(e));
			return 0;
		}
		/* ENOSYS: not built in; EOPNOTSUPP: built in but not in lsm=. */
		fprintf(stderr, "warning: Landlock unavailable: %s\n",
			strerror(e));
		if (o.strict)
			return 1;
		fprintf(stderr, "warning: running WITHOUT sandbox (best effort)\n");
		execvp(o.argv[0], o.argv);
		fprintf(stderr, "execvp(%s): %s\n", o.argv[0], strerror(errno));
		return 127;
	}

	if (o.print_abi) {
		long errata = ll_create_ruleset(NULL, 0,
						LANDLOCK_CREATE_RULESET_ERRATA);

		printf("landlock: ABI %d\n", abi);
		if (errata >= 0)
			printf("landlock: errata 0x%lx\n", errata);
		else
			printf("landlock: errata query unsupported (%s)\n",
			       strerror(errno));
		return 0;
	}

	/* 1. Handle everything we know about, then mask to the kernel ABI. */
	attr.handled_access_fs = ACCESS_FS_ROUGHLY_READ | ACCESS_FS_ROUGHLY_WRITE;
	want_net = o.no_net || o.nbind || o.nconnect;
	if (want_net)
		attr.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP |
					  LANDLOCK_ACCESS_NET_CONNECT_TCP;
	if (o.scope)
		attr.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET |
			      LANDLOCK_SCOPE_SIGNAL;

	switch (abi) {
	case 1:
		attr.handled_access_fs &= ~LANDLOCK_ACCESS_FS_REFER;
		/* fallthrough */
	case 2:
		attr.handled_access_fs &= ~LANDLOCK_ACCESS_FS_TRUNCATE;
		/* fallthrough */
	case 3:
		if (want_net && need_abi(&o, abi, 4, "TCP port rules"))
			return 1;
		attr.handled_access_net = 0;
		/* fallthrough */
	case 4:
		attr.handled_access_fs &= ~LANDLOCK_ACCESS_FS_IOCTL_DEV;
		/* fallthrough */
	case 5:
		if (o.scope && need_abi(&o, abi, 6, "IPC scoping"))
			return 1;
		attr.scoped = 0;
		/* fallthrough */
	case 6:
	case 7:
	case 8:
		attr.handled_access_fs &= ~LANDLOCK_ACCESS_FS_RESOLVE_UNIX;
		break;
	default:
		/* ABI >= 9: everything this binary knows is supported. */
		break;
	}

	/* Pass only the struct prefix the running kernel understands. */
	if (abi < 4)
		attr_size = offsetof(struct sb_ruleset_attr, handled_access_net);
	else if (abi < 6)
		attr_size = offsetof(struct sb_ruleset_attr, scoped);
	else
		attr_size = sizeof(attr);

	if (o.verbose)
		fprintf(stderr,
			"landlock: ABI %d handled_fs=0x%" PRIx64
			" handled_net=0x%" PRIx64 " scoped=0x%" PRIx64 "\n",
			abi, attr.handled_access_fs, attr.handled_access_net,
			attr.scoped);

	ruleset_fd = (int)ll_create_ruleset(&attr, attr_size, 0);
	if (ruleset_fd < 0) {
		fprintf(stderr, "landlock_create_ruleset: %s\n", strerror(errno));
		return 1;
	}

	/* 2. Add the allow rules. */
	for (i = 0; i < o.npaths; i++)
		if (add_path_rule(ruleset_fd, &o.paths[i], attr.handled_access_fs))
			goto err_close;
	if (attr.handled_access_net) {
		for (i = 0; i < o.nbind; i++)
			if (add_port_rule(ruleset_fd, o.bind_ports[i],
					  LANDLOCK_ACCESS_NET_BIND_TCP))
				goto err_close;
		for (i = 0; i < o.nconnect; i++)
			if (add_port_rule(ruleset_fd, o.connect_ports[i],
					  LANDLOCK_ACCESS_NET_CONNECT_TCP))
				goto err_close;
	}

	/*
	 * 3. no_new_privs: mandatory for unprivileged landlock_restrict_self().
	 * ABI >= 11 can set it atomically with enforcement; older kernels need
	 * prctl() first.
	 */
	if (abi >= 11) {
		restrict_flags |= LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS;
	} else if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) {
		fprintf(stderr, "prctl(PR_SET_NO_NEW_PRIVS): %s\n",
			strerror(errno));
		goto err_close;
	}

	/* 4. Enforce. From here on, the domain is irrevocable. */
	if (ll_restrict_self(ruleset_fd, restrict_flags)) {
		fprintf(stderr, "landlock_restrict_self: %s\n", strerror(errno));
		goto err_close;
	}
	close(ruleset_fd);

	if (o.verbose)
		fprintf(stderr, "landlock: sandbox enforced, exec %s\n",
			o.argv[0]);
	execvp(o.argv[0], o.argv);
	fprintf(stderr, "execvp(%s): %s\n", o.argv[0], strerror(errno));
	return 127;

err_close:
	close(ruleset_fd);
	return 1;
}
