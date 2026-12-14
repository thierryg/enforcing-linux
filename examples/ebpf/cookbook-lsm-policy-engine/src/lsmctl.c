// SPDX-License-Identifier: GPL-2.0-only
/*
 * lsmctl - control plane for the cookbook BPF LSM policy engine.
 *
 *   lsmctl load [--pin-links]       load + attach (needs CAP_BPF+CAP_PERFMON
 *                                   and CAP_SYS_ADMIN-equivalent bpffs access)
 *   lsmctl unload                   remove pinned links and maps
 *   lsmctl mode audit|enforce
 *   lsmctl scope all|cgroups
 *   lsmctl exec add|del PATH [--cgroup CGDIR]
 *   lsmctl open add|del PATH [--cgroup CGDIR]
 *   lsmctl net  add|del CIDR [PORT...]
 *   lsmctl cgroup add|del CGDIR     cgroups subject to "scope cgroups"
 *   lsmctl protect add|del PID      TGIDs scoped tasks may not signal
 *   lsmctl list | stats | events | help
 *
 * Everything except "load" works on the pinned maps through bpf_obj_get(),
 * so it needs only access to /sys/fs/bpf/cookbook_lsm (plus CAP_BPF for
 * map access on kernels with unprivileged BPF disabled).
 */
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <linux/types.h>
#include <linux/magic.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "lsm_policy.h"
#include "lsm_policy.skel.h"

/* Layout is ABI with the BPF side: catch accidental changes. */
_Static_assert(sizeof(struct lsmpol_event) == 80, "lsmpol_event layout");
_Static_assert(sizeof(struct net_rule) == 24, "net_rule layout");
_Static_assert(sizeof(struct inode_key) == 16, "inode_key layout");

#define PIN(name) LSMPOL_PIN_ROOT "/" name

static const char *const link_pins[] = {
	PIN("link_exec"), PIN("link_open"), PIN("link_connect"), PIN("link_kill"),
};

static const char *const map_names[] = {
	"lsmpol_cfg", "exec_deny", "open_deny", "net_deny_v4", "net_deny_v6",
	"scoped_cgroups", "protected_tgids", "stats", "events",
};

static const char *const hook_names[LSMPOL_HOOK_MAX] = {
	"exec", "open", "connect", "kill",
};

static volatile sig_atomic_t stop;

static void on_signal(int sig)
{
	(void)sig;
	stop = 1;
}

static int usage(int rc)
{
	fprintf(rc ? stderr : stdout,
		"usage: lsmctl load [--pin-links] | unload\n"
		"       lsmctl mode audit|enforce | scope all|cgroups\n"
		"       lsmctl exec|open add|del PATH [--cgroup CGDIR]\n"
		"       lsmctl net add|del CIDR [PORT...]\n"
		"       lsmctl cgroup add|del CGDIR | protect add|del PID\n"
		"       lsmctl list | stats | events | help\n");
	return rc;
}

/* Open a pinned map by name; prints the reason on failure. */
static int map_fd(const char *name)
{
	char path[PATH_MAX];
	int fd;

	if (snprintf(path, sizeof(path), "%s/%s", LSMPOL_PIN_ROOT, name) >=
	    (int)sizeof(path))
		return -ENAMETOOLONG;
	fd = bpf_obj_get(path);
	if (fd < 0)
		fprintf(stderr, "lsmctl: %s: %s (is the engine loaded?)\n",
			path, strerror(errno));
	return fd;
}

/*
 * stat(2) returns st_dev in the user-space encoding of dev_t (glibc
 * major()/minor()); the kernel's sb->s_dev uses the internal encoding
 * MKDEV(ma, mi) = ma << 20 | mi (include/linux/kdev_t.h, MINORBITS = 20).
 * The BPF side reads sb->s_dev, so convert here. Getting this wrong makes
 * every rule silently miss on devices with large minor numbers.
 */
static __u64 kdev_from_st(dev_t d)
{
	return ((__u64)major(d) << 20) | (minor(d) & ((1U << 20) - 1));
}

static int inode_key_from_path(const char *path, struct inode_key *k)
{
	struct stat st;

	/* stat() follows symlinks: the rule binds to the target inode. */
	if (stat(path, &st) < 0) {
		fprintf(stderr, "lsmctl: stat %s: %s\n", path, strerror(errno));
		return -1;
	}
	if (!S_ISREG(st.st_mode))
		fprintf(stderr, "lsmctl: warning: %s is not a regular file\n",
			path);
	k->dev = kdev_from_st(st.st_dev);
	k->ino = st.st_ino;
	return 0;
}

/* cgroup v2 id == kernfs node id == inode number of the cgroup directory. */
static int cgroup_id_from_path(const char *path, __u64 *id)
{
	struct statfs sfs;
	struct stat st;

	if (statfs(path, &sfs) < 0 || stat(path, &st) < 0) {
		fprintf(stderr, "lsmctl: %s: %s\n", path, strerror(errno));
		return -1;
	}
	if (sfs.f_type != CGROUP2_SUPER_MAGIC) {
		fprintf(stderr, "lsmctl: %s is not on a cgroup2 filesystem\n",
			path);
		return -1;
	}
	*id = st.st_ino;
	return 0;
}

static int parse_u32(const char *s, unsigned long max, __u32 *out)
{
	char *end;
	unsigned long v;

	errno = 0;
	v = strtoul(s, &end, 10);
	if (errno || *s == '\0' || *end != '\0' || v > max) {
		fprintf(stderr, "lsmctl: invalid number '%s'\n", s);
		return -1;
	}
	*out = (__u32)v;
	return 0;
}

/* ------------------------------------------------------------- load ---- */

static int handle_event(void *ctx, void *data, size_t len);

static int cmd_load(int argc, char **argv)
{
	LIBBPF_OPTS(bpf_object_open_opts, oopts,
		    .pin_root_path = LSMPOL_PIN_ROOT);
	struct bpf_link *links[4];
	struct lsm_policy *skel;
	struct ring_buffer *rb = NULL;
	bool pin_links = argc > 0 && strcmp(argv[0], "--pin-links") == 0;
	int err;
	size_t i;

	/* 0700: whoever can open these pins can rewrite policy or unpin
	 * (detach) the links. bpffs honours normal DAC on directories.
	 */
	if (mkdir(LSMPOL_PIN_ROOT, 0700) < 0 && errno != EEXIST) {
		fprintf(stderr, "lsmctl: mkdir %s: %s\n", LSMPOL_PIN_ROOT,
			strerror(errno));
		return 1;
	}

	skel = lsm_policy__open_opts(&oopts);
	if (!skel) {
		fprintf(stderr, "lsmctl: open: %s\n", strerror(errno));
		return 1;
	}
	/* Maps marked LIBBPF_PIN_BY_NAME are reused if already pinned (policy
	 * survives a reload) or created and pinned otherwise.
	 */
	err = lsm_policy__load(skel);
	if (err) {
		fprintf(stderr, "lsmctl: load: %s\n", strerror(-err));
		goto out;
	}
	err = lsm_policy__attach(skel);
	if (err) {
		fprintf(stderr, "lsmctl: attach: %s\n", strerror(-err));
		goto out;
	}

	links[0] = skel->links.lsmpol_exec;
	links[1] = skel->links.lsmpol_open;
	links[2] = skel->links.lsmpol_connect;
	links[3] = skel->links.lsmpol_kill;

	if (pin_links) {
		/* A pinned link keeps the program attached after we exit,
		 * until the pin is unlinked ("lsmctl unload").
		 */
		for (i = 0; i < 4; i++) {
			err = bpf_link__pin(links[i], link_pins[i]);
			if (err) {
				fprintf(stderr, "lsmctl: pin %s: %s\n",
					link_pins[i], strerror(-err));
				goto out;
			}
		}
		printf("attached; links pinned under %s\n", LSMPOL_PIN_ROOT);
		goto out;	/* destroying the skeleton keeps pinned links */
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event,
			      NULL, NULL);
	if (!rb) {
		err = -errno;
		fprintf(stderr, "lsmctl: ring_buffer__new: %s\n",
			strerror(errno));
		goto out;
	}
	if (signal(SIGINT, on_signal) == SIG_ERR ||
	    signal(SIGTERM, on_signal) == SIG_ERR) {
		err = -errno;
		goto out;
	}
	printf("attached; streaming events (Ctrl-C detaches)\n");
	while (!stop) {
		err = ring_buffer__poll(rb, 500);
		if (err == -EINTR) {
			err = 0;
			continue;
		}
		if (err < 0) {
			fprintf(stderr, "lsmctl: poll: %s\n", strerror(-err));
			break;
		}
		err = 0;
	}
out:
	ring_buffer__free(rb);
	lsm_policy__destroy(skel);	/* detaches unpinned links */
	return err ? 1 : 0;
}

static int cmd_unload(void)
{
	char path[PATH_MAX];
	int rc = 0;
	size_t i;

	for (i = 0; i < sizeof(link_pins) / sizeof(link_pins[0]); i++)
		if (unlink(link_pins[i]) < 0 && errno != ENOENT) {
			fprintf(stderr, "lsmctl: unlink %s: %s\n", link_pins[i],
				strerror(errno));
			rc = 1;
		}
	for (i = 0; i < sizeof(map_names) / sizeof(map_names[0]); i++) {
		snprintf(path, sizeof(path), "%s/%s", LSMPOL_PIN_ROOT,
			 map_names[i]);
		if (unlink(path) < 0 && errno != ENOENT) {
			fprintf(stderr, "lsmctl: unlink %s: %s\n", path,
				strerror(errno));
			rc = 1;
		}
	}
	if (rmdir(LSMPOL_PIN_ROOT) < 0 && errno != ENOENT) {
		fprintf(stderr, "lsmctl: rmdir %s: %s\n", LSMPOL_PIN_ROOT,
			strerror(errno));
		rc = 1;
	}
	return rc;
}

/* ----------------------------------------------------------- config ---- */

static int update_config(int which, const char *val)
{
	struct lsmpol_config cfg;
	__u32 zero = 0;
	int fd, rc = 1;

	fd = map_fd("lsmpol_cfg");
	if (fd < 0)
		return 1;
	if (bpf_map_lookup_elem(fd, &zero, &cfg)) {
		fprintf(stderr, "lsmctl: read config: %s\n", strerror(errno));
		goto out;
	}
	if (which == 0 && strcmp(val, "audit") == 0)
		cfg.mode = LSMPOL_MODE_AUDIT;
	else if (which == 0 && strcmp(val, "enforce") == 0)
		cfg.mode = LSMPOL_MODE_ENFORCE;
	else if (which == 1 && strcmp(val, "all") == 0)
		cfg.scope = LSMPOL_SCOPE_ALL;
	else if (which == 1 && strcmp(val, "cgroups") == 0)
		cfg.scope = LSMPOL_SCOPE_CGROUPS;
	else {
		rc = usage(2);
		goto out;
	}
	/* Single 8-byte value: the update is atomic from the program's view
	 * (ARRAY values are updated in place with a copy, see 31.2).
	 */
	if (bpf_map_update_elem(fd, &zero, &cfg, BPF_ANY)) {
		fprintf(stderr, "lsmctl: write config: %s\n", strerror(errno));
		goto out;
	}
	rc = 0;
out:
	close(fd);
	return rc;
}

/* ------------------------------------------------------------ rules ---- */

static int cmd_file(const char *map, int argc, char **argv)
{
	struct file_rule rule = { 0 };
	struct inode_key key;
	int fd, rc = 1;

	if (argc != 2 && !(argc == 4 && strcmp(argv[2], "--cgroup") == 0))
		return usage(2);
	if (inode_key_from_path(argv[1], &key))
		return 1;
	if (argc == 4 && cgroup_id_from_path(argv[3], &rule.cgroup_id))
		return 1;

	fd = map_fd(map);
	if (fd < 0)
		return 1;
	if (strcmp(argv[0], "add") == 0)
		rc = bpf_map_update_elem(fd, &key, &rule, BPF_ANY);
	else if (strcmp(argv[0], "del") == 0)
		rc = bpf_map_delete_elem(fd, &key);
	else {
		close(fd);
		return usage(2);
	}
	if (rc)
		fprintf(stderr, "lsmctl: %s %s: %s\n", map, argv[0],
			strerror(errno));
	close(fd);
	return rc ? 1 : 0;
}

/* Parse "a.b.c.d/n" or "x::y/n" into an LPM key; host bits are cleared. */
static int parse_cidr(const char *s, bool *v6, struct lpm_v4_key *k4,
		      struct lpm_v6_key *k6)
{
	char buf[INET6_ADDRSTRLEN + 5];
	char *slash;
	__u32 plen, max;
	__u8 *addr;
	__u32 i;

	if (strlen(s) >= sizeof(buf))
		return -1;
	strcpy(buf, s);
	slash = strchr(buf, '/');
	if (slash)
		*slash++ = '\0';

	if (inet_pton(AF_INET, buf, k4->addr) == 1) {
		*v6 = false;
		max = 32;
		addr = k4->addr;
	} else if (inet_pton(AF_INET6, buf, k6->addr) == 1) {
		*v6 = true;
		max = 128;
		addr = k6->addr;
	} else {
		fprintf(stderr, "lsmctl: invalid address '%s'\n", buf);
		return -1;
	}
	plen = max;
	if (slash && parse_u32(slash, max, &plen))
		return -1;
	for (i = plen; i < max; i++)
		addr[i / 8] &= (__u8)~(0x80u >> (i % 8));
	if (*v6)
		k6->prefixlen = plen;
	else
		k4->prefixlen = plen;
	return 0;
}

static int cmd_net(int argc, char **argv)
{
	struct net_rule rule = { 0 };
	struct lpm_v4_key k4 = { 0 };
	struct lpm_v6_key k6 = { 0 };
	bool v6 = false, add;
	void *key;
	int fd, rc, i;
	__u32 port;

	if (argc < 2)
		return usage(2);
	add = strcmp(argv[0], "add") == 0;
	if (!add && strcmp(argv[0], "del") != 0)
		return usage(2);
	if (parse_cidr(argv[1], &v6, &k4, &k6))
		return 1;
	if (argc - 2 > LSMPOL_MAX_PORTS) {
		fprintf(stderr, "lsmctl: at most %d ports per rule\n",
			LSMPOL_MAX_PORTS);
		return 1;
	}
	for (i = 2; i < argc; i++) {
		if (parse_u32(argv[i], 65535, &port) || port == 0)
			return 1;
		rule.ports[rule.nports++] = (__u16)port;
	}

	fd = map_fd(v6 ? "net_deny_v6" : "net_deny_v4");
	if (fd < 0)
		return 1;
	key = v6 ? (void *)&k6 : (void *)&k4;
	rc = add ? bpf_map_update_elem(fd, key, &rule, BPF_ANY)
		 : bpf_map_delete_elem(fd, key);
	if (rc)
		fprintf(stderr, "lsmctl: net %s: %s\n", argv[0],
			strerror(errno));
	close(fd);
	return rc ? 1 : 0;
}

static int cmd_cgroup(int argc, char **argv)
{
	__u8 one = 1;
	__u64 id;
	int fd, rc;

	if (argc != 2)
		return usage(2);
	if (cgroup_id_from_path(argv[1], &id))
		return 1;
	fd = map_fd("scoped_cgroups");
	if (fd < 0)
		return 1;
	if (strcmp(argv[0], "add") == 0)
		rc = bpf_map_update_elem(fd, &id, &one, BPF_ANY);
	else if (strcmp(argv[0], "del") == 0)
		rc = bpf_map_delete_elem(fd, &id);
	else {
		close(fd);
		return usage(2);
	}
	if (rc)
		fprintf(stderr, "lsmctl: cgroup: %s\n", strerror(errno));
	close(fd);
	return rc ? 1 : 0;
}

static int cmd_protect(int argc, char **argv)
{
	__u8 one = 1;
	__u32 tgid;
	int fd, rc;

	if (argc != 2)
		return usage(2);
	if (parse_u32(argv[1], INT32_MAX, &tgid) || tgid == 0)
		return 1;
	fd = map_fd("protected_tgids");
	if (fd < 0)
		return 1;
	/* Note: a PID can be recycled after the process exits; the entry
	 * then protects an unrelated process. See 31.2 for pidfd-based ideas.
	 */
	if (strcmp(argv[0], "add") == 0)
		rc = bpf_map_update_elem(fd, &tgid, &one, BPF_ANY);
	else if (strcmp(argv[0], "del") == 0)
		rc = bpf_map_delete_elem(fd, &tgid);
	else {
		close(fd);
		return usage(2);
	}
	if (rc)
		fprintf(stderr, "lsmctl: protect: %s\n", strerror(errno));
	close(fd);
	return rc ? 1 : 0;
}

/* ------------------------------------------------------- list/stats ---- */

static void list_files(const char *name)
{
	struct inode_key k, next, *prev = NULL;
	struct file_rule r;
	int fd = map_fd(name);

	if (fd < 0)
		return;
	printf("[%s]\n", name);
	while (bpf_map_get_next_key(fd, prev, &next) == 0) {
		if (bpf_map_lookup_elem(fd, &next, &r) == 0)
			printf("  dev=%llu:%llu ino=%llu cgroup=%llu\n",
			       (unsigned long long)(next.dev >> 20),
			       (unsigned long long)(next.dev & 0xfffff),
			       (unsigned long long)next.ino,
			       (unsigned long long)r.cgroup_id);
		k = next;
		prev = &k;
	}
	close(fd);
}

static void print_ports(const struct net_rule *r)
{
	int i;

	if (r->nports == 0) {
		printf(" ports=any\n");
		return;
	}
	printf(" ports=");
	for (i = 0; i < r->nports && i < LSMPOL_MAX_PORTS; i++)
		printf("%s%u", i ? "," : "", r->ports[i]);
	printf("\n");
}

static void list_net(void)
{
	char s[INET6_ADDRSTRLEN];
	struct lpm_v4_key k4, n4, *p4 = NULL;
	struct lpm_v6_key k6, n6, *p6 = NULL;
	struct net_rule r;
	int fd;

	fd = map_fd("net_deny_v4");
	if (fd >= 0) {
		printf("[net_deny_v4]\n");
		while (bpf_map_get_next_key(fd, p4, &n4) == 0) {
			if (bpf_map_lookup_elem(fd, &n4, &r) == 0 &&
			    inet_ntop(AF_INET, n4.addr, s, sizeof(s))) {
				printf("  %s/%u", s, n4.prefixlen);
				print_ports(&r);
			}
			k4 = n4;
			p4 = &k4;
		}
		close(fd);
	}
	fd = map_fd("net_deny_v6");
	if (fd >= 0) {
		printf("[net_deny_v6]\n");
		while (bpf_map_get_next_key(fd, p6, &n6) == 0) {
			if (bpf_map_lookup_elem(fd, &n6, &r) == 0 &&
			    inet_ntop(AF_INET6, n6.addr, s, sizeof(s))) {
				printf("  %s/%u", s, n6.prefixlen);
				print_ports(&r);
			}
			k6 = n6;
			p6 = &k6;
		}
		close(fd);
	}
}

static void list_u_keys(const char *name, bool is64)
{
	__u64 k = 0, next = 0;
	bool first = true;
	int fd = map_fd(name);

	if (fd < 0)
		return;
	printf("[%s]\n", name);
	/* Keys are 4 or 8 bytes; next/k are 8 bytes so both fit. */
	while (bpf_map_get_next_key(fd, first ? NULL : &k, &next) == 0) {
		printf("  %llu\n", is64 ? (unsigned long long)next
					: (unsigned long long)(__u32)next);
		k = next;
		first = false;
	}
	close(fd);
}

static int cmd_list(void)
{
	struct lsmpol_config cfg;
	__u32 zero = 0;
	int fd = map_fd("lsmpol_cfg");

	if (fd < 0)
		return 1;
	if (bpf_map_lookup_elem(fd, &zero, &cfg) == 0)
		printf("mode=%s scope=%s\n",
		       cfg.mode == LSMPOL_MODE_ENFORCE ? "enforce" : "audit",
		       cfg.scope == LSMPOL_SCOPE_CGROUPS ? "cgroups" : "all");
	close(fd);
	list_files("exec_deny");
	list_files("open_deny");
	list_net();
	list_u_keys("scoped_cgroups", true);
	list_u_keys("protected_tgids", false);
	return 0;
}

static int cmd_stats(void)
{
	int ncpu = libbpf_num_possible_cpus();
	struct lsmpol_stats *vals;
	__u32 h;
	int fd, c;

	if (ncpu <= 0)
		return 1;
	fd = map_fd("stats");
	if (fd < 0)
		return 1;
	/* Per-CPU lookups return one 8-byte-aligned value per possible CPU. */
	vals = calloc((size_t)ncpu, sizeof(*vals));
	if (!vals) {
		close(fd);
		return 1;
	}
	printf("%-8s %12s %12s %12s\n", "hook", "matched", "denied",
	       "rb_dropped");
	for (h = 0; h < LSMPOL_HOOK_MAX; h++) {
		struct lsmpol_stats sum = { 0 };

		if (bpf_map_lookup_elem(fd, &h, vals))
			continue;
		for (c = 0; c < ncpu; c++) {
			sum.matched += vals[c].matched;
			sum.denied += vals[c].denied;
			sum.rb_dropped += vals[c].rb_dropped;
		}
		printf("%-8s %12llu %12llu %12llu\n", hook_names[h],
		       (unsigned long long)sum.matched,
		       (unsigned long long)sum.denied,
		       (unsigned long long)sum.rb_dropped);
	}
	free(vals);
	close(fd);
	return 0;
}

/* ----------------------------------------------------------- events ---- */

static int handle_event(void *ctx, void *data, size_t len)
{
	const struct lsmpol_event *e = data;
	char comm[sizeof(e->comm) + 1];
	char addr[INET6_ADDRSTRLEN];

	(void)ctx;
	if (len < sizeof(*e))
		return 0;
	memcpy(comm, e->comm, sizeof(e->comm));
	comm[sizeof(e->comm)] = '\0';

	printf("%llu.%09llu %-7s %s pid=%u tgid=%u uid=%u cgroup=%llu comm=%s",
	       (unsigned long long)(e->ts_ns / 1000000000ULL),
	       (unsigned long long)(e->ts_ns % 1000000000ULL),
	       e->hook < LSMPOL_HOOK_MAX ? hook_names[e->hook] : "?",
	       e->verdict ? "DENIED" : "AUDIT", e->pid, e->tgid, e->uid,
	       (unsigned long long)e->cgroup_id, comm);

	switch (e->hook) {
	case LSMPOL_HOOK_EXEC:
	case LSMPOL_HOOK_OPEN:
		printf(" dev=%llu:%llu ino=%llu",
		       (unsigned long long)(e->u.file.dev >> 20),
		       (unsigned long long)(e->u.file.dev & 0xfffff),
		       (unsigned long long)e->u.file.ino);
		break;
	case LSMPOL_HOOK_CONNECT:
		if (!inet_ntop(e->u.net.family == 10 ? AF_INET6 : AF_INET,
			       e->u.net.addr, addr, sizeof(addr)))
			strcpy(addr, "?");
		printf(" daddr=%s dport=%u", addr, e->u.net.port);
		break;
	case LSMPOL_HOOK_KILL:
		printf(" target=%u sig=%d", e->u.kill.target_tgid,
		       e->u.kill.sig);
		break;
	default:
		break;
	}
	printf(" ret=%d\n", e->verdict);
	fflush(stdout);
	return 0;
}

static int cmd_events(void)
{
	struct ring_buffer *rb;
	int fd, err = 0;

	fd = map_fd("events");
	if (fd < 0)
		return 1;
	/* Only one consumer should read a ring buffer: a second "events"
	 * process would steal records from the first.
	 */
	rb = ring_buffer__new(fd, handle_event, NULL, NULL);
	if (!rb) {
		fprintf(stderr, "lsmctl: ring_buffer__new: %s\n",
			strerror(errno));
		close(fd);
		return 1;
	}
	if (signal(SIGINT, on_signal) == SIG_ERR ||
	    signal(SIGTERM, on_signal) == SIG_ERR)
		stop = 1;
	while (!stop) {
		err = ring_buffer__poll(rb, 500);
		if (err == -EINTR) {
			err = 0;
			continue;
		}
		if (err < 0) {
			fprintf(stderr, "lsmctl: poll: %s\n", strerror(-err));
			break;
		}
		err = 0;
	}
	ring_buffer__free(rb);
	close(fd);
	return err ? 1 : 0;
}

/* ------------------------------------------------------------- main ---- */

int main(int argc, char **argv)
{
	const char *cmd;

	if (argc < 2)
		return usage(2);
	cmd = argv[1];

	/* Route libbpf's own warnings to stderr (default behaviour) but keep
	 * debug output off.
	 */
	if (strcmp(cmd, "help") == 0 || strcmp(cmd, "-h") == 0)
		return usage(0);
	if (strcmp(cmd, "load") == 0)
		return cmd_load(argc - 2, argv + 2);
	if (strcmp(cmd, "unload") == 0)
		return cmd_unload();
	if (strcmp(cmd, "mode") == 0 && argc == 3)
		return update_config(0, argv[2]);
	if (strcmp(cmd, "scope") == 0 && argc == 3)
		return update_config(1, argv[2]);
	if (strcmp(cmd, "exec") == 0)
		return cmd_file("exec_deny", argc - 2, argv + 2);
	if (strcmp(cmd, "open") == 0)
		return cmd_file("open_deny", argc - 2, argv + 2);
	if (strcmp(cmd, "net") == 0)
		return cmd_net(argc - 2, argv + 2);
	if (strcmp(cmd, "cgroup") == 0)
		return cmd_cgroup(argc - 2, argv + 2);
	if (strcmp(cmd, "protect") == 0)
		return cmd_protect(argc - 2, argv + 2);
	if (strcmp(cmd, "list") == 0)
		return cmd_list();
	if (strcmp(cmd, "stats") == 0)
		return cmd_stats();
	if (strcmp(cmd, "events") == 0)
		return cmd_events();
	return usage(2);
}
