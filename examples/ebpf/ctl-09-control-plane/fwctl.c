// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * fwctl.c — user-space control plane for fw_dynamic.bpf.c.
 *
 * Data plane lifecycle (one long-running process):
 *   fwctl run -i IFACE [-m native|skb] [--perf] [-P PINDIR]
 *       load via the libbpf skeleton (ring-buffer object by default, the
 *       perf-buffer object with --perf), pin the maps in PINDIR
 *       (default /sys/fs/bpf/fwctl, mode 0700), attach with an XDP bpf_link,
 *       stream drop events until SIGINT/SIGTERM, then detach and unpin.
 *
 * Policy changes (short-lived invocations operating on the pinned maps; the
 * program is never reloaded):
 *   fwctl block CIDR [TTL_SECONDS]     add a (temporary) source ban
 *   fwctl unblock CIDR
 *   fwctl allow|deny tcp|udp PORT      add/replace a port rule
 *   fwctl delrule tcp|udp PORT
 *   fwctl default allow|drop           action for NEW inbound TCP/UDP
 *   fwctl log on|off                   drop-event export
 *   fwctl gc                           delete expired bans
 *   fwctl list | stats
 *   (all accept -P PINDIR before the sub-command)
 *
 * Privileges: `run` needs CAP_BPF + CAP_NET_ADMIN [ROOT REQUIRED]. The
 * policy commands need bpf(2) access (CAP_BPF while
 * kernel.unprivileged_bpf_disabled != 0) and filesystem permission on
 * PINDIR, which is how access to the policy is delegated. [LAB ONLY]
 */
#include <getopt.h>
#include <linux/if_link.h>
#include <netinet/in.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include "fw_user.h"
#include "fw_dynamic.h"
#include "fw_dynamic.skel.h"
#include "fw_dynamic_perf.skel.h"

#define DEFAULT_PIN "/sys/fs/bpf/fwctl"

static const char *pindir = DEFAULT_PIN;

static int pinned_fd(const char *name)
{
	char path[512];
	int fd;

	if (snprintf(path, sizeof(path), "%s/%s", pindir, name) >= (int)sizeof(path))
		return -1;
	fd = bpf_obj_get(path);
	if (fd < 0)
		fprintf(stderr, "open pinned map %s: %s (is `fwctl run` active?)\n",
			path, strerror(errno));
	return fd;
}

static __u64 mono_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);	/* same clock as bpf_ktime_get_ns() */
	return (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
}

static const char *reason_str(__u8 r)
{
	switch (r) {
	case FWR_SRC_BLOCKED: return "src-blocked";
	case FWR_PORT_RULE: return "port-rule";
	case FWR_DEFAULT: return "default-drop";
	case FWR_MALFORMED: return "malformed";
	default: return "?";
	}
}

static void print_event(const struct fw_event *e)
{
	char s[INET6_ADDRSTRLEN], d[INET6_ADDRSTRLEN];

	fw_format_addr(s, sizeof(s), e->l3_proto, e->saddr);
	fw_format_addr(d, sizeof(d), e->l3_proto, e->daddr);
	printf("drop %-12s proto=%u %s:%u -> %s:%u\n", reason_str(e->reason),
	       e->l4_proto, s, e->sport, d, e->dport);
	fflush(stdout);
}

static int on_ringbuf(void *ctx, void *data, size_t len)
{
	(void)ctx;
	if (len >= sizeof(struct fw_event))
		print_event(data);
	return 0;
}

static void on_perf(void *ctx, int cpu, void *data, __u32 len)
{
	(void)ctx;
	(void)cpu;
	if (len >= sizeof(struct fw_event))
		print_event(data);
}

static void on_perf_lost(void *ctx, int cpu, __u64 cnt)
{
	(void)ctx;
	fprintf(stderr, "lost %llu events on CPU %d\n", (unsigned long long)cnt, cpu);
}

/* Common part of `run` for both skeleton flavours. */
static int run_attached(struct bpf_object *obj, struct bpf_program *prog,
			struct bpf_map *cfg_map, struct bpf_map *ev_map,
			int ifindex, __u32 xdp_flags, int use_perf)
{
	struct fw_config cfg = { .default_action = FW_ACT_ALLOW, .log_drops = 1 };
	struct ring_buffer *rb = NULL;
	struct perf_buffer *pb = NULL;
	__u32 zero = 0;
	int err, pinned = 0, attached = 0;

	err = bpf_map__update_elem(cfg_map, &zero, sizeof(zero), &cfg, sizeof(cfg),
				   BPF_ANY);
	if (err) {
		fprintf(stderr, "init config: %s\n", strerror(-err));
		return 1;
	}
	if (mkdir(pindir, 0700) && errno != EEXIST) {
		fprintf(stderr, "mkdir %s: %s\n", pindir, strerror(errno));
		return 1;
	}
	err = bpf_object__pin_maps(obj, pindir);
	if (err) {
		fprintf(stderr, "pin maps: %s\n", strerror(-err));
		goto out;
	}
	pinned = 1;
	err = bpf_xdp_attach(ifindex, bpf_program__fd(prog), xdp_flags, NULL);
	if (err) {
		fprintf(stderr, "attach XDP: %s\n", strerror(-err));
		goto out;
	}
	attached = 1;
	if (use_perf)
		pb = perf_buffer__new(bpf_map__fd(ev_map), 8, on_perf, on_perf_lost,
				      NULL, NULL);
	else
		rb = ring_buffer__new(bpf_map__fd(ev_map), on_ringbuf, NULL, NULL);
	if (!pb && !rb) {
		err = -errno;
		fprintf(stderr, "event buffer: %s\n", strerror(errno));
		goto out;
	}
	fprintf(stderr, "fw_dynamic attached (ifindex %d, %s), maps in %s\n",
		ifindex, use_perf ? "perf buffer" : "ring buffer", pindir);
	while (!fw_exiting) {
		int n = use_perf ? perf_buffer__poll(pb, 500) : ring_buffer__poll(rb, 500);

		if (n < 0 && n != -EINTR) {
			fprintf(stderr, "poll: %s\n", strerror(-n));
			break;
		}
	}
	err = 0;
out:
	ring_buffer__free(rb);
	perf_buffer__free(pb);
	if (attached && bpf_xdp_detach(ifindex, xdp_flags, NULL))
		fprintf(stderr, "warning: detach failed\n");
	if (pinned) {
		bpf_object__unpin_maps(obj, pindir);
		rmdir(pindir);
	}
	return err ? 1 : 0;
}

static int cmd_run(int argc, char **argv)
{
	static const struct option lo[] = {
		{ "perf", no_argument, NULL, 'p' },
		{ NULL, 0, NULL, 0 },
	};
	__u32 flags = XDP_FLAGS_UPDATE_IF_NOEXIST | XDP_FLAGS_DRV_MODE;
	const char *ifname = NULL;
	int opt, ifindex, use_perf = 0, rc;

	optind = 1;
	while ((opt = getopt_long(argc, argv, "i:m:", lo, NULL)) != -1) {
		switch (opt) {
		case 'i': ifname = optarg; break;
		case 'm':
			flags = XDP_FLAGS_UPDATE_IF_NOEXIST |
				(!strcmp(optarg, "skb") ? XDP_FLAGS_SKB_MODE
							: XDP_FLAGS_DRV_MODE);
			break;
		case 'p': use_perf = 1; break;
		default: return 2;
		}
	}
	if (!ifname) {
		fprintf(stderr, "run: -i IFACE is required\n");
		return 2;
	}
	ifindex = fw_ifindex(ifname);
	if (ifindex < 0 || fw_install_signals())
		return 1;

	if (use_perf) {
		struct fw_dynamic_perf_bpf *s = fw_dynamic_perf_bpf__open_and_load();

		if (!s) {
			fprintf(stderr, "load (perf variant) failed\n");
			return 1;
		}
		rc = run_attached(s->obj, s->progs.fw_dynamic, s->maps.fw_cfg,
				  s->maps.events, ifindex, flags, 1);
		fw_dynamic_perf_bpf__destroy(s);
	} else {
		struct fw_dynamic_bpf *s = fw_dynamic_bpf__open_and_load();

		if (!s) {
			fprintf(stderr, "load (ringbuf variant) failed\n");
			return 1;
		}
		rc = run_attached(s->obj, s->progs.fw_dynamic, s->maps.fw_cfg,
				  s->maps.events, ifindex, flags, 0);
		fw_dynamic_bpf__destroy(s);
	}
	return rc;
}

static int cmd_block(int argc, char **argv, int add)
{
	struct lpm_v4_key k4 = {0};
	struct lpm_v6_key k6 = {0};
	struct fw_block b = {0};
	int fam, fd, err;

	if (argc < 2)
		return 2;
	fam = fw_parse_cidr(argv[1], &k4, &k6);
	if (fam < 0) {
		fprintf(stderr, "invalid CIDR '%s'\n", argv[1]);
		return 1;
	}
	if (add && argc >= 3) {
		long ttl = strtol(argv[2], NULL, 10);

		if (ttl <= 0) {
			fprintf(stderr, "invalid TTL '%s'\n", argv[2]);
			return 1;
		}
		b.expires_ns = mono_ns() + (__u64)ttl * 1000000000ULL;
	}
	fd = pinned_fd(fam == 4 ? "block_v4" : "block_v6");
	if (fd < 0)
		return 1;
	if (add)
		err = bpf_map_update_elem(fd, fam == 4 ? (void *)&k4 : (void *)&k6,
					  &b, BPF_ANY);
	else
		err = bpf_map_delete_elem(fd, fam == 4 ? (void *)&k4 : (void *)&k6);
	if (err)
		fprintf(stderr, "%s %s: %s\n", add ? "block" : "unblock", argv[1],
			strerror(errno));
	close(fd);
	return err ? 1 : 0;
}

static int parse_port_key(const char *proto, const char *port, struct fw_port_key *k)
{
	char *end;
	long p;

	memset(k, 0, sizeof(*k));
	if (!strcmp(proto, "tcp"))
		k->proto = IPPROTO_TCP;
	else if (!strcmp(proto, "udp"))
		k->proto = IPPROTO_UDP;
	else
		return -1;
	errno = 0;
	p = strtol(port, &end, 10);
	if (errno || *end || p < 1 || p > 65535)
		return -1;
	k->port = (__u16)p;
	return 0;
}

static int cmd_rule(int argc, char **argv, __u32 action)
{
	struct fw_port_key k;
	struct fw_port_rule r = { .action = action };
	int fd, err;

	if (argc < 3 || parse_port_key(argv[1], argv[2], &k)) {
		fprintf(stderr, "usage: fwctl %s tcp|udp PORT\n", argv[0]);
		return 2;
	}
	fd = pinned_fd("port_rules");
	if (fd < 0)
		return 1;
	if (action == FW_ACT_NONE)
		err = bpf_map_delete_elem(fd, &k);
	else
		err = bpf_map_update_elem(fd, &k, &r, BPF_ANY);
	if (err)
		fprintf(stderr, "%s: %s\n", argv[0], strerror(errno));
	close(fd);
	return err ? 1 : 0;
}

static int cmd_config(int argc, char **argv)
{
	struct fw_config cfg;
	__u32 zero = 0;
	int fd, err;

	if (argc < 2)
		return 2;
	fd = pinned_fd("fw_cfg");
	if (fd < 0)
		return 1;
	if (bpf_map_lookup_elem(fd, &zero, &cfg)) {
		close(fd);
		return 1;
	}
	if (!strcmp(argv[0], "default"))
		cfg.default_action = !strcmp(argv[1], "drop") ? FW_ACT_DROP : FW_ACT_ALLOW;
	else
		cfg.log_drops = !strcmp(argv[1], "on");
	err = bpf_map_update_elem(fd, &zero, &cfg, BPF_EXIST);
	if (err)
		fprintf(stderr, "update config: %s\n", strerror(errno));
	close(fd);
	return err ? 1 : 0;
}

/* Iterate an LPM trie; optionally delete expired entries. */
static void walk_blocks(const char *name, size_t ksz, int fam, int gc)
{
	unsigned char key[sizeof(struct lpm_v6_key)], next[sizeof(struct lpm_v6_key)];
	void *prev = NULL;
	struct fw_block b;
	__u64 now = mono_ns();
	int fd = pinned_fd(name);

	if (fd < 0)
		return;
	while (bpf_map_get_next_key(fd, prev, next) == 0) {
		char a[INET6_ADDRSTRLEN];
		__u32 plen;

		memcpy(key, next, ksz);
		prev = key;
		if (bpf_map_lookup_elem(fd, key, &b))
			continue;
		memcpy(&plen, key, sizeof(plen));
		inet_ntop(fam == 4 ? AF_INET : AF_INET6, key + 4, a, sizeof(a));
		if (gc) {
			if (b.expires_ns && now > b.expires_ns &&
			    bpf_map_delete_elem(fd, key) == 0)
				printf("gc %s/%u\n", a, plen);
			continue;
		}
		if (b.expires_ns)
			printf("block %s/%u hits=%llu expires_in=%llds\n", a, plen,
			       (unsigned long long)b.hits,
			       (long long)(((long long)b.expires_ns - (long long)now) /
					   1000000000LL));
		else
			printf("block %s/%u hits=%llu permanent\n", a, plen,
			       (unsigned long long)b.hits);
	}
	close(fd);
}

static int cmd_list(int gc)
{
	struct fw_port_key k, nk, *pk = NULL;
	struct fw_port_rule r;
	struct fw_config cfg;
	__u32 zero = 0;
	int fd;

	walk_blocks("block_v4", sizeof(struct lpm_v4_key), 4, gc);
	walk_blocks("block_v6", sizeof(struct lpm_v6_key), 6, gc);
	if (gc)
		return 0;
	fd = pinned_fd("port_rules");
	if (fd < 0)
		return 1;
	while (bpf_map_get_next_key(fd, pk, &nk) == 0) {
		k = nk;
		pk = &k;
		if (bpf_map_lookup_elem(fd, &k, &r))
			continue;
		printf("rule %s/%u %s hits=%llu\n", k.proto == IPPROTO_TCP ? "tcp" : "udp",
		       k.port, r.action == FW_ACT_DROP ? "drop" : "allow",
		       (unsigned long long)r.hits);
	}
	close(fd);
	fd = pinned_fd("fw_cfg");
	if (fd >= 0 && bpf_map_lookup_elem(fd, &zero, &cfg) == 0)
		printf("default %s, log %s\n",
		       cfg.default_action == FW_ACT_DROP ? "drop" : "allow",
		       cfg.log_drops ? "on" : "off");
	if (fd >= 0)
		close(fd);
	return 0;
}

static int cmd_stats(void)
{
	static const char *const names[FWS_MAX] = {
		"pass", "drop_src", "drop_rule", "drop_default", "drop_malformed",
		"expired_block_seen",
	};
	int fd = pinned_fd("fwstats");

	if (fd < 0)
		return 1;
	fw_print_percpu_stats(fd, names, FWS_MAX);
	close(fd);
	return 0;
}

static void usage(void)
{
	fprintf(stderr,
		"usage: fwctl [-P PINDIR] run -i IFACE [-m native|skb] [--perf]\n"
		"       fwctl [-P PINDIR] block CIDR [TTL] | unblock CIDR\n"
		"       fwctl [-P PINDIR] allow|deny|delrule tcp|udp PORT\n"
		"       fwctl [-P PINDIR] default allow|drop | log on|off\n"
		"       fwctl [-P PINDIR] list | stats | gc\n");
}

int main(int argc, char **argv)
{
	int i = 1;
	const char *cmd;

	if (argc > 2 && !strcmp(argv[1], "-P")) {
		pindir = argv[2];
		i = 3;
	}
	if (i >= argc) {
		usage();
		return 2;
	}
	libbpf_set_print(fw_libbpf_print);
	cmd = argv[i];
	argc -= i;
	argv += i;

	if (!strcmp(cmd, "run"))
		return cmd_run(argc, argv);
	if (!strcmp(cmd, "block"))
		return cmd_block(argc, argv, 1);
	if (!strcmp(cmd, "unblock"))
		return cmd_block(argc, argv, 0);
	if (!strcmp(cmd, "allow"))
		return cmd_rule(argc, argv, FW_ACT_ALLOW);
	if (!strcmp(cmd, "deny"))
		return cmd_rule(argc, argv, FW_ACT_DROP);
	if (!strcmp(cmd, "delrule"))
		return cmd_rule(argc, argv, FW_ACT_NONE);
	if (!strcmp(cmd, "default") || !strcmp(cmd, "log"))
		return cmd_config(argc, argv);
	if (!strcmp(cmd, "list"))
		return cmd_list(0);
	if (!strcmp(cmd, "gc"))
		return cmd_list(1);
	if (!strcmp(cmd, "stats"))
		return cmd_stats();
	usage();
	return 2;
}
