// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * connect_allowlist.c — attach connect_allowlist.bpf.c to a cgroup v2 dir.
 *
 *   connect_allowlist -c CGROUP_DIR -a [tcp:|udp:]ADDR[:PORT] ...
 *     IPv6 addresses go in brackets: -a tcp:[2001:db8::1]:443
 *     PORT omitted or 0 = any port; proto omitted = any proto.
 *
 * [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]
 */
#include <fcntl.h>
#include <getopt.h>
#include <netinet/in.h>
#include <unistd.h>
#include "fw_user.h"
#include "connect_allowlist.h"
#include "connect_allowlist.skel.h"

/* Parse "[tcp:|udp:]ADDR[:PORT]" (IPv6 as "[addr]:port"). */
static int parse_dest(const char *in, struct dest_key *k)
{
	char buf[128], *s = buf, *addr, *port = NULL, *end;
	long p = 0;

	if (strlen(in) >= sizeof(buf))
		return -1;
	strcpy(buf, in);
	memset(k, 0, sizeof(*k));
	if (!strncmp(s, "tcp:", 4)) { k->proto = IPPROTO_TCP; s += 4; }
	else if (!strncmp(s, "udp:", 4)) { k->proto = IPPROTO_UDP; s += 4; }
	if (*s == '[') {
		addr = s + 1;
		end = strchr(addr, ']');
		if (!end)
			return -1;
		*end = '\0';
		if (end[1] == ':')
			port = end + 2;
		else if (end[1])
			return -1;
	} else {
		addr = s;
		port = strchr(s, ':');
		if (port)
			*port++ = '\0';
	}
	if (port) {
		errno = 0;
		p = strtol(port, &end, 10);
		if (errno || *end || p < 0 || p > 65535)
			return -1;
	}
	k->port = htons((__u16)p);
	if (inet_pton(AF_INET, addr, &k->addr[0]) == 1) {
		k->family = 4;
		return 0;
	}
	if (inet_pton(AF_INET6, addr, k->addr) == 1) {
		k->family = 6;
		return 0;
	}
	return -1;
}

static int on_deny(void *ctx, void *data, size_t len)
{
	const struct deny_event *e = data;
	char a[INET6_ADDRSTRLEN];

	(void)ctx;
	if (len < sizeof(*e))
		return 0;
	inet_ntop(e->family == 4 ? AF_INET : AF_INET6, e->addr, a, sizeof(a));
	printf("deny %s pid=%u comm=%.16s proto=%u dst=%s port=%u\n",
	       e->hook ? "sendmsg" : "connect", e->pid, e->comm, e->proto, a,
	       ntohs(e->port));
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv)
{
	struct connect_allowlist_bpf *skel;
	struct bpf_link *links[4] = { NULL };
	struct ring_buffer *rb = NULL;
	const char *cgpath = NULL;
	char *dests[128];
	int ndest = 0, opt, cgfd, i, err = 1;

	while ((opt = getopt(argc, argv, "c:a:h")) != -1) {
		switch (opt) {
		case 'c': cgpath = optarg; break;
		case 'a':
			if (ndest >= 128)
				return 1;
			dests[ndest++] = optarg;
			break;
		default:
			fprintf(stderr, "usage: %s -c CGROUP_DIR -a [tcp:|udp:]ADDR[:PORT]...\n",
				argv[0]);
			return 1;
		}
	}
	if (!cgpath || fw_install_signals()) {
		fprintf(stderr, "-c CGROUP_DIR is required\n");
		return 1;
	}
	libbpf_set_print(fw_libbpf_print);
	cgfd = open(cgpath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (cgfd < 0) {
		fprintf(stderr, "open %s: %s\n", cgpath, strerror(errno));
		return 1;
	}
	skel = connect_allowlist_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "open/load failed (verifier log above)\n");
		close(cgfd);
		return 1;
	}
	for (i = 0; i < ndest; i++) {
		struct dest_key k;
		__u8 one = 1;

		if (parse_dest(dests[i], &k)) {
			fprintf(stderr, "invalid destination '%s'\n", dests[i]);
			goto out;
		}
		if (bpf_map__update_elem(skel->maps.allowlist, &k, sizeof(k), &one,
					 sizeof(one), BPF_ANY)) {
			fprintf(stderr, "insert %s: %s\n", dests[i], strerror(errno));
			goto out;
		}
	}
	links[0] = bpf_program__attach_cgroup(skel->progs.allow_connect4, cgfd);
	links[1] = bpf_program__attach_cgroup(skel->progs.allow_connect6, cgfd);
	links[2] = bpf_program__attach_cgroup(skel->progs.allow_sendmsg4, cgfd);
	links[3] = bpf_program__attach_cgroup(skel->progs.allow_sendmsg6, cgfd);
	for (i = 0; i < 4; i++)
		if (!links[i]) {
			fprintf(stderr, "attach hook %d: %s\n", i, strerror(errno));
			goto out;
		}
	rb = ring_buffer__new(bpf_map__fd(skel->maps.deny_events), on_deny, NULL, NULL);
	if (!rb)
		goto out;
	fprintf(stderr, "connect/sendmsg allowlist attached to %s\n", cgpath);
	while (!fw_exiting) {
		int n = ring_buffer__poll(rb, 500);

		if (n < 0 && n != -EINTR)
			break;
	}
	err = 0;
out:
	ring_buffer__free(rb);
	for (i = 0; i < 4; i++)
		bpf_link__destroy(links[i]);
	connect_allowlist_bpf__destroy(skel);
	close(cgfd);
	return err;
}
