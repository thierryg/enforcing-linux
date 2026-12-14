/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * tests.h — functional tests for the eBPF firewall examples, included by
 * vmtest.c. Runs only inside the QEMU guest.
 *
 * Packet tests use BPF_PROG_TEST_RUN (net/bpf/test_run.c), which executes the
 * program on a synthetic packet without any network device, and compare the
 * program's return value with the expected verdict. The cgroup tests attach
 * to a throw-away cgroup v2 directory of the guest and perform real
 * connect()/sendto() calls.
 */
#ifndef VMTEST_TESTS_H
#define VMTEST_TESTS_H

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <time.h>
#include <linux/bpf.h>
#include "pkt.h"
#include "../common/fw_shared.h"
#include "../xdp-02-port-filter/xdp_port_filter.h"
#include "../tc-04-conntrack/tc_conntrack.h"
#include "../cgroup-06-connect-allowlist/connect_allowlist.h"
#include "../ctl-09-control-plane/fw_dynamic.h"

#define XDP_DROP_ 1
#define XDP_PASS_ 2
#define TC_OK_ 0
#define TC_SHOT_ 2

static const char *g_dir;

static struct bpf_object *open_load(const char *file)
{
	char path[1024];
	struct bpf_object *obj;

	snprintf(path, sizeof(path), "%s/%s", g_dir, file);
	obj = bpf_object__open_file(path, NULL);
	if (!obj) {
		result("SKIP", "%s: not found", file);
		return NULL;
	}
	if (bpf_object__load(obj)) {
		result("FAIL", "%s: load failed", file);
		bpf_object__close(obj);
		return NULL;
	}
	return obj;
}

static int map_fd(struct bpf_object *obj, const char *name)
{
	struct bpf_map *m = bpf_object__find_map_by_name(obj, name);

	return m ? bpf_map__fd(m) : -1;
}

static int map_put(struct bpf_object *obj, const char *name, const void *k,
		   const void *v)
{
	int fd = map_fd(obj, name);

	if (fd < 0 || bpf_map_update_elem(fd, k, v, BPF_ANY)) {
		result("FAIL", "map %s update: %s", name, strerror(errno));
		return -1;
	}
	return 0;
}

/* Optional context for test_run (used for BPF_PROG_TYPE_NETFILTER, whose
 * ctx_in is the leading part of struct nf_hook_state: u8 hook, u8 pf). */
static const void *g_ctx_in;
static __u32 g_ctx_size;

static int run_prog(struct bpf_object *obj, const char *prog,
		    const struct pkt_spec *s, __u32 *retval)
{
	unsigned char buf[PKT_MAX];
	size_t len = pkt_build(s, buf);
	struct bpf_program *p = bpf_object__find_program_by_name(obj, prog);
	LIBBPF_OPTS(bpf_test_run_opts, o, .data_in = buf,
		    .data_size_in = (__u32)len, .repeat = 1,
		    .ctx_in = g_ctx_in, .ctx_size_in = g_ctx_size);

	if (!p)
		return -ENOENT;
	if (bpf_prog_test_run_opts(bpf_program__fd(p), &o))
		return -errno;
	*retval = o.retval;
	return 0;
}

static void expect(struct bpf_object *obj, const char *prog, const char *what,
		   const struct pkt_spec *s, __u32 want)
{
	__u32 got = 0xdead;
	int err = run_prog(obj, prog, s, &got);

	if (err)
		result("FAIL", "%s: %s: test_run error %s", prog, what, strerror(-err));
	else if (got != want)
		result("FAIL", "%s: %s: retval %u, expected %u", prog, what, got, want);
	else
		result("PASS", "%s: %s -> %u", prog, what, got);
}

/* ------------------------------------------------------------ xdp-01 */
static void t_blocklist(void)
{
	struct bpf_object *o = open_load("xdp-01-blocklist__xdp_blocklist.bpf.o");
	struct lpm_v4_key k4 = { 8, 0 };
	struct lpm_v6_key k6 = { 32, {0} };
	__u64 zero = 0;
	struct pkt_spec s;

	if (!o)
		return;
	inet_pton(AF_INET, "10.0.0.0", &k4.addr);
	inet_pton(AF_INET6, "2001:db8::", k6.addr);
	if (map_put(o, "blocklist_v4", &k4, &zero) ||
	    map_put(o, "blocklist_v6", &k6, &zero))
		goto out;
	s = (struct pkt_spec){ .src = "10.1.2.3", .dst = "192.0.2.1", .proto = 6,
			       .sport = 1234, .dport = 80, .tcp_flags = TH_SYN };
	expect(o, "xdp_blocklist", "v4 src in 10/8 dropped", &s, XDP_DROP_);
	s.src = "192.0.2.9";
	expect(o, "xdp_blocklist", "v4 src outside list passed", &s, XDP_PASS_);
	s = (struct pkt_spec){ .v6 = 1, .src = "2001:db8::1", .dst = "2001:db9::1",
			       .proto = 6, .sport = 1, .dport = 80, .tcp_flags = TH_SYN };
	expect(o, "xdp_blocklist", "v6 src in 2001:db8::/32 dropped", &s, XDP_DROP_);
	s.src = "2001:db9::2";
	expect(o, "xdp_blocklist", "v6 src outside list passed", &s, XDP_PASS_);
	s = (struct pkt_spec){ .src = "192.0.2.9", .dst = "192.0.2.1", .proto = 6,
			       .sport = 1, .dport = 80, .ihl_override = 4 };
	expect(o, "xdp_blocklist", "IPv4 IHL<5 dropped as malformed", &s, XDP_DROP_);
out:
	bpf_object__close(o);
}

/* ------------------------------------------------------------ xdp-02 */
static void t_port_filter(void)
{
	struct bpf_object *o = open_load("xdp-02-port-filter__xdp_port_filter.bpf.o");
	__u32 port = 22;
	__u8 tcp = PORT_ALLOW_TCP, one = 1;
	__u16 dns = 53;
	struct pkt_spec s;

	if (!o)
		return;
	if (map_put(o, "port_policy", &port, &tcp) ||
	    map_put(o, "udp_reply_ports", &dns, &one))
		goto out;
	s = (struct pkt_spec){ .src = "198.51.100.7", .dst = "192.0.2.1", .proto = 6,
			       .sport = 40000, .dport = 22, .tcp_flags = TH_SYN };
	expect(o, "xdp_port_filter", "SYN to allowed tcp/22 passed", &s, XDP_PASS_);
	s.dport = 23;
	expect(o, "xdp_port_filter", "SYN to closed tcp/23 dropped", &s, XDP_DROP_);
	s.tcp_flags = TH_ACK;
	expect(o, "xdp_port_filter", "ACK to tcp/23 passed (stateless)", &s, XDP_PASS_);
	s = (struct pkt_spec){ .src = "198.51.100.7", .dst = "192.0.2.1", .proto = 17,
			       .sport = 40000, .dport = 53 };
	expect(o, "xdp_port_filter", "UDP to closed udp/53 dropped", &s, XDP_DROP_);
	s.sport = 53;
	s.dport = 40000;
	expect(o, "xdp_port_filter", "UDP reply from sport 53 passed", &s, XDP_PASS_);
	s = (struct pkt_spec){ .src = "198.51.100.7", .dst = "192.0.2.1", .proto = 6,
			       .frag_off = 100 };
	expect(o, "xdp_port_filter", "IPv4 later fragment dropped", &s, XDP_DROP_);
	s = (struct pkt_spec){ .v6 = 1, .src = "2001:db8::7", .dst = "2001:db8::1",
			       .proto = 6, .sport = 1, .dport = 22, .tcp_flags = TH_SYN };
	expect(o, "xdp_port_filter", "v6 SYN to tcp/22 passed", &s, XDP_PASS_);
	s.dport = 25;
	expect(o, "xdp_port_filter", "v6 SYN to tcp/25 dropped", &s, XDP_DROP_);
out:
	bpf_object__close(o);
}

/* ------------------------------------------------------------ xdp-03 */
static void t_ratelimit(void)
{
	struct bpf_object *o =
		open_load("xdp-03-ratelimit-synguard__xdp_ratelimit.bpf.o");
	struct pkt_spec s;
	__u32 rv;
	int i, passed = 0, first_drop = -1;

	if (!o)
		return;
	s = (struct pkt_spec){ .src = "203.0.113.50", .dst = "192.0.2.1", .proto = 6,
			       .sport = 1000, .dport = 80, .tcp_flags = TH_SYN };
	for (i = 1; i <= 25; i++) {
		if (run_prog(o, "xdp_ratelimit", &s, &rv))
			break;
		if (rv == XDP_PASS_)
			passed++;
		else if (first_drop < 0)
			first_drop = i;
	}
	if (passed == 20 && first_drop == 21)
		result("PASS", "xdp_ratelimit: 25 SYNs/1s from one source: 20 passed, "
		       "SYN #21 dropped (src_syn_pps=20)");
	else
		result("FAIL", "xdp_ratelimit: passed=%d first_drop=%d (want 20/21)",
		       passed, first_drop);
	s = (struct pkt_spec){ .src = "203.0.113.51", .dst = "192.0.2.1", .proto = 6,
			       .sport = 1, .dport = 80, .tcp_flags = 0 };
	expect(o, "xdp_ratelimit", "TCP NULL scan dropped", &s, XDP_DROP_);
	s.tcp_flags = TH_SYN | TH_FIN;
	expect(o, "xdp_ratelimit", "SYN+FIN dropped", &s, XDP_DROP_);
	s.tcp_flags = TH_ACK;
	expect(o, "xdp_ratelimit", "ACK from fresh source passed", &s, XDP_PASS_);
	bpf_object__close(o);
}

/* ------------------------------------------------------------ tc-04 */
static void t_conntrack(void)
{
	struct bpf_object *o = open_load("tc-04-conntrack__tc_conntrack.bpf.o");
	struct pkt_spec s;
	__u32 port = 22;
	__u8 tcp = CT_PORT_TCP;

	if (!o)
		return;
	s = (struct pkt_spec){ .src = "203.0.113.5", .dst = "192.0.2.10", .proto = 6,
			       .sport = 5555, .dport = 22, .tcp_flags = TH_SYN };
	expect(o, "ct_ingress", "unsolicited SYN to tcp/22 (no service) dropped",
	       &s, TC_SHOT_);
	if (map_put(o, "service_ports", &port, &tcp))
		goto out;
	expect(o, "ct_ingress", "SYN to tcp/22 after opening service passed", &s, TC_OK_);

	s = (struct pkt_spec){ .src = "192.0.2.10", .dst = "198.51.100.1", .proto = 6,
			       .sport = 40000, .dport = 443, .tcp_flags = TH_SYN };
	expect(o, "ct_egress", "outbound SYN tracked", &s, TC_OK_);
	s = (struct pkt_spec){ .src = "198.51.100.1", .dst = "192.0.2.10", .proto = 6,
			       .sport = 443, .dport = 40000,
			       .tcp_flags = TH_SYN | TH_ACK };
	expect(o, "ct_ingress", "SYN-ACK reply matched conntrack entry", &s, TC_OK_);
	s.sport = 444;
	expect(o, "ct_ingress", "same peer, wrong source port dropped", &s, TC_SHOT_);

	s = (struct pkt_spec){ .src = "192.0.2.10", .dst = "198.51.100.1", .proto = 17,
			       .sport = 50000, .dport = 53 };
	expect(o, "ct_egress", "outbound DNS query tracked", &s, TC_OK_);
	s = (struct pkt_spec){ .src = "198.51.100.1", .dst = "192.0.2.10", .proto = 17,
			       .sport = 53, .dport = 50000 };
	expect(o, "ct_ingress", "DNS reply matched", &s, TC_OK_);
	s.dport = 50001;
	expect(o, "ct_ingress", "UDP to untracked port dropped", &s, TC_SHOT_);

	s = (struct pkt_spec){ .src = "192.0.2.10", .dst = "198.51.100.1", .proto = 1,
			       .icmp_type = 8, .dport = 0x1234 };
	expect(o, "ct_egress", "ICMP echo request tracked", &s, TC_OK_);
	s = (struct pkt_spec){ .src = "198.51.100.1", .dst = "192.0.2.10", .proto = 1,
			       .icmp_type = 0, .dport = 0x1234 };
	expect(o, "ct_ingress", "ICMP echo reply matched", &s, TC_OK_);
	s.dport = 0x9999;
	expect(o, "ct_ingress", "unsolicited echo reply dropped", &s, TC_SHOT_);
	s.icmp_type = 3;
	expect(o, "ct_ingress", "ICMP dest-unreachable allowed (PMTUD)", &s, TC_OK_);
	s = (struct pkt_spec){ .v6 = 1, .src = "fe80::1", .dst = "fe80::2", .proto = 58,
			       .icmp_type = 135, .ttl = 255 };
	expect(o, "ct_ingress", "ICMPv6 neighbor solicitation allowed", &s, TC_OK_);
out:
	bpf_object__close(o);
}

/* ------------------------------------------------------- cgroup helpers */
#define CG_ROOT "/sys/fs/cgroup"
#define CG_TEST CG_ROOT "/vmtest"

static int cg_enter(void)
{
	char pid[32];
	int fd, n;

	if (mkdir(CG_TEST, 0755) && errno != EEXIST)
		return -1;
	fd = open(CG_TEST "/cgroup.procs", O_WRONLY);
	if (fd < 0)
		return -1;
	n = snprintf(pid, sizeof(pid), "%d", getpid());
	if (write(fd, pid, (size_t)n) != n) {
		close(fd);
		return -1;
	}
	close(fd);
	return open(CG_TEST, O_RDONLY | O_DIRECTORY);
}

static void cg_leave(int cgfd)
{
	char pid[32];
	int fd = open(CG_ROOT "/cgroup.procs", O_WRONLY), n;

	if (fd >= 0) {
		n = snprintf(pid, sizeof(pid), "%d", getpid());
		if (write(fd, pid, (size_t)n) != n)
			perror("cg_leave");
		close(fd);
	}
	if (cgfd >= 0)
		close(cgfd);
	rmdir(CG_TEST);
}

/* Returns 0 if the UDP datagram was accepted by the stack, else errno. */
static int udp_send(int family, const char *addr, int port)
{
	struct sockaddr_storage ss;
	socklen_t sl;
	int fd = socket(family, SOCK_DGRAM, 0), err = 0;

	memset(&ss, 0, sizeof(ss));
	if (family == AF_INET) {
		struct sockaddr_in *a = (struct sockaddr_in *)&ss;

		a->sin_family = AF_INET;
		a->sin_port = htons((uint16_t)port);
		inet_pton(AF_INET, addr, &a->sin_addr);
		sl = sizeof(*a);
	} else {
		struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;

		a->sin6_family = AF_INET6;
		a->sin6_port = htons((uint16_t)port);
		inet_pton(AF_INET6, addr, &a->sin6_addr);
		sl = sizeof(*a);
	}
	if (fd < 0)
		return errno;
	if (sendto(fd, "x", 1, 0, (struct sockaddr *)&ss, sl) < 0)
		err = errno;
	close(fd);
	return err;
}

static int tcp_listen(int port)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
	int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1;

	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof(a)) || listen(fd, 4)) {
		if (fd >= 0)
			close(fd);
		return -1;
	}
	return fd;
}

static int tcp_connect(int port)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
	int fd = socket(AF_INET, SOCK_STREAM, 0), err = 0;

	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (fd < 0)
		return errno;
	if (connect(fd, (struct sockaddr *)&a, sizeof(a)))
		err = errno;
	close(fd);
	return err;
}

static void expect_errno(const char *what, int got, int want)
{
	if (got == want)
		result("PASS", "%s -> %s", what, want ? strerror(want) : "ok");
	else
		result("FAIL", "%s -> %s, expected %s", what,
		       got ? strerror(got) : "ok", want ? strerror(want) : "ok");
}

/* ------------------------------------------------------------ cgroup-05 */
static void t_cgroup_egress(void)
{
	struct bpf_object *o = open_load("cgroup-05-skb-egress__cgroup_egress.bpf.o");
	struct lpm_v4_key k = { 24, 0 };
	struct bpf_link *l = NULL;
	struct pkt_spec s;
	__u8 one = 1;
	int cg;

	if (!o)
		return;
	inet_pton(AF_INET, "192.0.2.0", &k.addr);
	if (map_put(o, "allow_v4", &k, &one))
		goto out;
	/* test_run: cgroup_skb data starts at the network header. */
	s = (struct pkt_spec){ .src = "10.0.0.1", .dst = "192.0.2.5", .proto = 17,
			       .sport = 1, .dport = 53 };
	expect(o, "cg_egress", "test_run: dst in 192.0.2.0/24 allowed", &s, 1);
	s.dst = "198.51.100.1";
	expect(o, "cg_egress", "test_run: dst outside allowlist denied", &s, 0);
	s.dst = "127.0.0.1";
	expect(o, "cg_egress", "test_run: loopback allowed", &s, 1);

	/* Real attach: addresses 192.0.2.1 and 198.51.100.1 live on lo (init). */
	cg = cg_enter();
	if (cg < 0) {
		result("SKIP", "cg_egress: cannot create cgroup: %s", strerror(errno));
		goto out;
	}
	l = bpf_program__attach_cgroup(bpf_object__find_program_by_name(o, "cg_egress"),
				       cg);
	if (!l) {
		result("FAIL", "cg_egress: attach: %s", strerror(errno));
	} else {
		expect_errno("cg_egress: sendto 192.0.2.1 (allowed)",
			     udp_send(AF_INET, "192.0.2.1", 9), 0);
		expect_errno("cg_egress: sendto 198.51.100.1 (denied)",
			     udp_send(AF_INET, "198.51.100.1", 9), EPERM);
		bpf_link__destroy(l);
	}
	cg_leave(cg);
	expect_errno("cg_egress: after detach, sendto 198.51.100.1",
		     udp_send(AF_INET, "198.51.100.1", 9), 0);
out:
	bpf_object__close(o);
}

/* ------------------------------------------------------------ cgroup-06 */
static void t_connect_allowlist(void)
{
	struct bpf_object *o =
		open_load("cgroup-06-connect-allowlist__connect_allowlist.bpf.o");
	static const char *const progs[] = {
		"allow_connect4", "allow_connect6", "allow_sendmsg4", "allow_sendmsg6",
	};
	struct bpf_link *l[4] = { NULL };
	struct dest_key k;
	__u8 one = 1;
	int cg, i, s1 = -1, s2 = -1;

	if (!o)
		return;
	memset(&k, 0, sizeof(k));
	k.family = 4;
	k.proto = IPPROTO_TCP;
	k.port = htons(8080);
	inet_pton(AF_INET, "127.0.0.1", &k.addr[0]);
	if (map_put(o, "allowlist", &k, &one))
		goto out;
	k.proto = IPPROTO_UDP;
	k.port = htons(53);
	if (map_put(o, "allowlist", &k, &one))
		goto out;

	s1 = tcp_listen(8080);
	s2 = tcp_listen(9090);
	cg = cg_enter();
	if (cg < 0 || s1 < 0 || s2 < 0) {
		result("SKIP", "connect_allowlist: setup failed: %s", strerror(errno));
		cg_leave(cg);
		goto out;
	}
	for (i = 0; i < 4; i++) {
		l[i] = bpf_program__attach_cgroup(
			bpf_object__find_program_by_name(o, progs[i]), cg);
		if (!l[i])
			result("FAIL", "connect_allowlist: attach %s: %s", progs[i],
			       strerror(errno));
	}
	expect_errno("connect4 127.0.0.1:8080 (allowed)", tcp_connect(8080), 0);
	expect_errno("connect4 127.0.0.1:9090 (not allowed)", tcp_connect(9090), EPERM);
	expect_errno("sendmsg4 udp 127.0.0.1:53 (allowed)",
		     udp_send(AF_INET, "127.0.0.1", 53), 0);
	expect_errno("sendmsg4 udp 127.0.0.1:5353 (not allowed)",
		     udp_send(AF_INET, "127.0.0.1", 5353), EPERM);
	expect_errno("sendmsg6 udp [::1]:53 (not allowed)",
		     udp_send(AF_INET6, "::1", 53), EPERM);
	for (i = 0; i < 4; i++)
		bpf_link__destroy(l[i]);
	cg_leave(cg);
out:
	if (s1 >= 0)
		close(s1);
	if (s2 >= 0)
		close(s2);
	bpf_object__close(o);
}

/* ------------------------------------------------------------ sock-07 */
static void t_socket_filter(void)
{
	struct bpf_object *o = open_load("sock-07-socket-filter__syn_filter.bpf.o");
	struct pkt_spec s;

	if (!o)
		return;
	s = (struct pkt_spec){ .src = "198.51.100.7", .dst = "192.0.2.1", .proto = 6,
			       .sport = 40000, .dport = 22, .tcp_flags = TH_SYN };
	expect(o, "syn_only", "IPv4 SYN kept, truncated to 128 bytes", &s, 128);
	s.tcp_flags = TH_SYN | TH_ACK;
	expect(o, "syn_only", "SYN-ACK discarded", &s, 0);
	s.proto = 17;
	expect(o, "syn_only", "UDP discarded", &s, 0);
	s = (struct pkt_spec){ .v6 = 1, .src = "2001:db8::7", .dst = "2001:db8::1",
			       .proto = 6, .sport = 1, .dport = 22, .tcp_flags = TH_SYN };
	expect(o, "syn_only", "IPv6 SYN kept", &s, 128);
	bpf_object__close(o);
}

/* ------------------------------------------------------------ xdp-08 */
static void t_validate(void)
{
	struct bpf_object *o = open_load("xdp-08-proto-validate__xdp_validate.bpf.o");
	struct pkt_spec ok4 = { .src = "198.51.100.7", .dst = "192.0.2.1", .proto = 6,
				.sport = 40000, .dport = 443, .tcp_flags = TH_SYN };
	struct pkt_spec ok6 = { .v6 = 1, .src = "2001:db8::7", .dst = "2001:db8::1",
				.proto = 6, .sport = 40000, .dport = 443,
				.tcp_flags = TH_SYN };
	struct pkt_spec s;

	if (!o)
		return;
	expect(o, "xdp_validate", "valid IPv4 SYN passed", &ok4, XDP_PASS_);
	expect(o, "xdp_validate", "valid IPv6 SYN passed", &ok6, XDP_PASS_);
	s = ok4; s.dst = s.src;
	expect(o, "xdp_validate", "LAND (src == dst) dropped", &s, XDP_DROP_);
	s = ok4; s.src = "127.0.0.1";
	expect(o, "xdp_validate", "martian src 127.0.0.1 dropped", &s, XDP_DROP_);
	s = ok4; s.tcp_flags = TH_SYN | TH_FIN;
	expect(o, "xdp_validate", "SYN+FIN dropped", &s, XDP_DROP_);
	s = ok4; s.tcp_flags = TH_FIN | TH_PSH | TH_URG;
	expect(o, "xdp_validate", "XMAS scan dropped", &s, XDP_DROP_);
	s = ok4; s.ihl_override = 4;
	expect(o, "xdp_validate", "IHL 4 dropped", &s, XDP_DROP_);
	s = ok4; s.totlen_delta = 200;
	expect(o, "xdp_validate", "tot_len beyond frame dropped", &s, XDP_DROP_);
	s = ok4; s.ttl = -1;
	expect(o, "xdp_validate", "TTL 0 dropped", &s, XDP_DROP_);
	s = ok4; s.dport = 0;
	expect(o, "xdp_validate", "TCP dport 0 dropped", &s, XDP_DROP_);
	s = ok4; s.frag_off = 1;
	expect(o, "xdp_validate", "RFC 1858 fragment offset 1 dropped", &s, XDP_DROP_);
	s = ok4; s.proto = 17; s.udplen_delta = 50;
	expect(o, "xdp_validate", "UDP length beyond datagram dropped", &s, XDP_DROP_);
	s = ok6; s.rh0 = 1;
	expect(o, "xdp_validate", "IPv6 routing header type 0 dropped", &s, XDP_DROP_);
	s = ok6; s.src = "ff02::1";
	expect(o, "xdp_validate", "IPv6 multicast source dropped", &s, XDP_DROP_);
	s = ok6; s.totlen_delta = 300;
	expect(o, "xdp_validate", "IPv6 payload_len beyond frame dropped", &s, XDP_DROP_);
	bpf_object__close(o);
}

/* ------------------------------------------------------------ ctl-09 */
static int ev_count;
static int ctl_rb_cb(void *c, void *d, size_t l) { (void)c; (void)d; (void)l; ev_count++; return 0; }
static void ctl_pb_cb(void *c, int cpu, void *d, __u32 l)
{ (void)c; (void)cpu; (void)d; (void)l; ev_count++; }

static void t_dynamic(const char *file, int perf)
{
	struct bpf_object *o = open_load(file);
	struct fw_config cfg = { .default_action = FW_ACT_DROP, .log_drops = 1 };
	struct fw_port_key pk = { .proto = IPPROTO_TCP, .port = 22 };
	struct fw_port_rule pr = { .action = FW_ACT_ALLOW };
	struct fw_block perm = { 0, 0 }, expired = { 1, 0 };
	struct lpm_v4_key b1 = { 24, 0 }, b2 = { 24, 0 };
	struct ring_buffer *rb = NULL;
	struct perf_buffer *pb = NULL;
	struct pkt_spec s;
	__u32 zero = 0;
	int fd;

	if (!o)
		return;
	inet_pton(AF_INET, "203.0.113.0", &b1.addr);
	inet_pton(AF_INET, "192.0.2.0", &b2.addr);
	if (map_put(o, "fw_cfg", &zero, &cfg) || map_put(o, "port_rules", &pk, &pr) ||
	    map_put(o, "block_v4", &b1, &perm) || map_put(o, "block_v4", &b2, &expired))
		goto out;
	fd = map_fd(o, "events");
	ev_count = 0;
	if (perf)
		pb = perf_buffer__new(fd, 8, ctl_pb_cb, NULL, NULL, NULL);
	else
		rb = ring_buffer__new(fd, ctl_rb_cb, NULL, NULL);
	if (!pb && !rb) {
		result("FAIL", "%s: event buffer: %s", file, strerror(errno));
		goto out;
	}
	s = (struct pkt_spec){ .src = "198.51.100.7", .dst = "192.0.2.1", .proto = 6,
			       .sport = 40000, .dport = 22, .tcp_flags = TH_SYN };
	expect(o, "fw_dynamic", "SYN to tcp/22 (allow rule) passed", &s, XDP_PASS_);
	s.dport = 80;
	expect(o, "fw_dynamic", "SYN to tcp/80 (default drop) dropped", &s, XDP_DROP_);
	s.tcp_flags = TH_ACK;
	expect(o, "fw_dynamic", "ACK to tcp/80 passed (not NEW)", &s, XDP_PASS_);
	s.tcp_flags = TH_SYN; s.dport = 22; s.src = "203.0.113.9";
	expect(o, "fw_dynamic", "SYN from banned 203.0.113.0/24 dropped", &s, XDP_DROP_);
	s.src = "192.0.2.77";
	expect(o, "fw_dynamic", "SYN from EXPIRED ban 192.0.2.0/24 passed", &s, XDP_PASS_);
	/* Runtime policy change without reload: default -> allow. */
	cfg.default_action = FW_ACT_ALLOW;
	map_put(o, "fw_cfg", &zero, &cfg);
	s.src = "198.51.100.7"; s.dport = 80;
	expect(o, "fw_dynamic", "after `default allow`, SYN to tcp/80 passed", &s,
	       XDP_PASS_);
	if (perf)
		perf_buffer__poll(pb, 200);
	else
		ring_buffer__poll(rb, 200);
	if (ev_count == 2)
		result("PASS", "%s: %s delivered %d drop events", file,
		       perf ? "perf buffer" : "ring buffer", ev_count);
	else
		result("FAIL", "%s: %s delivered %d drop events (expected 2)", file,
		       perf ? "perf buffer" : "ring buffer", ev_count);
out:
	ring_buffer__free(rb);
	perf_buffer__free(pb);
	bpf_object__close(o);
}

/* ------------------------------------------------------------ nf-10 */
static void t_netfilter(void)
{
	struct bpf_object *o = open_load("nf-10-netfilter-bpf__nf_filter.bpf.o");
	/* hook = NF_INET_LOCAL_IN (1), pf = NFPROTO_IPV4 (2). With the default
	 * NF_INET_LOCAL_OUT, bpf_prog_test_run_nf() expects a bare IP packet;
	 * for other hooks it strips the Ethernet header (net/bpf/test_run.c). */
	static const unsigned char nf_state[2] = { 1, 2 };
	struct pkt_spec s;

	if (!o)
		return;
	g_ctx_in = nf_state;
	g_ctx_size = sizeof(nf_state);
	s = (struct pkt_spec){ .src = "198.51.100.7", .dst = "192.0.2.1", .proto = 6,
			       .sport = 40000, .dport = 23, .tcp_flags = TH_SYN };
	expect(o, "nf_block_port", "TCP to blocked port 23 -> NF_DROP", &s, 0);
	{
		int fd = map_fd(o, "nfstats"), ncpu = libbpf_num_possible_cpus(), c;
		__u64 vals[256];
		__u32 k;

		for (k = 0; fd >= 0 && k < 6 && ncpu > 0 && ncpu <= 256; k++) {
			__u64 sum = 0;

			if (bpf_map_lookup_elem(fd, &k, vals))
				continue;
			for (c = 0; c < ncpu; c++)
				sum += vals[c];
			printf("INFO nf_block_port path[%u]=%llu\n", k,
			       (unsigned long long)sum);
		}
	}
	s.dport = 22;
	expect(o, "nf_block_port", "TCP to port 22 -> NF_ACCEPT", &s, 1);
	s.proto = 17;
	expect(o, "nf_block_port", "UDP -> NF_ACCEPT", &s, 1);
	g_ctx_in = NULL;
	g_ctx_size = 0;
	bpf_object__close(o);
}

static void run_tests(const char *dir)
{
	g_dir = dir;
	t_blocklist();
	t_port_filter();
	t_ratelimit();
	t_conntrack();
	t_cgroup_egress();
	t_connect_allowlist();
	t_socket_filter();
	t_validate();
	t_dynamic("ctl-09-control-plane__fw_dynamic.bpf.o", 0);
	t_dynamic("ctl-09-control-plane__fw_dynamic_perf.bpf.o", 1);
	t_netfilter();
}

#endif
