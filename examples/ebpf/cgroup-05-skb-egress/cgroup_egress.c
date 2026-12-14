// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * cgroup_egress.c — attach cgroup_egress.bpf.c to a cgroup v2 directory.
 *
 *   cgroup_egress -c /sys/fs/cgroup/system.slice/foo.service -a CIDR [-a CIDR]... [-n]
 *     -a  allowed destination (IPv4 or IPv6 CIDR); repeatable
 *     -n  do NOT implicitly allow loopback
 *
 * The program is attached with a bpf_link (BPF_LINK_CREATE, kernel 5.7), so it
 * is detached automatically when this process exits, and it cannot be
 * replaced by another loader without the link (unlike BPF_F_ALLOW_OVERRIDE
 * prog-attach). Denied destinations are printed from the ring buffer.
 *
 * [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN, plus write access to the cgroup
 * directory] [LAB ONLY]
 */
#include <fcntl.h>
#include <getopt.h>
#include <unistd.h>
#include "fw_user.h"
#include "cgroup_egress.h"
#include "cgroup_egress.skel.h"

static int on_denial(void *ctx, void *data, size_t len)
{
	const struct fw_event *e = data;
	char addr[INET6_ADDRSTRLEN];

	(void)ctx;
	if (len < sizeof(*e))
		return 0;
	fw_format_addr(addr, sizeof(addr), e->l3_proto, e->daddr);
	printf("deny dst=%s proto=%u\n", addr, e->l4_proto);
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv)
{
	const char *cgpath = NULL;
	struct cgroup_egress_bpf *skel;
	struct bpf_link *link = NULL;
	struct ring_buffer *rb = NULL;
	char *allow[128];
	int nallow = 0, opt, cgfd = -1, err = 1, i, no_lo = 0;

	while ((opt = getopt(argc, argv, "c:a:nh")) != -1) {
		switch (opt) {
		case 'c': cgpath = optarg; break;
		case 'a':
			if (nallow >= 128) {
				fprintf(stderr, "too many -a\n");
				return 1;
			}
			allow[nallow++] = optarg;
			break;
		case 'n': no_lo = 1; break;
		default:
			fprintf(stderr, "usage: %s -c CGROUP_DIR -a CIDR [-a CIDR]... [-n]\n",
				argv[0]);
			return 1;
		}
	}
	if (!cgpath) {
		fprintf(stderr, "-c CGROUP_DIR is required\n");
		return 1;
	}
	if (fw_install_signals())
		return 1;
	libbpf_set_print(fw_libbpf_print);

	cgfd = open(cgpath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (cgfd < 0) {
		fprintf(stderr, "open %s: %s\n", cgpath, strerror(errno));
		return 1;
	}
	skel = cgroup_egress_bpf__open();
	if (!skel) {
		fprintf(stderr, "open skeleton: %s\n", strerror(errno));
		close(cgfd);
		return 1;
	}
	skel->rodata->allow_loopback = no_lo ? 0 : 1;
	if (cgroup_egress_bpf__load(skel)) {
		fprintf(stderr, "load failed (verifier log above)\n");
		goto out;
	}
	for (i = 0; i < nallow; i++) {
		struct lpm_v4_key k4 = {0};
		struct lpm_v6_key k6 = {0};
		__u8 one = 1;
		int fam = fw_parse_cidr(allow[i], &k4, &k6), r;

		if (fam == 4)
			r = bpf_map__update_elem(skel->maps.allow_v4, &k4, sizeof(k4),
						 &one, sizeof(one), BPF_ANY);
		else if (fam == 6)
			r = bpf_map__update_elem(skel->maps.allow_v6, &k6, sizeof(k6),
						 &one, sizeof(one), BPF_ANY);
		else
			r = -EINVAL;
		if (r) {
			fprintf(stderr, "allow %s: %s\n", allow[i], strerror(-r));
			goto out;
		}
	}
	link = bpf_program__attach_cgroup(skel->progs.cg_egress, cgfd);
	if (!link) {
		fprintf(stderr, "attach to %s: %s\n", cgpath, strerror(errno));
		goto out;
	}
	rb = ring_buffer__new(bpf_map__fd(skel->maps.denials), on_denial, NULL, NULL);
	if (!rb) {
		fprintf(stderr, "ring_buffer__new: %s\n", strerror(errno));
		goto out;
	}
	fprintf(stderr, "egress policy attached to %s\n", cgpath);
	while (!fw_exiting) {
		int n = ring_buffer__poll(rb, 500);

		if (n < 0 && n != -EINTR)
			break;
	}
	err = 0;
out:
	ring_buffer__free(rb);
	bpf_link__destroy(link);
	cgroup_egress_bpf__destroy(skel);
	close(cgfd);
	return err;
}
