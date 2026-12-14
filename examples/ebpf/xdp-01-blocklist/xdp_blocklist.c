// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * xdp_blocklist.c — loader and minimal control plane for xdp_blocklist.bpf.c.
 *
 *   xdp_blocklist -i IFACE [-m native|skb] [-P PINDIR] [-q] [-b CIDR]...
 *
 * Loads the program through the generated skeleton, inserts the -b CIDRs,
 * pins the maps under PINDIR (default /sys/fs/bpf/xdp_blocklist) so that an
 * external control plane (examples/python/bpf-01-pinned-map-ctl) can update
 * them, attaches to IFACE and prints ring-buffer events until SIGINT/SIGTERM,
 * then detaches and unpins.
 *
 * [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN to load and attach XDP; CAP_SYS_ADMIN
 * is not needed on kernels >= 5.8.]  [LAB ONLY]
 */
#include <getopt.h>
#include <sys/stat.h>
#include <unistd.h>
#include <linux/if_link.h>
#include <bpf/bpf.h>
#include "fw_user.h"
#include "xdp_blocklist.h"
#include "xdp_blocklist.skel.h"

#define DEFAULT_PIN "/sys/fs/bpf/xdp_blocklist"

static int handle_event(void *ctx, void *data, size_t len)
{
	const struct fw_event *e = data;
	char addr[INET6_ADDRSTRLEN];

	(void)ctx;
	if (len < sizeof(*e))
		return 0;
	fw_format_addr(addr, sizeof(addr), e->l3_proto, e->saddr);
	printf("drop ifindex=%u reason=%u src=%s\n", e->ifindex, e->reason, addr);
	return 0;
}

static int add_cidr(struct xdp_blocklist_bpf *skel, const char *cidr)
{
	struct lpm_v4_key k4;
	struct lpm_v6_key k6;
	__u64 zero = 0;
	int fam, err;

	memset(&k4, 0, sizeof(k4));
	memset(&k6, 0, sizeof(k6));
	fam = fw_parse_cidr(cidr, &k4, &k6);
	if (fam == 4)
		err = bpf_map__update_elem(skel->maps.blocklist_v4, &k4,
					   sizeof(k4), &zero, sizeof(zero), BPF_ANY);
	else if (fam == 6)
		err = bpf_map__update_elem(skel->maps.blocklist_v6, &k6,
					   sizeof(k6), &zero, sizeof(zero), BPF_ANY);
	else {
		fprintf(stderr, "invalid CIDR '%s'\n", cidr);
		return -1;
	}
	if (err) {
		fprintf(stderr, "insert %s: %s\n", cidr, strerror(-err));
		return -1;
	}
	return 0;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"usage: %s -i IFACE [-m native|skb] [-P PINDIR] [-q] [-b CIDR]...\n",
		prog);
}

int main(int argc, char **argv)
{
	const char *ifname = NULL, *pindir = DEFAULT_PIN;
	struct xdp_blocklist_bpf *skel = NULL;
	struct ring_buffer *rb = NULL;
	__u32 xdp_flags = XDP_FLAGS_UPDATE_IF_NOEXIST | XDP_FLAGS_DRV_MODE;
	char *cidrs[64];
	int ncidr = 0, ifindex, opt, err = 1, attached = 0, pinned = 0, quiet = 0;
	int i;

	while ((opt = getopt(argc, argv, "i:m:P:b:qh")) != -1) {
		switch (opt) {
		case 'i': ifname = optarg; break;
		case 'm':
			xdp_flags = XDP_FLAGS_UPDATE_IF_NOEXIST;
			if (!strcmp(optarg, "skb"))
				xdp_flags |= XDP_FLAGS_SKB_MODE;
			else if (!strcmp(optarg, "native"))
				xdp_flags |= XDP_FLAGS_DRV_MODE;
			else { usage(argv[0]); return 1; }
			break;
		case 'P': pindir = optarg; break;
		case 'q': quiet = 1; break;
		case 'b':
			if (ncidr >= (int)(sizeof(cidrs) / sizeof(cidrs[0]))) {
				fprintf(stderr, "too many -b options\n");
				return 1;
			}
			cidrs[ncidr++] = optarg;
			break;
		default: usage(argv[0]); return 1;
		}
	}
	if (!ifname) { usage(argv[0]); return 1; }
	ifindex = fw_ifindex(ifname);
	if (ifindex < 0)
		return 1;

	libbpf_set_print(fw_libbpf_print);
	if (fw_install_signals())
		return 1;

	skel = xdp_blocklist_bpf__open();
	if (!skel) {
		fprintf(stderr, "open skeleton: %s\n", strerror(errno));
		return 1;
	}
	skel->rodata->emit_events = quiet ? 0 : 1;

	err = xdp_blocklist_bpf__load(skel);
	if (err) {
		fprintf(stderr, "load (verifier log above): %s\n", strerror(-err));
		goto out;
	}
	for (i = 0; i < ncidr; i++)
		if (add_cidr(skel, cidrs[i]))
			goto out;

	if (mkdir(pindir, 0700) && errno != EEXIST) {
		fprintf(stderr, "mkdir %s: %s\n", pindir, strerror(errno));
		goto out;
	}
	err = bpf_object__pin_maps(skel->obj, pindir);
	if (err) {
		fprintf(stderr, "pin maps in %s: %s\n", pindir, strerror(-err));
		goto out;
	}
	pinned = 1;

	err = bpf_xdp_attach(ifindex, bpf_program__fd(skel->progs.xdp_blocklist),
			     xdp_flags, NULL);
	if (err) {
		fprintf(stderr, "attach XDP to %s: %s\n", ifname, strerror(-err));
		goto out;
	}
	attached = 1;
	fprintf(stderr, "attached to %s (ifindex %d), maps pinned in %s\n",
		ifname, ifindex, pindir);

	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
	if (!rb) {
		err = -errno;
		fprintf(stderr, "ring_buffer__new: %s\n", strerror(errno));
		goto out;
	}
	while (!fw_exiting) {
		/* BPF_RB_NO_WAKEUP on the kernel side: poll with a timeout. */
		int n = ring_buffer__poll(rb, 200);

		if (n < 0 && n != -EINTR) {
			fprintf(stderr, "ring_buffer__poll: %s\n", strerror(-n));
			break;
		}
		fflush(stdout);
	}
	err = 0;
out:
	ring_buffer__free(rb);
	if (attached && bpf_xdp_detach(ifindex, xdp_flags, NULL))
		fprintf(stderr, "warning: XDP detach failed on %s\n", ifname);
	if (pinned) {
		bpf_object__unpin_maps(skel->obj, pindir);
		rmdir(pindir);
	}
	xdp_blocklist_bpf__destroy(skel);
	return err ? 1 : 0;
}
