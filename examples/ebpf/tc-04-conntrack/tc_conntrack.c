// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * tc_conntrack.c — loader for tc_conntrack.bpf.c.
 *
 *   tc_conntrack -i IFACE [-t PORTS] [-u PORTS] [-L]
 *     -t/-u  inbound TCP/UDP service ports (comma separated)
 *     -L     force the legacy clsact qdisc path instead of TCX
 *
 * Attach strategy: TCX links (kernel 6.6, libbpf 1.3: bpf_program__attach_tcx)
 * are preferred because they are owned by a file descriptor (auto-detached
 * when the loader exits unless pinned) and cannot be silently replaced by
 * another `tc filter add`. If TCX is unavailable (EINVAL/ENOTSUP on older
 * kernels) the loader falls back to a clsact qdisc + bpf_tc_attach().
 *
 * [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]
 */
#include <getopt.h>
#include <unistd.h>
#include "fw_user.h"
#include "tc_conntrack.h"
#include "tc_conntrack.skel.h"

static int open_ports(int fd, const char *list, __u8 bit)
{
	char *dup = strdup(list), *tok, *save = NULL, *end;
	int ret = 0;

	if (!dup)
		return -1;
	for (tok = strtok_r(dup, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		long p;
		__u32 key;
		__u8 val = 0;

		errno = 0;
		p = strtol(tok, &end, 10);
		if (errno || *end || p < 1 || p > 65535) {
			fprintf(stderr, "invalid port '%s'\n", tok);
			ret = -1;
			break;
		}
		key = (__u32)p;
		if (bpf_map_lookup_elem(fd, &key, &val) ||
		    (val |= bit, bpf_map_update_elem(fd, &key, &val, BPF_EXIST))) {
			fprintf(stderr, "port %ld: %s\n", p, strerror(errno));
			ret = -1;
			break;
		}
	}
	free(dup);
	return ret;
}

int main(int argc, char **argv)
{
	static const char *const names[CTS_MAX] = {
		"egress_tracked", "in_ct_hit", "in_service", "in_icmp_ctl",
		"in_drop", "in_expired", "malformed",
	};
	const char *ifname = NULL, *tcp = NULL, *udp = NULL;
	struct tc_conntrack_bpf *skel;
	struct bpf_link *lin = NULL, *lout = NULL;
	DECLARE_LIBBPF_OPTS(bpf_tc_hook, hook);
	DECLARE_LIBBPF_OPTS(bpf_tc_opts, tin, .handle = 1, .priority = 1);
	DECLARE_LIBBPF_OPTS(bpf_tc_opts, tout, .handle = 1, .priority = 1);
	int opt, ifindex, legacy = 0, hook_created = 0, err = 1;

	while ((opt = getopt(argc, argv, "i:t:u:Lh")) != -1) {
		switch (opt) {
		case 'i': ifname = optarg; break;
		case 't': tcp = optarg; break;
		case 'u': udp = optarg; break;
		case 'L': legacy = 1; break;
		default:
			fprintf(stderr, "usage: %s -i IFACE [-t PORTS] [-u PORTS] [-L]\n",
				argv[0]);
			return 1;
		}
	}
	if (!ifname) {
		fprintf(stderr, "-i IFACE is required\n");
		return 1;
	}
	ifindex = fw_ifindex(ifname);
	if (ifindex < 0 || fw_install_signals())
		return 1;
	libbpf_set_print(fw_libbpf_print);

	skel = tc_conntrack_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "open/load failed (verifier log above)\n");
		return 1;
	}
	if (tcp && open_ports(bpf_map__fd(skel->maps.service_ports), tcp, CT_PORT_TCP))
		goto out;
	if (udp && open_ports(bpf_map__fd(skel->maps.service_ports), udp, CT_PORT_UDP))
		goto out;

	if (!legacy) {
		/* Egress first: replies to flows opened after this point are
		 * then already tracked when ingress filtering starts. */
		lout = bpf_program__attach_tcx(skel->progs.ct_egress, ifindex, NULL);
		if (lout)
			lin = bpf_program__attach_tcx(skel->progs.ct_ingress, ifindex, NULL);
		if (!lout || !lin) {
			fprintf(stderr, "TCX attach failed (%s), falling back to clsact\n",
				strerror(errno));
			bpf_link__destroy(lout);
			lout = NULL;
			legacy = 1;
		}
	}
	if (legacy) {
		hook.ifindex = ifindex;
		hook.attach_point = BPF_TC_INGRESS | BPF_TC_EGRESS;
		err = bpf_tc_hook_create(&hook);
		if (err && err != -EEXIST) {
			fprintf(stderr, "create clsact: %s\n", strerror(-err));
			err = 1;
			goto out;
		}
		hook_created = (err == 0);
		hook.attach_point = BPF_TC_EGRESS;
		tout.prog_fd = bpf_program__fd(skel->progs.ct_egress);
		if (bpf_tc_attach(&hook, &tout)) {
			fprintf(stderr, "attach egress: %s\n", strerror(errno));
			err = 1;
			goto out;
		}
		hook.attach_point = BPF_TC_INGRESS;
		tin.prog_fd = bpf_program__fd(skel->progs.ct_ingress);
		if (bpf_tc_attach(&hook, &tin)) {
			fprintf(stderr, "attach ingress: %s\n", strerror(errno));
			err = 1;
			goto out;
		}
	}
	fprintf(stderr, "attached to %s via %s\n", ifname, legacy ? "clsact" : "TCX");
	while (!fw_exiting) {
		sleep(2);
		fw_print_percpu_stats(bpf_map__fd(skel->maps.ctstats), names, CTS_MAX);
	}
	err = 0;
out:
	bpf_link__destroy(lin);
	bpf_link__destroy(lout);
	if (legacy) {
		/* Detach our filters; remove the qdisc only if we created it. */
		hook.attach_point = BPF_TC_INGRESS;
		tin.prog_fd = tin.prog_id = tin.flags = 0;
		bpf_tc_detach(&hook, &tin);
		hook.attach_point = BPF_TC_EGRESS;
		tout.prog_fd = tout.prog_id = tout.flags = 0;
		bpf_tc_detach(&hook, &tout);
		if (hook_created) {
			hook.attach_point = BPF_TC_INGRESS | BPF_TC_EGRESS;
			bpf_tc_hook_destroy(&hook);
		}
	}
	tc_conntrack_bpf__destroy(skel);
	return err;
}
