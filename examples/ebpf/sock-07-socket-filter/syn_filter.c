// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * syn_filter.c — attach syn_filter.bpf.c to an AF_PACKET socket, lock it,
 * drop all capabilities, then print the connection attempts it receives.
 *
 *   syn_filter [-i IFACE] [-n COUNT]
 *
 * Privilege sequence (least privilege):
 *   1. needs CAP_NET_RAW (packet socket) + CAP_BPF (load the program);
 *   2. SO_ATTACH_BPF, then SO_LOCK_FILTER: the filter can no longer be
 *      detached or replaced on this socket (EPERM), even by this process;
 *   3. capset() to an empty set + PR_SET_NO_NEW_PRIVS: the receive loop runs
 *      with no capabilities at all.
 * [ROOT REQUIRED: CAP_NET_RAW + CAP_BPF for step 1 only] [LAB ONLY]
 */
#include <arpa/inet.h>
#include <getopt.h>
#include <linux/capability.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "fw_user.h"
#include "syn_filter.skel.h"

#ifndef SO_LOCK_FILTER
#define SO_LOCK_FILTER 44
#endif

static int drop_all_caps(void)
{
	struct __user_cap_header_struct hdr = { _LINUX_CAPABILITY_VERSION_3, 0 };
	struct __user_cap_data_struct data[2];

	memset(data, 0, sizeof(data));
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) {
		perror("PR_SET_NO_NEW_PRIVS");
		return -1;
	}
	if (syscall(SYS_capset, &hdr, data)) {
		perror("capset");
		return -1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	struct syn_filter_bpf *skel;
	const char *ifname = NULL;
	long count = -1;
	int opt, sock = -1, progfd, one = 1, err = 1;

	while ((opt = getopt(argc, argv, "i:n:h")) != -1) {
		switch (opt) {
		case 'i': ifname = optarg; break;
		case 'n': count = strtol(optarg, NULL, 10); break;
		default:
			fprintf(stderr, "usage: %s [-i IFACE] [-n COUNT]\n", argv[0]);
			return 1;
		}
	}
	if (fw_install_signals())
		return 1;
	libbpf_set_print(fw_libbpf_print);

	skel = syn_filter_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "open/load failed: %s\n", strerror(errno));
		return 1;
	}
	progfd = bpf_program__fd(skel->progs.syn_only);

	sock = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, htons(ETH_P_ALL));
	if (sock < 0) {
		perror("socket(AF_PACKET)");
		goto out;
	}
	/* Attach the filter BEFORE binding so no unfiltered packet is queued. */
	if (setsockopt(sock, SOL_SOCKET, SO_ATTACH_BPF, &progfd, sizeof(progfd))) {
		perror("SO_ATTACH_BPF");
		goto out;
	}
	if (setsockopt(sock, SOL_SOCKET, SO_LOCK_FILTER, &one, sizeof(one))) {
		perror("SO_LOCK_FILTER");
		goto out;
	}
	if (ifname) {
		struct sockaddr_ll sll;

		memset(&sll, 0, sizeof(sll));
		sll.sll_family = AF_PACKET;
		sll.sll_protocol = htons(ETH_P_ALL);
		sll.sll_ifindex = fw_ifindex(ifname);
		if ((int)sll.sll_ifindex < 0 ||
		    bind(sock, (struct sockaddr *)&sll, sizeof(sll))) {
			perror("bind");
			goto out;
		}
	}
	/* The socket keeps its reference to the program; the skeleton (and our
	 * program FD) are no longer needed. */
	syn_filter_bpf__destroy(skel);
	skel = NULL;
	if (drop_all_caps())
		goto out;
	fprintf(stderr, "filter locked, capabilities dropped; waiting for SYNs\n");

	while (!fw_exiting && count != 0) {
		unsigned char buf[256];
		struct sockaddr_ll from;
		socklen_t flen = sizeof(from);
		char s[INET6_ADDRSTRLEN], d[INET6_ADDRSTRLEN];
		ssize_t n = recvfrom(sock, buf, sizeof(buf), 0,
				     (struct sockaddr *)&from, &flen);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			perror("recvfrom");
			goto out;
		}
		if (from.sll_protocol == htons(ETH_P_IP) && n >= 24) {
			unsigned int ihl = (buf[0] & 0x0f) * 4u;

			if ((size_t)n < ihl + 4)
				continue;
			inet_ntop(AF_INET, buf + 12, s, sizeof(s));
			inet_ntop(AF_INET, buf + 16, d, sizeof(d));
			printf("SYN %s:%u -> %s:%u\n", s, (buf[ihl] << 8) | buf[ihl + 1],
			       d, (buf[ihl + 2] << 8) | buf[ihl + 3]);
		} else if (from.sll_protocol == htons(ETH_P_IPV6) && n >= 44) {
			inet_ntop(AF_INET6, buf + 8, s, sizeof(s));
			inet_ntop(AF_INET6, buf + 24, d, sizeof(d));
			printf("SYN [%s]:%u -> [%s]:%u\n", s, (buf[40] << 8) | buf[41],
			       d, (buf[42] << 8) | buf[43]);
		}
		fflush(stdout);
		if (count > 0)
			count--;
	}
	err = 0;
out:
	if (sock >= 0)
		close(sock);
	syn_filter_bpf__destroy(skel);
	return err;
}
