/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * fw_user.h — small user-space helpers shared by the loaders/control planes.
 * Header-only on purpose: each example stays a single translation unit.
 */
#ifndef FW_USER_H
#define FW_USER_H

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "fw_shared.h"

static volatile sig_atomic_t fw_exiting;

static void fw_sig_handler(int sig)
{
	(void)sig;
	fw_exiting = 1;
}

static inline int fw_install_signals(void)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = fw_sig_handler;
	if (sigaction(SIGINT, &sa, NULL) || sigaction(SIGTERM, &sa, NULL)) {
		perror("sigaction");
		return -1;
	}
	return 0;
}

static int fw_libbpf_print(enum libbpf_print_level level, const char *fmt,
			   va_list args)
{
	if (level == LIBBPF_DEBUG && !getenv("FW_DEBUG"))
		return 0;
	return vfprintf(stderr, fmt, args);
}

/*
 * Parse "a.b.c.d[/len]" or "x:y::z[/len]".
 * Returns 4 or 6 on success (address family), -1 on error.
 */
static inline int fw_parse_cidr(const char *s, struct lpm_v4_key *k4,
				struct lpm_v6_key *k6)
{
	char buf[INET6_ADDRSTRLEN + 5];
	char *slash, *end;
	long plen = -1;

	if (strlen(s) >= sizeof(buf))
		return -1;
	strcpy(buf, s);
	slash = strchr(buf, '/');
	if (slash) {
		*slash = '\0';
		errno = 0;
		plen = strtol(slash + 1, &end, 10);
		if (errno || *end != '\0' || plen < 0)
			return -1;
	}
	if (inet_pton(AF_INET, buf, &k4->addr) == 1) {
		if (plen > 32)
			return -1;
		k4->prefixlen = plen < 0 ? 32 : (__u32)plen;
		return 4;
	}
	if (inet_pton(AF_INET6, buf, k6->addr) == 1) {
		if (plen > 128)
			return -1;
		k6->prefixlen = plen < 0 ? 128 : (__u32)plen;
		return 6;
	}
	return -1;
}

static inline void fw_format_addr(char *out, size_t outlen, __u16 l3,
				  const __u8 *addr)
{
	if (l3 == 0x0800)
		inet_ntop(AF_INET, addr, out, (socklen_t)outlen);
	else
		inet_ntop(AF_INET6, addr, out, (socklen_t)outlen);
}

static inline int fw_ifindex(const char *ifname)
{
	unsigned int idx = if_nametoindex(ifname);

	if (!idx) {
		fprintf(stderr, "unknown interface '%s': %s\n", ifname,
			strerror(errno));
		return -1;
	}
	return (int)idx;
}

/* Sum and print a BPF_MAP_TYPE_PERCPU_ARRAY of __u64 counters. */
static inline void fw_print_percpu_stats(int fd, const char *const *names,
					 __u32 n)
{
	int ncpu = libbpf_num_possible_cpus();
	__u64 *vals;
	__u32 k;

	if (ncpu <= 0)
		return;
	vals = calloc((size_t)ncpu, sizeof(*vals));
	if (!vals)
		return;
	for (k = 0; k < n; k++) {
		__u64 sum = 0;
		int c;

		if (bpf_map_lookup_elem(fd, &k, vals))
			continue;
		for (c = 0; c < ncpu; c++)
			sum += vals[c];
		printf("%s=%llu ", names[k], (unsigned long long)sum);
	}
	printf("\n");
	fflush(stdout);
	free(vals);
}

#endif /* FW_USER_H */
