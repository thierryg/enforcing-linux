// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * trace_connect.c — loader for trace_connect.bpf.c.
 * Prints one line per outbound TCP connect until SIGINT/SIGTERM.
 * [ROOT REQUIRED: CAP_BPF + CAP_PERFMON (fentry attach); kernel >= 5.5 x86_64]
 */
#include <unistd.h>
#include "fw_user.h"
#include "trace_connect.h"
#include "trace_connect.skel.h"

static int handle_event(void *ctx, void *data, size_t len)
{
	const struct connect_event *e = data;
	char s[INET6_ADDRSTRLEN], d[INET6_ADDRSTRLEN];
	int af = e->family == 2 ? AF_INET : AF_INET6;

	(void)ctx;
	if (len < sizeof(*e))
		return 0;
	if (!inet_ntop(af, e->saddr, s, sizeof(s)) ||
	    !inet_ntop(af, e->daddr, d, sizeof(d)))
		return 0;
	printf("%-7u uid=%-6u %-16s %s:%u -> %s:%u cg=%llu\n", e->pid, e->uid,
	       e->comm, s, e->sport, d, e->dport,
	       (unsigned long long)e->cgroup_id);
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv)
{
	struct trace_connect_bpf *skel;
	struct ring_buffer *rb = NULL;
	int err = 1;

	(void)argv;
	if (argc != 1) {
		fprintf(stderr, "usage: trace_connect\n");
		return 1;
	}
	libbpf_set_print(fw_libbpf_print);
	if (fw_install_signals())
		return 1;
	skel = trace_connect_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "open/load failed: %s\n", strerror(errno));
		return 1;
	}
	if (trace_connect_bpf__attach(skel)) {
		fprintf(stderr, "attach failed: %s\n", strerror(errno));
		goto out;
	}
	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
	if (!rb) {
		fprintf(stderr, "ring_buffer__new: %s\n", strerror(errno));
		goto out;
	}
	while (!fw_exiting) {
		int n = ring_buffer__poll(rb, 250);

		if (n < 0 && n != -EINTR) {
			fprintf(stderr, "poll: %s\n", strerror(-n));
			goto out;
		}
	}
	err = 0;
out:
	ring_buffer__free(rb);
	trace_connect_bpf__destroy(skel);
	return err;
}
