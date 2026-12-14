// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * trace_module.c — loader for trace_module.bpf.c.
 * [ROOT REQUIRED: CAP_BPF + CAP_PERFMON (tracepoint attach)]
 */
#include <unistd.h>
#include "fw_user.h"
#include "trace_module.h"
#include "trace_module.skel.h"

static int handle_event(void *ctx, void *data, size_t len)
{
	const struct module_event *e = data;

	(void)ctx;
	if (len < sizeof(*e))
		return 0;
	switch (e->kind) {
	case MOD_EV_ATTEMPT_INIT:
		printf("ATTEMPT init_module   pid=%u uid=%u comm=%s\n",
		       e->pid, e->uid, e->comm);
		break;
	case MOD_EV_ATTEMPT_FINIT:
		printf("ATTEMPT finit_module  pid=%u uid=%u comm=%s fd=%d\n",
		       e->pid, e->uid, e->comm, e->fd);
		break;
	case MOD_EV_LOADED:
		printf("LOADED  %-20s taints=0x%x pid=%u uid=%u comm=%s\n",
		       e->name, e->taints, e->pid, e->uid, e->comm);
		break;
	default:
		break;
	}
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv)
{
	struct trace_module_bpf *skel;
	struct ring_buffer *rb = NULL;
	int err = 1;

	(void)argv;
	if (argc != 1) {
		fprintf(stderr, "usage: trace_module\n");
		return 1;
	}
	libbpf_set_print(fw_libbpf_print);
	if (fw_install_signals())
		return 1;
	skel = trace_module_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "open/load failed: %s\n", strerror(errno));
		return 1;
	}
	if (trace_module_bpf__attach(skel)) {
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
	trace_module_bpf__destroy(skel);
	return err;
}
