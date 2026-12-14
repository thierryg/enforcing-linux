// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * trace_cred.c — loader for trace_cred.bpf.c.
 * [ROOT REQUIRED: CAP_BPF + CAP_PERFMON (fentry attach); kernel >= 5.11
 *  for bpf_get_current_task_btf()]
 */
#include <unistd.h>
#include "fw_user.h"
#include "trace_cred.h"
#include "trace_cred.skel.h"

static int handle_event(void *ctx, void *data, size_t len)
{
	const struct cred_event *e = data;

	(void)ctx;
	if (len < sizeof(*e))
		return 0;
	printf("%s pid=%u ppid=%u comm=%s uid %u->%u euid %u->%u gid %u->%u "
	       "capeff 0x%llx->0x%llx%s%s\n",
	       (e->flags & CRED_F_TO_ROOT) ? "ALERT-TO-ROOT" : "cred-change  ",
	       e->pid, e->ppid, e->comm, e->old_uid, e->new_uid, e->old_euid,
	       e->new_euid, e->old_gid, e->new_gid,
	       (unsigned long long)e->old_cap_eff,
	       (unsigned long long)e->new_cap_eff,
	       (e->flags & CRED_F_CAP_GAIN) ? " CAP-GAIN" : "",
	       (e->flags & CRED_F_UID_CHANGE) ? " UID-CHANGE" : "");
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv)
{
	struct trace_cred_bpf *skel;
	struct ring_buffer *rb = NULL;
	int err = 1;

	(void)argv;
	if (argc != 1) {
		fprintf(stderr, "usage: trace_cred\n");
		return 1;
	}
	libbpf_set_print(fw_libbpf_print);
	if (fw_install_signals())
		return 1;
	skel = trace_cred_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "open/load failed: %s\n", strerror(errno));
		return 1;
	}
	if (trace_cred_bpf__attach(skel)) {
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
	trace_cred_bpf__destroy(skel);
	return err;
}
