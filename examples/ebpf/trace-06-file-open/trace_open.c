// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * trace_open.c — loader for trace_open.bpf.c.
 *
 *   trace_open [-p PREFIX]     (default /etc/; -p "" = LSM denials only)
 *
 * [ROOT REQUIRED: CAP_BPF + CAP_PERFMON (fexit attach); kernel >= 5.10]
 */
#include <fcntl.h>
#include <getopt.h>
#include <unistd.h>
#include "fw_user.h"
#include "trace_open.h"
#include "trace_open.skel.h"

static int handle_event(void *ctx, void *data, size_t len)
{
	const struct open_event *e = data;
	const char *mode;

	(void)ctx;
	if (len < sizeof(*e))
		return 0;
	switch (e->f_flags & O_ACCMODE) {
	case O_RDONLY: mode = "R"; break;
	case O_WRONLY: mode = "W"; break;
	default: mode = "RW"; break;
	}
	printf("%s pid=%u uid=%u comm=%-16s %-2s ret=%d %s\n",
	       e->ret ? "DENIED " : "open   ", e->pid, e->uid, e->comm, mode,
	       e->ret, e->path);
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv)
{
	const char *prefix = "/etc/";
	struct trace_open_bpf *skel;
	struct ring_buffer *rb = NULL;
	int opt, err = 1;

	while ((opt = getopt(argc, argv, "p:h")) != -1) {
		switch (opt) {
		case 'p': prefix = optarg; break;
		default:
			fprintf(stderr, "usage: %s [-p PREFIX]\n", argv[0]);
			return 1;
		}
	}
	if (strlen(prefix) >= OPEN_PREFIX_LEN) {
		fprintf(stderr, "prefix too long (max %d)\n", OPEN_PREFIX_LEN - 1);
		return 1;
	}
	libbpf_set_print(fw_libbpf_print);
	if (fw_install_signals())
		return 1;
	skel = trace_open_bpf__open();
	if (!skel) {
		fprintf(stderr, "open: %s\n", strerror(errno));
		return 1;
	}
	memset((void *)skel->rodata->watch_prefix, 0, OPEN_PREFIX_LEN);
	memcpy((void *)skel->rodata->watch_prefix, prefix, strlen(prefix));
	skel->rodata->watch_prefix_len = (__u32)strlen(prefix);
	if (trace_open_bpf__load(skel) || trace_open_bpf__attach(skel)) {
		fprintf(stderr, "load/attach failed: %s\n", strerror(errno));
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
	trace_open_bpf__destroy(skel);
	return err;
}
