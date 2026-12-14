// SPDX-License-Identifier: GPL-2.0
/* test_mem - exercise /dev/lks_mem (lab example 07). */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "lks_mem.h"

static int failures;

static void check(int cond, const char *what)
{
	printf("[%s] %s\n", cond ? "ok" : "FAIL", what);
	if (!cond)
		failures++;
}

static int fails_with(int fd, unsigned long cmd, void *arg, int err)
{
	return ioctl(fd, cmd, arg) < 0 && errno == err;
}

int main(int argc, char **argv)
{
	const char *path = argc > 1 ? argv[1] : "/dev/lks_mem";
	struct lks_entries_req ereq;
	struct lks_entry ents[3] = {
		{ 1, 10 }, { 2, 20 }, { 3, 30 },
	};
	struct lks_blob_req breq;
	struct lks_read_req rreq;
	struct lks_mem_info info;
	char data[64], out[8];
	int fd;

	fd = open(path, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\n", path, strerror(errno));
		return EXIT_FAILURE;
	}
	memset(data, 'A', sizeof(data));
	memcpy(data + 8, "PAYLOAD!", 8);

	memset(&breq, 0, sizeof(breq));
	breq.data = (uint64_t)(uintptr_t)data;
	breq.count = 4;
	breq.elem_size = 16;
	check(ioctl(fd, LKS_MEM_SET_BLOB, &breq) == 0, "SET_BLOB 4 x 16 bytes");

	breq.count = 0x10000;
	breq.elem_size = 0x10001;	/* product > 1 MiB, no wrap on 64-bit */
	check(fails_with(fd, LKS_MEM_SET_BLOB, &breq, EINVAL),
	      "SET_BLOB above LKS_MEM_MAX_BLOB -> EINVAL");
	breq.count = 0;
	check(fails_with(fd, LKS_MEM_SET_BLOB, &breq, EINVAL),
	      "SET_BLOB zero size -> EINVAL");

	memset(&rreq, 0, sizeof(rreq));
	rreq.buf = (uint64_t)(uintptr_t)out;
	rreq.offset = 8;
	rreq.len = sizeof(out);
	check(ioctl(fd, LKS_MEM_READ_AT, &rreq) == 0 &&
	      !memcmp(out, "PAYLOAD!", sizeof(out)), "READ_AT in bounds");
	rreq.offset = 60;
	check(fails_with(fd, LKS_MEM_READ_AT, &rreq, EINVAL),
	      "READ_AT past end -> EINVAL");
	rreq.offset = 0xfffffffcU;	/* offset + len wraps a u32 */
	check(fails_with(fd, LKS_MEM_READ_AT, &rreq, EOVERFLOW),
	      "READ_AT offset+len wraps -> EOVERFLOW");

	memset(&ereq, 0, sizeof(ereq));
	ereq.entries = (uint64_t)(uintptr_t)ents;
	ereq.nr = 3;
	check(ioctl(fd, LKS_MEM_SET_ENTRIES, &ereq) == 0, "SET_ENTRIES nr=3");
	ereq.nr = 0xffffffffU;
	check(fails_with(fd, LKS_MEM_SET_ENTRIES, &ereq, EINVAL),
	      "SET_ENTRIES nr=0xffffffff -> EINVAL (bound)");
	ereq.nr = 3;
	ereq.pad = 1;
	check(fails_with(fd, LKS_MEM_SET_ENTRIES, &ereq, EINVAL),
	      "SET_ENTRIES non-zero pad -> EINVAL");

	memset(&info, 0, sizeof(info));
	check(ioctl(fd, LKS_MEM_INFO, &info) == 0 && info.blob_size == 64 &&
	      info.nr_entries == 3 && info.entry_sum == 60,
	      "INFO reflects blob 64 bytes, 3 entries, sum 60");

	close(fd);
	puts(failures ? "FAIL" : "PASS");
	return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
