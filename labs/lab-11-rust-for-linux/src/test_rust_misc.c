// SPDX-License-Identifier: GPL-2.0
/*
 * Lab 11 - exercise samples/rust/rust_misc_device.rs (v6.14+).
 * The ioctl numbers below are copied from the sample's own header comment
 * (v6.18): magic '|', HELLO 0x80, GET_VALUE 0x81, SET_VALUE 0x82.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define RUST_MISC_DEV_FAIL	_IO('|', 0)
#define RUST_MISC_DEV_HELLO	_IO('|', 0x80)
#define RUST_MISC_DEV_GET_VALUE	_IOR('|', 0x81, int)
#define RUST_MISC_DEV_SET_VALUE	_IOW('|', 0x82, int)

int main(int argc, char **argv)
{
	const char *dev = argc > 1 ? argv[1] : "/dev/rust-misc-device";
	int fd, value, newv;

	fd = open(dev, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "open(%s): %s\n", dev, strerror(errno));
		return EXIT_FAILURE;
	}
	if (ioctl(fd, RUST_MISC_DEV_HELLO, NULL) < 0)
		goto fail;
	if (ioctl(fd, RUST_MISC_DEV_GET_VALUE, &value) < 0)
		goto fail;
	printf("initial value: %d\n", value);
	value++;
	if (ioctl(fd, RUST_MISC_DEV_SET_VALUE, &value) < 0)
		goto fail;
	if (ioctl(fd, RUST_MISC_DEV_GET_VALUE, &newv) < 0)
		goto fail;
	printf("value after SET: %d (%s)\n", newv, newv == value ? "match" : "MISMATCH");
	if (ioctl(fd, RUST_MISC_DEV_FAIL, NULL) == 0) {
		fprintf(stderr, "unknown ioctl unexpectedly succeeded\n");
		close(fd);
		return EXIT_FAILURE;
	}
	printf("unknown ioctl rejected: %s\n", strerror(errno));
	close(fd);
	if (newv != value)
		return EXIT_FAILURE;
	printf("Success\n");
	return EXIT_SUCCESS;
fail:
	fprintf(stderr, "ioctl: %s\n", strerror(errno));
	close(fd);
	return EXIT_FAILURE;
}
