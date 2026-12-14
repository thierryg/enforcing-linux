# SPDX-License-Identifier: GPL-2.0
# Lab 14 - build both seccomp variants with the CONTRIBUTING.md flags.
#   make raw        raw classic-BPF variant (needs only kernel UAPI headers)
#   make libseccomp libseccomp variant (needs libseccomp-dev / libseccomp-devel)
CC ?= gcc
CFLAGS := -std=gnu11 -Wall -Wextra -Werror -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
          -fstack-protector-strong -fPIE -Wformat=2 -Wshadow
LDFLAGS := -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack

.PHONY: all raw libseccomp clean
all: raw libseccomp
raw: seccomp_raw
libseccomp: seccomp_libseccomp

seccomp_raw: seccomp_raw.c demo_common.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

seccomp_libseccomp: seccomp_libseccomp.c demo_common.h
	$(CC) $(CFLAGS) $(shell pkg-config --cflags libseccomp 2>/dev/null) -o $@ $< \
	      $(LDFLAGS) $(shell pkg-config --libs libseccomp 2>/dev/null || echo -lseccomp)

clean:
	rm -f seccomp_raw seccomp_libseccomp
