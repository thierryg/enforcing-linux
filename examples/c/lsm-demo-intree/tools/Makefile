# SPDX-License-Identifier: GPL-2.0-only
# User-space control tool for the enforcer example LSM.
CC      ?= gcc
# GCC 11 + glibc 2.35 cannot honour _FORTIFY_SOURCE=3 (it needs GCC >= 12
# for __builtin_dynamic_object_size); use =2 there. Ubuntu's GCC predefines
# _FORTIFY_SOURCE, hence the -U first.
FORTIFY ?= 2
CFLAGS  ?= -O2
CFLAGS  += -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=$(FORTIFY) \
	   -fstack-protector-strong -fPIE -std=gnu11
LDFLAGS += -pie -Wl,-z,relro,-z,now

all: enforcerctl

# Static PIE for a busybox initramfs in the QEMU lab VM.
static: enforcerctl.c
	$(CC) $(CFLAGS) -static-pie -Wl,-z,relro,-z,now -o enforcerctl-static $<

enforcerctl: enforcerctl.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

check: enforcerctl
	./test-enforcerctl.sh

clean:
	rm -f enforcerctl enforcerctl-static

.PHONY: all static check clean
