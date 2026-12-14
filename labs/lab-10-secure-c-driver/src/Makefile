# SPDX-License-Identifier: GPL-2.0
# Lab 10 - build the module (Kbuild) and the user-space test.
#
#   make            module + test program
#   make module W=1 module only, with extra kernel warnings
#   make test       user-space test only
#   make check      checkpatch.pl --strict (if present in KDIR)
#   make clean
ifneq ($(KERNELRELEASE),)
# ---- Kbuild part (re-read by the kernel build system) ----
obj-m := lab10_drv.o
ccflags-y := -Werror
else
# ---- normal make part ----
KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)
CC   ?= gcc

# CONTRIBUTING.md section 5. _FORTIFY_SOURCE=3 needs GCC >= 12 and
# glibc >= 2.33 to be stronger than level 2; older toolchains treat it as 2.
USER_CFLAGS  := -std=c11 -Wall -Wextra -Werror -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
                -fstack-protector-strong -fPIE -Wformat=2 -Wconversion \
                -Wshadow -Wpedantic -D_GNU_SOURCE
USER_LDFLAGS := -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack

.PHONY: all module test check clean
all: module test

module:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

test: test_lab10

test_lab10: test_lab10.c lab10_uapi.h
	$(CC) $(USER_CFLAGS) -o $@ $< $(USER_LDFLAGS)

check:
	@if [ -x $(KDIR)/scripts/checkpatch.pl ]; then \
	  $(KDIR)/scripts/checkpatch.pl --strict --no-tree -f lab10_drv.c lab10_uapi.h; \
	else echo "checkpatch.pl not found in $(KDIR)/scripts (install kernel sources)"; fi

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	rm -f test_lab10
endif
