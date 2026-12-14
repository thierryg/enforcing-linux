# SPDX-License-Identifier: GPL-2.0
#
# Out-of-tree Kbuild file for the Rust kernel module lks_rust_usercopy.
# Pinned kernel: v6.18. Requires a kernel build tree configured and built
# with CONFIG_RUST=y and the same LLVM/rustc toolchain (LLVM=1).
# Kbuild compiles lks_rust_usercopy.rs into lks_rust_usercopy.o automatically.

ifneq ($(KERNELRELEASE),)
obj-m := lks_rust_usercopy.o
else
KDIR ?= /lib/modules/$(shell uname -r)/build
LLVM ?= 1

.PHONY: all modules clean rustfmtcheck test-prog

all: modules test-prog

modules:
	$(MAKE) -C $(KDIR) M=$(CURDIR) LLVM=$(LLVM) modules

# User-space test program (C). Strict flags per CONTRIBUTING.md section 5.
# Ubuntu GCC predefines _FORTIFY_SOURCE=2, hence -U first. Level 3 needs
# GCC >= 12 (on the lab host: make UCC=gcc-12 FORTIFY=3); default is 2 for GCC 11.4.
UCC ?= gcc
FORTIFY ?= 2
UCFLAGS := -Wall -Wextra -Werror -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=$(FORTIFY) \
	-fstack-protector-strong \
	-fPIE -pie -Wl,-z,relro,-z,now

test-prog: test_lks_rust_usercopy

test_lks_rust_usercopy: test_lks_rust_usercopy.c
	$(UCC) $(UCFLAGS) -o $@ $<

rustfmtcheck:
	rustfmt --check --edition 2021 lks_rust_usercopy.rs

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) LLVM=$(LLVM) clean
	rm -f test_lks_rust_usercopy
endif
