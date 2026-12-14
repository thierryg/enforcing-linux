# SPDX-License-Identifier: GPL-2.0
#
# Out-of-tree Kbuild file for the Rust kernel module lks_rust_minimal.
# Pinned kernel: v6.18. Requires a kernel build tree configured and built
# with CONFIG_RUST=y and the same LLVM/rustc toolchain (LLVM=1).
# Kbuild compiles lks_rust_minimal.rs into lks_rust_minimal.o automatically.

ifneq ($(KERNELRELEASE),)
obj-m := lks_rust_minimal.o
else
KDIR ?= /lib/modules/$(shell uname -r)/build
LLVM ?= 1

.PHONY: all modules clean rustfmtcheck

all: modules

modules:
	$(MAKE) -C $(KDIR) M=$(CURDIR) LLVM=$(LLVM) modules


rustfmtcheck:
	rustfmt --check --edition 2021 lks_rust_minimal.rs

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) LLVM=$(LLVM) clean
endif
