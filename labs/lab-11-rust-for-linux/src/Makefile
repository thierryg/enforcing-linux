# SPDX-License-Identifier: GPL-2.0
# Lab 11 - out-of-tree Rust module. Kbuild compiles rust_lab11.rs into
# rust_lab11.o because obj-m names rust_lab11.o and no rust_lab11.c exists.
#
#   make KDIR=/path/to/CONFIG_RUST=y/tree LLVM=1
# The kernel tree must have been built with CONFIG_RUST=y using the SAME
# rustc and bindgen (Rust has no stable ABI: a different rustc refuses the
# kernel's .rmeta files).
ifneq ($(KERNELRELEASE),)
obj-m := rust_lab11.o
else
KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

.PHONY: all clean rust-analyzer
all:
	$(MAKE) -C $(KDIR) M=$(PWD) LLVM=1 modules

# Generates rust-project.json for editors (the top-level Makefile handles
# KBUILD_EXTMOD in its rust-analyzer target, v6.18).
rust-analyzer:
	$(MAKE) -C $(KDIR) M=$(PWD) LLVM=1 rust-analyzer

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) LLVM=1 clean
	rm -f rust-project.json
endif
