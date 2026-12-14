# SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
# Lab 13 - build the XDP object. No user-space loader: bpftool is the
# control plane (prog load / net attach / map update), see ../run.sh.
CLANG   ?= clang
BPFTOOL ?= bpftool
ARCH    := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')
VMLINUX_BTF ?= /sys/kernel/btf/vmlinux
LIBBPF_CFLAGS ?= $(shell pkg-config --cflags libbpf 2>/dev/null)

BPF_CFLAGS := -g -O2 -Wall -Wextra -Werror -target bpf -D__TARGET_ARCH_$(ARCH) \
              $(LIBBPF_CFLAGS) -I.

.PHONY: all clean
all: xdp_fw.bpf.o

vmlinux.h:
	$(BPFTOOL) btf dump file $(VMLINUX_BTF) format c > $@.tmp && mv $@.tmp $@

xdp_fw.bpf.o: xdp_fw.bpf.c vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

clean:
	rm -f xdp_fw.bpf.o vmlinux.h *.tmp
