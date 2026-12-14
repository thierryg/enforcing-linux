# SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
# Lab 12 - build the CO-RE execve tracer.
#
#   make            vmlinux.h -> execsnoop.bpf.o -> execsnoop.skel.h -> execsnoop
#   make bpf        BPF object + skeleton only (no libbpf link needed)
#   make clean
#
# libbpf is found with pkg-config (libbpf-dev / libbpf-devel). Override for a
# vendored copy, e.g. on Ubuntu 22.04 with only the kernel headers package:
#   make LIBBPF_CFLAGS=-I$KH/tools/bpf/resolve_btfids/libbpf/include \
#        LIBBPF_LDLIBS="$KH/tools/bpf/resolve_btfids/libbpf/libbpf.a -lelf -lz"
CLANG   ?= clang
BPFTOOL ?= bpftool
CC      ?= gcc
ARCH    := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')
VMLINUX_BTF ?= /sys/kernel/btf/vmlinux

LIBBPF_CFLAGS ?= $(shell pkg-config --cflags libbpf 2>/dev/null)
LIBBPF_LDLIBS ?= $(shell pkg-config --libs libbpf 2>/dev/null || echo -lbpf)

# -g: BTF for CO-RE relocations and map definitions (mandatory).
# -O2: the verifier rejects most unoptimized code.
BPF_CFLAGS := -g -O2 -Wall -Wextra -Werror -target bpf -D__TARGET_ARCH_$(ARCH) \
              $(LIBBPF_CFLAGS) -I.
USER_CFLAGS := -Wall -Wextra -Werror -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
               -fstack-protector-strong -fPIE $(LIBBPF_CFLAGS) -I.
USER_LDFLAGS := -pie -Wl,-z,relro,-z,now

.PHONY: all bpf clean
all: execsnoop
bpf: execsnoop.skel.h

# vmlinux.h: every kernel type, dumped from the running kernel's BTF.
vmlinux.h:
	$(BPFTOOL) btf dump file $(VMLINUX_BTF) format c > $@.tmp && mv $@.tmp $@

execsnoop.bpf.o: execsnoop.bpf.c execsnoop.h vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

execsnoop.skel.h: execsnoop.bpf.o
	$(BPFTOOL) gen skeleton $< > $@.tmp && mv $@.tmp $@

execsnoop: execsnoop.c execsnoop.h execsnoop.skel.h
	$(CC) $(USER_CFLAGS) $< -o $@ $(USER_LDFLAGS) $(LIBBPF_LDLIBS)

clean:
	rm -f execsnoop execsnoop.bpf.o execsnoop.skel.h vmlinux.h *.tmp
