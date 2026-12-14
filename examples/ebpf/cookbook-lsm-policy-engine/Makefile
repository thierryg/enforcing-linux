# SPDX-License-Identifier: GPL-2.0-only
#
# BPF LSM policy engine: BPF object + bpftool skeleton + lsmctl control plane.
# Building needs no privilege. Loading does (see README.md).
#
# Overridable: CLANG, BPFTOOL, LIBBPF_INC, LIBBPF_A, VMLINUX_BTF, ARCH.

CLANG       ?= clang
BPFTOOL     ?= bpftool
CC          ?= gcc
KHDR        ?= /usr/src/linux-headers-6.8.0-149-generic
LIBBPF_INC  ?= $(KHDR)/tools/bpf/resolve_btfids/libbpf/include
LIBBPF_A    ?= $(KHDR)/tools/bpf/resolve_btfids/libbpf/libbpf.a
VMLINUX_BTF ?= /sys/kernel/btf/vmlinux
ARCH        ?= $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')

OUT ?= build
SRC ?= src

# BPF side: -g is mandatory (BTF for CO-RE and for the LSM attach point),
# -O2 is mandatory (the verifier cannot follow -O0 code).
BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) \
	-Wall -Werror -I$(OUT) -I$(SRC) -I$(LIBBPF_INC)

# User side: CONTRIBUTING.md strict flags. GCC 11 (lab host) has no
# __builtin_dynamic_object_size, so glibc silently caps _FORTIFY_SOURCE=3
# at level 2: we ask for 2 explicitly. Ubuntu's GCC predefines
# _FORTIFY_SOURCE, hence the -U first (avoids a -Werror redefinition).
FORTIFY ?= 2
CFLAGS  ?= -O2
CFLAGS  += -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=$(FORTIFY) \
	-fstack-protector-strong -fPIE -I$(OUT) -I$(SRC) -I$(LIBBPF_INC)
LDFLAGS += -pie -Wl,-z,relro,-z,now
LDLIBS  += $(LIBBPF_A) -lelf -lz

.PHONY: all clean check
all: $(OUT)/lsmctl

$(OUT):
	mkdir -p $@

# vmlinux.h is generated from the BTF of the build host's kernel. CO-RE
# relocations make the object portable to other BTF-enabled kernels.
$(OUT)/vmlinux.h: | $(OUT)
	$(BPFTOOL) btf dump file $(VMLINUX_BTF) format c > $@

# "bpftool gen object" runs libbpf's static linker: it validates and
# finalizes BTF/.BTF.ext and drops DWARF sections the kernel does not use.
$(OUT)/lsm_policy.bpf.o: $(SRC)/lsm_policy.bpf.c $(SRC)/lsm_policy.h $(OUT)/vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $(OUT)/lsm_policy.tmp.o
	$(BPFTOOL) gen object $@ $(OUT)/lsm_policy.tmp.o
	rm -f $(OUT)/lsm_policy.tmp.o

$(OUT)/lsm_policy.skel.h: $(OUT)/lsm_policy.bpf.o
	$(BPFTOOL) gen skeleton $< name lsm_policy > $@

$(OUT)/lsmctl.o: $(SRC)/lsmctl.c $(SRC)/lsm_policy.h $(OUT)/lsm_policy.skel.h
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/lsmctl: $(OUT)/lsmctl.o
	$(CC) $(LDFLAGS) $^ $(LDLIBS) -o $@

# Offline sanity checks: no loading, no privilege.
check: $(OUT)/lsm_policy.bpf.o $(OUT)/lsmctl
	llvm-objdump -h $(OUT)/lsm_policy.bpf.o | grep -E ' lsm/|\.maps|license'
	$(BPFTOOL) btf dump file $(OUT)/lsm_policy.bpf.o | grep -E "FUNC 'lsmpol_|STRUCT 'lsmpol_event'"
	$(OUT)/lsmctl help >/dev/null

clean:
	rm -rf $(OUT)
