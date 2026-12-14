# BPF LSM example: build only. Loading needs CAP_BPF+CAP_PERFMON
# (or root) AND "bpf" in the active LSM list (/sys/kernel/security/lsm).
#
# Defaults point at the libbpf copy shipped in Ubuntu's linux-headers package;
# override LIBBPF_INC/LIBBPF_A for a distro libbpf-dev (e.g. LIBBPF_A= and
# LIBBPF_LIBS="-lbpf -lelf -lz").
APP          := connect_guard
KVER         ?= $(shell uname -r)
LIBBPF_DIR   ?= /usr/src/linux-headers-$(KVER)/tools/bpf/resolve_btfids/libbpf
LIBBPF_INC   ?= $(LIBBPF_DIR)/include
LIBBPF_A     ?= $(LIBBPF_DIR)/libbpf.a
LIBBPF_LIBS  ?= $(LIBBPF_A) -lelf -lz
BTF          ?= /sys/kernel/btf/vmlinux
CLANG        ?= clang
BPFTOOL      ?= bpftool
CC           ?= gcc
ARCH         := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')
FORTIFY_LEVEL ?= 2   # GCC 11/glibc 2.35 lack _FORTIFY_SOURCE=3; use 3 on GCC>=12
CFLAGS       ?= -O2
CFLAGS       += -Wall -Wextra -Werror -D_FORTIFY_SOURCE=$(FORTIFY_LEVEL) \
                -fstack-protector-strong -fPIE -I. -I$(LIBBPF_INC)
LDFLAGS      += -pie -Wl,-z,relro,-z,now
BPF_CFLAGS   := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -Wall -Werror \
                -I. -I$(LIBBPF_INC)

.PHONY: all clean check

all: $(APP)

vmlinux.h:
	$(BPFTOOL) btf dump file $(BTF) format c > $@

$(APP).bpf.o: $(APP).bpf.c $(APP).h vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(APP).skel.h: $(APP).bpf.o
	$(BPFTOOL) gen skeleton $< > $@

$(APP): $(APP).c $(APP).skel.h $(APP).h
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS) $(LIBBPF_LIBS)

# Unprivileged prerequisite report; never loads anything.
check: $(APP)
	./$(APP) --check

clean:
	rm -f $(APP) $(APP).bpf.o $(APP).skel.h vmlinux.h
