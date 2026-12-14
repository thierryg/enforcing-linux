# Two BPF objects from one source: ring buffer (default) and perf buffer.
BPF_OBJS   := fw_dynamic.bpf.o fw_dynamic_perf.bpf.o
SKELS      := fw_dynamic.skel.h fw_dynamic_perf.skel.h
USER_PROGS := fwctl
include ../common.mk

fw_dynamic_perf.bpf.o: fw_dynamic.bpf.c fw_dynamic.h $(VMLINUX_H)
	$(CLANG) $(BPF_CFLAGS) -DFW_USE_PERFBUF -c $< -o $@
