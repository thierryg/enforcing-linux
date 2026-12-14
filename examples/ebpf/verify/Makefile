# examples/ebpf/verify — static test harness that runs inside a disposable QEMU VM.
# Fully static (-static-pie) so that the initramfs needs no shared libraries.
USER_PROGS   := vmtest
USER_LDFLAGS := -static-pie -Wl,-z,relro,-z,now
include ../common.mk

# The distribution's /usr/include/linux/bpf.h may predate the running kernel
# (Ubuntu 22.04 ships 5.15 UAPI headers: no bpf_prog_info.verified_insns, 5.16).
# Overlay linux/bpf.h + linux/bpf_common.h from the kernel's own UAPI headers.
KUAPI ?= $(firstword $(wildcard \
	/usr/src/linux-hwe-*-headers-$(subst -generic,,$(KREL))/include/uapi \
	$(KHDR)/include/uapi))
UAPI_OVERLAY := uapi-overlay
USER_CFLAGS += -I$(UAPI_OVERLAY)

$(UAPI_OVERLAY)/linux/bpf.h:
	@test -n "$(KUAPI)" || { echo "KUAPI not found; set KUAPI=/path/to/include/uapi"; exit 1; }
	mkdir -p $(UAPI_OVERLAY)/linux
	ln -sf $(KUAPI)/linux/bpf.h $(KUAPI)/linux/bpf_common.h $(UAPI_OVERLAY)/linux/

vmtest: tests.h pkt.h $(UAPI_OVERLAY)/linux/bpf.h

clean: clean-overlay
.PHONY: clean-overlay run
clean-overlay:
	rm -rf $(UAPI_OVERLAY)

run: vmtest
	./run-vm.sh
