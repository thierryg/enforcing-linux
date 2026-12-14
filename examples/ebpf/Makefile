# examples/ebpf/Makefile — build every eBPF example, then (optionally) verify
# them in a disposable QEMU VM booted from the host's own kernel image.
#
#   make              build all BPF objects, skeletons and loaders
#   make vmtest       build + run verify/run-vm.sh (in-kernel verifier,
#                     BPF_PROG_TEST_RUN functional tests, cgroup attach tests)
#   make list         show the example directories
#   make clean
#
# Nothing here loads or attaches BPF on the build host. See README.md.

SUBDIRS := $(sort $(patsubst %/Makefile,%,$(wildcard */Makefile)))
EXAMPLES := $(filter-out verify,$(SUBDIRS))

.PHONY: all clean list vmtest vmlinux $(SUBDIRS)
all: $(EXAMPLES) verify

vmlinux:
	$(MAKE) -C xdp-01-blocklist vmlinux

# vmlinux.h is generated once (common/vmlinux.h) before parallel sub-builds.
$(SUBDIRS): vmlinux
	$(MAKE) -C $@

list:
	@printf '%s\n' $(EXAMPLES)

vmtest: all
	./verify/run-vm.sh

clean:
	for d in $(SUBDIRS); do $(MAKE) -C $$d clean || exit 1; done
	rm -f common/vmlinux.h
