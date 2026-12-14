# examples/seccomp - build and test every raw-cBPF example (no libseccomp needed).
#
#   make            build 01..06 and profiles/custom-daemon/echod
#   make test       build, then run every demo; each prints "RESULT: OK"
#   make libseccomp build 07 (needs libseccomp headers, see 07-libseccomp-variants/)
#   make profiles   regenerate and validate the OCI JSON profiles
#   make clean
#   make CC=clang   build with Clang instead of GCC
#
# Everything runs unprivileged: filters are installed after
# prctl(PR_SET_NO_NEW_PRIVS, 1).
DIRS := 01-strict-mode 02-allowlist-arch 03-arg-filter 04-tsync-threads \
        05-user-notif-supervisor 06-sandbox-launcher profiles/custom-daemon
PYTHON ?= python3

all:
	@set -e; for d in $(DIRS); do $(MAKE) -s -C $$d CC=$(CC); done

test: all
	./run-tests.sh

libseccomp:
	$(MAKE) -C 07-libseccomp-variants

profiles:
	cd profiles && $(PYTHON) gen_oci_profiles.py && $(PYTHON) validate_profiles.py

clean:
	@for d in $(DIRS) 07-libseccomp-variants; do $(MAKE) -s -C $$d clean; done

.PHONY: all test libseccomp profiles clean
