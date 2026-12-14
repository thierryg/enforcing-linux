# trace-07-bpftrace-oneliners — static checks only (the scripts need root/tracefs to run).
SHELL := /usr/bin/env bash
SCRIPTS := $(wildcard *.sh)

.PHONY: check help
help:
	@echo "make check   # shellcheck -x + bash -n on $(SCRIPTS)"

check:
	shellcheck -x $(SCRIPTS)
	@for f in $(SCRIPTS); do bash -n "$$f" || exit 1; done
	@echo "OK: $(SCRIPTS)"
