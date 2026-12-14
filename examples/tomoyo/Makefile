# Offline checks for the TOMOYO example policy. Nothing here loads policy.
#
#   make check          lint every policy file (no privilege needed)
#   make checkpolicy    also run tomoyo-checkpolicy(8) if it is installed
#   make tables KSRC=/path/to/linux   compare lint tables with a kernel tree
#   make shellcheck     lint the shell script itself

SHELL      := /bin/bash
POLICY_DIR := 01-policy-set
LINT       := ./tomoyo-lint.sh
FILES      := $(POLICY_DIR)/domain_policy.conf $(POLICY_DIR)/exception_policy.conf \
              $(POLICY_DIR)/profile.conf $(POLICY_DIR)/manager.conf $(POLICY_DIR)/stat.conf
CHECKPOLICY ?= $(shell command -v tomoyo-checkpolicy 2>/dev/null)

.PHONY: all check checkpolicy tables shellcheck clean

all: check

check:
	$(LINT) $(FILES)

checkpolicy: check
	@if [ -z "$(CHECKPOLICY)" ]; then \
		echo "tomoyo-checkpolicy not found (package tomoyo-tools); skipping full parse"; \
	else \
		$(CHECKPOLICY) d < $(POLICY_DIR)/domain_policy.conf && \
		$(CHECKPOLICY) e < $(POLICY_DIR)/exception_policy.conf; \
	fi

tables:
	@test -n "$(KSRC)" || { echo "usage: make tables KSRC=/path/to/linux"; exit 2; }
	$(LINT) -k "$(KSRC)" --check-tables

shellcheck:
	shellcheck -x $(LINT)

clean:
	@true
