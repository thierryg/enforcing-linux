# Parse-only validation of the AppArmor profiles in this directory.
# apparmor_parser -Q (skip kernel load) -K (skip cache): unprivileged, does
# NOT load anything into the kernel. Loading is a separate [LAB ONLY] step.
PARSER   ?= apparmor_parser
PROFILES := opt.acme.bin.acme-agent
PROFILES_V4 := opt.acme.bin.acme-agent.v4

.PHONY: all check check-v4 clean

all: check

check:
	@for p in $(PROFILES); do \
	  $(PARSER) -Q -K $$p && echo "PARSE OK: $$p" || exit 1; \
	done

# AppArmor >= 4.0 policy (abi <abi/4.0>). Skipped when the parser is older.
check-v4:
	@ver=$$($(PARSER) --version | sed -n 's/.*version \([0-9]*\).*/\1/p'); \
	if [ -z "$(PROFILES_V4)" ]; then echo "no 4.x variants"; exit 0; fi; \
	if [ "$$ver" -lt 4 ]; then echo "SKIP: apparmor_parser $$ver.x < 4.0"; exit 0; fi; \
	for p in $(PROFILES_V4); do \
	  $(PARSER) -Q -K $$p && echo "PARSE OK: $$p" || exit 1; \
	done

clean:
	@true
