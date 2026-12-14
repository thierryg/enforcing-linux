# Validate every AppArmor example (parse-only, unprivileged, no kernel load).
SUBDIRS := $(sort $(wildcard [0-9][0-9]-*/))

.PHONY: all check check-v4

all: check

check check-v4:
	@set -e; for d in $(SUBDIRS); do echo "== $$d"; $(MAKE) -s -C $$d $@; done
