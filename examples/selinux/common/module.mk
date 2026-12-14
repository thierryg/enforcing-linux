# SPDX-License-Identifier: MIT
# Shared build logic for the SELinux policy examples (chapter 05).
#
# Each example directory sets MODULES (refpolicy-style modules: NAME.te,
# NAME.fc, NAME.if) and optionally CIL_MODULES (NAME.cil), then includes
# this file.
#
# The heavy lifting is done by the policy development Makefile shipped by
# the distribution:
#   Fedora/RHEL/CentOS Stream/Rocky/Alma/Oracle/Amazon : selinux-policy-devel
#   Debian/Ubuntu                                       : selinux-policy-dev
#   openSUSE / SLE                                      : selinux-policy-devel
# All of them install /usr/share/selinux/devel/Makefile.
#
# Building is unprivileged. Installing (semodule -i) changes the policy of
# the running system: [LAB ONLY] [ROOT REQUIRED: semodule writes the policy
# store under /var/lib/selinux and loads the new policy into the kernel].

SELINUX_DEVEL ?= /usr/share/selinux/devel/Makefile
SEMODULE      ?= semodule
PRIORITY      ?= 400

PP := $(addsuffix .pp,$(MODULES))

.PHONY: all clean install uninstall check-devel

all: check-devel $(PP)

check-devel:
	@test -f $(SELINUX_DEVEL) || { \
	  echo "error: $(SELINUX_DEVEL) not found; install selinux-policy-devel (RPM) or selinux-policy-dev (Debian/Ubuntu)" >&2; \
	  exit 1; }

%.pp: %.te %.fc %.if
	$(MAKE) -f $(SELINUX_DEVEL) $@

# [LAB ONLY] Requires CONFIRM=yes so that a stray "make install" on a
# production host does nothing.
install: all
	@if [ "$(CONFIRM)" != "yes" ]; then \
	  echo "Refusing to install: re-run as 'make install CONFIRM=yes' on a disposable lab VM (root required)."; \
	  exit 1; fi
	$(SEMODULE) -X $(PRIORITY) -i $(PP) $(addsuffix .cil,$(CIL_MODULES))

uninstall:
	@if [ "$(CONFIRM)" != "yes" ]; then \
	  echo "Refusing to uninstall without CONFIRM=yes."; exit 1; fi
	$(SEMODULE) -X $(PRIORITY) -r $(MODULES) $(CIL_MODULES)

clean:
	rm -f $(PP) *.mod *.mod.fc *.tmp
	rm -rf tmp
