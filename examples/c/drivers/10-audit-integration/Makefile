# SPDX-License-Identifier: GPL-2.0
# Out-of-tree Kbuild makefile (lab example 10).
#   make            build the module and the user-space test program(s)
#   make modules    == make -C /lib/modules/$(uname -r)/build M=$PWD modules
#   make W=1        extra compiler warnings (used for validation)
#   make clean

ifneq ($(KERNELRELEASE),)
obj-m := lks_audit.o
# The tracepoint header is included from $(src) via TRACE_INCLUDE_PATH.
CFLAGS_lks_audit.o := -I$(src)
else
KDIR ?= /lib/modules/$(shell uname -r)/build
UCC ?= gcc
# CONTRIBUTING.md section 5 flags. _FORTIFY_SOURCE=3 needs GCC >= 12 and
# glibc >= 2.34; the lab host default compiler is GCC 11, hence 2.
# -U first: Ubuntu and other distro GCCs predefine _FORTIFY_SOURCE.
FORTIFY ?= 2
UCFLAGS := -Wall -Wextra -Werror -O2 -U_FORTIFY_SOURCE \
	   -D_FORTIFY_SOURCE=$(FORTIFY) \
	   -fstack-protector-strong -fPIE
ULDFLAGS := -pie -Wl,-z,relro,-z,now
ULDLIBS :=
TESTS := test_audit

all: modules $(TESTS)

modules:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

test_%: test_%.c $(wildcard *.h)
	$(UCC) $(UCFLAGS) -o $@ $< $(ULDFLAGS) $(ULDLIBS)

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
	rm -f $(TESTS)

.PHONY: all modules clean
endif
