# SPDX-License-Identifier: GPL-2.0
# Out-of-tree Kbuild makefile (lab example 01).
# Kernel part:  make modules     (== make -C /lib/modules/$(uname -r)/build M=$PWD)
# User part:    make test_minimal

ifneq ($(KERNELRELEASE),)
obj-m := lks_minimal.o
else
KDIR ?= /lib/modules/$(shell uname -r)/build
UCC ?= gcc
# CONTRIBUTING.md section 5 flags. _FORTIFY_SOURCE=3 needs GCC >= 12 and
# glibc >= 2.34; the lab host compiles user space with GCC 11, hence 2.
FORTIFY ?= 2
UCFLAGS := -Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=$(FORTIFY) \
	   -fstack-protector-strong -fPIE
ULDFLAGS := -pie -Wl,-z,relro,-z,now
TESTS := test_minimal

all: modules $(TESTS)

modules:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

test_%: test_%.c
	$(UCC) $(UCFLAGS) -o $@ $< $(ULDFLAGS)

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
	rm -f $(TESTS)

.PHONY: all modules clean
endif
