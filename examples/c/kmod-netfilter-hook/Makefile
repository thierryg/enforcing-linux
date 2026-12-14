# SPDX-License-Identifier: GPL-2.0-only
# Kbuild makefile for the nfdeny netfilter example.
# Usage: make            (builds against the running kernel's headers)
#        make KDIR=/path/to/kernel/build
#        make checkpatch
obj-m := nfdeny.o

KDIR ?= /lib/modules/$(shell uname -r)/build
CHECKPATCH ?= $(KDIR)/scripts/checkpatch.pl

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) W=1 modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

checkpatch:
	$(CHECKPATCH) --strict --no-tree -f nfdeny.c

.PHONY: all clean checkpatch
