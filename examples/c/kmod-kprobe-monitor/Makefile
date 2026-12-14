# SPDX-License-Identifier: GPL-2.0-only
# Kbuild makefile. Usage: make [KDIR=/path/to/kernel/build] | make checkpatch | make clean
obj-m := kpmon.o

KDIR ?= /lib/modules/$(shell uname -r)/build
CHECKPATCH ?= $(KDIR)/scripts/checkpatch.pl

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) W=1 modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

checkpatch:
	$(CHECKPATCH) --strict --no-tree -f kpmon.c

.PHONY: all clean checkpatch
