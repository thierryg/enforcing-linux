# SPDX-License-Identifier: GPL-2.0
# Lab 09 - build the trivial module. Signing is done by ../run.sh (or by hand,
# see README section 7), never by this Makefile, so that the private key is
# not referenced from a build file.
ifneq ($(KERNELRELEASE),)
obj-m := lab09_hello.o
else
KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

.PHONY: all clean
all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
endif
