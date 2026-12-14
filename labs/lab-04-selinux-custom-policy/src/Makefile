# LKS lab 04 - build the daemon and the SELinux policy module.
CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -Wformat=2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
LDFLAGS ?= -pie -Wl,-z,relro,-z,now
SEMAKE  := /usr/share/selinux/devel/Makefile

all: lab04d lab04d.pp

lab04d: lab04d.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

# The selinux-policy-devel Makefile runs m4 with the reference-policy
# support macros and checkmodule/semodule_package, producing lab04d.pp.
lab04d.pp: lab04d.te lab04d.fc lab04d.if
	$(MAKE) -f $(SEMAKE) lab04d.pp

clean:
	rm -f lab04d lab04d.pp
	rm -rf tmp

.PHONY: all clean
