# libseccomp variants. Needs the libseccomp development package:
#   Debian/Ubuntu: libseccomp-dev   RHEL/Fedora: libseccomp-devel
#   SUSE: libseccomp-devel          Arch: libseccomp   Alpine: libseccomp-dev
#
# Without root you can build against headers extracted from the .deb:
#   apt-get download libseccomp-dev && dpkg-deb -x libseccomp-dev_*.deb ./ls
#   make LIBSECCOMP_INC=./ls/usr/include LDLIBS=-l:libseccomp.so.2
include ../common/flags.mk

LIBSECCOMP_INC ?=
ifneq ($(LIBSECCOMP_INC),)
CFLAGS += -isystem $(LIBSECCOMP_INC)
endif
LDLIBS ?= -lseccomp

PROGS := allowlist_ls notify_ls

all: $(PROGS)

%: %.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

run: $(PROGS)
	./allowlist_ls && ./notify_ls

clean:
	rm -f $(PROGS)

.PHONY: all run clean
