# Shared strict build flags for examples/seccomp (CONTRIBUTING.md section 5).
#
# _FORTIFY_SOURCE=3 needs GCC >= 12 (or Clang >= 12 with glibc >= 2.34).
# The lab host has GCC 11.4, so level 2 is selected automatically there.
CC        ?= cc
GCC_MAJOR := $(shell $(CC) -dumpversion 2>/dev/null | cut -d. -f1)
FORTIFY   := $(shell [ "$(GCC_MAJOR)" -ge 12 ] 2>/dev/null && echo 3 || echo 2)

CFLAGS  ?= -O2
CFLAGS  += -std=gnu11 -Wall -Wextra -Werror -Wshadow -Wconversion -Wno-sign-conversion \
           -D_FORTIFY_SOURCE=$(FORTIFY) -fstack-protector-strong -fPIE \
           -I$(dir $(lastword $(MAKEFILE_LIST)))
LDFLAGS += -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
