# GCC 11/glibc 2.35 do not support _FORTIFY_SOURCE=3; use FORTIFY_LEVEL=3 on GCC >= 12.
CC            ?= gcc
FORTIFY_LEVEL ?= 2
CFLAGS        ?= -O2
CFLAGS        += -std=gnu11 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=$(FORTIFY_LEVEL) \
                 -fstack-protector-strong -fPIE
LDFLAGS       += -pie -Wl,-z,relro,-z,now

all: lsm_info
lsm_info: lsm_info.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)
run: lsm_info
	./lsm_info
clean:
	rm -f lsm_info
.PHONY: all run clean
