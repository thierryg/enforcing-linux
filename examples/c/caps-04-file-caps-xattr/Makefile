# Strict flags from CONTRIBUTING.md section 5.
# GCC 11 (Ubuntu 22.04) does not implement _FORTIFY_SOURCE=3 (needs GCC 12+),
# so level 2 is used; set FORTIFY=3 on newer toolchains.
CC      ?= gcc
FORTIFY ?= 2
CFLAGS  ?= -O2
CFLAGS  += -std=gnu11 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=$(FORTIFY) \
           -fstack-protector-strong -fPIE -I../caps-common
LDFLAGS += -pie -Wl,-z,relro,-z,now

PROG := filecaps

all: $(PROG)

$(PROG): $(PROG).c ../caps-common/caps_common.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

demo: $(PROG)
	./demo.sh

run: $(PROG)
	./$(PROG) /usr/bin/ping /bin/ls

clean:
	rm -f $(PROG)

.PHONY: all run demo clean
