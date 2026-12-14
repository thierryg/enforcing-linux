# Build lks-procstatus with the project's strict hardening flags (CONTRIBUTING §5).
# GCC 11 on the lab host supports _FORTIFY_SOURCE=3 only partially; =2 is used when
# the compiler is older than GCC 12.
CC      ?= cc
FORTIFY := $(shell $(CC) -dumpversion 2>/dev/null | awk -F. '{print ($$1 >= 12) ? 3 : 2}')
CFLAGS  ?= -std=c11 -Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=$(FORTIFY) \
           -fstack-protector-strong -fPIE
LDFLAGS ?= -pie -Wl,-z,relro,-z,now

all: lks-procstatus

lks-procstatus: lks-procstatus.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

test: lks-procstatus
	./lks-procstatus
	./lks-procstatus --json | python3 -m json.tool >/dev/null && echo "json ok"
	setpriv --no-new-privs ./lks-procstatus | grep -q 'no_new_privs 1' && echo "nnp ok"

clean:
	rm -f lks-procstatus

.PHONY: all test clean
