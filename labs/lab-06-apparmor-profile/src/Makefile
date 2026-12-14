# LKS lab 06 - build the demo program.
CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -Wformat=2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
LDFLAGS ?= -pie -Wl,-z,relro,-z,now

lab06-fetch: lab06-fetch.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

clean:
	rm -f lab06-fetch

.PHONY: clean
