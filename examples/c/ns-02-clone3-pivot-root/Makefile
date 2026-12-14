# Makefile - ns-02-clone3-pivot-root
# Strict flags from CONTRIBUTING.md §5. GCC 11 / glibc 2.35 (lab host) do not
# implement _FORTIFY_SOURCE=3 (GCC >= 12 needed), so the default here is 2.
# Override with: make FORTIFY=3
CC      ?= cc
FORTIFY ?= 2
CFLAGS  ?= -O2
CFLAGS  += -Wall -Wextra -Werror -std=gnu11 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=$(FORTIFY) \
           -fstack-protector-strong -fPIE -fstack-clash-protection
LDFLAGS += -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack

PROG := ns_pivot

.PHONY: all run clean
all: $(PROG)

$(PROG): $(PROG).c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

run: $(PROG)
	./$(PROG)

clean:
	rm -f $(PROG)
