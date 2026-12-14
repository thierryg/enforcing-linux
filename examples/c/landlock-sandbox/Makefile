# landlock-sandbox - unprivileged Landlock sandboxer
# GCC 11 / glibc 2.35 (Ubuntu 22.04) do not support _FORTIFY_SOURCE=3
# (needs GCC >= 12 and glibc >= 2.34 with __builtin_dynamic_object_size),
# so FORTIFY_LEVEL defaults to 2 here; use `make FORTIFY_LEVEL=3` on newer
# toolchains.
CC            ?= gcc
FORTIFY_LEVEL ?= 2
CFLAGS        ?= -O2
CFLAGS        += -std=gnu11 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=$(FORTIFY_LEVEL) \
                 -fstack-protector-strong -fPIE
LDFLAGS       += -pie -Wl,-z,relro,-z,now

BIN := landlock-sandbox

.PHONY: all clean test

all: $(BIN)

$(BIN): landlock-sandbox.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

test: $(BIN)
	./test.sh ./$(BIN)

clean:
	rm -f $(BIN)
