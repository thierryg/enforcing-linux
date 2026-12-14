include ../common/flags.mk

PROG := allowlist

all: $(PROG)

$(PROG): $(PROG).c ../common/seccomp_bpf.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

run: $(PROG)
	./$(PROG)

clean:
	rm -f $(PROG)

.PHONY: all run clean
