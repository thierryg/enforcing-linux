include ../common/flags.mk

PROG := tsync

all: $(PROG)

$(PROG): $(PROG).c ../common/seccomp_bpf.h
	$(CC) $(CFLAGS) -pthread -o $@ $< $(LDFLAGS) -pthread

run: $(PROG)
	./$(PROG)

clean:
	rm -f $(PROG)

.PHONY: all run clean
