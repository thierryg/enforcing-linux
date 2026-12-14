include ../../common/flags.mk

all: echod

echod: echod.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f echod

.PHONY: all clean
