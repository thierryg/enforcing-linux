# SPDX-License-Identifier: MIT
# Build demo.c with and without hardening (GCC and Clang), plus a Rust binary,
# then inspect every result with elf-check.sh.
#
#   make            build all variants
#   make check      table of ELF properties
#   make run        exercise the runtime protections (expected aborts)
#   make clean
#
# Toolchain notes (lab host: GCC 11.4, Clang 14, glibc 2.35, rustc 1.75):
#  * _FORTIFY_SOURCE=3 needs __builtin_dynamic_object_size: GCC >= 12 or
#    Clang >= 9, and glibc >= 2.34. GCC 11 therefore uses level 2 here.
#  * -fcf-protection=full emits ENDBR64 and marks the ELF IBT|SHSTK. The CPU
#    and kernel must also support it: user-space shadow stacks need
#    Linux >= 6.6 (x86_64, CONFIG_X86_USER_SHADOW_STACK) and glibc >= 2.39
#    with GLIBC_TUNABLES=glibc.cpu.x86_shstk=on|permissive. IBT is not
#    enforced for user space by upstream Linux.
#  * Clang CFI (-fsanitize=cfi) requires LTO and -fvisibility=hidden.

CC_GCC   ?= gcc
CC_CLANG ?= clang
RUSTC    ?= rustc

WARN := -Wall -Wextra -Werror -Wformat=2 -Wformat-security -Werror=format-security

# Deliberately weak: every protection that a modern distribution enables by
# default is switched off. Never ship this.
PLAIN_CFLAGS  := -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -fno-stack-protector \
                 -fno-PIE -fcf-protection=none -fno-stack-clash-protection
PLAIN_LDFLAGS := -no-pie -Wl,-z,norelro -Wl,-z,lazy -Wl,-z,execstack

# Hardened (GCC 11): the CONTRIBUTING.md baseline, with FORTIFY level 2.
HARD_CFLAGS   := -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 \
                 -fstack-protector-strong -fstack-clash-protection \
                 -fcf-protection=full -fPIE -D_GLIBCXX_ASSERTIONS
HARD_LDFLAGS  := -pie -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack \
                 -Wl,-z,defs -Wl,--as-needed

# Clang 14 supports FORTIFY level 3.
CLANG_CFLAGS  := -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
                 -fstack-protector-strong -fstack-clash-protection \
                 -fcf-protection=full -fPIE
# Clang forward-edge CFI: needs LTO; with the gold linker the LLVM plugin is used.
CFI_CFLAGS    := $(CLANG_CFLAGS) -flto -fvisibility=hidden -fsanitize=cfi
CFI_LDFLAGS   := $(HARD_LDFLAGS) -flto -fuse-ld=gold -fsanitize=cfi

BINS := demo-plain demo-hardened demo-clang demo-clang-cfi demo-runpath rust-demo-default rust-demo-hardened

.PHONY: all check run clean
all: $(BINS)

demo-plain: demo.c
	$(CC_GCC) $(WARN) $(PLAIN_CFLAGS) -o $@ $< $(PLAIN_LDFLAGS)

demo-hardened: demo.c
	$(CC_GCC) $(WARN) $(HARD_CFLAGS) -o $@ $< $(HARD_LDFLAGS)

demo-clang: demo.c
	$(CC_CLANG) $(WARN) $(CLANG_CFLAGS) -o $@ $< $(HARD_LDFLAGS)

demo-clang-cfi: demo.c
	$(CC_CLANG) $(WARN) $(CFI_CFLAGS) -o $@ $< $(CFI_LDFLAGS)

# Anti-example: a RUNPATH relative to the current directory is a library
# hijacking vector (any writable CWD can supply libc-named objects).
demo-runpath: demo.c
	$(CC_GCC) $(WARN) $(HARD_CFLAGS) -o $@ $< $(HARD_LDFLAGS) -Wl,-rpath,./lib -Wl,--enable-new-dtags

rust-demo-default: rust-demo/src/main.rs
	$(RUSTC) --edition 2021 -C opt-level=2 -o $@ $<

# Rust on x86_64-unknown-linux-gnu already produces PIE, NX, full RELRO.
# overflow-checks turns integer overflow into a panic in release builds.
# relro-level, stack-protector and cf-protection exist only as unstable -Z
# options (nightly) in rustc 1.75; full RELRO is already the target default.
rust-demo-hardened: rust-demo/src/main.rs
	$(RUSTC) --edition 2021 -C opt-level=2 -C overflow-checks=on \
	  -C panic=abort -C link-arg=-Wl,-z,noexecstack -C link-arg=-Wl,-z,now -o $@ $<

check: all
	./elf-check.sh $(BINS)

run: all
	./run-demo.sh

clean:
	rm -f $(BINS)
