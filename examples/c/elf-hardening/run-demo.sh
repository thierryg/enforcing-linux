#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# run-demo.sh - exercise the runtime effect of each build variant.
# Every crash below is expected and confined to the demo process.
set -euo pipefail
cd "$(dirname "$0")"

long=$(printf 'A%.0s' $(seq 1 64))

run() {
	local desc="$1"; shift
	printf '\n### %s\n$ %s\n' "$desc" "$*"
	set +e
	"$@" 2>&1 | head -n 6
	local rc=${PIPESTATUS[0]}
	set -e
	printf '[exit status %d' "$rc"
	if ((rc > 128)); then printf ', killed by signal %d (%s)' $((rc - 128)) "$(kill -l $((rc - 128)))"; fi
	printf ']\n'
}

echo "== ASLR: kernel.randomize_va_space = $(cat /proc/sys/kernel/randomize_va_space)"
run "plain: two runs, main/global fixed (no PIE)" bash -c './demo-plain info | head -2; ./demo-plain info | head -2'
run "hardened: two runs, everything moves (PIE)" bash -c './demo-hardened info | head -2; ./demo-hardened info | head -2'

run "plain, 64-byte copy into 16-byte buffer (silent corruption or SIGSEGV)" ./demo-plain copy "$long"
run "gcc hardened (FORTIFY=2 -> __strcpy_chk aborts)" ./demo-hardened copy "$long"
run "clang hardened (FORTIFY=3)" ./demo-clang copy "$long"
run "clang CFI build, same input" ./demo-clang-cfi copy "$long"
run "rust default: bounds-checked, refuses" ./rust-demo-default copy "$long"
run "rust default: u8 overflow wraps silently" ./rust-demo-default add 255
run "rust hardened: overflow-checks=on panics (panic=abort -> SIGABRT)" ./rust-demo-hardened add 255

run "LD_PRELOAD is honored for a normal (AT_SECURE=0) execution" env LD_PRELOAD=/nonexistent.so ./demo-hardened info

run "gcc hardened: mistyped indirect call is NOT detected" ./demo-hardened cfi
run "clang -fsanitize=cfi: mistyped indirect call traps (SIGILL)" ./demo-clang-cfi cfi
