#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# elf-check.sh - read-only, checksec-like inspection of ELF hardening
# properties using only binutils readelf (or llvm-readelf).
#
# Usage: elf-check.sh [-j] FILE...
#   -j   one JSON object per file instead of the table
#
# Properties reported (how each is detected):
#   PIE       ELF type DYN plus a PT_INTERP header, or DT_FLAGS_1 contains PIE
#   RELRO     PT_GNU_RELRO present -> "partial"; plus BIND_NOW/NOW -> "full"
#   NX        PT_GNU_STACK without the E flag
#   CANARY    dynamic symbol __stack_chk_fail (or __stack_chk_guard)
#   FORTIFY   number of distinct *_chk libc symbols imported
#   CET       .note.gnu.property advertises x86 IBT and/or SHSTK
#   RPATH     DT_RPATH value (deprecated, searched before LD_LIBRARY_PATH)
#   RUNPATH   DT_RUNPATH value
#   TEXTREL   DT_TEXTREL present (text relocations: writable code pages)
#
# Limits: a static binary has no dynamic symbols, so CANARY/FORTIFY may be
# reported as "no" even if the code uses them; stripped binaries still keep
# .dynsym. This tool does not prove the absence of a vulnerability.
set -euo pipefail

READELF="${READELF:-}"
if [[ -z "$READELF" ]]; then
	for c in readelf llvm-readelf eu-readelf; do
		if command -v "$c" >/dev/null 2>&1; then READELF="$c"; break; fi
	done
fi
[[ -n "$READELF" ]] || { echo "error: readelf not found (install binutils)" >&2; exit 2; }

json=0
if [[ "${1:-}" == "-j" ]]; then json=1; shift; fi
[[ $# -ge 1 ]] || { echo "usage: $0 [-j] FILE..." >&2; exit 2; }

export LC_ALL=C

check_one() {
	local f="$1" hdr ph dyn syms notes
	local pie="no" relro="no" nx="no" canary="no" fortify=0 cet="none" rpath="-" runpath="-" textrel="no"

	if ! hdr=$("$READELF" -h "$f" 2>/dev/null); then
		echo "error: $f is not an ELF file" >&2
		return 1
	fi
	ph=$("$READELF" -lW "$f" 2>/dev/null || true)
	dyn=$("$READELF" -dW "$f" 2>/dev/null || true)
	syms=$("$READELF" --dyn-syms -W "$f" 2>/dev/null || true)
	notes=$("$READELF" -nW "$f" 2>/dev/null || true)

	if grep -qE 'Type:[[:space:]]+DYN' <<<"$hdr"; then
		if grep -q 'INTERP' <<<"$ph" || grep -qE 'FLAGS_1.*PIE' <<<"$dyn"; then
			pie="yes"
		else
			pie="dso"   # shared library, PIC by construction
		fi
	elif grep -qE 'Type:[[:space:]]+EXEC' <<<"$hdr"; then
		pie="no"
	fi

	if grep -q 'GNU_RELRO' <<<"$ph"; then
		relro="partial"
		if grep -qE '\(BIND_NOW\)|FLAGS.*BIND_NOW|FLAGS_1.*NOW' <<<"$dyn"; then
			relro="full"
		fi
	fi

	local gs
	gs=$(grep 'GNU_STACK' <<<"$ph" || true)
	if [[ -z "$gs" ]]; then
		nx="unknown(no PT_GNU_STACK)"
	elif grep -qE 'RWE[[:space:]]' <<<"$gs"; then
		nx="no(execstack)"
	else
		nx="yes"
	fi

	if grep -qE '__stack_chk_fail|__stack_chk_guard' <<<"$syms"; then canary="yes"; fi
	fortify=$(grep -oE '__[a-z0-9_]+_chk' <<<"$syms" | sort -u | wc -l | tr -d ' ')

	local ibt=0 shstk=0
	grep -qE 'x86 feature:.*IBT' <<<"$notes" && ibt=1
	grep -qE 'x86 feature:.*SHSTK' <<<"$notes" && shstk=1
	if ((ibt && shstk)); then cet="IBT+SHSTK"; elif ((ibt)); then cet="IBT"; elif ((shstk)); then cet="SHSTK"; fi

	rpath=$(sed -nE 's/.*\(RPATH\).*\[(.*)\].*/\1/p' <<<"$dyn" | head -n1)
	runpath=$(sed -nE 's/.*\(RUNPATH\).*\[(.*)\].*/\1/p' <<<"$dyn" | head -n1)
	[[ -n "$rpath" ]] || rpath="-"
	[[ -n "$runpath" ]] || runpath="-"
	if grep -q '(TEXTREL)' <<<"$dyn"; then textrel="yes"; fi

	if ((json)); then
		printf '{"file":"%s","pie":"%s","relro":"%s","nx":"%s","canary":"%s","fortify_chk_symbols":%s,"cet":"%s","rpath":"%s","runpath":"%s","textrel":"%s"}\n' \
			"$f" "$pie" "$relro" "$nx" "$canary" "$fortify" "$cet" "$rpath" "$runpath" "$textrel"
	else
		printf '%-28s %-5s %-8s %-14s %-7s %-8s %-10s %-10s %-10s %-7s\n' \
			"$(basename "$f")" "$pie" "$relro" "$nx" "$canary" "$fortify" "$cet" "$rpath" "$runpath" "$textrel"
	fi
}

if ((!json)); then
	printf '%-28s %-5s %-8s %-14s %-7s %-8s %-10s %-10s %-10s %-7s\n' \
		FILE PIE RELRO NX CANARY FORTIFY CET RPATH RUNPATH TEXTREL
fi
rc=0
for f in "$@"; do
	check_one "$f" || rc=1
done
exit "$rc"
