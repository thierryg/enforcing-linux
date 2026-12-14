#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# kselftest-in-vm.sh -- build and run Linux kernel selftests (kselftest)
# safely, in a disposable VM. [LAB ONLY] for the "run" mode.
#
# Modes:
#   build  Build and install selftests from a kernel tree into a directory.
#          Pure user-space compilation; safe on any machine, no root needed.
#   run    Run installed selftests with run_kselftest.sh *in the current
#          system*. Guarded: refuses on bare metal or in a container unless
#          --i-am-in-a-lab-vm is given. Many tests need root inside the VM.
#   vng    Boot the kernel built in --kernel-src with virtme-ng (vng) and
#          execute "run" inside that ephemeral VM. The host root filesystem
#          is exposed read-only to the guest; only --results is writable.
#          Runs unprivileged on the host (needs /dev/kvm access for speed).
#
# Examples:
#   tests/sanity/kselftest-in-vm.sh build --kernel-src ~/src/linux --out /tmp/ksft
#   tests/sanity/kselftest-in-vm.sh vng --kernel-src ~/src/linux --out /tmp/ksft \
#       --results /tmp/ksft-results --targets "seccomp landlock lsm"
#   # inside a lab VM:
#   ./kselftest-in-vm.sh run --ksft-dir /tmp/ksft --targets "seccomp landlock"
#
# Exit codes: 0 all selected tests passed (SKIPs allowed), 1 test failures,
#             2 setup error, 3 refused by the lab guard, 64 usage error.

set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/sanity/lib-vm-guard.sh
source "$HERE/lib-vm-guard.sh"

# Security-relevant default collections (tools/testing/selftests/Makefile
# TARGETS, verified against mainline 7.4-rc6). bpf is deliberately not in the
# default: it needs clang/LLVM, pahole and a matching vmlinux BTF; use its own
# vmtest.sh or add it explicitly.
DEFAULT_TARGETS="seccomp landlock lsm capabilities exec mount_setattr pidfd proc"

MODE="" KSRC="" OUT="" KSFT_DIR="" RESULTS="" TARGETS="$DEFAULT_TARGETS" TIMEOUT=""
ALLOW=0 DRY=0 VNG_MEM="2G" VNG_CPUS="2" JOBS="$(nproc 2>/dev/null || echo 2)"

usage() {
	sed -n '3,27p' "$0" | sed 's/^# \{0,1\}//'
	cat <<EOF

Options:
  --kernel-src DIR      kernel source tree (build, vng)
  --out DIR             selftest install directory (build, vng) [default: DIR/ksft-install]
  --ksft-dir DIR        installed selftests containing run_kselftest.sh (run)
  --targets "A B"       kselftest collections [default: $DEFAULT_TARGETS]
  --results DIR         where logs and the TAP file go [default: ./ksft-results-<date>]
  --timeout S           per-test timeout override (run_kselftest.sh --override-timeout)
  --memory SIZE         guest memory for vng [default: $VNG_MEM]
  --cpus N              guest CPUs for vng [default: $VNG_CPUS]
  --dry-run             print the commands, do nothing
  --i-am-in-a-lab-vm    bypass the bare-metal/container refusal (run mode)
  -h, --help            this help
EOF
}

die() { printf '%s: %s\n' "$(basename -- "$0")" "$2" >&2; exit "$1"; }
run() { printf '+ %s\n' "$*" >&2; (( DRY )) || "$@"; }

parse() {
	[[ $# -gt 0 ]] || { usage; exit 64; }
	case "$1" in
		build|run|vng) MODE=$1; shift ;;
		-h|--help) usage; exit 0 ;;
		*) die 64 "unknown mode: $1 (expected build, run or vng)" ;;
	esac
	while (( $# )); do
		case "$1" in
			--kernel-src) KSRC=${2:?}; shift ;;
			--out) OUT=${2:?}; shift ;;
			--ksft-dir) KSFT_DIR=${2:?}; shift ;;
			--targets) TARGETS=${2:?}; shift ;;
			--results) RESULTS=${2:?}; shift ;;
			--timeout) TIMEOUT=${2:?}; [[ "$TIMEOUT" =~ ^[0-9]+$ ]] || die 64 "--timeout needs seconds"; shift ;;
			--memory) VNG_MEM=${2:?}; shift ;;
			--cpus) VNG_CPUS=${2:?}; shift ;;
			--dry-run) DRY=1 ;;
			--i-am-in-a-lab-vm) ALLOW=1 ;;
			-h|--help) usage; exit 0 ;;
			*) die 64 "unknown option: $1" ;;
		esac
		shift
	done
	[[ -n "$RESULTS" ]] || RESULTS="$PWD/ksft-results-$(date +%Y%m%d-%H%M%S)"
}

do_build() {
	[[ -n "$KSRC" && -f "$KSRC/tools/testing/selftests/Makefile" ]] || die 2 "--kernel-src must point to a kernel tree"
	[[ -n "$OUT" ]] || OUT="$KSRC/ksft-install"
	# Selftests compile against the tree's UAPI headers.
	run make -C "$KSRC" -j"$JOBS" headers
	run make -C "$KSRC/tools/testing/selftests" -j"$JOBS" TARGETS="$TARGETS" \
		INSTALL_PATH="$OUT" install
	printf 'Installed selftests for: %s\n -> %s\n' "$TARGETS" "$OUT" >&2
	printf 'Kernel config fragments to merge before building the test kernel:\n' >&2
	local t
	for t in $TARGETS; do
		[[ -f "$KSRC/tools/testing/selftests/$t/config" ]] && printf '  %s\n' "tools/testing/selftests/$t/config" >&2
	done
	printf "(or run 'make kselftest-merge' in the kernel tree)\n" >&2
}

do_run() {
	lab_guard "$ALLOW"
	[[ -n "$KSFT_DIR" && -x "$KSFT_DIR/run_kselftest.sh" ]] || die 2 "--ksft-dir must contain run_kselftest.sh (use 'build' first)"
	[[ $EUID -eq 0 ]] || printf 'note: not root inside the VM; many selftests will SKIP.\n' >&2
	mkdir -p "$RESULTS"
	local -a args=(--per-test-log "$RESULTS/logs")
	local t
	for t in $TARGETS; do args+=(-c "$t"); done
	[[ -n "$TIMEOUT" ]] && args+=(--override-timeout "$TIMEOUT")
	{ uname -a; cat /proc/sys/kernel/tainted; } >"$RESULTS/kernel.txt" 2>/dev/null || true
	local rc=0
	if (( DRY )); then
		run "$KSFT_DIR/run_kselftest.sh" "${args[@]}"; return 0
	fi
	( cd "$KSFT_DIR" && ./run_kselftest.sh "${args[@]}" ) 2>&1 | tee "$RESULTS/kselftest.tap" || rc=$?
	# Taint after the run tells you whether a test WARNed/oopsed the kernel.
	printf 'taint_after=%s\n' "$(cat /proc/sys/kernel/tainted 2>/dev/null || echo '?')" >>"$RESULTS/kernel.txt"
	local summary
	summary=$(awk '/^ok [0-9]+/{ if ($0 ~ /# *SKIP/) s++; else p++ } /^not ok [0-9]+/{ if ($0 ~ /# *SKIP/) s++; else f++ }
		END{printf "pass=%d fail=%d skip=%d", p, f, s}' "$RESULTS/kselftest.tap")
	printf '\nkselftest summary (top-level tests): %s\nresults: %s\n' "$summary" "$RESULTS" | tee -a "$RESULTS/summary.txt"
	[[ "$summary" == *"fail=0"* ]] && (( rc == 0 )) && return 0
	return 1
}

do_vng() {
	command -v vng >/dev/null || die 2 "virtme-ng (vng) not found: install it (see docs/30-testing-and-sanity-checks/30.1-kernel-test-suites.md)"
	[[ -n "$KSRC" ]] || die 64 "--kernel-src is required in vng mode"
	[[ -n "$OUT" ]] || OUT="$KSRC/ksft-install"
	[[ -x "$OUT/run_kselftest.sh" ]] || die 2 "no installed selftests in $OUT (run the 'build' mode first)"
	mkdir -p "$RESULTS"
	local inner
	inner="$(printf '%q ' "$HERE/kselftest-in-vm.sh" run --ksft-dir "$OUT" --targets "$TARGETS" --results "$RESULTS")"
	[[ -n "$TIMEOUT" ]] && inner+=" --timeout $TIMEOUT"
	# --run DIR boots the kernel image found in the tree; --user root gives a
	# root shell in the *guest* only; --rwdir makes only RESULTS writable.
	run vng --run "$KSRC" --user root --memory "$VNG_MEM" --cpus "$VNG_CPUS" \
		--rwdir "$RESULTS" --exec "$inner"
}

main() {
	parse "$@"
	case "$MODE" in
		build) do_build ;;
		run) do_run ;;
		vng) do_vng ;;
	esac
}

main "$@"
