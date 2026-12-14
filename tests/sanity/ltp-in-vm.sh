#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# ltp-in-vm.sh -- build and run the Linux Test Project (LTP) safely, in a
# disposable VM. [LAB ONLY] for the "run" mode.
#
# LTP's own README: "LTP tests shouldn't run in production systems."
# Several suites (I/O stress, OOM, fault injection with kirk -F) are designed
# to find -- or cause -- kernel problems.
#
# Modes:
#   build  Clone/compile LTP from source and install it under --prefix
#          (default $HOME/ltp-install). User-space build; no root needed.
#   run    Run LTP suites with kirk (falls back to runltp) *in the current
#          system*. Guarded: refuses on bare metal or in a container unless
#          --i-am-in-a-lab-vm is given. Most suites need root inside the VM.
#   vng    Boot a kernel with virtme-ng and execute "run" in that VM. The
#          host root filesystem is read-only in the guest; only --results is
#          writable. Unprivileged on the host.
#
# Examples:
#   tests/sanity/ltp-in-vm.sh build --src ~/src/ltp --prefix ~/ltp-install
#   tests/sanity/ltp-in-vm.sh vng --kernel /boot/vmlinuz-$(uname -r) \
#       --prefix ~/ltp-install --suites "syscalls cve" --results /tmp/ltp-res
#   # inside a lab VM:
#   ./ltp-in-vm.sh run --prefix /opt/ltp --suites "syscalls capability"
#
# Exit codes: 0 no failures, 1 test failures, 2 setup error,
#             3 refused by the lab guard, 64 usage error.

set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/sanity/lib-vm-guard.sh
source "$HERE/lib-vm-guard.sh"

# runtest/ files verified in the LTP master tree. Security-relevant picks:
# syscalls (incl. many CVE regressions), cve, capability, containers
# (namespaces), controllers (cgroups), ima, smack (needs Smack LSM).
DEFAULT_SUITES="syscalls cve capability containers"
LTP_GIT="https://github.com/linux-test-project/ltp.git"

MODE="" SRC="" PREFIX="$HOME/ltp-install" SUITES="$DEFAULT_SUITES" RESULTS="" SKIPFILE=""
KERNEL="" ALLOW=0 DRY=0 SUITE_TIMEOUT="" VNG_MEM="4G" VNG_CPUS="2" JOBS="$(nproc 2>/dev/null || echo 2)"

usage() {
	sed -n '3,30p' "$0" | sed 's/^# \{0,1\}//'
	cat <<EOF

Options:
  --src DIR             LTP source checkout (build; cloned if missing)
  --prefix DIR          LTP install prefix [default: \$HOME/ltp-install]
  --suites "A B"        runtest suites [default: $DEFAULT_SUITES]
  --skip-file FILE      tests to skip (kirk --skip-file / runltp -S)
  --suite-timeout S     kirk --suite-timeout
  --results DIR         output directory [default: ./ltp-results-<date>]
  --kernel PATH         kernel image or tree for vng --run [default: host kernel]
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
			--src) SRC=${2:?}; shift ;;
			--prefix) PREFIX=${2:?}; shift ;;
			--suites) SUITES=${2:?}; shift ;;
			--skip-file) SKIPFILE=${2:?}; shift ;;
			--suite-timeout) SUITE_TIMEOUT=${2:?}; [[ "$SUITE_TIMEOUT" =~ ^[0-9]+$ ]] || die 64 "--suite-timeout needs seconds"; shift ;;
			--results) RESULTS=${2:?}; shift ;;
			--kernel) KERNEL=${2:?}; shift ;;
			--memory) VNG_MEM=${2:?}; shift ;;
			--cpus) VNG_CPUS=${2:?}; shift ;;
			--dry-run) DRY=1 ;;
			--i-am-in-a-lab-vm) ALLOW=1 ;;
			-h|--help) usage; exit 0 ;;
			*) die 64 "unknown option: $1" ;;
		esac
		shift
	done
	[[ -n "$RESULTS" ]] || RESULTS="$PWD/ltp-results-$(date +%Y%m%d-%H%M%S)"
}

do_build() {
	[[ -n "$SRC" ]] || SRC="$PWD/ltp"
	if [[ ! -d "$SRC/.git" && ! -f "$SRC/configure.ac" ]]; then
		run git clone --depth 1 --recurse-submodules "$LTP_GIT" "$SRC"
	fi
	# Build steps from LTP doc/users/quick_start.rst; --prefix keeps the
	# install unprivileged (the upstream default is /opt/ltp).
	run make -C "$SRC" autotools
	( cd "$SRC" && run ./configure --prefix="$PREFIX" )
	run make -C "$SRC" -j"$JOBS"
	run make -C "$SRC" install
	printf 'LTP installed in %s (runner: %s/kirk or %s/runltp)\n' "$PREFIX" "$PREFIX" "$PREFIX" >&2
}

do_run() {
	lab_guard "$ALLOW"
	[[ -d "$PREFIX/runtest" ]] || die 2 "no LTP install in $PREFIX (use 'build' first)"
	[[ $EUID -eq 0 ]] || printf 'note: not root inside the VM; many LTP tests will report TCONF.\n' >&2
	mkdir -p "$RESULTS"
	{ uname -a; cat /proc/sys/kernel/tainted; } >"$RESULTS/kernel.txt" 2>/dev/null || true
	local rc=0 s
	for s in $SUITES; do [[ -f "$PREFIX/runtest/$s" ]] || die 2 "unknown suite '$s' (no $PREFIX/runtest/$s)"; done
	export LTPROOT="$PREFIX"
	if [[ -x "$PREFIX/kirk" ]]; then
		# shellcheck disable=SC2206  # suite names are single words by design
		local -a args=(--run-suite $SUITES --json-report "$RESULTS/kirk-report.json" --tmp-dir "$RESULTS/tmp" --no-colors)
		[[ -n "$SKIPFILE" ]] && args+=(--skip-file "$SKIPFILE")
		[[ -n "$SUITE_TIMEOUT" ]] && args+=(--suite-timeout "$SUITE_TIMEOUT")
		mkdir -p "$RESULTS/tmp"
		run "$PREFIX/kirk" "${args[@]}" 2>&1 | tee "$RESULTS/kirk.log" || rc=$?
	elif [[ -x "$PREFIX/runltp" ]]; then
		# Legacy runner, kept for old LTP releases.
		local -a args=(-f "${SUITES// /,}" -l "$RESULTS/runltp.log" -o "$RESULTS/runltp.out" -d "$RESULTS")
		[[ -n "$SKIPFILE" ]] && args+=(-S "$SKIPFILE")
		run "$PREFIX/runltp" "${args[@]}" || rc=$?
	else
		die 2 "neither kirk nor runltp found in $PREFIX"
	fi
	(( DRY )) && return 0
	printf 'taint_after=%s\n' "$(cat /proc/sys/kernel/tainted 2>/dev/null || echo '?')" >>"$RESULTS/kernel.txt"
	if [[ -f "$RESULTS/kirk-report.json" ]]; then
		printf 'LTP result counts (kirk JSON report):\n' | tee "$RESULTS/summary.txt"
		grep -oE '"status": *"[a-z]+"' "$RESULTS/kirk-report.json" | sed 's/.*"\([a-z]*\)"$/\1/' | sort | uniq -c | tee -a "$RESULTS/summary.txt"
		grep -qE '"status": *"(fail|brok)"' "$RESULTS/kirk-report.json" && rc=1
	fi
	printf 'results: %s\n' "$RESULTS" >&2
	(( rc == 0 )) || return 1
}

do_vng() {
	command -v vng >/dev/null || die 2 "virtme-ng (vng) not found"
	[[ -d "$PREFIX/runtest" ]] || die 2 "no LTP install in $PREFIX (use 'build' first)"
	mkdir -p "$RESULTS"
	local inner
	inner="$(printf '%q ' "$HERE/ltp-in-vm.sh" run --prefix "$PREFIX" --suites "$SUITES" --results "$RESULTS")"
	[[ -n "$SKIPFILE" ]] && inner+=" --skip-file $(printf '%q' "$SKIPFILE")"
	[[ -n "$SUITE_TIMEOUT" ]] && inner+=" --suite-timeout $SUITE_TIMEOUT"
	local -a runarg=(--run)
	[[ -n "$KERNEL" ]] && runarg=(--run "$KERNEL")
	run vng "${runarg[@]}" --user root --memory "$VNG_MEM" --cpus "$VNG_CPUS" \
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
