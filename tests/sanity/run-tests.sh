#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Plain-Bash test harness for scripts/sanity/lks-sanity (no bats needed).
# Output is TAP 13, so it plugs into any TAP consumer (prove, CI parsers).
#
#   tests/sanity/run-tests.sh            # run all tests
#   tests/sanity/run-tests.sh -k taint   # only tests whose name matches
#
# The tests use the LKS_SANITY_PROC / LKS_SANITY_SYS / LKS_SANITY_DMESG_FILE
# hooks to feed synthetic /proc, /sys and kernel-log fixtures, so they are
# deterministic, unprivileged and read-only with respect to the host.

set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$HERE/../.." && pwd)"
SUT="$ROOT/scripts/sanity/lks-sanity"
FILTER=""
[[ "${1:-}" == "-k" && -n "${2:-}" ]] && FILTER=$2

WORK=$(mktemp -d "${TMPDIR:-/tmp}/lks-sanity-tests.XXXXXX")
trap 'rm -rf -- "$WORK"' EXIT

N=0 FAILED=0
declare -a TESTS=()

# --------------------------------------------------------------- helpers --
t() { TESTS+=("$1"); }                       # register a test function
ok() { N=$((N + 1)); printf 'ok %d - %s\n' "$N" "$1"; }
not_ok() { N=$((N + 1)); FAILED=$((FAILED + 1)); printf 'not ok %d - %s\n' "$N" "$1"; [[ -n "${2:-}" ]] && printf '%s\n' "$2" | sed 's/^/  # /'; return 0; }
skip() { N=$((N + 1)); printf 'ok %d - %s # SKIP %s\n' "$N" "$1" "$2"; }

# run_sut VAR_PREFIX args... : captures stdout in OUT and exit code in RC
run_sut() { RC=0; OUT=$("$SUT" "$@" 2>&1) || RC=$?; }

assert_rc() { local name=$1 want=$2; if [[ "$RC" == "$want" ]]; then ok "$name"; else not_ok "$name" "want exit $want, got $RC; output: ${OUT:0:600}"; fi; }
assert_match() { local name=$1 re=$2; if grep -Eq -- "$re" <<<"$OUT"; then ok "$name"; else not_ok "$name" "pattern /$re/ not found in: ${OUT:0:800}"; fi; }
assert_no_match() { local name=$1 re=$2; if ! grep -Eq -- "$re" <<<"$OUT"; then ok "$name"; else not_ok "$name" "unexpected /$re/ in: ${OUT:0:800}"; fi; }

# Build a minimal fake /proc and /sys tree.
#   mkfixture DIR TAINT [VULN_TEXT]
mkfixture() {
	local d=$1 taint=$2 vuln=${3:-"Mitigation: test"}
	mkdir -p "$d/proc/sys/kernel" "$d/proc/pressure" "$d/sys/devices/system/cpu/vulnerabilities" \
		"$d/sys/kernel/security" "$d/sys/module/module/parameters"
	printf '%s\n' "$taint" >"$d/proc/sys/kernel/tainted"
	printf 'BOOT_IMAGE=/vmlinuz root=/dev/vda1 ro\0' >"$d/proc/cmdline"
	printf 'nr_free_pages 1000\noom_kill 0\n' >"$d/proc/vmstat"
	printf 'MemTotal: 1000 kB\nHardwareCorrupted: 0 kB\n' >"$d/proc/meminfo"
	for r in cpu memory io; do
		printf 'some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n' >"$d/proc/pressure/$r"
	done
	printf '%s\n' "$vuln" >"$d/sys/devices/system/cpu/vulnerabilities/spectre_v2"
	printf 'Not affected\n' >"$d/sys/devices/system/cpu/vulnerabilities/meltdown"
	printf 'lockdown,capability,landlock,yama,apparmor' >"$d/sys/kernel/security/lsm"
	printf 'none [integrity] confidentiality\n' >"$d/sys/kernel/security/lockdown"
	printf 'Y\n' >"$d/sys/module/module/parameters/sig_enforce"
	: >"$d/dmesg.txt"
}

with_fixture() { # with_fixture DIR -- args...
	local d=$1; shift
	RC=0
	OUT=$(LKS_SANITY_PROC="$d/proc" LKS_SANITY_SYS="$d/sys" LKS_SANITY_DMESG_FILE="$d/dmesg.txt" "$SUT" --no-color "$@" 2>&1) || RC=$?
}

# ----------------------------------------------------------------- tests --
t test_syntax
test_syntax() { if bash -n "$SUT"; then ok "bash -n parses lks-sanity"; else not_ok "bash -n parses lks-sanity"; fi; }

t test_shellcheck
test_shellcheck() {
	if ! command -v shellcheck >/dev/null; then skip "shellcheck clean" "shellcheck not installed"; return; fi
	local o rc=0
	o=$(shellcheck -x "$SUT" "$HERE"/*.sh 2>&1) || rc=$?
	if (( rc == 0 )); then ok "shellcheck clean (lks-sanity + tests/sanity/*.sh)"; else not_ok "shellcheck clean" "$o"; fi
}

t test_help
test_help() { run_sut --help; assert_rc "--help exits 0" 0; assert_match "--help lists subcommands" 'kernel +taint'; }

t test_version
test_version() { run_sut --version; assert_rc "--version exits 0" 0; assert_match "--version prints version" '^lks-sanity [0-9]+\.[0-9]+\.[0-9]+$'; }

t test_usage_errors
test_usage_errors() {
	run_sut; assert_rc "no subcommand -> exit 64" 64
	run_sut frobnicate; assert_rc "unknown subcommand -> exit 64" 64
	run_sut --bogus kernel; assert_rc "unknown option -> exit 64" 64
	run_sut kernel services; assert_rc "two subcommands -> exit 64" 64
	run_sut --format xml kernel; assert_rc "bad --format -> exit 64" 64
	run_sut decode-taint abc; assert_rc "decode-taint non-integer -> exit 64" 64
}

t test_decode_taint
test_decode_taint() {
	run_sut decode-taint 0; assert_match "taint 0 -> no flags" 'flags=none severity=PASS'
	run_sut decode-taint 4097; assert_match "taint 4097 -> P+O (bits 0,12)" 'flags=PO severity=INFO'
	run_sut decode-taint 128; assert_match "taint 128 -> D is FAIL" 'flags=D severity=FAIL'
	run_sut decode-taint 512; assert_match "taint 512 -> W is WARN" 'flags=W severity=WARN'
	run_sut decode-taint 524288; assert_match "taint 524288 -> J (bit 19, fwctl)" 'flags=J severity=WARN'
	run_sut decode-taint 262144; assert_match "taint 262144 -> N (test)" 'flags=N'
	run_sut decode-taint 1048576; assert_match "bit 20 (unknown) flagged for review" 'unknown bits'
	# Every documented letter, in bit order (tainted-kernels.rst).
	run_sut decode-taint $(( (1 << 20) - 1 )); assert_match "all 20 bits decode in order" 'flags=PFSRMBUDAWCIOELKXTNJ '
}

t test_fixture_clean
test_fixture_clean() {
	local d="$WORK/clean"; mkfixture "$d" 0
	with_fixture "$d" kernel
	assert_rc "clean kernel fixture -> exit 0" 0
	assert_match "clean fixture: taint PASS" 'PASS +kernel.taint'
	assert_match "clean fixture: vulns PASS" 'PASS +kernel.cpu_vulns'
	assert_match "clean fixture: empty log PASS" 'PASS +kernel.log'
}

t test_fixture_oops
test_fixture_oops() {
	local d="$WORK/oops"; mkfixture "$d" 640   # D + W
	cat >"$d/dmesg.txt" <<'EOF'
BUG: kernel NULL pointer dereference, address: 0000000000000008
Oops: 0000 [#1] PREEMPT SMP NOPTI
WARNING: CPU: 3 PID: 1 at kernel/foo.c:42 foo+0x10/0x20
EXT4-fs error (device vda1): ext4_lookup:1855: inode #2: comm ls: deleted inode referenced
nvme0n1: I/O error, dev nvme0n1, sector 12345 op 0x0:(READ)
Out of memory: Killed process 4242 (hog) total-vm:9999kB
EOF
	with_fixture "$d" kernel
	assert_rc "oops fixture -> exit 2 (FAIL)" 2
	assert_match "oops fixture: taint FAIL with D and W" 'FAIL +kernel.taint +kernel tainted: 640 \[DW\]'
	assert_match "oops fixture: log triage counts oops" 'oops=1'
	assert_match "oops fixture: log triage counts fs error" 'fs error=1'
	assert_match "oops fixture: log triage counts i/o error" 'i/o error=1'
	assert_match "oops fixture: log triage counts OOM" 'oom=1'
}

t test_fixture_vulnerable
test_fixture_vulnerable() {
	local d="$WORK/vuln"; mkfixture "$d" 0 "Vulnerable: Retpoline without IBPB"
	with_fixture "$d" kernel
	assert_rc "vulnerable fixture -> exit 1 (WARN)" 1
	assert_match "vulnerable fixture: cpu_vulns WARN" 'WARN +kernel.cpu_vulns'
}

t test_fixture_oom_hwpoison
test_fixture_oom_hwpoison() {
	local d="$WORK/oom"; mkfixture "$d" 0
	printf 'oom_kill 3\n' >"$d/proc/vmstat"
	printf 'HardwareCorrupted: 8 kB\n' >"$d/proc/meminfo"
	with_fixture "$d" kernel
	assert_match "oom counter -> WARN" 'WARN +kernel.oom +3 OOM'
	with_fixture "$d" --skip hw.edac,hw.pcie_aer,hw.ras,hw.thermal,hw.smart hardware
	assert_match "HardwareCorrupted > 0 -> FAIL" 'FAIL +hw.memory_poison'
	assert_rc "hardware FAIL -> exit 2" 2
}

t test_fixture_edac_aer
test_fixture_edac_aer() {
	local d="$WORK/edac"; mkfixture "$d" 0
	mkdir -p "$d/sys/devices/system/edac/mc/mc0" "$d/sys/bus/pci/devices/0000:00:1c.0"
	echo 5 >"$d/sys/devices/system/edac/mc/mc0/ce_count"; echo 0 >"$d/sys/devices/system/edac/mc/mc0/ue_count"
	printf 'RxErr 2\nTOTAL_ERR_COR 2\n' >"$d/sys/bus/pci/devices/0000:00:1c.0/aer_dev_correctable"
	printf 'TOTAL_ERR_FATAL 0\n' >"$d/sys/bus/pci/devices/0000:00:1c.0/aer_dev_fatal"
	printf 'TOTAL_ERR_NONFATAL 0\n' >"$d/sys/bus/pci/devices/0000:00:1c.0/aer_dev_nonfatal"
	with_fixture "$d" --skip hw.ras,hw.thermal,hw.smart hardware
	assert_match "EDAC corrected errors -> WARN" 'WARN +hw.edac +EDAC: 5 corrected'
	assert_match "AER correctable errors -> WARN" 'WARN +hw.pcie_aer +PCIe AER: correctable=2'
}

t test_sysctl_baseline
test_sysctl_baseline() {
	local d="$WORK/sysctl"; mkfixture "$d" 0
	mkdir -p "$d/proc/sys/kernel" "$d/proc/sys/net/ipv4"
	echo 2 >"$d/proc/sys/kernel/kptr_restrict"; echo 0 >"$d/proc/sys/net/ipv4/ip_forward"
	printf '# baseline\nkernel.kptr_restrict = 2\nnet.ipv4.ip_forward = 1\n' >"$d/baseline.conf"
	with_fixture "$d" --baseline "$d/baseline.conf" kernel
	assert_match "sysctl drift detected" 'WARN +kernel.sysctl_drift +1 of 2 sysctls drifted'
	printf 'kernel.kptr_restrict=2\n' >"$d/baseline.conf"
	with_fixture "$d" --baseline "$d/baseline.conf" kernel
	assert_match "sysctl baseline match -> PASS" 'PASS +kernel.sysctl_drift'
}

t test_unreadable_klog_skips
test_unreadable_klog_skips() {
	local d="$WORK/noklog"; mkfixture "$d" 0
	RC=0
	OUT=$(LKS_SANITY_PROC="$d/proc" LKS_SANITY_SYS="$d/sys" LKS_SANITY_DMESG_FILE="$d/does-not-exist" "$SUT" --no-color kernel 2>&1) || RC=$?
	assert_match "unreadable kernel log -> SKIPPED (needs root)" 'SKIPPED +kernel.log +SKIPPED \(needs root\)'
}

t test_json_valid
test_json_valid() {
	local d="$WORK/json"; mkfixture "$d" 640
	printf 'Oops: "quoted" \\ backslash\ttab\n' >"$d/dmesg.txt"
	with_fixture "$d" --json kernel
	if command -v python3 >/dev/null; then
		if python3 -c 'import json,sys; d=json.loads(sys.stdin.read()); assert d["tool"]=="lks-sanity"; assert d["exit_code"]==2; assert any(c["id"]=="kernel.taint" and c["status"]=="FAIL" for c in d["checks"])' <<<"$OUT"; then
			ok "JSON output parses and is consistent"
		else not_ok "JSON output parses and is consistent" "$OUT"; fi
	else skip "JSON output parses" "python3 not installed"; fi
	assert_rc "JSON mode keeps exit code" 2
}

t test_skip_option
test_skip_option() {
	local d="$WORK/skip"; mkfixture "$d" 128
	with_fixture "$d" --skip kernel.taint,kernel.log kernel
	assert_no_match "--skip removes kernel.taint" 'kernel\.taint'
	assert_rc "--skip of the failing checks -> exit 0" 0
}

t test_unprivileged_root_checks_skip
test_unprivileged_root_checks_skip() {
	if [[ $EUID -eq 0 ]]; then skip "root-only checks report SKIPPED (needs root)" "running as root"; return; fi
	if ! command -v smartctl >/dev/null; then skip "smartctl check skips when unprivileged" "smartctl not installed"; return; fi
	run_sut --no-color --skip hw.edac,hw.pcie_aer,hw.memory_poison,hw.ras,hw.thermal hardware
	assert_match "smartctl check -> SKIPPED (needs root) when unprivileged" 'SKIPPED +hw.smart +SKIPPED \(needs root\)'
}

t test_live_host_readonly
test_live_host_readonly() {
	# Live run on the host: must not crash (exit 0/1/2 only), must clean up
	# its private temporary directory and must not write to its working
	# directory. Both are checked with empty sandbox directories.
	local tmp="$WORK/live-tmp" cwd="$WORK/live-cwd"
	mkdir -p "$tmp" "$cwd"
	RC=0
	OUT=$(cd "$cwd" && TMPDIR="$tmp" "$SUT" --quick --no-color kernel 2>&1) || RC=$?
	if [[ "$RC" =~ ^[012]$ ]]; then ok "live 'kernel --quick' exits 0/1/2 (got $RC)"; else not_ok "live 'kernel --quick' exits 0/1/2" "rc=$RC $OUT"; fi
	if [[ -z "$(find "$tmp" "$cwd" -mindepth 1 -print -quit)" ]]; then ok "live run left no files in TMPDIR or the working directory"
	else not_ok "live run left no files in TMPDIR or the working directory" "$(find "$tmp" "$cwd" -mindepth 1)"; fi
}

t test_dpkg_verify_parsing
test_dpkg_verify_parsing() {
	# A fake dpkg on PATH exercises the dpkg --verify parser without touching
	# the real package database. Only meaningful where os-release says Debian
	# family (the tool picks the native package manager).
	if ! grep -qE '^(ID|ID_LIKE)=.*(debian|ubuntu)' /etc/os-release 2>/dev/null; then
		skip "dpkg --verify parser" "host is not Debian-family"; return
	fi
	local bin="$WORK/fakebin"; mkdir -p "$bin"
	cat >"$bin/dpkg" <<'EOF2'
#!/bin/sh
case "$1" in
	--audit) exit 0 ;;
	--verify) printf '%s\n' '??5??????   /usr/bin/tampered' 'missing     /etc/polkit-1/x (Permission denied)' \
		'??5?????? c /etc/foo.conf' 'missing     /usr/share/doc/gone' ; exit 1 ;;
esac
exit 0
EOF2
	chmod +x "$bin/dpkg"
	RC=0; OUT=$(PATH="$bin:$PATH" "$SUT" --no-color --skip packages.reboot_required packages 2>&1) || RC=$?
	assert_match "dpkg --verify: md5 mismatch counted, 50-style paths not" 'FAIL +packages.verify +dpkg --verify: 1 non-conffile checksum mismatch\(es\), 1 missing file\(s\), 1 modified conffile'
	[[ $EUID -eq 0 ]] || assert_match "dpkg --verify: Permission denied counted as unreadable" '1 path\(s\) unreadable unprivileged'
}

t test_vm_helpers_refuse_bare_metal
test_vm_helpers_refuse_bare_metal() {
	local h rc
	for h in kselftest-in-vm.sh ltp-in-vm.sh; do
		rc=0
		# LKS_FORCE_VIRT=none simulates bare metal regardless of where we run.
		OUT=$(LKS_FORCE_VIRT=none "$HERE/$h" run 2>&1) || rc=$?
		if [[ $rc -eq 3 ]] && grep -q 'refusing' <<<"$OUT"; then ok "$h refuses to run on bare metal (exit 3)"
		else not_ok "$h refuses to run on bare metal (exit 3)" "rc=$rc $OUT"; fi
		rc=0; OUT=$("$HERE/$h" --help 2>&1) || rc=$?
		if [[ $rc -eq 0 ]]; then ok "$h --help exits 0"; else not_ok "$h --help exits 0" "$OUT"; fi
	done
}

# ------------------------------------------------------------------ main --
echo "TAP version 13"
for fn in "${TESTS[@]}"; do
	[[ -z "$FILTER" || "$fn" == *"$FILTER"* ]] || continue
	"$fn"
done
echo "1..$N"
if (( FAILED > 0 )); then echo "# FAILED $FAILED of $N" >&2; exit 1; fi
echo "# all $N passed"
