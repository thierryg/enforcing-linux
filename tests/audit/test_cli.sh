#!/usr/bin/env bash
# tests/audit/test_cli.sh — black-box tests of scripts/audit/lks-audit on fixture trees.
# Unprivileged, read-only. Needs python3 (fixture builder). Usage: tests/audit/test_cli.sh
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
la=$repo/scripts/audit/lks-audit
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
pass=0 fail=0
ok()  { pass=$((pass+1)); printf 'ok   %s\n' "$1"; }
bad() { fail=$((fail+1)); printf 'FAIL %s\n' "$1"; }
assert() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
expect_rc() { # name expected-rc cmd...
    local name=$1 want=$2 rc=0; shift 2
    "$@" >"$tmp/out" 2>"$tmp/err" || rc=$?
    if [[ $rc -eq $want ]]; then ok "$name (rc=$rc)"; else bad "$name (rc=$rc, want $want): $(head -c 300 "$tmp/err")"; fi
}
for kind in good weak; do
    h=True; [[ $kind == weak ]] && h=False
    python3 -c "import sys; sys.path.insert(0, '$here'); from fixtures import build_root; from pathlib import Path; build_root(Path('$tmp/$kind'), '6.1.0-test', $h)"
done
export LKS_KERNEL_RELEASE=6.1.0-test LKS_ARCH=x86_64 LKS_HOSTNAME=test
common=(--unprivileged -q --scan-paths /etc -c 'KSC-*,NSC-*,KRN-01*,KRN-03*,SYS-00*')

expect_rc "usage error on bad option" 3 "$la" --bogus
expect_rc "usage error on bad format" 3 "$la" -f xml
expect_rc "usage error on empty selection" 3 "$la" -c 'ZZZ-*'
expect_rc "--list prints catalog" 0 "$la" --list
assert "--list contains KSC-001" grep -q 'KSC-001' "$tmp/out"
expect_rc "weak fixture -> high findings exit 2" 2 "$la" --root "$tmp/weak" "${common[@]}"
expect_rc "--fail-on critical ignores high" 0 "$la" --root "$tmp/weak" "${common[@]}" --fail-on critical
expect_rc "good fixture json (clean -> 0)" 0 "$la" --root "$tmp/good" "${common[@]}" -f json
assert "json parses and is unprivileged" python3 -c "import json; d=json.load(open('$tmp/out')); assert d['summary']['total']>20; assert d['host']['privileged'] is False"
expect_rc "csv output" 0 "$la" --root "$tmp/good" "${common[@]}" -f csv
assert "csv header" test "$(head -n1 "$tmp/out")" = id,module,severity,status,title,detail,remediation,references
expect_rc "output and log files" 0 "$la" --root "$tmp/good" "${common[@]}" -o "$tmp/r.txt" -l "$tmp/l.log"
assert "report and log written" test -s "$tmp/r.txt" -a -s "$tmp/l.log"
assert "score disclaimer present" grep -q 'not a certification' "$tmp/r.txt"
expect_rc "unwritable log -> runtime error 4" 4 "$la" --root "$tmp/good" -c KRN-001 -l /proc/forbidden.log
printf '\n%d passed, %d failed\n' "$pass" "$fail"
(( fail == 0 ))
