#!/usr/bin/env bash
# run-tests.sh - run every seccomp example unprivileged and summarize.
# Exit status: 0 if every test printed "RESULT: OK" / behaved as expected.
set -euo pipefail
cd "$(dirname "$0")"

pass=0
fail=0

check() {
	local name=$1
	shift
	local out
	if out=$("$@" 2>&1) && grep -q "RESULT: OK" <<<"$out"; then
		printf '  %-28s PASS\n' "$name"
		pass=$((pass + 1))
	else
		printf '  %-28s FAIL\n' "$name"
		printf '%s\n' "$out" | sed 's/^/      /'
		fail=$((fail + 1))
	fi
}

expect_fail() {
	# the command must exit non-zero (blocked by the filter)
	local name=$1
	shift
	if "$@" >/dev/null 2>&1; then
		printf '  %-28s FAIL (not blocked)\n' "$name"
		fail=$((fail + 1))
	else
		printf '  %-28s PASS (blocked)\n' "$name"
		pass=$((pass + 1))
	fi
}

echo "kernel $(uname -r), $(uname -m); uid $(id -u)"
check "01 strict mode"            ./01-strict-mode/strict
check "02 allowlist + arch"       ./02-allowlist-arch/allowlist
check "03 argument filter"        ./03-arg-filter/argfilter
check "04 tsync"                  ./04-tsync-threads/tsync
check "05 user notification"      timeout 30 ./05-user-notif-supervisor/supervisor

sb=./06-sandbox-launcher/sandbox
if "$sb" -- sh -c 'grep -q "^Seccomp:[[:space:]]*2" /proc/self/status && grep -q "^NoNewPrivs:[[:space:]]*1" /proc/self/status'; then
	printf '  %-28s PASS\n' "06 sandbox: filter active"
	pass=$((pass + 1))
else
	printf '  %-28s FAIL\n' "06 sandbox: filter active"
	fail=$((fail + 1))
fi
expect_fail "06 sandbox: unshare -U"   "$sb" -- unshare -U true
expect_fail "06 sandbox: ptrace"       "$sb" -- strace -o /dev/null true
expect_fail "06 sandbox: setarch -R"   "$sb" -- setarch "$(uname -m)" -R true

echo "passed: $pass  failed: $fail"
[ "$fail" -eq 0 ]
