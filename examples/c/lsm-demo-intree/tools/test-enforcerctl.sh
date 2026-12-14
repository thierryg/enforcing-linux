#!/usr/bin/env bash
# Host-safe tests for enforcerctl: uses a scratch directory of regular files
# instead of /sys/kernel/security/enforcer. Needs no privileges.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tool="$here/enforcerctl"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

touch "$tmp/policy" "$tmp/mode" "$tmp/stats"
printf 'permissive\n' > "$tmp/mode"

cat > "$tmp/good.policy" <<POL
# comment
deny_exec /bin/sh
deny_open /etc/hostname   # trailing comment
confine /usr/bin/env
deny_connect 169.254.169.254/32
deny_connect 10.0.0.0/8 443
deny_connect fd00::/8
deny_connect ::ffff:192.0.2.1
deny_modreq confined
POL
"$tool" -d "$tmp" check "$tmp/good.policy" || fail "good policy rejected"
"$tool" -d "$tmp" load "$tmp/good.policy" || fail "load failed"
cmp -s "$tmp/good.policy" "$tmp/policy" || fail "policy not written verbatim"

bad() {
	printf '%s\n' "$1" > "$tmp/bad.policy"
	if "$tool" -d "$tmp" check "$tmp/bad.policy" 2>/dev/null; then
		fail "accepted bad rule: $1"
	fi
}
bad 'deny_exec relative/path'
bad 'deny_exec /nonexistent/enforcer-test'
bad 'deny_exec /bin/sh extra'
bad 'deny_connect 10.0.0.0/33'
bad 'deny_connect 10.0.0.256'
bad 'deny_connect fd00::/129'
bad 'deny_connect 10.0.0.1 65536'
bad 'deny_connect 10.0.0.1 -1'
bad 'deny_modreq sometimes'
bad 'allow_everything'

: > "$tmp/empty.policy"
if "$tool" -d "$tmp" check "$tmp/empty.policy" 2>/dev/null; then
	fail "accepted empty policy"
fi

"$tool" -d "$tmp" mode enforcing || fail "mode enforcing"
[ "$(cat "$tmp/mode")" = "enforcing" ] || fail "mode not written"
if "$tool" -d "$tmp" mode lock 2>/dev/null; then
	fail "lock without --yes accepted"
fi
"$tool" -d "$tmp" mode lock --yes || fail "lock --yes"
"$tool" -d "$tmp" show > /dev/null || fail "show"

echo "all enforcerctl tests passed"
