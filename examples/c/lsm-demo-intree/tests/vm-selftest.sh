#!/usr/bin/env bash
# [LAB ONLY] [ROOT REQUIRED: writing the enforcer policy needs CAP_MAC_ADMIN]
# Functional test for the enforcer LSM. Run INSIDE a disposable QEMU guest
# booted from a kernel built with the enforcer series. It changes LSM state
# (policy, mode) until reboot. It refuses to run if enforcer is not active.
#
# NOT EXECUTED by the authors (no lab VM run recorded); see README.
set -euo pipefail

sec=/sys/kernel/security
dir=$sec/enforcer
pass=0
failc=0

ok()   { echo "PASS: $*"; pass=$((pass + 1)); }
bad()  { echo "FAIL: $*"; failc=$((failc + 1)); }

grep -qw enforcer "$sec/lsm" || { echo "enforcer not in $sec/lsm" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "run as root inside the lab VM" >&2; exit 2; }
grep -q locked "$dir/mode" && { echo "enforcer is locked; reboot first" >&2; exit 2; }

# The scratch dir must allow exec (not a noexec /tmp).
work=$(mktemp -d /root/enforcer-test.XXXXXX)
trap 'rm -rf -- "$work"' EXIT

# A private copy of a shell acts as the "confining" binary; a second copy
# is the exec-denied binary. Copies have their own inodes.
cp /bin/sh "$work/confined-sh"
cp /bin/true "$work/denied-true"
echo secret > "$work/secret"
chmod 0644 "$work/secret"

cat > "$work/policy" <<POL
deny_exec $work/denied-true
confine $work/confined-sh
deny_open $work/secret
deny_connect 127.0.0.2/32 9
deny_modreq confined
POL
if cat "$work/policy" > "$dir/policy"; then ok "policy loaded"; else bad "policy load"; fi

echo permissive > "$dir/mode"
if "$work/denied-true"; then ok "permissive: exec allowed"; else bad "permissive exec"; fi

echo enforcing > "$dir/mode"
if "$work/denied-true" 2>/dev/null; then bad "deny_exec not enforced"
else ok "deny_exec enforced"; fi

if cat "$work/secret" >/dev/null; then ok "unconfined open allowed"; else bad "unconfined open"; fi
if "$work/confined-sh" -c "cat $work/secret" 2>/dev/null; then
	bad "deny_open not enforced for confined task"
else ok "deny_open enforced for confined task"; fi

# Confined task may not signal an unconfined one.
sleep 30 & victim=$!
if "$work/confined-sh" -c "kill -0 $victim" 2>/dev/null; then
	bad "task_kill not enforced"
else ok "task_kill enforced"; fi
kill "$victim" 2>/dev/null || true

# Confined task may not read /proc/<unconfined>/environ (ptrace READ).
if "$work/confined-sh" -c "cat /proc/1/environ" >/dev/null 2>&1; then
	bad "ptrace_access_check not enforced"
else ok "ptrace_access_check enforced"; fi

# Confined task may not connect to 127.0.0.2:9 (needs bash /dev/tcp: use bash copy).
cp /bin/bash "$work/confined-bash"
printf 'confine %s\n' "$work/confined-bash" >> "$work/policy"
cat "$work/policy" > "$dir/policy"
if "$work/confined-bash" -c "exec 3<>/dev/tcp/127.0.0.2/9" 2>"$work/err"; then
	bad "deny_connect not enforced"
elif grep -qi 'permission denied' "$work/err"; then ok "deny_connect enforced (EACCES)"
else bad "connect failed for another reason: $(cat "$work/err")"; fi

# Unprivileged write must fail with EPERM.
if command -v setpriv >/dev/null; then
	if setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all \
		sh -c "echo permissive > $dir/mode" 2>/dev/null; then
		bad "unprivileged mode write accepted"
	else ok "unprivileged mode write rejected"; fi
fi

cat "$dir/stats"
echo permissive > "$dir/mode"
echo "passed=$pass failed=$failc"
[ "$failc" -eq 0 ]
