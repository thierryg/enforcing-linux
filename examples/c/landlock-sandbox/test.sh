#!/usr/bin/env bash
# Functional test for landlock-sandbox. Unprivileged; creates and removes a
# private temporary directory only.
set -euo pipefail

SB=${1:-./landlock-sandbox}
WORK=$(mktemp -d)
SECRET_DIR=$(mktemp -d)
trap 'rm -rf "$WORK" "$SECRET_DIR"' EXIT
echo "top secret" > "$SECRET_DIR/secret.txt"

pass=0; fail=0
check() { # check <description> <expected: ok|deny> <command...>
    local desc=$1 want=$2; shift 2
    local out rc=0
    out=$("$@" 2>&1) || rc=$?
    if { [[ $want == ok && $rc -eq 0 ]] || [[ $want == deny && $rc -ne 0 ]]; }; then
        printf 'PASS  %-58s (rc=%d)\n' "$desc" "$rc"; pass=$((pass + 1))
    else
        printf 'FAIL  %-58s (rc=%d) %s\n' "$desc" "$rc" "$out"; fail=$((fail + 1))
    fi
}

# Minimal read-only view of the system needed to run bash and coreutils.
RO=(--ro /usr --ro /bin --ro /lib --ro /etc --ro /proc --ro /dev/null)
[[ -e /lib64 ]] && RO+=(--ro /lib64)
RW=(--rw "$WORK" --rw /dev/null)

"$SB" --abi
abi=$("$SB" --abi | awk '/ABI/{print $3}')

check "read /etc/hostname (allowed by --ro /etc)"       ok   "$SB" "${RO[@]}" -- cat /etc/hostname
check "read secret outside the ruleset"                 deny "$SB" "${RO[@]}" -- cat "$SECRET_DIR/secret.txt"
check "write a file beneath --rw dir"                   ok   "$SB" "${RO[@]}" "${RW[@]}" -- sh -c "echo hi > '$WORK/f' && cat '$WORK/f'"
check "write a file in /etc (read-only rule)"           deny "$SB" "${RO[@]}" "${RW[@]}" -- sh -c "echo x > /etc/landlock-test"
check "mkdir beneath --rw dir"                          ok   "$SB" "${RO[@]}" "${RW[@]}" -- mkdir "$WORK/d"
# shellcheck disable=SC2016  # expanded inside the sandboxed shell on purpose
check "write to /tmp (not granted)"                     deny "$SB" "${RO[@]}" -- sh -c 'echo x > "$(mktemp -u /tmp/ll.XXXXXX)"'

if (( abi >= 4 )); then
    # A denied connect fails with EACCES before any packet leaves; an allowed
    # connect to a closed port fails with ECONNREFUSED.  Distinguish them.
    check "connect TCP/1 (no rule) -> EACCES"           deny "$SB" "${RO[@]}" --connect-tcp 9 -- \
        bash -c 'exec 3<>/dev/tcp/127.0.0.1/1'
    out=$("$SB" "${RO[@]}" --connect-tcp 1 -- bash -c 'exec 3<>/dev/tcp/127.0.0.1/1' 2>&1 || true)
    if [[ $out == *"refused"* ]]; then
        printf 'PASS  %-58s\n' "connect TCP/1 allowed by rule -> ECONNREFUSED"; pass=$((pass + 1))
    else
        printf 'FAIL  %-58s %s\n' "connect TCP/1 allowed by rule -> ECONNREFUSED" "$out"; fail=$((fail + 1))
    fi
    out=$("$SB" "${RO[@]}" --connect-tcp 9 -- bash -c 'exec 3<>/dev/tcp/127.0.0.1/1' 2>&1 || true)
    if [[ $out == *"ermission denied"* ]]; then
        printf 'PASS  %-58s\n' "connect TCP/1 without rule reports EACCES"; pass=$((pass + 1))
    else
        printf 'FAIL  %-58s %s\n' "connect TCP/1 without rule reports EACCES" "$out"; fail=$((fail + 1))
    fi
    if command -v python3 >/dev/null; then
        check "bind 127.0.0.1:47123 allowed by --bind-tcp"  ok "$SB" "${RO[@]}" --bind-tcp 47123 -- \
            python3 -I -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",47123))'
        check "bind 127.0.0.1:47124 without rule"             deny "$SB" "${RO[@]}" --bind-tcp 47123 -- \
            python3 -I -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",47124))'
    fi
else
    echo "SKIP  TCP tests (ABI $abi < 4)"
fi

if (( abi >= 6 )); then
    check "signal parent shell from scoped sandbox"     deny "$SB" "${RO[@]}" --scope -- kill -0 $$
else
    out=$("$SB" "${RO[@]}" --scope -- true 2>&1 || true)
    printf 'INFO  --scope on ABI %s degrades: %s\n' "$abi" "$out"
    check "--scope --strict refuses on ABI < 6"         deny "$SB" "${RO[@]}" --scope --strict -- true
fi

echo "summary: $pass passed, $fail failed"
(( fail == 0 ))
