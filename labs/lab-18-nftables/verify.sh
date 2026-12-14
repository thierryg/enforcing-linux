#!/usr/bin/env bash
# Lab 18 - read-only checks of the loaded lab table. Run as root.
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

HERE="$(dirname "$(readlink -f "$0")")"
NFT="$(command -v nft || echo /usr/sbin/nft)"
T="$(mktemp)"; trap 'rm -f "$T"' EXIT
"$NFT" list table inet lks_filter > "$T" 2>/dev/null || true

has()           { grep -qE -- "$1" "$T"; }
file_ok()       { "$NFT" -c -f "$HERE/ruleset.nft"; }
all_objects()   { [[ "$(grep -cE '^\s+(set|chain) ' "$T")" -eq 14 ]]; }   # 7 sets + 7 chains
no_timer()      { ! systemctl is-active --quiet lks-lab18-rollback.timer; }

lks_check "ruleset.nft passes nft -c"                        file_ok
lks_check "table inet lks_filter is loaded"                  has '^table inet lks_filter'
lks_check "input policy drop"                                has 'hook input priority filter; policy drop;'
lks_check "forward policy drop"                              has 'hook forward priority filter; policy drop;'
lks_check "stateful verdict map (established/related/invalid)" has 'ct state vmap \{.*invalid : drop'
lks_check "fib reverse-path anti-spoofing"                   has 'fib saddr \. iif oif missing'
lks_check "ICMPv6 packet-too-big accepted"                   has 'packet-too-big'
lks_check "ND requires hop limit 255"                        has 'ip6 hoplimit 255 accept'
lks_check "SSH meter and blocklist sets"                     has 'set ssh_block_v4'
lks_check "rate-limited drop logging"                        has 'log prefix "lks-in-drop: "'
lks_check "7 sets and 7 chains present"                      all_objects
lks_check "rollback timer no longer pending (confirmed)"     no_timer
lks_summary
