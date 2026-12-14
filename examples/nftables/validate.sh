#!/usr/bin/env bash
# validate.sh — syntax-check AND kernel-load every NN-*/ruleset.nft
#
# Each ruleset is validated twice, entirely inside a throw-away unprivileged
# user + network namespace (unshare -Urn). Nothing touches the host's
# firewall, interfaces or sysctls:
#   1. "check": nft -c -f  (parse + evaluate + kernel dry-run, batch aborted)
#   2. "load" : nft -f, then nft list ruleset, then a second nft -f to prove
#               the file is idempotent (safe to re-apply).
# Rulesets that do not start with "flush ruleset" (container host, k8s node)
# get a third test, "coexist": foreign tables that Docker/kube-proxy would
# own are created first and must still exist after the load.
#
# Why not plain "nft -c"? As an unprivileged user, nft -c needs a netlink
# socket with CAP_NET_ADMIN in the netns; on nftables 1.0.2 / kernel 6.8 it
# silently fails with rc=1. Inside unshare -Urn the caller is root of a new
# user namespace that owns a new network namespace, which is sufficient.
#
# Usage: ./validate.sh [ruleset.nft ...]     (default: all NN-*/ruleset.nft)
# Exit:  0 all passed, 1 at least one failure, 2 environment problem.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Prefer the util-linux unshare from the distribution over any copy that a
# user-level package manager (linuxbrew, nix profile) put earlier in PATH.
UNSHARE=""
for c in /usr/bin/unshare /bin/unshare; do
    if [[ -x "$c" ]]; then UNSHARE="$c"; break; fi
done
if [[ -z "$UNSHARE" ]]; then
    UNSHARE="$(command -v unshare || true)"
fi
NFT="$(command -v nft || true)"
for p in /usr/sbin/nft /sbin/nft; do
    if [[ -z "$NFT" && -x "$p" ]]; then NFT="$p"; fi
done
IP="$(command -v ip || true)"
for p in /usr/sbin/ip /sbin/ip /usr/bin/ip; do
    if [[ -z "$IP" && -x "$p" ]]; then IP="$p"; fi
done

if [[ -z "$UNSHARE" || -z "$NFT" || -z "$IP" ]]; then
    echo "error: need unshare (util-linux), nft (nftables) and ip (iproute2)" >&2
    exit 2
fi
if ! "$UNSHARE" -Urn true 2>/dev/null; then
    echo "error: unprivileged user namespaces are disabled" >&2
    echo "       (kernel.unprivileged_userns_clone=0 or an LSM restriction)" >&2
    exit 2
fi

# Interfaces referenced by flowtables must exist; create dummies with the
# names used in the rulesets' "define" lines. They exist only in the netns.
NS_PREP="for i in wan0 lan0 dmz0 guest0 mgmt0; do \"$IP\" link add \"\$i\" type dummy; \"$IP\" link set \"\$i\" up; done"

# Tables that other software owns on a container host / k8s node.
# (Docker's FORWARD base chain at priority filter with policy drop is
# emulated too, so our accept/drop interplay is exercised at load time.)
FOREIGN='table ip filter { chain FORWARD { type filter hook forward priority filter; policy drop; }; chain DOCKER-USER { return; }; }
table ip nat { chain DOCKER { return; }; }
table ip kube-proxy { chain services { return; }; }
table ip6 kube-proxy { chain services { return; }; }'

echo "nft:     $("$NFT" --version)"
echo "kernel:  $(uname -sr)"
echo "unshare: $UNSHARE"
echo

if [[ $# -gt 0 ]]; then
    files=("$@")
else
    shopt -s nullglob
    files=("$here"/[0-9][0-9]-*/ruleset.nft)
fi
if [[ ${#files[@]} -eq 0 ]]; then
    echo "error: no ruleset files found" >&2
    exit 2
fi

fail=0
indent() { while IFS= read -r l; do printf "    %s\n" "$l"; done <<<"$1"; }
run_ns() {   # run_ns <shell-snippet> <file>
    "$UNSHARE" -Urn sh -c "$NS_PREP; $1" sh "$2"
}

for f in "${files[@]}"; do
    name="${f#"$here"/}"
    printf '%-40s ' "$name"
    if ! out="$(run_ns "\"$NFT\" -c -f \"\$1\"" "$f" 2>&1)"; then
        echo "FAIL (check)"; indent "$out"; fail=1; continue
    fi
    if ! out="$(run_ns "\"$NFT\" -f \"\$1\" && \"$NFT\" -f \"\$1\" && \"$NFT\" list ruleset >/dev/null" "$f" 2>&1)"; then
        echo "FAIL (load)"; indent "$out"; fail=1; continue
    fi
    rules="$(run_ns "\"$NFT\" -f \"\$1\" && \"$NFT\" -a list ruleset | grep -c '# handle'" "$f" 2>/dev/null || echo '?')"
    result="PASS check+load+reload (${rules} objects)"
    if ! grep -q '^flush ruleset' "$f"; then
        coexist="printf '%s\n' '$FOREIGN' | \"$NFT\" -f - && \"$NFT\" -f \"\$1\" && \"$NFT\" -f \"\$1\" && \"$NFT\" list table ip filter >/dev/null && \"$NFT\" list table ip kube-proxy >/dev/null && \"$NFT\" list table ip6 kube-proxy >/dev/null"
        if out="$(run_ns "$coexist" "$f" 2>&1)"; then
            result="$result +coexist"
        else
            echo "FAIL (coexist)"; indent "$out"; fail=1; continue
        fi
    fi
    echo "$result"
done

echo
if [[ $fail -eq 0 ]]; then echo "ALL PASS"; else echo "FAILURES"; fi
exit "$fail"
