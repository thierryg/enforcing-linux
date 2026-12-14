#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# nft-trace.sh — rule-level packet tracing with nftables (`meta nftrace set 1`
# + `nft monitor trace`), executed ENTIRELY inside a throw-away unprivileged
# user + network namespace: the host firewall is never touched.
#
#   nft-trace.sh
#
# Shows, for an ICMP echo and a TCP SYN to a closed port, every chain/rule
# the packet traverses and the final verdict. This is the netfilter-native
# answer to "which rule dropped my packet?" — no ftrace needed.
# Requires: nftables >= 0.6 (monitor trace), unprivileged user namespaces
# (kernel.unprivileged_userns_clone=1 on Debian/Ubuntu; AppArmor userns
# restriction off or an allowing profile on Ubuntu 23.10+), ping, and bash's
# /dev/tcp.
set -euo pipefail

if [[ "${1:-}" != "--inner" ]]; then
	UNSHARE=$(command -v /usr/bin/unshare || command -v unshare) ||
		{ echo "unshare(1) not found" >&2; exit 1; }
	command -v nft >/dev/null 2>&1 || { echo "nft not found" >&2; exit 1; }
	exec "$UNSHARE" --user --map-root-user --net -- "$0" --inner
fi

# ---- inside the private namespaces (uid 0 mapped to the caller) ----
work=$(mktemp -d)
trap 'kill "${mon:-0}" 2>/dev/null || true; rm -rf "$work"' EXIT
ip link set lo up

nft -f - <<'RULES'
table inet lks_trace {
	chain pre {
		type filter hook prerouting priority raw - 1; policy accept;
		# Mark only what we want to see: tracing every packet is costly.
		meta l4proto { icmp, tcp } meta nftrace set 1
	}
	chain in {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		icmp type echo-request counter accept
		tcp dport 2222 counter log prefix "lks-drop " drop
	}
}
RULES

nft monitor trace > "$work/trace.txt" 2>&1 &
mon=$!
sleep 0.5
ping -c 1 -W 1 127.0.0.1 >/dev/null 2>&1 || echo "(ping failed)" >&2
# TCP SYN to port 2222: dropped by the explicit rule; the connect times out.
timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/2222' 2>/dev/null || true
sleep 0.5
kill "$mon" 2>/dev/null || true
wait "$mon" 2>/dev/null || true
cat "$work/trace.txt"
echo "---- counters ----"
nft list chain inet lks_trace in
