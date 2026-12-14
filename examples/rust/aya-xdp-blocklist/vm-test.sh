#!/bin/sh
# vm-test.sh — runs INSIDE the QEMU guest of examples/ebpf/verify (busybox sh).
# Loads the C object xdp_blocklist.bpf.o with the pure-Rust Aya loader, attaches
# it to lo in SKB mode, blocks 127.0.0.3/32 and checks the effect. [LAB ONLY]
set -eu
obj=/obj/xdp-01-blocklist__xdp_blocklist.bpf.o
/extra/aya-xdp-blocklist "$obj" lo 127.0.0.3/32 &
pid=$!
sleep 1
if ping -c1 -W1 127.0.0.3 >/dev/null 2>&1; then
	echo "FAIL aya: ping 127.0.0.3 answered despite blocklist"
else
	echo "PASS aya: ping 127.0.0.3 dropped by XDP (Aya loader, C object)"
fi
if ping -c1 -W1 127.0.0.1 >/dev/null 2>&1; then
	echo "PASS aya: ping 127.0.0.1 (not blocked) answered"
else
	echo "FAIL aya: ping 127.0.0.1 failed"
fi
kill "$pid"
wait "$pid" 2>/dev/null || true
if ping -c1 -W1 127.0.0.3 >/dev/null 2>&1; then
	echo "PASS aya: after loader exit 127.0.0.3 answers again"
else
	echo "FAIL aya: 127.0.0.3 still blocked after loader exit"
fi
