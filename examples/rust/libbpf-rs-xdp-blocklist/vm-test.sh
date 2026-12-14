#!/bin/sh
# vm-test.sh — runs INSIDE the QEMU guest of examples/ebpf/verify (busybox sh).
# Attaches xdp_blocklist.bpf.o to lo (generic XDP) through the Rust loader,
# blocks 127.0.0.2/32 and checks that ping to it fails while 127.0.0.1 works.
# Never run on a real host. [LAB ONLY]
set -eu
obj=/obj/xdp-01-blocklist__xdp_blocklist.bpf.o
/extra/libbpf-rs-xdp-blocklist "$obj" 1 127.0.0.2/32 &
pid=$!
sleep 1
if ping -c1 -W1 127.0.0.1 >/dev/null 2>&1; then
	echo "PASS libbpf-rs: ping 127.0.0.1 (not blocked) answered"
else
	echo "FAIL libbpf-rs: ping 127.0.0.1 failed"
fi
if ping -c1 -W1 127.0.0.2 >/dev/null 2>&1; then
	echo "FAIL libbpf-rs: ping 127.0.0.2 answered despite blocklist"
else
	echo "PASS libbpf-rs: ping 127.0.0.2 dropped by XDP (blocklist 127.0.0.2/32)"
fi
kill "$pid"
wait "$pid" 2>/dev/null || true
if ping -c1 -W1 127.0.0.2 >/dev/null 2>&1; then
	echo "PASS libbpf-rs: after loader exit (link dropped) 127.0.0.2 answers again"
else
	echo "FAIL libbpf-rs: 127.0.0.2 still blocked after loader exit"
fi
