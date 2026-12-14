# sock-07-socket-filter — locked-down capture filter with `SO_ATTACH_BPF`

**Purpose.** A minimal sniffer that only ever sees TCP connection attempts (SYN without ACK),
truncated to 128 bytes, and that runs with no capabilities after setup.

**Security property.** Data minimization and least privilege:
1. the kernel discards everything else before it is copied to user space (`net/core/filter.c:
   sk_filter_trim_cap()`; the return value is the number of bytes to keep);
2. `SO_LOCK_FILTER` (kernel 3.9) forbids detaching or replacing the filter on that socket, even
   for its owner, so a later compromise cannot widen what the process sees;
3. `capset()` to an empty set plus `PR_SET_NO_NEW_PRIVS` before the receive loop.

A socket filter never drops traffic for the host: it only shapes what *this socket* receives.
This is the hook libpcap/tcpdump use (with classic BPF, which the kernel translates to eBPF in
`bpf_prepare_filter()`).

## Build / run

```sh
make
# [ROOT REQUIRED: CAP_NET_RAW + CAP_BPF, for setup only] [LAB ONLY]
sudo setpriv --inh-caps=+net_raw,+bpf --ambient-caps=+net_raw,+bpf ./syn_filter -i veth0 -n 10
```

Output: `SYN 192.0.2.2:51234 -> 192.0.2.1:22`.

## Expected output (QEMU harness, actual)

```
PASS load sock-07-socket-filter__syn_filter.bpf.o/syn_only type=socket_filter verified_insns=104 …
PASS syn_only: IPv4 SYN kept, truncated to 128 bytes -> 128
PASS syn_only: SYN-ACK discarded -> 0
PASS syn_only: UDP discarded -> 0
PASS syn_only: IPv6 SYN kept -> 128
```

## Security analysis

- Socket filters cannot use direct packet access; the program uses `bpf_skb_load_bytes()`.
  On an AF_PACKET `SOCK_DGRAM` socket the data starts at the network header, which matches what
  `BPF_PROG_TEST_RUN` provides for this program type.
- Historically, `BPF_PROG_TYPE_SOCKET_FILTER` was the main program type available to
  **unprivileged** users (`kernel.unprivileged_bpf_disabled=0`), which made it the entry point
  for several verifier exploits. See [11.8](../../../docs/11-ebpf/11.8-security-risks-cves.md).
  Keep `unprivileged_bpf_disabled` at 1 or 2.
- IPv6 extension headers are not walked: SYNs carried behind extension headers are not reported
  (a false negative, which is safe for a sniffer).
