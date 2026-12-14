# cgroup-06-connect-allowlist — destination allowlist at `connect()`/`sendmsg()` time

**Purpose.** Deny network destinations at the syscall boundary, attributed to a PID and comm,
for every process in a cgroup.

**Security property.** `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` programs run in the caller's context,
before any packet exists (`kernel/bpf/cgroup.c: __cgroup_bpf_run_filter_sock_addr()`, called from
`inet_stream_connect`/`udp_sendmsg`/`udpv6_sendmsg`). Returning 0 makes the syscall fail with
`EPERM`.

| Section | Hook | Kernel |
|---|---|---|
| `cgroup/connect4`, `cgroup/connect6` | connect(2) on TCP/UDP sockets | 4.17 |
| `cgroup/sendmsg4`, `cgroup/sendmsg6` | sendto/sendmsg with an explicit address on **unconnected** UDP | 4.18 |

Without the sendmsg hooks, `sendto()` on an unconnected UDP socket bypasses a connect-only
policy. The harness tests exactly that bypass.

Allowlist key: `{family, proto, port, addr}`. `port 0` means any port and `proto 0` means any
protocol; the program tries exact → any-port → any-proto. The address must match exactly. Use an
LPM trie for prefixes, as [cgroup-05](../cgroup-05-skb-egress/README.md) does.

## Build / run

```sh
make
# [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]
sudo ./connect_allowlist -c /sys/fs/cgroup/system.slice/demo.scope \
     -a tcp:127.0.0.1:8080 -a udp:192.0.2.53:53 -a tcp:[2001:db8::10]:443
```

Denials are printed from the ring buffer, for example
`deny connect pid=1234 comm=curl proto=6 dst=198.51.100.1 port=443`.

## Expected output (QEMU harness, actual)

```
PASS load cgroup-06-connect-allowlist__connect_allowlist.bpf.o/allow_connect4 type=cgroup_sock_addr verified_insns=76 …
PASS connect4 127.0.0.1:8080 (allowed) -> ok
PASS connect4 127.0.0.1:9090 (not allowed) -> Operation not permitted
PASS sendmsg4 udp 127.0.0.1:53 (allowed) -> ok
PASS sendmsg4 udp 127.0.0.1:5353 (not allowed) -> Operation not permitted
PASS sendmsg6 udp [::1]:53 (not allowed) -> Operation not permitted
```

## Security analysis

- **Strength**: the decision uses the syscall arguments with process attribution, and nothing
  is sent on a deny. That is cheaper and more precise than packet filtering for per-workload
  egress, and it is the basis of Cilium's socket-LB and of systemd `SocketBindAllow=` (which uses
  the related `cgroup/bind{4,6}` hooks).
- **Not mediated**: raw sockets and AF_PACKET; sends on *connected* UDP sockets (those were checked
  at connect time); IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`), which reach connect6 with an
  IPv6 address. Allowlist them explicitly or deny them `[VERIFY: whether connect4 also fires for
  v4-mapped connects on dual-stack sockets]`. TCP Fast Open: `[VERIFY]`.
- These programs can also **rewrite** the destination (`ctx->user_ip4 = …`), the transparent
  service-redirection trick. A malicious program attached here could silently redirect traffic,
  which is why attach rights (CAP_NET_ADMIN on the cgroup) must be guarded.
