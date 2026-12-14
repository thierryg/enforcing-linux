# cgroup-05-skb-egress — per-service destination allowlist with `cgroup_skb/egress`

**Purpose.** Restrict where the processes of one cgroup v2 directory (typically a systemd service)
may send IP packets, whatever socket API they use.

**Security property.** Every IPv4/IPv6 packet sent by a socket owned by the cgroup is checked
against an LPM allowlist at `BPF_CGROUP_INET_EGRESS` (`net/ipv4/ip_output.c: ip_finish_output()`
→ `BPF_CGROUP_RUN_PROG_INET_EGRESS`; the IPv6 equivalent is in `net/ipv6/ip6_output.c`). A denied
packet is dropped, and the sender's syscall gets `EPERM` (`kernel/bpf/cgroup.c:
__cgroup_bpf_run_filter_skb()`). A compromised service therefore cannot exfiltrate to arbitrary
hosts. This is the same mechanism systemd uses for `IPAddressAllow=`/`IPAddressDeny=`
(`src/core/bpf-firewall.c`, systemd 235).

## Design

- `allow_v4` / `allow_v6`: LPM tries (4096 entries).
- Loopback (127/8, ::1) is allowed unless `-n` is given (`.rodata allow_loopback`).
- Headers are read with `bpf_skb_load_bytes()`. That works for non-linear skbs and under
  `BPF_PROG_TEST_RUN`, which does **not** set up `data`/`data_end` for cgroup_skb programs
  (`net/bpf/test_run.c: bpf_prog_test_run_skb()` sets `is_direct_pkt_access` only for tc/LWT). An
  earlier direct-access version failed exactly that test and was rewritten.
- Truncated headers fail closed (return 0).
- Denials go to the `denials` ring buffer.
- Attached with a `bpf_link` (`BPF_LINK_CREATE`, 5.7): it detaches when the loader exits, and
  nobody without the link can replace it. A cgroup can stack several egress programs; all of them
  must return 1 (multi-prog semantics, `BPF_F_ALLOW_MULTI`).

## Build / run

```sh
make
# [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN, write access to the cgroup] [LAB ONLY]
sudo systemd-run --unit=egress-demo --scope -p Delegate=yes sleep infinity &   # or any test cgroup
sudo ./cgroup_egress -c /sys/fs/cgroup/system.slice/egress-demo.scope -a 192.0.2.0/24 -a 2001:db8::/32
```

## Expected output (QEMU harness, actual)

```
PASS load cgroup-05-skb-egress__cgroup_egress.bpf.o/cg_egress type=cgroup_skb …
PASS cg_egress: test_run: dst in 192.0.2.0/24 allowed -> 1
PASS cg_egress: test_run: dst outside allowlist denied -> 0
PASS cg_egress: test_run: loopback allowed -> 1
PASS cg_egress: sendto 192.0.2.1 (allowed) -> ok
PASS cg_egress: sendto 198.51.100.1 (denied) -> Operation not permitted
PASS cg_egress: after detach, sendto 198.51.100.1 -> ok
```

## Security analysis

- **Covers** every IP socket of the cgroup: TCP, UDP, ICMP, and raw IP sockets.
- **Does not cover**: AF_PACKET (L2) sockets, which bypass the IP output path (deny them with
  `RestrictAddressFamilies=`/seccomp); processes that move themselves to another cgroup (prevent
  that with cgroup delegation rules or `ProtectControlGroups=`); and DNS-name policies (this
  program sees addresses only, so name-based policies need a resolver-aware control plane).
- **Ordering**: egress cgroup programs run before netfilter `POSTROUTING`, but after
  `OUTPUT` on some paths `[VERIFY: exact ordering of BPF_CGROUP_INET_EGRESS vs NF_INET_POST_ROUTING in ip_finish_output]`.
  Do not assume nftables sees packets this program dropped.
