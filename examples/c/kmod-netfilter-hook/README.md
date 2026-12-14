# kmod-netfilter-hook — per-netns IPv4/IPv6 destination-port deny-list (`nfdeny`)

> **Kernel baseline:** 6.12 LTS (also built against 6.8.0-149-generic, Ubuntu 22.04 HWE) · **Architectures:** x86_64, ARM64 (no arch-specific code) ·
> **Maturity:** teaching example, not a production firewall · **SPEC:** §11, §13 · **Walkthrough:** [31.3](../../../docs/31-implementation-cookbook/31.3-kernel-modules-for-security.md#1-nfdeny--a-per-netns-netfilter-hook)

## Purpose

`nfdeny` registers raw `struct nf_hook_ops` at `NF_INET_LOCAL_IN` and `NF_INET_LOCAL_OUT`
for IPv4 and IPv6 in **every network namespace**, and drops TCP/UDP packets whose
destination port is on a deny-list. It shows the netfilter kernel API *underneath*
nftables/iptables. To filter traffic in production, use nftables
(`examples/nftables/`, chapter 10). The eBPF equivalents (XDP, tc and cgroup) are in
`examples/ebpf/{xdp,tc,cgroup}-*` (workstream D).

## Security property demonstrated

- A kernel-enforced deny-list on L4 destination ports. It applies to every netns,
  containers included, and a process cannot opt out: a root user can only bypass it
  by unloading the module or by rewriting the parameters.
- Lock-free reads on the fast path: an RCU-published, immutable policy object. Writers
  update it copy-on-write.
- Safe parsing of packet headers: `skb_header_pointer()`, fragment-offset checks and
  `ipv6_skip_exthdr()`.

## Files

| File | Role |
|---|---|
| `nfdeny.c` | The module |
| `Makefile` | Kbuild wrapper (`make`, `make clean`, `make checkpatch`) |

## Prerequisites

- A kernel with `CONFIG_NETFILTER=y` and `CONFIG_IPV6=y|m`. If IPv6 is a module, `nfdeny` depends on it.
- Kernel headers or a build tree for the running kernel, plus `gcc` and `make`:

| Family | Command |
|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install build-essential linux-headers-$(uname -r)` |
| RHEL/Fedora/CentOS Stream/Rocky/Alma/Oracle/Amazon | `dnf install gcc make kernel-devel-$(uname -r)` |
| SUSE/openSUSE | `zypper install gcc make kernel-default-devel` |
| Arch/Manjaro | `pacman -S base-devel linux-headers` |
| Gentoo | `emerge --ask sys-kernel/gentoo-sources` (and configure/prepare the tree) |
| Alpine | `apk add build-base linux-lts-dev` |
| Void | `xbps-install base-devel linux-headers` |
| NixOS | build with `config.boot.kernelPackages.kernel.dev` (`KDIR=${kernel.dev}/lib/modules/*/build`) |

## Build (no privileges)

```sh
make                                   # against /lib/modules/$(uname -r)/build, W=1
make KDIR=/path/to/linux-6.12/build    # against another tree
make checkpatch                        # scripts/checkpatch.pl --strict --no-tree -f
```

**Recorded result (2026-12-10):** builds with no warnings at `W=1` against
`6.8.0-149-generic`, and checkpatch reports `0 errors, 0 warnings, 0 checks`. See
`status/validation-I.md`. The module was **never loaded** on the lab host. Against the 6.12.121 tree (`defconfig`-based build in the scratchpad), the source compiles with no warnings at `W=1` and modpost resolves every symbol. The final `.ko` link was later completed by the workstream lead, after `modules_prepare` + `modules` in that tree: the `.ko` links with no warnings and vermagic `6.12.121-g3e7db16b023d` (see `status/validation-I.md` §3). Never loaded.

## Run `[LAB ONLY]`

All loading and parameter writes are `[ROOT REQUIRED: loading a module needs CAP_SYS_MODULE; the parameter files are mode 0600 root]`.
Use a disposable VM. On a kernel with `CONFIG_MODULE_SIG_FORCE=y` or with lockdown
active (Secure Boot), first sign the module with a key the kernel trusts (chapter 17,
`scripts/hardening/sign-module.sh`). Otherwise `insmod` fails with
`Key was rejected by service` / `Operation not permitted`.

```sh
# In the VM, as root:
insmod ./nfdeny.ko in_ports=23,6000-6063 out_ports=4444
cat /sys/module/nfdeny/parameters/in_ports     # 23,6000-6063
cat /proc/net/nfdeny                           # per-netns counters

# Test outbound deny (client side):
nc -vz 127.0.0.1 4444      # fails at once: connect() returns EPERM (LOCAL_OUT drop)
# Test inbound deny: listen on 23 in the VM and connect from the host: SYN is dropped silently.

# Rewrite at run time (atomic replacement of the list):
echo 25,465,587 > /sys/module/nfdeny/parameters/out_ports
echo > /sys/module/nfdeny/parameters/in_ports  # clear

# Per-netns behavior:
ip netns add t1 && ip netns exec t1 cat /proc/net/nfdeny   # separate counters, same lists
```

### Expected output (illustrative, not observed: the module was not loaded)

```
$ dmesg | tail
nfdeny: inbound deny-list updated (65 ports)
nfdeny: outbound deny-list updated (1 ports)
nfdeny: loaded (priority 1, 4 hooks per netns)
nfdeny: drop out tcp 127.0.0.1 -> 127.0.0.1:4444
$ nc -vz 127.0.0.1 4444
nc: connect to 127.0.0.1 port 4444 (tcp) failed: Operation not permitted
$ cat /proc/net/nfdeny
inspected 812
dropped_in 0
dropped_out 1
unparsed 37
```

## Cleanup `[LAB ONLY]` `[ROOT REQUIRED: module removal]`

```sh
rmmod nfdeny
ip netns del t1 2>/dev/null || true
make clean
```

## Security analysis

**What it protects:** it stops TCP/UDP traffic to listed destination ports on the local
host, in both directions, in every netns. It runs at priority `NF_IP_PRI_FILTER + 1`, which is
after conntrack (-200) and after defragmentation (-400). For **IPv4**, `ip_local_deliver()` reassembles
the packet before the `LOCAL_IN` hook, so attackers cannot hide the port in a non-first fragment.
For **IPv6**, reassembly happens *after* `LOCAL_IN` (the fragment header is processed in
`ip6_input_finish()`), unless conntrack's `nf_defrag_ipv6` is loaded. The module then drops
the **first** fragment, which carries the ports. Non-first fragments are accepted, but the datagram
can never be reassembled without its first fragment. `net/ipv6/reassembly.c` drops a first
fragment that does not carry the upper-layer header (RFC 8200 §4.5, verified at 6.12).

**What it does NOT protect:**
- Forwarded traffic. There is no `NF_INET_FORWARD` hook, so a router/container bridge is not filtered.
- Protocols other than TCP/UDP: SCTP, UDP-Lite, DCCP, ICMP and tunnels (it does not look inside encapsulation).
  An IPv6 packet whose extension-header chain cannot be parsed is **accepted** and counted as
  `unparsed`. This module is a deny-list, so it is fail-open by design.
- Ordering: an earlier hook with a lower priority (for example an nftables base chain at
  priority `-150`) that drops the packet wins. An nftables `accept` ends only *that* base chain,
  so `nfdeny` still sees the packet. An XDP or tc program runs before netfilter on ingress.
- A root user. A root user can `rmmod` the module or rewrite the lists. Lockdown does not stop
  writes to the parameters.
- Logging is `pr_info_ratelimited()`, which is not the audit subsystem. Use nftables `log` or audit for evidence-grade records.

**Failure modes:** if an allocation fails during a parameter write, the old policy is kept and
the write returns `-ENOMEM`. A malformed list returns `-EINVAL`/`-ERANGE` and keeps the old policy.
If netns creation fails inside `nfdeny_net_init()`, the netns creation fails.
