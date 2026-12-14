# Lab 13 — XDP firewall: IPv4/IPv6 source blocklists and per-CPU counters on a veth pair

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (native XDP on veth since 4.19) · **Distributions:** Debian 13 (recommended), Ubuntu 24.04 LTS, Fedora, Rocky Linux 9/10 · **Tools:** clang/LLVM, libbpf headers, bpftool, iproute2, jq · **Architectures:** x86_64, ARM64 · **Maturity:** stable · **Verified:** 2026-12-10 against docs.kernel.org (bpf map types, XDP), bpftool-prog(8), bpftool-map(8), bpftool-net(8), ip-netns(8), and a build on the lab host

**Lab card:** VM `debian13` (2 GiB RAM, 2 vCPUs) · 45 min · intermediate · SPEC §11, §11.2, §12, §24 (lab 13) · `[LAB ONLY]` `[ROOT REQUIRED: loading and attaching XDP programs needs CAP_BPF + CAP_NET_ADMIN]`

## Contents

1. [Objectives](#1-objectives)
2. [Prerequisites](#2-prerequisites)
3. [Required packages](#3-required-packages)
4. [Architecture](#4-architecture)
5. [Source code](#5-source-code)
6. [Configuration](#6-configuration)
7. [Execution commands](#7-execution-commands)
8. [Expected output](#8-expected-output)
9. [Verification](#9-verification)
10. [Troubleshooting](#10-troubleshooting)
11. [Cleanup](#11-cleanup)
12. [Security analysis](#12-security-analysis)
13. [Further exercises](#13-further-exercises)

## 1. Objectives

- Write an XDP program that parses Ethernet, IPv4 and IPv6 headers under the **verifier's bounds-checking rules**, and drops packets whose source address is in a BPF hash map.
- Use **bpftool as the control plane**: load the object, pin the program and its maps in bpffs, attach in native (driver) mode, then add and remove addresses at run time with `bpftool map update/delete`, without reloading the program.
- Count verdicts in a **per-CPU array** (lock-free counters) and read them back summed across CPUs.
- Do it all inside two **network namespaces** joined by a veth pair, so that the VM's real interfaces, and your SSH session, are never filtered.
- Compare XDP filtering with nftables: what each sees, where it runs, and what it cannot do.

## 2. Prerequisites

- VM: `labs/common/vm/create-vm.sh --distro debian13 --name lab13`, then `labs/common/vm/ssh-vm.sh lab13`.
- Toolchain: `sudo labs/common/install-toolchain.sh --group clang,bpf`, plus `jq` (section 3).
- Kernel: `CONFIG_BPF_SYSCALL=y`, `CONFIG_XDP_SOCKETS` is **not** needed, `CONFIG_DEBUG_INFO_BTF=y` (for `vmlinux.h`), `CONFIG_VETH=m|y`, `CONFIG_NET_NS=y`. All stock lab kernels qualify.
- [Lab 12](../lab-12-ebpf-tracing/README.md) (CO-RE build chain) is recommended first. Background: [docs/10-network-security](../../docs/10-network-security/README.md) and [docs/11-ebpf](../../docs/11-ebpf/README.md).

## 3. Required packages

| Distribution | Command |
|---|---|
| Debian 13 | `apt install clang llvm libbpf-dev bpftool iproute2 jq make iputils-ping` |
| Ubuntu 24.04 | `apt install clang llvm libbpf-dev linux-tools-common linux-tools-$(uname -r) iproute2 jq make iputils-ping` |
| Fedora | `dnf install clang llvm libbpf-devel bpftool iproute jq make iputils` |
| Rocky 9 / 10 | `dnf config-manager --set-enabled crb && dnf install clang llvm libbpf-devel bpftool iproute jq make iputils` |
| openSUSE Tumbleweed | `zypper install clang llvm libbpf-devel bpftool iproute2 jq make iputils` |
| Arch | `pacman -S clang llvm libbpf bpf iproute2 jq make iputils` |

`nsenter` comes from util-linux, which every distribution installs by default.

## 4. Architecture

```mermaid
flowchart LR
  subgraph CLI[netns lks13-cli]
    C[lks13-c<br/>10.13.0.2/24<br/>fd13::2/64]
  end
  subgraph SRV[netns lks13-srv]
    S[lks13-s<br/>10.13.0.1/24<br/>fd13::1/64]
    X{{xdp_fw<br/>native XDP}}
    STACK[IPv4/IPv6 stack<br/>netfilter, sockets]
  end
  C -- veth pair --> X
  X -- XDP_PASS --> S --> STACK
  X -- XDP_DROP --> D[(dropped before<br/>skb allocation)]
  subgraph BPFFS["/sys/fs/bpf/lks13 (pinned)"]
    M4[(blocklist_v4<br/>HASH u32 → u8)]
    M6[(blocklist_v6<br/>HASH in6_addr → u8)]
    ST[(xdp_stats<br/>PERCPU_ARRAY 4 × u64)]
  end
  X -. lookup .-> M4 & M6
  X -. increment .-> ST
  CTL[run.sh block/unblock/stats<br/>= bpftool map update/delete/dump] --> M4 & M6 & ST
```

XDP runs in the driver's receive path, before the kernel allocates an `sk_buff`, so before netfilter, conntrack and routing. On veth, "native" XDP runs in the veth NAPI receive path of the device that holds the program. That is real driver-mode XDP, not the generic `xdpgeneric` fallback.

## 5. Source code

| File | Role |
|---|---|
| [`src/xdp_fw.bpf.c`](src/xdp_fw.bpf.c) | `SEC("xdp") int xdp_fw(struct xdp_md *ctx)`. Every header access is preceded by a `data_end` check (`(void *)(eth + 1) > data_end`), without which the verifier rejects the program. IPv4 key: `ip4->saddr` (network byte order). IPv6 key: the 16-byte `struct in6_addr`. Everything that is not IPv4/IPv6 (ARP, LLDP, VLAN-tagged frames) is passed: this is a **blocklist**, not default-deny. Truncated headers are dropped and counted as `MALFORMED`. |
| [`src/Makefile`](src/Makefile) | `vmlinux.h` from BTF, then `clang -g -O2 -target bpf -Wall -Wextra -Werror`. No user-space loader is built. |
| [`run.sh`](run.sh) | Steps `setup`, `block ADDR`, `unblock ADDR`, `stats`, `test`, `demo`. Contains the small control plane: `ip4_key`/`ip6_key` turn an address into the byte list that `bpftool map update key ...` expects. |
| [`verify.sh`](verify.sh), [`cleanup.sh`](cleanup.sh) | Read-only checks, and teardown. |

Map definitions (BTF-style, libbpf):

```c
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 65536);
         __type(key, __u32); __type(value, __u8); } blocklist_v4 SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, STAT_MAX);
         __type(key, __u32); __type(value, __u64); } xdp_stats SEC(".maps");
```

Counter indices: `0 PASS`, `1 DROP_V4`, `2 DROP_V6`, `3 MALFORMED`. Each CPU increments its own slot, so no atomic operation is needed. User space sums the slots.

## 6. Configuration

| Item | Value | Note |
|---|---|---|
| Namespaces | `lks13-srv`, `lks13-cli` | `/run/netns/<name>`, created with `ip netns add`. |
| veth | `lks13-s` (srv) ↔ `lks13-c` (cli) | Created directly inside the namespaces with `ip link add ... netns ... peer ... netns ...`. |
| Addresses | `10.13.0.1/24`, `10.13.0.2/24`, `fd13::1/64`, `fd13::2/64` | IPv6 with `nodad` so it is usable at once. `fd13::/64` is a ULA prefix (RFC 4193). |
| Pins | `/sys/fs/bpf/lks13/{xdp_fw,blocklist_v4,blocklist_v6,xdp_stats}` | `bpftool prog load ... pinmaps`. bpffs is mounted at `/sys/fs/bpf` by systemd on every lab distribution. |
| Attach mode | `xdpdrv` | `bpftool net attach xdpdrv` fails instead of silently falling back to generic mode. |

Why `nsenter --net` and not `ip netns exec` for the attach: `ip netns exec` also creates a mount namespace and remounts `/sys` for the target namespace, which hides the bpffs mount at `/sys/fs/bpf` and therefore the pinned program. `nsenter --net=/run/netns/lks13-srv` switches only the network namespace.

## 7. Execution commands

### 7.1 Scripted run

```bash
cd labs/lab-13-xdp-firewall
sudo ./run.sh demo        # setup, test, block both client addresses, test, unblock, test
sudo ./verify.sh
sudo ./cleanup.sh
```

### 7.2 Step by step

```bash
sudo ./run.sh setup
sudo ./run.sh test                       # both pings reachable, PASS counter grows
sudo ./run.sh block 10.13.0.2            # bpftool map update ... key 10 13 0 2 value 1
sudo ./run.sh test                       # IPv4 dropped, IPv6 still reachable
sudo ./run.sh block fd13::2              # key hex fd 13 00 ... 00 02
sudo ./run.sh stats
sudo ./run.sh unblock 10.13.0.2
sudo ./run.sh unblock fd13::2
```

Equivalent raw commands:

```bash
P=/sys/fs/bpf/lks13
sudo bpftool prog load src/xdp_fw.bpf.o $P/xdp_fw type xdp pinmaps $P
sudo nsenter --net=/run/netns/lks13-srv bpftool net attach xdpdrv pinned $P/xdp_fw dev lks13-s
sudo bpftool map update pinned $P/blocklist_v4 key 10 13 0 2 value 1
sudo bpftool map dump pinned $P/blocklist_v4
sudo bpftool map dump pinned $P/xdp_stats            # one value per possible CPU
sudo ip -n lks13-srv -d link show dev lks13-s        # "prog/xdp id N" + "xdp" flag
sudo nsenter --net=/run/netns/lks13-srv bpftool net show
```

## 8. Expected output

Expected output in the VM, from the script's own messages. Program IDs, MAC addresses and counter values vary.

```text
$ sudo ./run.sh demo
[lab] 1/4 build xdp_fw.bpf.o
[lab] 2/4 namespaces and veth pair (lks13-cli:lks13-c <-> lks13-srv:lks13-s)
[lab] 3/4 load the program, pin it and its maps under /sys/fs/bpf/lks13 (bpffs)
[lab] 4/4 attach in native (driver) mode on lks13-s, inside lks13-srv
2: lks13-s@if2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 xdp qdisc noqueue state UP ...
    prog/xdp id 57 name xdp_fw tag ... jited
[lab] baseline: nothing blocked
  IPv4 ping 10.13.0.1: reachable
  IPv6 ping fd13::1: reachable
  PASS       8
  DROP_V4    0
  DROP_V6    0
  MALFORMED  0
  blocklist_v4: 0 entries, blocklist_v6: 0 entries
[lab] blocked 10.13.0.2 (blocklist_v4)
[lab] blocked fd13::2 (blocklist_v6)
[lab] client addresses blocked
  IPv4 ping 10.13.0.1: NO REPLY (dropped)
  IPv6 ping fd13::1: NO REPLY (dropped)
  PASS       9
  DROP_V4    3
  DROP_V6    4
  MALFORMED  0
  blocklist_v4: 1 entries, blocklist_v6: 1 entries
[lab] unblocked 10.13.0.2 (blocklist_v4)
[lab] unblocked fd13::2 (blocklist_v6)
[lab] unblocked again
  IPv4 ping 10.13.0.1: reachable
  IPv6 ping fd13::1: reachable
```

How to read the counters:

- The `PASS` counter also counts ARP and IPv6 neighbor discovery traffic that arrives on `lks13-s`. That is why it is larger than the number of echo requests.
- While IPv4 is blocked, ARP still passes: only the IPv4 packets are dropped.
- `DROP_V6` can exceed 3, because neighbor solicitations sourced from `fd13::2` are dropped too.

## 9. Verification

```bash
sudo ./verify.sh
```

It checks: the object is eBPF with BTF describing `blocklist_v6`; both namespaces exist; an XDP program is attached to `lks13-s` in **native** mode; the program and the three maps are pinned; `xdp_stats` is a `percpu_array`; **no** `xdp_fw` program is attached in the root namespace; `kernel.unprivileged_bpf_disabled != 0`; IPv4 and IPv6 are reachable from the client. Run it when nothing is blocked. While an address is blocked, the matching reachability check fails, as it should.

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `Error: failed to pin program` / `No such file or directory` under `/sys/fs/bpf` | bpffs is not mounted: `sudo mount -t bpf bpf /sys/fs/bpf` (`run.sh` does this if needed). |
| `bpftool net attach`: `Invalid argument` or `Operation not supported` | The device does not support native XDP, or the MTU is too large for single-page XDP buffers on older kernels. Keep MTU 1500 on veth. For a test only, use `xdpgeneric`. |
| `Error: bpf obj get (/sys/fs/bpf/lks13): No such file` after `ip netns exec ... bpftool` | `ip netns exec` remounted `/sys`. Use `nsenter --net=` (section 6). |
| `Error: key and value size mismatch` / `Error: value expected N bytes got M` | Wrong number of key bytes: 4 for IPv4, 16 for IPv6, and value is 1 byte. |
| Verifier: `invalid access to packet, off=14 size=20, R1(id=0,off=14,r=14)` | A header was read without the preceding `data_end` comparison. |
| Pings still succeed after `block` | Wrong direction: the program filters packets **received** by `lks13-s`, so it checks the **client's** source address (`10.13.0.2`, `fd13::2`), not the server's. |
| `jq: command not found` | Install `jq`, or read `bpftool map dump pinned .../xdp_stats` directly. |

## 11. Cleanup

```bash
sudo ./cleanup.sh            # xdp off, ip netns del (destroys the veth pair), rm -rf /sys/fs/bpf/lks13, make clean
```

A netlink-attached XDP program is held by the device, not by a process or a pin. Removing the pins alone does not detach it, but deleting the namespace destroys the veth device and with it the attachment. After cleanup, `sudo bpftool prog show name xdp_fw` must print nothing.

## 12. Security analysis

- **Scope of XDP.** XDP sees only **ingress** traffic on the device it is attached to, before routing and conntrack. It cannot filter locally generated or forwarded egress traffic (use tc egress or nftables), and it has no connection state unless you build it in maps. It is ideal for cheap, early drops (blocklists, DDoS mitigation). It is a poor fit for policy that needs conntrack, NAT or socket identity: use nftables or cgroup BPF for that. See [docs/10-network-security](../../docs/10-network-security/README.md) and [lab 18](../lab-18-nftables/README.md).
- **Blocklist vs default-deny.** This program passes everything it does not recognize, including VLAN-tagged frames, IPv6 extension-header tricks and non-IP protocols. A blocklist on source addresses is also trivially evaded by spoofing on the same L2 segment. Use it as a fast pre-filter in front of a default-deny nftables policy, not instead of one.
- **Control-plane integrity.** Anyone who can open the pinned maps can empty the blocklist. Pins in bpffs follow file permissions (root, 0600 by default for `bpftool` pins). Restrict them, and consider BPF LSM or MAC rules on `bpf()` map access. A process with `CAP_NET_ADMIN` in the namespace can detach the program (`ip link set dev X xdp off`).
- **Verifier as safety net.** Out-of-bounds packet access is impossible by construction (the verifier proves the bounds), but logic errors are not caught. The `MALFORMED → XDP_DROP` choice is deliberate: short frames are dropped, not passed unparsed.
- **Map exhaustion.** `max_entries 65536`: an automated "block every offender" loop can fill the map. `bpftool map update` then fails with `E2BIG`. Use an LRU hash (`BPF_MAP_TYPE_LRU_HASH`) for automatically evicted entries, or an LPM trie for prefixes.
- **Least privilege.** Loading needs `CAP_BPF`. Attaching needs `CAP_NET_ADMIN` in the device's namespace. Keep `kernel.unprivileged_bpf_disabled` at 1 or 2.

## 13. Further exercises

1. Replace the hashes with `BPF_MAP_TYPE_LPM_TRIE` maps keyed by `{prefixlen, addr}` to block CIDR prefixes, for example `10.13.0.0/30`.
2. Parse one or two 802.1Q/802.1ad tags before the IP header, and decide what to do with tagged frames.
3. Add a per-source token bucket (LRU hash of `{last_ts, tokens}`) for rate limiting, and test it with `ping -f` from the client namespace.
4. Add L4 rules: drop TCP to port 23 or UDP to port 19 (check the IPv4 IHL and walk IPv6 extension headers safely).
5. Write a libbpf user-space control plane (C or Rust/Aya) that holds a **BPF link** (`bpf_program__attach_xdp()`) instead of a netlink attachment, and compare the lifetime semantics.
6. Attach the same object with `ip link set dev lks13-s xdpgeneric obj src/xdp_fw.bpf.o sec xdp`, and compare `bpftool prog profile` numbers between generic and native mode.

See also: [lab 12](../lab-12-ebpf-tracing/README.md), [../../examples/ebpf/](../../examples/ebpf/), [../../examples/nftables/](../../examples/nftables/).

## Verification log

- Lab host (Ubuntu 22.04, kernel 6.8, clang 14): `make -C src LIBBPF_CFLAGS=-I/usr/src/linux-headers-6.8.0-149-generic/tools/bpf/resolve_btfids/libbpf/include` built `xdp_fw.bpf.o` with no warnings under `-Wall -Wextra -Werror`. `file` reports `ELF 64-bit LSB relocatable, eBPF`. The BTF contains `VAR 'blocklist_v4'`, `'blocklist_v6'`, `'xdp_stats'` in `DATASEC '.maps'`, and the program is in section `xdp`. Artifacts removed with `make clean`.
- The `ip4_key`/`ip6_key` helpers were unit-tested on the host: `fd13::2`, `::1`, `2001:db8:0:1::abcd`, `fe80::1:2:3:4` and `10.13.0.2` gave the expected byte lists, and malformed input was rejected.
- `run.sh --dry-run demo` and `cleanup.sh --dry-run` ran on the host (rc=0). A real `run.sh setup` refused to run (not a VM). `shellcheck -x` is clean.
- **Not run:** loading and attaching (it would modify the host kernel). The expected output in section 8 is derived from the script and the program logic. The counter values are illustrative.
- Open items: `[VERIFY: bpftool -j map dump field "formatted" for per-CPU maps with BTF on the Debian 13 bpftool]`, `[VERIFY: run the demo on Debian 13 6.12 and record the output]`.

## References

- Kernel documentation, *BPF maps* (hash, per-CPU array, LPM trie): https://docs.kernel.org/bpf/maps.html
- Kernel documentation, *XDP* and AF_XDP background: https://docs.kernel.org/networking/af_xdp.html
- Kernel documentation, *BPF_MAP_TYPE_PERCPU_ARRAY*: https://docs.kernel.org/bpf/map_array.html
- bpftool-prog(8), bpftool-map(8), bpftool-net(8): https://github.com/libbpf/bpftool/tree/main/docs
- xdp-project, *xdp-tutorial*: https://github.com/xdp-project/xdp-tutorial
- ip-netns(8): https://man7.org/linux/man-pages/man8/ip-netns.8.html
- nsenter(1): https://man7.org/linux/man-pages/man1/nsenter.1.html
- RFC 4193, *Unique Local IPv6 Unicast Addresses*: https://www.rfc-editor.org/rfc/rfc4193
- Høiland-Jørgensen et al., *The eXpress Data Path: Fast Programmable Packet Processing in the Operating System Kernel*, CoNEXT 2018: https://dl.acm.org/doi/10.1145/3281411.3281443
