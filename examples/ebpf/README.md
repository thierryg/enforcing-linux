# examples/ebpf — eBPF firewalls, tracing programs and their verification harness

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (built and verified against 6.8.0-149-generic) ·
> **Tools:** clang ≥ 11 (tested 14), bpftool ≥ 7.0 (tested 7.4), libbpf ≥ 1.3 (tested 1.4) ·
> **Architectures:** x86_64 (tested), ARM64 (builds with `ARCH=arm64` CO-RE; untested) ·
> **Verified:** 2026-12-10 (in-kernel verifier + `BPF_PROG_TEST_RUN` in a QEMU guest, see [`verify/`](verify/README.md))

Chapter references: [10 — Network security](../../docs/10-network-security/README.md) (§10.12 walks
through every firewall example), [11 — eBPF security](../../docs/11-ebpf/README.md),
[12 — Tracing](../../docs/12-ftrace-tracing/README.md).

## Contents

| Directory | Hook / program type | Demonstrates | Min. kernel |
|---|---|---|---|
| [`xdp-01-blocklist`](xdp-01-blocklist/README.md) | XDP | IPv4/IPv6 CIDR source blocklist (LPM trie), ring-buffer events, pinned maps | 5.8 (ringbuf) |
| [`xdp-02-port-filter`](xdp-02-port-filter/README.md) | XDP | Stateless L4 destination-port allowlist, fragment policy | 4.8 |
| [`xdp-03-ratelimit-synguard`](xdp-03-ratelimit-synguard/README.md) | XDP | Per-source (/32, /64) rate limiting, global + per-source SYN budget, TCP flag sanity | 4.10 (LRU hash) |
| [`tc-04-conntrack`](tc-04-conntrack/README.md) | tc clsact / TCX | Stateful host filter with an LRU connection-tracking map | 6.6 (TCX), 4.1 (clsact fallback) |
| [`cgroup-05-skb-egress`](cgroup-05-skb-egress/README.md) | `cgroup_skb/egress` | Per-service destination allowlist (systemd `IPAddressAllow=` mechanism) | 4.10; links 5.7 |
| [`cgroup-06-connect-allowlist`](cgroup-06-connect-allowlist/README.md) | `cgroup/connect{4,6}`, `cgroup/sendmsg{4,6}` | Syscall-time destination allowlist with PID/comm attribution | 4.18 |
| [`sock-07-socket-filter`](sock-07-socket-filter/README.md) | `socket` (SO_ATTACH_BPF) | Kernel-side capture filter, `SO_LOCK_FILTER`, capability drop | 3.19 |
| [`xdp-08-proto-validate`](xdp-08-proto-validate/README.md) | XDP | Protocol validation: martians, LAND, RFC 1858 tiny fragments, RH0, TCP/UDP sanity | 5.3 (bounded loops) |
| [`ctl-09-control-plane`](ctl-09-control-plane/README.md) | XDP + user space | Dynamic policy from a C control plane (`fwctl`), timed bans, ring buffer **and** perf buffer variants | 5.8 |
| [`nf-10-netfilter-bpf`](nf-10-netfilter-bpf/README.md) | `netfilter` (BPF_PROG_TYPE_NETFILTER) | A BPF program registered as a netfilter hook through a BPF link | 6.4 |
| `trace-01` … `trace-07` | tracepoints, fentry, kprobe | Observability recipes (chapter 12); `trace-07` is the lab-only error-injection demo | see each README |
| `lsm-*`, `cookbook-*` | BPF LSM | Owned by chapter 04 (workstream B); built by this Makefile, documented there | 5.7 |
| [`verify/`](verify/README.md) | — | QEMU harness: loads every object through the real verifier and runs functional tests | — |

Related: [`../python/bpf-01-pinned-map-ctl`](../python/bpf-01-pinned-map-ctl/README.md) (control plane in
pure Python over `bpf(2)`), [`../python/bpf-02-bcc-xdp-blocklist`](../python/bpf-02-bcc-xdp-blocklist/README.md),
[`../rust/aya-xdp-blocklist`](../rust/aya-xdp-blocklist/README.md),
[`../rust/libbpf-rs-xdp-blocklist`](../rust/libbpf-rs-xdp-blocklist/README.md).

## Layout and build system

```
examples/ebpf/
├── Makefile          # builds every */Makefile; `make vmtest` runs the VM harness
├── common.mk         # shared rules: %.bpf.o (clang -target bpf), %.skel.h (bpftool gen skeleton), loaders
├── common/
│   ├── vmlinux.h     # generated: bpftool btf dump file /sys/kernel/btf/vmlinux format c (gitignored)
│   ├── fw_common.h   # BPF-side packet parsers (Ethernet+VLAN, IPv4, IPv6 ext. headers, TCP, UDP)
│   ├── fw_shared.h   # types shared by BPF and user space (LPM keys, struct fw_event)
│   └── fw_user.h     # user-space helpers (signals, CIDR parsing, per-CPU stats)
├── <example>/        # Makefile, *.bpf.c, loader *.c, shared *.h, README.md
└── verify/           # vmtest.c (static), tests.h, pkt.h, run-vm.sh
```

A sub-directory Makefile is three variables and an include:

```make
BPF_OBJS   := xdp_blocklist.bpf.o
SKELS      := xdp_blocklist.skel.h
USER_PROGS := xdp_blocklist
include ../common.mk
```

Compiler flags (from `common.mk`):

- BPF side: `clang -g -O2 -Wall -Wextra -Werror -target bpf -D__TARGET_ARCH_x86`. `-g` is required:
  libbpf needs BTF for CO-RE relocations and for BTF-defined maps (`SEC(".maps")`). `-O2` is required:
  unoptimized BPF code spills pointers in ways the verifier rejects.
- User side: `-Wall -Wextra -Werror -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now`
  (CONTRIBUTING §5). `-U` comes first because Ubuntu's GCC predefines `_FORTIFY_SOURCE=2`. GCC 11 and
  glibc 2.35 on the lab host treat level 3 as level 2. Level 3 needs GCC ≥ 12.
- Linking: static `libbpf.a` from the kernel headers package (lab host), plus `-lelf -lz`. Override
  with `make LIBBPF_INC=/usr/include LIBBPF_LDLIBS=-lbpf` to use a distribution libbpf ≥ 1.3.

### Prerequisites per distribution

| Family | Command |
|---|---|
| Debian 12/13, Ubuntu 22.04/24.04, Mint, Kali | `apt install clang llvm make gcc libelf-dev zlib1g-dev libbpf-dev` + bpftool: Debian `apt install bpftool`; Ubuntu `apt install linux-tools-common linux-tools-$(uname -r)` |
| Fedora, RHEL 9/10, CentOS Stream, Rocky, Alma, Oracle | `dnf install clang llvm make gcc elfutils-libelf-devel zlib-devel libbpf-devel bpftool` (RHEL: `libbpf-devel` is in CRB `[VERIFY: RHEL 10 repo]`) |
| SUSE / openSUSE | `zypper install clang llvm make gcc libelf-devel zlib-devel libbpf-devel bpftool` |
| Arch / Manjaro | `pacman -S clang llvm make gcc libelf zlib libbpf bpf` (`bpf` is the package that ships bpftool) |
| Gentoo | `emerge --ask llvm-core/clang dev-libs/libbpf dev-util/bpftool` (kernel: `CONFIG_DEBUG_INFO_BTF=y`) `[VERIFY: clang category moved from sys-devel to llvm-core in 2024]` |
| Alpine | `apk add clang llvm make gcc elfutils-dev zlib-dev libbpf-dev bpftool linux-headers` |
| Void | `xbps-install clang llvm make gcc elfutils-devel zlib-devel libbpf-devel bpftool` |
| NixOS | `environment.systemPackages = [ pkgs.clang pkgs.llvm pkgs.libbpf pkgs.bpftools pkgs.elfutils pkgs.zlib ];` |

Kernel requirements: `CONFIG_BPF_SYSCALL=y`, `CONFIG_DEBUG_INFO_BTF=y` (for `/sys/kernel/btf/vmlinux`
and CO-RE), `CONFIG_BPF_JIT=y` (and preferably `CONFIG_BPF_JIT_ALWAYS_ON=y`), `CONFIG_NET_CLS_BPF`/
`CONFIG_NET_SCH_INGRESS` (tc), `CONFIG_CGROUP_BPF=y` (cgroup hooks), `CONFIG_NETFILTER_BPF_LINK=y`
(nf-10). Check them with `grep -E 'CONFIG_(BPF|DEBUG_INFO_BTF|CGROUP_BPF|NETFILTER_BPF_LINK)' /boot/config-$(uname -r)`.

### Build

```sh
make -C examples/ebpf          # everything; no privileges needed
make -C examples/ebpf list
make -C examples/ebpf vmtest   # boots a QEMU guest; needs qemu-system-x86_64 + busybox-static
```

## Running the loaders

Every loader needs privileges to load and attach: `[ROOT REQUIRED: CAP_BPF to load (kernel ≥ 5.8),
CAP_NET_ADMIN to attach XDP/tc/cgroup programs; CAP_PERFMON for tracing programs]`. They are all
`[LAB ONLY]`: run them in a disposable VM or a network namespace, never on a production interface.
Use a capability-scoped execution rather than a root shell:

```sh
# Least privilege: only the capabilities needed, no root shell.
sudo systemd-run --pty --uid="$USER" -p AmbientCapabilities="CAP_BPF CAP_NET_ADMIN" \
     -p CapabilityBoundingSet="CAP_BPF CAP_NET_ADMIN" ./xdp-01-blocklist/xdp_blocklist -i veth0 -m skb -b 192.0.2.0/24
```

A safe topology for interactive tests (a veth pair between two namespaces):

```sh
sudo ip netns add fw; sudo ip netns add peer
sudo ip link add veth0 netns fw type veth peer name veth1 netns peer
sudo ip -n fw addr add 192.0.2.1/24 dev veth0;  sudo ip -n fw link set veth0 up
sudo ip -n peer addr add 192.0.2.2/24 dev veth1; sudo ip -n peer link set veth1 up
sudo ip netns exec fw ./xdp-01-blocklist/xdp_blocklist -i veth0 -m skb -b 192.0.2.2/32
sudo ip netns exec peer ping -c1 192.0.2.1      # dropped by XDP
sudo ip netns del fw; sudo ip netns del peer    # cleanup
```

Native-mode XDP on veth needs an XDP program on the peer, or `-m skb` (generic XDP). Generic XDP runs
after the sk_buff is allocated (`net/core/dev.c: do_xdp_generic()`), so it is a functional test, not
a performance one.

## What was verified (lab host)

See [`status/validation-D.md`](../../status/validation-D.md) for commands and trimmed output.

- **Compiled**: every example under `clang 14 -Werror` (BPF) and `gcc 11 -Werror` with the hardening
  flags (user space).
- **Verified**: every BPF object was loaded by the 6.8.0-149-generic in-kernel verifier inside a
  QEMU/KVM guest booted from the same kernel image. `verified_insns` per program is recorded.
- **Functionally tested**: `BPF_PROG_TEST_RUN` with crafted IPv4/IPv6 packets (XDP, tc,
  socket filter, cgroup_skb, netfilter), plus real `connect()`/`sendto()` against cgroup-attached
  programs in the guest.
- **Not tested**: native-driver XDP and hardware offload, throughput, ARM64 builds.

## Security notes common to all examples

- **Fail-closed parsing**: truncated or malformed headers are dropped on ingress filters. Unknown
  EtherTypes are passed, so ARP and ND keep working.
- **Policy in maps, code frozen**: tunables that never change at runtime live in `.rodata`
  (`const volatile`). libbpf freezes `.rodata` after load, and the verifier treats it as constant
  and prunes the dead branches. Policy that changes lives in maps.
- **Pinning is delegation**: whoever can open a pinned map in bpffs, and pass the `bpf(2)`
  permission checks, can rewrite the policy. Loaders create pin directories with mode 0700. See
  [11.6](../../docs/11-ebpf/11.6-privileges-token-bpffs.md).
- **Links over legacy attach**: XDP/TCX/cgroup/netfilter attachments use `bpf_link` where the API
  allows it, so a crashed loader detaches its programs (unless the link is pinned), and another tool
  cannot silently replace them.
