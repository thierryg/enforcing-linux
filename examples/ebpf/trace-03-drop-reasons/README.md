# trace-03-drop-reasons — kfree_skb drop-reason histogram

> **Kernel:** >= 5.17 for the `reason` field (older kernels count everything as reason 0, CO-RE guarded) · **Tested build:** Ubuntu 22.04.5 HWE, kernel 6.8.0-149-generic, clang 14, bpftool 7.4.0, libbpf 1.4 · **Architectures:** x86_64 (arm64: rebuild, `__TARGET_ARCH_arm64`) · **Chapter:** [12 — Observability and tracing](../../../docs/12-ftrace-tracing/README.md)

## Purpose

Counts every `kfree_skb_reason()` by `enum skb_drop_reason` and by L3 protocol, printing a histogram every N seconds. Reason names are read from the running kernel BTF, so new reasons appear automatically.

## Security property

Answers "who dropped my packet?" (netfilter, rp_filter, TCP sequence checks, socket backlog, no listening socket...) without enabling firewall logging and without influencing verdicts. Useful to confirm a firewall rule works, and to detect floods hitting the stack (`TCP_INVALID_SEQUENCE`, `SOCKET_BACKLOG`).

## Prerequisites

| Item | Requirement |
|---|---|
| Kernel | >= 5.17 for the `reason` field (older kernels count everything as reason 0, CO-RE guarded); `CONFIG_BPF_SYSCALL=y`, `CONFIG_DEBUG_INFO_BTF=y` (for CO-RE and `/sys/kernel/btf/vmlinux`) |
| Toolchain | clang/LLVM >= 11 (tested: clang 14), bpftool >= 5.x for `gen skeleton` (tested: v7.4.0), libbpf >= 1.0 (tested: 1.4, static, from the kernel headers package), libelf, zlib |
| Privileges to run | [ROOT REQUIRED: `CAP_BPF` + `CAP_PERFMON` (tracepoint attach)] |

Build dependencies per distribution family (package names checked against each distribution's package index; `bpftool` is the only one whose name varies a lot):

| Family | Command |
|---|---|
| Debian 12+/Ubuntu 22.04+/Mint/Kali | `apt install clang llvm libelf-dev zlib1g-dev libbpf-dev` + Debian: `bpftool`; Ubuntu: `linux-tools-common linux-tools-$(uname -r)` |
| RHEL 9+/Fedora/CentOS Stream/Rocky/Alma/Oracle | `dnf install clang llvm elfutils-libelf-devel zlib-devel libbpf-devel bpftool` |
| SUSE/openSUSE | `zypper install clang llvm libelf-devel zlib-devel libbpf-devel bpftool` |
| Arch/Manjaro | `pacman -S clang llvm libelf zlib libbpf bpf` (the `bpf` package ships bpftool) |
| Gentoo | `emerge --ask sys-devel/clang dev-libs/libbpf dev-util/bpftool virtual/libelf` |
| Alpine | `apk add clang llvm elfutils-dev zlib-dev libbpf-dev bpftool` |
| Void | `xbps-install clang llvm elfutils-devel zlib-devel libbpf-devel bpftool` |
| NixOS | `environment.systemPackages = [ pkgs.clang pkgs.llvm pkgs.elfutils pkgs.zlib pkgs.libbpf pkgs.bpftools ];` |

To link against a distribution libbpf instead of the static one from the kernel headers:
`make LIBBPF_INC=/usr/include LIBBPF_LDLIBS=-lbpf`.

## Build

```bash
make            # vmlinux.h (once, in ../common), drop_reasons.bpf.o, drop_reasons.skel.h, drop_reasons
make clean
```

The BPF object is compiled with `clang -g -O2 -target bpf -Werror`; the loader with the
strict flags from [CONTRIBUTING.md §5](../../../CONTRIBUTING.md) (PIE, full RELRO,
`-fstack-protector-strong`, `_FORTIFY_SOURCE`). Validation records:
`status/validation-D.md`. The object is also loaded through the real verifier in a
disposable QEMU VM by [`../verify/`](../verify/) (never on the lab host).

## Run

```bash
./drop_reasons -i 5 -n     # [LAB ONLY]; -n hides NOT_SPECIFIED
```

## Expected output

```
---- drops by reason ----
       112    3  NO_SOCKET
        57    8  NETFILTER_DROP
         9   11  IP_RPFILTER
         4   30  TCP_INVALID_SEQUENCE
```
(Illustrative. Reason numbers are kernel-version specific — always resolve names from
BTF, as the loader does.)

## Cleanup

`Ctrl-C` (SIGINT) or SIGTERM: the skeleton's `__destroy()` closes the BPF links, which
detaches the programs; nothing is pinned in bpffs, so nothing persists after exit.
Verify with `bpftool prog show` / `bpftool link show`.

## Security analysis

- `kfree_skb` vs `consume_skb`: since 6.0 a free with reason `SKB_CONSUMED` is reported
  through `skb:consume_skb`, so normal consumption is not counted here.
- Many call sites still use plain `kfree_skb()` → `NOT_SPECIFIED`; coverage improves with
  every release (tracked by `include/net/dropreason-core.h`).
- XDP drops (`XDP_DROP`) never allocate an `sk_buff` and are **not** visible here: use the
  `xdp:xdp_exception` tracepoint (aborted/invalid actions only) or per-program counters.
- High drop rates make this tracepoint hot: per-CPU maps keep the cost to a few tens of ns
  per drop, but avoid ring-buffer events per drop under DDoS.
- Comparable tools: `dropwatch` (NET_DM netlink, `CONFIG_NET_DROP_MONITOR`), `perf script
  -e skb:kfree_skb`, `pwru` (Cilium, per-skb function tracing), `retis` (Red Hat).
