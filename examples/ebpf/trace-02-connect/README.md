# trace-02-connect — observe outbound TCP connects (fentry/tcp_connect)

> **Kernel:** >= 5.5 on x86_64 (BPF trampoline), >= 6.0 on arm64 · **Tested build:** Ubuntu 22.04.5 HWE, kernel 6.8.0-149-generic, clang 14, bpftool 7.4.0, libbpf 1.4 · **Architectures:** x86_64 (arm64: rebuild, `__TARGET_ARCH_arm64`) · **Chapter:** [12 — Observability and tracing](../../../docs/12-ftrace-tracing/README.md)

## Purpose

Prints PID, UID, comm, the final 4-tuple (IPv4 or IPv6) and the cgroup ID for every active TCP open, from the `fentry` hook on `tcp_connect()`.

## Security property

Network-connection attribution to processes and cgroups (exfiltration/C2 detection, egress-policy auditing). The 4-tuple is read from kernel memory after routing and port selection, so it cannot be spoofed by changing user memory after the syscall started (no TOCTOU).

## Prerequisites

| Item | Requirement |
|---|---|
| Kernel | >= 5.5 on x86_64 (BPF trampoline), >= 6.0 on arm64; `CONFIG_BPF_SYSCALL=y`, `CONFIG_DEBUG_INFO_BTF=y` (for CO-RE and `/sys/kernel/btf/vmlinux`), `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS=y` (trampolines) |
| Toolchain | clang/LLVM >= 11 (tested: clang 14), bpftool >= 5.x for `gen skeleton` (tested: v7.4.0), libbpf >= 1.0 (tested: 1.4, static, from the kernel headers package), libelf, zlib |
| Privileges to run | [ROOT REQUIRED: `CAP_BPF` + `CAP_PERFMON` (fentry attach)] |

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
make            # vmlinux.h (once, in ../common), trace_connect.bpf.o, trace_connect.skel.h, trace_connect
make clean
```

The BPF object is compiled with `clang -g -O2 -target bpf -Werror`; the loader with the
strict flags from [CONTRIBUTING.md §5](../../../CONTRIBUTING.md) (PIE, full RELRO,
`-fstack-protector-strong`, `_FORTIFY_SOURCE`). Validation records:
`status/validation-D.md`. The object is also loaded through the real verifier in a
disposable QEMU VM by [`../verify/`](../verify/) (never on the lab host).

## Run

```bash
./trace_connect      # [LAB ONLY], as above with setpriv/ambient caps
```

## Expected output

```
41290   uid=1000   curl             10.0.2.15:49822 -> 93.184.215.14:443 cg=8812
41301   uid=0      apt              2a01:db8::15:51110 -> 2001:db8:1::5:80 cg=1403
```
(Illustrative.)

## Cleanup

`Ctrl-C` (SIGINT) or SIGTERM: the skeleton's `__destroy()` closes the BPF links, which
detaches the programs; nothing is pinned in bpffs, so nothing persists after exit.
Verify with `bpftool prog show` / `bpftool link show`.

## Security analysis

- **Detects**: active TCP opens, per process and cgroup.
- **Does not see**: UDP/QUIC "connections" (hook `udp_sendmsg`/`ip_make_skb` or use
  cgroup `sendmsg4/6`), connections that fail before `tcp_connect()` (route lookup
  failure, `EADDRNOTAVAIL`), TCP Fast Open data paths are seen (TFO still calls
  `tcp_connect()`), raw-socket crafted SYNs (no socket state), inbound connections
  (hook `inet_csk_accept` fexit).
- **Cannot block**: use [cgroup-06-connect-allowlist](../cgroup-06-connect-allowlist/),
  BPF LSM `socket_connect` ([lsm-01-connect-cidr](../lsm-01-connect-cidr/)), Landlock
  ABI v4 (`LANDLOCK_ACCESS_NET_CONNECT_TCP`, kernel 6.7) or nftables `output` rules.
- `tcp_connect` is an internal, non-ABI function: it could be renamed or inlined in a
  future kernel; libbpf then fails at attach time (fail-closed for monitoring = you
  notice). The stable alternative is the `sock:inet_sock_set_state` tracepoint
  (filter `newstate == TCP_SYN_SENT`).
