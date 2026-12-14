# trace-06-file-open — opens under a watched prefix and every LSM denial (fexit/security_file_open)

> **Kernel:** >= 5.10 (`bpf_d_path`), x86_64 >= 5.5 / arm64 >= 6.0 for fexit · **Tested build:** Ubuntu 22.04.5 HWE, kernel 6.8.0-149-generic, clang 14, bpftool 7.4.0, libbpf 1.4 · **Architectures:** x86_64 (arm64: rebuild, `__TARGET_ARCH_arm64`) · **Chapter:** [12 — Observability and tracing](../../../docs/12-ftrace-tracing/README.md)

## Purpose

Reports opens of files under a prefix (default `/etc/`) and **every open denied by any LSM**, with the canonical path from `bpf_d_path()` and the error returned.

## Security property

File-integrity/access monitoring (who reads `/etc/shadow`?) and an LSM-agnostic stream of "security violations" (SELinux/AppArmor/Landlock/BPF-LSM denials of `open`) that does not depend on audit configuration.

## Prerequisites

| Item | Requirement |
|---|---|
| Kernel | >= 5.10 (`bpf_d_path`), x86_64 >= 5.5 / arm64 >= 6.0 for fexit; `CONFIG_BPF_SYSCALL=y`, `CONFIG_DEBUG_INFO_BTF=y` (for CO-RE and `/sys/kernel/btf/vmlinux`) |
| Toolchain | clang/LLVM >= 11 (tested: clang 14), bpftool >= 5.x for `gen skeleton` (tested: v7.4.0), libbpf >= 1.0 (tested: 1.4, static, from the kernel headers package), libelf, zlib |
| Privileges to run | [ROOT REQUIRED: `CAP_BPF` + `CAP_PERFMON` (fexit attach)] |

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
make            # vmlinux.h (once, in ../common), trace_open.bpf.o, trace_open.skel.h, trace_open
make clean
```

The BPF object is compiled with `clang -g -O2 -target bpf -Werror`; the loader with the
strict flags from [CONTRIBUTING.md §5](../../../CONTRIBUTING.md) (PIE, full RELRO,
`-fstack-protector-strong`, `_FORTIFY_SOURCE`). Validation records:
`status/validation-D.md`. The object is also loaded through the real verifier in a
disposable QEMU VM by [`../verify/`](../verify/) (never on the lab host).

## Run

```bash
./trace_open -p /etc/      # [LAB ONLY]
./trace_open -p ""         # LSM denials only
```

## Expected output

```
open    pid=7001 uid=0 comm=cat              R  ret=0 /etc/shadow
DENIED  pid=7010 uid=33 comm=nginx            R  ret=-13 /home/alice/.ssh/id_ed25519
```
(Illustrative.)

## Cleanup

`Ctrl-C` (SIGINT) or SIGTERM: the skeleton's `__destroy()` closes the BPF links, which
detaches the programs; nothing is pinned in bpffs, so nothing persists after exit.
Verify with `bpftool prog show` / `bpftool link show`.

## Security analysis

- `security_file_open()` runs once per `open` that reaches `do_dentry_open()`; DAC
  failures (`EACCES` from `inode_permission()`) happen earlier and are **not** seen here —
  only LSM (and fanotify permission) denials are.
- Hot path: every open on the system enters the program; the prefix filter runs in the
  kernel and non-matching events are discarded before reaching user space, but the cost of
  `bpf_d_path()` is paid for every open. Measure before deploying on file-heavy servers.
- This is a TRACING program; it cannot change `ret`. The enforcing equivalent is
  `SEC("lsm/file_open")` (see `examples/ebpf/lsm-*` and [04 LSM](../../../docs/04-lsm/README.md)).
