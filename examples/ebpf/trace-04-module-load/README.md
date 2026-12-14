# trace-04-module-load — module load attempts vs. successes

> **Kernel:** >= 5.8 (ring buffer); `module:module_load` requires `CONFIG_MODULES=y` · **Tested build:** Ubuntu 22.04.5 HWE, kernel 6.8.0-149-generic, clang 14, bpftool 7.4.0, libbpf 1.4 · **Architectures:** x86_64 (arm64: rebuild, `__TARGET_ARCH_arm64`) · **Chapter:** [12 — Observability and tracing](../../../docs/12-ftrace-tracing/README.md)

## Purpose

Reports every `init_module(2)`/`finit_module(2)` attempt (syscall tracepoints) and every successful link of a module (`module:module_load`, with name and taint flags).

## Security property

Kernel-integrity monitoring: an attempt without a matching LOADED line is a refused load (signature enforcement, lockdown, LoadPin, IPE, LSM); a LOADED line with taint `E` (unsigned) or `O` (out-of-tree) on a production host is an alert.

## Prerequisites

| Item | Requirement |
|---|---|
| Kernel | >= 5.8 (ring buffer); `module:module_load` requires `CONFIG_MODULES=y`; `CONFIG_BPF_SYSCALL=y`, `CONFIG_DEBUG_INFO_BTF=y` (for CO-RE and `/sys/kernel/btf/vmlinux`), `CONFIG_FTRACE_SYSCALLS=y` for `syscalls:*` tracepoints |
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
make            # vmlinux.h (once, in ../common), trace_module.bpf.o, trace_module.skel.h, trace_module
make clean
```

The BPF object is compiled with `clang -g -O2 -target bpf -Werror`; the loader with the
strict flags from [CONTRIBUTING.md §5](../../../CONTRIBUTING.md) (PIE, full RELRO,
`-fstack-protector-strong`, `_FORTIFY_SOURCE`). Validation records:
`status/validation-D.md`. The object is also loaded through the real verifier in a
disposable QEMU VM by [`../verify/`](../verify/) (never on the lab host).

## Run

```bash
./trace_module &   # [LAB ONLY]
sudo modprobe dummy   # in a disposable VM
```

## Expected output

```
ATTEMPT finit_module  pid=5121 uid=0 comm=modprobe fd=3
LOADED  dummy                taints=0x0 pid=5121 uid=0 comm=modprobe
```
(Illustrative.)

## Cleanup

`Ctrl-C` (SIGINT) or SIGTERM: the skeleton's `__destroy()` closes the BPF links, which
detaches the programs; nothing is pinned in bpffs, so nothing persists after exit.
Verify with `bpftool prog show` / `bpftool link show`.

## Security analysis

- **Prevention lives elsewhere**: `kernel.modules_disabled=1` (one-way), `module.sig_enforce=1`
  / `CONFIG_MODULE_SIG_FORCE`, lockdown, LoadPin, IPE, or a BPF LSM program on
  `kernel_read_file` / `kernel_load_data`.
- Autoloads triggered by unprivileged actions (e.g. `socket(AF_xxx)` → `request_module()`)
  appear as `comm=modprobe` run by the kernel usermode helper; correlate with
  `trace-01-exec` (parent is kworker) or disable autoload by blacklisting
  (`install <mod> /bin/false`) or `kernel.modules_disabled`.
- A rootkit that is already in the kernel can detach BPF programs or hide events; this is
  a tripwire for the *loading* step only.
