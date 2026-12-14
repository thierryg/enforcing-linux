# trace-05-cred-change — privilege transitions via commit_creds()

> **Kernel:** >= 5.11 (`bpf_get_current_task_btf()`), x86_64 >= 5.5 / arm64 >= 6.0 for fentry · **Tested build:** Ubuntu 22.04.5 HWE, kernel 6.8.0-149-generic, clang 14, bpftool 7.4.0, libbpf 1.4 · **Architectures:** x86_64 (arm64: rebuild, `__TARGET_ARCH_arm64`) · **Chapter:** [12 — Observability and tracing](../../../docs/12-ftrace-tracing/README.md)

## Purpose

Reports every credential commit that changes uid/euid/gid or *adds* effective capabilities, flagging `euid != 0 → 0` as `ALERT-TO-ROOT`.

## Security property

Privilege-escalation detection: legitimate transitions (sudo, su, setuid binaries, systemd) are expected and attributable; an `ALERT-TO-ROOT` from an unexpected comm (and without a preceding exec of a setuid binary in `trace-01-exec`) is the classic signature of `commit_creds(prepare_kernel_cred(...))` kernel exploits.

## Prerequisites

| Item | Requirement |
|---|---|
| Kernel | >= 5.11 (`bpf_get_current_task_btf()`), x86_64 >= 5.5 / arm64 >= 6.0 for fentry; `CONFIG_BPF_SYSCALL=y`, `CONFIG_DEBUG_INFO_BTF=y` (for CO-RE and `/sys/kernel/btf/vmlinux`) |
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
make            # vmlinux.h (once, in ../common), trace_cred.bpf.o, trace_cred.skel.h, trace_cred
make clean
```

The BPF object is compiled with `clang -g -O2 -target bpf -Werror`; the loader with the
strict flags from [CONTRIBUTING.md §5](../../../CONTRIBUTING.md) (PIE, full RELRO,
`-fstack-protector-strong`, `_FORTIFY_SOURCE`). Validation records:
`status/validation-D.md`. The object is also loaded through the real verifier in a
disposable QEMU VM by [`../verify/`](../verify/) (never on the lab host).

## Run

```bash
./trace_cred    # [LAB ONLY]
```

## Expected output

```
cred-change   pid=6012 ppid=5990 comm=sudo uid 1000->1000 euid 1000->0 gid 1000->1000 capeff 0x0->0x1ffffffffff CAP-GAIN
ALERT-TO-ROOT pid=6020 ppid=5990 comm=exploit uid 1000->0 euid 1000->0 gid 1000->0 capeff 0x0->0x1ffffffffff CAP-GAIN UID-CHANGE
```
(Illustrative. `sudo` itself appears as an euid change at exec of the setuid binary,
done by `begin_new_exec()` → `commit_creds()`.)

## Cleanup

`Ctrl-C` (SIGINT) or SIGTERM: the skeleton's `__destroy()` closes the BPF links, which
detaches the programs; nothing is pinned in bpffs, so nothing persists after exit.
Verify with `bpftool prog show` / `bpftool link show`.

## Security analysis

- **Blind spot**: data-only exploits that overwrite `cred` fields in place, or swap
  `task->cred` pointers, never call `commit_creds()`. Integrity checkers such as LKRG
  (`[OUT-OF-TREE]`) exist for this reason.
- **Observation only**. Enforcement: LSM hooks `task_fix_setuid`, `task_fix_setgid`,
  `capset`, `bprm_creds_from_file` (SafeSetID uses the first two), `no_new_privs`.
- `kernel_cap_t` changed layout in 6.3; the program reads it as 8 raw bytes, valid on
  little-endian x86_64/arm64 only (documented in the source).
