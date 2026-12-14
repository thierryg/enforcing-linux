# trace-07-error-injection-demo — [LAB ONLY] why bpf_override_return() is not enforcement

> **Kernel:** >= 4.16 (`bpf_override_return`) · **Tested build:** Ubuntu 22.04.5 HWE, kernel 6.8.0-149-generic, clang 14, bpftool 7.4.0, libbpf 1.4 · **Architectures:** x86_64 (arm64: rebuild, `__TARGET_ARCH_arm64`) · **Chapter:** [12 — Observability and tracing](../../../docs/12-ftrace-tracing/README.md)

## Purpose

A deliberately *bad* example: a kprobe on the `unshare(2)` syscall entry that uses `bpf_override_return()` to make the syscall fail with `EPERM` for one target PID. It exists to show, with working code, the limits documented in [12.7](../../../docs/12-ftrace-tracing/12.7-network-observation-vs-enforcement.md).

## Security property

None as a control. It demonstrates *fault injection*: the probed function is skipped and its return value replaced. The loader refuses to run without `--i-understand-this-is-lab-only`.

## Prerequisites

| Item | Requirement |
|---|---|
| Kernel | >= 4.16 (`bpf_override_return`); `CONFIG_BPF_SYSCALL=y`, `CONFIG_DEBUG_INFO_BTF=y` (for CO-RE and `/sys/kernel/btf/vmlinux`), **`CONFIG_BPF_KPROBE_OVERRIDE=y`** (set on the lab host `/boot/config-6.8.0-149-generic`; off in many kernels) and `CONFIG_FUNCTION_ERROR_INJECTION=y` |
| Toolchain | clang/LLVM >= 11 (tested: clang 14), bpftool >= 5.x for `gen skeleton` (tested: v7.4.0), libbpf >= 1.0 (tested: 1.4, static, from the kernel headers package), libelf, zlib |
| Privileges to run | [ROOT REQUIRED: `CAP_BPF` + `CAP_PERFMON` (kprobe attach)] [LAB ONLY: disposable VM] |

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
make            # vmlinux.h (once, in ../common), errinj.bpf.o, errinj.skel.h, errinj
make clean
```

The BPF object is compiled with `clang -g -O2 -target bpf -Werror`; the loader with the
strict flags from [CONTRIBUTING.md §5](../../../CONTRIBUTING.md) (PIE, full RELRO,
`-fstack-protector-strong`, `_FORTIFY_SOURCE`). Validation records:
`status/validation-D.md`. The object is also loaded through the real verifier in a
disposable QEMU VM by [`../verify/`](../verify/) (never on the lab host).

## Run

```bash
# in a disposable VM only
sleep 1000 & T=$!
./errinj --i-understand-this-is-lab-only -p $T &
# (unshare from inside the target is what fails; a different PID is unaffected)
```

## Expected output

```
unshare(2) now returns EPERM for tgid 4242; Ctrl-C to stop
overridden calls: 0
```
(Illustrative.)

## Cleanup

`Ctrl-C` (SIGINT) or SIGTERM: the skeleton's `__destroy()` closes the BPF links, which
detaches the programs; nothing is pinned in bpffs, so nothing persists after exit.
Verify with `bpftool prog show` / `bpftool link show`.

## Security analysis

Why this must never be used as a security boundary:
1. **Kernel-build dependent**: fails to load where `CONFIG_BPF_KPROBE_OVERRIDE` is off.
2. **Bypassable**: `clone(2)`/`clone3(2)` with `CLONE_NEW*` and `setns(2)` reach the same
   kernel functionality. The correct layers are the LSM hook `userns_create` (6.1), seccomp,
   or `user.max_user_namespaces=0`.
3. **Fail-open**: detaching the probe (or killing the loader) silently removes the "policy".
4. **State corruption risk**: the whole function is skipped. Only functions annotated with
   `ALLOW_ERROR_INJECTION()` are eligible precisely because skipping arbitrary functions
   breaks locking/refcounting invariants.
5. **Not covered by integrity lockdown**: lockdown *confidentiality* blocks kprobes and thus
   this program; *integrity* does not. `[VERIFY]` on the target kernel.
