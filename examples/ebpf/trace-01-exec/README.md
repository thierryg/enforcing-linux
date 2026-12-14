# trace-01-exec — observe every successful exec (tracepoint + ring buffer)

> **Kernel:** >= 5.8 (ring buffer); tracepoint `sched:sched_process_exec` exists since 3.4 · **Tested build:** Ubuntu 22.04.5 HWE, kernel 6.8.0-149-generic, clang 14, bpftool 7.4.0, libbpf 1.4 · **Architectures:** x86_64 (arm64: rebuild, `__TARGET_ARCH_arm64`) · **Chapter:** [12 — Observability and tracing](../../../docs/12-ftrace-tracing/README.md)

## Purpose

Prints one line per successful `execve(2)`/`execveat(2)`: PID, parent PID, real and effective UID, audit login UID (`auid`, survives `su`/`sudo`), cgroup ID (identifies the container/systemd unit), the new `comm`, and the resolved filename.

## Security property

Process-execution visibility with attribution (auid + cgroup), the basis of most host intrusion-detection rules ("shell spawned by a web server", "binary run from /tmp"). **Detection, not prevention**: the tracepoint fires after the point of no return in `fs/exec.c: exec_binprm()`.

## Prerequisites

| Item | Requirement |
|---|---|
| Kernel | >= 5.8 (ring buffer); tracepoint `sched:sched_process_exec` exists since 3.4; `CONFIG_BPF_SYSCALL=y`, `CONFIG_DEBUG_INFO_BTF=y` (for CO-RE and `/sys/kernel/btf/vmlinux`) |
| Toolchain | clang/LLVM >= 11 (tested: clang 14), bpftool >= 5.x for `gen skeleton` (tested: v7.4.0), libbpf >= 1.0 (tested: 1.4, static, from the kernel headers package), libelf, zlib |
| Privileges to run | [ROOT REQUIRED: `CAP_BPF` + `CAP_PERFMON` to load and attach a tracepoint program (kernel >= 5.8); `CAP_SYS_ADMIN` on older kernels] |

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
make            # vmlinux.h (once, in ../common), trace_exec.bpf.o, trace_exec.skel.h, trace_exec
make clean
```

The BPF object is compiled with `clang -g -O2 -target bpf -Werror`; the loader with the
strict flags from [CONTRIBUTING.md §5](../../../CONTRIBUTING.md) (PIE, full RELRO,
`-fstack-protector-strong`, `_FORTIFY_SOURCE`). Validation records:
`status/validation-D.md`. The object is also loaded through the real verifier in a
disposable QEMU VM by [`../verify/`](../verify/) (never on the lab host).

## Run

```bash
# least-privilege execution instead of a root shell [LAB ONLY]
sudo setpriv --reuid=$(id -u) --regid=$(id -g) --init-groups \
     --inh-caps=+bpf,+perfmon --ambient-caps=+bpf,+perfmon ./trace_exec
./trace_exec -u 1000      # only uid 1000
```

## Expected output

```
PID      PPID     UID         EUID        AUID            CGROUP      COMM             FILENAME
41237    41190    uid=1000   euid=1000   auid=1000       cg=8812     ls               /usr/bin/ls
41240    41190    uid=1000   euid=0      auid=1000       cg=8812     sudo             /usr/bin/sudo
41241    41240    uid=0      euid=0      auid=1000       cg=8812     id               /usr/bin/id
```
(Illustrative: the program was compiled and verifier-checked, not run on the lab host.)

## Cleanup

`Ctrl-C` (SIGINT) or SIGTERM: the skeleton's `__destroy()` closes the BPF links, which
detaches the programs; nothing is pinned in bpffs, so nothing persists after exit.
Verify with `bpftool prog show` / `bpftool link show`.

## Security analysis

- **Protects / detects**: execution of unexpected binaries, privilege use via setuid
  helpers (euid 0 with auid != 0), container breakouts that exec on the host (cgroup ID
  of the host).
- **Does not**: see failed exec attempts (use `syscalls:sys_enter_execve` or LSM
  `bprm_check_security`); see code executed without exec (`memfd_create` + `execveat`
  *is* seen; shellcode injected with `ptrace` or interpreters running scripts read from
  stdin are not); prevent anything.
- **Filename caveat**: the filename is the path passed by the caller (resolved for
  `execveat` with `AT_EMPTY_PATH` as `/dev/fd/N`), not a canonical path; symlink races
  are possible. Use `bpf_d_path()` on `bprm->file` from an LSM/fentry hook if you need
  the canonical path.
- **Event loss**: if the consumer is slow, `bpf_ringbuf_reserve()` fails and the event
  is dropped — an attacker can try to flood exec events to hide one. Count losses and
  alert on them in production designs.
