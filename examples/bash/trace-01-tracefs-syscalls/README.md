# trace-01-tracefs-syscalls — syscall events with an in-kernel PID filter

> **Kernel:** 6.12/6.18 LTS reference; written and statically checked on 6.8.0-149-generic · **Chapter:** [12 — Observability and tracing](../../../docs/12-ftrace-tracing/README.md) · recipes walkthrough: [12.8](../../../docs/12-ftrace-tracing/12.8-recipes.md)

## Purpose

Enables `syscalls:sys_enter_*` (and optionally `sys_exit_*`) events for a list of security-relevant system calls (`openat, execve, connect, ptrace, init_module, finit_module, bpf` by default) in a private instance, filtered in the kernel on `common_pid`.

## Prerequisites

- Privileges: [ROOT REQUIRED: write access to tracefs (mode 0700 root on most distributions); `CAP_SYS_ADMIN` for dynamic events]
- Kernel: tracefs (`CONFIG_TRACING`), plus the feature named above. Check with
  `grep -E 'CONFIG_(FTRACE_SYSCALLS|KPROBE_EVENTS|FPROBE_EVENTS|HIST_TRIGGERS|FUNCTION_GRAPH_TRACER)=' /boot/config-$(uname -r)`.
- Lockdown must not be in `confidentiality` mode (`cat /sys/kernel/security/lockdown`).

| Family | Tracing userland (optional: these recipes only need a shell and tracefs) |
|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install trace-cmd linux-tools-common` (Ubuntu `perf` = `linux-tools-$(uname -r)`; Debian `perf` = `linux-perf`) |
| RHEL/Fedora/CentOS Stream/Rocky/Alma/Oracle | `dnf install trace-cmd perf` |
| SUSE/openSUSE | `zypper install trace-cmd perf` |
| Arch/Manjaro | `pacman -S trace-cmd perf` |
| Gentoo | `emerge --ask dev-util/trace-cmd dev-util/perf` |
| Alpine | `apk add trace-cmd perf` `[VERIFY: Alpine package names]` |
| Void | `xbps-install trace-cmd` `[VERIFY]` |
| NixOS | `environment.systemPackages = [ pkgs.trace-cmd pkgs.linuxPackages.perf ];` |

## Build / check

```bash
make check     # shellcheck -x and bash -n; nothing is executed
```

## Run

`sudo ./trace-syscalls.sh -p 1234 -d 20 -x`  [LAB ONLY]

## Expected output

```
     curl-41290 [002] ..... 1432.101: sys_connect(fd: 5, uservaddr: 7ffd8a1c, addrlen: 10)
     curl-41290 [002] ..... 1432.102: sys_connect -> 0xffffffffffffff8d
```
(`-115` = `EINPROGRESS`, non-blocking connect. Illustrative.)

## Cleanup

Automatic: an `EXIT` trap removes the dynamic events, triggers, filters and the private tracefs instance
(or, for trace-08, the namespaces simply disappear with the process). Verify with
`cat /sys/kernel/tracing/dynamic_events` and `ls /sys/kernel/tracing/instances`.

## Security analysis

- Pointer arguments are printed as **addresses**: the syscall events do not dereference user memory (by design: the
  value could change after the event, see TOCTOU in 12.7). Use a kprobe/fprobe with `:ustring` or eBPF if you need
  the content, and accept the race.
- Cost: one event per call even when filtered out late; the filter is evaluated in the kernel before the event is
  committed to the ring buffer, so filtered events are cheap but not free.
- Observation only. To block, use seccomp ([13](../../../docs/13-seccomp/README.md)) or an LSM.
