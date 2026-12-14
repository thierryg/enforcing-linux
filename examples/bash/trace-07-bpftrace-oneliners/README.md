# trace-07-bpftrace-oneliners — bpftrace scripts for security events

> **Kernel:** 6.12/6.18 LTS reference; written and statically checked on 6.8.0-149-generic · **Chapter:** [12 — Observability and tracing](../../../docs/12-ftrace-tracing/README.md) · recipes walkthrough: [12.8](../../../docs/12-ftrace-tracing/12.8-recipes.md)

## Purpose

Six bpftrace scripts: `exec.bt` (process execution), `connect.bt` (TCP connects, IPv4/IPv6), `drops.bt` (kfree_skb drop reasons and locations), `modules.bt` (module load attempts, loads, autoload requests), `setuid.bt` (euid transitions via commit_creds), `lsm-denials.bt` (non-zero returns of `security_*` dispatchers = LSM denials, any LSM). `run.sh` adds a time limit and lockdown check.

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

`sudo ./run.sh lsm-denials.bt 60`  [LAB ONLY]

## Expected output

```
security_file_open                   comm=nginx            pid=812     uid=33     ret=-13
security_socket_connect              comm=python3          pid=9001    uid=1000   ret=-1
```
(Illustrative.)

## Cleanup

Automatic: an `EXIT` trap removes the dynamic events, triggers, filters and the private tracefs instance
(or, for trace-08, the namespaces simply disappear with the process). Verify with
`cat /sys/kernel/tracing/dynamic_events` and `ls /sys/kernel/tracing/instances`.

## Security analysis

- bpftrace is **not installed** on the lab host, so the `.bt` files were reviewed but **not executed or
  syntax-checked by bpftrace**; only `run.sh` passed shellcheck. `[VERIFY: run bpftrace -d / --dry-run on a VM]`
- Package names: Debian/Ubuntu `bpftrace`, Fedora/RHEL `bpftrace`, SUSE `bpftrace`, Arch `bpftrace`, Gentoo
  `dev-debug/bpftrace` `[VERIFY: Gentoo category]`, Alpine `bpftrace`, NixOS `pkgs.bpftrace`.
- `kretprobe` on `security_*` observes the combined LSM decision; it cannot alter it.
- bpftrace compiles with LLVM at startup and holds root: on production hosts prefer pre-compiled CO-RE tools
  (examples/ebpf/trace-*) loaded by a minimal-capability service.
