# trace-03-kprobe-file-open — dynamic probe on do_sys_openat2 (kprobe or fprobe event)

> **Kernel:** 6.12/6.18 LTS reference; written and statically checked on 6.8.0-149-generic · **Chapter:** [12 — Observability and tracing](../../../docs/12-ftrace-tracing/README.md) · recipes walkthrough: [12.8](../../../docs/12-ftrace-tracing/12.8-recipes.md)

## Purpose

Registers a dynamic event on `do_sys_openat2()` with fetch-args: classic kprobe syntax with `$argN` (kernel 4.20) and `:ustring` (5.5), or (with `-m fprobe`) an fprobe event that names arguments from BTF and follows `how->flags` (fprobe events and BTF args: 6.5; `->` field access: 6.6 — per the v6.5/v6.6 `fprobetrace` documentation).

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

`sudo ./trace-open.sh -m fprobe -c cat -d 10`  [LAB ONLY]

## Expected output

```
             cat-7001 [000] ...1. 2101.33: openat2: (do_sys_openat2+0x0/0xe0) dfd=-100 filename="/etc/shadow" flags=0x0
```
(Illustrative.)

## Cleanup

Automatic: an `EXIT` trap removes the dynamic events, triggers, filters and the private tracefs instance
(or, for trace-08, the namespaces simply disappear with the process). Verify with
`cat /sys/kernel/tracing/dynamic_events` and `ls /sys/kernel/tracing/instances`.

## Security analysis

- `do_sys_openat2` is not ABI. Probing internal functions is fragile across kernel versions and can be blacklisted
  (`NOKPROBE_SYMBOL`, `/sys/kernel/debug/kprobes/blacklist`).
- The filename is read from **user memory** at function entry, before the kernel's own `getname()` copy: a racing
  thread can make the trace say `/tmp/x` while the kernel opens `/etc/shadow`. Never base an enforcement decision on
  it (see 12.7).
- Kprobes are refused by lockdown in confidentiality mode (`LOCKDOWN_KPROBES`).
