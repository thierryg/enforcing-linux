# trace-00-common — shared tracefs helpers

> **Kernel:** 6.12/6.18 LTS reference; written and statically checked on 6.8.0-149-generic · **Chapter:** [12 — Observability and tracing](../../../docs/12-ftrace-tracing/README.md) · recipes walkthrough: [12.8](../../../docs/12-ftrace-tracing/12.8-recipes.md)

## Purpose

Library sourced by every `trace-*` tracefs recipe: locates tracefs (`/sys/kernel/tracing`, falling back to the legacy `/sys/kernel/debug/tracing`), refuses cleanly when tracefs is root-only or when lockdown is in confidentiality mode, creates a **private instance** (`instances/<name>`) so the global buffer is untouched, and registers undo actions run from an `EXIT` trap.

## Prerequisites

- Privileges: n/a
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

n/a (library)

## Expected output

n/a

## Cleanup

Automatic: an `EXIT` trap removes the dynamic events, triggers, filters and the private tracefs instance
(or, for trace-08, the namespaces simply disappear with the process). Verify with
`cat /sys/kernel/tracing/dynamic_events` and `ls /sys/kernel/tracing/instances`.

## Security analysis

Never executed directly. The undo stack guarantees that probes, filters, triggers and instances are removed on exit, including Ctrl-C. Undo actions are built only from constant strings and validated arguments (the callers validate PIDs, comm, function names with regular expressions before they reach tracefs).
