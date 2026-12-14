# trace-05-module-load — module_load / module_free / module_request events

> **Kernel:** 6.12/6.18 LTS reference; written and statically checked on 6.8.0-149-generic · **Chapter:** [12 — Observability and tracing](../../../docs/12-ftrace-tracing/README.md) · recipes walkthrough: [12.8](../../../docs/12-ftrace-tracing/12.8-recipes.md)

## Purpose

Watches the `module:*` events. `module_request` reveals `request_module()` autoloads, including those triggered by unprivileged actions (opening a socket of a rare family, mounting a filesystem type) — a classic way to pull a vulnerable module into the kernel.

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

`sudo ./trace-module.sh`  [LAB ONLY]

## Expected output

```
        modprobe-5121 [001] ..... 3001.2: module_load: dummy
          kworker-77  [003] ..... 3010.9: module_request: sctp wait=1 call_site=__sock_create+0x1a1/0x2f0
```
(Illustrative.)

## Cleanup

Automatic: an `EXIT` trap removes the dynamic events, triggers, filters and the private tracefs instance
(or, for trace-08, the namespaces simply disappear with the process). Verify with
`cat /sys/kernel/tracing/dynamic_events` and `ls /sys/kernel/tracing/instances`.

## Security analysis

- Prevention: `kernel.modules_disabled=1`, module signature enforcement + lockdown, blacklisting of autoloadable
  families (`install sctp /bin/false`), LoadPin, IPE.
