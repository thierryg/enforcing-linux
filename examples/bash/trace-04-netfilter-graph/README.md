# trace-04-netfilter-graph — [LAB ONLY] function_graph through nf_hook_slow

> **Kernel:** 6.12/6.18 LTS reference; written and statically checked on 6.8.0-149-generic · **Chapter:** [12 — Observability and tracing](../../../docs/12-ftrace-tracing/README.md) · recipes walkthrough: [12.8](../../../docs/12-ftrace-tracing/12.8-recipes.md)

## Purpose

Uses the global `function_graph` tracer rooted at `nf_hook_slow()` (net/netfilter/core.c) to show every hook function a packet traverses (nft_do_chain, nf_conntrack_in, NAT, ...) with per-function latency. Saves and restores the global tracer, depth and graph filter. Refuses to run without `--lab`.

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

`sudo ./nf-graph.sh --lab -D 3 -d 5`  then generate traffic  [LAB ONLY]

## Expected output

```
 1)               |  nf_hook_slow() {
 1)               |    nft_do_chain_inet() {
 1)   0.912 us    |      nft_do_chain();
 1)   1.704 us    |    }
 1)               |    ipv4_conntrack_in() {
 1)   2.311 us    |      nf_conntrack_in();
 1)   2.990 us    |    }
 1)   6.220 us    |  }
```
(Illustrative; exact functions depend on the loaded tables and kernel.)

## Cleanup

Automatic: an `EXIT` trap removes the dynamic events, triggers, filters and the private tracefs instance
(or, for trace-08, the namespaces simply disappear with the process). Verify with
`cat /sys/kernel/tracing/dynamic_events` and `ls /sys/kernel/tracing/instances`.

## Security analysis

- **This is not a packet filter** and cannot become one: the tracer observes function entry/exit only. Rule-level
  answers come from `nft monitor trace` ([trace-08](../trace-08-nft-trace/)).
- Overhead is high (two hooks per traced function); keep `max_graph_depth` small and runs short.
- Global tracer: conflicts with any other user of the top-level buffer (e.g. a running trace-cmd).
