# trace-08-nft-trace — rule-level tracing with nftables, in an unprivileged namespace

> **Kernel:** 6.12/6.18 LTS reference; written and statically checked on 6.8.0-149-generic · **Chapter:** [12 — Observability and tracing](../../../docs/12-ftrace-tracing/README.md) · recipes walkthrough: [12.8](../../../docs/12-ftrace-tracing/12.8-recipes.md)

## Purpose

Re-executes itself inside `unshare --user --map-root-user --net`, loads a small ruleset that sets `meta nftrace set 1` in a prerouting chain at `priority raw - 1`, runs `nft monitor trace`, and sends an ICMP echo plus a TCP SYN to a port the ruleset drops. The output shows each chain, rule and the final verdict. **Executed on the lab host without privileges** (results in `status/validation-D.md`).

## Prerequisites

- Privileges: None: unprivileged user + network namespace.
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

`./nft-trace.sh`  (no root needed; user namespaces must be allowed)

## Expected output

```
trace id bd3cf4ab inet lks_trace pre rule meta l4proto { icmp, tcp } meta nftrace set 1 (verdict continue)
trace id bd3cf4ab inet lks_trace pre policy accept
trace id bd3cf4ab inet lks_trace in rule tcp dport 2222 counter packets 0 bytes 0 log prefix "lks-drop " drop (verdict drop)
---- counters ----
		icmp type echo-request counter packets 1 bytes 84 accept
		tcp dport 2222 counter packets 2 bytes 120 log prefix "lks-drop " drop
```
(Real output, trimmed; nftables 1.0.2, kernel 6.8.0-149. The SYN is counted twice because the client retransmits.)

## Cleanup

Automatic: an `EXIT` trap removes the dynamic events, triggers, filters and the private tracefs instance
(or, for trace-08, the namespaces simply disappear with the process). Verify with
`cat /sys/kernel/tracing/dynamic_events` and `ls /sys/kernel/tracing/instances`.

## Security analysis

- This is the correct tool to debug a firewall: it is netfilter's own instrumentation (`NFT_MSG_TRACE` netlink
  messages from `net/netfilter/nf_tables_trace.c`), not a probe.
- The `log` statement emits nothing in a non-initial netns unless `net.netfilter.nf_log_all_netns=1` is set in the
  init netns (a deliberate isolation default).
- Tracing every packet is expensive: always restrict `meta nftrace set 1` with a match.
- Equivalent for iptables: `iptables -t raw -A PREROUTING ... -j TRACE` (output via `xtables-monitor --trace` with
  iptables-nft, or the kernel log with iptables-legacy).
