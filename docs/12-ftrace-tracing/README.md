# 12 — Kernel Observability and Tracing: ftrace, Probes, perf, eBPF, auditd, and Why Tracing Is Not Enforcement

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked) · **Distributions:** Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10 and rebuilds, Fedora, SLES 15 SP6/16 and openSUSE, Arch, Gentoo, Alpine, NixOS (per-distribution notes in [Distribution notes](#distribution-notes)) ·
> **Tools:** trace-cmd ≥ 3.0, KernelShark ≥ 2.0, perf (matching the kernel), bpftrace ≥ 0.16, bpftool ≥ 7.0, libbpf ≥ 1.0, clang ≥ 11, SystemTap ≥ 4.8, LTTng ≥ 2.13, audit userspace ≥ 3.0 · **Architectures:** x86_64, ARM64 (architecture-specific behavior marked `[ARCH: x]`) · **Maturity:** ftrace, tracepoints, kprobes, perf, audit: mature (15+ years upstream); fprobe events and BTF probe arguments: recent (6.5/6.6) · **Verified:** 2026-12-10 against docs.kernel.org (`trace/ftrace.rst`, `trace/kprobetrace.rst`, `trace/fprobetrace.rst` for v6.5–v7.x, `admin-guide/perf-security.rst`), the kernel headers of the lab host (6.8.0-149-generic: `include/linux/security.h`, `include/linux/perf_event.h`), `/boot/config-6.8.0-149-generic`, and the sources cited in each section

## Contents

- [Overview](#overview)
- Sections
  - [12.1 Taxonomy: monitoring, tracing, auditing, enforcement, detection, prevention](12.1-taxonomy-observe-vs-enforce.md)
  - [12.2 ftrace and tracefs internals](12.2-ftrace-tracefs.md)
  - [12.3 Tracepoints, kprobes, kretprobes, fprobes, eprobes, uprobes, error injection](12.3-tracepoints-kprobes-fprobes.md)
  - [12.4 perf, eBPF tracing and bpftrace](12.4-perf-ebpf-bpftrace.md)
  - [12.5 SystemTap, LTTng, trace-cmd, KernelShark](12.5-systemtap-lttng-tracecmd-kernelshark.md)
  - [12.6 The kernel audit subsystem from a tracing perspective](12.6-auditd.md)
  - [12.7 Network observation vs. enforcement — why ftrace is not a packet filter (SPEC §11.3)](12.7-network-observation-vs-enforcement.md)
  - [12.8 Recipes: the examples, walked through](12.8-recipes.md)
  - [12.9 Protecting the tracing interfaces and minimizing overhead](12.9-protecting-tracing-interfaces.md)
- [Where each mechanism sits](#where-each-mechanism-sits)
- [Mechanism cards](#mechanism-cards)
  - [ftrace](#card-ftrace) · [kprobes / kretprobes / fprobes](#card-kprobes) · [tracepoints](#card-tracepoints) · [eBPF tracing](#card-ebpf-tracing) · [perf events](#card-perf) · [auditd / kernel audit](#card-audit)
- [Security analysis](#security-analysis)
- [Distribution notes](#distribution-notes)
- [Examples in this repository](#examples-in-this-repository)
- [Verification log](#verification-log)
- [References](#references)

## Overview

Linux has several *independent* observation mechanisms that grew up in parallel and now share
infrastructure:

| Mechanism | First upstream | What it instruments | Primary consumer interface |
|---|---|---|---|
| **ftrace** (function tracer) | 2.6.27 (2008) | entry (and, with function_graph, exit) of almost every kernel function, via compiler-inserted `mcount`/`__fentry__` calls patched at runtime | tracefs (`/sys/kernel/tracing`) |
| **Tracepoints / trace events** | 2.6.28 (tracepoints), 2.6.31–32 (`TRACE_EVENT` macro) | static, named instrumentation points with a defined record format | tracefs `events/`, perf, eBPF (`tracepoint`, `raw_tp`, `tp_btf`) |
| **kprobes / kretprobes** | 2.6.9 (2004) | (almost) any kernel instruction / function return, dynamically | tracefs `kprobe_events`, perf probe, eBPF (`kprobe`, `kretprobe`, `kprobe_multi`) |
| **fprobes** | 5.18 (API), 6.5 (fprobe *events*) | function entry/exit through the ftrace infrastructure (no int3) | eBPF `kprobe_multi` (5.18), tracefs `dynamic_events` `f:` (6.5) |
| **uprobes** | 3.5 | user-space instructions | tracefs `uprobe_events`, perf, eBPF |
| **perf events** | 2.6.31 | hardware PMU counters, software events, tracepoints, probes | `perf_event_open(2)`, `perf` tool |
| **eBPF tracing** | 4.1 (kprobe programs) → 5.5 (fentry/fexit, BTF trampolines) | programmable handlers attached to all of the above | `bpf(2)`, libbpf, bpftrace, BCC |
| **Kernel audit** | 2.6.6 (audit), syscall auditing via `audit_syscall_entry/exit` | syscalls matching rules, LSM decisions (AVC), configuration changes | netlink `NETLINK_AUDIT`, `auditd` |

The defining property that this chapter keeps coming back to: **all of these mechanisms observe**.
None of them, used as designed, can veto an operation. A small number of escape hatches
(`bpf_override_return()` on functions in the error-injection list, `fmod_ret` programs, ftrace
ops with `FTRACE_OPS_FL_IPMODIFY` as used by livepatch, `bpf_send_signal()`) *can* change what the
kernel does, and §[12.7](12.7-network-observation-vs-enforcement.md) explains in detail why each
is unsuitable as a security boundary. Enforcement belongs to LSMs ([04](../04-lsm/README.md)),
seccomp ([13](../13-seccomp/README.md)), netfilter/nftables, XDP/tc and cgroup BPF
([10](../10-network-security/README.md)), and BPF LSM ([11](../11-ebpf/README.md)).

The second recurring theme is that **tracing interfaces are themselves attack surface**: tracefs,
kprobes, perf and BPF can read kernel memory, leak pointers that defeat KASLR, and (via kprobes on
`security_*` functions) have been used by rootkits. §[12.9](12.9-protecting-tracing-interfaces.md)
covers lockdown, `perf_event_paranoid`, `kptr_restrict`, tracefs mount options and capability
scoping.

## Where each mechanism sits

```mermaid
flowchart TB
  subgraph US[User space]
    APP[Application] -->|syscall| SC
    TOOLS[trace-cmd / perf / bpftrace / auditd / Falco / Tetragon]
  end
  subgraph K[Kernel]
    SC[syscall entry<br/>arch/x86/entry] --> AUD[audit_syscall_entry<br/>kernel/auditsc.c]
    SC --> SECCOMP[seccomp filter<br/>ENFORCE]
    SC --> TPSYS[raw_syscalls:sys_enter<br/>syscalls:sys_enter_*<br/>OBSERVE]
    SC --> FN[kernel function<br/>e.g. do_sys_openat2]
    FN -->|__fentry__ patched by ftrace| FTR[ftrace_ops: function tracer,<br/>fprobe, BPF trampoline<br/>OBSERVE]
    FN -->|int3 / jump| KP[kprobe<br/>OBSERVE]
    FN --> LSM[security_file_open<br/>LSM hooks ENFORCE]
    LSM --> AVC[AVC / apparmor audit record]
    FN --> TPEV[TRACE_EVENT tracepoints<br/>OBSERVE]
  end
  FTR & KP & TPEV --> RB[(ftrace ring buffer /<br/>perf buffer / BPF ringbuf)]
  AUD & AVC --> NL[(NETLINK_AUDIT)]
  RB --> TOOLS
  NL --> TOOLS
```

## Mechanism cards

Each card has exactly the 13 rows required by SPEC §2 ([ARCHITECTURE.md §3.3](../../ARCHITECTURE.md)).

### <a id="card-ftrace"></a>ftrace

| Row | ftrace (function / function_graph tracers, tracefs) |
|---|---|
| **Security objective** | Kernel-internal visibility for debugging, latency analysis and incident investigation; not a security control by design. |
| **Threat model** | Defender with root wants to know which kernel code paths a workload or packet exercises; adversary may have root or `CAP_SYS_ADMIN` and may abuse ftrace to hook functions (rootkits) or read sensitive data. |
| **Attacks mitigated** | None directly. Supports detection and forensics (e.g. unexpected functions on a hot path, latency anomalies) and helps validate that a firewall/LSM hook is actually traversed. |
| **Attacks NOT mitigated** | Everything: ftrace cannot block an operation (except the IPMODIFY/livepatch path, which is code replacement, not policy). Root can disable it (`tracing_on=0`), and rootkits have used `ftrace_ops` to hook syscalls. |
| **Kernel implementation** | `kernel/trace/ftrace.c` (`register_ftrace_function()`, `ftrace_replace_code()`, `ftrace_modify_all_code()`), `kernel/trace/trace.c` (ring buffer front end, tracefs files), `kernel/trace/ring_buffer.c`, `kernel/trace/trace_functions_graph.c`, `arch/x86/kernel/ftrace.c`, `arch/x86/kernel/ftrace_64.S`. Compiler: `-pg -mfentry` (x86_64), `-fpatchable-function-entry` (arm64). |
| **User-space integration** | tracefs at `/sys/kernel/tracing` (since 4.1); `trace-cmd`, KernelShark, `perf ftrace`, `bpftrace` uses the same function-entry sites through BPF trampolines. |
| **Configuration** | `CONFIG_FTRACE`, `CONFIG_FUNCTION_TRACER`, `CONFIG_FUNCTION_GRAPH_TRACER`, `CONFIG_DYNAMIC_FTRACE` (+ `_WITH_REGS`, `_WITH_ARGS`, `_WITH_DIRECT_CALLS`); boot: `ftrace=`, `ftrace_filter=`, `trace_buf_size=`, `trace_options=`, `tp_printk`; sysctl `kernel.ftrace_enabled`. |
| **Deployment** | Usually enabled in distribution kernels (all on the lab host). Used ad hoc by root; production use via short, filtered sessions or instances. |
| **Performance impact** | Disabled: 5-byte NOP per function (dynamic ftrace) — negligible. Function tracer on all functions: large (tens of percent); function_graph roughly doubles that. Filtering (`set_ftrace_filter`) reduces cost to the selected functions. |
| **Operational complexity** | Low for basic use (`echo function > current_tracer`), moderate for filters/instances/triggers; global state is shared, so concurrent users collide unless instances are used. |
| **Compatibility constraints** | Function names are not ABI; inlined/`notrace` functions are invisible; arm64 needs `DYNAMIC_FTRACE_WITH_ARGS` (5.19+) for full feature parity `[VERIFY]`. |
| **Auditability** | Changes to tracefs are not audited by default (add an audit watch: `-w /sys/kernel/tracing -p wa`). `tracing_on`, `current_tracer` and `enabled_functions` reveal active hooks. |
| **Failure modes** | Ring buffer overrun (oldest data overwritten, `overrun` counter in `per_cpu/cpuN/stats`); system slowdown or livelock if tracing everything at high rates; lockdown confidentiality makes tracefs unavailable (`LOCKDOWN_TRACEFS`). |

### <a id="card-kprobes"></a>kprobes / kretprobes / fprobes

| Row | Dynamic probes |
|---|---|
| **Security objective** | Observe arbitrary kernel functions/instructions and their arguments without recompiling. |
| **Threat model** | Defender needs data not exposed by tracepoints (e.g. `commit_creds()` arguments); adversary with `CAP_SYS_ADMIN`/`CAP_PERFMON`+`CAP_BPF` can probe security functions to hide or tamper (e.g. kretprobe + `bpf_override_return`). |
| **Attacks mitigated** | None directly; enables detection rules (privilege transitions, module loads, LSM denials). |
| **Attacks NOT mitigated** | Data-only attacks that skip the probed function; TOCTOU on user memory read by the probe; probe removal by a privileged attacker. |
| **Kernel implementation** | `kernel/kprobes.c` (`register_kprobe()`, int3 breakpoint, single-step out-of-line, optimized kprobes via jump: `arch/x86/kernel/kprobes/opt.c`, kprobes-on-ftrace), `kernel/trace/trace_kprobe.c` (tracefs `kprobe_events`), `kernel/trace/fprobe.c` (fprobe on ftrace + rethook), `kernel/trace/trace_fprobe.c` (fprobe events), `kernel/trace/rethook.c`. Blacklist: `NOKPROBE_SYMBOL()`, `/sys/kernel/debug/kprobes/blacklist`. |
| **User-space integration** | `kprobe_events` / `dynamic_events`, `perf probe`, bpftrace `kprobe:`/`kretprobe:`/`fentry:`, libbpf `SEC("kprobe/...")`, `SEC("kprobe.multi/...")`. |
| **Configuration** | `CONFIG_KPROBES`, `CONFIG_KRETPROBES`, `CONFIG_OPTPROBES`, `CONFIG_KPROBES_ON_FTRACE`, `CONFIG_KPROBE_EVENTS`, `CONFIG_FPROBE`, `CONFIG_FPROBE_EVENTS`, `CONFIG_PROBE_EVENTS_BTF_ARGS`; sysctl `debug.kprobes-optimization`. |
| **Deployment** | All enabled on the lab host. Used by EDR agents (Falco modern probe uses tracepoints + BPF; Tetragon uses kprobes/fentry/LSM hooks). |
| **Performance impact** | int3-based kprobe: ~µs per hit (trap + single-step); optimized kprobe or kprobe-on-ftrace: tens to low hundreds of ns; fprobe/fentry: lowest (direct call through a trampoline). |
| **Operational complexity** | Moderate: register/argument conventions are per-architecture (`$argN` hides this for entry probes), symbols change between kernels. |
| **Compatibility constraints** | Function names and signatures are not ABI; probes on inlined functions silently miss call sites; some functions are blacklisted. |
| **Auditability** | `cat /sys/kernel/debug/kprobes/list`, `kprobe_profile` (hits/misses), `bpftool perf`, `bpftool link`. |
| **Failure modes** | Registration failure (symbol not found, blacklisted); kretprobe `maxactive` exhaustion (missed returns, visible in `kprobe_profile`); recursion protection drops nested hits silently. |

### <a id="card-tracepoints"></a>Tracepoints

| Row | Static tracepoints and trace events |
|---|---|
| **Security objective** | Stable, low-overhead observation points with a documented record format. |
| **Threat model** | Defender wants long-lived detection content that survives kernel upgrades; adversary avoids instrumented paths or floods events to cause loss. |
| **Attacks mitigated** | None directly; the preferred substrate for detection (exec, module load, skb drops, sched, syscalls). |
| **Attacks NOT mitigated** | Anything on paths with no tracepoint; event loss under load; argument pointer TOCTOU (syscall tracepoints print pointers, not contents). |
| **Kernel implementation** | `include/linux/tracepoint.h` (static keys: zero cost when disabled), `include/trace/events/*.h` (`TRACE_EVENT()`), `kernel/tracepoint.c`, `kernel/trace/trace_events.c`, `kernel/trace/trace_syscalls.c`. |
| **User-space integration** | tracefs `events/<subsys>/<event>/{enable,filter,trigger,format}`, perf `-e subsys:event`, BPF `tracepoint/`, `raw_tp/`, `tp_btf/`. |
| **Configuration** | `CONFIG_TRACEPOINTS` (selected by tracing), `CONFIG_FTRACE_SYSCALLS` for `syscalls:*`, `CONFIG_HIST_TRIGGERS`, `CONFIG_SYNTH_EVENTS`. |
| **Deployment** | Always present in distribution kernels. |
| **Performance impact** | Disabled: a static-branch NOP. Enabled: tens of ns per event plus consumer cost. |
| **Operational complexity** | Low. |
| **Compatibility constraints** | Formats are "stable-ish": maintainers avoid breaking them, but fields have been added/changed (e.g. `skb:kfree_skb` gained `reason` in 5.17). Use BTF/CO-RE in BPF consumers. |
| **Auditability** | `events/*/enable` files, `set_event`, `bpftool perf list`. |
| **Failure modes** | Ring buffer overrun; consumers that rely on a removed field fail at load (fail-closed for BPF with CO-RE checks). |

### <a id="card-ebpf-tracing"></a>eBPF tracing

| Row | eBPF programs attached to tracing hooks |
|---|---|
| **Security objective** | Programmable, in-kernel filtering and aggregation of trace data with verified safety; the basis of modern runtime-security agents (Falco modern eBPF probe, Tetragon, Tracee). |
| **Threat model** | Defender needs rich, low-overhead telemetry; adversary with `CAP_BPF`/`CAP_PERFMON` can load its own tracing programs to read kernel/user memory, hide activity, or tamper with user memory (`bpf_probe_write_user`). |
| **Attacks mitigated** | None directly (observation); with `bpf_send_signal()` or `bpf_override_return()` some agents attempt *reactive* blocking — see 12.7 for why this is racy. |
| **Attacks NOT mitigated** | Data-only kernel attacks; event loss under flood; TOCTOU on user arguments; attackers with the same BPF privileges detaching the agent. |
| **Kernel implementation** | `kernel/trace/bpf_trace.c` (helpers for kprobe/tracepoint/perf programs, `bpf_override_return`, `bpf_probe_read_*`, `bpf_send_signal`, `bpf_d_path`), `kernel/bpf/trampoline.c` (fentry/fexit/fmod_ret), `kernel/bpf/verifier.c`, `kernel/events/core.c` (`perf_event_set_bpf_prog()`). |
| **User-space integration** | libbpf + CO-RE skeletons ([examples/ebpf/trace-*](../../examples/ebpf/)), bpftrace, BCC (Python), Aya/libbpf-rs (Rust), cilium/ebpf (Go). |
| **Configuration** | `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_EVENTS`, `CONFIG_DEBUG_INFO_BTF`, `CONFIG_BPF_JIT`(+`_ALWAYS_ON`), `CONFIG_BPF_KPROBE_OVERRIDE` (error injection), sysctls `kernel.unprivileged_bpf_disabled`, `net.core.bpf_jit_harden`. |
| **Deployment** | Requires `CAP_BPF` + `CAP_PERFMON` (5.8+) for tracing programs; loader as a dedicated service. |
| **Performance impact** | fentry/fexit: ~tens of ns overhead per call plus program cost; kprobe: higher; ring buffer output per event dominates at high rates — aggregate in maps where possible. |
| **Operational complexity** | Moderate to high (verifier, BTF availability, kernel version matrix). |
| **Compatibility constraints** | fentry/fexit need BPF trampoline support (x86_64 5.5, arm64 6.0); `bpf_d_path` restricted to an allowlist of functions; `tp_btf` argument lists change between versions (e.g. `kfree_skb` got `rx_sk` in 6.11 `[VERIFY]`). |
| **Auditability** | `bpftool prog/link/perf show`, audit `type=BPF` records (`AUDIT_BPF`, 5.8) for load/unload, `/proc/<pid>/fdinfo` of BPF fds. |
| **Failure modes** | Verifier rejection at load (fail-closed: the agent does not start); silent attach to a renamed function is impossible (attach fails); event loss when ring buffer full (must be counted); recursion protection skips nested invocations. |

### <a id="card-perf"></a>perf events

| Row | `perf_event_open(2)` and the perf tool |
|---|---|
| **Security objective** | Performance observability (PMU counters, sampling, tracepoints, probes). |
| **Threat model** | Unprivileged users may use perf to build side channels (cache/branch timing), to read kernel addresses from samples (KASLR bypass), or to exploit perf subsystem bugs (several local privilege escalations historically). |
| **Attacks mitigated** | `perf_event_paranoid` and `CAP_PERFMON` *reduce the perf attack surface*; perf itself mitigates nothing. |
| **Attacks NOT mitigated** | Anything by a user who is granted `CAP_PERFMON`/`CAP_SYS_ADMIN`. |
| **Kernel implementation** | `kernel/events/core.c` (`perf_event_open` syscall, `perf_allow_kernel()`, `perf_allow_cpu()`, `perf_allow_tracepoint()`), `kernel/events/ring_buffer.c`, `security_perf_event_open()` LSM hook (5.10). |
| **User-space integration** | `perf stat/record/report/trace/probe/ftrace`, BCC and bpftrace (perf buffers, perf-event-attached BPF). |
| **Configuration** | `kernel.perf_event_paranoid` (upstream −1…2, default 2 since 4.6; Debian adds 3; the Ubuntu 6.8 kernel checks `>= 4` — see 12.4), `kernel.perf_event_max_sample_rate`, `kernel.perf_cpu_time_max_percent`, `kernel.perf_event_mlock_kb`; `CONFIG_SECURITY_PERF_EVENTS_RESTRICT` (downstream). |
| **Deployment** | perf package must match the running kernel (Ubuntu `linux-tools-$(uname -r)`). |
| **Performance impact** | Counting: negligible; sampling at high frequency: CPU-time throttled by `perf_cpu_time_max_percent`. |
| **Operational complexity** | Low to moderate. |
| **Compatibility constraints** | PMU events are CPU-model specific; virtualization may hide the PMU. |
| **Auditability** | Not audited by default; add an audit rule on `perf_event_open`. LSMs (SELinux `perf_event` class) can mediate it. |
| **Failure modes** | `EACCES`/`EPERM` when paranoid level too high; sample loss under load (`LOST` records). |

### <a id="card-audit"></a>auditd / kernel audit

| Row | Linux audit subsystem |
|---|---|
| **Security objective** | Tamper-evident, policy-driven *accounting* of security-relevant events (syscalls, LSM decisions, logins, configuration changes) for compliance and forensics. |
| **Threat model** | Defender must prove who did what (CIS, STIG, PCI DSS, ANSSI); adversary with root may stop auditd, flood the backlog, or use operations that audit rules do not cover. |
| **Attacks mitigated** | None by blocking — except the optional *fail-closed* policy `-f 2` (panic on audit failure) and immutable rules `-e 2`. |
| **Attacks NOT mitigated** | Activity outside the rule set; kernel-mode attacks; deletion of local logs if not shipped remotely. |
| **Kernel implementation** | `kernel/audit.c` (netlink, backlog, `kauditd` thread), `kernel/auditsc.c` (`__audit_syscall_entry/exit`, per-task audit context), `kernel/auditfilter.c` (rule matching), `kernel/audit_watch.c`, `kernel/audit_tree.c`, `security/lsm_audit.c` (AVC records). |
| **User-space integration** | `auditd`, `auditctl`, `augenrules`, `ausearch`, `aureport`, `audisp` plugins (remote logging), Laurel, go-audit. |
| **Configuration** | `CONFIG_AUDIT`, `CONFIG_AUDITSYSCALL`; boot `audit=1`, `audit_backlog_limit=`; rules in `/etc/audit/rules.d/`. |
| **Deployment** | Default-installed on RHEL/Fedora/SUSE; optional on Debian/Ubuntu (`auditd` package). Details: [21 — Audit](../21-audit/README.md). |
| **Performance impact** | Syscall auditing with many rules adds per-syscall overhead (the audit context is evaluated on every syscall once any syscall rule exists); `-a never,task` disables it for all tasks. |
| **Operational complexity** | Moderate (rule design, volume management). |
| **Compatibility constraints** | One audit daemon per system (the netlink "audit PID"); containers share the host audit log (no audit namespace upstream `[VERIFY: audit container ID work status]`). |
| **Auditability** | Self-auditing: configuration changes generate `CONFIG_CHANGE` records. |
| **Failure modes** | Backlog overflow → lost records or, with `-f 2`, kernel panic; `auditd` disk full actions (`disk_full_action`, `space_left_action`). |

## Security analysis

**What tracing gives you.** Visibility: the evidence to detect intrusions (unexpected exec,
privilege transitions, module loads, LSM denials, unusual connections), to debug policy
(`nft monitor trace` shows which rule dropped a packet), and to quantify overhead. eBPF tracing
with in-kernel aggregation makes always-on telemetry affordable.

**What tracing does not give you.** Prevention. The ordering is the problem: a tracepoint or probe
fires *while* or *after* the operation proceeds, in parallel with other CPUs, and the program's
return value is ignored by the kernel (except in the special hook types discussed in 12.7). Even
"reactive" blocking with `bpf_send_signal(SIGKILL)` races: the syscall in progress usually
completes, and other threads of the same process keep running until the signal is delivered.

**Tracing is attack surface.** Unprivileged perf has been the entry point of several privilege
escalations (e.g. CVE-2013-2094 in `perf_swevent_init`), unprivileged BPF of many more
([11.8](../11-ebpf/11.8-security-risks-cves.md)). Kernel pointers in trace output defeat KASLR;
`bpf_probe_read_kernel` reads anything. Root-level adversaries use kprobes/ftrace hooks as rootkit
primitives. Hence the hardening baseline in [12.9](12.9-protecting-tracing-interfaces.md):
tracefs root-only, `perf_event_paranoid ≥ 2` (3/4 on Debian/Ubuntu kernels),
`kernel.unprivileged_bpf_disabled=2`, `kptr_restrict ≥ 1`, lockdown `integrity` (or
`confidentiality` where tracing is not needed), and capability-scoped agents (`CAP_BPF` +
`CAP_PERFMON` instead of `CAP_SYS_ADMIN`).

**TOCTOU.** Any monitor that reads syscall arguments from user memory (paths, sockaddrs, argv)
can be fooled by a racing thread (the DEF CON 29 "Phantom attack" against Falco and Tracee).
Robust agents hook *after* the kernel has copied and resolved arguments: LSM hooks
(`security_file_open`, `security_socket_connect`), `tcp_connect()` with the final socket tuple,
`sched_process_exec` after `bprm` is committed. Our examples follow that rule.

## Distribution notes

| Distribution | tracefs | `kernel.perf_event_paranoid` default | Kprobe override (`CONFIG_BPF_KPROBE_OVERRIDE`) | BTF (`/sys/kernel/btf/vmlinux`) | Packages |
|---|---|---|---|---|---|
| Ubuntu 22.04 HWE (6.8) — lab host | `/sys/kernel/tracing`, mode 0700 root | **4** (observed; Ubuntu SAUCE, `perf_paranoid_any()` at ≥ 4 in the 6.8 headers) | `=y` (observed) | yes | `linux-tools-$(uname -r)`, `trace-cmd`, `bpftrace`, `auditd` |
| Ubuntu 24.04 LTS | as above | 4 `[VERIFY]` | `=y` `[VERIFY]` | yes | as above |
| Debian 12/13 | mode 0700 root | **3** (Debian patch; `CONFIG_SECURITY_PERF_EVENTS_RESTRICT`) | `[VERIFY]` | yes | `linux-perf`, `trace-cmd`, `bpftrace`, `auditd` |
| RHEL 9/10, Rocky, Alma | root-only | 2 (upstream) `[VERIFY]` | `[VERIFY]` (RHEL disables several debug features) | yes | `perf`, `trace-cmd`, `bpftrace`, `bcc-tools`, `audit` (installed by default) |
| Fedora | root-only | 2 | `[VERIFY]` | yes | `perf`, `trace-cmd`, `kernelshark`, `bpftrace`, `bcc-tools`, `audit` |
| SLES 15 SP6 / openSUSE | root-only | 2 `[VERIFY]` | `[VERIFY]` | yes | `perf`, `trace-cmd`, `bpftrace`, `audit` |
| Arch | root-only | 2 | `[VERIFY]` | yes | `perf`, `trace-cmd`, `bpftrace`, `audit` |
| Gentoo | depends on kernel config | 2 unless patched | per user config | per config (`CONFIG_DEBUG_INFO_BTF`) | `dev-util/perf`, `dev-util/trace-cmd`, `sys-process/audit` |
| Alpine | root-only | 2 `[VERIFY]` | `[VERIFY]` | `linux-lts` has BTF `[VERIFY]` | `perf`, `trace-cmd` `[VERIFY]` |
| Android | tracefs restricted by SELinux (`tracefs` labels) | 3 (Android requirement; `CONFIG_SECURITY_PERF_EVENTS_RESTRICT`) | off in GKI `[VERIFY]` | yes (GKI) | Perfetto, simpleperf |

Check commands (read-only, unprivileged):

```bash
cat /proc/sys/kernel/perf_event_paranoid /proc/sys/kernel/kptr_restrict
cat /sys/kernel/security/lockdown 2>/dev/null
ls -ld /sys/kernel/tracing /sys/kernel/debug
grep -E 'CONFIG_(FTRACE|FUNCTION_TRACER|KPROBES|BPF_KPROBE_OVERRIDE|FPROBE_EVENTS|SECURITY_PERF_EVENTS_RESTRICT)=' /boot/config-$(uname -r)
```

## Examples in this repository

| Path | What | Validated |
|---|---|---|
| [`examples/ebpf/trace-01-exec`](../../examples/ebpf/trace-01-exec/) | sched_process_exec → ring buffer (auid, cgroup) | compiled (clang 14, -Werror) |
| [`examples/ebpf/trace-02-connect`](../../examples/ebpf/trace-02-connect/) | fentry/tcp_connect, IPv4+IPv6 | compiled |
| [`examples/ebpf/trace-03-drop-reasons`](../../examples/ebpf/trace-03-drop-reasons/) | skb:kfree_skb histogram, names from BTF | compiled |
| [`examples/ebpf/trace-04-module-load`](../../examples/ebpf/trace-04-module-load/) | init/finit_module attempts vs module_load | compiled |
| [`examples/ebpf/trace-05-cred-change`](../../examples/ebpf/trace-05-cred-change/) | fentry/commit_creds old-vs-new | compiled |
| [`examples/ebpf/trace-06-file-open`](../../examples/ebpf/trace-06-file-open/) | fexit/security_file_open, LSM denials | compiled |
| [`examples/ebpf/trace-07-error-injection-demo`](../../examples/ebpf/trace-07-error-injection-demo/) | `[LAB ONLY]` counter-example, `bpf_override_return` | compiled |
| [`examples/bash/trace-01…06`](../../examples/bash/) | tracefs recipes (instances, filters, hist triggers, kprobe/fprobe events) | shellcheck, `bash -n` |
| [`examples/bash/trace-07-bpftrace-oneliners`](../../examples/bash/trace-07-bpftrace-oneliners/) | six bpftrace scripts | reviewed only (bpftrace not installed) |
| [`examples/bash/trace-08-nft-trace`](../../examples/bash/trace-08-nft-trace/) | nftables rule tracing in an unprivileged netns | **executed** on the lab host |

The BPF objects are additionally loaded through the real verifier in a disposable QEMU VM by
[`examples/ebpf/verify/`](../../examples/ebpf/verify/) (results in `status/validation-D.md`). No
program was loaded or attached on the lab host.

## Verification log

| Claim | Source | Result |
|---|---|---|
| fprobe *events* (`f:`/`t:` in `dynamic_events`) and BTF argument names in probe events introduced in 6.5 | v6.5 probes pull request (LKML, June 2023); docs.kernel.org/6.5/trace/fprobetrace.html | confirmed |
| `->`/`.` struct field access in probe events: 6.6 | docs.kernel.org/6.6/trace/fprobetrace.html | confirmed (docs appear in 6.6) |
| kprobe_events syntax (`p:`, `r:`, `-:`, `$argN`, `ustring`, `symstr`) | docs.kernel.org/trace/kprobetrace.html | confirmed |
| Lockdown reasons: `LOCKDOWN_KPROBES`, `LOCKDOWN_BPF_READ_KERNEL`, `LOCKDOWN_PERF`, `LOCKDOWN_TRACEFS` are confidentiality-level; `LOCKDOWN_BPF_WRITE_USER`, `LOCKDOWN_DEBUGFS` integrity-level | `include/linux/security.h` (lab host 6.8 headers) | confirmed |
| Ubuntu 6.8 kernel: `perf_paranoid_any()` true for `perf_event_paranoid >= 4`; host default 4 | `/usr/src/linux-hwe-6.8-headers-6.8.0-149/include/linux/perf_event.h`; `/proc/sys/kernel/perf_event_paranoid` | confirmed on lab host; other Ubuntu releases `[VERIFY]` |
| Debian level 3 via `CONFIG_SECURITY_PERF_EVENTS_RESTRICT` (Ben Hutchings' patch, from grsecurity's PERF_HARDEN) | kernel-hardening list 2016; Debian bug #994044 | confirmed; `CAP_PERFMON` not honored at level 3 per that bug |
| `debugfs=` boot parameter (`on`/`no-mount`/`off`) introduced in 5.10; `no-mount` being reduced to an alias of `off` (Nov 2025 patch) | LKML/patchew 2025-11; kernel-parameters 5.10 | 5.10 confirmed; removal merge status `[VERIFY: mainline 6.19/7.x]` |
| Phantom attack (DEF CON 29, 2021, Rex Guo & Junyuan Zeng) — TOCTOU evasion of Falco and Tracee | infocondb.org DEF CON 29 listing | confirmed (listing); technical details from talk abstract |
| Lab host config: `CONFIG_BPF_KPROBE_OVERRIDE=y`, `CONFIG_FUNCTION_ERROR_INJECTION=y`, `CONFIG_FAIL_FUNCTION` not set, `CONFIG_FPROBE_EVENTS=y`, `CONFIG_PROBE_EVENTS_BTF_ARGS=y`, `CONFIG_HIST_TRIGGERS=y`, `CONFIG_LOCK_DOWN_KERNEL_FORCE_NONE=y` | `/boot/config-6.8.0-149-generic` | confirmed |
| nftables rule tracing works for an unprivileged user inside a user+net namespace | executed `examples/bash/trace-08-nft-trace/nft-trace.sh` (nftables 1.0.2, kernel 6.8) | confirmed |

Open `[VERIFY]` items: distribution defaults for `perf_event_paranoid` and
`CONFIG_BPF_KPROBE_OVERRIDE` outside Ubuntu 22.04 HWE; arm64 BPF trampoline minimum version
(6.0); `kfree_skb` tracepoint `rx_sk` argument version; audit container-ID status; rethook
conversion version for kretprobes on x86 (5.19?).

## References

Local list (also merged into [28 — Bibliography](../28-bibliography/README.md)):

- Linux kernel documentation: *ftrace — Function Tracer* (`Documentation/trace/ftrace.rst`), https://docs.kernel.org/trace/ftrace.html
- *Kprobe-based Event Tracing*, https://docs.kernel.org/trace/kprobetrace.html
- *Fprobe-based Event Tracing*, https://docs.kernel.org/trace/fprobetrace.html
- *Kernel Probes (Kprobes)*, https://docs.kernel.org/trace/kprobes.html
- *Fprobe — Function entry/exit probe*, https://docs.kernel.org/trace/fprobe.html
- *Event Tracing*, https://docs.kernel.org/trace/events.html ; *Event Histograms*, https://docs.kernel.org/trace/histogram.html
- *Boot-time tracing*, https://docs.kernel.org/trace/boottime-trace.html
- *Perf events and tool security*, https://docs.kernel.org/admin-guide/perf-security.html
- *Fault injection capabilities infrastructure*, https://docs.kernel.org/fault-injection/fault-injection.html
- `man 7 kernel_lockdown`, `man 2 perf_event_open`, `man 8 auditctl`
- Brendan Gregg, *BPF Performance Tools*, Addison-Wesley, 2019.
- R. Guo, J. Zeng, *Phantom Attack: Evading System Call Monitoring*, DEF CON 29, 2021.
- bpftrace reference guide, https://github.com/bpftrace/bpftrace/blob/master/man/adoc/bpftrace.adoc
