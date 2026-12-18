# 13 — seccomp and System Call Filtering

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked) · **Distributions:** all mainstream (Debian 12/13, Ubuntu 22.04/24.04, RHEL 9/10, Fedora 41+, SLES 15 SP6/16, openSUSE, Arch, Gentoo, Alpine, Void, NixOS, Android ≥ 8, ChromeOS) ·
> **Tools:** libseccomp ≥ 2.5 (≥ 2.5.4 recommended), runc ≥ 1.1 / crun ≥ 1.4, Docker ≥ 20.10, Podman ≥ 4, systemd ≥ 247, Kubernetes ≥ 1.27 · **Architectures:** x86_64, ARM64 (others noted) · **Maturity:** stable since 3.5 (filter mode), user notification stable since 5.0 ·
> **Verified:** 2026-12-10 against seccomp(2) and capabilities(7) man pages on the lab host, `include/uapi/linux/seccomp.h` (6.8 headers), `kernel/seccomp.c` (v6.12), Documentation/userspace-api/seccomp_filter.rst, and live tests on Linux 6.8.0-149-generic x86_64 (see [Verification log](#verification-log))

## Contents

- [Overview](#overview)
- [Mechanism card](#mechanism-card)
- [Feature timeline](#feature-timeline)
- [Where seccomp sits in the kernel](#where-seccomp-sits-in-the-kernel)
- Sections
  - [13.1 Architecture, modes and kernel internals](13.1-architecture-and-modes.md)
  - [13.2 Writing cBPF filters: `seccomp_data`, actions, the arch check and the x32 pitfall](13.2-cbpf-filter-programs.md)
  - [13.3 Argument filtering and the pointer-argument TOCTOU limitation](13.3-argument-filtering-and-toctou.md)
  - [13.4 Filter stacking, action precedence, TSYNC and logging](13.4-stacking-actions-tsync-logging.md)
  - [13.5 User-space notification (`SECCOMP_RET_USER_NOTIF`)](13.5-user-notification.md)
  - [13.6 Integration: libseccomp, OCI/runc/Docker/Podman/Kubernetes, systemd, applications](13.6-integration-oci-systemd-libseccomp.md)
  - [13.7 Restrictive profiles for services and containers](13.7-service-profiles.md)
  - [13.8 Limitations, bypasses and what seccomp is not](13.8-limitations-and-bypasses.md)
- [Quick inspection commands](#quick-inspection-commands)
- [Security analysis](#security-analysis)
- [Distribution notes](#distribution-notes)
- [Verification log](#verification-log)
- [References](#references)

Code for this chapter: [`examples/seccomp/`](../../examples/seccomp/README.md). It covers six raw-cBPF C programs, libseccomp variants, OCI and systemd profiles, a validator and a test runner. All of it was built and run **unprivileged** on the lab host.

## Overview

seccomp ("secure computing") lets a thread **irrevocably reduce the system calls it, and every descendant, may make**. In *filter mode* (seccomp-bpf), each system call is evaluated by a classic-BPF program over a fixed structure: syscall number, architecture, instruction pointer and six raw argument registers. The program returns an action: allow, fail with an errno, kill, trap, log, hand to a tracer, or hand to a user-space supervisor.

seccomp is **attack-surface reduction**, not access control. It does not know about files, sockets, users or labels. It cannot dereference pointers, so it cannot see a path or a `sockaddr`. It runs **before** the system call does any work. Its value comes from three facts:

1. Most kernel privilege-escalation bugs are reachable only through a minority of syscalls and syscall flags (namespaces, BPF, perf, io_uring, keyrings, userfaultfd, exotic socket families, ioctls). A program that never needs them can lose access to them permanently.
2. The filter is **unprivileged**. Any process that sets `no_new_privs` can install one, so applications, browsers, language runtimes and service managers can sandbox themselves without root.
3. The filter is inherited across `fork`, `clone` and `execve`, and cannot be removed. That makes it a sound building block for launchers (systemd, runc, bubblewrap, Android's zygote).

What seccomp does **not** do (detailed in [13.8](13.8-limitations-and-bypasses.md)):

- it does not mediate object access (use DAC, ACLs, LSMs, Landlock: [chapter 08](../08-rbac-mac-capabilities/README.md), [04](../04-lsm/README.md));
- it does not see the individual operations submitted through io_uring;
- it cannot safely filter on pointer arguments;
- it does not contain a process that keeps any dangerous allowed syscall, since a kernel bug in an allowed syscall remains exploitable.

```mermaid
flowchart LR
    subgraph US["User space"]
      APP["Application / service"] -- "prctl(PR_SET_NO_NEW_PRIVS,1)\nseccomp(SECCOMP_SET_MODE_FILTER)" --> K
      MGR["systemd / runc / crun / bwrap / Chromium / Android zygote"] -- installs before execve --> K
      SUP["Supervisor\nLXD/Incus, sysbox, custom"] <-- "listener fd\nNOTIF_RECV / SEND / ADDFD" --> K
    end
    subgraph K["Kernel"]
      ENTRY["syscall entry\nkernel/entry/common.c"] --> SC["__secure_computing()\nkernel/seccomp.c"]
      SC --> CACHE{"constant-action\nbitmap cache 5.11"}
      CACHE -- hit: ALLOW --> SYS[sys_call_table]
      CACHE -- miss --> RUN["seccomp_run_filters()\nall stacked filters, BPF JIT"]
      RUN --> ACT{"lowest-precedence-value\naction wins"}
      ACT -- ALLOW / LOG --> SYS
      ACT -- ERRNO --> RET[return -errno]
      ACT -- TRAP --> SIG[SIGSYS]
      ACT -- KILL_* --> KILL["kill thread/process"]
      ACT -- TRACE --> PT[ptrace stop]
      ACT -- USER_NOTIF --> SUP
    end
```

## Mechanism card

| Row | seccomp (filter mode) |
|---|---|
| **Security objective** | Reduce the reachable kernel attack surface per process to the system calls, and scalar argument values, the workload needs. Make that reduction irrevocable and inherited. |
| **Threat model** | An attacker gains code execution inside a process (memory corruption, RCE, malicious plugin/dependency, compromised container workload) and tries to (a) exploit a kernel bug, (b) use powerful kernel interfaces (namespaces, BPF, perf, ptrace, mount, keyctl, kexec), or (c) gain privileges through `execve` of setuid binaries. |
| **Attacks mitigated** | Kernel LPE through denied syscalls, flags or families (for example `unshare(CLONE_NEWUSER)`-gated bugs, `AF_PACKET`/`AF_NETLINK` bugs, `bpf`, `perf_event_open`, `userfaultfd` race helpers, `io_uring` bugs, `keyctl`); post-exploitation tooling (`ptrace`, `process_vm_writev`, `mount`); ABI-confusion attacks when the arch check is present; privilege gain via setuid binaries (through the `no_new_privs` prerequisite). |
| **Attacks NOT mitigated** | Bugs in allowed syscalls; logic abuse of allowed syscalls (reading every file the UID can read); path or object-based policy; pointer-argument TOCTOU; operations submitted through io_uring when it is allowed; side channels; attacks on the supervisor (user notification); anything done before the filter is installed. |
| **Kernel implementation** | `kernel/seccomp.c` (`__secure_computing()`, `__seccomp_filter()`, `seccomp_run_filters()`, `seccomp_prepare_filter()`, `seccomp_attach_filter()`, `seccomp_cache_check_allow()`, notifier functions); `include/uapi/linux/seccomp.h`; entry hooks in `kernel/entry/common.c` (`syscall_trace_enter()`) or arch entry code; cBPF validated by `seccomp_check_filter()` after `bpf_check_classic()` and converted to eBPF and JIT-compiled (`bpf_prog_create_from_user()`). State lives in `task_struct->seccomp` (`struct seccomp { int mode; atomic_t filter_count; struct seccomp_filter *filter; }`) and `SYSCALL_WORK_SECCOMP`. |
| **User-space integration** | `prctl(PR_SET_SECCOMP)` (2.6.23) and `seccomp(2)` (3.17); libseccomp; OCI runtime-spec `linux.seccomp` (runc, crun, youki); Docker/Podman default profiles; Kubernetes `seccompProfile`; systemd `SystemCallFilter=` and related directives; application sandboxes (Chromium, Firefox, OpenSSH, Tor, QEMU `-sandbox`, Android, Flatpak/bubblewrap, firejail, nsjail). |
| **Configuration** | Kernel: `CONFIG_SECCOMP`, `CONFIG_SECCOMP_FILTER` (default y on all mainstream distributions), `CONFIG_SECCOMP_CACHE_DEBUG` (debug only). Runtime: `/proc/sys/kernel/seccomp/actions_avail` (read-only) and `actions_logged`. Per process: the filter program. |
| **Deployment** | Prefer **allowlists** for known services and denylists only as generic baselines. Deploy in log mode first (`SCMP_ACT_LOG`, `SystemCallLog=`), then enforce. Ship profiles with the application or unit and version them. |
| **Performance impact** | One BPF program run per syscall per stacked filter, JIT-compiled. Since 5.11 a per-arch bitmap skips the program for syscalls whose result is a constant ALLOW. Typical overhead is tens of nanoseconds per syscall. It is measurable only on syscall-heavy workloads with long linear filters. User notification costs two context switches per notified call (mitigated by `SYNC_WAKE_UP`, 6.6). |
| **Operational complexity** | Moderate to high. Syscall usage varies with libc version, architecture, kernel version (new syscalls such as `clone3`, `openat2`, `futex_waitv`), configuration paths and error paths. Profiles need maintenance whenever any of these change. |
| **Compatibility constraints** | Numbers are per-ABI (arch check mandatory). libseccomp and runc can express only syscalls in libseccomp's compiled-in table. glibc adopts new syscalls (`clone3` in 2.34, `rseq` in 2.35) and expects `ENOSYS`, not `EPERM`, as the "not available" signal. JITs need `PROT_EXEC`. |
| **Auditability** | `/proc/<pid>/status` (`Seccomp:`, `Seccomp_filters:`, `NoNewPrivs:`); `type=SECCOMP` (1326) audit records for logged actions; `PTRACE_SECCOMP_GET_FILTER` (4.4, `CAP_SYS_ADMIN`) to dump filters; `seccomp-tools dump` and `scmp_bpf_disasm` to disassemble. |
| **Failure modes** | Too strict: the service fails with `EPERM`/`ENOSYS` or is killed with `SIGSYS`, often on rare error paths, upgrades or architecture changes. Too loose: a false sense of security from denylists with gaps or a missing arch check. `TSYNC` failure ignored (positive return value). Supervisor crash: notified syscalls fail with `ENOSYS`. |

## Feature timeline

| Version | Feature | Source |
|---|---|---|
| 2.6.12 (2005) | `SECCOMP_MODE_STRICT` via `/proc/<pid>/seccomp` | kernel history, LWN |
| 2.6.23 | `prctl(PR_SET_SECCOMP)` / `PR_GET_SECCOMP` replace the procfs interface | prctl(2) |
| 3.5 (2012) | `SECCOMP_MODE_FILTER` (seccomp-bpf, Will Drewry); `PR_SET_NO_NEW_PRIVS` | seccomp(2), LWN 475043 |
| 3.8 | `SECCOMP_RET_KILL` delivers `SIGSYS`-style core dump behavior `[VERIFY]` | — |
| 3.17 | `seccomp(2)` system call; `SECCOMP_FILTER_FLAG_TSYNC` | seccomp(2) |
| 4.4 | `PTRACE_SECCOMP_GET_FILTER` | ptrace(2) |
| 4.8 | seccomp runs **after** ptrace syscall-entry stops (`SECCOMP_RET_TRACE` re-checks) | seccomp(2) |
| 4.14 | `SECCOMP_RET_KILL_PROCESS`, `SECCOMP_RET_LOG`, `SECCOMP_FILTER_FLAG_LOG`, `SECCOMP_GET_ACTION_AVAIL`, `/proc/sys/kernel/seccomp/actions_{avail,logged}` | seccomp(2) |
| 4.17 | `SECCOMP_FILTER_FLAG_SPEC_ALLOW` (do not force SSBD on filtered tasks) | seccomp(2) |
| 5.0 | `SECCOMP_RET_USER_NOTIF`, `SECCOMP_FILTER_FLAG_NEW_LISTENER`, `SECCOMP_GET_NOTIF_SIZES`, `NOTIF_RECV/SEND/ID_VALID` | seccomp_unotify(2) |
| 5.5 | `SECCOMP_USER_NOTIF_FLAG_CONTINUE` | seccomp_unotify(2) |
| 5.7 | `SECCOMP_FILTER_FLAG_TSYNC_ESRCH` | seccomp(2) |
| 5.9 | `SECCOMP_IOCTL_NOTIF_ADDFD` (+ `SECCOMP_ADDFD_FLAG_SETFD`) | seccomp_unotify(2) |
| 5.11 | constant-action bitmap cache; `CONFIG_SECCOMP_CACHE_DEBUG` → `/proc/<pid>/seccomp_cache` | kernel/seccomp.c |
| 5.14 | `SECCOMP_ADDFD_FLAG_SEND` | seccomp_unotify(2) |
| 5.16 | x86 default `spec_store_bypass_disable` / `spectre_v2_user` changed from `seccomp` to `prctl` | commit 2f46993d83ff |
| 5.19 | `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` | seccomp(2) |
| 6.6 | `SECCOMP_IOCTL_NOTIF_SET_FLAGS` + `SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP` | uapi header; `[VERIFY: exact merge release 6.6]` |
| 6.12 / 6.18 LTS | no new UAPI beyond the above as far as verified `[VERIFY: mainline 7.x seccomp changes]` | — |

## Where seccomp sits in the kernel

```mermaid
sequenceDiagram
    participant U as user task
    participant E as entry code (syscall_trace_enter)
    participant P as ptrace (if traced)
    participant S as __secure_computing()
    participant F as seccomp filters (newest → oldest)
    participant C as sys_call_table[nr]
    U->>E: syscall instruction (nr, args in registers)
    E->>P: PTRACE_SYSCALL entry stop (tracer may change nr/args)
    E->>S: SYSCALL_WORK_SECCOMP set?
    S->>S: mode == STRICT ? check mode1_syscalls[]
    S->>S: populate_seccomp_data(): nr, arch, ip, args[6]
    S->>S: seccomp_cache_check_allow(): bitmap says constant ALLOW?
    S->>F: seccomp_run_filters(): run every filter, keep the most restrictive action
    F-->>S: action | data
    alt ALLOW / LOG
        S->>C: proceed (LOG: audit record first)
    else ERRNO
        S-->>U: syscall_set_return_value(-data), skip
    else TRACE
        S->>P: ptrace event PTRACE_EVENT_SECCOMP, then re-run filters (≥ 4.8)
    else USER_NOTIF
        S->>S: seccomp_do_user_notification(): sleep until supervisor replies
    else TRAP
        S-->>U: force SIGSYS (si_code SYS_SECCOMP), skip
    else KILL_THREAD / KILL_PROCESS
        S-->>U: do_exit / do_group_exit with SIGSYS
    end
```

On x86 (since 5.8 `[VERIFY]`), s390, LoongArch and RISC-V, the hook is in the generic entry code (`kernel/entry/common.c: syscall_trace_enter()`). On arm64 it was historically in `arch/arm64/kernel/ptrace.c: syscall_trace_enter()`, which calls `secure_computing()`. arm64's conversion to generic entry is `[VERIFY: mainline status of arm64 generic entry]`. In both cases seccomp runs after the ptrace entry stop and the `sys_enter` tracepoint `[VERIFY: exact ordering vs tracepoint per arch]`.

## Quick inspection commands

```console
$ grep -E '^(NoNewPrivs|Seccomp|Seccomp_filters)' /proc/self/status     # 0 = disabled, 1 = strict, 2 = filter
$ for p in /proc/[0-9]*; do s=$(awk '/^Seccomp:/{print $2}' $p/status 2>/dev/null); \
    [ "$s" = 2 ] && printf '%s %s\n' "${p#/proc/}" "$(cat $p/comm)"; done | head   # filtered processes
$ cat /proc/sys/kernel/seccomp/actions_avail
kill_process kill_thread trap errno user_notif trace log allow           # lab host, 6.8
$ cat /proc/sys/kernel/seccomp/actions_logged
kill_process kill_thread trap errno user_notif trace log                 # lab host default
$ grep -E 'CONFIG_SECCOMP' /boot/config-$(uname -r)
CONFIG_SECCOMP=y
CONFIG_SECCOMP_FILTER=y
# CONFIG_SECCOMP_CACHE_DEBUG is not set
$ systemctl show -p SystemCallFilter,SystemCallArchitectures,NoNewPrivileges <unit>
$ systemd-analyze security <unit>                                         # exposure score incl. seccomp items
$ docker inspect --format '{{.HostConfig.SecurityOpt}}' <ctr>; docker info --format '{{.SecurityOptions}}'
$ journalctl -k | grep 'type=1326'          # or: ausearch -m SECCOMP -ts recent
$ seccomp-tools dump ./prog                 # third-party (Ruby gem), disassembles installed filters
```

`[ROOT REQUIRED: PTRACE_SECCOMP_GET_FILTER needs CAP_SYS_ADMIN in the init user namespace and an unconfined tracer]`. That is what `seccomp-tools dump -p <pid>` uses. For your own children, `seccomp-tools dump ./prog` traces the program from its start without root.

## Security analysis

**What it protects.** A correctly built allowlist with an arch check reduces the kernel code an attacker can reach from a compromised process by one to two orders of magnitude. That is the single most effective mitigation against kernel 0-days reachable from a sandbox. Chrome's renderer sandbox, Android's app filter (since 8.0) and Docker's default profile all exist because many historical kernel LPEs were reachable only through syscalls those filters deny. Docker's documentation lists more than 40 such syscalls. Because `no_new_privs` is a prerequisite for unprivileged use, seccomp also closes the setuid-binary path.

**What it does not protect.** See [13.8](13.8-limitations-and-bypasses.md). seccomp is blind to semantics: `openat` is either allowed or not, whatever the path. Combine it with:

- capabilities ([08](../08-rbac-mac-capabilities/README.md)) to remove privilege;
- namespaces and cgroups ([19](../19-containers/README.md)) to limit visibility and resources;
- an LSM or Landlock to mediate objects;
- memory-safety mitigations ([09](../09-memory-security/README.md)), which seccomp does nothing for.

**Theoretical vs actual enforcement.** A profile only enforces what it does. Docker's default profile, for example, allows `unshare`/`clone` with namespace flags when the container has `CAP_SYS_ADMIN`. `SystemCallFilter=@system-service` on systemd 249 still allows `io_uring_*` and `userfaultfd`. A profile in `SCMP_ACT_LOG` mode enforces nothing. A filter without an arch check is bypassable (demonstrated in `examples/seccomp/02-allowlist-arch`).

## Distribution notes

| Distribution | Kernel seccomp | libseccomp | Notable defaults |
|---|---|---|---|
| Debian 12 / 13 | `CONFIG_SECCOMP_FILTER=y` | 2.5.4 / 2.5.5+ `[VERIFY]` | Docker/Podman default profiles; systemd units of many daemons ship `SystemCallFilter=` |
| Ubuntu 22.04 / 24.04 | y | 2.5.3 / 2.5.5 | lab host: 2.5.3 (no `futex_waitv` in its table); snapd confines snaps with seccomp + AppArmor |
| RHEL 9 / 10, Fedora | y | 2.5.2+ / 2.5.5+ `[VERIFY]` | Podman default `/usr/share/containers/seccomp.json`; SELinux + seccomp for containers |
| SLES 15 SP6 / 16, openSUSE | y | 2.5.x | AppArmor (SLES 15) or SELinux (SLES 16, Tumbleweed 2025+) `[VERIFY]` alongside seccomp |
| Arch, Gentoo, Alpine, Void, NixOS | y (Gentoo: user-selectable) | current upstream | Gentoo `USE=seccomp` on many packages (e.g. OpenSSH, QEMU, file) |
| Android ≥ 8.0 | y (required by CDD) | bionic's own generated filters | zygote installs an app-wide filter (`app_policy`) before forking apps |
| ChromeOS | y | Chromium sandbox, minijail | every system service under minijail with a seccomp policy |
| OpenWrt, Yocto, Buildroot | configurable (`CONFIG_SECCOMP`; often enabled for procd/ujail on OpenWrt) | optional package | OpenWrt `ujail` uses seccomp JSON policies `[VERIFY]` |

## Verification log

| Claim | Source / method | Result |
|---|---|---|
| UAPI constants and flag bit values (`SECCOMP_FILTER_FLAG_*`, `SECCOMP_RET_*`, ioctl numbers) | `/usr/src/linux-headers-6.8.0-*/include/uapi/linux/seccomp.h`, `/usr/include/linux/seccomp.h` | matches; libc headers on Ubuntu 22.04 lack `WAIT_KILLABLE_RECV`, `SET_FLAGS` (fallbacks in `common/seccomp_bpf.h`) |
| `seccomp_prepare_filter()` requires NNP or `ns_capable_noaudit(current_user_ns(), CAP_SYS_ADMIN)`; `MAX_INSNS_PER_PATH = 32768`; 4-instruction penalty per filter; `seccomp_notify_set_flags()` takes flags by value; `seccomp_notify_poll()` returns `EPOLLHUP` when no users | `kernel/seccomp.c` v6.12 (raw.githubusercontent.com/torvalds/linux/v6.12) | confirmed |
| `SECCOMP_IOCTL_NOTIF_SET_FLAGS` by value | lab test (pointer → `EINVAL`, value → success) | confirmed on 6.8 |
| Strict mode kills `exit_group` | `examples/seccomp/01` | confirmed |
| i386 `int $0x80` bypasses a filter without arch check; x32 numbers reach the filter even with `CONFIG_X86_X32_ABI` unset | `examples/seccomp/02` | confirmed |
| `clone3` → `ENOSYS` makes glibc 2.35 fall back to `clone` | `examples/seccomp/03`, `06` | confirmed (fork, Python threads work) |
| TSYNC failure returns the offending TID; `TSYNC_ESRCH` returns `-1/ESRCH`; failure is atomic | `examples/seccomp/04` | confirmed |
| ADDFD+SEND, CONTINUE, WAIT_KILLABLE_RECV, SYNC_WAKE_UP accepted on 6.8 | `examples/seccomp/05` | confirmed |
| libseccomp 2.5.3: unconditional rule swallows conditional rules; action == default → `-EACCES`; two comparisons on one arg → `-EINVAL`; no `futex_waitv` | test programs against the libseccomp 2.5.3 runtime library | confirmed |
| runc (Docker 25.0.3) needs `capget`, `prctl`, `chdir`, `setgroups`… under the profile unless `no-new-privileges` | `SCMP_ACT_LOG` + `journalctl -k`, enforcing runs | confirmed |
| Default SSB mitigation moved from `seccomp` to `prctl` in 5.16 | LKML pull request for seccomp v5.16-rc1; commit 2f46993d83ff | confirmed |
| Open items | `[VERIFY]` markers: 3.8 KILL semantics, generic-entry versions per arch, 6.6 for SYNC_WAKE_UP, distribution libseccomp versions, 7.x changes, Kubernetes field versions, CVE details in 13.8 | open |

## References

- seccomp(2), seccomp_unotify(2), prctl(2), ptrace(2), capabilities(7): man-pages 6.x (<https://man7.org/linux/man-pages/man2/seccomp.2.html>, <https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html>).
- Kernel documentation: *Seccomp BPF (SECure COMPuting with filters)*, `Documentation/userspace-api/seccomp_filter.rst` (<https://docs.kernel.org/userspace-api/seccomp_filter.html>).
- Kernel source: `kernel/seccomp.c`, `include/uapi/linux/seccomp.h`, `kernel/entry/common.c`, `samples/seccomp/`, `tools/testing/selftests/seccomp/seccomp_bpf.c` (<https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/kernel/seccomp.c>).
- libseccomp: <https://github.com/seccomp/libseccomp>.
- OCI runtime specification, `config-linux.md#seccomp`: <https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#seccomp>.
- Docker: *Seccomp security profiles for Docker* (<https://docs.docker.com/engine/security/seccomp/>); default profile `moby/profiles/seccomp/default.json` (<https://github.com/moby/profiles>).
- Kubernetes: *Restrict a Container's Syscalls with seccomp* (<https://kubernetes.io/docs/tutorials/security/seccomp/>).
- systemd.exec(5): `SystemCallFilter=`, `SystemCallArchitectures=`, `SystemCallLog=`, `RestrictAddressFamilies=`, `RestrictNamespaces=`, `MemoryDenyWriteExecute=` (<https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html>).
- J. Corbet, *Yet another new approach to seccomp*, LWN, 2012 (<https://lwn.net/Articles/475043/>); J. Edge, *A seccomp overview*, LWN, 2015 (<https://lwn.net/Articles/656307/>).
- Full entries: [`docs/28-bibliography/fragments/08-09-13.md`](../28-bibliography/fragments/08-09-13.md).
