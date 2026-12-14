# 02 — Linux Kernel Security Architecture and Attack Surface

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked; source references checked against mainline v7.4-rc6) ·
> **Distributions:** Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10 and rebuilds, Fedora, SLES 15/16, openSUSE, Arch, Gentoo, Alpine, NixOS (details per section) ·
> **Tools:** util-linux ≥ 2.38, libcap ≥ 2.48, iproute2 ≥ 5.15, audit ≥ 3.0, bpftrace ≥ 0.14, bpftool (matching the kernel) ·
> **Architectures:** x86_64, ARM64 (other architectures only where noted) ·
> **Maturity:** stable upstream mechanisms unless marked `[EXPERIMENTAL]`, `[DEPRECATED]` or `[OUT-OF-TREE]` ·
> **Verified:** 2026-12-10 against kernel source v7.4-rc6 (commit `07aa4b02beee`), the Ubuntu 6.8.0-149 Kconfig/header tree, docs.kernel.org and the lab host (Ubuntu 22.04.5, kernel 6.8.0-149-generic)

## Contents

- [Overview](#overview)
- [Architecture at a glance](#architecture-at-a-glance)
- Part I — Kernel security architecture (SPEC §4.1)
  - [02.1 Kernel space, user space and the system call boundary](02.1-kernel-user-boundary-and-syscalls.md)
  - [02.2 Process credentials, UID/GID and `struct cred`](02.2-credentials-uid-gid-struct-cred.md)
  - [02.3 Linux capabilities](02.3-capabilities.md)
  - [02.4 Namespaces](02.4-namespaces.md)
  - [02.5 Control groups](02.5-cgroups.md)
  - [02.6 seccomp](02.6-seccomp.md)
  - [02.7 The LSM framework (architectural overview)](02.7-lsm-framework.md)
  - [02.8 Kernel lockdown](02.8-lockdown.md)
  - [02.9 Kernel keyrings](02.9-keyrings.md)
  - [02.10 The module subsystem](02.10-module-subsystem.md)
  - [02.11 VFS security and the permission path](02.11-vfs-permission-path.md)
  - [02.12 Network stack security](02.12-network-stack-security.md)
  - [02.13 Memory management security](02.13-memory-management-security.md)
  - [02.14 Interrupt handling, DMA and the IOMMU](02.14-interrupts-dma-iommu.md)
  - [02.15 Device access control](02.15-device-access-control.md)
- Part II — Kernel attack surface (SPEC §4.2)
  - [02.16 Attack surface methodology: inventory, reduce, monitor](02.16-attack-surface-overview.md)
  - [02.17 Attack surface: system calls, ioctls and Netlink](02.17-attack-surface-syscalls-ioctl-netlink.md)
  - [02.18 Attack surface: pseudo-filesystems (procfs, sysfs, debugfs, tracefs)](02.18-attack-surface-pseudo-filesystems.md)
  - [02.19 Attack surface: BPF, modules and device drivers](02.19-attack-surface-bpf-modules-drivers.md)
  - [02.20 Attack surface: filesystems, network protocols and IPC](02.20-attack-surface-fs-net-ipc.md)
  - [02.21 Attack surface: USB, firmware interfaces and kernel memory allocators](02.21-attack-surface-usb-firmware-allocators.md)
- [Tooling: `scripts/kernel/attack-surface-inventory.sh`](#tooling)
- [Security analysis](#security-analysis)
- [Distribution notes](#distribution-notes)
- [Verification log](#verification-log)
- [References](#references)

## Overview

This chapter describes **where** security decisions are taken inside the Linux kernel and **what** an attacker can reach. It is the map that the rest of the book refers to:

- Part I walks through each kernel security subsystem listed in SPEC §4.1. For every subsystem it names the data structures, the source files and the functions that implement the decision, and it gives a 13-row *mechanism card* (see [`ARCHITECTURE.md` §3.3](../../ARCHITECTURE.md)).
- Part II treats the kernel as an attack surface (SPEC §4.2). For every entry point it explains the exposure, gives historical vulnerability classes with verified CVE examples, and shows how to **inventory**, **reduce** and **monitor** it.

Deep dives live elsewhere and are linked, not repeated: the LSM framework internals in [04 — LSM](../04-lsm/README.md), the Kconfig hardening options in [03 — Kernel hardening](../03-kernel-hardening/README.md), memory-safety mitigations in [09 — Memory security](../09-memory-security/README.md), seccomp in [13 — seccomp](../13-seccomp/README.md), namespaces and cgroups for containers in [19 — Containers](../19-containers/README.md), and BPF in [11 — eBPF](../11-ebpf/README.md).

Three facts frame everything in this chapter:

1. **One kernel, one address space, one privilege level for all kernel code.** Every driver, filesystem and protocol module runs in ring 0 (x86_64) or EL1 (ARM64) with the same privileges as the core kernel. A memory-safety bug anywhere in the kernel is, in the worst case, a full system compromise. The kernel's internal security mechanisms (credentials, capabilities, LSM) only constrain *requests from user space*. They do not constrain kernel code.
2. **Every security decision is a function call on a request path.** The kernel does not have a separate "reference monitor" process. Checks such as `inode_permission()`, `ns_capable()` and `security_file_open()` are called inline from the system call path. If a path forgets to call the check (or calls it on the wrong object), the policy is bypassed. This is why audits of new syscalls and ioctls focus on *where* checks are placed.
3. **Attack surface is a property of the configuration, not only of the code.** The same source tree can produce a kernel with or without user namespaces, BPF, io_uring, 32-bit compat entry points or hundreds of autoloadable protocol modules. Kconfig, boot parameters, sysctls, LSM policy, seccomp filters and module blacklists decide what is reachable.

## Architecture at a glance

```mermaid
flowchart TB
  subgraph US["User space (ring 3 / EL0)"]
    P["Process<br/>struct task_struct + struct cred"]
  end
  subgraph ENTRY["Entry"]
    SC["syscall / svc<br/>do_syscall_64() / el0_svc()"]
    SECC["seccomp filter<br/>(per task, before dispatch)"]
  end
  subgraph CORE["Kernel core (ring 0 / EL1)"]
    DISP["sys_call_table dispatch"]
    DAC["DAC checks<br/>generic_permission(), uid/gid"]
    CAP["Capabilities<br/>ns_capable() -> security_capable() -> cap_capable()"]
    NS["Namespaces<br/>(what objects are visible)"]
    CG["cgroups<br/>(how much, which devices)"]
    LSM["LSM hooks<br/>security_*() -> SELinux/AppArmor/Landlock/BPF/..."]
    LD["Lockdown<br/>security_locked_down()"]
    KEYS["Keyrings<br/>(module/kexec/IMA trust anchors)"]
  end
  subgraph SUB["Subsystems reached"]
    VFS["VFS + filesystems"]
    NET["Network stack<br/>netfilter, sockets, netlink"]
    MM["Memory management"]
    MOD["Module loader"]
    BPF["BPF verifier/JIT"]
    DRV["Drivers (ioctl, mmap)"]
  end
  subgraph HW["Hardware"]
    IOMMU["IOMMU (VT-d / AMD-Vi / SMMU)"]
    DEV["Devices (DMA, IRQ)"]
  end
  P --> SC --> SECC --> DISP
  DISP --> DAC --> CAP --> LSM
  NS -.scopes.-> DAC
  NS -.scopes.-> CAP
  CG -.limits.-> SUB
  LSM --> LD
  LSM --> SUB
  KEYS -.trust.-> MOD
  DRV --> DEV
  DEV -->|DMA| IOMMU --> MM
```

The order in which checks run matters. For a typical file open the order is: seccomp (at syscall entry), path walk with per-component `MAY_EXEC` checks, then for the final inode the DAC check (`generic_permission()`, which may consult capabilities), the device cgroup, the LSM `security_inode_permission()` hook, and finally `security_file_open()` once the `struct file` exists. See [02.11](02.11-vfs-permission-path.md). A denial at any layer ends the request; no later layer can grant what an earlier layer refused (LSMs are restrictive only, apart from the capability module, which can grant privilege). See [02.7](02.7-lsm-framework.md).

### How the layers relate

| Layer | Question it answers | Configured by | Bypassed by |
|---|---|---|---|
| seccomp | May this task make this syscall with these register arguments? | The task itself (inherited, irreversible) | Kernel bugs reachable through allowed syscalls; pointer arguments it cannot dereference |
| Namespaces | Which instance of a global resource does the task see? | `clone(2)`, `unshare(2)`, `setns(2)` | Shared kernel; resources that are not namespaced (kernel keyrings partly, time before 5.6, device drivers, sysfs entries) |
| DAC | Do UID/GID and mode bits/ACLs allow it? | File owners | `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_FOWNER` |
| Capabilities | Does the task hold the privilege for this privileged operation? | exec of file caps, `capset(2)`, ambient set, user namespaces | Over-broad caps (`CAP_SYS_ADMIN`); kernel bugs |
| cgroups | How much CPU/memory/I/O/PIDs, and which devices? | cgroupfs (systemd, container runtime) | Delegation errors; v1 `release_agent` misuse |
| LSM | Does the system policy allow this subject to do this to this object? | Policy loaded by root (SELinux, AppArmor, Smack, TOMOYO), unprivileged rulesets (Landlock), BPF programs (BPF LSM) | Unconfined domains, permissive mode, kernel bugs |
| Lockdown | May anyone, including root, modify or read kernel memory through this interface? | Boot parameter / Kconfig / Secure Boot policy (one-way) | Kernel bugs; interfaces that are not annotated |

## Tooling

[`scripts/kernel/attack-surface-inventory.sh`](../../scripts/kernel/attack-surface-inventory.sh) is a read-only inventory of the reachable attack surface of the running kernel, from the point of view of the user who runs it. It needs no root privileges. Probes that need privileges are reported as `n/a (permission denied)`.

```console
$ scripts/kernel/attack-surface-inventory.sh            # human-readable report
$ scripts/kernel/attack-surface-inventory.sh --json | jq .summary
$ scripts/kernel/attack-surface-inventory.sh -v         # include full lists (modules, devices, setuid paths)
```

| Option | Meaning |
|---|---|
| `--text` | Human-readable output (default) |
| `--json` | A single JSON document on standard output |
| `-q` | Quiet: summary lines only (text mode) |
| `-v` | Verbose: full lists instead of counts and samples |
| `-h` | Help |

| Exit code | Meaning |
|---|---|
| 0 | All probes ran |
| 1 | Usage error |
| 2 | Partial result: at least one probe could not run (missing tool or permission denied) |

Sections covered: kernel and LSM basics; loaded modules (count and notable attack-surface modules); syscall exposure (seccomp, 32-bit/x32 compat, io_uring, unprivileged user namespaces); ioctl-heavy device nodes the current user can open; debugfs/tracefs/securityfs/bpffs mounts and their readability; BPF/perf/ptrace/kptr/dmesg/userfaultfd/modules/kexec sysctls; Netlink protocol families in use; setuid/setgid and file-capability binaries; listening sockets; USB and Thunderbolt authorization state. See [02.16](02.16-attack-surface-overview.md) for how to interpret the output.

## Security analysis

**What this architecture protects well**

- *Separation of user processes from each other and from the kernel*, as long as the kernel itself is free of exploitable bugs. Credentials, DAC, capabilities and MAC policies are checked on every relevant request path.
- *Least-privilege service design.* Capabilities, namespaces, seccomp and LSMs can together remove almost all of root's power from a service. [Chapter 16](../16-userspace-hardening/README.md) turns this into systemd unit settings.
- *Root versus kernel integrity*, once lockdown, module signature enforcement and Secure Boot are combined ([02.8](02.8-lockdown.md), [02.10](02.10-module-subsystem.md), [17](../17-secure-boot/README.md)).

**What it does not protect**

- *Kernel memory-safety bugs.* All the access-control layers run inside the kernel they protect. An attacker who corrupts kernel memory (a use-after-free in a netfilter expression, an out-of-bounds write in a filesystem parser) can overwrite `struct cred`, disable SELinux enforcement or patch out checks. The mitigations here are attack-surface reduction (Part II) and the exploit mitigations of [chapters 03](../03-kernel-hardening/README.md) and [09](../09-memory-security/README.md).
- *Malicious hardware and DMA* without a correctly configured IOMMU ([02.14](02.14-interrupts-dma-iommu.md)).
- *Firmware below the kernel* (SMM, the BMC, device firmware, TEEs). The kernel cannot verify code that runs at a higher privilege than itself.
- *Missing checks.* A driver ioctl that forgets a `capable()` call is a vulnerability that no policy can fix, because there is no hook to attach the policy to.

## Distribution notes

| Topic | Debian 12/13 | Ubuntu 22.04/24.04 | RHEL 9/10, Fedora | SLES 15/16, openSUSE | Arch | Alpine |
|---|---|---|---|---|---|---|
| Default major LSM | AppArmor | AppArmor | SELinux (enforcing) | AppArmor (SLES 15, Leap 15); SELinux is the default for new installs of SLES 16 and openSUSE Tumbleweed `[VERIFY: SLES 16 / Tumbleweed SELinux default]` | none enabled by default (`lsm=` must be set) | none by default |
| Unprivileged user namespaces | enabled (Debian dropped its `kernel.unprivileged_userns_clone=0` default in bullseye) `[VERIFY]` | enabled; 24.04 restricts them via AppArmor (`kernel.apparmor_restrict_unprivileged_userns=1`, Ubuntu-only sysctl) | enabled (`user.max_user_namespaces` > 0) | enabled | enabled | enabled |
| `kernel.unprivileged_bpf_disabled` default | 2 (via `CONFIG_BPF_UNPRIV_DEFAULT_OFF=y`) | 2 | 2 (RHEL 9) `[VERIFY]` | 2 `[VERIFY]` | 2 `[VERIFY]` | `[VERIFY]` |
| Lockdown when Secure Boot is on | yes (distribution patch) | yes (`CONFIG_LOCK_DOWN_IN_SECURE_BOOT`, out-of-tree patch present in the 6.8 Ubuntu tree, absent from mainline) | yes (distribution patch) | yes `[VERIFY]` | no | no |
| Module signature enforcement | enforced under Secure Boot | enforced under Secure Boot | enforced under Secure Boot | enforced under Secure Boot | not enforced by default | not enforced by default |

The lab host illustrates the vendor-patch rule from [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §1. Its 6.8 kernel exposes sysctls that do not exist upstream (`kernel.unprivileged_userns_clone`, `kernel.apparmor_restrict_unprivileged_userns`), a `perf_event_paranoid` level of 4 (upstream defines levels up to 2) and Kconfig symbols that mainline does not have (`CONFIG_LOCK_DOWN_IN_SECURE_BOOT`, `CONFIG_SECURITY_PERF_EVENTS_RESTRICT`). It also carries backports of features that upstream added later (`CONFIG_PROC_MEM_NO_FORCE`, mainline 6.12). **Always probe the running kernel. Do not infer features from the version number.**

## Verification log

| Claim | Source | Result |
|---|---|---|
| `inode_permission()` → `sb_permission()` → `do_inode_permission()` → `generic_permission()` → `devcgroup_inode_permission()` → `security_inode_permission()` | `fs/namei.c` v7.4-rc6, lines 521–662 | Confirmed |
| `cap_capable(cred, target_ns, cap, opts)` and `trace_cap_capable` tracepoint | `security/commoncap.c` v7.4-rc6 | Confirmed (the tracepoint is recent; `[VERIFY: release that added trace_cap_capable, believed 6.14]`) |
| seccomp entry is `__secure_computing()` through v7.2 and `__seccomp_permit_syscall()` in v7.3+ | `kernel/seccomp.c` at tags v6.12, v6.18, v7.0–v7.3, mainline | Confirmed by fetching each tag |
| LSM initialization lives in `security/lsm_init.c` in mainline | v7.4-rc6 tree | Confirmed. Older kernels (6.8, 6.12) have the init code in `security/security.c` `[VERIFY: release that split out lsm_init.c]` |
| 280 `LSM_HOOK()` definitions in mainline, 255 in Ubuntu 6.8 | `include/linux/lsm_hook_defs.h` (both trees) | Confirmed. The Ubuntu 6.8 tree contains `*_getlsmblob` hooks from Ubuntu's out-of-tree LSM stacking patches |
| `struct cred` fields | `include/linux/cred.h` v7.4-rc6 | Confirmed |
| `CAP_LAST_CAP == CAP_CHECKPOINT_RESTORE (40)` | `include/uapi/linux/capability.h` | Confirmed |
| Lockdown reasons list | `include/linux/security.h` | Identical in 6.8 and v7.4-rc6 |
| `drivers/char/mem.c` (`/dev/mem`, `/dev/kmem` historically, `/dev/port`) | present through v7.3; v7.4-rc6 has `mm/char-mem.c` | `[VERIFY: 7.4 final keeps the move]` |
| `CONFIG_USB_DEFAULT_AUTHORIZATION_MODE` | absent in Ubuntu 6.8 tree, present at v6.12 | `[VERIFY: exact release, between 6.9 and 6.12]` |
| DCCP removed from mainline | `net/Kconfig` at v6.15 (present) vs v6.16 (absent) | Confirmed |
| CVE identifiers cited in Part II | NVD / original advisories, author knowledge | Only CVEs whose identifier and subsystem the authors are certain of are cited. Each is marked in the text. |

Open items are collected in [`status/validation-A.md`](../../status/validation-A.md).

## References

- Linux kernel documentation: *Credentials in Linux* (`Documentation/security/credentials.rst`), <https://docs.kernel.org/security/credentials.html>
- *Linux Security Module Development* and *LSM usage*, <https://docs.kernel.org/security/lsm.html>, <https://docs.kernel.org/admin-guide/LSM/index.html>
- *Seccomp BPF*, <https://docs.kernel.org/userspace-api/seccomp_filter.html>
- *Control Group v2*, <https://docs.kernel.org/admin-guide/cgroup-v2.html>
- *Kernel Key Retention Service*, <https://docs.kernel.org/security/keys/core.html>
- *Kernel module signing facility*, <https://docs.kernel.org/admin-guide/module-signing.html>
- *Path walking and name lookup locking*, <https://docs.kernel.org/filesystems/path-lookup.html>
- *Documentation for /proc/sys/kernel/*, <https://docs.kernel.org/admin-guide/sysctl/kernel.html>
- man-pages: capabilities(7), user_namespaces(7), namespaces(7), cgroups(7), seccomp(2), keyrings(7), kernel_lockdown(7), <https://man7.org/linux/man-pages/>
- Source: <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git> (files cited per section)

The full bibliography fragment is [`docs/28-bibliography/fragments/02-linux-security-architecture.md`](../28-bibliography/fragments/02-linux-security-architecture.md).
