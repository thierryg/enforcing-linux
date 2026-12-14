# 04 — The Linux Security Module (LSM) framework, the other LSMs, and the LSM comparison

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked; source references from 7.3.8) ·
> **Distributions:** Ubuntu 22.04/24.04, Debian 12/13, RHEL 9/10, Fedora, SLES 15/16, openSUSE, Arch, Gentoo, Alpine,
> Void, NixOS, Android, ChromeOS, Tizen · **Tools:** clang ≥ 10, libbpf ≥ 1.0, bpftool, gcc ≥ 11 (lab: gcc 11.4,
> clang 14, bpftool 7.4.0, libbpf 1.4) · **Architectures:** x86_64, ARM64 · **Maturity:** framework stable;
> per-module maturity in [04.13](04.13-comparison.md) · **Verified:** 2026-12-10 against the Linux 7.3.8 source,
> docs.kernel.org (6.19–7.4-rc6, next), man-pages 6.19, LKML pull requests, LWN, project sites; runs on the lab
> host (6.8.0-149-generic)

SPEC coverage: **§5.1** (LSM architecture), **§5.5** (other LSM implementations), **§5.6** (LSM comparison).
SELinux, AppArmor and TOMOYO have their own chapters: [05](../05-selinux/README.md), [06](../06-apparmor/README.md),
[07](../07-tomoyo/README.md).

## Contents

| § | File | Topic |
|---|---|---|
| 04.1 | [History and stacking](04.1-history-and-stacking.md) | 2001 Kernel Summit → 2.6.0, static LSMs (2.6.24), minor stacking (4.2), blobs/`lsm=` (5.1), LSM IDs and syscalls (6.8), IMA/EVM LSMs (6.9), static calls + IPE (6.12), `lsm_prop` (6.13), init rework (6.19), timeline |
| 04.2 | [Framework internals](04.2-framework-internals.md) | `lsm_hook_defs.h` X-macro, `DEFINE_LSM`/`lsm_info`, `security_add_hooks`, static-call dispatch, return semantics, `open()`/`execve()`/`connect()`/`mmap()` call flows, hook counts, self-protection |
| 04.3 | [Security blobs](04.3-security-blobs.md) | `lsm_blob_sizes`, offset assignment, cred/inode/file/sock/… lifecycles, RCU inode free, vendor layout trap |
| 04.4 | [Initialization and ordering](04.4-initialization-and-ordering.md) | `early_security_init`, `security_init`, `lsm_order_parse`, exclusive rules (precise), `CONFIG_LSM`, `lsm=`, `security=`, `lsm.debug`, worked examples |
| 04.5 | [User-space interfaces](04.5-userspace-interfaces.md) | securityfs, selinuxfs/smackfs, `/proc/PID/attr`, LSM syscalls, `SO_PEERSEC`, audit records, LSM notifier |
| 04.6 | [BPF LSM](04.6-bpf-lsm.md) | KRSI architecture, program semantics, helpers/kfuncs, `BPF_LSM_CGROUP`, capabilities, BPF token, signing, Hornet, tools built on it |
| 04.7 | [Smack](04.7-smack.md) | label model, special labels, smackfs, CIPSO |
| 04.8 | [Yama, LoadPin, SafeSetID](04.8-yama-loadpin-safesetid.md) | three minor LSMs with mechanism cards |
| 04.9 | [Lockdown](04.9-lockdown.md) | levels, reasons, Secure Boot coupling (vendor) |
| 04.10 | [Landlock](04.10-landlock.md) | ABI 1–11, syscalls, rights, network rules, scopes, audit, sandboxer example |
| 04.11 | [IPE, IMA, EVM](04.11-ipe-ima-evm.md) | IPE properties/policy, IMA and EVM as LSMs |
| 04.12 | [Out-of-tree and historical](04.12-out-of-tree-and-historical.md) | AKARI, CaitSith, Medusa DS9, SARA, Hornet, RSBAC, LIDS, Root Plug, LKRG, BPF-based tools |
| 04.13 | [Comparison](04.13-comparison.md) | classification and the 15-criterion SPEC §5.6 table |
| 04.14 | [Verification log](04.14-verification-log.md) | owner notes checked claim by claim, brief items, open `[VERIFY]` |

Code for this chapter:

| Example | What it demonstrates | Status on lab host |
|---|---|---|
| [`examples/c/landlock-sandbox`](../../examples/c/landlock-sandbox/) | complete unprivileged Landlock sandboxer, ABI probing (1–11), fs + TCP rules, scopes, graceful degradation | built (gcc 11, clang 14), **run: 12/12 tests pass** (ABI 4) |
| [`examples/c/lsm-01-syscalls`](../../examples/c/lsm-01-syscalls/) | `lsm_list_modules(2)`, `lsm_get_self_attr(2)` | built, **run** |
| [`examples/ebpf/lsm-01-connect-cidr`](../../examples/ebpf/lsm-01-connect-cidr/) | BPF LSM `socket_connect`: deny CIDRs per cgroup | built (CO-RE), `--check` run. **Not loaded** |
| [`examples/ebpf/lsm-02-exec-guard`](../../examples/ebpf/lsm-02-exec-guard/) | BPF LSM `bprm_check_security` + `mmap_file` + `file_mprotect`: no exec from tmpfs | built, `--check` run. **Not loaded** |

## Overview

The LSM framework is a set of **~280 hooks** (277 in 7.3) placed at security-relevant points of the kernel:
VFS, exec, credentials, IPC, sockets, keys, BPF, perf, io_uring, user namespaces. Built-in security modules attach
callbacks to these hooks. Each hook call runs the callbacks of the active modules **in order**, and the **first
denial wins**. Modules keep per-object state in framework-managed **security blobs**. Since 6.12, dispatch uses
**static calls**, so an unused hook costs a NOP and a used hook costs a direct call.

```mermaid
flowchart TB
  subgraph US[User space]
    APP[process] -->|syscall| SC
    ADM["policy tools: semanage, apparmor_parser,\ntomoyo-loadpolicy, bpftool, landlock_*()"]
  end
  subgraph K[Kernel]
    SC[syscall entry] --> DAC["DAC / capabilities / namespaces"]
    DAC --> HOOK["security_xxx() in security/security.c"]
    HOOK --> S0[capability] --> S1["minor LSMs\n(landlock, yama, loadpin, safesetid, lockdown, ipe, bpf)"] --> S2["at most one of\nselinux | smack | apparmor"] --> S3[tomoyo] --> S4["ima, evm (LAST)"]
    S0 & S1 & S2 & S3 & S4 -.-> BL[("security blobs\ncred / inode / file / sock / …")]
    ADM --> SFS["securityfs /sys/kernel/security,\nselinuxfs, smackfs, bpf(), landlock syscalls"]
    SFS --> S1 & S2 & S3
  end
```

The exact order is `CONFIG_LSM` or `lsm=` (with capability first and IMA/EVM last). TOMOYO's position depends on
the list.

**Key facts that this chapter establishes from the source:**

1. Only **SELinux, Smack and AppArmor are mutually exclusive** (7.3). TOMOYO and every minor LSM stack with them.
2. `lsm=` is a **complete list**. Early LSMs (lockdown), capability and IMA/EVM are outside its control.
3. The BPF LSM is **silently inert** unless `bpf` is in the active list (the lab host is in this state).
4. **Static calls arrived in 6.12** (not 6.9). LSM syscalls in 6.8. IMA/EVM as LSMs in 6.9. IPE in 6.12. The init
   code moved to `lsm_init.c` in 6.19. No new LSM was added in 6.13–7.3.
5. Landlock reached **ABI 11** in 7.3 (UDP rules in 7.2, `NO_NEW_PRIVS` flag in 7.3).

## Security analysis

**What the framework provides:** a uniform, restrictive, ordered interposition layer. Every in-tree MAC and
sandbox mechanism builds on it, and BPF makes it programmable.

**What it does not provide:**

- **Protection against kernel exploits.** LSMs run in the same address space. A write primitive can flip blob
  contents or, before 6.12, hook pointers. Combine with [chapter 03](../03-kernel-hardening/README.md) and
  [chapter 09](../09-memory-security/README.md) hardening, Lockdown, and (optionally) LKRG.
- **Coverage of operations without hooks.** Some ioctls and driver-specific interfaces are only mediated
  generically (`file_ioctl`).
- **Visibility of every denial when stacked.** Only the first denier logs.
- **Safety of misconfiguration.** A missing LSM in `lsm=`, an exclusive LSM skipped, a BPF LSM not enabled, a
  profile in complain mode or a domain in permissive mode all **fail open silently**. Audit the effective state
  (`/sys/kernel/security/lsm`, `getenforce`, `aa-status`, `bpftool link`), not the intended configuration. The
  `scripts/audit` toolkit (workstream G) checks this.

## Distribution notes

| Distribution | Major LSM by default | Notable minors | Lab-verified? |
|---|---|---|---|
| Ubuntu 22.04 HWE (6.8) | AppArmor | landlock, yama, lockdown (early; integrity under Secure Boot), integrity (pre-6.9 name) | ✔ lab host |
| Ubuntu 24.04 | AppArmor 4 (userns restrictions) | landlock, yama, lockdown | ✘ `[VERIFY]` |
| Debian 12/13 | AppArmor | landlock, yama, lockdown | ✘ `[VERIFY]` |
| RHEL 9/10, Fedora, CentOS Stream, Rocky, Alma, Oracle, Amazon Linux 2023 | SELinux | yama, lockdown, bpf, landlock | ✘ `[VERIFY]` |
| SLES 15 / openSUSE Leap 15 | AppArmor | | ✘ |
| SLES 16 / openSUSE Tumbleweed (new installs) | SELinux | | ✘ `[VERIFY]` |
| Arch / Manjaro | none listed by default (AppArmor/SELinux built) | landlock, yama, lockdown, bpf | ✘ `[VERIFY]` |
| Gentoo / Hardened Gentoo | user choice (SELinux profiles available) | | — |
| Alpine | none by default `[VERIFY]` | | ✘ |
| Android | SELinux (enforcing) | | — |
| ChromeOS | SELinux (partial) `[VERIFY]` | LoadPin, SafeSetID, Yama, Landlock | — |
| Tizen | Smack | | — |

## Verification log

The full log is in [04.14](04.14-verification-log.md). Main corrections to the owner notes: the
exclusive-LSM rule (only SELinux/Smack/AppArmor are exclusive, TOMOYO stacks); static calls are 6.12, not 6.9;
`ordered_lsm_init()` is gone since 6.19; Falco does not use the BPF LSM, and Tetragon uses it only optionally;
LoadPin and IPE cover more than modules/exec; Hornet is still unmerged (in linux-next) as of 7.4-rc6; no new LSMs
in 6.13–7.3.

## References

- Linux kernel source 7.3.8: `security/`, `include/linux/lsm_hooks.h`, `include/linux/lsm_hook_defs.h`,
  `include/uapi/linux/lsm.h`, `include/uapi/linux/landlock.h`, `kernel/bpf/bpf_lsm.c`, `init/main.c`.
- docs.kernel.org: [LSM usage](https://docs.kernel.org/admin-guide/LSM/index.html),
  [LSM development](https://docs.kernel.org/security/lsm-development.html),
  [LSM user-space API](https://docs.kernel.org/userspace-api/lsm.html),
  [Landlock](https://docs.kernel.org/userspace-api/landlock.html),
  [BPF LSM](https://docs.kernel.org/bpf/prog_lsm.html),
  [IPE](https://docs.kernel.org/admin-guide/LSM/ipe.html),
  [Hornet (linux-next)](https://docs.kernel.org/next/admin-guide/LSM/Hornet.html).
- man-pages: [`landlock(7)`](https://man7.org/linux/man-pages/man7/landlock.7.html), `lsm_get_self_attr(2)`, `kernel_lockdown(7)`.
- Wright et al., *Linux Security Modules*, USENIX Security 2002.
- LSM pull requests: [lsm-pr-20240911 (6.12)](https://lkml.iu.edu/hypermail/linux/kernel/2409.1/07477.html),
  [lsm-pr-20241112 (6.13)](https://lkml.indiana.edu/hypermail/linux/kernel/2411.1/05721.html),
  [lsm-pr-20251201 (6.19)](https://kernsec.org/pipermail/linux-security-module-archive/2025-December/053953.html).
- LWN: [static calls v14](https://lwn.net/Articles/981515/), [BPF signing](https://lwn.net/Articles/1038121/).
- See also the merged bibliography: [28 — Bibliography](../28-bibliography/README.md).
