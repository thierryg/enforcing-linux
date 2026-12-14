# 01 — Security Fundamentals: Principles Mapped to Linux Mechanisms

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked) · **Distributions:** Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10 and rebuilds, Fedora, SLES 15 SP6/16 and openSUSE, Arch, Gentoo, Alpine, NixOS ·
> **Tools:** systemd ≥ 249, libcap ≥ 2.44, util-linux ≥ 2.37, audit ≥ 3.0 · **Architectures:** x86_64, ARM64 · **Maturity:** conceptual chapter; every mechanism cited is upstream and stable unless marked otherwise ·
> **Verified:** 2026-12-10 against kernel source v7.4-rc6 (commit `07aa4b02beee`), the Ubuntu 6.8.0-149 Kconfig tree, docs.kernel.org and the primary publications listed in [References](#references)

## Contents

- [Overview](#overview)
- [How to read this chapter](#how-to-read-this-chapter)
- [The layered mechanism stack](#the-layered-mechanism-stack)
- [Principle-to-mechanism matrix](#principle-to-mechanism-matrix)
- [Mechanism-to-principle reverse index](#mechanism-to-principle-reverse-index)
- [Sections](#sections)
  - [01.1 The mechanism card method](01.1-mechanism-card-method.md)
  - [01.2 Principle of Least Privilege (PoLP)](01.2-least-privilege.md)
  - [01.3 Defense in Depth](01.3-defense-in-depth.md)
  - [01.4 Zero Trust Architecture](01.4-zero-trust.md)
  - [01.5 Security by Design](01.5-security-by-design.md)
  - [01.6 Secure Boot and Trusted Boot](01.6-secure-and-trusted-boot.md)
  - [01.7 Attack Surface Reduction](01.7-attack-surface-reduction.md)
  - [01.8 Memory Safety](01.8-memory-safety.md)
  - [01.9 Isolation and Compartmentalization](01.9-isolation-compartmentalization.md)
  - [01.10 Mandatory Access Control (MAC)](01.10-mandatory-access-control.md)
  - [01.11 Role-Based Access Control (RBAC)](01.11-role-based-access-control.md)
  - [01.12 Capability-Based Security](01.12-capability-based-security.md)
  - [01.13 Continuous Security Monitoring](01.13-continuous-monitoring.md)
  - [01.14 Secure Configuration Management](01.14-secure-configuration-management.md)
  - [01.15 Immutable Infrastructure](01.15-immutable-infrastructure.md)
  - [01.16 Fail-Safe Defaults](01.16-fail-safe-defaults.md)
  - [01.17 Separation of Duties](01.17-separation-of-duties.md)
  - [01.18 Minimize the Trusted Computing Base (TCB)](01.18-minimize-tcb.md)
- [A baseline that applies all 17 principles](#a-baseline-that-applies-all-17-principles)
- [Security analysis](#security-analysis)
- [Distribution notes](#distribution-notes)
- [Verification log](#verification-log)
- [References](#references)

## Overview

SPEC §2 requires that the whole architecture of this encyclopedia rest on seventeen principles. A
principle is not a control. "Least privilege" does not block a single system call; `CapabilityBoundingSet=`,
a seccomp filter or an SELinux type transition does. This chapter is the bridge between the two. For
each principle it answers three questions:

1. **What does the principle demand?** A precise definition, with its origin (Saltzer and Schroeder's
   1975 design principles, the TCSEC "Orange Book", NIST SP 800-207, the CISA Secure by Design
   publications, and so on).
2. **Which concrete Linux mechanisms implement it?** Kernel mechanisms are named by source file and
   function, `CONFIG_*` symbol and sysctl. User-space mechanisms are named by tool, directive or file.
3. **How do you prove it is in force?** Verification commands that can be run unprivileged where possible.

The seventeen principles overlap heavily. Least privilege, capability-based security, separation of
duties and minimizing the TCB are four views of the same goal: *reduce the authority any one component
holds*. Defense in depth, isolation and attack surface reduction are three views of *bounding the blast
radius of a compromise*. The matrix below makes the overlaps explicit so that the same mechanism is not
described seventeen times. It is described once in its own chapter, and this chapter points to it.

The unit of documentation for a mechanism is the **mechanism card**: a fixed table of 13 rows defined in
[ARCHITECTURE.md §3.3](../../ARCHITECTURE.md). [01.1](01.1-mechanism-card-method.md) explains how cards are
written, read and used in reviews, and gives a fully worked example. Each principle section then contains
at least one compact card for its most representative mechanism.

## How to read this chapter

- Senior engineers who know the principles should read the [matrix](#principle-to-mechanism-matrix) and
  the [reverse index](#mechanism-to-principle-reverse-index), then jump to the sections whose mechanisms
  they deploy.
- Architects producing a threat model should start with [01.1](01.1-mechanism-card-method.md): the card's
  "Attacks NOT mitigated" and "Failure modes" rows are where residual risk is recorded.
- Auditors should use the **Verification** subsection of each principle. All commands there are
  read-only. Where a command needs privilege, it is marked `[ROOT REQUIRED: reason]`.

Commands shown with output were run on the **lab host**: Ubuntu 22.04.5 LTS, kernel
`6.8.0-149-generic` (HWE), x86_64, UEFI Secure Boot enabled, active LSMs
`lockdown,capability,landlock,yama,apparmor`. Output from another distribution or kernel will differ.

## The layered mechanism stack

The diagram places each mechanism family at the layer where it is enforced. A request from an
application to a resource crosses every layer below it. Each layer is an independent opportunity
to deny the request, which is the structural meaning of defense in depth.

```mermaid
flowchart TB
  subgraph HW["Hardware and firmware root of trust"]
    direction LR
    TPM["TPM 2.0 PCRs"] --- UEFI["UEFI Secure Boot (PK/KEK/db/dbx)"] --- CPU["CPU features: NX, SMEP/SMAP, PAN/PXN, PAC/BTI, CET, IOMMU"]
  end
  subgraph BOOT["Boot chain"]
    direction LR
    SHIM["shim / MOK"] --> LOADER["GRUB / systemd-boot / UKI"] --> KIMG["signed kernel image"]
  end
  subgraph KERN["Kernel"]
    direction TB
    KH["Self-protection: STRICT_KERNEL_RWX, KASLR, stack protector, CFI,<br/>hardened usercopy, slab hardening, init_on_alloc"]
    INT["Integrity: module signing, lockdown, IMA/EVM, dm-verity, fs-verity, IPE, LoadPin"]
    AC["Access control: DAC + capabilities (commoncap) + LSM stack<br/>(SELinux / AppArmor / Smack / TOMOYO, Landlock, Yama, BPF LSM)"]
    ISO["Isolation: namespaces, cgroups v2, seccomp-BPF, no_new_privs"]
    MON["Observation: audit, tracepoints, ftrace, perf, BPF tracing"]
  end
  subgraph US["User space"]
    direction LR
    INIT["systemd sandboxing directives"] --- AUTH["PAM, sudo, polkit, OpenSSH"] --- RT["container runtimes, bubblewrap, nsjail"] --- TOOLS["auditd, AIDE, OpenSCAP, osquery"]
  end
  APP["Application"]
  HW --> BOOT --> KERN
  APP -->|"system call"| ISO --> AC --> INT --> KH
  US -.configures.-> KERN
  MON -.events.-> TOOLS
```

Reading the diagram from the bottom up gives the **chain of trust**: each layer is only as trustworthy as
the layer that loaded and configured it. Reading it from the application downward gives the **chain of
enforcement**: a system call is first filtered by seccomp, then checked by DAC and capabilities, then by
each LSM, and finally lands in kernel code whose own memory is protected by the self-protection features.

## Principle-to-mechanism matrix

Legend: **P** = primary mechanism for this principle, **S** = supporting mechanism, blank = not relevant.
Column abbreviations: Caps = POSIX capabilities, NNP = `no_new_privs`, NS = namespaces, CG = cgroups v2,
SC = seccomp-BPF, LSM-MAC = SELinux/AppArmor/Smack/TOMOYO, LL = Landlock, LD = lockdown, MS = module
signing, IMA = IMA/EVM, VER = dm-verity/fs-verity, SB = Secure/Measured Boot, KSP = kernel
self-protection (KSPP options), AUD = audit subsystem, SD = systemd sandboxing, CM = configuration
management (Ansible/Salt/Puppet, OpenSCAP remediation, image builders).

| # | Principle | Caps | NNP | NS | CG | SC | LSM-MAC | LL | LD | MS | IMA | VER | SB | KSP | AUD | SD | CM |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | [Least privilege](01.2-least-privilege.md) | P | P | S | S | P | P | P | | | | | | | S | P | S |
| 2 | [Defense in depth](01.3-defense-in-depth.md) | S | S | S | S | S | S | S | S | S | S | S | S | S | S | S | S |
| 3 | [Zero trust](01.4-zero-trust.md) | S | | S | | S | P | S | S | S | P | S | P | | P | S | S |
| 4 | [Security by design](01.5-security-by-design.md) | S | S | | | S | S | P | | | | | | P | | S | |
| 5 | [Secure and trusted boot](01.6-secure-and-trusted-boot.md) | | | | | | | | P | P | P | P | P | S | S | | |
| 6 | [Attack surface reduction](01.7-attack-surface-reduction.md) | S | S | S | | P | S | S | P | S | | | | P | | P | P |
| 7 | [Memory safety](01.8-memory-safety.md) | | | | | | | | S | | | | | P | | S | |
| 8 | [Isolation](01.9-isolation-compartmentalization.md) | S | S | P | P | P | P | P | | | | | | | | P | |
| 9 | [MAC](01.10-mandatory-access-control.md) | | | | | | P | S | S | | S | | | | S | | S |
| 10 | [RBAC](01.11-role-based-access-control.md) | | | | | | P | | | | | | | | S | S | S |
| 11 | [Capability-based security](01.12-capability-based-security.md) | P | P | S | | S | S | P | | | | | | | | P | |
| 12 | [Continuous monitoring](01.13-continuous-monitoring.md) | | | | S | | S | | | | P | | S | | P | S | S |
| 13 | [Secure configuration management](01.14-secure-configuration-management.md) | | | | | | S | | S | | S | | | S | S | S | P |
| 14 | [Immutable infrastructure](01.15-immutable-infrastructure.md) | | | | | | S | | S | P | P | P | P | | | S | P |
| 15 | [Fail-safe defaults](01.16-fail-safe-defaults.md) | S | S | | | P | P | P | P | P | S | S | S | S | | P | S |
| 16 | [Separation of duties](01.17-separation-of-duties.md) | P | | S | | | P | | P | S | S | | S | | P | S | S |
| 17 | [Minimize TCB](01.18-minimize-tcb.md) | S | | S | | S | S | | P | P | | S | S | P | | S | S |

Defense in depth is marked **S** everywhere on purpose: it is a property of the *combination*, not of any
single mechanism.

## Mechanism-to-principle reverse index

| Mechanism | Kernel anchor | Principles served | Chapter |
|---|---|---|---|
| POSIX capabilities | `security/commoncap.c: cap_capable()`, `kernel/capability.c: ns_capable()` | 1, 11, 16 | [08](../08-rbac-mac-capabilities/README.md) |
| `no_new_privs` | `kernel/sys.c: prctl(PR_SET_NO_NEW_PRIVS)`, checked in `fs/exec.c` and `security/commoncap.c: cap_bprm_creds_from_file()` | 1, 11, 15 | [13](../13-seccomp/README.md) |
| seccomp-BPF | `kernel/seccomp.c: seccomp_run_filters()` | 1, 6, 8, 15 | [13](../13-seccomp/README.md) |
| Namespaces | `kernel/nsproxy.c: create_new_namespaces()`, `kernel/user_namespace.c: create_user_ns()` | 8 | [19](../19-containers/README.md) |
| cgroups v2 | `kernel/cgroup/cgroup.c` | 8, 12 | [19](../19-containers/README.md) |
| LSM framework | `security/security.c: security_*()` wrappers, `include/linux/lsm_hook_defs.h` | 3, 9, 10, 15, 16 | [04](../04-lsm/README.md) |
| SELinux | `security/selinux/hooks.c`, `security/selinux/avc.c` | 9, 10, 16 | [05](../05-selinux/README.md) |
| AppArmor | `security/apparmor/lsm.c` | 1, 9 | [06](../06-apparmor/README.md) |
| Landlock | `security/landlock/syscalls.c: landlock_create_ruleset()` | 1, 4, 8, 11 | [04](../04-lsm/README.md) |
| Yama | `security/yama/yama_lsm.c: yama_ptrace_access_check()` | 1, 6, 15 | [04](../04-lsm/README.md) |
| Lockdown | `security/lockdown/lockdown.c: lockdown_is_locked_down()` | 5, 6, 16, 17 | [17](../17-secure-boot/README.md) |
| Module signing | `kernel/module/signing.c: module_sig_check()` | 5, 14, 17 | [03](../03-kernel-hardening/README.md), [17](../17-secure-boot/README.md) |
| IMA/EVM | `security/integrity/ima/ima_main.c: ima_file_check()` | 3, 5, 12, 14 | [17](../17-secure-boot/README.md) |
| dm-verity / fs-verity | `drivers/md/dm-verity-target.c`, `fs/verity/` | 5, 14, 17 | [18](../18-filesystem-security/README.md) |
| Kernel self-protection | `mm/usercopy.c: __check_object_size()`, `mm/slub.c`, arch code | 4, 7, 17 | [03](../03-kernel-hardening/README.md), [09](../09-memory-security/README.md) |
| Audit subsystem | `kernel/audit.c`, `kernel/auditsc.c: __audit_syscall_entry()` | 3, 12, 16 | [21](../21-audit/README.md) |
| systemd sandboxing | `ProtectSystem=`, `SystemCallFilter=`, `CapabilityBoundingSet=` … | 1, 6, 8, 15 | [16](../16-userspace-hardening/README.md) |

## Sections

| Section | Principle | Representative card |
|---|---|---|
| [01.1](01.1-mechanism-card-method.md) | Method: the 13-row mechanism card | Yama `ptrace_scope` (full worked example) |
| [01.2](01.2-least-privilege.md) | Least privilege | Capability bounding set + ambient capabilities |
| [01.3](01.3-defense-in-depth.md) | Defense in depth | Layered confinement of a network daemon |
| [01.4](01.4-zero-trust.md) | Zero trust | IMA appraisal + remote attestation |
| [01.5](01.5-security-by-design.md) | Security by design | Landlock self-sandboxing |
| [01.6](01.6-secure-and-trusted-boot.md) | Secure and trusted boot | UEFI Secure Boot + lockdown + module signing chain |
| [01.7](01.7-attack-surface-reduction.md) | Attack surface reduction | seccomp-BPF syscall allow-list |
| [01.8](01.8-memory-safety.md) | Memory safety | Hardened usercopy |
| [01.9](01.9-isolation-compartmentalization.md) | Isolation | User + mount + PID namespaces |
| [01.10](01.10-mandatory-access-control.md) | MAC | SELinux type enforcement |
| [01.11](01.11-role-based-access-control.md) | RBAC | SELinux users and roles |
| [01.12](01.12-capability-based-security.md) | Capability-based security | File-descriptor capabilities (`O_PATH`, pidfd, Landlock rulesets) |
| [01.13](01.13-continuous-monitoring.md) | Continuous monitoring | Linux audit subsystem |
| [01.14](01.14-secure-configuration-management.md) | Secure configuration management | OpenSCAP/SCAP Security Guide |
| [01.15](01.15-immutable-infrastructure.md) | Immutable infrastructure | dm-verity read-only root |
| [01.16](01.16-fail-safe-defaults.md) | Fail-safe defaults | `MODULE_SIG_FORCE` and LSM default-deny |
| [01.17](01.17-separation-of-duties.md) | Separation of duties | Lockdown separating root from the kernel |
| [01.18](01.18-minimize-tcb.md) | Minimize TCB | `CONFIG_MODULES=n` / minimal kernel config |

## A baseline that applies all 17 principles

The table below is a minimal, distribution-neutral checklist that touches every principle at least once.
It is a *starting point*, not a profile: each item has compatibility consequences that are discussed in
the linked section.

| Principle | Minimum baseline item | How to check (read-only) |
|---|---|---|
| Least privilege | Every daemon runs as a dedicated non-root UID with an explicit `CapabilityBoundingSet=` | `systemd-analyze security <unit>` |
| Defense in depth | At least three independent layers per Internet-facing service (DAC, MAC, seccomp) | `systemctl show -p SystemCallFilter,AppArmorProfile,SELinuxContext <unit>` |
| Zero trust | Every remote session is authenticated per request, no "trusted network" exceptions in `sshd_config` or firewall | `sshd -T` `[ROOT REQUIRED: reads host keys]`, `nft list ruleset` `[ROOT REQUIRED: netlink admin]` |
| Security by design | New code self-sandboxes (Landlock, seccomp) before it parses input | Code review; `grep Seccomp /proc/<pid>/status` |
| Secure/trusted boot | Secure Boot on, kernel lockdown at least `integrity` | `mokutil --sb-state`, `cat /sys/kernel/security/lockdown` |
| Attack surface reduction | Unused protocol modules blocked, `kernel.unprivileged_bpf_disabled` ≠ 0 | `sysctl kernel.unprivileged_bpf_disabled` |
| Memory safety | KSPP memory options on, new user-space code in a memory-safe language where feasible | `grep -E 'HARDENED_USERCOPY|INIT_ON_ALLOC' /boot/config-$(uname -r)` |
| Isolation | Services use `PrivateTmp=`, `ProtectSystem=strict`; containers use user namespaces | `systemd-analyze security` |
| MAC | One major LSM in enforcing mode | `cat /sys/kernel/security/lsm`; `getenforce` or `aa-status` |
| RBAC | Administrative roles separated (sudoers groups, SELinux roles) | `sudo -l -U <user>` `[ROOT REQUIRED: reads sudoers]` |
| Capability-based | No setuid binaries that can be replaced by file capabilities or a broker | `find / -xdev -perm -4000` |
| Continuous monitoring | auditd with an immutable rule set (`-e 2`), logs shipped off-host | `auditctl -s` `[ROOT REQUIRED: audit netlink]` |
| Secure config management | Configuration defined as code and compared to a SCAP or CIS baseline | `oscap xccdf eval` (scan only) |
| Immutable infrastructure | Read-only `/usr`, rebuilt rather than patched in place | `findmnt -no OPTIONS /usr` |
| Fail-safe defaults | Default-deny firewall policy, `MODULE_SIG_FORCE`, `NoNewPrivileges=yes` | `nft list chain inet filter input` |
| Separation of duties | Audit log readers are not administrators of the audited host | Review of group memberships and log ACLs |
| Minimize TCB | Kernel config without unused drivers and filesystems; minimal base image | `lsmod | wc -l`; [`check-kconfig.sh`](../../scripts/kernel/check-kconfig.sh) |

## Security analysis

**What principles give you.** They give a vocabulary for design reviews and a way to detect *missing*
controls. A design that lists ten mitigations, all of them in the same layer, fails the defense-in-depth
test even though every individual control is sound.

**What principles do not give you.** None of them is enforceable on its own. Three recurring failure
patterns are worth naming:

1. **Principle without mechanism.** A policy document requires least privilege, but every service unit
   still runs as root with the full bounding set. The fix is to require a mechanism card for every claim.
2. **Mechanism without verification.** SELinux is "installed" but in permissive mode, or IMA measures
   but never appraises. The card's *Auditability* row exists to catch this. CONTRIBUTING.md §2.4 makes
   the distinction between theoretical protection and actual enforcement mandatory.
3. **Mechanism defeated by a lower layer.** Every user-space control assumes the kernel is intact. A
   kernel arbitrary-write primitive defeats SELinux, seccomp and namespaces at once, because their state
   lives in kernel memory (`struct cred`, `struct seccomp_filter`, the LSM blobs). That is why kernel
   self-protection ([03](../03-kernel-hardening/README.md), [09](../09-memory-security/README.md)) and
   attack surface reduction ([02](../02-linux-security-architecture/README.md)) sit underneath all the
   access-control principles.

**Tension between principles.** Some principles pull in opposite directions and must be balanced
explicitly:

| Tension | Example | Resolution pattern |
|---|---|---|
| Isolation vs attack surface | Unprivileged user namespaces enable rootless containers (isolation) but expose kernel code paths that previously required `CAP_SYS_ADMIN` (attack surface) | Allow user namespaces only to the programs that need them (Ubuntu 23.10+ AppArmor `userns` mediation, `RestrictNamespaces=` per unit) |
| Monitoring vs TCB | A BPF-based EDR improves detection but adds verifier-checked code and a privileged agent to the TCB | Keep the agent's policy minimal; protect it with lockdown and its own MAC domain |
| Immutability vs patch latency | Read-only images require a rebuild for every CVE | Automate the image pipeline; use A/B updates rather than in-place patching |
| Fail-safe vs availability | `MODULE_SIG_FORCE` refuses an unsigned out-of-tree driver needed to boot | Sign the driver with a MOK key rather than disable enforcement |
| Separation of duties vs operability | Lockdown `confidentiality` blocks `/proc/kcore` and BPF reads that debugging relies on | Use a separate debug kernel or boot entry, with a recorded change ticket |

## Distribution notes

Principles are distribution-neutral, but the *defaults* that implement them are not. A few examples
relevant to this chapter (details in [25 Distribution matrix](../25-distribution-matrix/README.md)):

| Family | Default MAC | Notable fail-safe or least-privilege defaults |
|---|---|---|
| RHEL 9/10, Fedora, CentOS Stream, Rocky, Alma, Oracle Linux | SELinux enforcing (`targeted` policy) | systemd units shipped with sandboxing directives; `crypto-policies`; Secure Boot with lockdown via distribution patch |
| Debian 12/13 | AppArmor enabled by default since Debian 10 | `kernel.unprivileged_userns_clone` (Debian patch, not upstream); unprivileged BPF disabled by default `[VERIFY: Debian 12 default value]` |
| Ubuntu 22.04/24.04 LTS | AppArmor | Lockdown `integrity` when Secure Boot is on (Ubuntu patch `CONFIG_LOCK_DOWN_IN_SECURE_BOOT`); 24.04 restricts unprivileged user namespaces through AppArmor (`kernel.apparmor_restrict_unprivileged_userns`) |
| SLES 15 SP6 / openSUSE Leap | AppArmor; SLES 16 and Tumbleweed switched to SELinux `[VERIFY: SLES 16 default LSM]` | YaST security module; `permissions` package that sets setuid policy levels (easy/secure/paranoid) |
| Arch, Manjaro | None enforced by default | `linux-hardened` kernel package available |
| Gentoo / Hardened Gentoo | Chosen by the user (SELinux profiles available) | Hardened toolchain profile defaults (PIE, SSP, `_FORTIFY_SOURCE`) |
| Alpine | None by default | musl, PIE and SSP by default; very small base (minimal TCB) |
| NixOS | AppArmor optional | Declarative configuration (configuration management by construction); `security.lockKernelModules`, `boot.kernel.sysctl` |
| Android | SELinux enforcing, mandatory since Android 5.0 | seccomp filter on every app process (Android 8.0+) |

On the lab host (Ubuntu 22.04, 6.8.0-149) the kernel built-in LSM order is
`CONFIG_LSM="landlock,lockdown,yama,integrity,apparmor"`, and the effective order (from
`/sys/kernel/security/lsm`) is `lockdown,capability,landlock,yama,apparmor`. The `capability` module
is always first among the ordered LSMs (early LSMs such as `lockdown` with
`CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y` initialize before it), and the reported list shows the LSMs actually initialized
(`integrity` is not listed there on 6.8; IMA and EVM became full LSMs in 6.9 (verified: `DEFINE_LSM(ima)` absent in v6.8, present in v6.9)).

## Verification log

| Claim | Source | Status |
|---|---|---|
| Saltzer and Schroeder list eight design principles (economy of mechanism, fail-safe defaults, complete mediation, open design, separation of privilege, least privilege, least common mechanism, psychological acceptability) | Saltzer, Schroeder, *Proc. IEEE* 63(9), 1975 | Verified (well-established citation) |
| Zero trust tenets and logical components (PE, PA, PEP) | NIST SP 800-207, August 2020 | Verified |
| Yama `ptrace_scope` values 0–3, value 3 cannot be changed once set | `security/yama/yama_lsm.c: yama_dointvec_minmax()`, `Documentation/admin-guide/LSM/Yama.rst` (v7.4-rc6) | Verified in source |
| LSM order reported by `/sys/kernel/security/lsm` on the lab host | Lab host output | Verified on host: `lockdown` is listed before `capability` because the host sets `CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y` (early LSMs initialize before the ordered list) |
| `CONFIG_LOCK_DOWN_IN_SECURE_BOOT` is a distribution patch | Present in Ubuntu 6.8 Kconfig, absent from mainline v7.4-rc6 | Verified by symbol search |
| `kernel.unprivileged_userns_clone` is not upstream | Not found in v7.4-rc6 source; present on lab host | Verified |
| seccomp entry point renamed | 6.8: `__secure_computing()`; v7.4-rc6: `__seccomp_permit_syscall()` | Verified in headers; `[VERIFY: release of rename]` |
| SLES 16 default LSM is SELinux | SUSE announcements | `[VERIFY]` |

## References

Chapter-local list. The full entries are in
[`docs/28-bibliography/fragments/01-security-fundamentals.md`](../28-bibliography/fragments/01-security-fundamentals.md).

- [SALTZER75] Saltzer, J. H., Schroeder, M. D. *The Protection of Information in Computer Systems*. Proc. IEEE 63(9), 1975.
- [TCSEC85] U.S. DoD. *Trusted Computer System Evaluation Criteria*, DoD 5200.28-STD, 1985 (historical).
- [NIST-800-207] NIST. *Zero Trust Architecture*, SP 800-207, 2020.
- [NIST-800-160] NIST. *Engineering Trustworthy Secure Systems*, SP 800-160 Vol. 1 Rev. 1, 2022.
- [NIST-800-53] NIST. *Security and Privacy Controls*, SP 800-53 Rev. 5.
- [CISA-SBD] CISA et al. *Secure by Design* principles, 2023.
- [KDOC-LSM] Kernel documentation, *Linux Security Module Usage*, docs.kernel.org/admin-guide/LSM/.
- [KDOC-SELFPROT] Kernel documentation, *Kernel Self-Protection*, docs.kernel.org/security/self-protection.html.
- [KSPP] Kernel Self Protection Project, *Recommended Settings*, kspp.github.io.
