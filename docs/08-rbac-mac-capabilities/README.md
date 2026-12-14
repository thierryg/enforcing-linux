# 08 — RBAC, MAC, DAC and Capabilities

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked) · **Distributions:** Debian 12/13, Ubuntu 22.04/24.04, RHEL 9/10, Fedora, SLES 15 SP6/16, openSUSE, Arch, Gentoo, Alpine, Void, NixOS, Android, ChromeOS ·
> **Tools:** libcap ≥ 2.44 (`capsh`, `getcap`, `setcap`, `getpcaps`), libcap-ng utils (`pscap`, `filecap`), acl ≥ 2.3 (`getfacl`, `setfacl`), util-linux ≥ 2.37 (`setpriv`, `unshare`), systemd ≥ 249 · **Architectures:** x86_64, ARM64 (architecture-independent subsystem) · **Maturity:** stable (capabilities since 2.2; file capabilities 2.6.24; ambient set 4.3; namespaced file capabilities 4.14; `CAP_PERFMON`/`CAP_BPF` 5.8; `CAP_CHECKPOINT_RESTORE` 5.9) ·
> **Verified:** 2026-12-10 against capabilities(7), credentials(7), acl(5) on the lab host, `include/uapi/linux/capability.h` and `securebits.h` of the 6.8 headers (`CAP_LAST_CAP = 40`), and live unprivileged runs on Linux 6.8.0-149-generic x86_64

## Contents

- [Overview](#overview)
- Sections
  - [08.1 Access-control models: DAC, MAC, RBAC, ABAC, CBAC and their formal background](08.1-access-control-models.md) (Bell–LaPadula, Biba, Clark–Wilson, type enforcement/DTE, Chinese Wall, NIST RBAC, NIST ABAC)
  - [08.2 Core vocabulary: subject, object, role, permission, policy, domain, context, transition, inheritance](08.2-core-vocabulary.md)
  - [08.3 DAC on Linux: credentials, mode bits and the permission algorithm](08.3-dac-unix-credentials.md)
  - [08.4 POSIX access control lists](08.4-posix-acls.md)
  - [08.5 Linux capabilities in depth](08.5-linux-capabilities.md) (five sets, `execve` rules, securebits, file capabilities v1/v2/v3)
  - [08.6 Per-capability risk reference (all 41 capabilities)](08.6-capability-risk-reference.md)
  - [08.7 Capabilities and user namespaces](08.7-capabilities-and-user-namespaces.md)
  - [08.8 MAC and RBAC as implemented by Linux Security Modules](08.8-mac-and-rbac-in-lsms.md)
  - [08.9 Comparison matrix: DAC, ACLs, capabilities, SELinux, AppArmor, TOMOYO, systemd, seccomp](08.9-comparison-matrix.md)
  - [08.10 Least privilege in practice: system, service, process, container, application](08.10-least-privilege-in-practice.md)
- [Mechanism cards](#mechanism-cards)
- [Code](#code)
- [Security analysis](#security-analysis)
- [Distribution notes](#distribution-notes)
- [Verification log](#verification-log)
- [References](#references)

## Overview

Linux layers several access-control mechanisms. Each answers a different question, and each is checked at a different point in the kernel:

| Mechanism | Question it answers | Who sets policy | Kernel location |
|---|---|---|---|
| **DAC** (UIDs/GIDs, mode bits) | Does this *identity* own or belong to the object's class? | object owner | `fs/namei.c: generic_permission()`, `kernel/cred.c` |
| **POSIX ACLs** | Same, with per-user/per-group entries and a mask | object owner | `fs/posix_acl.c: posix_acl_permission()` |
| **Capabilities** | May this thread bypass DAC or perform a privileged operation? | the process (drop), the binary (file caps), the launcher | `kernel/capability.c: ns_capable()`, `security/commoncap.c: cap_capable()` |
| **MAC / RBAC** (SELinux, AppArmor, TOMOYO, Smack) | Does the system-wide policy allow this *domain/label* to access this object? | administrator | LSM hooks, `security/security.c` |
| **Self-imposed restrictions** (Landlock, seccomp, NNP) | What has this process promised never to do? | the process | `security/landlock/`, `kernel/seccomp.c` |
| **systemd sandboxing** | the service manager composing all of the above per unit | administrator / packager | user space (systemd), using namespaces, capabilities, seccomp, cgroups |

```mermaid
flowchart TD
  S[syscall e.g. openat] --> SC{seccomp filter<br/>chapter 13}
  SC -- denied --> E1[EPERM/SIGSYS]
  SC -- allowed --> V[VFS path walk]
  V --> D{DAC + POSIX ACL<br/>generic_permission}
  D -- denied --> C{capability override?<br/>CAP_DAC_OVERRIDE / CAP_DAC_READ_SEARCH<br/>ns_capable → cap_capable + LSM capable hook}
  C -- no --> E2[EACCES]
  D -- allowed --> L
  C -- yes --> L{LSM hooks<br/>security_inode_permission / security_file_open<br/>SELinux, AppArmor, TOMOYO, Landlock, BPF}
  L -- denied --> E3[EACCES + audit]
  L -- allowed --> OK[operation]
```

Key points developed in the sections:

- **DAC is discretionary**: the owner can give away access, and root (UID 0 with a full capability set) bypasses it. **MAC is mandatory**: the policy binds root too. SELinux confines even unconfined-looking root daemons by type, and a MAC denial cannot be overridden by `CAP_DAC_OVERRIDE`.
- **Capabilities split root's power** into 41 units (0–40 on 6.8). Several of them (`CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH`, `CAP_SETUID`, `CAP_SETFCAP`, `CAP_BPF` + `CAP_PERFMON`, …) are root-equivalent through known paths ([08.6](08.6-capability-risk-reference.md)).
- **Capabilities are relative to a user namespace** ([08.7](08.7-capabilities-and-user-namespaces.md)). A full set inside an unprivileged user namespace gives power only over objects that namespace owns, but it exposes a much larger kernel attack surface.
- **RBAC on Linux** is SELinux's user→role→type layer ([08.8](08.8-mac-and-rbac-in-lsms.md)). AppArmor and TOMOYO have domains but no roles.
- **Least privilege** must be applied at five levels: system, service, process, container and application. [08.10](08.10-least-privilege-in-practice.md) gives complete practical policies: a hardened systemd unit, drop order in C, a container run line and Kubernetes `securityContext`, matching SELinux and AppArmor snippets, and sudo/polkit rules.

## Mechanism cards

The 13-row cards (ARCHITECTURE.md §3.3) are in the sections:

- Linux DAC: [08.3.9](08.3-dac-unix-credentials.md#0839-mechanism-card-linux-dac)
- POSIX ACLs: [08.4.11](08.4-posix-acls.md#08411-mechanism-card-posix-acls)
- Linux capabilities: [08.5.11](08.5-linux-capabilities.md#08511-mechanism-card-linux-capabilities)
- seccomp: [chapter 13](../13-seccomp/README.md#mechanism-card)
- SELinux, AppArmor, TOMOYO: chapters [05](../05-selinux/README.md), [06](../06-apparmor/README.md), [07](../07-tomoyo/README.md)

## Code

Capability demonstrations, libcap-free (raw `capget`/`capset`/`prctl`). They run **unprivileged** by entering a user namespace they create themselves:

| Example | Demonstrates | Lab result (6.8, uid 1000) |
|---|---|---|
| [`examples/c/caps-01-drop-capset`](../../examples/c/caps-01-drop-capset/README.md) | permanent drop with `capset`, `PR_CAPBSET_DROP`, `PR_SET_KEEPCAPS`, locked securebits (`0xc3`) | all 41 → only `net_bind_service` in the bounding set; `chroot` after `execve` → `EPERM` |
| [`examples/c/caps-02-ambient`](../../examples/c/caps-02-ambient/README.md) | `PR_CAP_AMBIENT` raise/clear, the inheritable+permitted precondition, ambient across `execve` | scenarios pass; without ambient, `bind(:80)` → `EACCES` after exec |
| [`examples/c/caps-03-bounding-set`](../../examples/c/caps-03-bounding-set/README.md) | enumerate with `PR_CAPBSET_READ` (`EINVAL` past `cap_last_cap`), drop, no regain after exec | `cap_last_cap=40`, 41/41 in the bounding set; unprivileged drop → `EPERM` (needs `CAP_SETPCAP`) |
| [`examples/c/caps-04-file-caps-xattr`](../../examples/c/caps-04-file-caps-xattr/README.md) | parse `security.capability` v2/v3 (`vfs_ns_cap_data`, `rootid`); a v3 xattr written in a userns is inert on the host | host: `CapEff 0`; inside the owning userns: `cap_net_raw` effective |

Exact outputs and build logs: [`status/validation-C.md`](../../status/validation-C.md).

## Security analysis

**What these mechanisms protect.** DAC and ACLs separate users and service accounts. Capabilities limit what a compromised privileged process can do: a daemon holding only `CAP_NET_BIND_SERVICE` cannot load modules or read `/etc/shadow`. MAC confines root and limits the blast radius of a compromised service even when DAC and capabilities are misconfigured. `no_new_privs` and the bounding set prevent privilege gain through `execve`.

**What they do not protect.**

- None of them reduces the kernel attack surface much (that is seccomp's job, [chapter 13](../13-seccomp/README.md)) or protects against kernel memory corruption ([chapter 09](../09-memory-security/README.md)).
- Capabilities are coarse: `CAP_SYS_ADMIN` covers well over 100 call sites.
- DAC is evaded by any process that owns the files.
- MAC is only as good as its policy: `unconfined_t`, complain-mode AppArmor profiles and `audit2allow`-generated rules enforce little.

**Theoretical vs actual.** A unit with `CapabilityBoundingSet=` but `User=root` and no `NoNewPrivileges=` still owns every root-owned file through DAC. A container started with `--cap-drop ALL` but `--privileged` regains everything. Verify the effective state with `/proc/<pid>/status`, `getpcaps`, `systemd-analyze security` and `ps -eZ`.

## Distribution notes

| Distribution | MAC default | libcap tools package | ACL tools | Notes |
|---|---|---|---|---|
| Debian 12/13 | AppArmor (enabled since 10) | `libcap2-bin` | `acl` | `ping` uses file caps / `net.ipv4.ping_group_range` |
| Ubuntu 22.04/24.04 | AppArmor; 24.04 restricts unprivileged userns via AppArmor (`kernel.apparmor_restrict_unprivileged_userns=1`) `[VERIFY: Ubuntu 24.04 default value 1]` | `libcap2-bin` | `acl` | lab host 22.04: restriction sysctl = 0 |
| RHEL 9/10, Fedora, CentOS Stream, Rocky, Alma | SELinux enforcing (targeted, with RBAC roles `staff_r`, `sysadm_r`) | `libcap` | `acl` | `libcap-ng-utils` provides `pscap`, `filecap` |
| SLES 15 SP6 / openSUSE Leap | AppArmor; SLES 16 and Tumbleweed moved to SELinux `[VERIFY]` | `libcap-progs` | `acl` | |
| Arch, Gentoo, Alpine, Void, NixOS | none by default (opt-in AppArmor/SELinux) | `libcap` (Arch, Alpine: `libcap`/`libcap-utils` `[VERIFY]`), Gentoo `sys-libs/libcap` | `acl` | Gentoo hardened/SELinux profiles available |
| Android | SELinux enforcing (mandatory since 5.0) | n/a | n/a | apps have no capabilities; zygote drops them |
| ChromeOS | SELinux (parts) + minijail capability drops | n/a | n/a | |

Package names flagged in the sections are marked `[VERIFY]` where they could not be confirmed against a live package index.

## Verification log

| Claim | Source / method | Result |
|---|---|---|
| 41 capabilities, `CAP_LAST_CAP = 40` (`CAP_CHECKPOINT_RESTORE`) | 6.8 `include/uapi/linux/capability.h`, `/proc/sys/kernel/cap_last_cap` | confirmed |
| securebits values (`SECURE_NOROOT` 0 … `SECURE_NO_CAP_AMBIENT_RAISE_LOCKED` 7) | 6.8 `include/uapi/linux/securebits.h` | confirmed |
| `VFS_CAP_REVISION_{1,2,3}` = `0x01000000`/`0x02000000`/`0x03000000`, `struct vfs_ns_cap_data` with `rootid` | 6.8 `capability.h` | confirmed |
| `execve` transformation rules | capabilities(7) on the lab host | transcribed in 08.5.3 |
| unprivileged userns gives a full namespaced set; namespaced v3 file caps inert on host | `examples/c/caps-01..04` on 6.8 | confirmed |
| unprivileged `PR_CAPBSET_DROP` → `EPERM` | `caps-03` | confirmed |
| Open items | `[VERIFY]` markers in 08.4–08.10: introduction versions (2.6.26, 3.2, 5.10), libcap 2.44 `capsh` syntax, libcap-ng attribute names, AppArmor stacking version, BPF LSM `capable` hook, Landlock audit 6.15, SafeSetID GID support, systemd `RestrictFileSystems=` version, Docker `ip_unprivileged_port_start`, Ubuntu 24.04 userns default, 7.x (no new `CAP_*` known) | open |

## References

- capabilities(7), credentials(7), user_namespaces(7), acl(5), setfacl(1), getfacl(1), capsh(1), setpriv(1), prctl(2), capget(2), execve(2): man-pages 6.x, <https://man7.org/linux/man-pages/man7/capabilities.7.html>.
- Kernel source: `kernel/capability.c`, `security/commoncap.c`, `include/uapi/linux/capability.h`, `include/uapi/linux/securebits.h`, `fs/posix_acl.c`, `fs/namei.c`, <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/security/commoncap.c>.
- Kernel documentation: *Credentials in Linux* (<https://docs.kernel.org/security/credentials.html>); *LSM* (<https://docs.kernel.org/admin-guide/LSM/index.html>).
- D. E. Bell, L. J. LaPadula, *Secure Computer Systems: Mathematical Foundations* (MITRE MTR-2547, 1973) and *Unified Exposition and Multics Interpretation* (ESD-TR-75-306, 1976).
- K. J. Biba, *Integrity Considerations for Secure Computer Systems*, MITRE MTR-3153, 1977.
- D. D. Clark, D. R. Wilson, *A Comparison of Commercial and Military Computer Security Policies*, IEEE S&P 1987.
- W. E. Boebert, R. Y. Kain, *A Practical Alternative to Hierarchical Integrity Policies*, 8th National Computer Security Conference, 1985.
- D. Ferraiolo, R. Kuhn, *Role-Based Access Controls*, 15th NCSC, 1992; ANSI INCITS 359-2004 (RBAC); NIST RBAC project <https://csrc.nist.gov/projects/role-based-access-control>.
- V. C. Hu et al., *Guide to Attribute Based Access Control (ABAC) Definition and Considerations*, NIST SP 800-162, 2014, <https://csrc.nist.gov/pubs/sp/800/162/upd2/final>.
- M. Kerrisk, *The Linux Programming Interface*, No Starch Press, 2010, ch. 38–39 (capabilities).
- LWN: *Inheriting capabilities* (ambient capabilities, 2015) <https://lwn.net/Articles/632520/>; *CAP_PERFMON* and *CAP_BPF* (2020) `[VERIFY: article URLs]`.
- Full entries: [`docs/28-bibliography/fragments/08-09-13.md`](../28-bibliography/fragments/08-09-13.md).
