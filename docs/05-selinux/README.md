# 05 — SELinux

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (source references checked against 7.3.8; notes for 7.x marked) · **Distributions:** RHEL 9/10, Fedora, CentOS Stream, Rocky, Alma, Oracle, Amazon Linux 2023, openSUSE Tumbleweed, SLES/Leap 16, Debian 13, Ubuntu 24.04 (optional), Gentoo, Android ·
> **Tools:** libselinux/libsepol/policycoreutils/checkpolicy/secilc ≥ 3.8 (lab), setools ≥ 4.5, refpolicy 2.20250213 (Debian 13) · **Architectures:** x86_64, ARM64 · **Maturity:** production (mainline since 2.6.0) ·
> **Verified:** 2026-12-10 against the kernel 7.3.8 source tree (`security/selinux/`), docs.kernel.org, the SELinuxProject wiki, Red Hat/Fedora/SUSE/AWS documentation, and lab builds in a Debian 13 container

## Contents

| § | Section | Topics |
|---|---|---|
| — | [Overview](#overview) · [Mechanism card](#mechanism-card) · [Security analysis](#security-analysis) · [Distribution notes](#distribution-notes) · [Verification log](#verification-log) · [References](#references) | |
| 05.1 | [Architecture](05.1-architecture.md) | Flask, AVC, security server, sidtab, policydb, hooks, blobs, selinuxfs, boot, policy capabilities, Kconfig, removed features |
| 05.2 | [Security model](05.2-security-model.md) | contexts, TE, classes, attributes, rule types, RBAC, users, constraints/UBAC, MLS, MCS/sVirt/containers, policy types, unconfined, typebounds |
| 05.3 | [Transitions and labeling](05.3-transitions-and-labeling.md) | domain/type/named/role/range transitions, file contexts, restorecon, semanage fcontext, port/node/packet labels |
| 05.4 | [Booleans](05.4-booleans.md) | conditional policy, tunables, hardening and weakening booleans |
| 05.5 | [Modules and compilation](05.5-modules-and-compilation.md) | refpolicy .te/.if/.fc, interfaces, portability, CIL, pipeline, store/priorities, semodule, policy versions, neverallow/expand-check, optimization, generators |
| 05.6 | [Modes and debugging](05.6-modes-and-debugging.md) | enforcing/permissive/disabled, per-domain permissive, audit records, dontaudit, sesearch/seinfo, audit2why/sealert, checklist, AVC tuning |
| 05.7 | [AVC denial walkthrough](05.7-avc-denial-walkthrough.md) | field-by-field decoding, triage flow, three cases with real tool output |
| 05.8 | [Command reference](05.8-commands-reference.md) | semanage, setsebool, restorecon, semodule, sesearch, seinfo, audit tools, runcon |
| 05.9 | [audit2allow dangers](05.9-audit2allow-dangers.md) | seven failure modes, lab evidence, safe workflow, guardrails |
| 05.10 | [Practical policies](05.10-practical-policies.md) | SSH, web, database, DNS, container, custom app, custom daemon |
| 05.11 | [Distributions](05.11-distributions.md) | matrix, install commands, enabling on Debian/Ubuntu |
| code | [`examples/selinux/`](../../examples/selinux/README.md) | 7 policy examples + validation summary |

## Overview

SELinux is the Flask-architecture MAC implementation from the NSA. It was merged in Linux 2.6.0 (2003) as one of the first LSMs. Its decision model is **Type Enforcement**: every process runs in a *domain*, every object has a *type*, and access is denied unless the policy contains an `allow` rule for `(domain, type, class, permission)`. Role-Based Access Control and MLS/MCS constraints are layered on top. Labels are stored with objects (xattrs `security.selinux`, `portcon`, `genfscon`...), so decisions do not depend on path names. This is the key difference from AppArmor and TOMOYO (see [06](../06-apparmor/README.md), [07](../07-tomoyo/README.md), and [04 comparison](../04-lsm/README.md)).

In mainline 7.3 SELinux is registered with `LSM_FLAG_LEGACY_MAJOR | LSM_FLAG_EXCLUSIVE`. It stacks with capability, Landlock, Lockdown, Yama, LoadPin, SafeSetID, TOMOYO, IPE, BPF LSM, IMA and EVM, but **not** with AppArmor or Smack. It is the default MAC on the Red Hat family, Amazon Linux, Android and, since 2025, SUSE (Tumbleweed, SLES 16, Leap 16).

What this chapter adds beyond the upstream documentation: source-level call flows ([05.1](05.1-architecture.md)), a portability guide for writing one module for both Fedora and Debian policy families ([05.5 §4](05.5-modules-and-compilation.md#4-writing-portable-modules-across-fedora-and-debian-policies)), and an audit2allow risk analysis backed by real tool output ([05.7](05.7-avc-denial-walkthrough.md), [05.9](05.9-audit2allow-dangers.md)).

## Mechanism card

| Row | SELinux |
|---|---|
| **Security objective** | Confine every process to the least privilege its function needs (TE), isolate instances from each other (MCS), and optionally enforce information-flow confidentiality (MLS). The limits hold even for uid 0 and even after full compromise of a confined process. |
| **Threat model** | An attacker who achieves code execution in a network-facing or untrusted-input-processing service, a malicious or compromised container, a user attempting privilege escalation, or a misconfigured daemon. The kernel and the policy (plus whoever can load it) are trusted. |
| **Attacks mitigated** | Post-exploitation file access (shadow, keys, other services' data); lateral movement between services and between containers (MCS); abuse of setuid/capabilities in confined domains; environment injection across transitions (`AT_SECURE`); W^X violations (`execmem`/`execmod`/`execstack`); unauthorized module/policy loading (`secure_mode_*`); container-to-host escapes that rely on file or device access. |
| **Attacks NOT mitigated** | Kernel exploits (SELinux runs in the kernel it protects, and exploits typically overwrite `cred` or `selinux_state`); attacks inside the domain's legitimate permissions (SQL injection reading the DB the app may read); unconfined domains (`unconfined_t`, `spc_t`); side channels; DoS by resource exhaustion (use cgroups); attacks by anyone who can load policy or `setenforce`. |
| **Kernel implementation** | `security/selinux/` (`hooks.c`, `avc.c`, `ss/services.c`, `ss/policydb.c`, `selinuxfs.c`), LSM static-call hooks (6.12+), security blobs, xattr `security.selinux`, netfilter `SECMARK`, NetLabel, labeled IPsec. |
| **User-space integration** | libselinux (label lookups, `selinux_check_access`), libsemanage (store), libsepol, policycoreutils (semanage, semodule, restorecon), setools, audit, systemd (labels, socket activation, `SELinuxContext=`), PAM (`pam_selinux`), sshd, container engines (Podman, CRI-O, containerd, Docker on RHEL), libvirt (sVirt), Kubernetes `seLinuxOptions`, D-Bus, PostgreSQL `sepgsql`. |
| **Configuration** | `/etc/selinux/config` (mode, policy type), `semanage` local customizations, modules (`.te/.fc/.if`, CIL), booleans, kernel `lsm=`/`selinux=`/`enforcing=`, `CONFIG_SECURITY_SELINUX*`. |
| **Deployment** | Distribution policy first. Customize with labels, ports and booleans, then local modules at priority 400. New domains are developed in per-domain permissive mode, validated, enforced, and rolled out through configuration management. |
| **Performance impact** | Low on typical workloads: AVC hit rates above 99%, static-call hooks since 6.12, per-task directory AVD cache in 7.x. Costs appear on policy reload/boolean commits (AVC flush), on SID-heavy container hosts (raise the AVC threshold), and during full relabels. `[VERIFY: no current public benchmark cited]` |
| **Operational complexity** | High. It requires understanding labels, types and interfaces. Mislabeling is the dominant failure cause. Custom domains need policy-writing skills. Tooling (audit2why, sealert, sesearch) is mature. |
| **Compatibility constraints** | Exclusive with AppArmor and Smack (mainline 7.3). Needs xattr-capable filesystems or mount-time contexts. Interface names differ between Fedora and refpolicy. Third-party software in `/opt` runs unconfined unless labeled. Enabling it on AppArmor-based distributions breaks their profiles. |
| **Auditability** | Excellent: AVC/USER_AVC/SELINUX_ERR/MAC_* audit records, `auditallow`, policy introspection (`/sys/fs/selinux/policy`, sesearch, sedta, seinfoflow), IMA measurement of the SELinux state (`selinux_ima_measure_state()`). |
| **Failure modes** | Denial outages after mislabels or software updates; silent failures hidden by `dontaudit`; over-permissive local modules from audit2allow; forgotten `permissive` declarations; global permissive or disabled "temporarily" left in place; returning from disabled without relabel (`unlabeled_t`); policy-load lockout on appliances with `secure_mode_policyload`. |

## Security analysis

**What SELinux protects well.** SELinux turns a service compromise from "attacker has the service's uid, and probably root after a local exploit chain" into "attacker has exactly the domain's rule set". The rule set binds even if the process is root, because capabilities are TE permissions too. MCS is a strong, cheap isolation layer between instances of the same type: containers and VMs (sVirt). It catches the classes of container escape that rely on host file or device access. CVE-2019-5736 (runc `/proc/self/exe` overwrite) is the canonical case: Red Hat stated that enforcing SELinux blocked it on RHEL because `container_t` may not write `container_runtime_exec_t` `[VERIFY: wording of the Red Hat advisory]`.

**Where it does not help.** SELinux is in the kernel's TCB. A kernel memory-corruption exploit can patch `selinux_state`, overwrite a task's `cred` (which includes the security blob pointer) or disable enforcement. Kernel hardening ([03](../03-kernel-hardening/README.md), [09](../09-memory-security/README.md)), Lockdown and `secure_mode_policyload` reduce this, but cannot eliminate it. Within its allowed permissions a domain is not protected: if `httpd_t` may read the application's database credentials, an RCE reads them. Unconfined domains (`unconfined_t` logins, `unconfined_service_t` for unlabeled `/opt` services on Fedora/RHEL, `spc_t` for privileged containers) are outside TE confinement.

**Theoretical vs actual enforcement.** A policy only enforces when (1) SELinux is in the active LSM list (`/sys/kernel/security/lsm`), (2) a policy is loaded, (3) the mode is enforcing, (4) the domain is not permissive (`seinfo --permissive`), (5) the process actually runs in the intended domain (`ps -eZ`), and (6) objects are correctly labeled (`restorecon -Rn` shows no drift). Audit tooling in [chapter 21](../21-audit/README.md) should check all six. Checking only `getenforce` is not enough.

**Interaction with other mechanisms.** seccomp ([13](../13-seccomp/README.md)) reduces the syscall surface that SELinux cannot express. Landlock lets applications sandbox themselves under SELinux. Yama's `ptrace_scope` and the `deny_ptrace` boolean overlap. systemd sandboxing ([16](../16-userspace-hardening/README.md)) complements TE (`NoNewPrivileges=yes` interacts with transitions: [05.2 §13](05.2-security-model.md#13-typebounds)). IMA appraisal ([17](../17-secure-boot/README.md)) protects executables' integrity, which SELinux cannot: a writable `bin_t` file is an SELinux problem only if a domain has `write` on it.

## Distribution notes

Summary (details and install commands in [05.11](05.11-distributions.md)):

- **Enforcing by default:** RHEL 9/10 and rebuilds, Fedora, CentOS Stream, openSUSE Tumbleweed (new installs since 2025-02-11), SLES 16.0 and Leap 16.0, Android.
- **Enabled but permissive:** Amazon Linux 2023.
- **Available, not default:** Debian 12/13 (fully packaged refpolicy), Ubuntu (universe), Gentoo (selinux profiles), Arch (community/AUR).
- **Not available:** Alpine `[VERIFY]`, Void `[VERIFY]`, NixOS (no maintained policy) `[VERIFY]`.
- **Lab host** (Ubuntu 22.04, 6.8.0-149): built in, not initialized (`CONFIG_LSM` selects AppArmor). The policies in this chapter were built in a Debian 13 container.

## Verification log

| Claim | Status | Source / method (2026-12-10) |
|---|---|---|
| SELinux is `LSM_FLAG_LEGACY_MAJOR \| LSM_FLAG_EXCLUSIVE`; AppArmor and Smack are also exclusive, TOMOYO is not | **Confirmed** | 7.3.8 `security/selinux/hooks.c`, `security/apparmor/lsm.c`, `security/smack/smack_lsm.c`, `security/tomoyo/tomoyo.c` |
| Static-call LSM hooks since 6.12 (not 6.9) | **Confirmed** | `lsm/stable-6.12` pull request (2024-09-11); 6.8 host headers still use `security_hook_heads` |
| LSM init split into `security/lsm_init.c` in 6.19 | **Confirmed** | `lsm-pr-20251201` pull; Debian 6.19.6 sources |
| Runtime disable and `checkreqprot` removed in 6.4 | **Confirmed** | SELinux v6.4 pull request; SELinuxProject/selinux-kernel wiki; 7.3 `selinuxfs.c` ignores writes |
| Max policy version 35 (`neveraudit`), 34 = conditional xperms | **Confirmed** (kernel releases of 33–35 `[VERIFY]`) | 7.3.8 `security/selinux/include/security.h` |
| Policy capabilities list | **Confirmed** for 7.3 (first-release versions `[VERIFY]`) | `include/policycap_names.h` |
| Cred blob renamed `cred_security_struct`; per-task avdcache | **Confirmed** in 7.3 (release `[VERIFY]`) | `include/objsec.h`, `hooks.c` |
| `optimize-policy` defaults to true; no `semodule --optimize` | **Confirmed** | `semanage.conf(5)` and `semodule --help`, libsemanage/policycoreutils 3.8.1 |
| Default semodule priority 400 | **Confirmed** | `semodule(8)` 3.8 |
| `expand-check=0` shipped; neverallow enforced only with 1 | **Confirmed in lab** | Debian 13 `semanage.conf`; lab test (validation record) |
| Tumbleweed SELinux default for new installs from snapshot 20250211 | **Confirmed** | news.opensuse.org 2025-02-13 |
| SLES 16.0 enforcing by default, SAP permissive | **Confirmed** | suse.com "What is new in SLES 16.0"; SLES 16 SELinux-for-SAP guide |
| AppArmor removed from SLE 16 | Secondary source only `[VERIFY]` | Leap 16.0 release notes |
| AL2023 permissive by default | **Confirmed** | docs.aws.amazon.com AL2023 user guide |
| Debian 13 lacks `setroubleshoot`, `udica`, `container-selinux` | **Confirmed** | `apt-cache policy` in lab |
| udica templates live in `container-selinux` (`udica-templates/`) | **Confirmed** | github.com/containers/container-selinux tree |
| Fedora booleans `deny_ptrace`, `domain_can_mmap_files`, `selinuxuser_*` defaults | `[VERIFY]` | not checked against a Fedora policy |
| Kubernetes SELinuxMount feature maturity | `[VERIFY]` | — |

Open `[VERIFY]` items are also marked inline.

## References

- Linux kernel. `Documentation/admin-guide/LSM/SELinux.rst`, `security/selinux/` (7.3.8 tree). https://docs.kernel.org/admin-guide/LSM/SELinux.html
- SELinux Project. *The SELinux Notebook*. https://github.com/SELinuxProject/selinux-notebook
- SELinux Project. Userspace (libselinux, libsepol, libsemanage, policycoreutils, checkpolicy, secilc). https://github.com/SELinuxProject/selinux
- SELinux Project. Reference Policy. https://github.com/SELinuxProject/refpolicy
- SELinux Project. selinux-kernel wiki: *DEPRECATE-runtime-disable*, *DEPRECATE-checkreqprot*. https://github.com/SELinuxProject/selinux-kernel/wiki
- SELinux Project. CIL reference guide. https://github.com/SELinuxProject/selinux/tree/main/secilc/docs
- setools. https://github.com/SELinuxProject/setools
- Spencer, R. et al. *The Flask Security Architecture: System Support for Diverse Security Policies*. USENIX Security 1999.
- Wright, C., Cowan, C., Smalley, S., Morris, J., Kroah-Hartman, G. *Linux Security Modules: General Security Support for the Linux Kernel*. USENIX Security 2002.
- Red Hat. *RHEL 9 — Using SELinux*. https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/
- Fedora Project. *SELinux* (Quick Docs). https://docs.fedoraproject.org/en-US/quick-docs/selinux-getting-started/
- AWS. *Amazon Linux 2023 — Default SELinux status and modes*. https://docs.aws.amazon.com/linux/al2023/ug/default-SELinux-modes-states.html
- openSUSE. *Tumbleweed Adopts SELinux as Default* (2025-02-13). https://news.opensuse.org/2025/02/13/tw-plans-to-adopt-selinux-as-default/
- SUSE. *What is new in SUSE Linux Enterprise Server 16.0*. https://www.suse.com/c/what-is-new-in-suse-linux-enterprise-server-16-0
- containers. container-selinux (incl. udica templates). https://github.com/containers/container-selinux ; udica. https://github.com/containers/udica
- Android. *Security-Enhanced Linux in Android*. https://source.android.com/docs/security/features/selinux
- Debian. *SELinux* wiki. https://wiki.debian.org/SELinux
- Gentoo. *SELinux*. https://wiki.gentoo.org/wiki/SELinux
- Mosnacek, O. *Remove redundant rules when building policydb* (libsepol optimization), 2019. https://lore.kernel.org/selinux/20190529073759.20548-6-omosnace@redhat.com/T/
