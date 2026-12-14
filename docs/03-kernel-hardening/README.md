# 03 — Kernel Hardening: Security Configuration, Projects and Patchsets

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked; mainline checked at 7.4-rc6; lab host 6.8.0-149) · **Distributions:** Debian 12/13, Ubuntu 22.04/24.04, RHEL 9/10 and rebuilds, Fedora, SLES 15/16, openSUSE, Arch (+ linux-hardened), Gentoo (+ Hardened), Alpine, NixOS, Android ·
> **Tools:** `scripts/kconfig/merge_config.sh`, Clang/LLVM ≥ 17 or GCC ≥ 8.1 (feature-dependent), [`check-kconfig.sh`](../../scripts/kernel/check-kconfig.sh) 1.0.0 · **Architectures:** x86_64, ARM64 · **Maturity:** upstream options are stable unless marked; projects range from upstream (KSPP) to historical (PaX public patches, Openwall -ow, Exec Shield) ·
> **Verified:** 2026-12-10 against the Kconfig files and sources of v6.12, v6.18, v7.4-rc6 (github.com/torvalds/linux), Ubuntu 6.8.0-149 headers, kspp.github.io, and the project sources cited in each section

This chapter covers SPEC §4.3 (kernel security configuration: every listed `CONFIG_*` option, production vs. debug classification, dependencies, and complete hardened configurations for x86_64 and ARM64) and SPEC §6 (advanced hardening projects and patchsets: KSPP, PaX, grsecurity, linux-hardened, Hardened Gentoo, LKRG, the Dapper patchset, Openwall, Exec Shield and others, with their upstream status).

## Contents

**Part I: kernel security configuration (SPEC §4.3)**

| § | File | Content |
|---|---|---|
| 03.1 | [Kconfig method, classification and dependencies](03.1-kconfig-method-and-dependencies.md) | Where configs live, Kconfig semantics, the 8-point template, production/debug table of all SPEC options, dependency map, renamed/removed symbols, distribution defaults measured on five configs |
| 03.2 | [LSM framework, MAC modules and lockdown](03.2-lsm-and-lockdown-options.md) | `SECURITY`, `SECURITYFS`, `CONFIG_LSM`, SELinux, AppArmor, TOMOYO, Smack, Yama, lockdown + `LOCK_DOWN_KERNEL_FORCE_*`, SafeSetID, Landlock, `BPF_LSM` (the SPEC's `SECURITY_BPF_LSM` does not exist) |
| 03.3 | [Module signing](03.3-module-signing-options.md) | `MODULE_SIG`, `MODULE_SIG_FORCE`, companions, load-path call flow |
| 03.4 | [Memory permissions, KASLR, stack and page-table isolation](03.4-memory-permissions-kaslr-isolation.md) | `STRICT_KERNEL_RWX`, `STRICT_MODULE_RWX`, `RANDOMIZE_BASE`, `VMAP_STACK`, (`MITIGATION_`)`PAGE_TABLE_ISOLATION`, `UNMAP_KERNEL_AT_EL0`, `RANDOMIZE_KSTACK_OFFSET` |
| 03.5 | [Heap, slab, usercopy and initialization](03.5-heap-usercopy-and-initialization.md) | `FORTIFY_SOURCE`, `HARDENED_USERCOPY`, `SLAB_FREELIST_*`, `INIT_ON_*`, `SLAB_BUCKETS`, kmalloc cache partitioning, `LIST_HARDENED`, `BUG_ON_DATA_CORRUPTION` |
| 03.6 | [Control-flow integrity and stack protection](03.6-control-flow-and-stack-protection.md) | `STACKPROTECTOR_STRONG`, `CFI_CLANG`/`CFI`, `SHADOW_CALL_STACK`, `ZERO_CALL_USED_REGS`, `RANDSTRUCT`, `INIT_STACK_ALL_ZERO`, `KSTACK_ERASE`, IBT, PAC, BTI |
| 03.7 | [Sanitizers and debugging options](03.7-sanitizers-and-debug-options.md) | `KASAN`, `KMSAN`, `KFENCE`, `UBSAN`, `KCSAN`, `DEBUG_CREDENTIALS` (removed 6.7), `DEBUG_LIST`, `DEBUG_SG`, `DEBUG_WW_MUTEX_SLOWPATH`, `WERROR` |
| 03.8 | [Attack-surface reduction, boot parameters, sysctls](03.8-attack-surface-reduction-options.md) | `SECURITY_DMESG_RESTRICT`, `STATIC_USERMODEHELPER`, interface removal, BPF and IOMMU options, KSPP boot parameters and sysctls with lab-host values |
| 03.9 | [Complete hardened configurations](03.9-hardened-configurations.md) | Design of [`configs/kernel/`](../../configs/kernel/README.md), x86_64 and ARM64 walk-through, merge validation on 6.12/6.18/7.4-rc6, lab-host gap analysis, profiles |

**Part II: hardening projects and patchsets (SPEC §6)**

| § | File | Content |
|---|---|---|
| 03.10 | [Overview](03.10-hardening-projects-overview.md) | Timeline, status table (verified 2026-12-10), how to read the 15-point cards |
| 03.11 | [KSPP](03.11-kspp.md) | Kernel Self-Protection Project |
| 03.12 | [PaX](03.12-pax.md) | Every PaX technology (PAGEEXEC, SEGMEXEC, MPROTECT, RANDMMAP/ASLR, KERNEXEC, UDEREF, RANDKSTACK, RAP, REFCOUNT, USERCOPY, STACKLEAK, …) and its upstream equivalent, if any |
| 03.13 | [grsecurity](03.13-grsecurity.md) | History, commercial model, RBAC, comparison with upstream hardening |
| 03.14 | [linux-hardened](03.14-linux-hardened.md) | The Arch-maintained minimal hardening patchset |
| 03.15 | [Hardened Gentoo](03.15-hardened-gentoo.md) | Hardened profiles and toolchain, `hardened-sources` history |
| 03.16 | [LKRG](03.16-lkrg.md) | Linux Kernel Runtime Guard (Openwall), a loadable module, not an LSM |
| 03.17 | [Other projects](03.17-other-projects.md) | LKPP (no authoritative source found), Dapper Secure Kernel Patchset `[HISTORICAL]`, Openwall -ow `[HISTORICAL]`, Exec Shield `[HISTORICAL]`, RSBAC, HardenedLinux, CLIP OS, Android/GKI, GrapheneOS, vendor kernels, Qubes OS, Hornet |

**Related files**

- Configuration fragments: [`configs/kernel/`](../../configs/kernel/README.md) (`hardened-x86_64.config`, `hardened-arm64.config`, `lsm-apparmor.config`, `compat-6.12.config`, `debug-sanitizers.config`, `debug-kcsan.config`, `debug-kmsan.config`)
- Checker: [`scripts/kernel/check-kconfig.sh`](../../scripts/kernel/check-kconfig.sh) (read-only; text/JSON; exit codes 0/1/2/3)
- Validation record: [`status/validation-A.md`](../../status/validation-A.md)

## Overview

Kernel hardening at build time does three things:

1. **It removes attack surface** that the workload does not need (32-bit syscall ABIs, `/dev/mem`, `/proc/kcore`, debugfs, kexec, TTY line-discipline autoloading). See 03.8.
2. **It adds self-protection**, so that a memory-safety bug in the kernel is harder to turn into code execution or privilege escalation: W^X for kernel and modules, KASLR, freelist hardening, usercopy checks, stack canaries, kCFI, SCS/PAC, auto-initialization, structure randomization. See 03.4–03.6.
3. **It builds and orders the access-control layers** that confine user space and root: LSMs, lockdown, module signing. See 03.2–03.3.

A configuration option is necessary but not sufficient. Several protections are only defaults that boot parameters can override (03.8), several depend on the compiler (03.6), and LSMs that are built but not listed in `CONFIG_LSM` do nothing (03.2). The checker [`check-kconfig.sh`](../../scripts/kernel/check-kconfig.sh) and the inventory script [`attack-surface-inventory.sh`](../../scripts/kernel/attack-surface-inventory.sh) (chapter 02) cover the build-time and run-time halves.

```mermaid
flowchart TB
  subgraph Build["Build time (this chapter)"]
    K[Kconfig fragments<br/>configs/kernel] --> TC{Toolchain<br/>GCC / Clang}
    TC --> IMG[kernel image + modules]
  end
  subgraph Boot["Boot time"]
    CMD[command line: lsm=, lockdown=, init_on_*, pti=, mitigations=] --> IMG
    SB[Secure Boot / distro lockdown patch] --> IMG
  end
  subgraph Run["Run time"]
    SYS[sysctls: kptr_restrict, ptrace_scope, unprivileged_bpf_disabled, modules_disabled]
    POL[LSM policies: SELinux, AppArmor, Landlock rulesets]
  end
  IMG --> SYS & POL
  CHK[check-kconfig.sh] -.audits.-> K
  INV[attack-surface-inventory.sh] -.audits.-> SYS
```

Upstream versus external patches: everything in Part I is mainline Linux. Part II explains where many of these features came from (most notably PaX and grsecurity) and which external projects still exist. Historical patches are never presented as current features. Each project card states its current upstream status.

## Security analysis

**What build-time hardening protects against.** Exploitation of kernel memory-safety bugs, through probabilistic defenses (KASLR, freelist and stack-offset randomization, randstruct) and deterministic ones (W^X, usercopy bounds, FORTIFY, kCFI type checks, canaries, auto-init). Root modifying the running kernel (lockdown, module signing, no `/dev/mem`, no kexec). Use of rarely needed but historically vulnerable interfaces (compat ABIs, line disciplines, TIOCSTI, binfmt_misc).

**What it does not protect against.**

- Logic bugs and authorization flaws in the kernel (for example missing capability checks): no memory-safety mitigation helps.
- Data-only attacks that stay within valid types, such as overwriting `cred` fields with a write primitive. kCFI and W^X do not stop them. Randstruct and `HARDENED_USERCOPY` only raise the cost.
- Attackers with arbitrary read: they defeat KASLR, randstruct seeds (where the build is public) and SCS (whose location is in memory).
- Hardware attacks beyond the configured mitigations (new speculative-execution variants, Rowhammer, DMA without an IOMMU).
- User-space compromise without kernel bugs. That is the job of LSM policy, seccomp, namespaces and systemd sandboxing (chapters 04–08, 13, 16, 19).
- Anything a probe or LSM is not configured for: built-but-inactive features give a false sense of security.

**Theoretical versus actual enforcement.** `MODULE_SIG` without enforcement only taints. `CONFIG_LSM` decides which LSMs are active. `init_on_alloc=0` on the command line silently undoes `INIT_ON_ALLOC_DEFAULT_ON`. KASLR with readable kernel pointers is close to cosmetic. The checks in 03.8 (weakening boot parameters) and the inventory script exist to close that gap.

## Distribution notes

- **Debian / Ubuntu:** AppArmor default, lockdown raised automatically by a distribution patch under Secure Boot (`CONFIG_LOCK_DOWN_IN_SECURE_BOOT` in Ubuntu 6.8 `[OUT-OF-TREE]`). The Ubuntu 6.8 config enables `INIT_STACK_ALL_ZERO` and `ZERO_CALL_USED_REGS`. Measured gaps are in 03.9.
- **RHEL family / Fedora:** SELinux default, a similar Secure Boot lockdown patch `[VERIFY: symbol name]`. Fedora rawhide enables `X86_KERNEL_IBT`, `BUG_ON_DATA_CORRUPTION`, `SLAB_MERGE_DEFAULT=n`. RHEL configs were not sampled `[VERIFY]`.
- **SUSE:** AppArmor up to SLES 15 / Leap 15; SLES 16 and Tumbleweed moved to SELinux `[VERIFY: per release]`.
- **Arch:** `linux` (mainline-like) and `linux-hardened` (03.14). linux-hardened scored highest in our sample (81 %).
- **Gentoo:** kernel built locally, so the fragments in this chapter apply directly; Hardened Gentoo profiles are covered in 03.15.
- **Alpine, Void, NixOS:** distribution kernels with their own configs. NixOS exposes options declaratively (`boot.kernelPatches`, `structuredExtraConfig`).
- **Android:** GKI kernels with kCFI and SCS on arm64, SELinux mandatory (03.17).

Per-distribution details for all families are consolidated in [25 — Distribution matrix](../25-distribution-matrix/README.md).

## Verification log

The per-section logs list each claim. Chapter-level summary:

| Item | Method | Status |
|---|---|---|
| Every `CONFIG_*` symbol cited exists | grep of all `Kconfig*` files in Ubuntu 6.8, v6.12, v6.18, v7.4-rc6 | done |
| Rename/removal versions | Kconfig fetched per tag v6.5…v7.3 | done |
| Function and file names | grep in the v7.4-rc6 sparse checkout | done |
| Hardened fragments | merge_config.sh + olddefconfig on 3 trees × 2 arches × 2 toolchains | done; no kernel compiled or booted |
| Distribution defaults | 5 configs fetched or read 2026-12-10 | done |
| `CONFIG_DEBUG_CREDENTIALS` removal | v6.6 present, v6.7 absent | done: **6.7, not 6.8** |
| LKPP existence | web search (03.17) | no authoritative source found |
| Open items | `[VERIFY]` markers in the sections (introduction versions of older options, performance figures, some distribution specifics) | open |

## References

Primary sources for the chapter (the per-section reference lists are more detailed; the bibliography fragments are [`docs/28-bibliography/fragments/03-kernel-hardening.md`](../28-bibliography/fragments/03-kernel-hardening.md) and [`03-kernel-hardening-projects.md`](../28-bibliography/fragments/03-kernel-hardening-projects.md)):

- Linux kernel documentation, *Kernel Self-Protection* — https://docs.kernel.org/security/self-protection.html
- Linux kernel documentation, *Kconfig Language* — https://docs.kernel.org/kbuild/kconfig-language.html
- Linux kernel source tree — https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git
- KSPP, *Recommended Settings* — https://kspp.github.io/Recommended_Settings
- kernel-hardening-checker — https://github.com/a13xp0p0v/kernel-hardening-checker
