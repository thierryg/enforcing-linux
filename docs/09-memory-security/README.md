# 09 — Memory Safety and Exploit Mitigation

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked) · **Distributions:** Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10 and rebuilds, Fedora, SLES 15 SP6/16, openSUSE, Arch, Gentoo, Alpine, NixOS, Android, ChromeOS ·
> **Tools:** coreutils, util-linux, binutils `readelf` ≥ 2.38, GCC ≥ 11 / Clang ≥ 14 (CET, `-fstack-clash-protection`), `checksec` ≥ 2.4 (optional), `spectre-meltdown-checker` ≥ 0.44 (optional), `scripts/kernel/mitigations-report.sh` (this repository) · **Architectures:** x86_64, ARM64 · **Maturity:** mainstream (ASLR, NX, SMEP/SMAP, PAN, KPTI, slab hardening, usercopy), recent (kCFI 6.1, FineIBT 6.2, user shadow stack 6.6, random kmalloc caches 6.6, slab buckets 6.11, ARM64 GCS 6.13), out-of-tree/unmerged (FGKASLR, SLAB_VIRTUAL) ·
> **Verified:** 2026-12-10 against docs.kernel.org (admin-guide/hw-vuln, x86/shstk, arm64/*, security/self-protection), kernel 6.8 UAPI headers and `/boot/config-6.8.0-149-generic` on the lab host, LKML/lore patch archives.

## Contents

| Section | Topic |
|---|---|
| [Overview](#overview) | Scope and the layered model |
| [09.1 Threat model and exploit primitives](09.1-threat-model-and-exploit-primitives.md) | Memory-corruption classes, exploitation chain, ROP/JOP/COP, data-only attacks |
| [09.2 User-space mitigations](09.2-userspace-mitigations.md) | ASLR, PIE, NX, W^X, MDWE, canaries, RELRO, FORTIFY, CET shadow stack/IBT, PKU, PAC, BTI, MTE, GCS |
| [09.3 Kernel layout randomization and info-leak control](09.3-kernel-layout-randomization.md) | KASLR, `RANDOMIZE_MEMORY`, FGKASLR status, `kptr_restrict`, `dmesg_restrict`, `%pK` |
| [09.4 Privilege-boundary enforcement](09.4-privilege-boundary-enforcement.md) | SMEP, SMAP, UMIP, CR pinning, PAN, PXN, UAO, E0PD, `STRICT_KERNEL_RWX` |
| [09.5 Control-flow integrity](09.5-control-flow-integrity.md) | Stack protector, SCS, CET IBT, kCFI, FineIBT, kernel PAC/BTI, ROP/JOP |
| [09.6 Heap and slab hardening](09.6-heap-and-slab-hardening.md) | SLUB internals, freelist hardening, random kmalloc caches, slab buckets, SLAB_VIRTUAL, `init_on_alloc/free`, KFENCE |
| [09.7 Hardened usercopy and FORTIFY_SOURCE](09.7-hardened-usercopy-and-fortify.md) | `mm/usercopy.c`, usercopy whitelisting, kernel fortify |
| [09.8 Kernel stack protections](09.8-kernel-stack-protections.md) | `VMAP_STACK`, `RANDOMIZE_KSTACK_OFFSET`, STACKLEAK/KSTACK_ERASE, stack init, `ZERO_CALL_USED_REGS` |
| [09.9 Page-table isolation](09.9-page-table-isolation.md) | KPTI on x86_64, `UNMAP_KERNEL_AT_EL0` on ARM64, PCID, E0PD |
| [09.10 Speculative-execution vulnerabilities](09.10-speculative-execution.md) | Every `/sys/devices/system/cpu/vulnerabilities` entry, `mitigations=`, attack-vector controls |
| [09.11 x86_64 vs ARM64](09.11-x86-vs-arm64.md) | Side-by-side feature matrix |
| [09.12 Inspection, audit and per-distribution notes](09.12-inspection-and-audit.md) | Commands, `mitigations-report.sh`, packages, distribution defaults |
| [Security analysis](#security-analysis) | What this layer protects and does not protect |
| [Distribution notes](#distribution-notes) | Summary (details in 09.12) |
| [Verification log](#verification-log) | Claims checked, open `[VERIFY]` items |
| [References](#references) | Sources |

## Overview

Linux kernel exploitation, and most user-space exploitation, still starts with a memory-safety bug:
an out-of-bounds write, a use-after-free, a type confusion, an uninitialized read or a race that
produces one of these. The mitigations in this chapter do not fix those bugs. They raise the cost
of turning a bug into a reliable primitive (arbitrary read, arbitrary write, control-flow hijack)
and then into privilege escalation. The SPEC §7 list maps to four families:

1. **Secrecy of layout**: ASLR, KASLR, `RANDOMIZE_MEMORY`, `RANDOMIZE_KSTACK_OFFSET`, freelist
   randomization, plus the info-leak controls that keep that secret (`kptr_restrict`,
   `dmesg_restrict`, `%pK`, `%p` hashing).
2. **Separation of privilege domains in hardware**: NX/XN, SMEP/PXN, SMAP/PAN, UMIP, KPTI/E0PD,
   `STRICT_KERNEL_RWX`.
3. **Integrity of control flow and metadata**: stack canaries, shadow stacks (CET SHSTK, ARM64 SCS
   and GCS), forward-edge CFI (kCFI, FineIBT, IBT, BTI), return-address signing (PAC), freelist
   pointer obfuscation, list hardening, hardened usercopy, FORTIFY_SOURCE.
4. **Hygiene of memory contents and lifetime**: `init_on_alloc`, `init_on_free`, stack
   auto-initialization, STACKLEAK/KSTACK_ERASE, `ZERO_CALL_USED_REGS`, random kmalloc caches, slab
   buckets, (proposed) SLAB_VIRTUAL, KFENCE as a sampling detector.

Speculative-execution side channels (Spectre, Meltdown and their successors, §09.10) are a
separate class: no architectural bug is involved, yet secrets leak through microarchitectural
state. Their mitigations live in the same code (`arch/x86/kernel/cpu/bugs.c`,
`arch/arm64/kernel/proton-pack.c`) and often interact with the memory mitigations (KPTI is both
a Meltdown fix and a KASLR protection).

```mermaid
flowchart TB
  subgraph BUG["Bug class (09.1)"]
    OOB[OOB read/write] --- UAF[Use-after-free] --- TC[Type confusion] --- UNINIT[Uninitialized memory]
  end
  subgraph PRIM["Primitive construction"]
    LEAK[Info leak / KASLR break] --> AW[Arbitrary R/W]
    AW --> CFH[Control-flow hijack]
    AW --> DOA[Data-only attack: cred, modprobe_path, page tables]
  end
  BUG --> PRIM
  M1["KASLR, kptr_restrict, dmesg_restrict,<br/>RANDOMIZE_KSTACK_OFFSET (09.3, 09.8)"] -.blocks.-> LEAK
  M2["Freelist hardening, random kmalloc caches,<br/>slab buckets, init_on_free, hardened usercopy (09.6, 09.7)"] -.raises cost.-> AW
  M3["SMEP/SMAP, PAN/PXN, NX, STRICT_KERNEL_RWX (09.4)"] -.blocks ret2usr, shellcode.-> CFH
  M4["kCFI, FineIBT, IBT, BTI, SCS, PAC, canaries (09.5)"] -.blocks ROP/JOP.-> CFH
  M5["Nothing in this chapter fully stops data-only attacks:<br/>LSM, lockdown, seccomp, capabilities reduce reach"] -.partial.-> DOA
```

### Quick inspection on any host

```bash
# Kernel's own verdict on CPU side channels (one line per vulnerability)
grep -r . /sys/devices/system/cpu/vulnerabilities/

# CPU features relevant to memory protection (x86_64; ARM64 uses the "Features" line)
grep -m1 -oE '\b(nx|smep|smap|umip|pku|ospke|ibt|user_shstk|pti|ibrs_enhanced|md_clear)\b' /proc/cpuinfo | sort -u

# Build-time hardening of the running kernel
grep -E 'CONFIG_(RANDOMIZE_BASE|STRICT_KERNEL_RWX|HARDENED_USERCOPY|SLAB_FREELIST_(HARDENED|RANDOM)|RANDOM_KMALLOC_CACHES|INIT_ON_(ALLOC|FREE)_DEFAULT_ON|VMAP_STACK|RANDOMIZE_KSTACK_OFFSET|CFI_CLANG|X86_KERNEL_IBT|SHADOW_CALL_STACK)=' \
  "/boot/config-$(uname -r)" 2>/dev/null || zgrep -E 'CONFIG_RANDOMIZE_BASE=' /proc/config.gz

# Run-time knobs
sysctl kernel.randomize_va_space kernel.kptr_restrict kernel.dmesg_restrict 2>/dev/null

# Everything above, as text or JSON (read-only, unprivileged)
scripts/kernel/mitigations-report.sh          # text
scripts/kernel/mitigations-report.sh --json   # JSON
```

### Mechanism cards in this chapter

Each card has the 13 rows required by ARCHITECTURE.md §3.3.

| Card | Section |
|---|---|
| User-space ASLR | [09.2](09.2-userspace-mitigations.md#mechanism-card-user-space-aslr) |
| CET user shadow stack | [09.2](09.2-userspace-mitigations.md#mechanism-card-cet-user-space-shadow-stack) |
| KASLR | [09.3](09.3-kernel-layout-randomization.md#mechanism-card-kaslr) |
| SMEP/SMAP and PXN/PAN | [09.4](09.4-privilege-boundary-enforcement.md#mechanism-card-smep-smap-pxn-pan) |
| Kernel CFI (kCFI / FineIBT / IBT) | [09.5](09.5-control-flow-integrity.md#mechanism-card-kernel-cfi) |
| Slab allocator hardening | [09.6](09.6-heap-and-slab-hardening.md#mechanism-card-slab-hardening) |
| Memory initialization | [09.6](09.6-heap-and-slab-hardening.md#mechanism-card-init_on_alloc--init_on_free) |
| Hardened usercopy | [09.7](09.7-hardened-usercopy-and-fortify.md#mechanism-card-hardened-usercopy) |
| Kernel stack hardening | [09.8](09.8-kernel-stack-protections.md#mechanism-card-kernel-stack-hardening) |
| KPTI | [09.9](09.9-page-table-isolation.md#mechanism-card-kpti) |
| Speculative-execution mitigations | [09.10](09.10-speculative-execution.md#mechanism-card-speculative-execution-mitigations) |

### Introduced-in summary

| Mechanism | x86_64 | ARM64 | Notes |
|---|---|---|---|
| NX for user/kernel data | 2.6.8 (NX bit) | always (XN/PXN) | `noexec=` on x86 only |
| User ASLR (`randomize_va_space`) | 2.6.12 (stack/mmap), brk randomization with value 2 | same | `vm.mmap_rnd_bits` 4.5 |
| KASLR (`RANDOMIZE_BASE`) | 3.14, default-on for x86_64 4.12 `[VERIFY: 4.12 default]` | 4.6 | |
| `RANDOMIZE_MEMORY` | 4.8 | n/a (ARM64 randomizes linear map separately) | |
| SMEP / SMAP | 3.0 / 3.7 | PXN always / PAN 4.3 | |
| UMIP | 4.15 | n/a | |
| CR4/CR0 bit pinning | 5.3 | n/a | |
| `STRICT_KERNEL_RWX` (renamed from `DEBUG_RODATA`) | 4.11 rename | 4.11 rename | Mandatory on ARM64 and x86 since 4.11/4.12 `[VERIFY]` |
| KPTI | 4.15 (backported to 4.14.11, 4.9.75, 4.4.110) | 4.16 (`UNMAP_KERNEL_AT_EL0`) `[VERIFY]` | |
| `VMAP_STACK` | 4.9 | 4.14 | |
| `HARDENED_USERCOPY` | 4.8; whitelisting 4.16 | same | |
| `SLAB_FREELIST_RANDOM` | 4.7 (SLAB), 4.8 (SLUB) | same | |
| `SLAB_FREELIST_HARDENED` | 4.14 | same | |
| `GCC_PLUGIN_STACKLEAK` → `KSTACK_ERASE` | 4.20 → renamed 6.17 (Clang support) | 5.2 arm64 `[VERIFY]` | |
| `init_on_alloc` / `init_on_free` | 5.3 | 5.3 | |
| `INIT_STACK_ALL_ZERO` | 5.9 (Clang), GCC 12 support 5.17 `[VERIFY]` | same | |
| `RANDOMIZE_KSTACK_OFFSET` | 5.13 | 5.13 | |
| Shadow Call Stack | n/a | 5.8 | RISC-V 6.9 |
| ARM64 PAC user / kernel | n/a | 5.0 / 5.7 | |
| ARM64 BTI user / kernel | n/a | 5.8 / 5.10 `[VERIFY]` | |
| ARM64 MTE user / KASAN HW tags | n/a | 5.10 / 5.11 | |
| Clang CFI (jump tables) → kCFI | 6.1 (kCFI) | 5.13 → 6.1 | |
| Kernel IBT | 5.18 | n/a | |
| FineIBT | 6.2 | n/a | |
| User shadow stack | 6.6 (CET SHSTK) | 6.13 (GCS) `[VERIFY]` | |
| `RANDOM_KMALLOC_CACHES` | 6.6 | 6.6 | |
| `LIST_HARDENED` | 6.6 | 6.6 | |
| `SLAB_BUCKETS` | 6.11 | 6.11 | |
| FGKASLR | not merged `[OUT-OF-TREE]` | — | |
| SLAB_VIRTUAL | not merged (RFC 2023) `[OUT-OF-TREE]` | — | |

### Deployment profiles

Which optional (non-default or costly) settings to adopt, by host role. "Default" means keep the
distribution default; all profiles assume current microcode and no weakening boot parameters.

| Setting | Workstation | General server | Multi-tenant VM host | Internet-facing / high-security server | Embedded / IoT |
|---|---|---|---|---|---|
| `init_on_free=1` | optional | optional | yes | yes | if CPU budget allows |
| `slab_nomerge` | optional | yes | yes | yes | optional (memory) |
| `page_alloc.shuffle=1` | default | yes | yes | yes | optional |
| `randomize_kstack_offset=on` | yes | yes | yes | yes | yes |
| `kernel.kptr_restrict` | 1 | 1 | 2 | 2 | 2 |
| `kernel.perf_event_paranoid` | 2 | ≥2 (3 on Debian/Ubuntu) | ≥3 | ≥3 | ≥3 |
| `kernel.unprivileged_bpf_disabled` | 2 | 2 | 1 | 1 | 1 |
| `nosmt` / `mitigations=auto,nosmt` | no | per CPU | yes on MDS/L1TF/TAA-affected CPUs (or core scheduling) | per CPU | per CPU |
| `pti=on` on Meltdown-unaffected CPUs (KASLR protection) | no | no | optional | optional | no |
| Clang build with kCFI / SCS | n/a (distro kernel) | n/a | consider custom build | consider custom build | yes when building from source (Yocto/Buildroot) |
| `oops_limit`, `panic_on_oops=1` | no | optional | yes | yes | yes |

## Security analysis

**Protects against.** These mechanisms turn many kernel and user-space memory-corruption bugs from
reliable privilege escalation into crashes, or force the attacker to find more bugs (an info leak
plus a write primitive plus a CFI bypass). The hardware boundary features (SMEP/SMAP/PAN/PXN/NX)
removed the classic "ret2usr" and "kernel executes user shellcode" techniques almost completely.
KPTI and the speculative mitigations close specific, well-understood side channels.

**Does not protect against.**

- *Data-only attacks.* Overwriting `struct cred`, `modprobe_path`, `core_pattern`, a page-table
  entry (Dirty Pagetable), or a file's page-cache page (Dirty Pipe class) needs no control-flow
  hijack. CFI, SMEP and shadow stacks do nothing here. Defenses are LSM policy, lockdown,
  `STATIC_USERMODEHELPER`, `CONFIG_MODPROBE_PATH` choices, and reducing the reachable attack
  surface (see [13 seccomp](../13-seccomp/README.md), [08 capabilities](../08-rbac-mac-capabilities/README.md)).
- *Logic bugs* (missing permission checks, wrong capability checks).
- *Info leaks through side channels not yet known*, and the residual KASLR breaks via
  prefetch/TLB timing (EntryBleed, CVE-2022-4543) on hardware where KPTI is off.
- *Attacks from hardware with DMA* (needs IOMMU, see [03 kernel hardening](../03-kernel-hardening/README.md)).
- *Probabilistic defenses against a local attacker with unlimited retries*: randomization entropy
  (KASLR on x86_64 has 9 bits of text entropy at 2 MiB alignment within a 1 GiB window) is small.

The rule of thumb: treat randomization as speed bumps, hardware boundaries and CFI as walls with
known gaps, and attack-surface reduction (seccomp, LSM, user namespaces restrictions, module
loading policy) as the primary control.

## Distribution notes

Summary only; [09.12](09.12-inspection-and-audit.md#distribution-notes) has the per-distribution
detail and commands.

- **Lab host (Ubuntu 22.04.5, 6.8.0-149-generic HWE, verified):** KASLR, `RANDOMIZE_MEMORY`,
  KPTI built in (inactive on this CPU because it is not Meltdown-affected), `HARDENED_USERCOPY`,
  freelist hardening and randomization, `RANDOM_KMALLOC_CACHES`, `init_on_alloc` on by default,
  `init_on_free` off, `INIT_STACK_ALL_ZERO`, `ZERO_CALL_USED_REGS`, user shadow stack support,
  **kernel IBT not enabled** (`# CONFIG_X86_KERNEL_IBT is not set`), no `CFI_CLANG` (GCC build),
  `SLAB_MERGE_DEFAULT=y`. Ubuntu backports newer CPU-bug mitigations (ITS, TSA, VMSCAPE, RFDS, BHI)
  into this kernel.
- Debian, RHEL, Fedora and SUSE kernels are GCC-built and therefore lack kCFI. Android GKI and
  ChromeOS build with Clang and enable `CFI_CLANG` and, on ARM64, `SHADOW_CALL_STACK` `[VERIFY:
  current GKI defconfig]`.
- Hardened variants: Arch `linux-hardened`, Gentoo `hardened` profiles and the KSPP recommended
  settings (see [03](../03-kernel-hardening/README.md)) enable `init_on_free`, `slab_nomerge`,
  `INIT_ON_FREE_DEFAULT_ON`, `LIST_HARDENED`, `BUG_ON_DATA_CORRUPTION`.

## Verification log

| Claim | Source | Result |
|---|---|---|
| Lab host vulnerability files and their values | `/sys/devices/system/cpu/vulnerabilities/*` on 6.8.0-149-generic | 17 files, 5 mitigated, 12 not affected (09.10 has the snapshot) |
| Lab host kconfig values quoted in this chapter | `/boot/config-6.8.0-149-generic` | verified |
| hw-vuln documentation index (18 pages incl. Attack Vector Controls, ITS, VMSCAPE, Old Microcode) | docs.kernel.org/admin-guide/hw-vuln/ (doc build 7.4-rc6) | verified 2026-12-10 |
| `mitigations=` attack-vector syntax (`no_user_kernel`, `no_user_user`, `no_guest_host`, `no_guest_guest`, `no_cross_thread`) | docs.kernel.org attack_vector_controls | verified; introduction version `[VERIFY: 6.17]` |
| VMSCAPE sysfs strings and `vmscape=` options | docs.kernel.org vmscape | verified; version `[VERIFY: 6.17]` |
| ITS sysfs strings and `indirect_target_selection=` options | docs.kernel.org indirect-target-selection | verified; version `[VERIFY: 6.15]` |
| SLAB_VIRTUAL never merged | lore.kernel.org RFC 2023-09-15 (Matteo Rizzo, Jann Horn); no later merge found | `[VERIFY: mainline 7.x]` |
| STACKLEAK renamed KSTACK_ERASE, Clang support | Kees Cook series, hardening pull for 6.17 | verified via LKML; release `[VERIFY: 6.17 final]` |
| FGKASLR never merged | LWN 2020 coverage, absence from mainline Kconfig | `[VERIFY: mainline 7.x]` |

Open items are collected in each section's own verification notes and in
`status/validation-C.md`.

## References

- Linux kernel documentation, *Hardware vulnerabilities*: <https://docs.kernel.org/admin-guide/hw-vuln/index.html>
- Linux kernel documentation, *Kernel Self-Protection*: <https://docs.kernel.org/security/self-protection.html>
- Linux kernel documentation, *Control-flow Enforcement Technology (CET) Shadow Stack*: <https://docs.kernel.org/arch/x86/shstk.html>
- Linux kernel documentation, *Page Table Isolation*: <https://docs.kernel.org/arch/x86/pti.html>
- Linux kernel documentation, *Pointer authentication in AArch64 Linux*: <https://docs.kernel.org/arch/arm64/pointer-authentication.html>
- Linux kernel documentation, *Memory Tagging Extension (MTE) in AArch64 Linux*: <https://docs.kernel.org/arch/arm64/memory-tagging-extension.html>
- Linux kernel documentation, *The kernel's command-line parameters*: <https://docs.kernel.org/admin-guide/kernel-parameters.html>
- Linux kernel documentation, *Documentation for /proc/sys/kernel/*: <https://docs.kernel.org/admin-guide/sysctl/kernel.html>
- KSPP, *Recommended Settings*: <https://kspp.github.io/Recommended_Settings>
- Kernel source: `mm/slub.c`, `mm/usercopy.c`, `mm/kfence/`, `arch/x86/kernel/cpu/bugs.c`, `arch/x86/mm/pti.c`, `arch/x86/kernel/cpu/common.c`, `arch/x86/kernel/shstk.c`, `arch/arm64/kernel/cpufeature.c`, `arch/arm64/kernel/proton-pack.c`, `kernel/stackleak.c` (`kernel/kstack_erase.c` after 6.17) — <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git>

Full bibliography: [`docs/28-bibliography`](../28-bibliography/README.md).
