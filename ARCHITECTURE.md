# Project Architecture, Chapter Hierarchy, Research Plan and Roadmap

*Phase 1 deliverable. Established 2026-12-10.*

This document maps the specification
([`prompts/MASTER_PROMPT_linux_kernel_security.md`](prompts/MASTER_PROMPT_linux_kernel_security.md),
abbreviated **SPEC**) onto the repository. It fixes the conventions that every chapter, example and
script must follow.

---

## 1. Version baselines

Kernel features move quickly, so every statement is anchored to a baseline.

| Baseline | Kernel | Why |
|---|---|---|
| **Primary reference** | **6.12 LTS** and **6.18 LTS** | 6.12 is the kernel of RHEL 10, Debian 13 "trixie" and SLES 16 `[VERIFY: SLES 16 kernel]`. 6.18 is the most recent LTS within the authors' verified knowledge. |
| **Mainline notes** | 7.x (the owner's notes cite docs from 7.4-rc6) | Features newer than 6.18 are marked `[VERIFY: mainline 7.x]` until checked against docs.kernel.org/git.kernel.org. |
| **Enterprise legacy** | 5.14 (RHEL 9), 5.15/6.8 (Ubuntu 22.04/24.04), 6.1 (Debian 12), 6.4 (SLES 15 SP6) `[VERIFY]` | These are still deployed widely. Vendor backports mean that **the version number alone does not prove a feature is present**. Always test it (`/boot/config-*`, `/sys`, `/proc`). |
| **Lab host (tested)** | 6.8.0-149-generic (Ubuntu 22.04.5 HWE, x86_64) | Examples are compiled against these headers. Active LSMs: `lockdown,capability,landlock,yama,apparmor`. |

Architectures in scope: **x86_64** and **ARM64 (AArch64)** are first class. Other architectures are mentioned only where they matter (for example `CONFIG_SHADOW_CALL_STACK`, which is ARM64-only upstream with RISC-V support added later `[VERIFY]`).

Toolchain on the lab host: GCC 11.4, Clang/LLVM 14, rustc 1.75, Go 1.18, Python 3.10, and bpftool for kernel 6.8. These versions are older than current upstream. Examples state the **minimum** version they need, and say so when the lab host could not build them (for example Rust-for-Linux modules need a kernel built with `CONFIG_RUST=y`, which the Ubuntu 22.04 HWE kernel is not).

## 2. Chapter hierarchy and SPEC mapping

| Dir | Title | SPEC § | Code it owns |
|---|---|---|---|
| `docs/00-introduction` | Introduction, reading guide, conventions | 1, 28 | — |
| `docs/01-security-fundamentals` | Security principles mapped to Linux mechanisms | 2 | — |
| `docs/02-linux-security-architecture` | Kernel security architecture and attack surface | 4.1, 4.2 | `scripts/kernel/attack-surface-inventory.sh` |
| `docs/03-kernel-hardening` | Kernel security configuration (CONFIG_*), hardening projects and patchsets | 4.3, 6 | `configs/kernel/` |
| `docs/04-lsm` | The LSM framework; the minor LSMs; LSM comparison | 5.1, 5.5, 5.6 | `examples/c/landlock-sandbox`, `examples/ebpf/lsm-*` |
| `docs/05-selinux` | SELinux | 5.2 | `examples/selinux/` |
| `docs/06-apparmor` | AppArmor | 5.3 | `examples/apparmor/` |
| `docs/07-tomoyo` | TOMOYO Linux (with AKARI and CaitSith as historical/out-of-tree) | 5.4 | `examples/tomoyo/` |
| `docs/08-rbac-mac-capabilities` | DAC, MAC, RBAC, ABAC, capabilities, ACLs | 8 | `examples/c/caps-*` |
| `docs/09-memory-security` | Memory safety and exploit mitigation | 7 | `scripts/kernel/mitigations-report.sh` |
| `docs/10-network-security` | Kernel network security, netfilter, nftables, eBPF firewalls | 11 (11.1, 11.2) | `examples/nftables/`, `examples/ebpf/xdp-*`, `tc-*`, `cgroup-*` |
| `docs/11-ebpf` | eBPF security architecture | 12 | `examples/ebpf/`, `examples/rust/aya-*`, `examples/python/bpf-*` |
| `docs/12-ftrace-tracing` | Observability and tracing; ftrace vs enforcement | 14, 11.3 | `examples/bash/trace-*`, `examples/ebpf/trace-*` |
| `docs/13-seccomp` | seccomp and system call filtering | 10 | `examples/seccomp/` |
| `docs/14-drivers-c` | Kernel driver security in C; driver audit | 13, 13.1, 13.3 | `examples/c/drivers/01..10`, `scripts/kernel/driver-audit.sh` |
| `docs/15-drivers-rust` | Rust-for-Linux drivers | 13.2 | `examples/rust/kernel/` |
| `docs/16-userspace-hardening` | PAM, OpenSSH, systemd, ELF hardening, tools | 15 | `examples/systemd/`, `configs/ssh/`, `configs/pam/` |
| `docs/17-secure-boot` | Secure Boot, Measured Boot, TPM, IMA/EVM, verity | 16 | `configs/ima/`, `scripts/hardening/sign-module.sh` |
| `docs/18-filesystem-security` | Filesystem and storage security | 17 | `configs/fstab/` |
| `docs/19-containers` | Namespaces, cgroups, process isolation, containers | 9, 18 | `examples/c/ns-*`, `configs/containers/` |
| `docs/20-virtualization` | KVM/QEMU, Firecracker, Kata, gVisor, Qubes OS | 18 | — |
| `docs/21-audit` | Audit toolkit documentation; kernel vulnerability management | 20, 19 | `scripts/audit`, `scripts/reporting`, `scripts/network`, `scripts/distribution` |
| `docs/22-compliance` | Compliance and security baselines | 21 | `scripts/hardening/` (remediation, opt-in) |
| `docs/23-reference-architectures` | Reference designs A–J | 22 | — |
| `docs/24-laboratories` | Laboratories 1–24; development and build environment | 24, 25 | `labs/` |
| `docs/25-distribution-matrix` | Multi-distribution matrix | 3 | `scripts/distribution/` |
| `docs/26-comparisons` | Comparative studies 1–14 | 23 | — |
| `docs/27-glossary` | Glossary | 27 | — |
| `docs/28-bibliography` | Bibliography | 27, 29 | — |
| `docs/29-index` | Technical index (generated) | 27 | `tools/gen-index.py` |
| `docs/30-testing-and-sanity-checks` | Test suites and sanity checks, kernel and user space *(owner addition, 2026-12-10)* | — | `scripts/sanity/`, `tests/sanity/` |
| `docs/31-implementation-cookbook` | Implementation cookbook: a custom in-tree LSM, a BPF LSM policy engine, kernel modules *(owner addition)* | 5, 12, 13 | `examples/c/lsm-*`, `examples/c/kmod-*`, `examples/ebpf/cookbook-*`, `examples/rust/aya-lsm-*` |

### Inter-chapter dependencies (reading order)

```mermaid
flowchart LR
  F[01 Fundamentals] --> A[02 Architecture]
  A --> K[03 Kernel hardening] --> M[09 Memory security]
  A --> L[04 LSM] --> S[05 SELinux] & AA[06 AppArmor] & T[07 TOMOYO]
  L --> R[08 RBAC/MAC/caps]
  A --> SC[13 seccomp] --> C[19 Containers] --> V[20 Virtualization]
  A --> E[11 eBPF] --> N[10 Network] & TR[12 Tracing]
  L --> E
  A --> D[14 C drivers] --> DR[15 Rust drivers]
  K --> SB[17 Secure Boot] --> FS[18 Filesystem]
  R & SC & C --> U[16 User space]
  N & U & SB --> AU[21 Audit] --> CO[22 Compliance] --> RA[23 Ref. architectures]
  RA --> LAB[24 Labs]
  DM[25 Distribution matrix] -.-> AU
  ALL((all chapters)) -.-> CMP[26 Comparisons]
```

## 3. Repository conventions

### 3.1 Paths

- Chapter files: `docs/NN-topic/README.md` is the chapter landing page (overview plus a local TOC). Sections go in `docs/NN-topic/NN.M-subtopic.md`.
- Examples: `examples/<lang-or-tech>/<NN>-<short-name>/` with their own `README.md` and build file.
- Labs: `labs/lab-NN-<short-name>/README.md` (+ `run.sh`, `verify.sh`, `cleanup.sh`).
- Scripts: `scripts/<area>/<name>.{sh,py}`. The unified launcher is `scripts/audit/lks-audit`.
- Glossary fragments: `docs/27-glossary/fragments/NN-topic.md`. Bibliography fragments: `docs/28-bibliography/fragments/NN-topic.md`. They are merged by `make glossary bibliography`.
- Diagrams: Mermaid inline in Markdown. Larger ones go in `diagrams/*.mmd`.

### 3.2 Status markers (mandatory where they apply)

| Marker | Meaning |
|---|---|
| `[UNVERIFIED]` | Plausible, but could not be checked against an authoritative source. |
| `[VERIFY: <what>]` | A specific point to re-check (for example a version number newer than the authors' knowledge). |
| `[HISTORICAL]` | No longer current (removed upstream, abandoned project, obsolete documentation). |
| `[OUT-OF-TREE]` | Not in mainline Linux (vendor patch, external patchset, LKM). |
| `[EXPERIMENTAL]` | Upstream, but explicitly experimental or incomplete. |
| `[DEPRECATED]` | Upstream and still present, but deprecated. |
| `[ARCH: x]` | Architecture-specific. |
| `[ROOT REQUIRED: why]` | The step cannot be done with less privilege. Always justify it. |
| `[LAB ONLY]` | Must never be run on a production host. |

### 3.3 The "mechanism card" (SPEC §2)

Each security mechanism gets a card with exactly these 13 rows: *Security objective, Threat model, Attacks mitigated, Attacks NOT mitigated, Kernel implementation, User-space integration, Configuration, Deployment, Performance impact, Operational complexity, Compatibility constraints, Auditability, Failure modes.*

### 3.4 Chapter header block (SPEC §28, Versioning)

```
> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked) · **Distributions:** … ·
> **Tools:** name ≥ version … · **Architectures:** x86_64, ARM64 · **Maturity:** … ·
> **Verified:** 2026-12-10 against <sources>
```

## 4. Technical coverage matrix

`PROJECT_STATUS.md` tracks status per SPEC section with these columns: doc written / code written / compiled / tested / peer-checked / sources cited. Legend: ✅ done · 🟡 partial · ⬜ not started · ⛔ not possible on the lab host (with the reason).

## 5. Research plan

1. **Primary sources first**: `Documentation/` from the kernel tree (docs.kernel.org), then source files. Key files:
   - `security/security.c`, `include/linux/lsm_hooks.h`, `include/linux/lsm_hook_defs.h`;
   - `security/{selinux,apparmor,tomoyo,smack,yama,loadpin,safesetid,lockdown,landlock,bpf,ipe,integrity}/`;
   - `kernel/bpf/verifier.c`, `kernel/seccomp.c`, `net/netfilter/core.c`, `net/core/dev.c`, `net/core/filter.c`, `kernel/module/signing.c`, `mm/slub.c`, `mm/usercopy.c`, `kernel/trace/ftrace.c`, `rust/kernel/`.
2. **Project documentation**: SELinuxProject, AppArmor (gitlab.com/apparmor), TOMOYO (tomoyo.sourceforge.net, and possibly mirrors), KSPP (kspp.github.io), linux-hardened (github.com/anthraxx/linux-hardened), grsecurity.net, LKRG (lkrg.org), Rust-for-Linux (rust-for-linux.com), libbpf, Aya, and ebpf.io.
3. **Distribution documentation**: Debian, Ubuntu, Red Hat, Fedora, SUSE, the Gentoo wiki, the Arch wiki, Alpine, NixOS, Android (source.android.com/docs/security) and ChromeOS.
4. **Standards**: NIST (csrc.nist.gov), ANSSI (cyber.gouv.fr, *Recommandations de sécurité relatives à un système GNU/Linux*), CIS, and DISA (public.cyber.mil).
5. **Research**: USENIX Security, IEEE S&P, Black Hat/DEF CON talks, LWN.net articles (authoritative for kernel history).
6. **Gaps to close**: the precise exclusive-LSM rules in current mainline; the LSM syscalls (`lsm_get_self_attr` etc., 6.8); the BPF token (6.9); the state of the Hornet proposal; the Rust-for-Linux abstractions present per version; and the 7.x changes.

## 6. Roadmap (phases from SPEC §30)

| Phase | Output | Owner |
|---|---|---|
| 1 | This file, the coverage matrix, PROJECT_STATUS.md | lead |
| 2 | README, SUMMARY, CONTRIBUTING, LICENSE, glossary/bibliography/index skeletons, build tooling | lead |
| 3–4 | Chapters plus code, written in parallel by 8 workstreams (see PROJECT_STATUS.md) | workstreams A–H |
| 5 | The `scripts/audit/lks-audit` toolkit | workstream G |
| 6 | Compilation and test logs → `status/validation-*.md` | all + lead |
| 7 | `docs/26-comparisons` | workstream H |
| 8 | Link check, glossary/bibliography merge, index generation, consistency review | lead |
| 9 | PDF/HTML build, final coverage report | lead |
