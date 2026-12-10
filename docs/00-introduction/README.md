# 00 — Introduction

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (7.x notes marked `[VERIFY]`) · **Distributions:** all major families (see [25](../25-distribution-matrix/README.md)) ·
> **Architectures:** x86_64, ARM64 · **Verified:** 2026-12-10

## Contents

- [Purpose and audience](#purpose-and-audience)
- [How this work is organized](#how-this-work-is-organized)
- [Reading paths](#reading-paths)
- [Conventions](#conventions)
- [Safety notice for laboratories](#safety-notice-for-laboratories)
- [Versioning and verification policy](#versioning-and-verification-policy)

## Purpose and audience

This encyclopedia explains how to build, deploy, audit and maintain a hardened Linux system **from firmware to user space**. It covers *what* each mechanism is, *how* it works internally, *where* it operates in the kernel, *when* to deploy it, *what* it protects against, and, just as important, **what it does not protect against**.

It is written for senior Linux system and kernel engineers, embedded engineers, security architects, network security engineers, DevSecOps engineers and technical security managers. Readers are expected to know kernel architecture, C/Rust/Python/Go/Bash, OS internals, TCP/IP, virtualization and containers. Basics are not explained.

The full specification is in [`prompts/MASTER_PROMPT_linux_kernel_security.md`](../../prompts/MASTER_PROMPT_linux_kernel_security.md). [`ARCHITECTURE.md`](../../ARCHITECTURE.md) maps it onto this repository.

## How this work is organized

| Part | Chapters | Theme |
|---|---|---|
| I — Foundations | [01](../01-security-fundamentals/README.md), [02](../02-linux-security-architecture/README.md) | Principles, kernel security architecture, attack surface |
| II — Kernel hardening | [03](../03-kernel-hardening/README.md), [09](../09-memory-security/README.md) | `CONFIG_*` hardening, hardening patchsets, memory safety and exploit mitigation |
| III — Access control | [04](../04-lsm/README.md)–[08](../08-rbac-mac-capabilities/README.md) | LSM framework, SELinux, AppArmor, TOMOYO, DAC/MAC/RBAC/capabilities |
| IV — Isolation | [13](../13-seccomp/README.md), [19](../19-containers/README.md), [20](../20-virtualization/README.md) | seccomp, namespaces, cgroups, containers, VMs |
| V — Network and eBPF | [10](../10-network-security/README.md)–[12](../12-ftrace-tracing/README.md) | Netfilter/nftables, eBPF firewalls, eBPF security, tracing |
| VI — Drivers and implementation | [14](../14-drivers-c/README.md), [15](../15-drivers-rust/README.md), [31](../31-implementation-cookbook/README.md) | Secure C and Rust drivers; a custom LSM, BPF LSM and kernel module cookbook |
| VII — Platform integrity | [16](../16-userspace-hardening/README.md)–[18](../18-filesystem-security/README.md) | User-space hardening, Secure/Measured Boot, IMA/EVM, filesystems |
| VIII — Operations | [21](../21-audit/README.md), [22](../22-compliance/README.md), [30](../30-testing-and-sanity-checks/README.md) | Audit toolkit, vulnerability management, compliance, test suites and sanity checks |
| IX — Synthesis | [23](../23-reference-architectures/README.md)–[26](../26-comparisons/README.md) | Reference architectures, laboratories, distribution matrix, comparisons |
| Back matter | [27](../27-glossary/README.md), [28](../28-bibliography/README.md), [29](../29-index/README.md) | Glossary, bibliography, technical index |

The repository also contains runnable material: `examples/` (C, Rust, eBPF, Python, Go, Bash, SELinux/AppArmor/TOMOYO policies, seccomp profiles, nftables rulesets, systemd units), `scripts/` (the read-only audit and sanity toolkits, plus opt-in remediation), `configs/` (kernel config fragments and hardened service configurations) and `labs/` (24 laboratories for disposable VMs).

## Reading paths

- **Security architect / CISO:** 01 → 02 (overview) → 23 → 26 → 22.
- **Kernel engineer:** 02 → 03 → 09 → 04 → 11 → 14 → 15 → 31 → 30.
- **System / platform engineer:** 01 → 03 → 04–07 (pick your MAC) → 13 → 16 → 17 → 18 → 21 → 25.
- **Network security engineer:** 02 → 10 → 11 → 12 → 23 (architecture E).
- **Container / cloud engineer:** 08 → 13 → 19 → 20 → 23 (F, G, J).
- **Trainer:** 24 (laboratories) with the chapters each lab references.

## Conventions

- Status markers: `[UNVERIFIED]`, `[VERIFY: …]`, `[HISTORICAL]`, `[OUT-OF-TREE]`, `[EXPERIMENTAL]`, `[DEPRECATED]`, `[ARCH: …]`, `[ROOT REQUIRED: …]`, `[LAB ONLY]`. They are defined in [ARCHITECTURE.md §3.2](../../ARCHITECTURE.md#32-status-markers-mandatory-where-they-apply).
- Each security mechanism is described by a **mechanism card** with 13 fixed rows: objective, threat model, attacks mitigated, attacks *not* mitigated, kernel implementation, user-space integration, configuration, deployment, performance, operational complexity, compatibility, auditability, failure modes.
- Kernel source references use the form ``path/to/file.c: `function()` ``.
- Commands prefixed `$` run unprivileged and commands prefixed `#` need root. Root steps carry a `[ROOT REQUIRED: reason]` justification.
- Installation commands come with per-distribution equivalents. "Not packaged" means it was checked and no package exists.

## Safety notice for laboratories

Anything that changes kernel or system state, such as loading modules, BPF programs or MAC policies, changing firewall rules or sysctls, switching enforcing mode, or touching Secure Boot keys or the TPM, is marked **`[LAB ONLY]`**. It must run in a disposable VM. The lab scripts refuse to run outside a VM unless you pass an explicit override flag. The audit and sanity toolkits are **read-only by design**. Remediation is a separate tool, and it is dry-run by default.

## Versioning and verification policy

- The reference kernels are **6.12 LTS** and **6.18 LTS**. Every feature carries its mainline introduction version. Enterprise kernels backport features, so **check what is present instead of inferring it from version numbers** (`/boot/config-$(uname -r)`, `/sys/kernel/security/lsm`, `/sys/kernel/security/lockdown`, `bpftool feature`).
- The examples were compiled on Ubuntu 22.04.5 with kernel 6.8.0-149-generic (x86_64). Each chapter's *Verification log* and the files in [`status/`](../../status/) record exactly what was built, run and tested, and what was not.
- If a claim could not be verified against an authoritative source, it is marked instead of asserted.
