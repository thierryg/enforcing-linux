# Glossary fragment: chapter 03 — Kernel hardening projects (workstream A)

<!-- Merged by `make glossary`. One entry per line. -->

### Chapter 03: Kernel hardening projects

- **KSPP (Kernel Self Protection Project)** — Upstream effort, started in 2015, to bring kernel self-protection features (many inspired by PaX and grsecurity) into mainline Linux. *See:* [03 Kernel hardening](../03-kernel-hardening/03.11-kspp.md)
- **PaX** — Historical patch set (2000–2017 publicly) that introduced non-executable pages (PAGEEXEC, SEGMEXEC), ASLR, MPROTECT restrictions and KERNEXEC. *See:* [03 Kernel hardening](../03-kernel-hardening/03.12-pax.md)
- **grsecurity** — Commercial patch set including PaX plus RBAC, filesystem and miscellaneous hardening, and compiler plugins (RAP, size_overflow); public test patches ended in 2017. *See:* [03 Kernel hardening](../03-kernel-hardening/03.13-grsecurity.md)
- **RAP** — grsecurity's Reuse Attack Protector: type-hash forward-edge CFI and return-address protection implemented as a GCC plugin. *See:* [03 Kernel hardening](../03-kernel-hardening/03.13-grsecurity.md)
- **linux-hardened** — Minimal out-of-tree hardening patch set maintained over stable kernels and packaged by Arch Linux as `linux-hardened`. *See:* [03 Kernel hardening](../03-kernel-hardening/03.14-linux-hardened.md)
- **Hardened Gentoo** — Gentoo project for hardened toolchains and profiles; its grsecurity-based `hardened-sources` kernel was removed in 2017. *See:* [03 Kernel hardening](../03-kernel-hardening/03.15-hardened-gentoo.md)
- **LKRG (Linux Kernel Runtime Guard)** — Out-of-tree Openwall module that checks kernel integrity and process credentials at run time to detect exploitation. *See:* [03 Kernel hardening](../03-kernel-hardening/03.16-lkrg.md)
- **Exec Shield** — Red Hat's 2003 patch for non-executable memory approximation and address randomization on x86. *See:* [03 Kernel hardening](../03-kernel-hardening/03.17-other-projects.md)
- **Openwall kernel patch** — Historical 2.x kernel patch with a non-executable stack and other restrictions. *See:* [03 Kernel hardening](../03-kernel-hardening/03.17-other-projects.md)
- **RSBAC** — Rule Set Based Access Control, an out-of-tree access-control framework for Linux. *See:* [03 Kernel hardening](../03-kernel-hardening/03.17-other-projects.md)
- **GKI (Generic Kernel Image)** — Android's common kernel model, which fixes the hardening baseline (kCFI, SCS) across vendors. *See:* [03 Kernel hardening](../03-kernel-hardening/03.17-other-projects.md)
