# Linux Kernel Security & System Hardening

**A comprehensive technical encyclopedia of Linux security mechanisms, Linux Security Modules, kernel protection, user-space isolation and operational hardening — reference manual, training course and runnable toolkit.**

> *Minimum privilege — minimum attack surface — maximum verifiable security.*

| | |
|---|---|
| Language | US technical English |
| Kernel baseline | 6.12 LTS / 6.18 LTS (7.x notes marked) — lab host 6.8.0 (Ubuntu 22.04 HWE) |
| Architectures | x86_64, ARM64 |
| Distributions | Debian, Ubuntu, Mint, Kali, Devuan, RPi OS, Tails, Qubes · RHEL, Fedora, CentOS Stream, Rocky, Alma, Oracle, Amazon · SLES, openSUSE · Gentoo, Arch, Manjaro, Alpine, Void, NixOS, Guix, Clear Linux, Slackware · OpenWrt, Yocto, Buildroot · Android, ChromeOS |
| Status | see [`PROJECT_STATUS.md`](PROJECT_STATUS.md) |

## Start here

- **[Contents by chapter](#contents)** · [detailed table of contents — `SUMMARY.md`](SUMMARY.md)
- [Complete book as a single PDF](docs/enforcing-linux-complete.pdf)
- [Introduction and reading paths](docs/00-introduction/README.md)
- [Glossary](docs/27-glossary/README.md) · [Bibliography](docs/28-bibliography/README.md) · [Technical index](docs/29-index/README.md)
- [Project architecture, baselines and conventions](ARCHITECTURE.md) · [Contributing / style guide](CONTRIBUTING.md)
- Specifications: [master prompt](prompts/MASTER_PROMPT_linux_kernel_security.md) · [firewall-bible prompt](prompts/PROMPT_linux_firewall_bible.md)

## Contents

One entry per chapter; the section-level table of contents is in [`SUMMARY.md`](SUMMARY.md).

### Foundations

- [00 — Introduction](docs/00-introduction/README.md)
- [01 — Security Fundamentals: Principles Mapped to Linux Mechanisms](docs/01-security-fundamentals/README.md)
- [02 — Linux Kernel Security Architecture and Attack Surface](docs/02-linux-security-architecture/README.md)

### Kernel hardening and access control

- [03 — Kernel Hardening: Security Configuration, Projects and Patchsets](docs/03-kernel-hardening/README.md)
- [04 — The Linux Security Module (LSM) framework, the other LSMs, and the LSM comparison](docs/04-lsm/README.md)
- [05 — SELinux](docs/05-selinux/README.md)
- [06 — AppArmor](docs/06-apparmor/README.md)
- [07 — TOMOYO Linux](docs/07-tomoyo/README.md)
- [08 — RBAC, MAC, DAC and Capabilities](docs/08-rbac-mac-capabilities/README.md)
- [09 — Memory Safety and Exploit Mitigation](docs/09-memory-security/README.md)

### Network, eBPF, tracing and system call filtering

- [10 — Kernel Network Security, Netfilter, nftables and eBPF Firewalls](docs/10-network-security/README.md)
- [11 — eBPF Security Architecture](docs/11-ebpf/README.md)
- [12 — Kernel Observability and Tracing: ftrace, Probes, perf, eBPF, auditd, and Why Tracing Is Not Enforcement](docs/12-ftrace-tracing/README.md)
- [13 — seccomp and System Call Filtering](docs/13-seccomp/README.md)

### Secure driver development

- [14 — Kernel driver security in C](docs/14-drivers-c/README.md)
- [15 — Rust-for-Linux Drivers](docs/15-drivers-rust/README.md)

### User space, boot chain and storage

- [16 — User-space hardening](docs/16-userspace-hardening/README.md)
- [17 — Secure Boot, Trusted Boot and Firmware Security](docs/17-secure-boot/README.md)
- [18 — Filesystem and Storage Security](docs/18-filesystem-security/README.md)

### Isolation: containers and virtualization

- [19 — Namespaces, cgroups, Process Isolation and Container Security](docs/19-containers/README.md)
- [20 — Virtualization Security: KVM, QEMU, MicroVMs, Sandboxed Runtimes, Qubes OS and Confidential Computing](docs/20-virtualization/README.md)

### Audit, compliance and testing

- [21 — Security Audit Toolkit and Kernel Vulnerability Management](docs/21-audit/README.md)
- [22 — Compliance and Security Baselines](docs/22-compliance/README.md)
- [30 — Test Suites and Sanity Checks (Kernel and User Space)](docs/30-testing-and-sanity-checks/README.md)

### Architectures, practice and comparisons

- [23 — Security Architecture Reference Designs](docs/23-reference-architectures/README.md)
- [24 — Practical Laboratories and Development Environment](docs/24-laboratories/README.md)
- [25 — Distribution Matrix](docs/25-distribution-matrix/README.md)
- [26 — Comparative Studies](docs/26-comparisons/README.md)
- [31 — Implementation cookbook: a custom LSM, a BPF LSM policy engine, security kernel modules](docs/31-implementation-cookbook/README.md)

### Reference material

- [27 — Glossary](docs/27-glossary/README.md)
- [28 — Bibliography](docs/28-bibliography/README.md)
- [29 — Technical Index](docs/29-index/README.md)

## Repository layout

```
docs/        00–31: the encyclopedia (one directory per chapter, README.md = chapter landing page)
             + enforcing-linux-complete.pdf (full book) and md2pdf.py (its build script)
examples/    c/ rust/ ebpf/ python/ go/ bash/ selinux/ apparmor/ tomoyo/ seccomp/ nftables/ systemd/
scripts/     audit/ (lks-audit, read-only)  sanity/ (lks-sanity, read-only)  kernel/  network/
             distribution/  reporting/  hardening/ (remediation, dry-run by default)  build-pdf.sh
configs/     kernel config fragments, ssh, pam, ima, fstab, containers, reference architectures
labs/        24 laboratories for disposable VMs (+ common/ VM provisioning)
tests/       unit and harness tests
tools/       doctools.py (TOC, glossary, bibliography, index, link check)
status/      per-workstream validation logs: what was actually built and tested
prompts/     specification prompts
references/  research inputs (owner notes — unverified, checked in docs/04-lsm)
```

## Build

```sh
make help          # list targets
make docs          # regenerate glossary, bibliography, index, SUMMARY.md; check links
make pdf           # build/linux-kernel-security-bible.pdf   (pandoc + xelatex/lualatex/weasyprint/chrome)
make pdf-all       # docs/enforcing-linux-complete.pdf: every .md file, Mermaid rendered (docs/md2pdf.py)
make html          # build/linux-kernel-security-bible.html
make lint          # shellcheck + py_compile
make examples      # compile every example (kernel modules against /lib/modules/$(uname -r)/build)
make audit         # read-only security audit of this host
make sanity        # read-only sanity checks of this host
```

PDF engine selection: `make pdf ENGINE=lualatex` (default `auto`). Dependencies: `make deps`.

## Safety

Everything that changes kernel or system state is marked **`[LAB ONLY]`** and belongs in a disposable VM (see [`labs/common/`](labs/common/)). The audit and sanity toolkits never modify the system.

## License

Documentation: CC BY-SA 4.0. Code: GPL-2.0-only (kernel/eBPF), otherwise GPL-2.0-only OR MIT. See [`LICENSE`](LICENSE).
