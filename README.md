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

- **[Table of contents — `SUMMARY.md`](SUMMARY.md)**
- [Introduction and reading paths](docs/00-introduction/README.md)
- [Glossary](docs/27-glossary/README.md) · [Bibliography](docs/28-bibliography/README.md) · [Technical index](docs/29-index/README.md)
- [Project architecture, baselines and conventions](ARCHITECTURE.md) · [Contributing / style guide](CONTRIBUTING.md)
- Specifications: [master prompt](prompts/MASTER_PROMPT_linux_kernel_security.md) · [firewall-bible prompt](prompts/PROMPT_linux_firewall_bible.md)

## Repository layout

```
docs/        00–31: the encyclopedia (one directory per chapter, README.md = chapter landing page)
examples/    c/ rust/ ebpf/ python/ go/ bash/ selinux/ apparmor/ tomoyo/ seccomp/ nftables/ systemd/
scripts/     audit/ (lks-audit, read-only)  sanity/ (lks-sanity, read-only)  kernel/  network/
             distribution/  reporting/  hardening/ (remediation, dry-run by default)  build-pdf.sh
configs/     kernel config fragments, ssh, pam, ima, fstab, containers, reference architectures
labs/        24 laboratories for disposable VMs (+ common/ VM provisioning)
tests/       unit and harness tests
tools/       doctools.py (TOC, glossary, bibliography, index, link check)
status/      per-workstream validation logs: what was actually built and tested
references/  research inputs (owner notes — unverified, checked in docs/04-lsm)
```

## Build

```sh
make help          # list targets
make docs          # regenerate glossary, bibliography, index, SUMMARY.md; check links
make pdf           # build/linux-kernel-security-bible.pdf   (pandoc + xelatex/lualatex/weasyprint/chrome)
make pdf-all       # build/enforcing-linux-complete.pdf: every .md file, Mermaid rendered (scripts/md2pdf.py)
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
