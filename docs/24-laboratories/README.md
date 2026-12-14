# 24 — Practical Laboratories and Development Environment

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (7.x notes marked) · **Distributions:** lab guests Debian 13 "trixie", Ubuntu 24.04 LTS, Fedora (current), Rocky Linux 9 and 10; per-family command tables for SUSE, Arch, Alpine, Gentoo, Void, NixOS · **Tools:** QEMU/KVM, OVMF, swtpm, cloud-init, GCC, Clang/LLVM, rustc, libbpf, bpftool, shellcheck 0.11 · **Architectures:** x86_64 (labs), ARM64 (cross builds in 24.1) · **Maturity:** labs are `[LAB ONLY]`; scripts shellcheck-clean and dry-run tested · **Verified:** 2026-12-14 against docs.kernel.org, distribution documentation and a real KVM smoke test

## Contents

- [Overview](#overview)
- [Lab safety model](#lab-safety-model)
- [Provisioning a lab VM](#provisioning-a-lab-vm)
- [Lab index](#lab-index)
- [Learning paths](#learning-paths)
- [The 13-section lab template](#the-13-section-lab-template)
- [Script conventions](#script-conventions)
- [Development and build environment (SPEC §25)](#development-and-build-environment-spec-25)
- [Distribution notes](#distribution-notes)
- [Verification log](#verification-log)
- [References](#references)

Sections of this chapter:

- [24.1 Development and build environment](24.1-development-environment.md) — GCC, Clang/LLVM, binutils, Rust, BPF toolchain, pahole, headers, QEMU/KVM, GDB/KGDB, sparse, Coccinelle, Smatch, Clang Static Analyzer, Coverity, syzkaller, KASAN/KMSAN/KFENCE, x86_64 and ARM64 builds, reproducible builds, kernel tarball verification.

## Overview

The 24 laboratories of SPEC §24 turn the chapters into practice. Each lab is a directory under
[`labs/`](../../labs/) with a `README.md` in a fixed 13-section format and, where the lab changes state,
`run.sh`, `verify.sh` and `cleanup.sh`. All labs target **disposable virtual machines** created by the
unprivileged QEMU/KVM tooling in [`labs/common/`](../../labs/common/README.md).

The labs are designed in three layers:

1. **Observe** (labs 2, 12, 19, 22): read-only inspection of what the running kernel enforces.
2. **Configure** (labs 3, 5, 7, 8, 15, 16, 17, 18, 20): enable and tune mechanisms that the distribution ships.
3. **Build** (labs 1, 4, 6, 9, 10, 11, 13, 14, 21, 23, 24): write policies, code, kernels and pipelines.

```mermaid
flowchart TB
  subgraph Observe
    L02[02 Inspect config] --> L22[22 Kernel audit]
    L12[12 eBPF tracing]
    L19[19 auditd]
  end
  subgraph Configure
    L03[03 SELinux] --> L04[04 SELinux policy]
    L05[05 AppArmor] --> L06[06 AppArmor profile]
    L07[07 TOMOYO]
    L08[08 Lockdown] --> L09[09 Module signing]
    L15[15 SSH] & L16[16 systemd] & L17[17 Rootless containers] & L18[18 nftables]
    L20[20 OpenSCAP]
  end
  subgraph Build
    L01[01 Hardened kernel] --> L11[11 Rust-for-Linux]
    L10[10 Secure C driver]
    L13[13 XDP firewall]
    L14[14 seccomp]
    L21[21 IMA/EVM]
    L23[23 CVE analysis] --> L24[24 Remediation pipeline]
  end
  L02 --> L01
  L09 --> L10
  L12 --> L13
  L22 --> L24
  L20 --> L24
```

## Lab safety model

| Rule | Implementation |
|---|---|
| No lab changes the state of the machine you read this on | Every state-changing script calls `lks_require_lab_vm` from [`labs/common/lib.sh`](../../labs/common/lib.sh): it refuses unless `systemd-detect-virt --vm` reports a hypervisor or `--i-am-in-a-lab-vm` is passed explicitly |
| Containers are not lab environments | The guard rejects container-only virtualization: policies, modules and sysctls set in a container change the shared host kernel |
| Every change can be previewed | `--dry-run` prints each state-changing command (`[dry-run] …`) and is allowed anywhere |
| Every change can be undone | `cleanup.sh` restores `*.lks-bak` backups, unloads modules and policies, and removes lab users and files; labs that change boot behavior (7, 8, 9, 21) tell you to snapshot the disk overlay first |
| Root is used only inside the guest, only where unavoidable | `[ROOT REQUIRED: reason]` marks each such step |
| `verify.sh` is read-only | It only reads `/proc`, `/sys`, logs and command output, and prints `[PASS]`/`[FAIL]` lines with an exit status |

## Provisioning a lab VM

```bash
labs/common/vm/create-vm.sh --distro fedora --name lab03          # Fedora Cloud, SELinux enforcing
labs/common/vm/create-vm.sh --distro debian13 --name lab08 --secure-boot
labs/common/vm/create-vm.sh --distro debian13 --name lab21 --secure-boot --tpm
tar -C /path/to/enforcing-linux -cf - labs | labs/common/vm/ssh-vm.sh lab03 tar -C /home/lab -xf -
labs/common/vm/ssh-vm.sh lab03 'cd ~/labs/lab-03-selinux-configure && sudo ./run.sh'
labs/common/vm/destroy-vm.sh lab03
```

Full details (host packages, flags, snapshots, image verification, Vagrant alternative, troubleshooting):
[`labs/common/README.md`](../../labs/common/README.md).

## Lab index

| # | Lab | Guest VM | VM flags | Duration | Difficulty | SPEC § / chapter |
|---|---|---|---|---|---|---|
| 1 | [Compile a hardened kernel](../../labs/lab-01-hardened-kernel-build/README.md) | Debian 13 / Rocky 10 | `--cpus 8 --memory 8192 --disk 60` | 2–3 h | advanced | §4.3, §25 · [03](../03-kernel-hardening/README.md) |
| 2 | [Inspect kernel security configuration](../../labs/lab-02-inspect-kernel-config/README.md) | any (read-only) | — | 30 min | beginner | §4.3, §7 · [03](../03-kernel-hardening/README.md), [09](../09-memory-security/README.md) |
| 3 | [Configure SELinux](../../labs/lab-03-selinux-configure/README.md) | Fedora / Rocky | — | 1 h | intermediate | §5.2 · [05](../05-selinux/README.md) |
| 4 | [Write a custom SELinux policy](../../labs/lab-04-selinux-custom-policy/README.md) | Fedora / Rocky | — | 2 h | advanced | §5.2 · [05](../05-selinux/README.md) |
| 5 | [Configure AppArmor](../../labs/lab-05-apparmor-configure/README.md) | Debian 13 / Ubuntu 24.04 | — | 45 min | beginner | §5.3 · [06](../06-apparmor/README.md) |
| 6 | [Write an AppArmor profile](../../labs/lab-06-apparmor-profile/README.md) | Debian 13 / Ubuntu 24.04 | — | 1.5 h | intermediate | §5.3 · [06](../06-apparmor/README.md) |
| 7 | [Configure TOMOYO](../../labs/lab-07-tomoyo/README.md) | Debian 13 | snapshot | 1.5 h | intermediate | §5.4 · [07](../07-tomoyo/README.md) |
| 8 | [Kernel lockdown](../../labs/lab-08-kernel-lockdown/README.md) | Debian 13 / Ubuntu 24.04 | `--secure-boot` | 1 h | intermediate | §4.1, §16 · [04](../04-lsm/README.md), [17](../17-secure-boot/README.md) |
| 9 | [Sign a kernel module](../../labs/lab-09-module-signing/README.md) | Debian 13 / Ubuntu 24.04 | `--secure-boot` | 1.5 h | intermediate | §16 · [17](../17-secure-boot/README.md) |
| 10 | [Secure C character driver](../../labs/lab-10-secure-c-driver/README.md) | any with headers | — | 2 h | advanced | §13.1 · [14](../14-drivers-c/README.md) |
| 11 | [Rust-for-Linux module](../../labs/lab-11-rust-for-linux/README.md) | Fedora / Debian 13 | `--cpus 8 --memory 8192 --disk 60` | 3 h | advanced | §13.2 · [15](../15-drivers-rust/README.md) |
| 12 | [eBPF tracing program](../../labs/lab-12-ebpf-tracing/README.md) | Debian 13 / Fedora / Ubuntu 24.04 | — | 1.5 h | intermediate | §12, §14 · [11](../11-ebpf/README.md), [12](../12-ftrace-tracing/README.md) |
| 13 | [XDP firewall](../../labs/lab-13-xdp-firewall/README.md) | Debian 13 / Fedora | — | 2 h | advanced | §11.2 · [10](../10-network-security/README.md) |
| 14 | [Restrictive seccomp filter](../../labs/lab-14-seccomp-filter/README.md) | any | — | 1.5 h | intermediate | §10 · [13](../13-seccomp/README.md) |
| 15 | [Harden SSH](../../labs/lab-15-ssh-hardening/README.md) | any | — | 1.5 h | intermediate | §15.2 · [16](../16-userspace-hardening/README.md) |
| 16 | [Harden systemd services](../../labs/lab-16-systemd-hardening/README.md) | any (systemd ≥ 252) | — | 1 h | intermediate | §15.3 · [16](../16-userspace-hardening/README.md) |
| 17 | [Rootless container](../../labs/lab-17-rootless-container/README.md) | Fedora / Ubuntu 24.04 / Debian 13 | — | 1 h | intermediate | §9, §18 · [19](../19-containers/README.md) |
| 18 | [nftables host firewall](../../labs/lab-18-nftables/README.md) | any | — | 1.5 h | intermediate | §11.1 · [10](../10-network-security/README.md) |
| 19 | [auditd](../../labs/lab-19-auditd/README.md) | any | — | 1 h | intermediate | §14, §20 · [21](../21-audit/README.md) |
| 20 | [OpenSCAP](../../labs/lab-20-openscap/README.md) | Rocky 9/10, Ubuntu 24.04, Debian 13 | — | 1.5 h | intermediate | §21 · [22](../22-compliance/README.md) |
| 21 | [IMA/EVM](../../labs/lab-21-ima-evm/README.md) | Debian 13 / Fedora | `--secure-boot --tpm` + a `--uefi --tpm` VM for fix mode, snapshot | 2 h | advanced | §16, §17 · [17](../17-secure-boot/README.md), [18](../18-filesystem-security/README.md) |
| 22 | [Kernel security audit](../../labs/lab-22-kernel-security-audit/README.md) | any (read-only) | — | 45 min | beginner | §20.1 · [21](../21-audit/README.md) |
| 23 | [Analyze a kernel CVE](../../labs/lab-23-kernel-cve-analysis/README.md) | any | `--disk 40` | 2 h | advanced | §19 · [21](../21-audit/README.md) |
| 24 | [Automated remediation pipeline](../../labs/lab-24-remediation-pipeline/README.md) | Debian 13 + Rocky 10 | — | 2–3 h | advanced | §20, §21 · [21](../21-audit/README.md), [22](../22-compliance/README.md) |

Durations assume a provisioned VM with KVM acceleration; kernel builds (labs 1, 11) depend on vCPU count.

## Learning paths

| Audience | Suggested sequence |
|---|---|
| System engineer hardening a fleet | 2 → 22 → 16 → 15 → 18 → 19 → 20 → 24 |
| MAC policy author | 3 → 4 → 5 → 6 → 7 → 17 |
| Kernel / driver developer | 2 → 1 → 9 → 10 → 11 → 12 → 13 → 14 |
| Boot integrity / platform security | 8 → 9 → 21 (with [17 Secure Boot](../17-secure-boot/README.md)) |
| Vulnerability management | 22 → 23 → 24 |
| Container platform engineer | 14 → 16 → 17 → 18 (with [23.F](../23-reference-architectures/23.F-container-host.md) and [23.G](../23-reference-architectures/23.G-kubernetes-worker.md)) |

## The 13-section lab template

Every lab `README.md` starts with a title, the chapter header block and a **lab card** (guest VM, duration,
difficulty, SPEC section, `[LAB ONLY]`), then contains exactly these sections, in this order (SPEC §24):

| # | Section | Content |
|---|---|---|
| 1 | Objectives | What you will be able to do and explain |
| 2 | Prerequisites | Knowledge, chapters to read first, VM flags, snapshots |
| 3 | Required packages | Multi-distribution table; names checked on the official package indexes |
| 4 | Architecture | Mermaid diagram of components and data/control flow |
| 5 | Source code | Files shipped in the lab directory, with explanations |
| 6 | Configuration | Configuration files, kernel parameters, policies |
| 7 | Execution commands | Step by step, with `run.sh` as the automated path |
| 8 | Expected output | Real or representative output, trimmed, with its provenance |
| 9 | Verification | `verify.sh` checks and the manual equivalents |
| 10 | Troubleshooting | Symptom → cause → fix |
| 11 | Cleanup | `cleanup.sh` and the manual equivalents |
| 12 | Security analysis | What the mechanism protects against, what it does not, residual risk |
| 13 | Further exercises | Extensions for deeper study |

## Script conventions

| Script | Role | Changes state? | Guarded? |
|---|---|---|---|
| `run.sh` | Performs the lab steps | yes (inside the VM) | `lks_require_lab_vm`, `lks_need_root`, honours `--dry-run` |
| `verify.sh` | Checks the expected end state | no | not needed (read-only) |
| `cleanup.sh` | Reverts everything `run.sh` did | yes | same guard as `run.sh` |
| other helpers | e.g. audit scripts in labs 2, 22, 23 | no (read-only) | documented as read-only |

All scripts use `#!/usr/bin/env bash` with `set -euo pipefail` and pass
`shellcheck -x -P SCRIPTDIR labs/common/*.sh labs/common/vm/*.sh labs/lab-*/*.sh`. Validation records
(shellcheck, dry runs, builds, and what could not be run on the authors' host) are in
[`status/validation-H.md`](../../status/validation-H.md).

## Development and build environment (SPEC §25)

[24.1 Development and build environment](24.1-development-environment.md) covers the toolchain that labs 1, 9–14
and 21 rely on: compilers and their minimum versions for 6.12/6.18, the Rust toolchain for Rust-for-Linux, the
LLVM BPF backend and libbpf/bpftool/pahole for CO-RE, headers versus full source trees, QEMU/KVM and kernel
debugging with GDB, KGDB and the QEMU gdbstub, static analysis (sparse, Coccinelle, Smatch, the Clang Static
Analyzer, Coverity), fuzzing with syzkaller, the KASAN/KMSAN/KFENCE sanitizers, x86_64 and ARM64 (cross) builds,
reproducible builds and the verification of kernel tarballs against kernel.org signatures.
[`labs/common/install-toolchain.sh`](../../labs/common/install-toolchain.sh) installs it inside a lab VM by group.

## Distribution notes

- **SELinux labs (3, 4)** need a distribution whose default policy is SELinux targeted: Fedora, RHEL, Rocky,
  AlmaLinux, CentOS Stream. SLES 16, openSUSE Leap 16 and new Tumbleweed installations also default to
  SELinux (see [25.3](../25-distribution-matrix/README.md)), but the labs are written and tested for the RHEL family.
- **AppArmor labs (5, 6)** need Debian, Ubuntu, or SUSE releases that still use AppArmor.
- **TOMOYO (lab 7)** is built into Debian's and Ubuntu's kernels; RHEL-family kernels do not enable
  `CONFIG_SECURITY_TOMOYO` `[VERIFY: per release]`.
- **Lockdown (lab 8)**: Debian, Ubuntu, Fedora and RHEL carry the downstream patch that enables lockdown
  automatically when booted with UEFI Secure Boot; upstream kernels only enter lockdown through `lockdown=`,
  `CONFIG_LOCK_DOWN_KERNEL_FORCE_*` or securityfs. See [25 Distribution matrix](../25-distribution-matrix/README.md).

## Verification log

| Item | Result | Date |
|---|---|---|
| Lab scripts shellcheck-clean | see `status/validation-H.md` | 2026-12-14 |
| VM guard refuses on a non-VM host; `--dry-run` changes nothing | run on the authors' Ubuntu 22.04 host | 2026-12-14 |
| Provisioning (KVM, OVMF Secure Boot, swtpm, cloud-init) | real smoke test with Debian 13, see `labs/common/README.md` §12 | 2026-12-14 |
| Lab-specific builds and runs | per-lab "Verification log" / `status/validation-H.md` | 2026-12-10 – 2026-12-14 |
| Open `[VERIFY]` items | listed in each lab README and in `status/validation-H.md` | open |

## References

- SPEC §24 and §25, [`prompts/MASTER_PROMPT_linux_kernel_security.md`](../../prompts/MASTER_PROMPT_linux_kernel_security.md).
- Linux kernel documentation, *Minimal requirements to compile the Kernel*. https://docs.kernel.org/process/changes.html
- Linux kernel documentation, *Kernel lockdown*: `kernel_lockdown(7)`. https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html
- QEMU documentation. https://www.qemu.org/docs/master/
- cloud-init documentation, NoCloud. https://cloudinit.readthedocs.io/en/latest/reference/datasources/nocloud.html
- systemd, `systemd-detect-virt(1)`. https://www.freedesktop.org/software/systemd/man/latest/systemd-detect-virt.html
