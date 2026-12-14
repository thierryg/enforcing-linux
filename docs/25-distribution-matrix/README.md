# 25 — Distribution Matrix

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (7.x notes marked) · **Distributions:** Debian family (Debian, Ubuntu, Mint, LMDE, Kali, Devuan, Raspberry Pi OS, Tails, Qubes OS), Red Hat family (RHEL, Fedora, CentOS Stream, Rocky, AlmaLinux, Oracle Linux, Amazon Linux), SUSE family (SLES, Leap, Tumbleweed, Micro), independent (Gentoo, Hardened Gentoo, Arch, Manjaro, Void, Slackware), minimal and declarative (Alpine, NixOS, Guix System, Clear Linux [HISTORICAL]), embedded (OpenWrt, Yocto/Poky, Buildroot), Android, ChromeOS · **Tools:** `cat /etc/os-release`, `uname`, `mokutil`, `sysctl`, distribution package managers · **Architectures:** x86_64, ARM64 · **Maturity:** reference · **Verified:** 2026-12-14 against the section pages of this chapter (each verified 2026-12-10 to 2026-12-14 against distribution kernel configs, package indexes and vendor documentation) and a measured Debian 13 VM

## Contents

- [Sections of this chapter](#sections-of-this-chapter)
- [Overview](#overview)
- [Why per-distribution differences matter](#why-per-distribution-differences-matter)
- [Identify the system before you harden it](#identify-the-system-before-you-harden-it)
- [Family summary](#family-summary)
- [Map of families](#map-of-families)
- [Where to find what](#where-to-find-what)
- [Verification log](#verification-log)
- [References](#references)

## Sections of this chapter

| Section | Scope |
|---|---|
| [25.1 Debian family](25.1-debian-family.md) | Debian 13/14/sid/12, Ubuntu 26.04/24.04/22.04/26.10, Mint 22.3, LMDE 7, Kali, Devuan 6, Raspberry Pi OS, Tails 7.x, Qubes OS 4.3 |
| [25.2 Red Hat family](25.2-red-hat-family.md) | RHEL 9/10, Fedora 44/45, CentOS Stream 9/10, Rocky 9/10, AlmaLinux 9/10, Oracle Linux 8/9/10 (RHCK, UEK), Amazon Linux 2023 |
| [25.3 SUSE family](25.3-suse-family.md) | SLES 16.x and 15 SP7, openSUSE Leap 16.x, Tumbleweed, SUSE Linux Micro |
| [25.4 Independent distributions](25.4-independent-distributions.md) | Gentoo, Hardened Gentoo, Arch, Manjaro, Void, Slackware |
| [25.5 Minimal and declarative](25.5-minimal-and-declarative.md) | Alpine 3.25, NixOS 26.11, Guix System 1.5.0, Clear Linux [HISTORICAL] |
| [25.6 Embedded and build systems](25.6-embedded-and-build-systems.md) | OpenWrt 25.12, Yocto 6.0 "Wrynose", Buildroot 2026.11 |
| [25.7 Android and ChromeOS](25.7-android-and-chromeos.md) | Android 16/17 (GKI), ChromeOS, ChromeOS Flex |
| [25.9 Master compatibility matrix](25.9-master-compatibility-matrix.md) | All distributions × the 14 SPEC §3 items, plus a feature heat table |
| [25.10 Package name map](25.10-package-name-map.md) | Security tool package names per family, service names, gaps |

There is no section 25.8; the numbering is kept stable for cross-references from other chapters.

## Overview

Every other chapter of this encyclopedia explains a mechanism (an LSM, lockdown, module signing, nftables,
audit) as the upstream kernel defines it. This chapter answers the operational question: **what does a given
distribution actually ship and turn on?** Each section page gives, for every distribution, a 14-row table
that follows SPEC §3 (kernel security config, variants, LSM config, SELinux/AppArmor, lockdown, Secure Boot,
module signing, config management, sysctl, firewall, audit, package verification, updates, compliance),
with a **read-only verification command** per row, nuances, and a `[LAB ONLY]` hardening quick start.

## Why per-distribution differences matter

Three facts make "the kernel does X" an unsafe sentence without naming the distribution and release:

1. **Vendor patches change behavior.** Automatic kernel lockdown when UEFI Secure Boot is on is **not a
   mainline feature**. It comes from an out-of-tree patch (`CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT` on Debian,
   Fedora/RHEL and SUSE; `CONFIG_LOCK_DOWN_IN_SECURE_BOOT` in Ubuntu's SAUCE patches). Arch, Alpine, Void,
   NixOS and Gentoo do not carry it, so the same firmware setting yields `[integrity]` on Debian and `[none]`
   on Arch. Debian also patches in `kernel.unprivileged_userns_clone` and a Yama default of 0. See
   [25.2 §3.3](25.2-red-hat-family.md#33-lockdown-when-secure-boot-is-on-an-out-of-tree-patch).
2. **`CONFIG_LSM` choices decide which LSMs exist at runtime.** An LSM that is built but missing from
   `CONFIG_LSM` is not initialized unless `lsm=` lists it. Examples: Arch builds SELinux, AppArmor, Smack and
   TOMOYO but starts none; Alpine builds AppArmor but leaves it out; Oracle UEK builds Landlock but omits it
   [VERIFY on a running UEK R8]; Raspberry Pi OS ships an empty `CONFIG_LSM`, so only `capability` starts.
   See [04 LSM](../04-lsm/README.md).
3. **Backports make version numbers unreliable.** RHEL 9 reports `5.14.0` and SLES 15 SP7 reports `6.4`, yet
   both carry features and fixes from much later upstream releases; Android GKI branches add their own
   hardening. Never infer a feature or a CVE fix from `uname -r`. Test the feature (`/sys/kernel/security/*`,
   `/boot/config-*`) and consult the vendor advisory (DSA, USN, RHSA, SUSE-SU, GLSA, ALAS).

Other differences that recur through the chapter: who signs modules and whether a rebuild trusts another
vendor's key (it does not), whether the firewall is installed **and** active, whether `auditd` runs, and
whether SCAP content exists for the exact release.

## Identify the system before you harden it

All commands are read-only. Run them before choosing a section page or a hardening script.

```bash
# Distribution and release (ID, ID_LIKE, VERSION_ID drive scripts/distribution/)
cat /etc/os-release
# Running kernel: release string (vendor suffix shows the flavor), architecture
uname -r; uname -m
# Build-time config of the running kernel (path varies; see the family pages)
grep -E '^CONFIG_(LSM|MODULE_SIG|LOCK_DOWN|SECURITY_LOCKDOWN)' /boot/config-"$(uname -r)" 2>/dev/null \
  || zgrep -E '^CONFIG_(LSM|MODULE_SIG)' /proc/config.gz
# Active LSMs, in initialization order
cat /sys/kernel/security/lsm; echo
# Lockdown mode: the bracketed word is active
cat /sys/kernel/security/lockdown
# Secure Boot state as seen through shim/MOK (package: mokutil)
mokutil --sb-state
# Kernel command line overrides (lsm=, security=, lockdown=, selinux=, apparmor=)
cat /proc/cmdline
# Taint: non-zero bit 13 means an unsigned module was loaded
cat /proc/sys/kernel/tainted
```

Expected on Debian 13 with Secure Boot (measured, see [Verification log](#verification-log)):

```text
$ uname -r
6.12.121+deb13-cloud-amd64
$ cat /sys/kernel/security/lsm
lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm
$ cat /sys/kernel/security/lockdown
none [integrity] confidentiality
```

`/sys/kernel/security` is securityfs; on some systems reading `lsm` requires it to be mounted (systemd mounts
it). On Android and ChromeOS these files are not reachable without developer access; use the checks in
[25.7](25.7-android-and-chromeos.md#26-what-a-device-owner-or-fleet-admin-can-verify).

## Family summary

| Family | Default MAC | Lockdown on Secure Boot | Signed boot chain | Default firewall | Advisories |
|---|---|---|---|---|---|
| [Debian family](25.1-debian-family.md) | AppArmor (Raspberry Pi OS: none) | integrity (patch); Kali never boots SB | MS-signed shim (not Kali, not Raspberry Pi OS) | installed, inactive (Tails: active) | DSA/DLA, USN |
| [Red Hat family](25.2-red-hat-family.md) | SELinux enforcing (AL2023: permissive) | integrity (patch); AL2023 [VERIFY] | MS-signed shim, per-vendor keys | firewalld active (AL2023: none) | RHSA, RLSA, ALSA, ELSA, ALAS |
| [SUSE family](25.3-suse-family.md) | SELinux on 16.x/Tumbleweed new installs; AppArmor on SLES 15 | integrity (patch) | MS-signed shim, SUSE/openSUSE key | firewalld | SUSE-SU, openSUSE-SU |
| [Independent](25.4-independent-distributions.md) | none (DAC) | none; manual `lockdown=` | own keys (`sbctl`) or none | none | GLSA, AVG/ASA, SSA |
| [Minimal / declarative](25.5-minimal-and-declarative.md) | none (AppArmor optional) | none / not built | own keys, Lanzaboote, or none | NixOS on; others none | Alpine secdb; none elsewhere |
| [Embedded](25.6-embedded-and-build-systems.md) | build-time | build-time | device-specific / build-time | OpenWrt fw4 on | OpenWrt advisories; Yocto CVE metrics |
| [Android / ChromeOS](25.7-android-and-chromeos.md) | SELinux enforcing (vendor) | not used (AVB, vboot, LoadPin) | AVB 2.0 / ChromeOS verified boot | vendor-managed | Android Security Bulletin; automatic ChromeOS updates |

The per-distribution detail, including the heat table of eight key features, is in
[25.9](25.9-master-compatibility-matrix.md).

## Map of families

```mermaid
flowchart LR
  subgraph DEB["Debian family (25.1)"]
    Debian --> Ubuntu
    Ubuntu --> Mint
    Debian --> LMDE
    Debian --> Kali
    Debian --> Devuan
    Debian --> RPiOS["Raspberry Pi OS"]
    Debian --> Tails
    Debian -. templates .-> Qubes["Qubes OS (Xen)"]
  end
  subgraph RH["Red Hat family (25.2)"]
    Fedora --> CS["CentOS Stream"]
    CS --> RHEL
    RHEL --> Rocky
    RHEL --> Alma["AlmaLinux"]
    RHEL --> Oracle["Oracle Linux (RHCK/UEK)"]
    Fedora -. base .-> AL2023["Amazon Linux 2023"]
    Fedora -. templates .-> Qubes
  end
  subgraph SUSE["SUSE family (25.3)"]
    Factory["openSUSE Factory"] --> TW["Tumbleweed"]
    Factory -. forked .-> SLFO
    SLFO --> SLES["SLES 16"]
    SLFO --> Leap["Leap 16"]
    SLFO --> Micro["SUSE Linux Micro"]
  end
  subgraph IND["Independent (25.4)"]
    Gentoo --> HG["Hardened Gentoo"]
    Arch --> Manjaro
    Void
    Slackware
  end
  subgraph MIN["Minimal / declarative (25.5)"]
    Alpine
    NixOS
    Guix["Guix System"]
    Clear["Clear Linux [HISTORICAL]"]
  end
  subgraph EMB["Embedded / build systems (25.6)"]
    OpenWrt
    Yocto["Yocto / Poky"]
    Buildroot
  end
  subgraph VEN["Vendor-controlled (25.7)"]
    Android["Android (GKI)"]
    ChromeOS --> Flex["ChromeOS Flex"]
  end
  Alpine -. apk .-> OpenWrt
```

Dotted arrows are looser relations: Qubes uses Debian and Fedora as VM templates (dom0 is Fedora-based),
Amazon Linux 2023 is sourced from Fedora (and CentOS Stream 9) packages with AWS-built kernel.org LTS kernels,
SLFO (the SLES 16 / Leap 16 / Micro source pool) is forked from openSUSE Factory, and OpenWrt 25.12 adopted
Alpine's apk-tools.

## Where to find what

| Question | Go to |
|---|---|
| Which LSMs does distribution X start, and in which order? | 25.9 [Table B](25.9-master-compatibility-matrix.md#table-b--lsm-stack-selinux-apparmor-lockdown); item 3 of the family page |
| Does lockdown engage automatically under Secure Boot? | [25.2 §3.3](25.2-red-hat-family.md#33-lockdown-when-secure-boot-is-on-an-out-of-tree-patch), [25.3 §3.3](25.3-suse-family.md#33-lockdown-secure-boot-and-the-suse-keys), 25.1 item 5 |
| Shim, MOK and the 2026 Microsoft CA rollover | [25.2 §3.4](25.2-red-hat-family.md#34-secure-boot-chain-keyrings-and-the-2026-microsoft-ca-rollover); [17 Secure Boot](../17-secure-boot/README.md) |
| Signing a DKMS/akmods/KMP module for my distribution | [25.2 §3.5](25.2-red-hat-family.md#35-module-signing-kmod-packages-akmods-and-dkms), [25.3 §3.4](25.3-suse-family.md#34-module-signing-kmps-and-supported-modules), 25.1 item 7 |
| Kernel hardening `CONFIG_*` compared across vendors | [25.2 §3.1](25.2-red-hat-family.md#31-kernel-security-configuration-compared), [25.3 §3.1](25.3-suse-family.md#31-kernel-security-configuration-compared), 25.1 item 1; [03 Kernel hardening](../03-kernel-hardening/README.md) |
| Switching AppArmor to SELinux on SUSE | [25.3 §3.7](25.3-suse-family.md#37-switching-the-mac-apparmor-to-selinux-and-back) |
| Package name of a security tool on family Y | [25.10](25.10-package-name-map.md) |
| SCAP / CIS / STIG content per release | 25.9 [Table D](25.9-master-compatibility-matrix.md#table-d--sysctl-defaults-firewall-audit-compliance); [22 Compliance](../22-compliance/README.md) |
| Image-based products (Yocto, Buildroot, OpenWrt) | [25.6](25.6-embedded-and-build-systems.md) |
| GKI, AVB, Treble, minijail | [25.7](25.7-android-and-chromeos.md) |
| Read-only per-distribution checks and opt-in hardening | `../../scripts/distribution/`, `../../scripts/hardening/` |

## Verification log

| Section | Verified | Basis (summary of the section's own log) |
|---|---|---|
| 25.1 | 2026-12-10 | Debian kernel config packages (6.1, 6.12, 7.3), Ubuntu 7.0 headers, Kali 7.2 config, Raspberry Pi 6.18 headers, salsa `debian/6.12.121-1` patches, APT indexes of every distribution, release notes |
| 25.2 | 2026-12-10 | CentOS Stream c9s/c10s and Fedora dist-git configs, Oracle `linux-uek` uek7/uek8, AL2023 kernel RPMs, repository metadata, Red Hat/Oracle/AWS/Rocky/Alma docs |
| 25.3 | 2026-12-14 | SUSE kernel-source branches, OSS repositories, SLES 16.0/16.1 and Leap release notes, SSG products |
| 25.4 | 2026-12-10 | packages.gentoo.org, gentoo-kernel-config, Arch `config.x86_64`, security.archlinux.org, Manjaro mirrors, void-packages dotconfigs, Slackware `kernels/generic.s/config` |
| 25.5 | 2026-12-10 | Alpine aports and releases.json, nixpkgs 26.05/26.11 sources and release notes, Lanzaboote releases, Guix sources |
| 25.6 | 2026-12-10 | OpenWrt `.versions.json` and build sources, Yocto release wiki and layers, Buildroot `Config.in` |
| 25.7 | 2026-12-14 | source.android.com, ACK `gki_defconfig` (android16-6.12, android17-6.18), ChromeOS Flex docs, crdyboot source |
| 25.10 | 2026-12-14 | Package indexes of Debian 13, Ubuntu 24.04, Fedora 45/EPEL 10, CentOS Stream 10, openSUSE, Arch, Alpine edge, Void, Gentoo, nixpkgs |

**Measured host (lead, 2026-12):** a Debian 13 VM booted with UEFI Secure Boot ran kernel
`6.12.121+deb13-cloud-amd64`. `/sys/kernel/security/lsm` read
`lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm` and `/sys/kernel/security/lockdown`
showed `integrity` active. This matches the active list that 25.1 derived from `CONFIG_LSM` and confirms
the Debian lockdown-on-Secure-Boot patch on the cloud flavor. The generic `amd64` flavor was not measured.

**Cross-page consistency:** one conflict found (Arch `aide`: available per 25.4, AUR-only per 25.10); several
`[VERIFY]` items in 25.4 are resolved by 25.10's index checks. Details and the full list of open items are in
the [25.9 Verification log](25.9-master-compatibility-matrix.md#verification-log).

## References

- SPEC §3 (multi-distribution requirement), `prompts/MASTER_PROMPT_linux_kernel_security.md`.
- `os-release(5)`: https://www.freedesktop.org/software/systemd/man/latest/os-release.html
- Linux Security Module usage: https://docs.kernel.org/admin-guide/LSM/index.html
- `kernel_lockdown(7)`: https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html
- Tainted kernels: https://docs.kernel.org/admin-guide/tainted-kernels.html
- Kernel module signing: https://docs.kernel.org/admin-guide/module-signing.html
- Section reference lists: [25.1](25.1-debian-family.md#references), [25.2](25.2-red-hat-family.md#references), [25.3](25.3-suse-family.md#references), [25.4](25.4-independent-distributions.md#references), [25.5](25.5-minimal-and-declarative.md#references), [25.6](25.6-embedded-and-build-systems.md#references), [25.7](25.7-android-and-chromeos.md#references), [25.10](25.10-package-name-map.md#references).
