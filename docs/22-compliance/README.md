# 22 — Compliance and Security Baselines

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked) · **Distributions:** Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10, Fedora, Rocky Linux, AlmaLinux, SUSE/openSUSE, Gentoo, Alpine, Yocto/Buildroot ·
> **Tools:** OpenSCAP (`oscap`) 1.3+, SCAP Security Guide (ComplianceAsCode), Ubuntu Security Guide (`usg`), `scripts/audit/lks-audit` · **Architectures:** x86_64, ARM64 · **Maturity:** frameworks stable; mappings partially verified ·
> **Verified:** 2026-12-10 against ComplianceAsCode content (`controls/anssi.yml`, CIS/STIG profiles), NIST CSRC, ISO, ANSSI and CMVP publication pages

## Contents

- [Overview](#overview)
- [Scope statement](#scope-statement)
- [Sections](#sections)
- [How the chapter fits together](#how-the-chapter-fits-together)
- [Security analysis](#security-analysis)
- [Distribution notes](#distribution-notes)
- [Verification log](#verification-log)
- [References](#references)

## Overview

Compliance frameworks translate risk management into checkable requirements. For a Linux host they fall into three layers:

| Layer | Examples | What it specifies | Typical evidence |
|---|---|---|---|
| Prescriptive technical baselines | CIS Benchmarks, DISA STIG, ANSSI-BP-028 | Concrete settings: sysctls, mount options, `sshd_config` directives, audit rules | Scanner results (XCCDF/ARF), configuration files |
| Control catalogs | NIST SP 800-53 Rev. 5, ISO/IEC 27001:2022 Annex A, SecNumCloud 3.2 | Control *objectives* (for example "least privilege", "flaw remediation") | Policies, procedures, records, *plus* technical evidence |
| Product assurance | Common Criteria (OSPP v4.3), FIPS 140-3 | Evaluated security functions of a specific product or cryptographic module version | Certificates, security targets, security policies, the configured operating mode |

A hardening setting such as `kernel.kptr_restrict = 2` appears in all three layers at once: as a concrete rule in a baseline, as evidence for a catalog control (NIST SC-xx/SI-xx, ISO A.8.x), and sometimes as part of an evaluated configuration. This chapter maps the checks of this project's audit toolkit (`scripts/audit/catalog.psv`, run by `scripts/audit/lks-audit`) to these frameworks, explains how to use OpenSCAP and the SCAP Security Guide, and gives per-distribution hardened baselines.

## Scope statement

> **Automated audits support but do not constitute compliance.**
>
> A passing `lks-audit` or `oscap xccdf eval` run is *evidence* about the technical configuration of one host at one point in time. Compliance with CIS, STIG, ANSSI, NIST SP 800-53, ISO/IEC 27001, SecNumCloud, Common Criteria or FIPS 140-3 is a determination made by the relevant assessor, auditor, authorizing official or certification body, over a defined scope, against the *official* version of the framework, and it includes organizational, procedural and physical controls that no scanner can observe. Nothing in this chapter is a certification, an attestation or legal advice. See [22.3](22.3-automated-audit-limits.md).

## Sections

| Section | Content |
|---|---|
| [22.1 Frameworks](22.1-frameworks.md) | CIS, DISA STIG, ANSSI-BP-028 v2.0, NIST SP 800-53/190/207/218, ISO/IEC 27001:2022, SecNumCloud 3.2, Common Criteria (OSPP), FIPS 140-3: structure, numbering, levels, versions. |
| [22.2 Control mappings](22.2-control-mappings.md) | Every `lks-audit` check that carries framework references, mapped to CIS (Ubuntu 22.04 / RHEL 9), STIG, ANSSI, NIST SP 800-53 and ISO/IEC 27001 A.8.x; per-module themes. |
| [22.3 Limits of automated audits](22.3-automated-audit-limits.md) | Configuration vs. process, point-in-time, unprivileged coverage, backports, compensating controls, false positives, evidence retention. |
| [22.4 OpenSCAP and the SCAP Security Guide](22.4-openscap-ssg.md) | Packages per family, `oscap info`, `oscap xccdf eval`, profile ids, remediation generation as a review artifact. |
| [22.5 Hardened baselines](22.5-hardened-baselines.md) | Debian, Ubuntu, RHEL, Fedora, Rocky, AlmaLinux, Gentoo, Alpine, embedded (Yocto/Buildroot): MAC, sysctl, cmdline, mounts, SSH, auditd, updates, tooling. |

## How the chapter fits together

```mermaid
flowchart LR
    F["Frameworks (22.1)<br/>CIS / STIG / ANSSI / NIST / ISO"] --> M["Control mappings (22.2)<br/>catalog.psv references"]
    M --> A["lks-audit<br/>(read-only, unprivileged first)"]
    M --> O["OpenSCAP + SSG (22.4)<br/>XCCDF profiles"]
    A --> E["Evidence: JSON/CSV report,<br/>ARF/HTML, hashes, dates"]
    O --> E
    E --> L["Limits and auditor review (22.3)"]
    B["Hardened baselines (22.5)"] --> A
    B --> O
    L --> D["Compliance determination<br/>(human assessor, defined scope)"]
```

Related chapters: [03 Kernel hardening](../03-kernel-hardening/), [04 LSM](../04-lsm/), [10 Network security](../10-network-security/), [16 User-space hardening](../16-userspace-hardening/), [21 Audit](../21-audit/), [23 Reference architectures](../23-reference-architectures/), [25 Distribution matrix](../25-distribution-matrix/).

## Security analysis

**What the chapter's tooling protects:** it detects configuration drift away from a declared baseline (kernel hardening sysctls, Kconfig, MAC state, SSH, PAM, mounts, update status) and produces repeatable, diffable evidence.

**What it does not protect:** it does not prove that a control *operates* over time (patch process, log review, incident response), it does not cover the application layer, and a scanner's own rule content can be wrong or lag behind the official benchmark text. Applying remediation blindly can break production (for example disabling `ip_forward` on a container host). See [22.3](22.3-automated-audit-limits.md).

## Distribution notes

- Debian and RHEL-family systems ship SCAP Security Guide content in their main repositories; Ubuntu's supported CIS/DISA-STIG tooling is `usg`, delivered through Ubuntu Pro. Arch, Alpine and Gentoo do not package SSG. Details in [22.4](22.4-openscap-ssg.md).
- Profile availability differs per product: ANSSI-BP-028 profiles exist for RHEL, Debian and several others in ComplianceAsCode, but not for every product. Always run `oscap info` against the datastream you will use.

## Verification log

| Claim | Source | Date | Status |
|---|---|---|---|
| Framework versions and dates (ANSSI-BP-028 v2.0, CIS, STIG, NIST, ISO 27001:2022, SecNumCloud 3.2, FIPS 140-3, OSPP v4.3) | See [22.1](22.1-frameworks.md#verification-log) | 2026-12-10 | Verified/partially verified as recorded there |
| Package names for SSG/OpenSCAP | See [22.4](22.4-openscap-ssg.md#verification-log) | 2026-12-10 | Debian/RHEL verified; SUSE `[VERIFY]` |
| Mapping ids in `catalog.psv` | See [22.2](22.2-control-mappings.md#verification-log) | 2026-12-10 | Ids ending in `?` are `[UNVERIFIED]` |

Open items: CC:2022 status `[VERIFY]`; SUSE SSG package name `[VERIFY]`; CIS v3.x section renumbering `[VERIFY]`.

## References

- ANSSI. *Recommandations de configuration d'un système GNU/Linux* (ANSSI-BP-028), v2.0, 3 Oct 2022. https://cyber.gouv.fr/publications/recommandations-de-securite-relatives-un-systeme-gnulinux
- ComplianceAsCode project. *content* repository. https://github.com/ComplianceAsCode/content
- OpenSCAP project. https://www.open-scap.org/
- Center for Internet Security. *CIS Benchmarks*. https://www.cisecurity.org/cis-benchmarks
- NIST. *SP 800-53 Rev. 5*. https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final
- ISO. *ISO/IEC 27001:2022*. https://www.iso.org/standard/27001
- Full list: [28 Bibliography](../28-bibliography/README.md) (fragment `22-compliance.md`).
