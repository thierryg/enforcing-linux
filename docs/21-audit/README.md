# 21 — Security Audit Toolkit and Kernel Vulnerability Management

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked; checks are version-gated down to 4.x) ·
> **Distributions:** Debian, Ubuntu, RHEL/Fedora/Rocky/Alma, SUSE, Arch, Gentoo, Alpine, Void, NixOS, embedded (detection for all SPEC §3 families) ·
> **Tools:** bash ≥ 4.4, Python ≥ 3.8 (tested 3.10), Go ≥ 1.18, rustc ≥ 1.70 (tested 1.75), GCC ≥ 9 (tested 11.4), shellcheck 0.11 ·
> **Architectures:** x86_64, ARM64 · **Maturity:** stable (toolkit 1.0.0) ·
> **Verified:** 2026-12-14 on Ubuntu 22.04.5 / 6.8.0-149-generic (unprivileged) and in 8 distribution containers; sources in each section's verification log

## Contents

| Section | Topic | SPEC |
|---|---|---|
| [21.1 Architecture](21.1-architecture.md) | Components, data flow, read-only contract, privilege model | §20, §20.4 |
| [21.2 Check catalog](21.2-check-catalog.md) | All 158 checks: id, severity, rationale, remediation, references (generated) | §20.1–20.3 |
| [21.3 Usage](21.3-usage.md) | Installation per distribution, command line, companions (Go, Rust, C), remediation | §20.4 |
| [21.4 Output formats and scoring](21.4-output-and-scoring.md) | Text/JSON/CSV, JSON schema, exit codes, the score and its limits | §20.4 |
| [21.5 CI usage and extending](21.5-ci-and-extending.md) | Pipelines, drift detection, adding a check, test suite | §20.4 |
| [21.6 Kernel vulnerability management](21.6-vulnerability-management.md) | CVE/CWE/CVSS/EPSS/KEV, the kernel CNA, stable/LTS, trackers, live patching | §19 |
| [21.7 CVE methodology](21.7-cve-methodology.md) | The 12-step method, worked examples, automation (`cve-check`) | §19 |

## Overview

The toolkit answers one operational question: *which kernel and system hardening controls are
actually in force on this host, right now?* It reads `/proc`, `/sys`, `/boot`, `/etc` and the
output of standard read-only tools, compares them with a catalog of 158 checks, and reports each one
as `PASS`, `FAIL`, `WARN`, `INFO`, `SKIPPED`, `NA` or `ERROR`, with a rationale, a remediation hint
and framework references (KSPP, kernel documentation, CIS, DISA STIG, ANSSI-BP-028, NIST SP 800-53,
ISO/IEC 27001). See [22 — Compliance](../22-compliance/README.md) for the control mappings.

```mermaid
flowchart LR
  subgraph audit["Audit mode (read-only, any user)"]
    L[lks-audit<br/>bash launcher] --> K[kernel.sh]
    L --> S[system.sh]
    L --> N[network-audit.sh]
    L --> D[detect.sh]
    C[(catalog.psv)] --> L
    P[lksaudit<br/>Python twin] --> C
    L --> R["render.sh<br/>text / JSON / CSV"]
    P --> R2[report.py]
  end
  R --> J[(report.json<br/>schema 1.0)]
  R2 --> J
  J --> G["lksdiff (Go)<br/>drift between runs"]
  J --> RM[remediate.sh<br/>dry-run plan]
  F["lks-fsscan (Rust)<br/>parallel SUID/WW/caps"] -.companion.-> S
  H["lks-procstatus (C)<br/>caps, NoNewPrivs, seccomp"] -.companion.-> L
  RM -->|--apply, root, typed confirmation<br/>LAB ONLY| HOST[(host)]
```

**Design rules (SPEC §20.4, CONTRIBUTING §5).**

1. *Audit never modifies the host.* Remediation is a separate program, dry-run by default.
2. *Unprivileged first.* Checks that need root report `SKIPPED (needs root: <reason>)` rather than
   failing, and coverage is reported next to the score.
3. *One catalog, two implementations.* Bash (zero dependencies beyond coreutils/iproute2) and
   Python (type-hinted, unit-tested) read the same `catalog.psv` and produce byte-compatible JSON;
   a parity test enforces identical statuses.
4. *Version- and distribution-aware.* Data-driven checks carry `arch=`, `minver=`, `maxver=` and
   `family=` constraints. Example: `CONFIG_DEBUG_CREDENTIALS` is evaluated only on kernels < 6.7,
   where it still exists (removed by commit `ae1914174a63`, merged for 6.7).
5. *The score is an operational indicator, not a certification* ([21.4](21.4-output-and-scoring.md#score)).

## Results on the lab host (unprivileged, 2026-12-14)

| Implementation | Checks | PASS | FAIL | WARN | INFO | SKIPPED | N/A | Score | Coverage | Wall time |
|---|---|---|---|---|---|---|---|---|---|---|
| bash `lks-audit` | 158 | 79 | 43 | 12 | 9 | 10 | 5 | 75.8 | 91.0 % | 38 s |
| python `lksaudit` | 158 | 79 | 43 | 12 | 9 | 10 | 5 | 75.8 | 91.0 % | 14 s |

The single high-severity failure is SYS-021 (no host firewall service; Docker manages its own
chains). The full logs are in [`status/validation-G.md`](../../status/validation-G.md).

## Security analysis

**What the toolkit demonstrates:** the *observable configuration state* at the time of the run
(sysctls, build configuration, LSM state, mount options, file modes, service state), with explicit
coverage reporting.

**What it does not demonstrate:**
- that a control is effective against a given attack;
- process controls (change management, reviews);
- history between runs (use `lksdiff` and scheduling for that);
- anything hidden from an unprivileged reader (sudoers, nftables rules, BPF programs, AppArmor
  profile modes);
- whether a vendor kernel contains a backported fix. Version-based CVE triage is a hint only
  ([21.7](21.7-cve-methodology.md)).

A root-level attacker can falsify every input the audit reads. For tamper-evident evidence, combine
it with IMA/EVM, remote attestation and off-host log shipping
([17 — Secure Boot](../17-secure-boot/README.md)).

## Distribution notes

Detection covers every family in SPEC §3 (`scripts/distribution/detect.sh`). Package-manager
specific checks (SYS-090…093) are implemented for apt, dnf/yum, zypper, pacman and apk, and report
`NA` elsewhere (Gentoo portage, Void xbps, NixOS, Guix, Yocto/Buildroot images, Android, ChromeOS).
Embedded images without bash can be audited offline with `--root /path/to/rootfs` from a build host.

## Verification log

| Claim | Source | Date | Status |
|---|---|---|---|
| CONFIG_DEBUG_CREDENTIALS removed for 6.7 | git.kernel.org `lib/Kconfig.debug?h=v6.6` vs `?h=v6.7`; commit ae1914174a63 | 2026-12-10 | verified |
| CONFIG_BPF_UNPRIV_DEFAULT_OFF added 5.13, default y in 5.16 | `kernel/bpf/Kconfig` at v5.13/v5.16; commit 8a03e56b253e | 2026-12-10 | verified |
| kernel.io_uring_disabled added in 6.6 | Documentation/admin-guide/sysctl/kernel.rst | 2026-12-10 | verified |
| x86 mitigation symbols renamed `CONFIG_MITIGATION_*` | lab host 6.8 config shows MITIGATION_RETPOLINE but PAGE_TABLE_ISOLATION; both spellings accepted | 2026-12-14 | verified on host; mainline rename version [VERIFY] |
| Toolkit results | `status/validation-G.md` | 2026-12-14 | tested |

## References

See [21.6](21.6-vulnerability-management.md#references), [22](../22-compliance/README.md) and
`docs/28-bibliography/fragments/21-22.md`. The primary references are the kernel admin-guide
(`Documentation/admin-guide/sysctl/`, `LSM/`, `tainted-kernels.rst`, `module-signing.rst`,
`hw-vuln/`), the KSPP recommended settings (<https://kspp.github.io/Recommended_Settings>) and
`systemd.exec(5)`.
