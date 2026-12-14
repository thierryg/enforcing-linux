# Lab 20 — OpenSCAP and the SCAP Security Guide: CIS and ANSSI-BP-028 assessment, reports, generated remediation

> **Kernel baseline:** kernel-independent (user-space compliance scanning; some rules read kernel state such as sysctls, modules and mount options) · **Distributions:** Rocky Linux 9 (openscap 1.3.16, SSG 0.1.83) / 10 (openscap 1.4.6, SSG 0.1.83), Fedora 45 (SSG 0.1.82), Debian 13 (openscap 1.4.2, content from upstream SSG 0.1.83), Ubuntu 24.04 LTS (openscap 1.3.9, content from upstream SSG 0.1.83 or Ubuntu Pro USG) · **Tools:** oscap (openscap-scanner), scap-security-guide / ComplianceAsCode content, optional Ansible · **Architectures:** x86_64, ARM64 · **Maturity:** stable · **Verified:** 2026-12-14 by running `run.sh` + `verify.sh` in `rockylinux:9` and `debian:trixie` containers, `oscap` evaluations in `ubuntu:24.04`, package file lists for Debian 13, Ubuntu 24.04, Rocky 9/10 and Fedora 45, and the ComplianceAsCode v0.1.83 release assets

**Lab card:** VM `rocky9` or `rocky10` (best content coverage), then `debian13` and `ubuntu2404` · 45 min (assessment), +30 min (remediation) · intermediate · SPEC §15.5, §20, §21, §24 (lab 20) · `[LAB ONLY]` `[ROOT REQUIRED: many OVAL checks read root-only files; --remediate rewrites system configuration]`

## Contents

1. [Objectives](#1-objectives)
2. [Prerequisites](#2-prerequisites)
3. [Required packages](#3-required-packages)
4. [Architecture](#4-architecture)
5. [Source code](#5-source-code)
6. [Configuration](#6-configuration)
7. [Execution commands](#7-execution-commands)
8. [Expected output](#8-expected-output)
9. [Verification](#9-verification)
10. [Troubleshooting](#10-troubleshooting)
11. [Cleanup](#11-cleanup)
12. [Security analysis](#12-security-analysis)
13. [Further exercises](#13-further-exercises)

## 1. Objectives

- Find the **right data stream** for each distribution and release, and learn why a mismatched one silently produces nothing but `notapplicable`.
- Inspect content with `oscap info`, then evaluate a **CIS** or **ANSSI-BP-028** profile with `oscap xccdf eval`, producing XCCDF results, an ARF report and an **HTML report**.
- Generate **bash** and **Ansible** remediation for the failed rules only with `oscap xccdf generate fix --result-id`, and review it instead of running it blindly.
- Apply remediation only in a disposable VM, only with `--remediate`, and re-assess.
- State precisely **what an automated scan cannot prove**.

## 2. Prerequisites

- VM: `labs/common/vm/create-vm.sh --distro rocky9 --name lab20`. Snapshot it (or plan to destroy it) before any `--remediate` run: CIS and ANSSI remediation changes sshd, PAM, password policy, sysctls, mount options, audit rules, and can lock out the `lab` user (for example by requiring password aging or disabling some SSH settings).
- Debian 13 and Ubuntu 24.04: outbound HTTPS to `github.com` for the upstream content zip (about 213 MB), or a copy you place with `--content`.
- Background: [docs/21 compliance](../../docs/21-compliance-baselines/README.md) and [docs/16 user-space hardening](../../docs/16-userspace-hardening/README.md) (OpenSCAP section), [scripts/audit/lks-audit](../../scripts/audit/).

## 3. Required packages

| Distribution | Packages | Data stream for the running release | Source |
|---|---|---|---|
| Rocky 9 | `dnf install openscap-scanner scap-security-guide` | `/usr/share/xml/scap/ssg/content/ssg-rl9-ds.xml` (also `ssg-rhel9-ds.xml`) | package 0.1.83 (Rocky rebuild) |
| Rocky 10 | `dnf install openscap-scanner scap-security-guide` | `ssg-rl10-ds.xml` (also `ssg-rhel10-ds.xml`) | package 0.1.83 |
| AlmaLinux 9 | same | `ssg-almalinux9-ds.xml` | package |
| Fedora 45 | `dnf install openscap-scanner scap-security-guide` | `ssg-fedora-ds.xml` (CIS profiles marked DRAFT) | package 0.1.82 |
| Debian 13 | `apt install openscap-scanner curl unzip` | `ssg-debian13-ds.xml` from the ComplianceAsCode 0.1.83 release zip | **not packaged**: `ssg-debian` 0.1.76 in trixie ships only `ssg-debian11-ds.xml` and `ssg-debian12-ds.xml` |
| Ubuntu 24.04 | `apt install openscap-scanner curl unzip` | `ssg-ubuntu2404-ds.xml` from the 0.1.83 zip | **not packaged** for 24.04 in noble: `ssg-debderived` 0.1.71 stops at `ssg-ubuntu2204-ds.xml`. Canonical's supported route is **USG** (Ubuntu Pro): `sudo pro enable usg && sudo apt install usg && sudo usg audit cis_level1_server` (reports in `/var/lib/usg/`) |
| openSUSE | `zypper install openscap-utils scap-security-guide` `[VERIFY]` | `ssg-opensuse-ds.xml` / `ssg-sle15-ds.xml` | package |

The trixie `ssg-debderived` 0.1.76 package does contain `ssg-ubuntu2404-ds.xml` (with DRAFT CIS profiles), which is another source for Ubuntu 24.04 content. `run.sh` uses the upstream zip for both Debian 13 and Ubuntu 24.04 and verifies it against the published `.sha512`.

Profiles verified with `oscap info --profiles` (short ids; prefix `xccdf_org.ssgproject.content_profile_`):

| Data stream | CIS | ANSSI-BP-028 | Others |
|---|---|---|---|
| `ssg-rl9-ds.xml` (0.1.83) | `cis` (L2 server), `cis_server_l1`, `cis_workstation_l1`, `cis_workstation_l2` | `anssi_bp28_minimal`, `_intermediary`, `_enhanced`, `_high` | `stig`, `stig_gui`, and more |
| `ssg-debian13-ds.xml` (0.1.83) | `cis_level1_server`, `cis_level1_workstation`, `cis_level2_server`, `cis_level2_workstation` | `anssi_bp28_minimal` … `_high` | `standard` |
| `ssg-ubuntu2404-ds.xml` (0.1.83) | `cis_level1_server`, `cis_level1_workstation`, `cis_level2_server`, `cis_level2_workstation` | — | `stig` (Canonical Ubuntu 24.04 STIG V1R6) |
| `ssg-fedora-ds.xml` (0.1.82) | `cis`, `cis_server_l1`, `cis_workstation_l1`, `cis_workstation_l2` (DRAFT) | — | `cusp_fedora`, `ospp`, `pci-dss`, `standard` |

## 4. Architecture

```mermaid
flowchart LR
  subgraph CONTENT["SCAP source data stream ssg-<product>-ds.xml"]
    X["XCCDF benchmark<br/>rules, profiles (CIS, ANSSI, STIG),<br/>fixes: bash, ansible, kickstart, blueprint"]
    O["OVAL definitions<br/>machine-checkable tests"]
    CPE["CPE platform checks<br/>'is this Rocky 9? a machine, not a container?'"]
  end
  X --> E["oscap xccdf eval --profile P"]
  O --> E
  CPE --> E
  SYS[(running system:<br/>files, packages, sysctls,<br/>services, mounts)] --> E
  E --> R["results.xml (XCCDF TestResult)<br/>pass / fail / notapplicable / notchecked / error"]
  E --> A["arf.xml (Asset Reporting Format)"]
  E --> H["report.html"]
  R --> G["oscap xccdf generate fix --result-id<br/>failed rules only"]
  G --> FB[fix.sh] & FA[fix.yml]
  FB & FA -.->|"--remediate, in the VM only"| SYS
```

The CPE check is the trap: each rule is applicable only on its product's platform (and many only on a "machine", not in a container). A Debian 12 data stream evaluated on Debian 13 does not fail, it reports every rule `notapplicable`, and a naive reader sees "0 failures".

## 5. Source code

| File | Role |
|---|---|
| [`run.sh`](run.sh) | Detects the distribution, installs `openscap-scanner` (+ SSG where packaged), selects or downloads and checksums the data stream, checks the profile exists, evaluates it, prints the result counts and score, generates bash and Ansible fixes for the failed rules. `--remediate` adds `oscap xccdf eval --remediate` and a re-assessment. Options: `--profile`, `--content`, `--upstream`, `--list-profiles`. |
| [`verify.sh`](verify.sh) | 8 read-only checks on the artifacts: results parse, score, rules evaluated, not all `notapplicable`, HTML, ARF, `bash -n fix.sh`, playbook. |
| [`cleanup.sh`](cleanup.sh) | Deletes `/root/lks-lab20`. Cannot undo a remediation. |

Core commands that `run.sh` wraps:

```bash
DS=/usr/share/xml/scap/ssg/content/ssg-rl9-ds.xml
oscap info "$DS"                                  # streams, checklists, profiles, CPE dictionaries
oscap info --profiles "$DS"
oscap info --profile anssi_bp28_minimal "$DS"     # title and description of one profile
oscap xccdf eval --profile anssi_bp28_minimal \
     --results results.xml --results-arf arf.xml --report report.html "$DS"
oscap xccdf generate fix --fix-type bash --result-id \
     xccdf_org.open-scap_testresult_xccdf_org.ssgproject.content_profile_anssi_bp28_minimal \
     --output fix.sh results.xml                  # only rules that failed
oscap xccdf generate fix --fix-type ansible --profile anssi_bp28_minimal --output all.yml "$DS"   # whole profile
oscap xccdf generate report results.xml > report-again.html
```

`oscap xccdf eval` exit status: **0** all evaluated rules passed, **2** at least one rule failed (normal), **1** error. `run.sh` treats 2 as success.

## 6. Configuration

- **Profile choice:** CIS Level 1 Server is the usual baseline; Level 2 adds controls with operational impact (separate partitions, audit `-e 2`, AIDE). ANSSI-BP-028 (*Recommendations for configuring a GNU/Linux system*, v2.0) has four cumulative levels: minimal, intermediary, enhanced, high. DISA STIG is the US DoD baseline.
- **Tailoring:** do not edit the data stream. Create a tailoring file (`autotailor` from `openscap-utils`, present in Debian 13 and Rocky 9, or SCAP Workbench), deselect rules or change variables (for example `var_password_pam_minlen`), and pass `--tailoring-file tailoring.xml --profile <tailored_id>`.
- **Content version:** use the content shipped for the minor release you run (Red Hat's guidance for RHEL), or a recent upstream release for Debian/Ubuntu. `LKS_SSG_VERSION` selects another upstream release.
- **Output directory:** `LKS_LAB20_DIR` (default `/root/lks-lab20`).

## 7. Execution commands

```bash
cd ~/enforcing-linux/labs/lab-20-openscap
sudo ./run.sh --dry-run                                   # plan only
sudo ./run.sh --list-profiles
sudo ./run.sh                                             # default profile: cis_server_l1 (Rocky/RHEL/Fedora), cis_level1_server (Debian/Ubuntu)
sudo ./run.sh --profile anssi_bp28_minimal
sudo ./verify.sh --profile anssi_bp28_minimal
# copy the HTML report to the host
labs/common/vm/ssh-vm.sh lab20 sudo cat /root/lks-lab20/report-anssi_bp28_minimal.html > report.html
# remediation: VM only, after a snapshot
sudo ./run.sh --profile anssi_bp28_minimal --remediate
# alternative: review, then apply the generated playbook
ansible-playbook -i localhost, -c local /root/lks-lab20/fix-anssi_bp28_minimal.yml --check --diff
```

## 8. Expected output

Recorded with `run.sh --i-am-in-a-lab-vm --profile anssi_bp28_minimal` in a `rockylinux:9` container (SSG 0.1.83, openscap 1.3.16):

```text
[lab] distribution rocky 9.x -> product rl9, profile xccdf_org.ssgproject.content_profile_anssi_bp28_minimal
[lab] data stream: /usr/share/xml/scap/ssg/content/ssg-rl9-ds.xml
Document type: Source Data Stream
Stream: scap_org.open-scap_datastream_from_xccdf_ssg-rhel9-xccdf.xml
[lab] evaluating anssi_bp28_minimal (several minutes)
[lab] evaluation complete, some rules failed (oscap exit 2: expected)
result          count
fail            2
notapplicable   24
notchecked      1
pass            13
score          89.583336
[lab] generating remediations for the FAILED rules only (nothing is applied)
[lab] assessment only. To apply fixes in this VM: sudo ./run.sh --profile anssi_bp28_minimal --remediate
```

The generated `fix-anssi_bp28_minimal.sh` contained 2 `# BEGIN fix` blocks (one per failed rule) and passed `bash -n`; the profile-wide script contained 40. The Rocky data stream is the RHEL 9 benchmark rebuilt with Rocky CPEs (the stream id still says `ssg-rhel9-xccdf`).

Debian 13 (`debian:trixie` container, openscap 1.4.2):

| Data stream, profile | pass | fail | notapplicable | notchecked |
|---|---|---|---|---|
| packaged `ssg-debian12-ds.xml` 0.1.76, `anssi_bp28_minimal` | 0 | 0 | **35** | 0 |
| upstream `ssg-debian13-ds.xml` 0.1.83, `anssi_bp28_minimal` | 15 | 2 | 18 | 1 |
| upstream `ssg-debian13-ds.xml` 0.1.83, `cis_level1_server` (score 94.53, 10 s) | 154 | 6 | 266 | 0 |

Ubuntu 24.04 (`ubuntu:24.04` container, openscap 1.3.9), upstream `ssg-ubuntu2404-ds.xml`, `cis_level1_server`: 132 pass, 6 fail, 270 notapplicable.

In a VM the `notapplicable` share is much smaller and `fail` much larger: in containers, every rule restricted to the `machine` platform (bootloader, partitions, kernel modules, auditd, services) is skipped.

## 9. Verification

```bash
sudo ./verify.sh                      # newest assessment
sudo ./verify.sh --profile cis_server_l1
```

Recorded: 8/8 PASS after the Rocky 9 and Debian 13 container runs (`pass=13 fail=2 notapplicable=24 notchecked=1 error=0` and `pass=154 fail=6 notapplicable=266`). The check "not every rule notapplicable" catches the wrong-content trap from section 4.

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Every rule `notapplicable` | Data stream for another product or release (for example `ssg-debian12-ds.xml` on Debian 13), or the scan runs in a container. Use the matching content (`--upstream`, `--content`). |
| `No such file` for `ssg-rl9-ds.xml` | `scap-security-guide` not installed, or a RHEL-family rebuild with another product name: `ls /usr/share/xml/scap/ssg/content/`. |
| `OpenSCAP Error: Unable to open file: '/usr/share/openscap/cpe/openscap-cpe-dict.xml'` during `generate fix` (Debian 13) | Debian's `openscap-common` does not ship that dictionary; the fix generation still succeeds (seen during validation). |
| `WARNING: Datastream component ... points out to the remote 'https://www.debian.org/security/oval/...'` | The data stream references remote OVAL (vulnerability) content. Add `--fetch-remote-resources` if the VM may download it; otherwise those checks are skipped. |
| Profile not found | Wrong short id for this product (Rocky `cis_server_l1` vs Debian/Ubuntu `cis_level1_server`): `run.sh --list-profiles`. |
| Evaluation very slow | Rules that walk the filesystem (world-writable files, unowned files, SUID audit) on large disks; normal on first runs. |
| Locked out after `--remediate` | Expected risk: PAM and SSH rules applied. Use the VM console, or revert the snapshot. |
| Score 100 but obvious gaps | The profile does not cover them, or rules were `notchecked`/`notapplicable`. Read the HTML report's rule list, not only the score. |

## 11. Cleanup

```bash
sudo ./cleanup.sh --dry-run
sudo ./cleanup.sh
```

Removes results, reports, fixes and the downloaded zip. Remediation is not reversible by script: revert the snapshot or destroy the VM (`labs/common/vm/destroy-vm.sh lab20`).

## 12. Security analysis

- **What a scan proves:** that, at scan time, the checked configuration items matched the benchmark's expected values on this host: file contents and permissions, package presence, sysctl values, service states, audit rules, mount options. It is repeatable, machine-readable (ARF for evidence) and maps rules to controls (each rule lists CIS, ANSSI, NIST SP 800-53, STIG references).
- **What it cannot prove:** that controls are effective (a correct sshd setting does not show that keys are well managed); procedural requirements (patch process, log review, incident response, physical security); rules marked `notchecked` (manual by design); state that changes after the scan; runtime behavior (an LSM in permissive mode for a moment, a kernel module loaded later); anything the content does not model, such as application-level configuration, network segmentation, or kernel hardening beyond sysctls and modules. A score is an **operational indicator, not a certification** (SPEC §20.4, §21). Compliance auditors still need evidence of processes.
- **Remediation risk:** generated fixes are generic. They can conflict with site configuration management, break authentication (PAM), remove packages, or require a reboot to take effect. Prefer the Ansible playbook with `--check --diff`, apply in a test VM, and re-scan. Never run `--remediate` on a production host from a lab script.
- **Supply chain of content:** content defines what "secure" means; verify it (distribution package signatures, or the release `.sha512` as `run.sh` does) and pin its version in audits so that results are comparable over time.
- Complements: [lab 19](../lab-19-auditd/README.md) (the audit rules SSG checks), [lab 22](../lab-22-kernel-security-audit/README.md) (kernel-side audit not covered by SSG), [lab 24](../lab-24-remediation-pipeline/README.md) (audit → plan → apply → re-audit).

## 13. Further exercises

1. Create a tailoring file that disables `partition_for_var_log_audit` and raises `var_password_pam_minlen` to 15; run with `--tailoring-file` and compare scores.
2. Evaluate `anssi_bp28_minimal` and `cis_server_l1` on the same Rocky VM and list the rules that only one of them contains (`oscap info --profile …` or the HTML reports).
3. Apply the generated Ansible playbook with `--check --diff`, classify each change as safe, disruptive or wrong for your site.
4. Run `oscap oval eval` with the distribution's OVAL vulnerability feed (Red Hat: `https://security.access.redhat.com/data/oval/v2/`; Debian: `https://www.debian.org/security/oval/`) and compare with `dnf updateinfo` / `debsecan`.
5. On Ubuntu 24.04 with an Ubuntu Pro token, run `usg audit cis_level1_server` and compare with the upstream content results.
6. Scan a container image without running it: `oscap-podman <image> xccdf eval …` (`oscap-podman` ships in `openscap-utils` on Debian 13 and Rocky 9).

## Verification log

- Rocky 9 container: `scap-security-guide-0.1.83-1.el9_9.rocky.0.1`, `openscap-scanner-1.3.16`; files `ssg-rhel9-ds.xml`, `ssg-rl9-ds.xml`; profiles listed in section 3; full `run.sh` + `verify.sh` run (8/8 PASS); `generate fix` bash (2 fixes, `bash -n` OK) and ansible verified.
- Rocky 10: `scap-security-guide-0.1.83-1.el10_3.rocky.0.1` RPM file list from `dl.rockylinux.org` (contains `ssg-rl10-ds.xml`, `ssg-rhel10-ds.xml`, `rl10-playbook-*.yml`); `openscap-scanner-1.4.6` from the AppStream listing. Not executed.
- Debian 13 container: `ssg-debian` / `ssg-debderived` 0.1.76 file lists (no `debian13` content), packages.debian.org (ssg-debian 0.1.76-1, source `scap-security-guide`); upstream `ssg-debian13-ds.xml` extracted from the 0.1.83 zip, profiles listed, `run.sh --content` + `verify.sh` 8/8 PASS.
- Ubuntu 24.04 container: `apt-cache policy` (openscap-scanner 1.3.9, ssg-debderived 0.1.71), `.deb` file lists, evaluation of upstream `ssg-ubuntu2404-ds.xml`. USG: documentation.ubuntu.com (CIS audit page: `usg audit cis_level1_server`, reports in `/var/lib/usg/`).
- Fedora 45 container: `scap-security-guide-0.1.82-1.fc45`, `ssg-fedora-ds.xml` profiles.
- ComplianceAsCode v0.1.83 release assets and `.sha512` format checked through the GitHub API.
- `shellcheck -x` clean; `run.sh --dry-run`, `run.sh --dry-run --remediate`, `cleanup.sh --dry-run` rc=0 on the host; real run refused (not a VM). **Not run:** `--remediate` anywhere, the zip download path (URL and checksum file verified separately), any VM run.
- `openscap-utils` file lists (Debian 13 .deb, Rocky 9 `dnf provides`): `autotailor`, `oscap-podman`, `oscap-ssh`.
- Open items: `[VERIFY: openSUSE package names]`, `[VERIFY: record a VM run on rocky9 and debian13 for section 8]`.

## References

- OpenSCAP user manual: https://static.open-scap.org/openscap-1.3/oscap_user_manual.html
- oscap(8): https://github.com/OpenSCAP/openscap/blob/main/utils/oscap.8
- ComplianceAsCode (SCAP Security Guide) releases: https://github.com/ComplianceAsCode/content/releases
- Red Hat, *Scanning the system for configuration compliance* (RHEL 10): https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/security_hardening/scanning-the-system-for-configuration-compliance
- Debian package `ssg-debian`: https://packages.debian.org/trixie/ssg-debian
- Ubuntu Security Guide, CIS audit: https://documentation.ubuntu.com/security/compliance/usg/cis-audit/
- ANSSI, *Recommendations for configuring a GNU/Linux system* (ANSSI-BP-028 v2.0): https://cyber.gouv.fr/publications/configuration-recommendations-gnulinux-system
- CIS Benchmarks: https://www.cisecurity.org/cis-benchmarks
- NIST, *SCAP specifications*: https://csrc.nist.gov/projects/security-content-automation-protocol
