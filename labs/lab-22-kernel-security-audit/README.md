# Lab 22 — Read-only kernel security audit: text and JSON reports, exit codes, interpretation

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (runs on any kernel ≥ 4.x; checks absent on older kernels report SKIP) · **Distributions:** any (tested on Ubuntu 22.04.5 LTS with HWE kernel 6.8; intended for Debian 13, Ubuntu 24.04 LTS, Fedora, Rocky Linux 9/10 lab VMs) · **Tools:** bash ≥ 4.4, coreutils, python3 (verify.sh only), optional `scripts/audit/lks-audit` 1.0.0 · **Architectures:** x86_64, ARM64 (CPU vulnerability files differ per architecture) · **Maturity:** tested · **Verified:** 2026-12-14 by real runs of `audit.sh`, `run.sh` (both engines) and `verify.sh` on the lab host, and against admin-guide/kernel-parameters.txt, admin-guide/tainted-kernels.rst and admin-guide/sysctl/{kernel,fs,net,vm}.rst (v6.12)

**Lab card:** any lab VM (`debian13` recommended), or a real host, because the lab is read-only · 30 min · beginner to intermediate · SPEC §20.1, §20.4, §21, §24 (lab 22) · read-only (no `[LAB ONLY]` step); `[ROOT REQUIRED: none; root only removes SKIP results]`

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

- Audit the **running** kernel's security posture without changing anything: LSM stack, lockdown, taint, module signing, out-of-tree modules, weakening boot parameters, 21 hardening sysctls, and CPU vulnerability status.
- Produce a **human-readable** report and a **machine-readable JSON** report (schema `lks-lab22-audit/1`), the input of [lab 24](../lab-24-remediation-pipeline/README.md).
- Read **exit codes** the way CI does, and understand what a PASS proves and what it does not (SPEC §20.4: audit mode is separate from remediation mode, and a score is an indicator, not a certification).
- Compare the minimal lab script with the full toolkit [`scripts/audit/lks-audit`](../../scripts/audit/) (158 checks, text/JSON/CSV, score).

## 2. Prerequisites

- Nothing beyond a shell. A lab VM is recommended so that results match the other labs: `labs/common/vm/create-vm.sh --distro debian13 --name lab22`.
- Run once as an unprivileged user and once with `sudo` to see which checks need root (`net.core.bpf_jit_harden` is mode 0600).
- Background: [21 Audit](../../docs/21-audit/README.md) (toolkit architecture and check catalog), [03 Kernel hardening](../../docs/03-kernel-hardening/README.md), [lab 02](../lab-02-inspect-kernel-config/README.md) (build-time options, which this lab does not cover).

## 3. Required packages

| Distribution | Command |
|---|---|
| Debian 13 / Ubuntu 24.04 | `apt install bash coreutils python3` (all present in the cloud images) |
| Fedora / Rocky 9 / Rocky 10 | `dnf install bash coreutils python3` |
| openSUSE | `zypper install bash coreutils python3` |
| Arch | `pacman -S bash coreutils python` |
| Alpine | `apk add bash coreutils python3` (BusyBox `sh` is not enough: the scripts need bash arrays) |
| Gentoo | `emerge app-shells/bash sys-apps/coreutils dev-lang/python` |
| NixOS | `environment.systemPackages = [ pkgs.bash pkgs.coreutils pkgs.python3 ];` |

`systemd-detect-virt` (systemd) is optional: without it, the report says `Virt: unknown`.

## 4. Architecture

```mermaid
flowchart LR
  subgraph Sources["Kernel interfaces (read only)"]
    L[/sys/kernel/security/lsm<br/>/sys/kernel/security/lockdown/]
    T[/proc/sys/kernel/tainted<br/>/sys/module/*/taint/]
    M[/sys/module/module/parameters/sig_enforce/]
    C[/proc/cmdline/]
    S[/proc/sys/** 21 sysctls/]
    V[/sys/devices/system/cpu/vulnerabilities/*/]
  end
  R[run.sh] -->|scripts/audit/lks-audit present| LKS[lks-audit<br/>kernel+system+network<br/>158 checks, score]
  R -->|else| A[audit.sh<br/>~50 checks]
  Sources --> A
  Sources --> LKS
  A --> TXT[text report]
  A --> J[JSON lks-lab22-audit/1]
  J --> P[lab 24 planner<br/>remediation.type=sysctl]
  A --> X[exit 0 no FAIL / 1 FAIL / 2 usage]
```

Every check has a status of `PASS`, `WARN`, `FAIL`, `INFO` or `SKIP`. Sysctl checks carry a machine-readable remediation (`{"type":"sysctl","key":…,"value":…}`) and a `one_way` flag for settings that cannot be undone without a reboot (`kernel.kexec_load_disabled`).

## 5. Source code

| File | Role |
|---|---|
| `audit.sh` (264 lines, pre-existing; reviewed) | Self-contained read-only audit. `--json`, `--output FILE`, `--quiet`. `LKS_AUDIT_ROOT=DIR` reads `/proc` and `/sys` from a fixture tree (tests). |
| `run.sh` | Launcher: `--engine auto` prefers `../../scripts/audit/lks-audit` (workstream G) when present, else `audit.sh`; it maps `--json`/`--output`/`--quiet` to each engine's flags. |
| `verify.sh` | Tests the tooling: summary line, ≥ 30 checks, valid JSON, schema fields, exit code 1 if and only if there is a FAIL, usage error → 2, and the `/etc/sysctl*` and `/etc/modprobe.d` timestamps unchanged. |

Review of `audit.sh` (2026-12-14). It is `shellcheck -x` clean and needed two fixes: the executable bit, and the list of weakening boot parameters. That list contained `efi=disable_early_pci_dma`, which is a **hardening** option (it clears bus-master on PCI bridges in the EFI stub), and `slab_nomerge=0` / `page_poison=0`, which are not valid forms. It now flags `efi=no_disable_early_pci_dma` and `slab_merge` instead (kernel-parameters.txt, v6.12). Taint decoding follows tainted-kernels.rst: bits P(0) F(1) … E(13). FAIL is reserved for P, F, R, O and E (proprietary, forced load, forced unload, out-of-tree, unsigned).

## 6. Configuration

No configuration file. The sysctl table at the top of the `SYSCTLS=( … )` array in `audit.sh` is the policy: `key|op|threshold|recommended|severity|one_way`. `op` is `eq` or `ge`; a check passes at the threshold, and the remediation proposes the *recommended* value (for example `kernel.kptr_restrict` passes at 1, and 2 is recommended). Failures of `high` severity are FAIL, the rest are WARN. Edit the table to express your baseline (CIS, ANSSI, KSPP); [22 Compliance](../../docs/22-compliance/README.md) maps these keys to controls.

## 7. Execution commands

```bash
cd labs/lab-22-kernel-security-audit
./run.sh                              # auto: lks-audit if present, else audit.sh
./run.sh --engine audit.sh            # the minimal script
./run.sh --engine audit.sh --quiet    # only WARN/FAIL/SKIP + summary
./run.sh --engine audit.sh --json --output /tmp/lab22.json
sudo ./run.sh --engine audit.sh       # as root: no SKIP for bpf_jit_harden
./run.sh --engine lks-audit --json -o /tmp/lks.json   # full toolkit report (lab 24 input)
echo "exit=$?"
./verify.sh
```

## 8. Expected output

A real run on the lab host on 2026-12-14 (Ubuntu 22.04.5 LTS, HWE kernel 6.8.0-149-generic, bare metal, uid 1000), trimmed: 17 CPU vulnerability lines are reduced to 3.

```text
$ ./run.sh --engine audit.sh
[lab] engine: audit.sh (read-only), uid 1000: some checks are SKIPPED without root
Kernel security audit (lab 22, read-only) — 2026-12-14T17:30:14Z
Kernel: 6.8.0-149-generic  Arch: x86_64  Distro: Ubuntu 22.04.5 LTS  Virt: none  UID: 1000

[INFO] KRN-001  Running kernel release                         6.8.0-149-generic
[PASS] LSM-001  A major MAC LSM is active                      lockdown,capability,landlock,yama,apparmor
[PASS] LSM-002  Landlock is in the LSM list                    lockdown,capability,landlock,yama,apparmor
[PASS] LSM-003  Yama is in the LSM list                        lockdown,capability,landlock,yama,apparmor
[PASS] LCK-001  Kernel lockdown mode                           integrity (none [integrity] confidentiality)
[FAIL] TNT-001  Kernel taint flags                             4097 (PO)
[PASS] MOD-001  Module signature enforcement (sig_enforce)     Y
[PASS] MOD-002  No unsigned modules loaded                     none
[WARN] MOD-003  No out-of-tree modules loaded                  nvidia_drm nvidia_modeset nvidia nvidia_uvm v4l2loopback
[INFO] CMD-001  Kernel command line                            BOOT_IMAGE=/vmlinuz-6.8.0-149-generic root=/dev/mapper/vgubuntu-root ro quiet splash vt.handoff=7
[PASS] CMD-002  No security-weakening boot parameters          none
[PASS] SYS-001  sysctl kernel.kptr_restrict                    1
[PASS] SYS-003  sysctl kernel.unprivileged_bpf_disabled        2
[PASS] SYS-004  sysctl kernel.perf_event_paranoid              4
[WARN] SYS-006  sysctl kernel.kexec_load_disabled              0
[WARN] SYS-013  sysctl dev.tty.ldisc_autoload                  1
[SKIP] SYS-015  sysctl net.core.bpf_jit_harden                 not readable (needs root)
[WARN] SYS-021  sysctl net.ipv6.conf.all.accept_redirects      1
[PASS] VUL-008  CPU vulnerability: reg_file_data_sampling      Mitigation: Clear Register File
[PASS] VUL-013  CPU vulnerability: spectre_v2                  Mitigation: Enhanced / Automatic IBRS; IBPB: conditional; PBRSB-eIBRS: SW sequence; BHI: BHI_DIS_S
[PASS] VUL-017  CPU vulnerability: vmscape                     Mitigation: IBPB before exit to userspace

Summary: 41 PASS, 4 WARN, 1 FAIL, 2 INFO, 1 SKIP
$ echo $?
1
```

JSON from the same run (excerpt):

```json
{
  "schema": "lks-lab22-audit/1",
  "generated": "2026-12-14T17:30:14Z",
  "kernel": {"release": "6.8.0-149-generic", "version": "#149~22.04.1-Ubuntu SMP PREEMPT_DYNAMIC Wed Oct 28 20:58:45 UTC ", "arch": "x86_64"},
  "distro": "Ubuntu 22.04.5 LTS", "virt": "none", "uid": 1000,
  "checks": [
    {"id": "TNT-001", "category": "kernel", "severity": "high", "title": "Kernel taint flags", "status": "FAIL", "actual": "4097 (PO)", "expected": "0", "remediation": null, "one_way": false},
    {"id": "SYS-006", "category": "sysctl", "severity": "low", "title": "sysctl kernel.kexec_load_disabled", "status": "WARN", "actual": "0", "expected": "eq 1 (recommended 1)", "remediation": {"type":"sysctl","key":"kernel.kexec_load_disabled","value":"1"}, "one_way": true}
  ],
  "summary": {"pass": 41, "warn": 4, "fail": 1, "info": 2, "skip": 1}
}
```

Full toolkit on the same host (`./run.sh --quiet`, engine `lks-audit`, exit code **2** = at least one high/critical FAIL): the final lines were

```text
== summary ==
checks 158: PASS 79, FAIL 43, WARN 12, INFO 9, SKIPPED 10, N/A 5, ERROR 0
security score: 75.8/100 (coverage 91.0% of weighted checks)
The score is an operational indicator for trend tracking, not a certification or a compliance result.
```

How to read it: taint `4097` = 4096 (`O`, out-of-tree module) + 1 (`P`, proprietary module): the NVIDIA driver. With `sig_enforce=Y`, these modules are signed with an enrolled MOK, so `MOD-002` passes even though the kernel is tainted. `lockdown=integrity` and `sig_enforce=Y` come from Secure Boot on Ubuntu, not from the command line.

## 9. Verification

Real `./verify.sh` output on the lab host (2026-12-14):

```text
[PASS] text report has the summary line
[PASS] at least 30 checks reported
[PASS] JSON report parses
[PASS] JSON follows lks-lab22-audit/1
[PASS] exit code 1 iff at least one FAIL
[PASS] text and JSON runs agree on exit code
[PASS] unknown option exits 2
[PASS] sysctl/modprobe config untouched by audit

All checks passed.
```

Spot-check individual findings by hand: `cat /proc/sys/kernel/tainted`, `cat /sys/module/*/taint | sort | uniq -c`, `sysctl kernel.kexec_load_disabled`, `cat /sys/kernel/security/lockdown`.

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `LSM-001 … SKIP securityfs not readable` | securityfs not mounted (minimal containers) | `mount -t securityfs none /sys/kernel/security` in the VM, or run on the host kernel |
| Many `SKIP … not present on this kernel` | Old kernel (for example `dev.tty.ldisc_autoload` needs 5.1+) | Expected; record the kernel version with the report |
| Different results in a container | `/proc/sys` is the host's kernel, partly read-only/namespaced | Audit the host or a VM, not a container |
| `run.sh` picks lks-audit, but you want audit.sh | `scripts/audit/lks-audit` exists | `--engine audit.sh` |
| `permission denied: ./audit.sh` | Checkout lost the executable bit | `bash audit.sh` or `chmod +x audit.sh` |
| JSON consumers break on `version` | `uname -v` ends with a space on some builds | Trim in the consumer; the field is informational |

## 11. Cleanup

None needed: the lab is **read-only**, so there is no `cleanup.sh`. The only artefacts are the report files you named with `--output`; delete them by hand.

## 12. Security analysis

- **What the audit proves:** the current *runtime* values. It does not prove persistence (a sysctl set by hand is lost at reboot; check `/etc/sysctl.d/` and lab 24), build-time options (lab 02, `lks-audit` KCF checks), or that a mitigation is effective (a `Mitigation:` string is the kernel's self-report).
- **Read-only by design (SPEC §20.4).** Mixing audit and remediation in one tool makes every audit run a change event and breaks CI trust. Here, remediation lives in lab 24 and `scripts/hardening/`, which need an explicit `--apply`.
- **Severity is contextual.** A `FAIL` on taint from a signed proprietary GPU driver is a policy decision on a workstation and a red flag on a server. `kexec_load_disabled=1` is one-way, so it is WARN and is never auto-remediated.
- **Evasion:** root can change any value right after the audit. Continuous assurance needs measurement (IMA, lab 21), auditing of changes (lab 19 auditd rules on `/proc/sys` writes and `sysctl` executions), and drift detection (lab 24 re-audit).
- **Trust in the tool:** run it from a read-only, verified checkout (git tag signature, or a package). A compromised kernel can lie to any user-space audit.

## 13. Further exercises

1. Run the audit as a user and as root, then `diff` the two JSON reports with `jq -S`. List every check that depends on privilege and explain why (file modes in `/proc/sys`).
2. Add a check for `kernel.io_uring_disabled` (6.6+) and `kernel.unprivileged_userns_clone` (Debian/Ubuntu patch, not upstream) with SKIP on kernels without them. Mark the vendor-only key in the title.
3. Create a fixture tree (`LKS_AUDIT_ROOT=/tmp/fx`) that reproduces a weak host (taint 8192, `nokaslr`, `kptr_restrict=0`) and turn `verify.sh` into a regression test.
4. Map each sysctl to CIS Debian / ANSSI BP-028 identifiers ([22.2](../../docs/22-compliance/22.2-control-mappings.md)) and add a `controls` array to the JSON.
5. Compare with `lynis audit system` and `oscap xccdf eval` (lab 20): which findings overlap, and which are unique to a kernel-centric audit?

## Verification log

- Real runs on 2026-12-14 on the lab host (Ubuntu 22.04.5, 6.8.0-149-generic, not a VM): `audit.sh` text and JSON (rc 1, 41/4/1/2/1), `run.sh --engine audit.sh --quiet` (rc 1), `run.sh --quiet` via lks-audit (rc 2, 158 checks), `verify.sh` (8/8 PASS), `run.sh --dry-run`. `shellcheck -x -P .` is clean on all three scripts.
- `audit.sh` changes: the executable bit, and the weakening-parameter list (`efi=disable_early_pci_dma` → `efi=no_disable_early_pci_dma`, `slab_nomerge=0` → `slab_merge`, `page_poison=0` dropped). Checked against kernel-parameters.txt v6.12.
- **Not run:** a Debian 13 VM, or as root (the `bpf_jit_harden` SKIP disappears as root).
- No open `[VERIFY]` items.

## References

- Kernel parameters: https://docs.kernel.org/admin-guide/kernel-parameters.html
- Tainted kernels: https://docs.kernel.org/admin-guide/tainted-kernels.html
- sysctl documentation (kernel, fs, net, vm): https://docs.kernel.org/admin-guide/sysctl/index.html
- CPU vulnerability sysfs ABI: https://docs.kernel.org/admin-guide/hw-vuln/index.html
- Kernel lockdown: https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html
- KSPP recommended settings: https://kspp.github.io/Recommended_Settings
- ANSSI, *Recommandations de configuration d'un système GNU/Linux* (BP-028): https://cyber.gouv.fr/publications/recommandations-de-securite-relatives-un-systeme-gnulinux
