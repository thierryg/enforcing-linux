# Lab 24 — Automated remediation pipeline: audit, plan, dry-run, apply in a VM, re-audit, report

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (any kernel with `/proc/sys`; keys that are absent are planned as MANUAL) · **Distributions:** Debian 13 (reference), Ubuntu 24.04 LTS, Fedora, Rocky Linux 9/10 (all ship systemd-sysctl and `/etc/sysctl.d`) · **Tools:** bash, python3 ≥ 3.9, procps `sysctl`, lab 22 `audit.sh` or `scripts/audit/lks-audit` 1.0.0; optional ansible-core with the `ansible.posix` collection, GitHub Actions, OpenSCAP `oscap` 1.3+ · **Architectures:** x86_64, ARM64 · **Maturity:** tested (planner and dry runs on the host; apply only in a VM) · **Verified:** 2026-12-14 by real runs of `run.sh` (both engines, all stages up to dry-run), `verify.sh` and `cleanup.sh --dry-run` on the lab host, `ansible-playbook --syntax-check`, YAML parsing, and against sysctl.d(5), ansible.posix.sysctl docs and [22.4](../../docs/22-compliance/22.4-openscap-ssg.md)

**Lab card:** VM `debian13` (2 GiB RAM, 2 vCPUs); repeat with `rocky9` · 45 min · intermediate · SPEC §20.4, §21, §24 (lab 24) · `[LAB ONLY]` for `apply` · `[ROOT REQUIRED: writes /etc/sysctl.d and runtime sysctls]`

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

- Build a remediation loop that keeps **audit and remediation separate** (SPEC §20.4): a read-only audit produces JSON, a planner turns it into a reviewable plan, and only an explicit `--apply` inside a VM changes anything.
- Automate **one low-risk class only**: kernel sysctls, persisted as a single generated `/etc/sysctl.d/99-lks-lab24.conf`, idempotent (same input, same bytes) and with **rollback** of both the file and the runtime values.
- Route risky items (one-way settings, forwarding, router advertisements, user namespaces, io_uring) to a **MANUAL** list with a reason.
- **Re-audit** and produce a before/after **diff report**.
- Run the same plan through **Ansible** and in **CI** with a disposable VM, and compare with **`oscap xccdf generate fix`**.

## 2. Prerequisites

- VM: `labs/common/vm/create-vm.sh --distro debian13 --name lab24`, then copy the whole repository (the pipeline uses `scripts/audit/lks-audit` and its catalog when present): `tar -C "$REPO" -cf - . | labs/common/vm/ssh-vm.sh lab24 tar -C /home/lab -xf -`.
- Lab 22 done (the JSON schema `lks-lab22-audit/1` is explained there). Background: [21 Audit](../../docs/21-audit/README.md), [22.5 Hardened baselines](../../docs/22-compliance/22.5-hardened-baselines.md), [`scripts/hardening/remediate.sh`](../../scripts/hardening/) (the toolkit's broader remediation tool, dry-run by default).

## 3. Required packages

| Distribution | Command |
|---|---|
| Debian 13 / Ubuntu 24.04 | `apt install python3 procps` · optional `apt install ansible-core openscap-scanner ssg-debderived` (Debian 13: ansible-core 2.19, openscap-scanner 1.4.2) |
| Fedora / Rocky 9 / Rocky 10 | `dnf install python3 procps-ng` · optional `dnf install ansible-core openscap-scanner scap-security-guide` |
| openSUSE | `zypper install python3 procps` · optional `zypper install ansible-core openscap-utils scap-security-guide` `[VERIFY]` |
| Arch | `pacman -S python procps-ng` · optional `pacman -S ansible-core`; OpenSCAP from the AUR `[VERIFY]` |
| Alpine | `apk add bash python3 procps` (Alpine uses OpenRC `sysctl` service, which also reads `/etc/sysctl.d`) `[VERIFY]` |
| NixOS | not applicable: sysctls are declared in `boot.kernel.sysctl`; generate that attribute set from `plan.json` instead |

The `ansible.posix` collection: `ansible-galaxy collection install ansible.posix` (bundled with the full `ansible` package).

## 4. Architecture

```mermaid
flowchart LR
  A[audit<br/>lks-audit -m kernel,network -f json<br/>or lab 22 audit.sh --json] --> J[(audit-before.json)]
  J --> P["plan.py plan<br/>+ exclude.conf<br/>+ catalog.psv"]
  P --> PJ[("plan.json<br/>actions / manual / already_ok")]
  P --> D[(99-lks-lab24.conf<br/>deterministic)]
  D --> DR[dry-run<br/>diff -u vs installed]
  DR -->|"--apply + VM guard + root"| AP[apply<br/>record runtime values<br/>install -m 0644<br/>sysctl -p dropin]
  AP --> RB[("rollback/<br/>runtime.tsv, .prev")]
  AP --> RA[re-audit] --> J2[(audit-after.json)]
  J & J2 --> R[plan.py diff] --> MD[(report.md)]
  PJ -.same plan.-> ANS[ansible-sysctl.yml]
  CI["ci/github-actions.yml<br/>disposable KVM guest"] -.runs.-> A
  RB -. "cleanup.sh" .-> ROLL[restore values<br/>remove drop-in]
```

## 5. Source code

| File | Role |
|---|---|
| `run.sh` | Stages `audit`, `plan`, `dry-run`, `apply`, `reaudit`, `report`, `all`. `--apply` is required to change anything; `apply` calls `lks_require_lab_vm` and `lks_need_root` first, refuses to overwrite a drop-in it did not write, and is a no-op when the installed file is identical. `--engine auto` prefers `scripts/audit/lks-audit`. |
| `pipeline/plan.py` | Typed Python 3 planner. It reads both report schemas (lks-audit results are mapped to sysctl key/op/value through `scripts/audit/catalog.psv`), reads current values from `/proc/sys`, applies the exclusions, never "downgrades" a value the catalog accepts as an alternative (`alt=`, for example `rp_filter=2`), writes `plan.json` and the drop-in atomically, and renders the diff report. |
| `pipeline/exclude.conf` | Keys never automated, with the reason |
| `pipeline/ansible-sysctl.yml` | Optional: applies `plan.json` with `ansible.posix.sysctl` to a separate drop-in, after asserting `ansible_virtualization_role == "guest"` |
| `pipeline/ci/github-actions.yml` | Optional CI: static checks, KVM guest via `create-vm.sh`, `run.sh --apply all`, idempotence check, rollback, report artifact, VM destroyed `if: always()` |
| `verify.sh` | Read-only: planner tests on a synthetic report (idempotence, exclusions, one-way, absent key, diff, bad input); in the VM after apply, the installed file and the runtime values |
| `cleanup.sh` | Rollback: restores recorded runtime values, then removes the drop-in or restores its previous version; `--purge` deletes the work directory |

## 6. Configuration

- Work directory: `LKS_LAB24_DIR` (default `/var/tmp/lks-lab24`) holds the reports, the plan, the candidate drop-in and `rollback/`.
- Policy: `pipeline/exclude.conf`. Remove a line to automate that key, or add one to stop automating it. Checks with `"one_way": true` in the lab 22 schema are always manual.
- Precedence: systemd-sysctl applies `/etc/sysctl.d/*.conf` in lexical order, and the last setting of a key wins (sysctl.d(5)). `99-lks-lab24.conf` sorts before `99-sysctl.conf` (the Debian/Ubuntu link to `/etc/sysctl.conf`, where present), so a value an administrator put in `/etc/sysctl.conf` still wins. That is intentional: the re-audit then shows the conflict.

## 7. Execution commands

```bash
cd ~/labs/lab-24-remediation-pipeline
./run.sh all                      # audit + plan + dry-run; changes nothing (any host)
less /var/tmp/lks-lab24/plan.json
sudo ./run.sh --apply apply       # VM only: back up, install, sysctl -p
sudo ./run.sh reaudit && ./run.sh report
sudo ./run.sh --apply apply       # second time: "nothing to do" (idempotent)
sudo ./verify.sh
sudo ./run.sh --apply all         # the whole loop in one command
sudo ./cleanup.sh                 # rollback
```

Ansible (from the host, against the VM's forwarded SSH port), check mode first:

```bash
ansible-playbook -i '127.0.0.1,' -e ansible_port=<port> -u lab -b \
  pipeline/ansible-sysctl.yml -e plan=/var/tmp/lks-lab24/plan.json --check --diff
```

OpenSCAP comparison (lab 20 has the details):

```bash
oscap xccdf eval --profile anssi_bp28_minimal --results results.xml "$DS"
oscap xccdf generate fix --fix-type bash --result-id \
  xccdf_org.open-scap_testresult_xccdf_org.ssgproject.content_profile_anssi_bp28_minimal \
  --output fix.sh results.xml
oscap xccdf generate fix --fix-type ansible --profile anssi_bp28_minimal --output all.yml "$DS"
```

## 8. Expected output

A real dry run on the lab host on 2026-12-14 (Ubuntu 22.04.5, kernel 6.8, not a VM, `LKS_LAB24_DIR` in a scratch directory), lab 22 engine:

```text
$ ./run.sh --engine lab22 all
[lab] audit (lab22) -> …/audit-before.json (exit 1)
plan: 2 sysctl action(s), 1 manual, 0 already compliant
  dev.tty.ldisc_autoload: 1 -> 0  (SYS-013, low)
  net.ipv6.conf.all.accept_redirects: 1 -> 0  (SYS-021, low)
  MANUAL kernel.kexec_load_disabled: one-way setting (needs reboot to undo)
[lab] new file /etc/sysctl.d/99-lks-lab24.conf:
# generated by lab 24 run.sh from an audit report - do not edit by hand.
# Remove with labs/lab-24-remediation-pipeline/cleanup.sh (restores the previous state).
# SYS-013 (low) was 1
dev.tty.ldisc_autoload = 0
# SYS-021 (low) was 1
net.ipv6.conf.all.accept_redirects = 0
[plan] install -m 0644 …/99-lks-lab24.conf /etc/sysctl.d/99-lks-lab24.conf
[plan] sysctl -p /etc/sysctl.d/99-lks-lab24.conf
```

With the lks-audit engine (kernel and network modules) on the same host:

```text
plan: 6 sysctl action(s), 9 manual, 5 already compliant
  dev.tty.ldisc_autoload: 1 -> 0  (KSC-015, low)
  net.ipv4.conf.all.log_martians: 0 -> 1  (NSC-012, low)
  net.ipv4.conf.all.secure_redirects: 1 -> 0  (NSC-008, low)
  net.ipv4.conf.default.accept_redirects: 1 -> 0  (NSC-006, low)
  net.ipv4.tcp_rfc1337: 0 -> 1  (NSC-018, low)
  net.ipv6.conf.all.accept_redirects: 1 -> 0  (NSC-007, medium)
  MANUAL kernel.kexec_load_disabled: one-way until reboot; breaks kdump/kexec
  MANUAL kernel.unprivileged_userns_clone: breaks rootless containers, Flatpak, browser sandboxes
  …
  MANUAL net.ipv6.conf.default.accept_ra: breaks SLAAC on hosts that rely on router advertisements
```

The "5 already compliant" are WARNs whose current value is an accepted alternative (`kernel.kptr_restrict=1`, `kernel.sysrq=176`, `fs.protected_fifos=1`, `rp_filter=2` on `all` and `default`). The first planner version proposed changing them; that would have switched multi-homed hosts from loose to strict reverse-path filtering.

Real apply refused on the host, as designed:

```text
$ ./run.sh --engine lab22 --apply apply
[lab] ERROR: refusing to change state: systemd-detect-virt --vm reports 'none'.
```

In the VM, after `--apply`, `report.md` lists the planned checks under **Fixed** (for example `KSC-015 … FAIL -> PASS`), and the MANUAL items stay under **Still failing**. The VM run was not captured by this sub-author (see the Verification log).

## 9. Verification

Real `./verify.sh` output on the host (2026-12-14):

```text
[PASS] plan.py parses (Python 3 syntax)
[PASS] same report -> byte-identical drop-in
[PASS] exactly one automated action
[PASS] one-way, excluded and absent keys are MANUAL
[PASS] drop-in carries the lab header
[PASS] diff report lists the fixed check
[PASS] unsupported report format is rejected
[lab] no /etc/sysctl.d/99-lks-lab24.conf installed: apply-stage checks skipped (expected outside the VM)

All checks passed.
```

In the VM it adds "installed drop-in equals the planned one" and "runtime values match the drop-in". After a reboot, `sysctl -n <key>` must still show the planned values (persistence), and `sudo sysctl --system` must print the drop-in in its list.

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `refusing to change state` | Not a VM (or a container) | Run in the lab VM; `--dry-run` or no `--apply` to preview |
| `exists and was not written by this lab` | A foreign `99-lks-lab24.conf` | Move it away; the lab never overwrites it |
| Re-audit still FAIL for a key that was applied | A later file (`99-sysctl.conf`, a vendor file) or a service (NetworkManager, Docker, systemd-networkd for `rp_filter`/forwarding) resets it | `systemd-analyze cat-config sysctl.d`; fix at the source or exclude the key |
| `sysctl: cannot stat /proc/sys/...` during apply | Key absent (old kernel, module not loaded, for example `net.ipv6` with IPv6 disabled) | The planner marks absent keys MANUAL; re-plan on the target |
| Plan empty with lks-audit | Ran unprivileged: some checks SKIPPED | Audit with `sudo` in the VM |
| Ansible `assert` fails | `ansible_virtualization_role` is not `guest` | Expected outside a VM |

## 11. Cleanup

```bash
sudo ./cleanup.sh            # restore runtime values from rollback/runtime.tsv, remove or restore the drop-in
sudo ./cleanup.sh --purge    # also delete /var/tmp/lks-lab24
sudo sysctl --system         # optional: reload the remaining configuration
```

For the Ansible variant, delete `/etc/sysctl.d/99-lks-lab24-ansible.conf` and reboot (or restore the snapshot). The CI job destroys its VM in an `if: always()` step.

## 12. Security analysis

- **Blast radius by construction.** Only sysctls are automated, in one file the pipeline owns, with recorded prior values. One-way settings and settings with availability impact are never automated. Compare with `oscap xccdf generate fix`: its bash or Ansible output covers whole profiles (PAM, sshd, audit rules, mount options, services), so it is broader and more standardized but also far riskier to run unreviewed. Use it as a **change proposal** (22.4), not as a pipe into a shell.
- **Idempotence and drift.** A deterministic drop-in turns "apply" into a convergence step: running it again must change nothing, which the CI job asserts. The re-audit closes the loop and catches components that override sysctls at run time.
- **Trust boundaries.** The audit JSON is input: the planner accepts only known schemas, writes only `key = value` lines for keys present in `/proc/sys`, and the shell never `eval`s report content. A tampered report could still request a weakening value. Production pipelines sign reports, or run audit and plan in the same trusted job, and keep a human approval gate before apply.
- **Least privilege.** Audit and plan run unprivileged; only `apply` and `cleanup` need root, and only in the VM. In CI the runner is never remediated.
- **What it does not do.** It does not prove compliance (22.3), does not handle settings that need a reboot or a rebuild (kernel command line, Kconfig), and does not coordinate fleets. Use Ansible or your configuration management for that, fed by the same plan.

## 13. Further exercises

1. Add a second remediation class, kernel module blacklisting (`/etc/modprobe.d/` drop-in with `install <mod> /bin/false`), with the same idempotence and rollback guarantees, and decide which modules may be automated.
2. Emit the plan as a `boot.kernel.sysctl` Nix attribute set and as a `tuned` profile; compare the three persistence mechanisms.
3. Make the GitHub Actions job a matrix over `debian13`, `ubuntu2404` and `rocky9`, and upload the per-distribution diff reports.
4. Sign `audit-before.json` (minisign or `ssh-keygen -Y sign`) in the audit job and verify it in the plan job.
5. Run `oscap xccdf generate fix --fix-type ansible` for the ANSSI minimal profile, extract its sysctl tasks, and diff them against `plan.json`: which keys and values disagree, and why?
6. Port the pipeline to GitLab CI with a `when: manual` gate before the apply job.

## Verification log

- Host runs on 2026-12-14 (Ubuntu 22.04.5, 6.8, not a VM): `run.sh --engine lab22 all` (rc 0), `run.sh plan` with lks-audit, a second `plan` with an identical md5 (idempotent), `run.sh report`, `run.sh --dry-run --apply apply` (rc 0), real `--apply apply` refused (rc 1), `verify.sh` 7/7 PASS, `cleanup.sh --dry-run` rc 0 and the real `cleanup.sh` refused. `shellcheck -x -P .` is clean on all scripts; `python3 -m py_compile pipeline/plan.py` OK; `ansible-playbook --syntax-check` OK (ansible-core 2.17); both YAML files parse.
- Planner bug found and fixed during testing: accepted alternatives (`alt=`) were "remediated" to the primary value (for example `rp_filter` 2 → 1).
- **Not run:** apply, re-audit, report and rollback inside a VM; the Ansible play against a host; the GitHub Actions workflow; `oscap` (not installed on the host).
- Open items: `[VERIFY: openSUSE/Arch/Alpine package names and Alpine sysctl.d handling]`, `[VERIFY: GitHub-hosted runner KVM udev rule still required]`.

## References

- sysctl.d(5): https://www.freedesktop.org/software/systemd/man/latest/sysctl.d.html
- Kernel sysctl documentation: https://docs.kernel.org/admin-guide/sysctl/index.html
- ansible.posix.sysctl module: https://docs.ansible.com/ansible/latest/collections/ansible/posix/sysctl_module.html
- OpenSCAP user manual (`oscap xccdf generate fix`): https://static.open-scap.org/openscap-1.3/oscap_user_manual.html
- ComplianceAsCode / SCAP Security Guide: https://github.com/ComplianceAsCode/content
- GitHub Actions workflow syntax: https://docs.github.com/en/actions/writing-workflows/workflow-syntax-for-github-actions
- GitHub changelog, KVM on hosted Linux runners: https://github.blog/changelog/2024-04-02-github-actions-hardware-accelerated-android-virtualization-now-available/
