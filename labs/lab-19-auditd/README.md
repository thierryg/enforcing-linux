# Lab 19 — Linux audit: rules.d, both syscall ABIs, augenrules, ausearch/aureport, immutable mode

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (kernel audit subsystem, `CONFIG_AUDIT`, `CONFIG_AUDITSYSCALL`) · **Distributions:** Debian 13 (audit 4.0.2), Ubuntu 24.04 LTS (3.1.2), Rocky Linux 9 (3.1.5) / 10, Fedora (current) · **Tools:** auditd, auditctl, augenrules, ausearch, aureport, ausyscall · **Architectures:** x86_64 (b64 = x86_64, b32 = i386), ARM64 (b64 = aarch64, b32 = arm) · **Maturity:** stable · **Verified:** 2026-12-14 against auditctl(8), audit.rules(7), augenrules(8), ausearch(8), the linux-audit project, the RHEL 9 auditing guide; syscall names resolved with `ausyscall` for x86_64, i386, aarch64 and arm with audit 3.1.2, 3.1.5 and 4.0.2

**Lab card:** VM `debian13` or `rocky9` (1 GiB RAM, 1 vCPU) · 45 min · intermediate · SPEC §14, §15.5, §20.2, §21, §24 (lab 19) · `[LAB ONLY]` `[ROOT REQUIRED: audit rules are global kernel state (CAP_AUDIT_CONTROL)]`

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

- Write a persistent rules file in `/etc/audit/rules.d/` and compile and load it with `augenrules --load`.
- Audit **commands run as root by a logged-in human** (`euid=0`, `auid>=1000`), the identity databases, the sudo policy, **kernel module loading** (`init_module`, `finit_module`, `delete_module`), clock changes and mounts.
- Understand why every syscall rule exists **twice** (`-F arch=b64` and `-F arch=b32`), and what the login UID (`auid`) is.
- Find the events again with `ausearch -k` and summarize them with `aureport`.
- Weigh **immutable mode** (`-e 2`): what it protects, and why the lab does not enable it by default.
- Know the cost: syscall rules, backlog, lost records, failure modes.

## 2. Prerequisites

- VM: `labs/common/vm/create-vm.sh --distro debian13 --name lab19` (or `rocky9`), log in as `lab` with `labs/common/vm/ssh-vm.sh lab19`, then use `sudo`. Logging in sets your **login UID** through `pam_loginuid` (it is in the sshd and login PAM stacks of every distribution here). `sudo` does not change it, so the root commands of the lab are attributed to `lab` (auid 1000). A root shell from the VM console has auid 0, and the `auid>=1000` rules will not match it.
- No other tool owns the audit rules (on Rocky, nothing but auditd does by default; on Ubuntu, Ubuntu Pro USG/CIS tooling may install its own rules.d files: list `/etc/audit/rules.d/` first).
- Background: [docs/14 observability](../../docs/14-observability-tracing/README.md) and [docs/16 user-space hardening](../../docs/16-userspace-hardening/README.md) (auditd section).

## 3. Required packages

| Distribution | Command | audit userspace |
|---|---|---|
| Debian 13 | `apt install auditd` (adds `libaudit-common`; `audispd-plugins` for remote logging) | 4.0.2 |
| Ubuntu 24.04 | `apt install auditd` | 3.1.2 |
| Rocky 9 / 10, Fedora | `dnf install audit` (installed and enabled by default on Rocky) | 3.1.5 (Rocky 9), 4.2.1 (Rocky 10), 4.2.2 (Fedora 45) |
| openSUSE | `zypper install audit` | current |
| Arch | `pacman -S audit`; the kernel needs `audit=1` on the command line `[VERIFY: Arch kernel default]` | current |
| Alpine | `apk add audit` | current |

Versions were read on 2026-12-14 from the package databases of the Debian 13, Ubuntu 24.04, Rocky 9 and Fedora 45 container images and from the Rocky 10 BaseOS listing.

## 4. Architecture

```mermaid
flowchart LR
  subgraph US[User space]
    RD["/etc/audit/rules.d/*.rules<br/>10-base-config, 60-lks-lab19, 99-finalize"] -->|augenrules: concatenate in lexical order| AR["/etc/audit/audit.rules"]
    AR -->|auditctl -R| NL((netlink<br/>NETLINK_AUDIT))
    AD[auditd] -->|write| LOG["/var/log/audit/audit.log"]
    LOG --> AS[ausearch -k / aureport]
    AD -.->|plugins| AP[audisp: syslog, remote]
  end
  subgraph K[Kernel]
    NL --> FL[filter lists: exit, task, user, exclude, filesystem]
    SC[syscall entry: audit context] --> EX[syscall exit: match exit list<br/>arch, syscall, euid, auid, key]
    W[watched inode change] --> EX
    EX -->|records: SYSCALL, EXECVE, PATH, CWD, PROCTITLE| BL[(backlog queue<br/>-b, backlog_wait_time)]
    BL --> AD
    BL -.->|full: -f 0 silent / 1 printk / 2 panic| LOST[lost counter]
  end
```

Each event is a group of records with the same serial number (`msg=audit(1765735000.123:4567)`): `SYSCALL` (arch, syscall, success, exit, auid, uid, euid, exe, key), then per-syscall records (`EXECVE` with arguments, `PATH` per inode, `CWD`, `PROCTITLE`). `ausearch -i` turns numbers into names (uids, syscalls, arch).

## 5. Source code

| File | Role |
|---|---|
| [`lks-lab19.rules`](lks-lab19.rules) | 18 rules in 7 groups, keys `lks_root_exec`, `lks_identity`, `lks_sudoers`, `lks_modules`, `lks_time`, `lks_mount`, `lks_auditconfig`. Installed as `/etc/audit/rules.d/60-lks-lab19.rules`. |
| [`run.sh`](run.sh) | `install`, `test`, `report`, `all`; `immutable --yes-until-reboot` (optional, never in `all`). |
| [`verify.sh`](verify.sh) | 14 read-only checks: service, file, `auditctl -s`, the loaded rules, lost counter, one search per key. |
| [`cleanup.sh`](cleanup.sh) | Removes the rules files, the probe account and sudoers file, reloads. |

The core rules:

```text
-a always,exit -F arch=b64 -S execve,execveat -F euid=0 -F auid>=1000 -F auid!=unset -k lks_root_exec
-a always,exit -F arch=b32 -S execve,execveat -F euid=0 -F auid>=1000 -F auid!=unset -k lks_root_exec
-w /etc/shadow -p wa -k lks_identity
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k lks_modules
-a always,exit -F arch=b32 -S init_module,finit_module,delete_module -k lks_modules
-a always,exit -F arch=b64 -S mount,umount2,move_mount,fsmount,mount_setattr -F auid>=1000 -F auid!=unset -k lks_mount
```

Design decisions:

- **Why b32 too.** On x86_64 a process can enter the kernel through the 32-bit compat ABI (`int 0x80`, or a 32-bit binary) where `execve` is number 11, not 59. A rule with only `arch=b64` never sees it. On ARM64, `b32` maps to the AArch32 table when the kernel has `CONFIG_COMPAT`. Every syscall name in the file was checked to exist in all four tables (x86_64, i386, aarch64, arm) with `ausyscall`: names that exist only on some ABIs (for example `stime`, `umount` on i386) are left out, because one unknown name makes `auditctl` reject the whole rule.
- **`-w path -p wa`** is shorthand for an exit rule on the path with `perm=wa`. The kernel follows the **name**, so tools that replace `/etc/shadow` by renaming a temporary file (`useradd`, `vipw`) are still caught.
- **Modules without an auid filter**: udev loads modules at boot with auid unset; a rootkit may as well. The b64/b32 syscall rules see the load whatever the tool, and the `-w /usr/bin/kmod -p x` watch adds which tool (`insmod`, `modprobe` and `rmmod` are symlinks to `kmod`).
- **Mounts with `auid>=1000`**: systemd and container runtimes mount constantly; filtering on the human login keeps the volume low. The new mount API (`fsmount`, `move_mount`, `mount_setattr`) is listed for b64 because `mount(8)` from util-linux ≥ 2.39 uses it when available.

## 6. Configuration

| File | What to know |
|---|---|
| `/etc/audit/rules.d/*.rules` | Source of truth. `augenrules` concatenates them in lexical order into `/etc/audit/audit.rules`, but emits the last bare `-D` as the **first** line and the last `-e` as the **last** line, so the distribution's `audit.rules` (Debian 13 and Rocky 9 ship `rules.d/audit.rules` with `-D`, `-b 8192`, `--backlog_wait_time 60000`, `-f 1`) can sort after `60-lks-lab19.rules` without deleting it. Keep `-e 2` in a `99-` file anyway, for readers. |
| `/etc/audit/auditd.conf` | Daemon: `log_file`, `max_log_file`, `num_logs`, `max_log_file_action = ROTATE`/`keep_logs`, `space_left_action`, `disk_full_action`, `disk_error_action` (SUSPEND, SINGLE, HALT), `flush = INCREMENTAL_ASYNC`, `log_format = ENRICHED` (resolves uids at write time). |
| `auditctl -s` | `enabled` (0/1/2), `failure` (0 silent, 1 printk, 2 panic), `backlog_limit`, `lost`, `backlog`, `backlog_wait_time`. |
| Kernel command line | `audit=1` audits processes started before auditd; `audit_backlog_limit=8192` sizes the early-boot queue. |

Service control differs: Debian/Ubuntu accept `systemctl restart auditd`. Rocky/RHEL/Fedora's unit sets `RefuseManualStop=yes` so that auditd cannot be stopped from systemctl; use `service auditd restart` there. `augenrules --load` changes kernel rules without restarting the daemon on all of them.

## 7. Execution commands

```bash
cd ~/enforcing-linux/labs/lab-19-auditd
sudo ./run.sh --dry-run all
sudo ls /etc/audit/rules.d/            # what is already there
sudo ./run.sh install
sudo ./run.sh test
sudo ./run.sh report
sudo ./verify.sh
# by hand
sudo ausearch -k lks_root_exec -ts recent -i | tail -n 20
sudo ausearch -k lks_identity -ts today -i --format text
sudo aureport -k --summary -i
sudo aureport -x --summary -ts today | head           # executables
ausyscall x86_64 finit_module; ausyscall i386 finit_module
```

Optional, read section 12 first:

```bash
sudo ./run.sh immutable --yes-until-reboot   # writes 99-lks-lab19-finalize.rules with -e 2
sudo auditctl -D                             # now fails: "Operation not permitted"
```

## 8. Expected output

Shapes below follow auditctl(8) and ausearch(8); `[VERIFY: record a real run in a Debian 13 and a Rocky 9 VM]`, because loading audit rules is not possible in a container without changing the host kernel's rules (the audit subsystem is not namespaced).

```text
[lab] loaded lab rules: 18 (expected 18)
-a always,exit -F arch=b64 -S execve,execveat -F euid=0 -F auid>=1000 -F auid!=-1 -F key=lks_root_exec
-w /etc/passwd -p wa -k lks_identity
-a always,exit -F arch=b32 -S init_module,delete_module,finit_module -F key=lks_modules
...
enabled 1
failure 1
backlog_limit 8192
lost 0
```

`auditctl -l` prints the syscalls in number order (`init_module,delete_module,finit_module` for i386: 128, 129, 350), `unset` as `-1` on audit 3.x, and the key as `-F key=` for syscall rules.

`run.sh report`, excerpt:

```text
===== lks_modules: 2 event(s) in the last 10 minutes =====
At 18:42:07 12/14/2026 lab, acting as root, successfully loaded-kernel-module dummy
At 18:42:07 12/14/2026 lab, acting as root, successfully unloaded-kernel-module dummy

===== aureport -k --summary (today) =====
Key Summary Report
===========================
total  key
===========================
41  lks_root_exec
6  lks_identity
...
```

Raw form of the module event (`ausearch -k lks_modules -ts recent`):

```text
type=SYSCALL msg=audit(…): arch=c000003e syscall=313 success=yes exit=0 a0=3 … auid=1000 uid=0 euid=0 … comm="modprobe" exe="/usr/bin/kmod" key="lks_modules"
type=KERN_MODULE msg=audit(…): name="dummy"
```

`arch=c000003e` is `AUDIT_ARCH_X86_64`; the b32 equivalent is `40000003` (i386). Syscall 313 is `finit_module` on x86_64.

## 9. Verification

```bash
sudo ./verify.sh
```

Fourteen checks: auditd active; the rules file; `enabled 1|2`; exactly 18 `lks_` rules loaded; the b64 root-exec rule with its auid filters; the b32 module rule; the `/etc/shadow` watch; `lost 0`; and one `ausearch -k … -ts today` hit for each of the six keys exercised by `run.sh test`.

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `augenrules --load` reports `Syscall name unknown: …` and loads nothing after that line | A syscall name missing from this ABI's table (`ausyscall <arch> <name>`). `auditctl -R` stops at the first error unless `-c` (continue) or `-i` (ignore) is in the rules. |
| `Error sending add rule data request (Operation not permitted)` | Immutable mode is on (`auditctl -s` shows `enabled 2`), or no `CAP_AUDIT_CONTROL` (a container). Reboot / run as root in the VM. |
| No `lks_root_exec` events | auid is unset or < 1000: you are on the console as root, or `pam_loginuid` is not in the PAM stack. Check `cat /proc/self/loginuid`. |
| `lost` keeps growing, `audit: backlog limit exceeded` in dmesg | Rules too broad or auditd too slow (disk). Raise `-b`, set `--backlog_wait_time`, narrow the execve rule, or exclude noisy executables with `-a never,exit … -F exe=…` placed first. |
| `systemctl restart auditd` refused on Rocky | `RefuseManualStop=yes`; use `service auditd restart`. |
| The rules vanish at boot | `/etc/audit/audit.rules` was edited by hand and overwritten by augenrules, or a `-D` **with options** (for example `-D -k lks_time`) in a later file, which augenrules leaves in place. |
| `ausearch` prints `<no matches>` right after the event | auditd flushes asynchronously; retry after a second, or use `-ts recent` (last 10 min) rather than `-ts now`. |

## 11. Cleanup

```bash
sudo ./cleanup.sh --dry-run
sudo ./cleanup.sh
```

The rules files, the probe account and the sudoers probe are removed and the rules are reloaded. After `immutable`, the files are removed but the kernel keeps the rules **until reboot**: `sudo reboot`. `audit.log` keeps the recorded events.

## 12. Security analysis

- **What audit gives:** an attributable record (auid survives `sudo`/`su`) of security-relevant actions, produced in the kernel at syscall exit, so it does not depend on the tool used. It is the evidence base that CIS, DISA STIG, ANSSI-BP-028 and PCI DSS ask for, and the input of SIEM rules.
- **What it does not give:** audit **records**, it does not **block** (use an LSM, seccomp or lockdown for that). Root can stop auditd, delete logs or unload rules unless immutable mode is on and the logs leave the host (audisp remote plugin, `audisp-remote`, or a log shipper). Watches see opens with write permission, not the content of changes; `execve` records include arguments, which may contain secrets typed on the command line.
- **Immutable mode (`-e 2`):** after it, the kernel refuses any rule change and any change of the enabled flag until reboot. A root attacker must reboot to get rid of the rules, which is noisy and itself logged. The costs: no rule tuning without reboot, cleanup needs a reboot, and a broken rule set stays broken until then. Production baselines (STIG, CIS level 2) require it; a lab should enable it last, after the rules are known to be good. This lab therefore makes it an explicit, separate step.
- **Failure mode:** `-f 2` (panic on audit failure) gives the strongest guarantee (no unaudited activity) at the price of availability. `disk_full_action = HALT` in `auditd.conf` is the daemon-side equivalent. Most systems use `-f 1`.
- **Performance:** with any syscall rule loaded, the kernel builds an audit context on syscall entry and evaluates the exit list at syscall exit for each audited task; the cost grows with the number of exit rules and the event rate. The `execve` rule is the expensive one on build servers and CI runners; scope it (`euid=0`, `auid>=1000`) and add `-a never,exit` exclusions **before** it for known noisy executables. Watches on a few files are cheap. Measure with `auditctl -s` (`backlog`, `lost`) and `perf stat` on a build before and after.
- **Coverage gaps:** io_uring operations do not go through the syscall entry path for each operation (`IORING_OP_OPENAT` and others are audited through separate hooks, with less detail) `[VERIFY: per-op audit coverage in 6.12]`; eBPF-based tools (Falco, Tetragon) complement audit for container context.
- Related: [lab 18](../lab-18-nftables/README.md) (`NETFILTER_CFG` records on ruleset changes), [lab 20](../lab-20-openscap/README.md) (SCAP checks verify exactly these audit rules), [lab 09](../lab-09-module-signing/README.md) (module signature enforcement blocks what `lks_modules` only records).

## 13. Further exercises

1. Add `-a always,exit -F arch=b64 -S openat,open_by_handle_at -F exit=-EACCES -F auid>=1000 -F auid!=unset -k lks_access` (and `-EPERM`, and b32) and generate denied accesses; read them with `aureport --failed -f`.
2. Exclude a noisy daemon: put `-a never,exit -F arch=b64 -S all -F exe=/usr/sbin/chronyd` at the top (a `10-` file) and observe the drop in `aureport --summary`.
3. Ship events off-host with `audisp-remote` (`audispd-plugins` package) to a second VM, then enable `-e 2` and try to hide a `useradd` as root.
4. Compare your rules with the SSG rules evaluated in lab 20 (`audit_rules_kernel_module_loading`, `audit_rules_privileged_commands`) and close the gaps.
5. Use `ausearch --format csv` and load the result in a spreadsheet, or `ausearch -i --format text -k lks_root_exec | sort | uniq -c`.
6. Trigger a 32-bit `execve` with a static i386 binary (`gcc -m32 -static`) and confirm that the `arch=b32` rule records it with `arch=40000003`.

## Verification log

- `augenrules` (audit 4.0.2) read: the last bare `-D` is emitted first and the last `-e` last; Debian 13 and Rocky 9 `rules.d/audit.rules` contents and Rocky's `RefuseManualStop=yes` checked in containers.
- `ausyscall` (audit 4.0.2 Debian 13, 3.1.2 Ubuntu 24.04, 3.1.5 Rocky 9 containers): every syscall named in a b64 rule resolves in the x86_64 and aarch64 tables, and every name in a b32 rule resolves in the i386 and arm tables. `move_mount`, `fsmount`, `mount_setattr` resolve with all three versions.
- `shellcheck -x` clean; `run.sh --dry-run all`, `run.sh --dry-run immutable --yes-until-reboot` and `cleanup.sh --dry-run` rc=0 on the host; `run.sh immutable` without the confirmation flag refuses; real `run.sh install` refused (not a VM).
- **Not run:** loading the rules (`auditctl` would change the host kernel's global audit rules; containers share them), `verify.sh` against loaded rules, and the event triggers. The outputs in section 8 are the documented formats, not a recorded run.
- Open items: `[VERIFY: record section 8 in a Debian 13 and a Rocky 9 VM]`, `[VERIFY: Arch kernel audit default]`, `[VERIFY: io_uring audit coverage]`, `[VERIFY: exact auditctl -l rendering of auid!=unset on audit 4.0]`.

## References

- auditctl(8): https://man7.org/linux/man-pages/man8/auditctl.8.html
- audit.rules(7): https://man7.org/linux/man-pages/man7/audit.rules.7.html
- augenrules(8): https://man7.org/linux/man-pages/man8/augenrules.8.html
- ausearch(8) and aureport(8): https://man7.org/linux/man-pages/man8/ausearch.8.html
- linux-audit userspace project: https://github.com/linux-audit/audit-userspace
- Linux kernel audit, `kernel/auditsc.c`: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/kernel/auditsc.c
- Red Hat, *Auditing the system* (RHEL 9 Security hardening): https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening
- Sample rule sets shipped with audit (Debian 13: `/usr/share/doc/auditd/examples/audit-rules/`; Rocky 9: `/usr/share/audit/sample-rules/`): https://github.com/linux-audit/audit-userspace/tree/master/rules
