# Lab 07 — Configure TOMOYO Linux: learning, permissive and enforcing on one domain

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (TOMOYO 2.6 interface; 7.x notes marked) · **Distributions:** Debian 13 (primary, 6.12.x kernel with `CONFIG_SECURITY_TOMOYO=y`); Ubuntu 24.04 as a variant · **Tools:** tomoyo-tools 2.6.1-20250707 built from upstream source (`tomoyo-init`, `init_policy`, `tomoyo-setprofile`, `tomoyo-savepolicy`, `tomoyo-loadpolicy`, `tomoyo-editpolicy`) · **Architectures:** x86_64, ARM64 · **Maturity:** stable upstream LSM (mainline since 2.6.30), niche in deployment; the Debian `tomoyo-tools` package was removed from testing on 2024-12-30 and is **not in trixie** · **Verified:** 2026-12-14 against security/tomoyo/{tomoyo.c,load_policy.c,domain.c,common.c,audit.c,Kconfig} (v6.12), Debian kernel config `debian/6.12/trixie`, tracker.debian.org/pkg/tomoyo-tools, the upstream tomoyo-tools tarball (sha256 recorded below), and a Debian 13 VM measured by the lead

**Lab card:** VM `debian13` (`labs/common/vm/create-vm.sh --distro debian13 --name lab07`) · 60 min (one reboot) · intermediate · SPEC §5.4, §5.1 (stacking), §24 (lab 7) · `[LAB ONLY]`

**Contents:** [1](#1-objectives) · [2](#2-prerequisites) · [3](#3-required-packages) · [4](#4-architecture) · [5](#5-source-code) · [6](#6-configuration) · [7](#7-execution-commands) · [8](#8-expected-output) · [9](#9-verification) · [10](#10-troubleshooting) · [11](#11-cleanup) · [12](#12-security-analysis) · [13](#13-further-exercises)

## 1. Objectives

- Confirm on a stock Debian 13 kernel that TOMOYO is built in (`CONFIG_SECURITY_TOMOYO=y`) and **already active next to AppArmor**. Explain why that stacking works when SELinux and AppArmor cannot share a system.
- Install the userspace tools from upstream with a verified checksum, because Debian 13 no longer packages them. Understand the activation path: the kernel runs `/sbin/tomoyo-init` when `/sbin/init` is executed, and `tomoyo-init` loads `/etc/tomoyo`.
- Learn TOMOYO's model: domains are **execution histories** (`<kernel> /usr/sbin/sshd /usr/bin/bash ...`), and profiles 0–3 set the mode (disabled, learning, permissive, enforcing).
- Take one domain, `<kernel> /usr/local/bin/lab07-cat`, through learning → permissive → enforcing with `tomoyo-setprofile`. Read the learned ACL and the audit records, and persist with `tomoyo-savepolicy`.

## 2. Prerequisites

- A disposable VM: `labs/common/vm/create-vm.sh --distro debian13 --name lab07`, then `labs/common/vm/ssh-vm.sh lab07`. Internet access from the VM is needed to download the tools (QEMU user-mode networking provides it).
- Root in the VM: `[ROOT REQUIRED: TOMOYO policy files under /sys/kernel/security/tomoyo are writable by root managers only; installing /sbin/tomoyo-init]`.
- One reboot after `install`. SSH is enough; no console needed.
- Read [docs/07 TOMOYO](../../docs/07-tomoyo/README.md) for the policy language in depth.

## 3. Required packages

| Family | Command / source |
|---|---|
| Debian 13 | `apt install gcc make libc6-dev libncurses-dev curl ca-certificates`, then build tomoyo-tools 2.6.1-20250707 from https://sourceforge.net/projects/tomoyo/files/tomoyo-tools/2.6/ (`run.sh install`) |
| Debian 12 (for comparison) | `apt install tomoyo-tools` (2.6.1-20210910-1+b1). It installs `/sbin/tomoyo-init`, `/usr/lib/tomoyo/init_policy` and `/usr/sbin/tomoyo-*` |
| Ubuntu 24.04 | Ubuntu kernels build TOMOYO in but leave it out of `CONFIG_LSM`. On the lab host's Ubuntu 6.8 kernel: `CONFIG_SECURITY_TOMOYO=y`, `CONFIG_LSM="landlock,lockdown,yama,integrity,apparmor"`, active list `lockdown,capability,landlock,yama,apparmor`. So add `lsm=landlock,lockdown,yama,integrity,apparmor,tomoyo` to the command line, then build the tools as above `[VERIFY: same CONFIG_LSM on the 24.04 GA kernel]` |
| Fedora / Rocky | TOMOYO is not enabled in the RHEL-family kernels; not covered |

Why from source. `tomoyo-tools` was in Debian through bookworm. tracker.debian.org shows "tomoyo-tools REMOVED from testing" on 2024-12-30, so trixie has no binary package. The upstream tarball is small, needs only ncurses, and installs into the same paths the old package used:

| Path | Role |
|---|---|
| `/sbin/tomoyo-init` (→ `/usr/sbin/tomoyo-init` on merged-`/usr`) | Policy loader, run by the kernel (`CONFIG_SECURITY_TOMOYO_POLICY_LOADER`) |
| `/usr/lib/tomoyo/init_policy` | Creates `/etc/tomoyo/` with the default profiles, exception policy and manager list |
| `/usr/sbin/tomoyo-setprofile`, `tomoyo-savepolicy`, `tomoyo-loadpolicy`, `tomoyo-editpolicy`, `tomoyo-auditd`, ... | Administration |
| `/usr/lib/libtomoyotools.so.3` | Shared helper library |

## 4. Architecture

```mermaid
flowchart TB
  subgraph boot[Boot]
    K[kernel: CONFIG_LSM ... apparmor,selinux,smack,tomoyo,bpf,ipe] -->|apparmor = first EXCLUSIVE<br/>tomoyo = not exclusive| LSM["/sys/kernel/security/lsm<br/>lockdown,capability,landlock,yama,<br/>apparmor,tomoyo,bpf,ipe,ima,evm"]
    K -->|execve /sbin/init<br/>= ACTIVATION_TRIGGER| L{/sbin/tomoyo-init exists?}
    L -->|no| N["Not activating Mandatory Access Control<br/>as /sbin/tomoyo-init does not exist."]
    L -->|yes| TI[tomoyo-init loads /etc/tomoyo/*.conf] --> ACT["TOMOYO: 2.6.0 (policy loaded)"]
  end
  subgraph run[Run time]
    SH[bash, domain<br/>&lt;kernel&gt; ... /usr/bin/bash] -->|execve lab07-cat<br/>initialize_domain| D["&lt;kernel&gt; /usr/local/bin/lab07-cat<br/>use_profile 0 → 1 → 2 → 3"]
    D -->|file read /etc/hostname| ACL{domain ACL}
    ACL -->|profile 1: add entry| ACL
    ACL -->|profile 2: log, allow| AUD["/sys/kernel/security/tomoyo/audit"]
    ACL -->|profile 3: log, -EPERM| AUD
    ADM[tomoyo-setprofile / -savepolicy / -loadpolicy] --> SEC["/sys/kernel/security/tomoyo/*"]
  end
```

**Stacking with AppArmor.** In v6.12:

- `DEFINE_LSM(tomoyo)` has `.flags = LSM_FLAG_LEGACY_MAJOR` only.
- `DEFINE_LSM(apparmor)` and `DEFINE_LSM(selinux)` both have `LSM_FLAG_LEGACY_MAJOR | LSM_FLAG_EXCLUSIVE`.

The LSM core lets at most one `EXCLUSIVE` module initialize, the first in the order, and stacks every non-exclusive one. Debian's `CONFIG_LSM` lists `apparmor` before `selinux` and `smack`, so AppArmor wins the exclusive slot and TOMOYO stacks next to it. The lead measured exactly that on a stock Debian 13 VM: `/sys/kernel/security/lsm` = `lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm`, with no `lsm=` parameter. TOMOYO keeps its state in LSM blobs and no longer claims the exclusive slot `[VERIFY: kernel release in which TOMOYO dropped LSM_FLAG_EXCLUSIVE; believed 5.1 with the LSM stacking infrastructure]`. So **no `lsm=` change is needed** and AppArmor stays on. Both check every access, and an operation must pass both.

If you do want to boot with an explicit list, for example to drop AppArmor and compare, give the whole list. `lsm=` replaces `CONFIG_LSM`:

```text
lsm=landlock,lockdown,yama,loadpin,safesetid,integrity,tomoyo,bpf,ipe        # TOMOYO without AppArmor
lsm=landlock,lockdown,yama,loadpin,safesetid,integrity,apparmor,tomoyo,bpf,ipe  # same as the default here
```

**Dormant until loaded.** With TOMOYO in the LSM list but no `/sbin/tomoyo-init`, the kernel prints `TOMOYO Linux initialized` early and later `Not activating Mandatory Access Control as /sbin/tomoyo-init does not exist.` Every domain then behaves as profile 0.

## 5. Source code

| File | Role |
|---|---|
| [`run.sh`](run.sh) | Steps `inspect`, `install`, `domain`, `learning`, `permissive`, `enforcing`, `save`. |
| [`verify.sh`](verify.sh) | Eleven read-only checks, from kernel config to the saved policy. |
| [`cleanup.sh`](cleanup.sh) | Puts the domain back to profile 0 and deletes it and the exception. With `--uninstall`, also removes `/etc/tomoyo` and every installed file (from the manifest written at install time). |

The lab confines `/usr/local/bin/lab07-cat`, a copy of `/usr/bin/cat`. A real binary with a unique path makes the domain name predictable. One exception-policy line makes the domain independent of who starts it:

```text
initialize_domain /usr/local/bin/lab07-cat from any
```

Without it, the domain would be the full history, for example `<kernel> /usr/sbin/sshd /usr/bin/bash /usr/bin/sudo /usr/bin/bash /usr/local/bin/lab07-cat`, and it would change with every login path. That is TOMOYO's strength for analysis (`tomoyo-pstree`) and its main operational cost.

The build in `run.sh install` is staged and checksum-pinned:

```bash
curl -fsSL -o tomoyo-tools.tar.gz \
  https://sourceforge.net/projects/tomoyo/files/tomoyo-tools/2.6/tomoyo-tools-2.6.1-20250707.tar.gz/download
echo "f5d1f422df0f68937245fb97c18336bcd813221955cbcdb3b1a3f65b3cae1a06  tomoyo-tools.tar.gz" | sha256sum -c -
make -C tomoyo-tools
make -C tomoyo-tools INSTALLDIR=/root/lks-lab07/stage SBINDIR=/usr/sbin install
```

## 6. Configuration

Kernel side (Debian 13, `debian/config/config` on the `debian/6.12/trixie` branch):

```text
CONFIG_SECURITY_TOMOYO=y
CONFIG_SECURITY_TOMOYO_MAX_ACCEPT_ENTRY=2048
CONFIG_SECURITY_TOMOYO_MAX_AUDIT_LOG=1024
# CONFIG_SECURITY_TOMOYO_OMIT_USERSPACE_LOADER is not set
CONFIG_SECURITY_TOMOYO_POLICY_LOADER="/sbin/tomoyo-init"
CONFIG_SECURITY_TOMOYO_ACTIVATION_TRIGGER="/sbin/init"
CONFIG_DEFAULT_SECURITY_APPARMOR=y
CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,integrity,apparmor,selinux,smack,tomoyo,bpf,ipe"
```

Policy side, `/etc/tomoyo/` as created by `init_policy` (symlinks into `policy/current/`):

| File | Content |
|---|---|
| `profile.conf` | `PROFILE_VERSION=20150505`. Profiles 0 (`mode=disabled`), 1 (`learning`), 2 (`permissive`), 3 (`enforcing`), each with `grant_log=no reject_log=yes`, `max_audit_log=1024` and `max_learning_entry=2048`. |
| `exception_policy.conf` | Global rules: `initialize_domain` for daemons, `acl_group 0` (common reads such as the ld.so cache and libraries), path groups, `aggregator` lines. |
| `domain_policy.conf` | Starts as `<kernel>` + `use_profile 0` + `use_group 0`. Every domain inherits profile 0, so nothing is enforced until you choose. |
| `manager.conf` | Programs allowed to change policy: `/usr/sbin/tomoyo-*` (resolved from `/usr/sbin`). |
| `stat.conf` | Memory quotas for policy, audit log and queries. |

Modes: in **learning** (1), a denied access is added to the domain ACL (up to `max_learning_entry`). In **permissive** (2), it is allowed but logged with `granted=no`. In **enforcing** (3), it fails with `EPERM` and is logged. Logs go to `/sys/kernel/security/tomoyo/audit`, a queue read by `tomoyo-auditd` or by hand; they do not go to the kernel log.

## 7. Execution commands

```bash
cd labs/lab-07-tomoyo
sudo ./run.sh inspect               # TOMOYO built in and listed, dormant
./run.sh --dry-run install
sudo ./run.sh install && sudo reboot
sudo ./run.sh inspect               # now: "Calling /sbin/tomoyo-init..." + "TOMOYO: 2.6.0"
sudo ./run.sh domain                # exception + first execution creates the domain
sudo ./run.sh learning              # profile 1, read /etc/hostname -> learned
sudo ./run.sh permissive            # profile 2: /etc/debian_version allowed, logged
sudo ./run.sh enforcing             # profile 3: /etc/debian_version -> EPERM
sudo ./run.sh save                  # tomoyo-savepolicy
sudo ./verify.sh
```

The individual tool calls:

```bash
echo 'initialize_domain /usr/local/bin/lab07-cat from any' | sudo tomoyo-loadpolicy -e
sudo tomoyo-setprofile 1 '<kernel> /usr/local/bin/lab07-cat'
sudo tomoyo-savepolicy -d | sed -n '\|^<kernel> /usr/local/bin/lab07-cat$|,/^<kernel>/p'
sudo tomoyo-setprofile 3 '<kernel> /usr/local/bin/lab07-cat'
sudo timeout 2 cat /sys/kernel/security/tomoyo/audit
sudo tomoyo-editpolicy          # ncurses browser/editor of the domain tree
sudo tomoyo-pstree              # processes with their domain and profile
sudo tomoyo-savepolicy          # writes /etc/tomoyo/policy/<date>/ and updates current
```

## 8. Expected output

`inspect` before `install`. The LSM list and config were **measured by the lead** (Debian 13, 6.12.121+deb13-cloud-amd64). The kernel messages are the `pr_info` strings from `security/tomoyo/tomoyo.c` and `load_policy.c` (v6.12):

```text
$ cat /sys/kernel/security/lsm
lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm
$ dmesg | grep -iE "tomoyo|Mandatory Access Control"
[    0.1xxxxx] TOMOYO Linux initialized
[    1.xxxxxx] Not activating Mandatory Access Control as /sbin/tomoyo-init does not exist.
$ head -n 3 /sys/kernel/security/tomoyo/profile
(empty: no profile loaded)
```

After `install` and the reboot:

```text
[    1.xxxxxx] Calling /sbin/tomoyo-init to load policy. Please wait.
[    1.xxxxxx] TOMOYO: 2.6.0
$ head -n 3 /sys/kernel/security/tomoyo/profile
PROFILE_VERSION=20150505
0-COMMENT=-----Disabled Mode-----
0-PREFERENCE={ max_audit_log=1024 max_learning_entry=2048 }
```

`domain`, `learning`, `permissive` and `enforcing`. These are reconstructed from the TOMOYO 2.6 policy and audit formats (`common.c`, `audit.c`), not recorded; the ACL lines depend on the libraries `cat` loads:

```text
<kernel> /usr/local/bin/lab07-cat
use_profile 1
[lab] learned ACL entries for the domain:
use_profile/ACL:
use_profile 1
use_group 0
file read /etc/hostname
--- permissive ---
read /etc/hostname:        lab07
read /etc/debian_version:  13.2
#2026/12/14 10:31:07# profile=2 mode=permissive granted=no
file read /etc/debian_version
--- enforcing ---
read /etc/hostname:        lab07
read /etc/debian_version:  /usr/local/bin/lab07-cat: /etc/debian_version: Operation not permitted
#2026/12/14 10:31:20# profile=3 mode=enforcing granted=no
file read /etc/debian_version
```

The error is `Operation not permitted` (EPERM), not `Permission denied` (EACCES): `tomoyo_supervisor()` returns `-EPERM` in enforcing mode. That is a quick way to tell a TOMOYO denial from an AppArmor one (EACCES) on a stacked system.

## 9. Verification

```bash
sudo ./verify.sh
```

```text
[PASS] CONFIG_SECURITY_TOMOYO=y in the running kernel's config
[PASS] tomoyo is in /sys/kernel/security/lsm
[PASS] apparmor is active at the same time (stacking)
[PASS] policy loader /sbin/tomoyo-init is installed
[PASS] policy loaded (PROFILE_VERSION in /sys/kernel/security/tomoyo/profile)
[PASS] kernel logged 'TOMOYO: 2.6.0' (policy activated at boot)
[PASS] domain '<kernel> /usr/local/bin/lab07-cat' uses profile 3 (enforcing)
[PASS] learned ACL 'file read /etc/hostname' present
[PASS] enforcing: /etc/hostname still readable
[PASS] enforcing: /etc/debian_version refused
[PASS] domain saved to /etc/tomoyo/domain_policy.conf
```

Reboot and run `verify.sh` again. The saved policy must be loaded by `tomoyo-init`, and the domain must come back in enforcing mode.

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `/sys/kernel/security/tomoyo` missing | TOMOYO not in the active LSM list (an `lsm=` without `tomoyo`, or a kernel without it). | `cat /proc/cmdline`; remove or fix `lsm=`. |
| `no policy loaded yet` after the reboot | `/sbin/tomoyo-init` missing or not executable, or the system booted with `init=` pointing elsewhere (the trigger is `/sbin/init`). | `ls -l /sbin/tomoyo-init`; `dmesg | grep -i tomoyo`. |
| `tomoyo-setprofile: ... Permission denied` | The tool is not in the manager list, or it is run from a domain not allowed to manage. | `cat /sys/kernel/security/tomoyo/manager`; run as root from a login shell. |
| Domain name differs from `<kernel> /usr/local/bin/lab07-cat` | The `initialize_domain` line is missing (domain = full exec history). | `tomoyo-savepolicy -e | grep lab07`; rerun `run.sh domain`. |
| Learning mode learned nothing | Profile set on a different (history) domain, or entries hit `max_learning_entry`. | `tomoyo-pstree`; check `use_profile` of the right domain. |
| `checksum mismatch` | The tarball changed upstream or the download was tampered with. | Stop. Compare with the upstream release page before updating the pinned hash. |
| `ncurses.h is missing` during make | `libncurses-dev` not installed. | `apt install libncurses-dev`. |

## 11. Cleanup

```bash
sudo ./cleanup.sh --dry-run
sudo ./cleanup.sh                 # domain -> profile 0, delete domain + exception, save
sudo ./cleanup.sh --uninstall     # also /etc/tomoyo and all installed tool files
sudo reboot                       # TOMOYO dormant again ("Not activating ...")
labs/common/vm/destroy-vm.sh lab07    # on the host
```

## 12. Security analysis

**What TOMOYO adds.**

- **Execution history** as the security context: the same binary can get different rights depending on how it was reached. `/usr/bin/bash` started from sshd is a different domain from `bash` started by a CGI script.
- **Learning mode per domain.** You can profile one service while the rest of the system stays untouched.
- **Human-readable pathname policy.** It audits well, and `tomoyo-pstree` gives an instant view of what runs where.

As a stackable LSM it adds a second, independent layer to AppArmor or SELinux.

**Risks and limits.**

- **Learning records attacks too.** Anything the program does during learning, including exploitation, becomes allowed. Learn in a clean environment and review the ACL (`tomoyo-diffpolicy` between saves) before switching to enforcing.
- **Profile 0 is the default.** Like an unconfined AppArmor process, an unassigned domain is unrestricted. TOMOYO only protects what you put in profiles 2–3, and permissive (2) protects nothing.
- **Policy managers are powerful.** Anything listed in `manager.conf` can rewrite policy. Keep the list minimal, and review `/sys/kernel/security/tomoyo/manager` after every tool upgrade.
- **Activation depends on `/sbin/tomoyo-init`.** Deleting it, or booting with `lsm=` without `tomoyo`, silently disables enforcement at the next boot. Combine with a protected boot chain and command line ([lab 08](../lab-08-kernel-lockdown/README.md)).
- **Ecosystem.** The Debian package is gone from trixie and upstream development of the tools is slow (last refresh 2025). The kernel side is maintained in mainline. For a new deployment, weigh this against AppArmor or SELinux tooling.

## 13. Further exercises

1. Remove the `initialize_domain` line, run `lab07-cat` from SSH and from a `systemd-run` unit, and compare the two domain names in `tomoyo-pstree`.
2. Add a network rule: put a domain for `/usr/bin/curl` in learning mode, fetch a URL, and read the learned `network inet stream connect` entries.
3. Use `tomoyo-queryd` with a domain in enforcing mode to approve or reject accesses interactively.
4. Boot once with `lsm=landlock,lockdown,yama,integrity,tomoyo,bpf` (no AppArmor). Check what `aa-status` reports, and that TOMOYO behaves identically.
5. Enable `grant_log=yes` in profile 2 for a day and estimate the audit volume.
6. Compare the effort to confine the same program with AppArmor (lab 06), SELinux (lab 04) and TOMOYO.

See also: [docs/07 TOMOYO](../../docs/07-tomoyo/README.md), [docs/04 LSM](../../docs/04-lsm/README.md), `../../examples/tomoyo/`.

## Verification log

- Kernel v6.12 sources from git.kernel.org:
  - `tomoyo.c`: `DEFINE_LSM(tomoyo)` `.flags = LSM_FLAG_LEGACY_MAJOR`, and `pr_info("TOMOYO Linux initialized")`;
  - `apparmor/lsm.c` and `selinux/hooks.c`: `LSM_FLAG_LEGACY_MAJOR | LSM_FLAG_EXCLUSIVE`;
  - `load_policy.c`: the "Not activating..." and "Calling %s to load policy" messages, trigger comparison;
  - `common.c`: `tomoyo_check_profile()` prints "TOMOYO: 2.6.0", and `tomoyo_supervisor()` returns `-EPERM` in enforcing;
  - `domain.c`: domains are created on transition (`tomoyo_assign_domain(..., true)`), and a failure to create one is fatal only in enforcing mode;
  - `audit.c`: header format;
  - `Kconfig`: loader and trigger defaults.
- Debian 13 config values come from salsa `kernel-team/linux` `debian/6.12/trixie:debian/config/config`. The live LSM list and `CONFIG_LSM` were measured by the lead on a Debian 13 VM (2026-12-14).
- Package status: tracker.debian.org/pkg/tomoyo-tools ("REMOVED from testing", 2024-12-30); packages.debian.org lists it for bookworm only. The bookworm `.deb` (2.6.1-20210910-1) was unpacked for the path list.
- Upstream tarball `tomoyo-tools-2.6.1-20250707.tar.gz` was downloaded twice from SourceForge, with identical sha256 `f5d1f422df0f68937245fb97c18336bcd813221955cbcdb3b1a3f65b3cae1a06`. Its Makefiles, `init_policy.c` (profiles, defaults `grant_log=no reject_log=yes`, manager dir `/usr/sbin`) and man pages were read. It was **not built**: container runs were not permitted in this session.
- Lab host (Ubuntu 22.04, kernel 6.8.0-149-generic), read-only `run.sh inspect`: TOMOYO is built in with the same loader and trigger, but absent from `CONFIG_LSM` and from `/sys/kernel/security/lsm`, and `/sys/kernel/security/tomoyo` does not exist.
- Dry runs of `run.sh` and `cleanup.sh` ran on the host. A real run was refused by the VM guard.
- Open items: `[VERIFY: kernel release in which TOMOYO dropped LSM_FLAG_EXCLUSIVE; believed 5.1]`; `[VERIFY: same CONFIG_LSM on the 24.04 GA kernel]`; `[VERIFY: build of tomoyo-tools 2.6.1-20250707 on trixie gcc 14]`; `[VERIFY: exact learned ACL lines for cat on Debian 13]`.

## References

- TOMOYO Linux project: https://tomoyo.sourceforge.net/
- TOMOYO 2.6 documentation: https://tomoyo.sourceforge.net/2.6/
- tomoyo-tools downloads: https://sourceforge.net/projects/tomoyo/files/tomoyo-tools/2.6/
- Kernel documentation, *TOMOYO*: https://docs.kernel.org/admin-guide/LSM/tomoyo.html
- Kernel source, `security/tomoyo/` (v6.12): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/security/tomoyo?h=v6.12
- Kernel source, `security/tomoyo/Kconfig` (v6.12): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/security/tomoyo/Kconfig?h=v6.12
- Debian package tracker, tomoyo-tools: https://tracker.debian.org/pkg/tomoyo-tools
- Debian kernel config (trixie): https://salsa.debian.org/kernel-team/linux/-/blob/debian/6.12/trixie/debian/config/config
