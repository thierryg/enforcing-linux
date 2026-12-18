# Lab 05 — Configure AppArmor: status, modes, boot parameters, user namespaces

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (7.x notes marked; Ubuntu 24.04 GA kernel is 6.8 with Ubuntu AppArmor patches) · **Distributions:** Debian 13 (apparmor 4.1.0), Ubuntu 24.04 LTS (apparmor 4.0.x) · **Tools:** apparmor (`aa-enabled`, `aa-status`, `apparmor_parser`, `aa-exec`), apparmor-utils (`aa-enforce`, `aa-complain`, `aa-disable`), journalctl, util-linux `unshare` · **Architectures:** x86_64, ARM64 · **Maturity:** stable upstream (AppArmor mainline since 2.6.36); the user-namespace sysctls are an Ubuntu kernel patch · **Verified:** 2026-12-14 against security/apparmor/lsm.c (v6.12), Debian kernel config `debian/6.12/trixie`, packages.debian.org (trixie) and packages.ubuntu.com (noble) file lists, Launchpad bug 2046477, and a Debian 13 VM measured by the lead

**Lab card:** VM `debian13` or `ubuntu2404` (`labs/common/vm/create-vm.sh --distro ubuntu2404 --name lab05`) · 40 min (one optional reboot) · beginner · SPEC §5.3, §5.1 (LSM boot parameters), §24 (lab 5) · `[LAB ONLY]`

**Contents:** [1](#1-objectives) · [2](#2-prerequisites) · [3](#3-required-packages) · [4](#4-architecture) · [5](#5-source-code) · [6](#6-configuration) · [7](#7-execution-commands) · [8](#8-expected-output) · [9](#9-verification) · [10](#10-troubleshooting) · [11](#11-cleanup) · [12](#12-security-analysis) · [13](#13-further-exercises)

## 1. Objectives

- Find out whether AppArmor is built in, selected and enabled. Read `/sys/kernel/security/lsm`, `/sys/module/apparmor/parameters/enabled`, `/proc/cmdline` and `CONFIG_LSM`, then `aa-enabled` and `aa-status`.
- Understand how a profile is loaded (`apparmor_parser -r`), checked without loading (`apparmor_parser -Q -K`) and switched between **enforce** and **complain** (`aa-enforce`, `aa-complain`). Read the `apparmor="DENIED"` and `apparmor="ALLOWED"` kernel messages.
- Use the boot parameters correctly: `apparmor=0|1`, the legacy `security=apparmor` and the authoritative `lsm=` list. Know why SELinux and AppArmor cannot both be active.
- On Ubuntu 24.04, verify `kernel.apparmor_restrict_unprivileged_userns=1` and observe what it does to an unprivileged `unshare --user`.

## 2. Prerequisites

- A disposable VM. Use `labs/common/vm/create-vm.sh --distro ubuntu2404 --name lab05` for the user-namespace part; `--distro debian13` works for everything else. Connect with `labs/common/vm/ssh-vm.sh lab05`.
- Root in the VM: `[ROOT REQUIRED: loading profiles writes to /sys/kernel/security/apparmor; GRUB changes]`. The `userns` step runs `unshare` as the unprivileged `lab` user (`$SUDO_USER`).
- Optional: console access for the `bootparam` reboot, in case the VM does not come back on SSH.

## 3. Required packages

| Family | Command |
|---|---|
| Debian 13 | `apt install apparmor apparmor-utils apparmor-profiles util-linux` |
| Ubuntu 24.04 | `apt install apparmor apparmor-utils apparmor-profiles util-linux` (apparmor is preinstalled) |
| openSUSE (note) | `zypper install apparmor-parser apparmor-utils apparmor-profiles` `[VERIFY: openSUSE Tumbleweed switched its default to SELinux in 2025]` |
| Fedora / Rocky | AppArmor is not built into the RHEL-family kernels; use SELinux (labs 03–04). |

Which package ships which tool (from the trixie and noble file lists): `apparmor` provides `/usr/sbin/apparmor_parser` (`/sbin/apparmor_parser` on noble), `aa-status`/`apparmor_status`, `aa-enabled`, `aa-exec`, `aa-teardown`, `aa-remove-unknown`, `aa-features-abi`, `/etc/apparmor.d/abi/{3.0,4.0}`, `abstractions/` and `tunables/`. On Ubuntu 24.04 it also ships `/usr/lib/sysctl.d/10-apparmor.conf` and the `unprivileged_userns` profile. `apparmor-utils` provides `aa-enforce`, `aa-complain`, `aa-disable`, `aa-genprof`, `aa-logprof`, `aa-autodep`, `aa-audit`, `aa-unconfined` and others.

## 4. Architecture

```mermaid
flowchart TB
  subgraph boot["Boot-time selection"]
    CFG["CONFIG_LSM (Debian 13):<br/>landlock,lockdown,yama,loadpin,safesetid,<br/>integrity,apparmor,selinux,smack,tomoyo,bpf,ipe"]
    CMD["lsm= (overrides CONFIG_LSM)<br/>security= (legacy, major LSM)<br/>apparmor=0|1"]
    CFG --> ORD[ordered LSM list]
    CMD --> ORD
    ORD -->|"first EXCLUSIVE LSM wins:<br/>apparmor; selinux and smack skipped"| ACT["/sys/kernel/security/lsm<br/>lockdown,capability,landlock,yama,<br/>apparmor,tomoyo,bpf,ipe,ima,evm"]
  end
  subgraph run["Run time"]
    P["/etc/apparmor.d/*"] -->|apparmor_parser -r| K[("kernel policy<br/>/sys/kernel/security/apparmor")]
    SYS[apparmor.service at boot] --> P
    T[lab05-cat] -->|"open /etc/debian_version"| H[LSM file_open hook] --> K
    K -->|"enforce: -EACCES + DENIED"| LOG["kernel log / auditd"]
    K -->|"complain: allow + ALLOWED"| LOG
  end
```

AppArmor attaches profiles by **executable path** at `exec` time and mediates path-based file access, capabilities, network families, mount, signal, ptrace, D-Bus (with a cooperating bus) and, in 4.x, user namespaces. In v6.12 `DEFINE_LSM(apparmor)` has `.flags = LSM_FLAG_LEGACY_MAJOR | LSM_FLAG_EXCLUSIVE`, like SELinux and Smack. Only one exclusive LSM can initialize, and it is the first in the ordered list. Non-exclusive LSMs such as Yama, Landlock, TOMOYO, BPF and IPE stack with it ([lab 07](../lab-07-tomoyo/README.md) relies on this).

## 5. Source code

| File | Role |
|---|---|
| [`run.sh`](run.sh) | Steps `inspect`, `setup`, `enforce`, `complain`, `userns`, `bootparam off|on`. |
| [`verify.sh`](verify.sh) | Read-only checks: enabled, in the LSM list, no `apparmor=0`, at least one enforced profile, the demo profile allows and blocks as expected, and on Ubuntu the userns sysctl. |
| [`cleanup.sh`](cleanup.sh) | Unloads and deletes the demo profile and removes the GRUB drop-in. |

The demo profile written by `run.sh setup` to `/etc/apparmor.d/usr.local.bin.lab05-cat` confines a copy of `cat`:

```text
abi <abi/4.0>,
include <tunables/global>

profile lab05-cat /usr/local/bin/lab05-cat {
  include <abstractions/base>

  /usr/local/bin/lab05-cat mr,
  /etc/hostname r,
}
```

- `abi <abi/4.0>` pins the feature set the profile was written for, so a newer parser does not silently start mediating more.
- `abstractions/base` grants what every program needs: libc, locale, `/dev/null` and similar.
- The rest is a whitelist. Reading `/etc/debian_version` is not granted, so it is denied in enforce mode and logged as allowed in complain mode.

[Lab 06](../lab-06-apparmor-profile/README.md) writes a real profile with network and deny rules.

## 6. Configuration

| What | Where | Notes |
|---|---|---|
| Built in and default | `CONFIG_SECURITY_APPARMOR=y`, `CONFIG_DEFAULT_SECURITY_APPARMOR=y`, `CONFIG_LSM="...apparmor..."` | Debian 13's 6.12 config sets all three (salsa `debian/config/config`). |
| Enable/disable | `apparmor=1` / `apparmor=0` on the command line | Read-only at run time: `/sys/module/apparmor/parameters/enabled` (mode 0444). |
| LSM order | `lsm=lockdown,capability,landlock,yama,apparmor,bpf` | Replaces `CONFIG_LSM` entirely: list every LSM you want. `capability` is always added first among the ordered LSMs; early LSMs such as `lockdown` initialize before it. |
| Legacy selector | `security=apparmor` | Ignored when `lsm=` is given. Selects the major LSM only. |
| Profiles | `/etc/apparmor.d/` (plus `local/` overrides, `disable/` symlinks) | `apparmor.service` loads them at boot. |
| Kernel view | `/sys/kernel/security/apparmor/profiles` | One line per profile: `name (mode)`. |
| Ubuntu userns | `kernel.apparmor_restrict_unprivileged_userns` (packaged `1` in `/usr/lib/sysctl.d/10-apparmor.conf`), `kernel.apparmor_restrict_unprivileged_unconfined` | Ubuntu kernel patch: absent from upstream `security/apparmor/lsm.c` v6.12. Override in `/etc/sysctl.d/`. |

To set boot parameters persistently, `run.sh bootparam` writes a GRUB drop-in, `/etc/default/grub.d/99-lks-lab05.cfg`, rather than editing `/etc/default/grub`. Debian's and Ubuntu's `grub-mkconfig` source `/etc/default/grub.d/*.cfg` in order, and Ubuntu cloud images already keep their settings in `50-cloudimg-settings.cfg`, so `99-` comes last.

## 7. Execution commands

```bash
cd labs/lab-05-apparmor-configure
./run.sh --dry-run setup
sudo ./run.sh inspect
sudo ./run.sh setup              # packages + demo profile (loaded in enforce mode)
sudo ./run.sh enforce            # allowed read OK, other read denied + DENIED log
sudo ./run.sh complain           # both reads OK, ALLOWED log
sudo ./run.sh enforce
sudo ./run.sh userns             # Ubuntu 24.04: unprivileged unshare refused
sudo ./verify.sh
# optional, needs a reboot each way:
sudo ./run.sh bootparam off && sudo reboot   # then: sudo ./run.sh inspect
sudo ./run.sh bootparam on  && sudo reboot
```

The individual commands:

```bash
aa-enabled; sudo aa-status
sudo apparmor_parser -Q -K /etc/apparmor.d/usr.local.bin.lab05-cat   # parse only
sudo apparmor_parser -r    /etc/apparmor.d/usr.local.bin.lab05-cat   # load/replace
sudo aa-complain /usr/local/bin/lab05-cat     # accepts a program path or a profile file
sudo aa-enforce  /etc/apparmor.d/usr.local.bin.lab05-cat
sudo journalctl -k -g 'apparmor="(DENIED|ALLOWED)"' --since -10min
ps -eo label,comm | grep -v ^unconfined   # confined processes and their mode
```

## 8. Expected output

`inspect` on the Debian 13 VM. The LSM list, lockdown state and config line were **measured by the lead** on 6.12.121+deb13-cloud-amd64 (2026-12-14). Profile counts are illustrative.

```text
$ aa-enabled
Yes
$ cat /sys/module/apparmor/parameters/enabled
Y
$ cat /sys/kernel/security/lsm
lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm
$ grep ... /boot/config-6.12.121+deb13-cloud-amd64
CONFIG_SECURITY_APPARMOR=y
CONFIG_DEFAULT_SECURITY_APPARMOR=y
CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,integrity,apparmor,selinux,smack,tomoyo,bpf,ipe"
$ aa-status
apparmor module is loaded.
32 profiles are loaded.
...
```

`selinux` and `smack` are in `CONFIG_LSM` but missing from the active list: both are exclusive and `apparmor` came first. `loadpin` and `safesetid` are built in but take no part unless configured.

`enforce` then `complain` (reconstructed from the AppArmor log format, not recorded):

```text
read /etc/hostname:          lab05
read /etc/debian_version:    /usr/local/bin/lab05-cat: /etc/debian_version: Permission denied
audit: type=1400 audit(...): apparmor="DENIED" operation="open" class="file" profile="lab05-cat"
  name="/etc/debian_version" pid=1834 comm="lab05-cat" requested_mask="r" denied_mask="r" fsuid=0 ouid=0
read /etc/hostname:          lab05
read /etc/debian_version:    13.2
audit: type=1400 audit(...): apparmor="ALLOWED" operation="open" class="file" profile="lab05-cat"
  name="/etc/debian_version" ... requested_mask="r" denied_mask="r" ...
```

`userns` on Ubuntu 24.04 (expected behavior per the Ubuntu specification; exact text `[VERIFY: unshare error text on 24.04]`):

```text
$ sysctl kernel.apparmor_restrict_unprivileged_userns
kernel.apparmor_restrict_unprivileged_userns = 1
[lab] as lab: unshare --user --map-root-user (expected: refused on Ubuntu 24.04)
unshare: write failed /proc/self/uid_map: Operation not permitted
apparmor="AUDIT" operation="userns_create" class="namespace" info="Userns create - transitioning profile" profile="unconfined" ... target="unprivileged_userns"
apparmor="DENIED" operation="capable" class="cap" profile="unprivileged_userns" ... capability=21 capname="sys_admin"
```

On Debian 13 the sysctl does not exist (`sysctl: cannot stat /proc/sys/kernel/apparmor_restrict_unprivileged_userns`) and the same `unshare` prints `uid=0(root) gid=0(root) groups=0(root),65534(nogroup)`. Debian allows unprivileged user namespaces by default.

After `bootparam off` and a reboot: `aa-enabled` prints `No - disabled at boot.`, `enabled` reads `N`, and `apparmor` is still in `/sys/kernel/security/lsm`, because the LSM is registered but inert `[VERIFY: lsm list content with apparmor=0 on 6.12]`.

## 9. Verification

```bash
sudo ./verify.sh
```

```text
[PASS] AppArmor enabled (/sys/module/apparmor/parameters/enabled = Y)
[PASS] apparmor is in /sys/kernel/security/lsm
[PASS] no apparmor=0 on the kernel command line
[PASS] aa-status --enabled succeeds
[PASS] at least one profile in enforce mode
[PASS] demo profile lab05-cat is in enforce mode
[PASS] demo profile allows /etc/hostname
[PASS] demo profile blocks /etc/debian_version
[PASS] Ubuntu: kernel.apparmor_restrict_unprivileged_userns = 1

All checks passed.
```

The last check runs only on Ubuntu. `aa-status --json` gives a machine-readable view for fleet audits ([lab 22](../lab-22-kernel-security-audit/README.md)).

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `aa-status: apparmor filesystem is not mounted` | Kernel booted with `apparmor=0`, or another exclusive LSM was selected with `lsm=`/`security=`. | `cat /proc/cmdline`; remove the parameter; `sudo ./run.sh bootparam on`. |
| `apparmor_parser: Unable to replace "lab05-cat". Permission denied; attempted to load a profile while confined?` | Running inside a container or a confined shell. | Run on the VM itself, as root. |
| `AppArmor parser error ... Could not open 'abi/4.0'` | Old apparmor package (3.x). | Use `abi <abi/3.0>,` or update; Debian 13 and Ubuntu 24.04 both ship `abi/4.0`. |
| No `DENIED` lines in `journalctl -k` | auditd is installed and takes the records. | `sudo ausearch -m AVC -ts recent` or `grep apparmor /var/log/audit/audit.log`. |
| `aa-complain` changes nothing after a reboot | The profile file has `flags=(complain)` removed by an update, or `local/` overrides. | `aa-complain` writes the flag into the file; check `grep flags /etc/apparmor.d/...`. |
| Ubuntu: an application (browser, IDE, container tool) breaks after upgrade to 24.04 | The userns restriction. | Give that application a profile with a `userns,` rule (Ubuntu ships several), rather than setting the sysctl to 0 globally. |

## 11. Cleanup

```bash
sudo ./cleanup.sh --dry-run
sudo ./cleanup.sh                      # unload + delete demo profile, remove GRUB drop-in
labs/common/vm/destroy-vm.sh lab05     # on the host
```

## 12. Security analysis

**What AppArmor gives.** Program-centric confinement that is easy to read and to write. A compromised confined process can only touch the paths, capabilities and network families its profile lists. It is the default MAC on Debian, Ubuntu and SUSE-family systems.

**Limits.**

- **Unconfined is the default.** A process without a profile is not restricted at all, so coverage matters more than strictness. `aa-unconfined` lists network-facing processes without a profile.
- **Path-based.** Hard links and bind mounts can present the same inode under a permitted path. AppArmor has mitigations (link rules, the `/proc` attach checks), but it does not label objects the way SELinux does.
- **Complain mode is not a safe default.** It logs and allows. A profile left in complain mode is documentation, not a control. `verify.sh` checks enforce mode.
- **Root with `CAP_MAC_ADMIN` can unload profiles.** It can, and so can anyone who can reboot with `apparmor=0`. Protect the boot chain (Secure Boot, signed UKI with a fixed command line, [lab 08](../lab-08-kernel-lockdown/README.md)) if that matters to your threat model.

**The Ubuntu userns restriction.** Unprivileged user namespaces expose kernel code paths (netfilter, mount, overlayfs) to unprivileged users that were historically reachable only by root. They were the entry point of many local privilege escalations. Ubuntu 24.04 lets unconfined processes create a namespace, but moves them into the `unprivileged_userns` profile, which denies capabilities inside it. Programs that need namespaces get a profile with a `userns,` rule. The restriction has had bypasses (Qualys reported three in March 2025, through `aa-exec`, busybox and `LD_PRELOAD` into already-allowed programs). Treat it as attack-surface reduction, not a boundary. `kernel.apparmor_restrict_unprivileged_unconfined=1` closes the `aa-exec` route.

## 13. Further exercises

1. Boot once with `lsm=lockdown,capability,landlock,yama,selinux` on Debian 13. Which LSM initializes now, and what do `aa-status` and `sestatus` say? (SELinux needs a policy and labels to be useful, so it will run without a loaded policy.)
2. Use `aa-exec -p lab05-cat -- /usr/local/bin/lab05-cat /etc/hostname` to start a program under a profile explicitly, then run `/usr/bin/cat` under the same profile. Why is the second one denied? (Hint: what does the profile grant on the executable file itself?)
3. On Ubuntu, list the profiles that carry a `userns,` rule: `grep -l '^\s*userns,' /etc/apparmor.d/*`. Pick one and read why the application needs it.
4. Set `kernel.apparmor_restrict_unprivileged_unconfined=1` and retry the `aa-exec` bypass route described in the Qualys advisory (change to a profile that allows `userns`, then `unshare -Ur id`).
5. Compare `aa-status --json | jq '.profiles | to_entries | group_by(.value) | map({(.[0].value): length})'` between Debian 13 and Ubuntu 24.04 with `apparmor-profiles` installed.

See also: [docs/06 AppArmor](../../docs/06-apparmor/README.md), [docs/04 LSM](../../docs/04-lsm/README.md), `../../examples/apparmor/`.

## Verification log

- In v6.12, `security/apparmor/lsm.c` sets `DEFINE_LSM(apparmor)` flags to `LSM_FLAG_LEGACY_MAJOR | LSM_FLAG_EXCLUSIVE` and the `enabled` parameter to mode 0444. The file contains **no** `apparmor_restrict_unprivileged_userns`, which is therefore an Ubuntu kernel patch (fetched from git.kernel.org on 2026-12-14).
- The Debian 13 kernel config (salsa `kernel-team/linux`, branch `debian/6.12/trixie`, `debian/config/config`) has `CONFIG_DEFAULT_SECURITY_APPARMOR=y` and the `CONFIG_LSM` string quoted above. The lead measured `/sys/kernel/security/lsm` on a Debian 13 VM (6.12.121+deb13-cloud-amd64).
- File lists: packages.debian.org trixie `apparmor` (4.1.0-1) and `apparmor-utils`; packages.ubuntu.com noble `apparmor` (`/usr/lib/sysctl.d/10-apparmor.conf`, `/etc/apparmor.d/unprivileged_userns`, `abi/4.0`).
- Ubuntu 24.04 default `=1`: Launchpad bug 2046477 and the Ubuntu discourse "Understanding AppArmor User Namespace Restriction". Bypasses: Qualys advisory, March 2025.
- Dry runs of `run.sh` and `cleanup.sh` ran on the lab host. A real run was refused by the VM guard. The demo profile was not parsed (container runs were not permitted).
- Open items: `[VERIFY: unshare error text on 24.04]`, `[VERIFY: lsm list content with apparmor=0 on 6.12]`, `[VERIFY: openSUSE Tumbleweed switched its default to SELinux in 2025]`, `[VERIFY: exact content of noble's 10-apparmor.conf]`.

## References

- Kernel documentation, *AppArmor*: https://docs.kernel.org/admin-guide/LSM/apparmor.html
- Kernel documentation, *Linux Security Module Development* / `lsm=`: https://docs.kernel.org/admin-guide/kernel-parameters.html
- Kernel source, `security/apparmor/lsm.c` (v6.12): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/security/apparmor/lsm.c?h=v6.12
- AppArmor wiki, profile language and core policy reference: https://gitlab.com/apparmor/apparmor/-/wikis/home
- Debian kernel config (trixie): https://salsa.debian.org/kernel-team/linux/-/blob/debian/6.12/trixie/debian/config/config
- Debian package file list, apparmor (trixie): https://packages.debian.org/trixie/amd64/apparmor/filelist
- Ubuntu package file list, apparmor (noble): https://packages.ubuntu.com/noble/amd64/apparmor/filelist
- Launchpad bug 2046477, *Enable unprivileged user namespace restrictions by default*: https://bugs.launchpad.net/bugs/2046477
- Ubuntu discourse, *Understanding AppArmor User Namespace Restriction*: https://discourse.ubuntu.com/t/understanding-apparmor-user-namespace-restriction/58007
- Qualys, *Three bypasses of Ubuntu unprivileged user namespace restrictions* (2025): https://www.qualys.com/2025/three-bypasses-of-Ubuntu-unprivileged-user-namespace-restrictions.txt
