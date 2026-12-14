# Lab 02: Inspect the Kernel Security Configuration

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (7.x notes marked) · **Distributions:** any; tested on Ubuntu 22.04.5 (6.8.0-149-generic) · **Tools:** bash ≥ 4.4, coreutils, gzip, optional mokutil · **Architectures:** x86_64, ARM64 · **Maturity:** stable interfaces (procfs, sysfs, securityfs) · **Verified:** 2026-12-10 against docs.kernel.org (admin-guide/LSM, hw-vuln, sysctl/kernel), linux-6.12.121 source, this lab host

**Lab card:** VM: any distribution (read-only, so a VM is optional) · Duration: 30–45 min · Difficulty: beginner · SPEC §24 lab 2, §4.3, §5.1 · read-only, so no [LAB ONLY] steps

**Contents:** [1](#1-objectives) · [2](#2-prerequisites) · [3](#3-required-packages) · [4](#4-architecture) · [5](#5-source-code) · [6](#6-configuration) · [7](#7-execution-commands) · [8](#8-expected-output) · [9](#9-verification) · [10](#10-troubleshooting) · [11](#11-cleanup) · [12](#12-security-analysis) · [13](#13-further-exercises)

## 1. Objectives

You will inventory a running kernel's security posture from user space, without changing anything:

1. Find the build configuration of the **running** kernel (`/proc/config.gz`, `/boot/config-$(uname -r)` or `/lib/modules/$(uname -r)/config`) and read the hardening symbols from SPEC §4.3.
2. Separate **build-time** facts (what `CONFIG_*` compiled in) from **runtime** facts (what is active now: `/sys/kernel/security/lsm`, the lockdown level, sysctls, CPU mitigations).
3. Read the CPU vulnerability status files and explain each `Mitigation:` string.
4. Detect vendor divergence from upstream. For example, the Ubuntu 6.8 kernel has `CONFIG_LOCK_DOWN_IN_SECURE_BOOT` and `kernel.apparmor_restrict_unprivileged_userns`, and neither exists in mainline.
5. Produce a report you can diff between hosts and kernels.

## 2. Prerequisites

- Any Linux host or VM. Nothing here writes to system state, so a production host is acceptable. The scripts never call `lks_require_lab_vm` because they never need it.
- An unprivileged shell. A few files (for example `/proc/sys/net/core/bpf_jit_harden`) are mode 0600, so they show `(permission denied)` unless you run as root. That is expected, and running as root is optional.
- Background: [03 Kernel hardening](../../docs/03-kernel-hardening/README.md), [04 LSM](../../docs/04-lsm/README.md), [09 Memory security](../../docs/09-memory-security/README.md).
- If you want a VM anyway: `labs/common/vm/create-vm.sh --distro debian13 --name lab02`, copy the repository in as described in [labs/common/README.md](../common/README.md), then `labs/common/vm/ssh-vm.sh lab02`.

## 3. Required packages

Everything except `mokutil` is in the base system of every distribution below.

| Family | Command (optional extras) |
|---|---|
| Debian 13 / Ubuntu 24.04 | `sudo apt install mokutil` |
| Fedora / Rocky 9 / Rocky 10 | `sudo dnf install mokutil` |
| SUSE/openSUSE | `sudo zypper install mokutil` |
| Arch | `sudo pacman -S mokutil` |
| Gentoo | `emerge --ask sys-boot/mokutil` |
| Alpine | `apk add mokutil` |
| Void | `xbps-install mokutil` |
| NixOS | `environment.systemPackages = [ pkgs.mokutil ];` |

`mokutil` is only needed for the Secure Boot line on UEFI systems. On ARM64 boards without UEFI the script prints `mokutil not installed` or an error line, which is fine. Arch and NixOS expose the configuration as `/proc/config.gz` (`CONFIG_IKCONFIG_PROC=y`). Debian, Ubuntu, Fedora, RHEL and SUSE ship `/boot/config-*`.

## 4. Architecture

```mermaid
flowchart LR
  subgraph Build["Build time (immutable for this boot)"]
    K[Kconfig .config] -->|IKCONFIG_PROC| PC[/proc/config.gz/]
    K -->|distro packaging| BC[/boot/config-uname -r/]
  end
  subgraph Boot["Boot time"]
    CMD[/proc/cmdline: lsm= lockdown= mitigations=/]
  end
  subgraph Run["Runtime state"]
    LSM[/sys/kernel/security/lsm/]
    LD[/sys/kernel/security/lockdown/]
    VUL[/sys/devices/system/cpu/vulnerabilities/*/]
    SYS[/proc/sys/kernel/*, fs/*, net/*/]
  end
  PC & BC & CMD & LSM & LD & VUL & SYS --> R[run.sh report]
  R --> V[verify.sh PASS/FAIL baseline]
```

The rule to remember: **a `CONFIG_*=y` only says the code was compiled in.** Whether it is active depends on the command line (`lsm=`, `lockdown=`, `mitigations=`, `init_on_free=`), on runtime switches (sysctls) and, for LSMs, on the `CONFIG_LSM` order and the exclusive-LSM rule (see [04 LSM](../../docs/04-lsm/README.md)).

## 5. Source code

| File | Role |
|---|---|
| [`run.sh`](run.sh) | Read-only report. It detects the config source, then prints the LSM, lockdown, module-signing, memory-hardening and debug symbols, the active LSMs, the CPU vulnerability files, about 23 sysctls and the module and taint state. `--out FILE` also writes the report to a file you name. `--config FILE` analyzes another kernel's config. |
| [`verify.sh`](verify.sh) | 21 read-only baseline checks with `lks_check` and `lks_summary`. A FAIL is a finding to explain, not a lab error. |

There is no `cleanup.sh`: the only file the lab can create is the `--out` report, at a path you choose.

How the config lookup works. `run.sh` tries, in order: `--config`, `/proc/config.gz` (needs `CONFIG_IKCONFIG=y` + `CONFIG_IKCONFIG_PROC=y`), `/boot/config-$(uname -r)`, then `/lib/modules/$(uname -r)/config`. It reports a symbol as `absent` when the symbol does not appear at all. That usually means the symbol does not exist in this kernel version or architecture: `CONFIG_SHADOW_CALL_STACK` is absent on x86_64, and `CONFIG_MITIGATION_PAGE_TABLE_ISOLATION` is absent before 6.9 because it was called `CONFIG_PAGE_TABLE_ISOLATION` then. It reports `not set` when Kconfig offered the symbol and it was disabled.

## 6. Configuration

None. Optional environment:

- `--config ~/linux-6.12.121/.config` compares a kernel you are building (lab 01) with the running one.
- Run as root to read the 0600 sysctls. Running as root does not change behavior.

## 7. Execution commands

```bash
cd ~/enforcing-linux/labs/lab-02-inspect-kernel-config   # or the repo path on this host
./run.sh | less
./run.sh --out ~/lab02-$(hostname)-$(uname -r).txt
./verify.sh

# Manual equivalents you should be able to type from memory:
zcat /proc/config.gz 2>/dev/null | grep -E 'CONFIG_(LSM|SECURITY_LOCKDOWN_LSM|MODULE_SIG_FORCE)=' \
  || grep -E 'CONFIG_(LSM|SECURITY_LOCKDOWN_LSM|MODULE_SIG_FORCE)=' "/boot/config-$(uname -r)"
cat /sys/kernel/security/lsm; echo
cat /sys/kernel/security/lockdown
grep -r . /sys/devices/system/cpu/vulnerabilities/
sysctl kernel.kptr_restrict kernel.dmesg_restrict kernel.yama.ptrace_scope \
       kernel.unprivileged_bpf_disabled kernel.perf_event_paranoid
cat /proc/cmdline

# Compare two kernels (for example the distro kernel and your lab-01 build):
diff <(./run.sh --config /boot/config-6.12.48+deb13-amd64) \
     <(./run.sh --config /boot/config-6.12.121-lab01) | less   # example file names
```

## 8. Expected output

Captured on the lab host (Ubuntu 22.04.5, HWE kernel 6.8.0-149-generic, x86_64, Secure Boot on), 2026-12-10, trimmed:

```text
=== Kernel ===
release      : 6.8.0-149-generic
virt         : none

=== Kernel configuration source ===
file         : /boot/config-6.8.0-149-generic

=== LSM build options (SPEC 4.3) ===
CONFIG_SECURITY_SELINUX            y
CONFIG_SECURITY_APPARMOR           y
CONFIG_SECURITY_TOMOYO             y
CONFIG_SECURITY_LOADPIN            not set
CONFIG_SECURITY_LANDLOCK           y
CONFIG_BPF_LSM                     y
CONFIG_SECURITY_IPE                absent
CONFIG_LSM                         "landlock,lockdown,yama,integrity,apparmor"

=== Lockdown and module signing ===
CONFIG_LOCK_DOWN_KERNEL_FORCE_NONE       y
CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT      absent
CONFIG_LOCK_DOWN_IN_SECURE_BOOT          y
CONFIG_MODULE_SIG                        y
CONFIG_MODULE_SIG_FORCE                  not set

=== Memory and self-protection ===
CONFIG_INIT_ON_FREE_DEFAULT_ON           not set
CONFIG_LIST_HARDENED                     not set
CONFIG_PAGE_TABLE_ISOLATION              y
CONFIG_MITIGATION_PAGE_TABLE_ISOLATION   absent
CONFIG_SHADOW_CALL_STACK                 absent
CONFIG_PROC_KCORE                        y

=== Active LSMs (runtime) ===
/sys/kernel/security/lsm      : lockdown,capability,landlock,yama,apparmor
/sys/kernel/security/lockdown : none [integrity] confidentiality
SELinux enforce               : (absent)
AppArmor enabled              : Y
TOMOYO policy dir             : absent

=== CPU vulnerabilities (/sys/devices/system/cpu/vulnerabilities) ===
meltdown                     Not affected
spectre_v2                   Mitigation: Enhanced / Automatic IBRS; IBPB: conditional; PBRSB-eIBRS: SW sequence; BHI: BHI_DIS_S
reg_file_data_sampling       Mitigation: Clear Register File
vmscape                      Mitigation: IBPB before exit to userspace

=== Security-relevant sysctls ===
kernel.kptr_restrict                           1
kernel.perf_event_paranoid                     4
kernel.unprivileged_bpf_disabled               2
net.core.bpf_jit_harden                        (permission denied)
kernel.apparmor_restrict_unprivileged_userns   0
dev.tty.legacy_tiocsti                         0

=== Module and kernel-image state ===
tainted                       : 4097
module sig_enforce            : Y
Secure Boot (mokutil)         : SecureBoot enabled
```

How to read this output:

- `CONFIG_SECURITY_TOMOYO=y` and `CONFIG_SECURITY_SELINUX=y` are compiled in, but **TOMOYO and SELinux are not in `/sys/kernel/security/lsm`**: `CONFIG_LSM` does not list them, and the boot did not pass `lsm=`. Compiled in is not the same as active.
- `lockdown: [integrity]` even though `CONFIG_LOCK_DOWN_KERNEL_FORCE_NONE=y`. The Ubuntu-only `CONFIG_LOCK_DOWN_IN_SECURE_BOOT=y` raised it because Secure Boot is on. Mainline 6.12 has neither symbol; Debian carries the equivalent patch as `CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT` `[OUT-OF-TREE]` (see [lab 08](../lab-08-kernel-lockdown/README.md)).
- `module sig_enforce: Y` while `CONFIG_MODULE_SIG_FORCE` is not set. Lockdown (integrity) forces signature enforcement at runtime.
- `perf_event_paranoid = 4` is above the upstream maximum of 2. The value 3 and above comes from the Debian/Ubuntu patch `security-perf-allow-further-restriction-of-perf_event_open` `[OUT-OF-TREE]`.
- `tainted = 4097` decodes to bit 0 (proprietary module, P) + bit 12 (out-of-tree module, O). Decode it with `tools/debugging/kernel-chktaint` from the kernel tree, or with [docs.kernel.org tainted-kernels](https://docs.kernel.org/admin-guide/tainted-kernels.html).
- `kernel.apparmor_restrict_unprivileged_userns` exists only on Ubuntu kernels `[OUT-OF-TREE]`. It is 0 on 22.04 and 1 by default on 24.04 (see [lab 05](../lab-05-apparmor-configure/README.md)).

A Debian 13 VM (kernel 6.12) should show `CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,integrity,apparmor,selinux,smack,tomoyo,bpf,ipe"` (from Debian's `debian/config/config`). Its runtime list should then include **both `apparmor` and `tomoyo`** because TOMOYO is not an exclusive LSM, while SELinux and Smack are dropped because AppArmor, also exclusive, comes first `[VERIFY: on a booted Debian 13 VM]`.

## 9. Verification

```bash
./verify.sh; echo "exit=$?"
```

On the lab host all 21 checks passed (`All checks passed.`, exit 0). Typical FAILs elsewhere and what they mean:

| FAIL | Typical cause |
|---|---|
| kernel config not readable | Custom kernel without `IKCONFIG_PROC` and no `/boot/config-*` installed |
| a major MAC LSM is active | Minimal or cloud kernel booted with `lsm=` lacking a MAC LSM, or `selinux=0`/`apparmor=0` |
| `kernel.unprivileged_bpf_disabled >= 1` | Kernels older than 5.16 without `CONFIG_BPF_UNPRIV_DEFAULT_OFF`, or the admin reset it to 0 |
| `kernel.dmesg_restrict = 1` | Fedora/RHEL default 0 (`CONFIG_SECURITY_DMESG_RESTRICT` not set) |
| CPU vulnerability `Vulnerable` | Booted with `mitigations=off`, outdated microcode, or a kernel older than the advisory |

Cross-check a single symbol with the kernel's own tool, from a kernel source tree:
`scripts/config --file "/boot/config-$(uname -r)" --state SECURITY_LOCKDOWN_LSM` prints `y`.

## 10. Troubleshooting

| Symptom | Fix |
|---|---|
| `no config found` | `sudo modprobe configs` creates `/proc/config.gz` when `CONFIG_IKCONFIG=m`. That loads a module, so do it only in a VM. Or install the distro's kernel config file. |
| `/sys/kernel/security/lsm: (absent)` | securityfs not mounted: `mount | grep securityfs`. systemd mounts it at boot. In a container it is usually hidden. |
| `(permission denied)` on some sysctls | Mode 0600 files. Re-run as root if you need the value. |
| Values differ between `sysctl -a` and the report | A sysctl changed since boot. `/etc/sysctl.d/*.conf` sets values at boot only, so compare with `systemd-analyze cat-config sysctl.d`. |
| Running inside a container | The kernel is the host's. LSM and lockdown lines describe the host kernel, and namespaced sysctls (`net.*`) describe the container. |

## 11. Cleanup

Nothing to clean. If you used `--out`, delete that file. No `cleanup.sh` is shipped because the lab changes no state.

## 12. Security analysis

- **What this inventory proves.** It shows which mechanisms the running kernel *can* enforce and which it *is* enforcing now. Both matter: attackers target the running state.
- **What it does not prove.** A `CONFIG_*` line can be stale. `/boot/config-*` can be edited after the build, and only `/proc/config.gz` is embedded in the image. sysctls can change at any moment unless `kernel.modules_disabled`, lockdown or LSM policy prevents it. Mitigation strings report what the kernel *believes*; they do not measure microcode correctness.
- **Information exposure.** The files read here are world-readable by design. On multi-tenant hosts consider that `/proc/config.gz` and `/boot/config-*` reveal the attack surface. Hiding them adds little because the distro config is public.
- **Vendor vs upstream.** Every distro adds patches: lockdown on Secure Boot, perf paranoia > 2, `unprivileged_userns_clone`, AppArmor userns mediation. Report them as such (`[OUT-OF-TREE]`), never as upstream features. Lab 02 is the habit-forming step: **test the feature, not the version number.**
- **Least privilege.** The script runs unprivileged on purpose. Root only adds a few values and is not needed for the lab objectives.

## 13. Further exercises

1. Run `./run.sh --config` against the Debian 13, Fedora and Rocky 10 kernel configs, which are in each distro's kernel source package. Tabulate the differences in `CONFIG_LSM` and lockdown.
2. Install `kernel-hardening-checker` (see [lab 01](../lab-01-hardened-kernel-build/README.md), section 3) and run `kernel-hardening-checker -a` or `-c /boot/config-$(uname -r) -l /proc/cmdline -s <(sudo sysctl -a)`. Compare its verdicts with `verify.sh`.
3. Write a `jq`-friendly JSON variant of `run.sh`, then compare it with `scripts/audit/lks-audit` ([21 Audit](../../docs/21-audit/README.md)).
4. Boot a VM with `mitigations=off` and observe which vulnerability files flip to `Vulnerable`. Do this in a lab VM only.
5. Decode `/proc/sys/kernel/tainted` bit by bit with `tools/debugging/kernel-chktaint`.

### Verification log

- Ran `run.sh` and `verify.sh` on the lab host, 2026-12-10. Output above is real and trimmed. `shellcheck -x` passes on both scripts.
- Debian 13 `CONFIG_LSM` and TOMOYO options: `debian/config/config` on salsa.debian.org, branch `debian/6.12/trixie`, fetched 2026-12-10.
- TOMOYO is not `LSM_FLAG_EXCLUSIVE` while AppArmor, SELinux and Smack are: `security/{tomoyo/tomoyo.c,apparmor/lsm.c}` in linux-6.12.121.
- Open: `[VERIFY: runtime /sys/kernel/security/lsm on a booted Debian 13 VM]`.

### References

- Linux Security Module Usage. https://docs.kernel.org/admin-guide/LSM/index.html
- Hardware vulnerabilities. https://docs.kernel.org/admin-guide/hw-vuln/index.html
- /proc/sys/kernel documentation. https://docs.kernel.org/admin-guide/sysctl/kernel.html
- Tainted kernels. https://docs.kernel.org/admin-guide/tainted-kernels.html
- Debian kernel config. https://salsa.debian.org/kernel-team/linux/-/blob/debian/6.12/trixie/debian/config/config
- KSPP recommended settings. https://kspp.github.io/Recommended_Settings
