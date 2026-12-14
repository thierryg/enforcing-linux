# Lab 08 — Kernel lockdown: what it blocks, how it is set, why it only goes up

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (lockdown LSM upstream since 5.4; 7.x notes marked) · **Distributions:** Debian 13 (primary), Ubuntu 24.04, Fedora 43, Rocky 9/10 · **Tools:** mokutil, dd, kexec-tools (optional), grubby (Fedora/Rocky) or update-grub (Debian/Ubuntu) · **Architectures:** x86_64, ARM64 (UEFI) · **Maturity:** stable upstream LSM; the automatic "lock down under Secure Boot" is a distribution patch (`CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT`) · **Verified:** 2026-12-14 against security/lockdown/lockdown.c, include/linux/security.h (`enum lockdown_reason`), security/security.c (`lockdown_reasons[]`), drivers/char/mem.c, fs/proc/kcore.c, fs/tracefs/inode.c, kernel/kexec.c, kernel/power/hibernate.c, kernel/bpf/helpers.c, kernel/trace/bpf_trace.c (all v6.12), Debian kernel config `debian/6.12/trixie`, kernel_lockdown(7), and a Debian 13 Secure Boot VM measured by the lead

**Lab card:** VM `debian13` (or `ubuntu2404` / `fedora` / `rocky10`) created with `--uefi --secure-boot` (`labs/common/vm/create-vm.sh --distro debian13 --name lab08 --uefi --secure-boot`) · 30 min (+1 reboot per optional step) · beginner to intermediate · SPEC §5.5 (Lockdown LSM), §16, §24 (lab 8) · `[LAB ONLY]`

**Contents:** [1](#1-objectives) · [2](#2-prerequisites) · [3](#3-required-packages) · [4](#4-architecture) · [5](#5-source-code) · [6](#6-configuration) · [7](#7-execution-commands) · [8](#8-expected-output) · [9](#9-verification) · [10](#10-troubleshooting) · [11](#11-cleanup) · [12](#12-security-analysis) · [13](#13-further-exercises)

## 1. Objectives

- Read the lockdown state from `/sys/kernel/security/lockdown`, and connect it to Secure Boot (`mokutil --sb-state`), the kernel configuration and the boot log.
- Know the three levels (`none`, `integrity`, `confidentiality`) and the exact list of things each blocks, straight from `enum lockdown_reason` in `include/linux/security.h`.
- Demonstrate blocked interfaces with **safe, read-only** commands: `/dev/mem`, `/dev/port`, hibernation, legacy `kexec_load`, and in confidentiality mode `/proc/kcore`.
- Prove that lockdown can be **raised** at run time but never **lowered**, and set it from the command line with `lockdown=` on machines without Secure Boot.

## 2. Prerequisites

- A UEFI VM with Secure Boot and Microsoft keys: `labs/common/vm/create-vm.sh --distro debian13 --name lab08 --uefi --secure-boot`, then `labs/common/vm/ssh-vm.sh lab08`. On a VM without Secure Boot, use `run.sh bootparam integrity` instead (section 7.3).
- Root in the VM: `[ROOT REQUIRED: /dev/mem, /proc/kcore and writes to /sys/kernel/security/lockdown]`.
- `run.sh raise` is **irreversible until reboot**. Run it last.
- Related labs: [lab 09](../lab-09-module-signing/README.md) shows the unsigned-module case in depth, and [lab 21](../lab-21-ima-evm/README.md) covers IMA appraisal, which complements lockdown.

## 3. Required packages

| Family | Command |
|---|---|
| Debian 13 / Ubuntu 24.04 | `apt install mokutil coreutils` (optional: `kexec-tools`, see the warning below) |
| Fedora 43 / Rocky 9 / 10 | `dnf install mokutil coreutils kexec-tools grubby` (usually preinstalled for kdump) |
| openSUSE | `zypper install mokutil kexec-tools` |

**Warning, Debian/Ubuntu `kexec-tools`.** Its debconf question "Should kexec-tools handle reboots?" can make every `systemctl reboot` a kexec, and a kexec under Secure Boot can then fail. `run.sh` never installs it. It only probes `kexec_load` if `kexec` is already present. If you install it, answer **No**, or install with `DEBIAN_FRONTEND=noninteractive` and check `/etc/default/kexec` (`LOAD_KEXEC=false`) `[VERIFY: kexec-tools debconf default on Debian 13]`.

## 4. Architecture

```mermaid
flowchart TB
  subgraph set[How the level is set - only upwards]
    CFG["CONFIG_LOCK_DOWN_KERNEL_FORCE_{NONE,INTEGRITY,CONFIDENTIALITY}<br/>(Debian: FORCE_NONE)"] --> LVL
    SB["UEFI Secure Boot + distro patch<br/>CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT=y"] --> LVL
    CMD["lockdown=integrity|confidentiality<br/>(early_param)"] --> LVL
    SFS["echo confidentiality ><br/>/sys/kernel/security/lockdown"] --> LVL
    LVL[(kernel_locked_down)]
  end
  subgraph check[How it is checked]
    C1["open /dev/mem → security_locked_down(LOCKDOWN_DEV_MEM)"]
    C2["kexec_load → LOCKDOWN_KEXEC"]
    C3["open /proc/kcore → LOCKDOWN_KCORE"]
    C4["bpf_probe_read_kernel → LOCKDOWN_BPF_READ_KERNEL"]
    C1 & C2 & C3 & C4 --> H["lockdown_is_locked_down(what):<br/>if (kernel_locked_down >= what) → -EPERM<br/>+ 'Lockdown: comm: reason is restricted'"]
    H --> LVL
  end
```

The mechanism (`security/lockdown/lockdown.c`, v6.12):

- `enum lockdown_reason` is **ordered**. Every reason below `LOCKDOWN_INTEGRITY_MAX` is an *integrity* reason, and every reason between it and `LOCKDOWN_CONFIDENTIALITY_MAX` a *confidentiality* reason. The level is just the enum value of the last marker.
- `lockdown_is_locked_down(what)` returns `-EPERM` if `kernel_locked_down >= what`, and logs (rate-limited) `Lockdown: <comm>: <reason> is restricted; see man kernel_lockdown.7`.
- `lock_kernel_down(where, level)` returns `-EPERM` if `kernel_locked_down >= level`, so the level can **only increase**. It logs `Kernel is locked down from <where>; see man kernel_lockdown.7`. The `where` is `command line`, `Kernel configuration`, `securityfs`, or, through the distribution Secure Boot patch, an EFI string.
- The securityfs `write` handler only accepts the strings `none`, `integrity` and `confidentiality` and calls `lock_kernel_down()`. Writing `none`, or the current level, always fails with `EPERM`.

What each level blocks: the reasons in `include/linux/security.h`, with their log strings from `security/security.c`:

| Level | Reason (enum) | Log string | Example interface |
|---|---|---|---|
| integrity | `LOCKDOWN_MODULE_SIGNATURE` | unsigned module loading | `finit_module` of an unsigned `.ko` (lab 09) |
| integrity | `LOCKDOWN_DEV_MEM` | /dev/mem,kmem,port | `open("/dev/mem")` (`drivers/char/mem.c`) |
| integrity | `LOCKDOWN_EFI_TEST` | /dev/efi_test access | efi_test driver |
| integrity | `LOCKDOWN_KEXEC` | kexec of unsigned images | `kexec_load(2)` (`kernel/kexec.c`); `kexec_file_load` needs a valid signature |
| integrity | `LOCKDOWN_HIBERNATION` | hibernation | `/sys/power/disk` shows `[disabled]` |
| integrity | `LOCKDOWN_PCI_ACCESS`, `LOCKDOWN_IOPORT`, `LOCKDOWN_MSR` | direct PCI access, raw io port access, raw MSR access | PCI BAR writes via sysfs, `ioperm`/`iopl`, MSR writes |
| integrity | `LOCKDOWN_ACPI_TABLES`, `LOCKDOWN_DEVICE_TREE` | modifying ACPI tables, modifying device tree contents | `acpi_rsdp=`, custom method, DT overlays |
| integrity | `LOCKDOWN_PCMCIA_CIS`, `LOCKDOWN_TIOCSSERIAL`, `LOCKDOWN_MODULE_PARAMETERS` | ... | unsafe module parameters (`io=`, `irq=` on some drivers) |
| integrity | `LOCKDOWN_MMIOTRACE`, `LOCKDOWN_DEBUGFS`, `LOCKDOWN_XMON_WR`, `LOCKDOWN_BPF_WRITE_USER`, `LOCKDOWN_DBG_WRITE_KERNEL`, `LOCKDOWN_RTAS_ERROR_INJECTION` | unsafe mmio, debugfs access, ..., use of bpf to write user RAM, use of kgdb/kdb to write kernel RAM | `bpf_probe_write_user` (`kernel/trace/bpf_trace.c`) |
| confidentiality | `LOCKDOWN_KCORE` | /proc/kcore access | `open("/proc/kcore")` (`fs/proc/kcore.c`) |
| confidentiality | `LOCKDOWN_KPROBES` | use of kprobes | kprobe events |
| confidentiality | `LOCKDOWN_BPF_READ_KERNEL` | use of bpf to read kernel RAM | `bpf_probe_read_kernel` (helpers.c, bpf_trace.c) |
| confidentiality | `LOCKDOWN_DBG_READ_KERNEL`, `LOCKDOWN_PERF`, `LOCKDOWN_TRACEFS`, `LOCKDOWN_XMON_RW`, `LOCKDOWN_XFRM_SECRET` | ..., unsafe use of perf, use of tracefs, ..., xfrm SA secret | tracefs file creation (`fs/tracefs/inode.c`), IPsec key dump |

Two consequences of where the checks are placed:

- **tracefs.** In v6.12, `LOCKDOWN_TRACEFS` is checked in `tracefs_create_file()` and `tracefs_create_dir()`, so at **creation** time. A kernel booted with `lockdown=confidentiality` has an empty tracefs. Raising to confidentiality at run time does not remove files that already exist.
- **eBPF.** Lockdown does not forbid BPF in general. It removes the helpers that read kernel memory (confidentiality) or write user memory (integrity). Tracing tools that rely on `bpf_probe_read_kernel` stop working under confidentiality ([docs/11 eBPF](../../docs/11-ebpf/README.md)).

## 5. Source code

| File | Role |
|---|---|
| [`run.sh`](run.sh) | Steps `inspect`, `probe` (read-only probes), `lower` (expected EPERM), `raise` (irreversible), `bootparam integrity|confidentiality|remove`. |
| [`verify.sh`](verify.sh) | Eight read-only checks. Its "cannot be lowered" check writes `none`, which by construction can never change state. |
| [`cleanup.sh`](cleanup.sh) | Removes a `lockdown=` boot parameter added by the lab and unloads any kexec image. |

Every probe reads at most one byte, or only loads a kexec image (never executes it), so nothing changes on a system that is **not** locked down either.

```bash
dd if=/dev/mem   of=/dev/null bs=1 count=1     # LOCKDOWN_DEV_MEM
dd if=/dev/port  of=/dev/null bs=1 count=1     # LOCKDOWN_DEV_MEM
cat /sys/power/disk                            # [disabled] under lockdown
kexec -l -c /boot/vmlinuz-$(uname -r) --initrd=... --reuse-cmdline; kexec -u   # LOCKDOWN_KEXEC (-c = kexec_load)
dd if=/proc/kcore of=/dev/null bs=1 count=1    # LOCKDOWN_KCORE (confidentiality)
```

## 6. Configuration

Kernel configuration on Debian 13 (salsa `debian/6.12/trixie:debian/config/config`):

```text
CONFIG_SECURITY_LOCKDOWN_LSM=y
CONFIG_LOCK_DOWN_KERNEL_FORCE_NONE=y
CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT=y
CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,integrity,apparmor,selinux,smack,tomoyo,bpf,ipe"
CONFIG_DEVMEM=y
CONFIG_STRICT_DEVMEM=y
CONFIG_IO_STRICT_DEVMEM=y
```

Ways to set the level, from the weakest to the strongest guarantee:

| Method | Persists | Who can undo it |
|---|---|---|
| `echo integrity > /sys/kernel/security/lockdown` | until reboot | nobody until reboot; but it starts late, after early boot code ran unrestricted |
| `lockdown=integrity` on the command line | as long as the boot entry has it | anyone who can edit the boot entry: protect GRUB with a password, or use a signed UKI with an embedded command line |
| Secure Boot + `CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT` (Debian, Ubuntu, Fedora, RHEL) | every Secure Boot boot | only by disabling Secure Boot in firmware (physical/console access) or `mokutil --disable-validation` (needs MokManager confirmation at the console) |
| `CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY=y` / `_CONFIDENTIALITY=y` | built into the kernel | nobody without another kernel |

Upstream does **not** tie lockdown to Secure Boot. The `CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT` option comes from the distribution patch set ("efi: Lock down the kernel if booted in secure boot mode"). That is why the same Debian kernel reports `none` without Secure Boot and `integrity` with it. The symbol name is not uniform across distributions. Ubuntu's 6.8 kernel on the lab host has `CONFIG_LOCK_DOWN_IN_SECURE_BOOT=y` (no `EFI_`) and also `CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y`; it reports `none [integrity] confidentiality` with Secure Boot on. The `inspect` step greps `CONFIG_LOCK_DOWN_*` to catch both `[VERIFY: symbol name in Fedora 43 / Rocky 10 kernels]`.

## 7. Execution commands

### 7.1 Inspect and probe (Secure Boot VM, integrity)

```bash
cd labs/lab-08-kernel-lockdown
sudo ./run.sh inspect
sudo ./run.sh probe
sudo ./run.sh lower          # write "none": refused
sudo ./verify.sh
```

### 7.2 Raise to confidentiality (irreversible until reboot)

```bash
sudo ./run.sh raise          # writes "confidentiality", then re-runs the probes
sudo reboot                  # the only way back to integrity
```

### 7.3 Without Secure Boot (any VM)

```bash
sudo ./run.sh bootparam integrity && sudo reboot
cat /sys/kernel/security/lockdown        # none [integrity] confidentiality
sudo ./run.sh bootparam confidentiality && sudo reboot
sudo ./run.sh probe                      # tracefs now has 0 entries
sudo ./run.sh bootparam remove && sudo reboot
```

On Fedora/Rocky `run.sh` uses `grubby --update-kernel=ALL --args=lockdown=...`. On Debian/Ubuntu it writes `/etc/default/grub.d/99-lks-lab08.cfg` and runs `update-grub`.

## 8. Expected output

`inspect`. The state and Secure Boot lines were **measured by the lead** on the Debian 13 Secure Boot VM (6.12.121+deb13-cloud-amd64, 2026-12-14). The boot-log line follows the `lock_kernel_down()` format; the `where` string comes from Debian's patch `[VERIFY: exact "EFI Secure Boot mode" wording in Debian's patch]`.

```text
$ cat /sys/kernel/security/lockdown
none [integrity] confidentiality
$ mokutil --sb-state
SecureBoot enabled
$ grep ... /boot/config-6.12.121+deb13-cloud-amd64
CONFIG_SECURITY_LOCKDOWN_LSM=y
CONFIG_LOCK_DOWN_KERNEL_FORCE_NONE=y
CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT=y
$ dmesg | grep -iE "locked down|lockdown"
[    0.000000] Kernel is locked down from EFI Secure Boot mode; see man kernel_lockdown.7
```

`probe` under integrity, then `lower`. Reconstructed from the source paths above, not recorded. `dd` reports the `EPERM` from `open()`:

```text
lockdown: none [integrity] confidentiality
integrity-level reasons (blocked in integrity AND confidentiality):
  read 1 byte of /dev/mem (LOCKDOWN_DEV_MEM)   BLOCKED: dd: failed to open '/dev/mem': Operation not permitted
  read 1 byte of /dev/port (LOCKDOWN_DEV_MEM)  BLOCKED: dd: failed to open '/dev/port': Operation not permitted
  hibernation (/sys/power/disk)                [disabled]
  kexec_load                                   skipped (kexec-tools not installed)
confidentiality-level reasons (allowed in integrity, blocked in confidentiality):
  read 1 byte of /proc/kcore (LOCKDOWN_KCORE)  allowed
  tracefs files (LOCKDOWN_TRACEFS, at creation) 1xx entries
kernel log:
Lockdown: dd: /dev/mem,kmem,port is restricted; see man kernel_lockdown.7
[lab] attempting to lower lockdown to 'none' (expected to fail with EPERM)
write 'none' -> refused (Operation not permitted); state: none [integrity] confidentiality
```

On Fedora/Rocky, where `kexec-tools` is installed for kdump, the `kexec_load` line reads `BLOCKED: kexec_load failed: Operation not permitted` (exact text depends on the kexec-tools version) and the log adds `Lockdown: kexec: kexec of unsigned images is restricted`.

`raise`:

```text
state: none integrity [confidentiality]
Kernel is locked down from securityfs; see man kernel_lockdown.7
  read 1 byte of /proc/kcore (LOCKDOWN_KCORE)  BLOCKED: dd: failed to open '/proc/kcore': Operation not permitted
  tracefs files (LOCKDOWN_TRACEFS, at creation) 1xx entries     (unchanged: created at boot)
Lockdown: dd: /proc/kcore access is restricted; see man kernel_lockdown.7
```

## 9. Verification

```bash
sudo ./verify.sh
```

```text
[PASS] lockdown LSM is in /sys/kernel/security/lsm
[PASS] /sys/kernel/security/lockdown is readable
[PASS] lockdown level is integrity or confidentiality
[PASS] UEFI Secure Boot is enabled (mokutil --sb-state)
[PASS] /dev/mem cannot be read
[PASS] hibernation is disabled (/sys/power/disk)
[PASS] lockdown cannot be lowered to 'none'
[PASS] kernel logged 'Kernel is locked down from ...'

All checks passed.
```

On a non-Secure-Boot VM using `lockdown=integrity`, the Secure Boot check fails by design. Everything else passes.

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `cat: /sys/kernel/security/lockdown: No such file` | Lockdown LSM not built in, or not in the active list (`lsm=` without `lockdown`). | `grep SECURITY_LOCKDOWN /boot/config-$(uname -r)`; check `/proc/cmdline`. |
| `[none]` on a Secure Boot VM | The VM booted without Secure Boot (OVMF without enrolled keys), or the kernel lacks the distribution patch. | `mokutil --sb-state`; recreate with `--secure-boot`. |
| `/dev/mem` readable although locked down | It is not: check the exit status. `dd` prints `0+0 records` on failure. | `run.sh probe` prints the error line. |
| `dd: failed to open '/dev/mem': Operation not permitted` with lockdown `none` | `CONFIG_STRICT_DEVMEM`/`IO_STRICT_DEVMEM` refuse the RAM range, not lockdown. | Read `dmesg`: lockdown logs `Lockdown: dd: ...`, STRICT_DEVMEM does not. |
| Tool X (bpftrace, perf, crash) broke after enabling confidentiality | Expected: kernel-memory read paths are gone. | Use integrity on hosts that need tracing; keep confidentiality for systems holding secrets. |
| `grubby: command not found` on Debian | Expected. | The script uses the GRUB drop-in instead. |

## 11. Cleanup

```bash
sudo ./cleanup.sh --dry-run
sudo ./cleanup.sh            # remove lockdown= from the boot entries, unload kexec image
sudo reboot                  # resets a run-time raise
labs/common/vm/destroy-vm.sh lab08    # on the host
```

## 12. Security analysis

**Threat model.** Lockdown draws a line between **root** and **the kernel**. Without it, uid 0 can turn root into ring 0 in many ways:

- load a module;
- write `/dev/mem`;
- kexec a different kernel;
- tamper with the hibernation image;
- poke MSRs or I/O ports;
- rewrite ACPI tables.

With Secure Boot, that would break the chain of trust that the firmware, shim and GRUB just established. Integrity mode closes these routes. Confidentiality mode also stops root from **reading** kernel memory, where keys (dm-crypt, kernel keyring, IPsec SAs) live.

**What it does not do.**

- Lockdown does not stop kernel exploits. A memory-corruption bug gives the attacker ring 0 anyway, and exploit code can then simply overwrite `kernel_locked_down`. Pair it with the hardening in [docs/03](../../docs/03-kernel-hardening/README.md) and fast patching.
- It does not restrict **signed** modules. A signed but vulnerable driver (BYOVD) remains a way in, and only dbx/MOKX key revocation and module blocklists help.
- It does not protect user-space secrets or files. That is the role of LSMs (labs 03–07), IMA/EVM (lab 21) and disk encryption.
- A command-line-only lockdown is as strong as the boot-entry protection. Without Secure Boot, an attacker with root can drop `lockdown=` and reboot. That is why the meaningful deployment is Secure Boot + distribution patch, or a signed UKI with a fixed command line.

**Operational trade-offs.** Integrity mode breaks out-of-tree unsigned modules (sign them: lab 09), hibernation, legacy kexec (use `kexec_file_load` with signed kernels, which kdump does) and a few hardware tools that poke I/O ports. Confidentiality also breaks most kernel tracing. Choose per role.

## 13. Further exercises

1. Build a kernel with `CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY=y` ([lab 01](../lab-01-hardened-kernel-build/README.md)) and check that `lockdown=integrity` on the command line cannot lower it.
2. With confidentiality active, run `bpftrace -e 'kprobe:do_sys_openat2 { printf("%s\n", comm); }'` and read the error and the `Lockdown:` log line.
3. Load the running kernel with `kexec -l -s` (the `kexec_file_load` path, signature checked) and with `kexec -l -c` (legacy). Explain why only one is blocked under Secure Boot.
4. Find where `LOCKDOWN_MODULE_PARAMETERS` is used (`grep -rn LOCKDOWN_MODULE_PARAMETERS drivers/`) and name a driver parameter it protects.
5. Compare `lockdown=` with `CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y`: what can run before a non-early lockdown LSM initializes?
6. Check `mokutil --disable-validation` on a test VM: what has to happen at the console before Secure Boot validation, and therefore lockdown, is really off?

See also: [docs/17 Secure Boot](../../docs/17-secure-boot/README.md), [docs/04 LSM](../../docs/04-lsm/README.md), [lab 09](../lab-09-module-signing/README.md).

## Verification log

- v6.12 sources fetched from git.kernel.org (stable tree, tag v6.12) on 2026-12-14:
  - `security/lockdown/lockdown.c`: `lock_kernel_down()` refuses `level <=` current; the log formats; `lockdown_param()` accepts `integrity` and `confidentiality`; the `FORCE_*` handling; the `lockdown_write` string matching.
  - `include/linux/security.h`: the full `enum lockdown_reason`, as tabulated.
  - `security/security.c`: the `lockdown_reasons[]` strings.
  - Check sites: `drivers/char/mem.c` (`open_port`, `LOCKDOWN_DEV_MEM`), `fs/proc/kcore.c` (`LOCKDOWN_KCORE`), `fs/tracefs/inode.c` (create-time checks), `kernel/kexec.c` (`LOCKDOWN_KEXEC`), `kernel/power/hibernate.c` (`hibernation_available()`, `[disabled]`), `kernel/bpf/helpers.c` and `kernel/trace/bpf_trace.c` (BPF read/write helpers).
- Debian 13 config: salsa `debian/6.12/trixie`. The live state (`none [integrity] confidentiality`, `SecureBoot enabled`) was measured by the lead on a Debian 13 Secure Boot VM.
- Dry runs of `run.sh` and `cleanup.sh` ran on the host. A real `lower`/`raise`/`bootparam` was refused by the VM guard. `run.sh inspect` and `verify.sh` were run read-only on the host (Ubuntu 22.04, which reports `none [integrity] confidentiality`, see `validation-L1b.md`).
- Open items: `[VERIFY: symbol name in Fedora 43 / Rocky 10 kernels]`; `[VERIFY: exact "EFI Secure Boot mode" wording in Debian's patch]`; `[VERIFY: kexec-tools debconf default on Debian 13]`; `[VERIFY: kexec-tools error text for kexec_load EPERM]`.

## References

- kernel_lockdown(7): https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html
- Kernel documentation, kernel parameters (`lockdown=`): https://docs.kernel.org/admin-guide/kernel-parameters.html
- Kernel source, `security/lockdown/lockdown.c` (v6.12): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/security/lockdown/lockdown.c?h=v6.12
- Kernel source, `include/linux/security.h` (v6.12): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/linux/security.h?h=v6.12
- Kernel source, `security/lockdown/Kconfig` (v6.12): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/security/lockdown/Kconfig?h=v6.12
- Debian kernel config (trixie): https://salsa.debian.org/kernel-team/linux/-/blob/debian/6.12/trixie/debian/config/config
- LWN, *Lockdown as a security module* (2019): https://lwn.net/Articles/791863/
