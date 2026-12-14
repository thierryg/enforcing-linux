# Lab 21 — IMA measurement, appraisal and EVM with a TPM 2.0 in a Secure Boot VM

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (IMA and EVM are LSMs in `/sys/kernel/security/lsm` since 6.9; older kernels such as Rocky 9's 5.14 still have IMA, but not in that list) · **Distributions:** Debian 13 (reference, measured), Fedora (current), Ubuntu 24.04 LTS, Rocky Linux 9/10 · **Tools:** ima-evm-utils (`evmctl`) 1.5+, tpm2-tools 5.x, keyutils, attr, e2fsprogs, GRUB (`update-grub`) or `grubby` · **Architectures:** x86_64 (UEFI + swtpm), ARM64 (UEFI, untested) · **Maturity:** stable upstream (IMA measurement since 2.6.30, appraisal since 3.7, EVM since 3.2) · **Verified:** 2026-12-14 against security/integrity/ima/{ima_appraise.c,ima_policy.c,ima_fs.c,ima_efi.c,ima_main.c} and security/integrity/evm/evm_secfs.c (v6.12), Documentation/ABI/testing/ima_policy, admin-guide/kernel-parameters.txt, security/keys/trusted-encrypted.rst, and a Debian 13 KVM VM with `--secure-boot --tpm` (kernel 6.12.121+deb13-cloud-amd64)

**Lab card:** VM `debian13` created with `--secure-boot --tpm` (4 GiB RAM, 2 vCPUs), plus an optional second VM with `--uefi --tpm` (no Secure Boot) for fix mode · 90 min (three to four reboots) · advanced · SPEC §16, §17, §24 (lab 21) · `[LAB ONLY]` `[ROOT REQUIRED: boot loader, securityfs, xattrs in the security namespace, TPM]`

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

- Boot with the built-in **`ima_policy=tcb`** and `ima_hash=sha256`, read `/sys/kernel/security/ima/ascii_runtime_measurements`, and tie it to **PCR 10** read with `tpm2_pcrread`.
- Write **`security.ima`** hashes with `evmctl ima_hash`, load a **custom policy** through `/sys/kernel/security/ima/policy`, and watch appraisal deny an unlabeled and a tampered program with `EACCES`.
- Understand why a policy may have to be **signed** (`CONFIG_IMA_APPRAISE_REQUIRE_POLICY_SIGS`, `ima_policy=secure_boot`, a `func=POLICY_CHECK` appraise rule) and what the **`.ima` keyring** accepts on a distribution kernel.
- Enable **EVM in HMAC mode** with a TPM-sealed trusted key, and compare HMAC (`security.evm` type 2) with **EVM signatures** (types 3 and 5).
- Run the **`ima_appraise=fix` then enforce** bootstrap of `appraise_tcb`, and learn why it needs a VM **without** Secure Boot.
- Practise **recovery** from an unbootable VM.

## 2. Prerequisites

- Host: see [../common/README.md](../common/README.md) (QEMU, OVMF, swtpm). Create the VM, then **take a snapshot before anything else**:

  ```bash
  labs/common/vm/create-vm.sh --distro debian13 --name lab21 --secure-boot --tpm
  labs/common/vm/ssh-vm.sh lab21 sudo poweroff
  qemu-img snapshot -c pre-lab21 "${LKS_VM_DIR:-$HOME/.local/share/lks-lab-vms}/lab21/disk.qcow2"
  ```

  For the fix-mode part, a second VM: `create-vm.sh --distro debian13 --name lab21b --uefi --tpm` (snapshot it as well).
- Keep the **VM console** reachable (QEMU window or serial console): GRUB editing is the first recovery path.
- Background: [17.7 IMA and EVM](../../docs/17-secure-boot/17.7-ima-evm.md), the example policies in [`configs/ima/`](../../configs/ima/README.md), [lab 08](../lab-08-kernel-lockdown/README.md) (lockdown) and [lab 09](../lab-09-module-signing/README.md) (keyrings).
- Kernel configuration of the reference VM, measured by the lead on 2026-12-14: `CONFIG_IMA_APPRAISE=y`, `CONFIG_EVM=y`; active LSMs `lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm`; `/dev/tpm0` and `/dev/tpmrm0` present; lockdown `integrity` (Debian ties it to Secure Boot). Check yours with `grep -E 'CONFIG_(IMA|EVM|INTEGRITY)' /boot/config-$(uname -r)`. The options that change this lab are `CONFIG_IMA_APPRAISE_BOOTPARAM` (makes `ima_appraise=` exist), `CONFIG_IMA_ARCH_POLICY`, `CONFIG_IMA_WRITE_POLICY`/`CONFIG_IMA_READ_POLICY` and `CONFIG_IMA_APPRAISE_REQUIRE_POLICY_SIGS` `[VERIFY: values in Debian 13's 6.12 config; the Ubuntu 22.04 6.8 host has BOOTPARAM=y, ARCH_POLICY=y, WRITE/READ_POLICY not set]`.

## 3. Required packages

| Distribution | Command |
|---|---|
| Debian 13 / Ubuntu 24.04 | `apt install ima-evm-utils tpm2-tools keyutils attr e2fsprogs` (Debian 13: ima-evm-utils 1.5-2, tpm2-tools 5.7) |
| Fedora / Rocky 9 / Rocky 10 | `dnf install ima-evm-utils tpm2-tools keyutils attr e2fsprogs` |
| openSUSE Tumbleweed | `zypper install ima-evm-utils tpm2.0-tools keyutils attr e2fsprogs` `[VERIFY: tpm2.0-tools name]` |
| Arch | `pacman -S tpm2-tools keyutils attr e2fsprogs`; `ima-evm-utils` is in the **AUR** |
| Alpine | `apk add ima-evm-utils tpm2-tools keyutils attr e2fsprogs` (ima-evm-utils is in *community*) `[VERIFY: tpm2-tools]` |
| Gentoo | `emerge app-crypt/ima-evm-utils app-crypt/tpm2-tools sys-apps/keyutils sys-apps/attr` `[VERIFY]` |
| NixOS | `environment.systemPackages = [ pkgs.ima-evm-utils pkgs.tpm2-tools pkgs.keyutils pkgs.attr ];` `[VERIFY]` |

`labs/common/install-toolchain.sh` installs the integrity group in the guest.

## 4. Architecture

```mermaid
flowchart TB
  subgraph Boot["Boot chain (measured into PCR 0-9 by firmware/shim/GRUB)"]
    FW[OVMF + swtpm] --> SHIM[shim] --> GRUB[GRUB<br/>cmdline: ima_policy= ima_appraise= ima_hash=]
  end
  GRUB --> K
  subgraph K["Linux kernel 6.12"]
    POL[IMA policy<br/>built-in tcb / appraise_tcb<br/>+ arch rules under SB<br/>or custom rules from securityfs]
    HOOK[LSM hooks: bprm_check, mmap_file,<br/>file_open, kernel_read_file]
    MEAS[ima_store_measurement<br/>template ima-ng]
    APPR[ima_appraise_measurement<br/>compare with security.ima]
    EVM[EVM: evm_verifyxattr<br/>HMAC with evm-key or signature]
    KR[(.ima / .evm keyrings<br/>only certs signed by builtin keys)]
  end
  HOOK --> POL
  POL -->|measure| MEAS -->|extend| PCR[(TPM PCR 10)]
  MEAS --> LOG[ascii_runtime_measurements]
  POL -->|appraise| APPR -->|xattr integrity| EVM
  APPR -->|imasig| KR
  APPR -->|mismatch + enforce| DENY[-EACCES + INTEGRITY_DATA audit]
  LOG -. replay .-> V[evmctl ima_measurement / verifier]
  PCR -. quote .-> V
```

Three decisions sit in the kernel source: `ima_appraise_parse_cmdline()` ignores `ima_appraise=` values other than `enforce` when `arch_ima_get_secureboot()` is true (it logs `Secure boot enabled: ignoring ima_appraise=fix option`); `ima_write_policy()` refuses a **content** write when a `POLICY_CHECK` appraise rule is active and accepts only an absolute **path** to a signed file; and `ima_release_policy()` removes the `policy` file after a successful update unless `CONFIG_IMA_WRITE_POLICY` or `CONFIG_IMA_READ_POLICY` is set, so the policy can be replaced **once per boot**.

## 5. Source code

| File | Role |
|---|---|
| `run.sh` | Sub-commands: `status` (read-only, any host), `measure`, `lab-fs`, `policy`, `test`, `evm-hmac`, `fix-mode`, `fix-label`, `enforce`, `reset`. Boot arguments change **only** in `measure`, `fix-mode`, `enforce` and `reset`. |
| `lks-lab21.policy` | Custom policy template: pseudo-filesystem exclusions, the `tcb` measurement rules, and `audit`/`appraise func=BPRM_CHECK fsuuid=@FSUUID@` |
| `verify.sh` | Read-only PASS/FAIL checks; `--expect-policy` adds the appraisal checks |
| `cleanup.sh` | Removes the boot arguments, the loop filesystem and `/var/lib/lks-lab21` |

Design choices: the appraise rule matches **only the UUID of a 64 MiB loop-mounted ext4 filesystem**, so the custom-policy part of the lab can never block a root-filesystem binary. Boot arguments go into a GRUB drop-in (`/etc/default/grub.d/99-lks-lab21-ima.cfg` plus `update-grub`) on Debian/Ubuntu, or through `grubby --update-kernel=ALL --args/--remove-args` on Fedora/RHEL. The script records them in `/var/lib/lks-lab21/bootargs` so that `reset` removes exactly what it added. `enforce` refuses to run unless `fix-label` finished first (`--force` overrides).

## 6. Configuration

Boot arguments by stage (kernel-parameters.txt):

| Stage | Arguments | Effect |
|---|---|---|
| `measure` | `ima_policy=tcb ima_hash=sha256 ima_template=ima-ng` | Measure exec, mmap-exec, files read by uid/euid 0, modules, firmware, policy. Debian already defaults to sha256 and ima-ng (`CONFIG_IMA_DEFAULT_HASH`, `CONFIG_IMA_DEFAULT_TEMPLATE`); the upstream default hash is sha1. |
| `fix-mode` | `ima_policy=appraise_tcb ima_appraise=fix …` | Appraise every root-owned file; a wrong or missing hash is **written** instead of denied. Ignored under Secure Boot. |
| `enforce` | `ima_policy=appraise_tcb …` | `enforce` is the default when `CONFIG_IMA_APPRAISE=y`, so it does not need to be passed. |

`security.ima` formats you will see with `getfattr -e hex`: `0x04` + algorithm byte + digest (`IMA_XATTR_DIGEST_NG`, written by `evmctl ima_hash` and by fix mode), `0x03` (`EVM_IMA_XATTR_DIGSIG`, written by `evmctl sign --imasig`). `security.evm`: `0x02` HMAC, `0x03` signature, `0x05` portable signature.

The `.ima` keyring: with `CONFIG_INTEGRITY_TRUSTED_KEYRING=y` (all major distributions), it accepts only certificates signed by a key in `.builtin_trusted_keys` (or also `.secondary_trusted_keys` with `CONFIG_IMA_KEYRINGS_PERMIT_SIGNED_BY_BUILTIN_OR_SECONDARY`). On Debian 13 you therefore cannot load your own IMA verification key, so this lab uses **hashes**, not signatures. Signature appraisal needs a custom kernel with your CA built in (see [lab 01](../lab-01-hardened-kernel-build/README.md)) or a distribution that ships an IMA CA (RHEL 9.x and later sign RPM payloads `[VERIFY]`).

## 7. Execution commands

Inside the VM, from the repository checkout (`sudo` throughout):

```bash
cd labs/lab-21-ima-evm
sudo ./run.sh status                 # baseline, read-only
sudo ./run.sh measure && sudo reboot # stage 1: tcb measurement
sudo ./run.sh status
sudo head -n 5 /sys/kernel/security/ima/ascii_runtime_measurements
sudo tpm2_pcrread sha256:10
sudo evmctl ima_measurement --validate /sys/kernel/security/ima/binary_runtime_measurements  # replay vs TPM [VERIFY: flags of evmctl 1.5]
sudo keyctl show %:.ima

sudo ./run.sh lab-fs                 # loop fs + labeled/unlabeled/tampered programs
sudo ./run.sh policy                 # one-shot custom policy (appraise lab fs only)
sudo ./run.sh test
sudo ./verify.sh --expect-policy

sudo ./run.sh evm-hmac               # optional, irreversible until reboot
sudo ./run.sh test                   # "good" now fails: no security.evm
```

Fix-then-enforce, in the **non-Secure-Boot** VM `lab21b` (snapshot first):

```bash
sudo ./run.sh fix-mode && sudo reboot
sudo ./run.sh fix-label              # find / -xdev -fstype ext4 -type f -uid 0 -exec dd ... count=0
sudo ./run.sh enforce && sudo reboot # boots only if every root-owned file got a hash
sudo ./run.sh reset && sudo reboot
```

Try `sudo ./run.sh --force fix-mode` once in `lab21` to see the Secure Boot override in `dmesg`.

## 8. Expected output

The status lines below reflect the lead's measurement of the reference VM. The measurement-list and test lines show the format from the kernel source; digests are elided, and the exact values were **not captured** by this sub-author (see the Verification log).

```text
$ sudo ./run.sh status
kernel     : 6.12.121+deb13-cloud-amd64
secureboot : enabled
lockdown   : none [integrity] confidentiality
lsm        : lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm
cmdline ima: ima_policy=tcb ima_hash=sha256 ima_template=ima-ng
measurements: 1874, violations: 0
10 3c1f…e9 ima-ng sha256:7a51…0c boot_aggregate
10 91be…42 ima-ng sha256:2f0d…8b /usr/lib/systemd/systemd
10 0d77…a1 ima-ng sha256:5c3e…17 /usr/lib/x86_64-linux-gnu/libc.so.6
evm        : 0
sha256:
  10: 0x6F2A…D4
$ sudo ./run.sh test
good       exit=0
unlabeled  exit=126          # bash: /mnt/lks-ima/unlabeled: Permission denied
tampered   exit=126
type=INTEGRITY_DATA … op=appraise_data cause=missing-hash comm="bash" name="/mnt/lks-ima/unlabeled" …
type=INTEGRITY_DATA … op=appraise_data cause=invalid-hash comm="bash" name="/mnt/lks-ima/tampered" …
```

Format of a measurement line: PCR index, template hash (SHA-1 of the template data in the ascii list), template name, `algo:filedata-hash`, path. The first entry is always `boot_aggregate`, a hash over PCRs 0–9 at IMA initialization. After `evm-hmac`, `getfattr` on `good-evm` shows both `security.ima=0x04…` and `security.evm=0x02…`, and `good` fails with `cause=missing-HMAC` `[VERIFY: exact cause string in the VM]`.

## 9. Verification

`sudo ./verify.sh` (stage 1) and `sudo ./verify.sh --expect-policy` (after `policy`) check: IMA active, TPM node present, `ima_policy=*tcb` on the command line, `boot_aggregate` first, more than one entry, `ima-ng` with sha256 digests, PCR 10 not all zeros, the `.ima` keyring present, and (with the flag) the labeled program running, the unlabeled and tampered programs denied, and `ima: policy update completed` in `dmesg`. Manual cross-checks:

```bash
sudo cat /sys/kernel/security/ima/runtime_measurements_count
sudo ausearch -m INTEGRITY_DATA,INTEGRITY_RULE,INTEGRITY_STATUS -ts boot   # needs auditd (lab 19)
getfattr -m '^security\.' -e hex -d /mnt/lks-ima/*
dmesg | grep -E 'ima:|evm:|Secure boot enabled'
```

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Secure boot enabled: ignoring ima_appraise=fix option` | `ima_appraise_parse_cmdline()` keeps enforce under SB | Use the `lab21b` VM (no Secure Boot) |
| `run.sh policy`: `policy is not writable` / file missing | Policy already replaced this boot; the file is removed without `CONFIG_IMA_WRITE_POLICY`/`READ_POLICY` | Reboot (stage 1 boot arguments stay) |
| `signed policy file (specified as an absolute pathname) required` | A `POLICY_CHECK` appraise rule is active (`REQUIRE_POLICY_SIGS`, `ima_policy=secure_boot`, arch rule with machine keyring + `PERMIT_SIGNED_BY_BUILTIN_OR_SECONDARY`) | Sign the policy with `evmctl sign --imasig` using a key the `.ima` keyring trusts and `echo /path > policy` |
| `ima: policy update failed` | Syntax error (unknown `fsmagic`, bad `fsuuid`) | `dmesg` names the rule; the old policy stays active |
| `evmctl ima_hash`: `Operation not permitted` | EVM already initialized and the file has `security.ima` but no `security.evm` | Label a new file, or reboot |
| `keyctl add trusted`: `No such device` | No TPM or `trusted` module missing | Check `/dev/tpmrm0`, `modprobe trusted`; VM created with `--tpm`? |
| VM stops at boot after `enforce` (systemd or init `Permission denied`) | A root-owned file had no valid hash | GRUB menu → `e` → delete `ima_policy=appraise_tcb` (or append `ima_appraise=log` on a non-SB VM) → Ctrl-X; then `run.sh reset`. Last resort: `qemu-img snapshot -a pre-lab21 disk.qcow2` with the VM stopped |
| `tpm2_pcrread` fails | `tpm2-abrmd` not running and no `/dev/tpmrm0` | `TPM2TOOLS_TCTI=device:/dev/tpmrm0 tpm2_pcrread sha256:10` |

## 11. Cleanup

```bash
sudo ./cleanup.sh            # boot args, loop fs, /var/lib/lks-lab21
sudo reboot                  # the loaded policy, EVM state and measurement list vanish only at reboot
```

If the VM is unbootable, stop it and restore the snapshot (`qemu-img snapshot -a pre-lab21 disk.qcow2`), or destroy and recreate it with `labs/common/vm/destroy-vm.sh lab21`.

## 12. Security analysis

- **Measurement records, it does not block.** PCR 10 plus the list make tampering **detectable by a remote verifier** (TPM quote over PCR 10 and the boot PCRs, replay of the list). Local root can read the list but cannot rewind the PCR. Without a verifier, measurement protects nothing.
- **Hash appraisal blocks offline edits to file content**, but root on the running system can rewrite both the file and `security.ima` (hash-mode files that pass appraisal and are opened for write are even re-hashed on last close, `ima_check_last_writer()`). Signatures (`imasig`) remove that: root has no private key. EVM protects the **metadata** (`security.ima`, SELinux label, mode, owner) against offline changes: HMAC with a TPM-sealed key ties it to the machine, and portable signatures let images be built elsewhere.
- **Policy integrity is the weak point.** An unsigned policy written by root can drop appraisal rules. Use `CONFIG_IMA_APPRAISE_REQUIRE_POLICY_SIGS` or a signed `POLICY_CHECK` rule, and remember that without `CONFIG_IMA_WRITE_POLICY` the policy is one-shot per boot (a feature here).
- **Secure Boot and lockdown interact.** Under Secure Boot, `ima_appraise=` is locked to enforce, and with `CONFIG_IMA_ARCH_POLICY` the arch rules add `measure func=KEXEC_KERNEL_CHECK` and `measure func=MODULE_CHECK` (plus appraise rules when `KEXEC_SIG`/`MODULE_SIG` are off) and set module/kexec signature enforcement (`ima_efi.c`). Lockdown (lab 08) prevents root from bypassing all of this through `/dev/mem` or unsigned kexec.
- **Not covered:** interpreters running unsigned scripts (`bash file`, `python file`) unless the policy appraises `FILE_CHECK` for them; memory-only payloads; excluded filesystems (tmpfs, the `dont_measure` list); time-of-check races on filesystems without i_version. The lab's loop-filesystem scope is a teaching device: production policies cover the root filesystem and are staged with `ima_appraise=log`.
- **Availability risk:** `appraise_tcb` in enforce mode with one unlabeled library stops boot. That is why the lab relies on snapshots, a second VM and a `labeled` marker.

## 13. Further exercises

1. Replay the measurement list yourself: for each binary-list entry, SHA-256 the template data and extend a 32-byte zero register; compare with `tpm2_pcrread sha256:10`. Explain the violation entries (all-zero template hash, extended as all-ones).
2. Build a test kernel with your own CA in `CONFIG_SYSTEM_TRUSTED_KEYS`, load an IMA leaf certificate onto `.ima` (`evmctl import`), sign the lab programs with `evmctl sign --imasig`, and switch the rule to `appraise … appraise_type=imasig`.
3. Sign `lks-lab21.policy`, add `appraise func=POLICY_CHECK appraise_type=imasig` in front, and load it through the path form.
4. Use `ima_template=ima-sig` and observe the signature column; then add `CRITICAL_DATA` measurement (`ima_policy=critical_data`) and look for SELinux/kernel-version entries.
5. Change the owner of `good-evm` from a rescue system (offline), boot, and show that EVM HMAC verification fails. Repeat with a portable signature (`evmctl sign --portable`) and explain the difference.
6. Feed PCR 10 and the list to Keylime ([`docs/17-secure-boot`](../../docs/17-secure-boot/README.md), attestation section) for remote attestation.

## Verification log

- Kernel behavior was read in the v6.12 sources: `ima_appraise_parse_cmdline()` (the SB override, and `enforce` accepted as a keyword), `ima_write_policy()` (signed path required with `IMA_APPRAISE_POLICY`), `ima_release_policy()` (one-shot policy), `sb_arch_rules[]` in `ima_efi.c`, `build_appraise_rules[]` (`REQUIRE_POLICY_SIGS`), `process_measurement()` (`IMA_UPDATE_XATTR` re-hash), `evm_write_key()` (`-EPERM` after setup), and `EVMKEY "evm-key"`. Filesystem magic numbers were checked against `include/uapi/linux/magic.h`.
- Packages: packages.debian.org (trixie: ima-evm-utils 1.5-2 with `/usr/bin/evmctl`, tpm2-tools 5.7-1, keyutils, attr), packages.fedoraproject.org (ima-evm-utils, tpm2-tools), pkgs.alpinelinux.org (ima-evm-utils in community), AUR (ima-evm-utils), packages.ubuntu.com (noble ima-evm-utils).
- Host (Ubuntu 22.04, kernel 6.8, not a VM): `shellcheck -x` is clean on all scripts; `--dry-run` of every state-changing sub-command returned rc 0 (fix-mode refused because the host has SB on, as designed); a real `run.sh measure` and `cleanup.sh` refused (`systemd-detect-virt` reports `none`); `run.sh status` and `verify.sh` ran read-only (most checks fail without root and IMA on 6.8, as expected).
- **Not run:** the full lab in the Secure Boot VM (this sub-author had no VM). The section 8 values beyond the lead's status facts are illustrative.
- Open items: `[VERIFY: Debian 13 values of IMA_APPRAISE_BOOTPARAM, ARCH_POLICY, WRITE_POLICY, READ_POLICY, REQUIRE_POLICY_SIGS]`, `[VERIFY: evmctl ima_measurement flags]`, `[VERIFY: missing-HMAC cause string]`, `[VERIFY: openSUSE/Gentoo/NixOS package names]`.

## References

- Kernel parameters (`ima_policy`, `ima_appraise`, `ima_hash`, `ima_template`, `evm`): https://docs.kernel.org/admin-guide/kernel-parameters.html
- IMA policy ABI: https://www.kernel.org/doc/Documentation/ABI/testing/ima_policy
- Trusted and encrypted keys: https://docs.kernel.org/security/keys/trusted-encrypted.html
- IMA source (v6.12): https://github.com/torvalds/linux/tree/v6.12/security/integrity/ima
- ima-evm-utils / evmctl: https://github.com/linux-integrity/ima-evm-utils
- Linux IMA project wiki: https://sourceforge.net/p/linux-ima/wiki/Home/
- tpm2-tools `tpm2_pcrread`: https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_pcrread.1/
- Red Hat, *Enhancing security with the kernel integrity subsystem* (RHEL 10): https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/managing_monitoring_and_updating_the_kernel/enhancing-security-with-the-kernel-integrity-subsystem
