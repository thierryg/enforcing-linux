# 17 — Secure Boot, Trusted Boot and Firmware Security

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked) · **Distributions:** Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10 and rebuilds (Rocky, AlmaLinux, Oracle Linux), Fedora 41+, SLES 15 SP6/16, openSUSE Leap/Tumbleweed, Arch, Gentoo, Alpine, NixOS, Yocto · **Tools:** shim ≥ 15.8, GRUB 2.12, systemd ≥ 252 (`systemd-measure`), ≥ 253 (`ukify`), ≥ 255 (`systemd-pcrlock`), mokutil ≥ 0.6, sbsigntools 0.9.x, sbctl 0.x, tpm2-tools 5.x, ima-evm-utils ≥ 1.5, cryptsetup ≥ 2.6, fsverity-utils ≥ 1.5, fwupd ≥ 1.9, keylime 7.x · **Architectures:** x86_64, ARM64 (UEFI); notes for non-UEFI embedded boot · **Maturity:** production (Secure Boot, module signing, TPM 2.0, IMA measurement, dm-verity), production but operationally demanding (IMA appraisal, EVM, remote attestation), maturing (UKI multi-profile, `systemd-pcrlock`, IPE) · **Verified:** 2026-12-10 against docs.kernel.org (module-signing, IMA ABI `ima_policy`, fsverity, dm-verity, keys), kernel `security/integrity/Kconfig`, UAPI Group specs (Linux TPM PCR Registry, UKI, Boot Loader Specification), systemd man pages, shim `SBAT.md`, mokutil(1), the lab host (Ubuntu 22.04.5, kernel 6.8.0-149, Secure Boot enabled).

## Contents

| § | File | Topic |
|---|---|---|
| — | this page | Overview, the boot chain, the trust chain, quick verification |
| 17.1 | [17.1-uefi-secure-boot.md](17.1-uefi-secure-boot.md) | UEFI Secure Boot, authenticated variables, PK/KEK/db/dbx, modes, Microsoft CAs and the 2026 rotation, custom keys |
| 17.2 | [17.2-shim-grub-sbat-mok.md](17.2-shim-grub-sbat-mok.md) | shim, MOK and `mokutil`, SBAT, GRUB verification and its lockdown |
| 17.3 | [17.3-uki-systemd-boot.md](17.3-uki-systemd-boot.md) | Unified Kernel Images, systemd-stub, systemd-boot, `ukify`, `systemd-measure`, addons |
| 17.4 | [17.4-kernel-module-signing.md](17.4-kernel-module-signing.md) | Kernel image and kexec signature verification, module signing, `CONFIG_MODULE_SIG*`, `sign-file`, system keyrings |
| 17.5 | [17.5-tpm-measured-boot.md](17.5-tpm-measured-boot.md) | TPM 2.0, PCRs, the event log, measured boot, PCR registry, sealing and `systemd-cryptenroll`/`systemd-pcrlock` |
| 17.6 | [17.6-remote-attestation.md](17.6-remote-attestation.md) | Quotes, EK/AK, Keylime, attestation architecture and pitfalls |
| 17.7 | [17.7-ima-evm.md](17.7-ima-evm.md) | IMA measurement, appraisal and audit, templates, policies, keyrings; EVM |
| 17.8 | [17.8-dm-verity-fs-verity.md](17.8-dm-verity-fs-verity.md) | dm-verity (block level), fs-verity (file level), signatures, IPE |
| 17.9 | [17.9-firmware-supply-chain.md](17.9-firmware-supply-chain.md) | Firmware integrity, fwupd/LVFS, HSI, capsule updates, SBOM, firmware supply chain incidents |
| 17.10 | [17.10-trust-relationships.md](17.10-trust-relationships.md) | Secure Boot ↔ lockdown ↔ module signing ↔ IMA appraisal: how the pieces depend on each other |
| 17.11 | [17.11-distribution-notes.md](17.11-distribution-notes.md) | Per-distribution defaults and commands |
| 17.12 | [17.12-security-analysis-verification.md](17.12-security-analysis-verification.md) | Security analysis, practical verification procedure, verification log, references |

Related material: kernel lockdown and the LSM framework ([04 LSM](../04-lsm/README.md)), kernel configuration ([03 Kernel hardening](../03-kernel-hardening/README.md)), storage encryption and verity at the filesystem level ([18 Filesystem security](../18-filesystem-security/README.md)), confidential computing attestation ([20 Virtualization](../20-virtualization/README.md)), Lab 9 "sign a kernel module" and Lab 21 "IMA/EVM" ([24 Laboratories](../24-laboratories/README.md)).

Code and configuration owned by this chapter:

- [`scripts/hardening/sign-module.sh`](../../scripts/hardening/sign-module.sh): module signing helper. It is a dry run by default and needs `--apply` to write anything. It never enrolls keys.
- [`configs/ima/`](../../configs/ima/README.md): example IMA policies (measure, appraise, audit, fs-verity) and an offline policy linter.

---

## Overview

"Secure boot" is used loosely for at least four different properties. This chapter keeps them apart, because confusing them is the most common design error in this area:

| Property | Question it answers | Mechanism | Enforces? |
|---|---|---|---|
| **Verified (secure) boot** | "Is each stage signed by a key I trust?" | UEFI Secure Boot → shim → GRUB/systemd-boot → kernel → modules | **Yes**: an unsigned stage is not executed |
| **Measured (trusted) boot** | "What exactly ran, in what order?" | TPM 2.0 PCRs extended by firmware, boot loader, stub, kernel (IMA) | **No**: it records. Enforcement comes from sealing or from a remote verifier |
| **Runtime integrity** | "Is the file I am about to execute/mmap/load the one I expect?" | IMA appraisal, EVM, dm-verity, fs-verity, IPE | **Yes**, at the hook or block layer |
| **Kernel self-protection after boot** | "Can root modify the running kernel?" | Lockdown LSM, module signature enforcement, kexec signature verification | **Yes** |

The four properties chain together. Verified boot is worthless if root can then `insmod` arbitrary code or `kexec` an unsigned kernel, which is why the distribution kernels couple Secure Boot to lockdown (see [17.10](17.10-trust-relationships.md)). Measured boot is worthless without someone who *checks* the measurements: a local TPM policy (disk unlock bound to PCRs) or a remote verifier ([17.6](17.6-remote-attestation.md)).

### The boot chain (x86_64 UEFI, distribution default)

```mermaid
flowchart TD
    subgraph FW["Platform firmware (UEFI, SPI flash)"]
        ROT["Hardware root of trust<br/>Intel Boot Guard / AMD PSB<br/>(verifies IBB, measures into PCR 0)"]
        SEC["SEC/PEI/DXE phases<br/>option ROMs (PCR 2)"]
        BDS["BDS: reads BootOrder, Boot####<br/>Secure Boot check against db/dbx"]
        ROT --> SEC --> BDS
    end
    BDS -- "Authenticode signature<br/>checked vs db, not in dbx<br/>measured PCR 4, SB state PCR 7" --> SHIM["shimx64.efi<br/>(signed by Microsoft UEFI CA)"]
    SHIM -- "verifies vs db + MokList + shim built-in vendor cert<br/>checks SBAT vs SbatLevel<br/>MOK list measured PCR 14" --> GRUB["grubx64.efi<br/>(signed by distro key)"]
    GRUB -- "shim_lock protocol verifies kernel<br/>commands & cmdline → PCR 8<br/>files → PCR 9" --> K["vmlinuz (PE/EFI stub, signed)"]
    BDS -. "alternative path" .-> SDB["systemd-boot<br/>(signed; loader.conf → PCR 5)"]
    SDB --> UKI["UKI: systemd-stub + .linux + .initrd + .cmdline ...<br/>sections → PCR 11, cmdline/addons → PCR 12"]
    UKI --> K
    K -- "lockdown=integrity (distro patch when SB on)<br/>module.sig_enforce semantics" --> INITRD["initramfs<br/>(measured PCR 9 via LOAD_FILE2)"]
    INITRD --> ROOT["root fs<br/>dm-verity / LUKS2 (TPM-sealed key → PCR 15 etc.)"]
    ROOT --> RT["Runtime: modules (signature), kexec (signature),<br/>files (IMA measure → PCR 10, appraise), fs-verity, IPE"]
```

### The trust chain (who signs what, who trusts whom)

```mermaid
flowchart LR
    OEM["OEM / platform owner"] -->|owns| PK["PK<br/>(Platform Key)"]
    PK -->|authorizes updates of| KEK["KEK<br/>(OEM KEK, Microsoft KEK CA 2011/2023)"]
    KEK -->|authorizes updates of| DB["db (allow)<br/>Microsoft Windows PCA 2011 / Windows UEFI CA 2023<br/>Microsoft UEFI CA 2011 / 2023 (3rd party)<br/>OEM keys"]
    KEK -->|authorizes updates of| DBX["dbx (deny)<br/>revoked hashes and certs"]
    DB -->|verifies| SHIM["shim"]
    SHIMV["shim built-in vendor cert<br/>(distro CA, e.g. Canonical, Red Hat, SUSE, Debian)"] --> SHIM
    MOK["MokList (MOK)<br/>owner-enrolled via MokManager"] --> SHIM
    SHIM -->|verifies| BL["GRUB / systemd-boot / UKI"]
    BL -->|verifies via shim_lock / firmware| KERNEL["Linux kernel"]
    subgraph KR["Kernel keyrings"]
        BTK[".builtin_trusted_keys<br/>(CONFIG_SYSTEM_TRUSTED_KEYS + build key)"]
        STK[".secondary_trusted_keys"]
        MACH[".machine (MOK, 5.18+,<br/>if MokListTrustedRT)"]
        PLAT[".platform (db + MOK,<br/>kexec/initramfs only upstream)"]
        BLK[".blacklist (dbx, MokListX)"]
        IMAK[".ima / .evm"]
    end
    KERNEL --> KR
    BTK --> STK
    MACH --> STK
    STK -->|verifies| MODS["kernel modules (PKCS#7 appended sig)"]
    STK -->|signs keys for| IMAK
    IMAK -->|verifies| FILES["security.ima / security.evm signatures"]
    PLAT -->|verifies| KEXEC["kexec kernel image"]
    BTK -->|verifies| KEXEC
    BLK -. "revokes" .-> MODS
```

### Quick verification on a running system

All commands below are read-only. The ones that need root say so.

```bash
# Secure Boot state as seen by the firmware and by shim
mokutil --sb-state                                  # "SecureBoot enabled"; no root needed
od -An -tx1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c   # last byte 01 = on
bootctl status 2>/dev/null | sed -n '1,25p'         # systemd-boot/stub view, TPM2 support, measured UKI

# Keys enrolled in firmware (readable unprivileged on most systems)
mokutil --pk; mokutil --kek; mokutil --db | grep -E 'Subject:'; mokutil --list-enrolled   # MOKs
mokutil --list-sbat-revocations                     # SbatLevel applied by shim

# Kernel side
cat /sys/kernel/security/lockdown                   # e.g. "none [integrity] confidentiality"
cat /proc/sys/kernel/tainted                        # bit 13 (8192) = unsigned module loaded
grep -E 'CONFIG_(MODULE_SIG|IMA|EVM|LOCK_DOWN|SECURITY_LOCKDOWN)' /boot/config-"$(uname -r)"
modinfo -F signer ext4 2>/dev/null || true          # signer of a module
sudo keyctl show %:.builtin_trusted_keys            # [ROOT REQUIRED: system keyrings are not readable by users]
sudo keyctl show %:.platform; sudo keyctl show %:.machine

# Measured boot
sudo tpm2_pcrread sha256:0,1,2,3,4,5,7,8,9,11,12,14,15   # [ROOT REQUIRED: /dev/tpmrm0 is root/tss only]
sudo tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements | head -50
sudo head /sys/kernel/security/ima/ascii_runtime_measurements

# Firmware posture
fwupdmgr security --no-unreported-check             # Host Security ID (HSI) report, via fwupd D-Bus
```

On the lab host (Ubuntu 22.04.5, kernel 6.8.0-149) these returned `SecureBoot enabled`, lockdown `[integrity]` (automatically set by the Ubuntu Secure Boot patch), `CONFIG_MODULE_SIG=y` with `CONFIG_MODULE_SIG_FORCE` not set, `CONFIG_IMA=y` with the `ima-ng` default template, a db that already contains both *Microsoft Corporation UEFI CA 2011* and *Microsoft UEFI CA 2023*, and SBAT revocations `sbat,1,2023012900 / shim,2 / grub,3 / grub.debian,4`. See [17.12](17.12-security-analysis-verification.md#verification-log) for the full log.

### What this chapter does not cover

- Non-UEFI verified boot is mentioned only for comparison: U-Boot FIT image signatures, Android Verified Boot (AVB 2.0, which uses dm-verity), ChromeOS verified boot (vboot), and coreboot's measured/verified boot.
- Confidential-computing attestation (SEV-SNP, TDX, CCA) is covered in [20 Virtualization](../20-virtualization/README.md). This chapter covers TPM-based attestation only.
- Full-disk encryption design is covered in [18](../18-filesystem-security/README.md). Here we cover only the TPM sealing side.
