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

---

## Security analysis

> The Contents table points to 17.10 (trust relationships), 17.11 (distribution notes) and 17.12 (security analysis and verification). Those files do not exist yet. Until they do, the chapter-wide material lives in this section and the three that follow.

### What the chapter's mechanisms protect

| Mechanism | Protects against | Does **not** protect against | Enforcement point |
|---|---|---|---|
| UEFI Secure Boot ([17.1](17.1-uefi-secure-boot.md)) | Unsigned or revoked pre-OS code (boot loaders, option ROMs, unsigned kernels on the firmware path) | Signed-but-vulnerable loaders until revoked (BootHole, Baton Drop); firmware bugs below the verifier (LogoFAIL); SPI implants; test or leaked platform keys (PKfail) | Firmware `LoadImage()` against db/dbx |
| shim + MOK + SBAT ([17.2](17.2-shim-grub-sbat-mok.md)) | Loading a second stage not signed by the vendor or the owner; whole generations of vulnerable loaders (SBAT) | `grub.cfg` and the kernel command line on distribution GRUB (not signed); a MOK enrolled by someone with console access | shim verifier, `shim_lock` protocol |
| UKI + systemd-boot ([17.3](17.3-uki-systemd-boot.md)) | Tampering with the initrd and command line: one signature covers kernel, initrd, cmdline | Rollback to an older, still-signed UKI unless SBAT or PCR policy covers it | firmware/shim signature check; PCR 11 prediction |
| Module and kexec signatures ([17.4](17.4-kernel-module-signing.md)) | Loading arbitrary ring-0 code after boot; booting an unsigned kernel through kexec | Signed but vulnerable modules ("bring your own vulnerable driver"); kernel exploits; root without lockdown can disable enforcement on permissive configurations | `kernel/module/signing.c`, `kexec_file_load()` |
| Measured boot + TPM ([17.5](17.5-tpm-measured-boot.md)) | Silent changes to the boot chain, **if** someone checks: sealed secrets are not released, or a verifier objects | Nothing on its own (it records); attacks on the running unlocked system; TPM bus interposers without HMAC/encrypted sessions | TPM policy (unseal) or remote verifier |
| Remote attestation ([17.6](17.6-remote-attestation.md)) | Fleet-wide detection of unexpected boot or runtime state | Attacks between quotes; badly designed reference values; a compromised verifier | Keylime verifier policy |
| IMA/EVM ([17.7](17.7-ima-evm.md)) | Execution or mmap of files with missing or bad hashes/signatures (appraisal); offline xattr tampering (EVM) | Interpreted code passed as data; files excluded by the policy; overlay upper layers; measurement alone blocks nothing | LSM hooks (`BPRM_CHECK`, `MMAP_CHECK`, `FILE_CHECK`, `MODULE_CHECK` ...) |
| dm-verity / fs-verity / IPE ([17.8](17.8-dm-verity-fs-verity.md)) | Offline modification of read-only images and files, detected on read | Writable data; a root-hash or signing key under attacker control | block layer / filesystem read path |
| Firmware integrity, fwupd ([17.9](17.9-firmware-supply-chain.md)) | Known-vulnerable firmware staying deployed; unsigned capsule updates | Undisclosed firmware bugs; vendor key compromise; build-time supply-chain compromise | capsule signature check in firmware; HSI as audit |

### How Secure Boot, lockdown, module signing and IMA appraisal depend on each other

Each layer is only as strong as the one that stops root from bypassing it:

1. **Secure Boot** authenticates the chain up to the kernel ([17.1](17.1-uefi-secure-boot.md), [17.2](17.2-shim-grub-sbat-mok.md)). It does not constrain anything that happens after `ExitBootServices()`.
2. **Lockdown** extends that trust into the running kernel. Upstream, lockdown is opt-in (`lockdown=` or `CONFIG_LOCK_DOWN_KERNEL_FORCE_*`); Debian, Ubuntu, Fedora and RHEL carry a patch that sets `integrity` automatically when the kernel sees Secure Boot enabled. In `integrity` mode lockdown denies unsigned modules (`LOCKDOWN_MODULE_SIGNATURE`), unsigned kexec images, `/dev/mem` and `/dev/kmem` writes, raw I/O port access, `ima_appraise=` overrides and similar paths ([kernel_lockdown(7)](https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html); details in [17.4](17.4-kernel-module-signing.md#kconfig-reference)).
3. **Module signature enforcement** is the main thing lockdown buys you: without `CONFIG_MODULE_SIG_FORCE` or `module.sig_enforce=1`, unsigned modules load (with a taint) unless lockdown is active ([17.4](17.4-kernel-module-signing.md#mechanism-card-module-signature-enforcement)). The keys come from `.builtin_trusted_keys`, `.secondary_trusted_keys` and, since 5.18, `.machine` (MOK), which is where Secure Boot ownership and kernel trust meet ([17.2](17.2-shim-grub-sbat-mok.md#machine-owner-keys-mok-and-mokutil)).
4. **IMA appraisal** extends integrity from kernel code to user-space files. When the kernel is built with `CONFIG_IMA_ARCH_POLICY` and boots with Secure Boot, it adds architecture rules that appraise kexec images and modules, and `ima_appraise=` values other than `enforce` are ignored ([17.7](17.7-ima-evm.md#mechanism-card-ima-appraisal)). With `CONFIG_INTEGRITY_TRUSTED_KEYRING`, the `.ima` keyring accepts only keys signed by a built-in or secondary trusted key, so the IMA trust anchor again goes back to the kernel build or to MOK ([17.7](17.7-ima-evm.md#keys-and-keyrings-for-imaevm)).

```mermaid
flowchart LR
    SB["Secure Boot on<br/>(firmware, shim)"] -->|distro patch| LD["lockdown=integrity"]
    SB -->|MokListTrustedRT| MACH[".machine keyring"]
    LD -->|denies unsigned| MOD["module loading"]
    LD -->|denies unsigned| KX["kexec_file_load"]
    MACH --> SEC[".secondary_trusted_keys"]
    SEC -->|verifies| MOD
    SEC -->|signs certs for| IMAK[".ima keyring"]
    SB -->|arch policy, CONFIG_IMA_ARCH_POLICY| IMAP["IMA appraise rules<br/>(KEXEC_KERNEL_CHECK, MODULE_CHECK)"]
    IMAK -->|verifies security.ima| IMAP
```

Consequences:

- **Secure Boot off** removes the automatic lockdown on the distributions above, so module signing becomes advisory unless `module.sig_enforce=1` is on the command line, and that command line is itself unprotected on distribution GRUB.
- **A trusted MOK is a kernel-trust key.** Anyone who can enroll a MOK (physical console plus the MOK password) can sign modules and, with `.machine` linked into the secondary keyring, IMA keys.
- **Lockdown without Secure Boot** (`lockdown=integrity` on the command line) still blocks the runtime paths, but an attacker with boot access can simply remove the parameter. Only a signed UKI command line or `CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY` closes that gap.
- **IMA appraisal without signed policy** can be weakened by root rewriting the policy. Use `CONFIG_IMA_APPRAISE_REQUIRE_POLICY_SIGS` or an `appraise func=POLICY_CHECK appraise_type=imasig` rule (see [`configs/ima/`](../../configs/ima/README.md)).
- **Measured boot is the safety net.** If any link above is bypassed, PCRs 4, 7, 8, 9, 11, 12, 14 and 10 (IMA) still record it, but only sealing or a remote verifier acts on that record ([17.5](17.5-tpm-measured-boot.md), [17.6](17.6-remote-attestation.md)).

### Residual risks across the chapter

- Revocation lag: dbx space is small and SBAT depends on vendors raising generations. Signed vulnerable loaders stay bootable on machines that never receive updates.
- Physical access: Setup Mode, MOK enrollment and DMA attacks before IOMMU setup remain possible on many platforms.
- Operational fragility: PCR-sealed secrets break on firmware updates unless policies use signed PCR predictions (`systemd-measure`, `systemd-pcrlock`).
- Supply chain: everything in this chapter verifies signatures. None of it detects malicious code that the legitimate key holder signed (xz-utils, [17.9](17.9-firmware-supply-chain.md#notable-firmware-supply-chain-incidents)).

## Distribution notes

Summary of defaults. Per-component details and install commands are in the section files: shim/GRUB [17.2](17.2-shim-grub-sbat-mok.md#per-distribution-packages), UKI/systemd-boot [17.3](17.3-uki-systemd-boot.md#distribution-support), module signing [17.4](17.4-kernel-module-signing.md#out-of-tree-modules-dkms-and-akmods-per-distribution), TPM tools [17.5](17.5-tpm-measured-boot.md#commands-per-distribution), IMA/EVM [17.7](17.7-ima-evm.md#distribution-support), verity [17.8](17.8-dm-verity-fs-verity.md#distribution-and-tooling-notes).

| Distribution | shim + MOK | Signed kernel and modules | Lockdown when Secure Boot is on | systemd-boot / UKI |
|---|---|---|---|---|
| Debian 12/13 | `shim-signed` (Microsoft-signed shim, Debian CA built in); MOK for DKMS keys | Yes: `linux-image-*` signed packages; modules signed with the build key | `integrity` (Debian patch) | systemd-boot packaged; signed systemd-boot in Debian 13 `[VERIFY]`; `systemd-ukify` |
| Ubuntu 22.04/24.04 LTS | `shim-signed`, Canonical CA; `update-secureboot-policy` for DKMS MOK | Yes; Canonical-signed NVIDIA modules in the archive | `integrity` (confirmed on the lab host, 22.04.5) | GRUB is the default; `systemd-boot` packaged in 24.04 `[VERIFY: component]`; `systemd-ukify` |
| RHEL 9/10, Rocky, AlmaLinux, Oracle Linux | `shim-x64`, vendor CA per rebuild; MOK for third-party kmods | Yes; kABI kmods vendor-signed | `integrity` (Red Hat patch) | systemd-boot not shipped as boot loader; `kernel-uki-virt` prebuilt UKI for VMs (RHEL 9.4+/10) `[VERIFY]` |
| Fedora 41+ | `shim-x64`, Fedora CA; akmods + MOK | Yes | `integrity` | systemd-boot packaged but not Fedora-signed `[VERIFY]`; `kernel-uki-virt` |
| SLES 15 SP6/16, openSUSE Leap/Tumbleweed | `shim`, SUSE CA; MOK, KMP certificates | Yes; SolidDriver KMPs SUSE-signed | `integrity` when Secure Boot is on `[VERIFY: SUSE default and release]` | Tumbleweed: `systemd-boot` + `sdbootutil` optional `[VERIFY]`; SLES 16 `[VERIFY]` |
| Arch Linux | No shim by default (AUR `shim-signed`); owner keys with `sbctl` are the common path | Kernel not signed for Secure Boot by the distribution; modules signed with a per-build key `[VERIFY]` | none by default (lockdown LSM available via `lockdown=`) | systemd-boot in `systemd`; UKIs via `mkinitcpio`/`ukify` |
| Gentoo | `sys-boot/shim` (prebuilt) `[VERIFY]`; owner keys | Your keys: USE `secureboot` (EFI binaries) and `modules-sign` | Your kernel config (`CONFIG_SECURITY_LOCKDOWN_LSM`, `lockdown=`) | systemd-boot and UKI supported through `installkernel` `[VERIFY]` |
| Alpine | No shim by default | No distribution Secure Boot signing; own keys `[VERIFY]` | none by default `[VERIFY]` | `efi-mkuki` for UKIs; systemd-boot `[VERIFY]` |
| NixOS | No shim; community project Lanzaboote for Secure Boot with systemd-boot and owner keys `[VERIFY: project status]` | Build-time signing via kernel config overrides | none by default; configurable | systemd-boot is a first-class `boot.loader` option; UKIs via Lanzaboote |
| Yocto | Not applicable (embedded builds); `meta-secure-core` and `meta-security` layers `[VERIFY]` | You configure `MODULE_SIG*` | Your kernel config | systemd-boot and UKI classes available `[VERIFY]` |

Notes:

- "Lockdown when Secure Boot is on" refers to the distribution patch, not upstream behavior. Always confirm with `cat /sys/kernel/security/lockdown`.
- The 2023 Microsoft UEFI CA rotation ([17.1](17.1-uefi-secure-boot.md#the-microsoft-certificate-ecosystem-and-the-2026-rotation)) affects every shim-based distribution: older machines without *Microsoft UEFI CA 2023* in db need a db update (fwupd/LVFS or vendor firmware) before they can boot shims signed only with the 2023 CA.

## Verification log

**Date:** 2026-12-14. Lab host: Ubuntu 22.04.5, kernel 6.8.0-149, Secure Boot enabled (results in [Quick verification](#quick-verification-on-a-running-system)).

Claims checked this pass:

| Claim | Source | Result |
|---|---|---|
| BootHole is CVE-2020-10713 (GRUB2 `grub.cfg` parser overflow, July 2020) | CERT/CC VU#174059 | confirmed |
| Baton Drop is CVE-2022-21894; BlackLotus also used CVE-2023-24932 | ESET (2023-03-01), Microsoft and NSA guidance as reported | confirmed |
| LogoFAIL CVEs: CVE-2023-40238 (Insyde), CVE-2023-39538/39539 (AMI), CVE-2023-5058 (Phoenix) | CERT/CC VU#811862, Binarly | confirmed |
| PKfail is CVE-2024-8105 (AMI test platform keys in production firmware) | CERT/CC VU#455367, NVD, Binarly BRLY-2024-005 | confirmed |
| Bootkitty: first UEFI bootkit aimed at Linux, ESET, 2024-11-27, proof of concept | ESET WeLiveSecurity | confirmed; LogoFAIL link left `[VERIFY]` |
| Reference URLs in [References](#references) | HTTP fetch on 2026-12-14 | all returned HTTP 200 |
| Files 17.10, 17.11, 17.12 linked from Contents | directory listing | **missing**; content temporarily on this page |

Open `[VERIFY]` items (found with `grep -noE '\[VERIFY[^]]*\]|\[UNVERIFIED[^]]*\]' docs/17-secure-boot/*.md`): **124 in section files** plus those in the Distribution notes table above. No `[UNVERIFIED]` markers.

| File | Open | Topics |
|---|---|---|
| [17.1](17.1-uefi-secure-boot.md) | 12 | Microsoft 2023 CA expiry dates (KEK, Windows UEFI CA, UEFI CA, Option ROM CA); Windows PCA 2011 expiry; per-release shim 2023 signing; sbctl packaging on Debian/Ubuntu; systemd-boot auto-enrollment version; EPEL sbsigntools; Alpine and Void package names; SBAT level after CVE-2023-40547 |
| [17.2](17.2-shim-grub-sbat-mok.md) | 15 | shim 16.x features; per-distribution runtime variable patches; SbatLevel in PCR 7; PCR 4 measurement of second stage; NX_COMPAT enforcement date; EKU enforcement; keyring behavior per kernel version; SBAT "previous/latest"; GRUB initrd verification and lockdown command list; Tumbleweed boot loader; Fedora systemd-boot signing; Gentoo shim; Alpine |
| [17.3](17.3-uki-systemd-boot.md) | 21 | header versions; LoadFile2 details; deployment defaults; shim interaction since systemd 252; `ukify genkey` version; dracut UKI option names; addon PCRs; per-distribution systemd-boot packaging and signing (Debian 13, Ubuntu 24.04, RHEL, Tumbleweed, SLES 16, Alpine) |
| [17.4](17.4-kernel-module-signing.md) | 5 | header version; `SECONDARY_TRUSTED_KEYRING_SIGNED_BY_BUILTIN` (6.7+); `SYSTEM_REVOCATION_LIST` (5.13+); SUSE cert path; Alpine `akms` |
| [17.5](17.5-tpm-measured-boot.md) | 13 | initrd PCR 9 since 5.17; stub SMBIOS measurement; PCR 7 contents; `systemd-pcrosseparator` version; `systemd-analyze pcrs` version; sysfs PCR files and mode; `TCG_TPM2_HMAC` default; salted sessions; Ubuntu TPM-FDE; SUSE and Alpine package names |
| [17.6](17.6-remote-attestation.md) | 8 | Keylime project status, push model, tool and policy command names in 7.x; Python agent deprecation; packaging on rebuilds, Debian/Ubuntu, SUSE |
| [17.7](17.7-ima-evm.md) | 23 | header versions (6.9 LSM conversion); ext4 `i_version`; rpm plugin and dracut integrity module; `ima_appraise=` under Secure Boot in 6.12; `critical_data` sources; systemd IMA policy loading; trusted keyring rules; portable EVM signature version; per-distribution IMA defaults (RHEL, Fedora, SUSE, Arch, Alpine); interpreter rules; IMA namespacing |
| [17.8](17.8-dm-verity-fs-verity.md) | 16 | dm-verity option versions (secondary keyring, `panic_on_error`, `try_verify_in_tasklet`); deployment status (Fedora CoreOS, composefs, bootc); XFS fs-verity; rpm fsverity plugin; package names (Debian, SUSE, Gentoo, Alpine) |
| [17.9](17.9-firmware-supply-chain.md) | 11 | Caliptra/OpenTitan deployment; Pluton on Linux; tboot status; kernel firmware interfaces; IMA firmware signatures; fwupd KEK/db support; SPDX 3.0 in Yocto; rpm-sequoia; LVFS transparency; Bootkitty LogoFAIL link |

## References

Specifications and kernel documentation:

- Linux kernel, *Kernel module signing facility*. https://docs.kernel.org/admin-guide/module-signing.html
- Linux man-pages, *kernel_lockdown(7)*. https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html
- Linux kernel, IMA policy ABI (`Documentation/ABI/testing/ima_policy`). https://www.kernel.org/doc/Documentation/ABI/testing/ima_policy
- Linux kernel, *IMA Template Management Mechanism*. https://docs.kernel.org/security/IMA-templates.html
- Linux kernel, *fs-verity*. https://docs.kernel.org/filesystems/fsverity.html
- Linux kernel, *dm-verity*. https://docs.kernel.org/admin-guide/device-mapper/verity.html
- Linux kernel, *Integrity Policy Enforcement (IPE)*. https://docs.kernel.org/admin-guide/LSM/ipe.html
- Linux kernel, *kernel-parameters* (`lockdown=`, `ima_policy=`, `module.sig_enforce`). https://docs.kernel.org/admin-guide/kernel-parameters.html
- UAPI Group, *Unified Kernel Image*. https://uapi-group.org/specifications/specs/unified_kernel_image/
- UAPI Group, *Boot Loader Specification*. https://uapi-group.org/specifications/specs/boot_loader_specification/
- UAPI Group, *Linux TPM PCR Registry*. https://uapi-group.org/specifications/specs/linux_tpm_pcr_registry/
- IETF, RFC 9334, *Remote ATtestation procedureS (RATS) Architecture*. https://www.rfc-editor.org/rfc/rfc9334

Projects and tools:

- shim, *SBAT.md*. https://github.com/rhboot/shim/blob/main/SBAT.md · shim review process: https://github.com/rhboot/shim-review
- mokutil. https://github.com/lcp/mokutil
- systemd man pages: [ukify](https://www.freedesktop.org/software/systemd/man/latest/ukify.html), [systemd-boot](https://www.freedesktop.org/software/systemd/man/latest/systemd-boot.html), [systemd-pcrlock](https://www.freedesktop.org/software/systemd/man/latest/systemd-pcrlock.html), [systemd-cryptenroll](https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html)
- Keylime. https://keylime.dev/ · rust-keylime agent: https://github.com/keylime/rust-keylime
- IMA documentation (community). https://ima-doc.readthedocs.io/en/latest/ · Linux IMA project: https://sourceforge.net/projects/linux-ima/
- fwupd, *Host Security ID specification*. https://fwupd.github.io/libfwupdplugin/hsi.html
- GNU GRUB. https://www.gnu.org/software/grub/

Distribution documentation:

- Debian Wiki, *SecureBoot*. https://wiki.debian.org/SecureBoot
- ArchWiki, *UEFI Secure Boot*. https://wiki.archlinux.org/title/Unified_Extensible_Firmware_Interface/Secure_Boot

Incidents (see [17.9](17.9-firmware-supply-chain.md#incident-sources)):

- CERT/CC VU#174059 (BootHole). https://www.kb.cert.org/vuls/id/174059
- ESET, BlackLotus. https://www.welivesecurity.com/2023/03/01/blacklotus-uefi-bootkit-myth-confirmed/
- CERT/CC VU#811862 (LogoFAIL). https://kb.cert.org/vuls/id/811862 · Binarly: https://www.binarly.io/blog/finding-logofail-the-dangers-of-image-parsing-during-system-boot
- CERT/CC VU#455367 (PKfail). https://kb.cert.org/vuls/id/455367 · NVD CVE-2024-8105: https://nvd.nist.gov/vuln/detail/CVE-2024-8105
- ESET, Bootkitty. https://www.welivesecurity.com/en/eset-research/bootkitty-analyzing-first-uefi-bootkit-linux/
