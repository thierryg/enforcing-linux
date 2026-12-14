# Lab 09 — Signing a kernel module with a Machine Owner Key

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (behavior identical in 6.8) · **Distributions:** Debian 13, Ubuntu 24.04 LTS, Fedora 43, Rocky Linux 9/10 · **Tools:** OpenSSL ≥ 3.0, mokutil ≥ 0.6, shim ≥ 15.x, `scripts/sign-file` (kernel headers), `kmodsign` (Ubuntu, package `sbsigntool`), kmod · **Architectures:** x86_64, ARM64 (UEFI) · **Maturity:** stable upstream (`CONFIG_MODULE_SIG` since 3.7; `.machine` keyring since 5.18) · **Verified:** 2026-12-10 against kernel/module/signing.c (v6.12, v6.18), Documentation/admin-guide/module-signing.rst, tainted-kernels.rst, kernel-parameters.txt, mokutil(1), and a real signing run on the lab host

**Lab card:** VM `debian13` / `ubuntu2404` / `fedora` / `rocky9` / `rocky10` created with `--uefi --secure-boot` · 45 min (two reboots) · intermediate · SPEC §16, §24 (lab 9) · `[LAB ONLY]`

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

- Build a trivial out-of-tree module and sign it with your own key: either the generic `scripts/sign-file`, or Ubuntu's `kmodsign`.
- Create a Machine Owner Key (MOK) with OpenSSL and give it the right X.509 extensions.
- Enroll the MOK with `mokutil --import`. Then trace how shim and the kernel turn it into a key the module loader trusts (the `.machine` or `.platform` keyring).
- Show that the kernel refuses an unsigned module under Secure Boot (lockdown) and under `module.sig_enforce=1`, and that it accepts the signed copy.
- Read the result with `modinfo -F signer` / `sig_id` / `sig_hashalgo`, `/proc/sys/kernel/tainted` and the kernel log.

## 2. Prerequisites

- Create a UEFI VM with Secure Boot and enrolled Microsoft keys. Use a TPM if you want it for later labs:
  `labs/common/vm/create-vm.sh --distro ubuntu2404 --name lab09 --uefi --secure-boot`
  Then connect with `labs/common/vm/ssh-vm.sh lab09`. To copy the repository into the VM, see `labs/common/README.md`.
- **Console access is required.** MokManager runs before the OS at the next boot, so you need the VM's graphical or serial console (virt-manager / `virsh console`). SSH is not enough for that step.
- `sudo labs/common/install-toolchain.sh --group kernel-build` (headers, make, gcc). You also need `mokutil` and `openssl` (see below).
- Root inside the VM, for three reasons: `[ROOT REQUIRED: mokutil writes EFI variables; insmod needs CAP_SYS_MODULE]`.
- You need no Secure Boot keys of your own (PK/KEK/db). The point of MOK is that shim, which Microsoft signed, extends trust to keys the machine owner enrolls.

## 3. Required packages

| Family | Command |
|---|---|
| Debian 13 | `apt install build-essential linux-headers-$(uname -r) mokutil openssl kmod keyutils` |
| Ubuntu 24.04 | `apt install build-essential linux-headers-$(uname -r) mokutil openssl kmod keyutils sbsigntool` (`sbsigntool` ships `/usr/bin/kmodsign`) |
| Fedora 43 | `dnf install gcc make kernel-devel-$(uname -r) mokutil openssl kmod keyutils` |
| Rocky 9 / 10 | `dnf install gcc make kernel-devel-$(uname -r) mokutil openssl kmod keyutils` (mokutil is in BaseOS; `sbsigntools` only in EPEL) |
| openSUSE Tumbleweed | `zypper install gcc make kernel-default-devel mokutil openssl kmod keyutils` |
| Arch | `pacman -S base-devel linux-headers mokutil openssl kmod keyutils` |
| Alpine | `apk add build-base linux-lts-dev mokutil openssl kmod keyutils` |

Where `sign-file` lives (it is a small C program that the headers package builds):

| Distribution | Path |
|---|---|
| All | `/lib/modules/$(uname -r)/build/scripts/sign-file` (this symlink chain works everywhere) |
| Debian 13 | `/usr/lib/linux-kbuild-6.12.N+deb13/scripts/sign-file` (package `linux-kbuild-6.12.N+deb13`, pulled in by `linux-headers-*`) |
| Fedora / Rocky | `/usr/src/kernels/$(uname -r)/scripts/sign-file` (`kernel-devel`) |
| Ubuntu | `/usr/src/linux-headers-$(uname -r)/scripts/sign-file`, or `kmodsign` (same syntax) |

## 4. Architecture

```mermaid
flowchart TB
  subgraph FW[UEFI firmware]
    DB[(db / dbx<br/>Microsoft UEFI CA)]
  end
  SHIM[shim<br/>signed by Microsoft]
  MM[MokManager<br/>enrolls MokNew at boot]
  MOKVAR[(MokList / MokListRT<br/>MokListTrustedRT)]
  GRUB[GRUB / kernel<br/>signed by distro key]
  subgraph K[Linux kernel]
    BT[.builtin_trusted_keys<br/>distro key compiled in]
    SEC[.secondary_trusted_keys]
    MACH[.machine  5.18+<br/>MOK if MokListTrustedRT]
    PLAT[.platform<br/>db + MOK otherwise]
    LD[module loader<br/>module_sig_check]
    LK[lockdown LSM<br/>integrity mode under SB]
  end
  U[mokutil --import MOK.der] -->|MokNew EFI var| MM
  DB --> SHIM --> MM --> MOKVAR
  SHIM --> GRUB --> K
  MOKVAR -->|load_uefi_certs| MACH & PLAT
  MACH -->|linked| SEC
  BT & SEC --> LD
  KO[lab09_hello-signed.ko<br/>appended PKCS#7] --> LD
  LD -->|no/invalid sig and sig_enforce| REJ[-EKEYREJECTED]
  LD -->|no sig, not enforced| LK -->|locked down| EPERM[-EPERM]
```

How the decision is made (`kernel/module/signing.c: module_sig_check()`, which is identical in v6.12 and v6.18):

1. If the file ends with the marker `~Module signature appended~\n`, `mod_verify_sig()` checks the PKCS#7 signature against `.builtin_trusted_keys` plus `.secondary_trusted_keys` (and against `.machine`, which is linked into the secondary keyring). If it succeeds, the load goes ahead.
2. A signature that is present but fails with `-EKEYREJECTED` is always fatal.
3. If the signature is missing (`-ENODATA`), uses unsupported crypto (`-ENOPKG`) or names an unknown key (`-ENOKEY`), and enforcement is on (`module.sig_enforce=1` or `CONFIG_MODULE_SIG_FORCE=y`), the kernel logs `Loading of unsigned module is rejected` (or `… module with unavailable key …`) and returns `-EKEYREJECTED`.
4. Otherwise it asks the lockdown LSM: `security_locked_down(LOCKDOWN_MODULE_SIGNATURE)`. Under lockdown it logs `Lockdown: insmod: unsigned module loading is restricted; see man kernel_lockdown.7` and returns `-EPERM`.
5. If lockdown also allows the load, the module loads and the kernel taints itself with `E` (bit 13, value 8192), logging once: `module verification failed: signature and/or required key missing - tainting kernel`.

**Where MOK keys go.** Since 5.18, with `CONFIG_INTEGRITY_MACHINE_KEYRING=y`, MOK keys land in the `.machine` keyring **only if** shim exports the `MokListTrustedRT` variable. Otherwise they go to `.platform`, which upstream uses only for kexec and IMA, not for modules (`security/integrity/platform_certs/keyring_handler.c: get_handler_for_mok()`, v6.12). `mokutil --trust-mok` / `--untrust-mok` set and clear that state. Distribution kernels (Ubuntu, Fedora, RHEL) have long trusted MOK for modules, and their configuration should be checked with the commands in section 9.

## 5. Source code

| File | Role |
|---|---|
| [`src/lab09_hello.c`](src/lab09_hello.c) | A trivial module that only logs on load and unload. If it fails to load, the cause can only be the signature policy. |
| [`src/Makefile`](src/Makefile) | Kbuild against `/lib/modules/$(uname -r)/build`. It deliberately does **not** sign, so no build file references the private key. |
| [`src/mok.genkey`](src/mok.genkey) | OpenSSL request configuration for the MOK. It is based on `x509.genkey` from module-signing.rst, plus `extendedKeyUsage = codeSigning,1.3.6.1.4.1.2312.16.1.2`. |
| [`run.sh`](run.sh) | `prepare`: build, create the key, sign a copy, `mokutil --import`. `test`: try the unsigned and the signed module. `enforce`: add `module.sig_enforce=1`. |
| [`verify.sh`](verify.sh), [`cleanup.sh`](cleanup.sh) | Read-only checks, and the undo script (including `mokutil --delete`). |

The X.509 extensions, and why each one is there:

```ini
[ myexts ]
basicConstraints       = critical,CA:FALSE      # a leaf key, cannot sign other keys
keyUsage               = digitalSignature
extendedKeyUsage       = codeSigning,1.3.6.1.4.1.2312.16.1.2
subjectKeyIdentifier   = hash                   # sig_key in modinfo = this SKID
authorityKeyIdentifier = keyid
```

The OID `1.3.6.1.4.1.2312.16.1.2` is the Red Hat "kernel module signing only" EKU. Ubuntu's `update-secureboot-policy --new-key` also uses it. A shim that honors it refuses to use such a MOK to verify GRUB or a kernel, so a leaked module-signing key cannot be used to boot a malicious kernel `[VERIFY: shim release that introduced the EKU restriction]`.

## 6. Configuration

Check the kernel's signing configuration (read-only):

```bash
grep -E '^CONFIG_MODULE_SIG(_FORCE|_ALL|_SHA512|_HASH)?=|^CONFIG_INTEGRITY_(MACHINE|PLATFORM)_KEYRING=|^CONFIG_SECONDARY_TRUSTED_KEYRING=|^CONFIG_SECURITY_LOCKDOWN_LSM' /boot/config-$(uname -r)
cat /sys/module/module/parameters/sig_enforce      # Y or N
cat /sys/kernel/security/lockdown                   # e.g. none [integrity] confidentiality
mokutil --sb-state
```

Typical distribution kernels set `CONFIG_MODULE_SIG=y` and leave `CONFIG_MODULE_SIG_FORCE` unset. Enforcement then comes from one of two sources:

- **Secure Boot**: the distribution enables lockdown in integrity mode when the firmware reports Secure Boot. Upstream does not tie lockdown to Secure Boot. That link comes from distribution patches or from the `lockdown=` parameter.
- **`module.sig_enforce=1`** on the command line, for VMs without Secure Boot. `run.sh enforce` adds it with `grubby` on Fedora and Rocky, or by editing `/etc/default/grub` and running `update-grub` on Debian and Ubuntu.

Key storage: `run.sh` keeps the key pair in `/root/lks-lab09/` (directory 0700, `MOK.priv` 0600). Distribution DKMS uses fixed locations. Ubuntu uses `/var/lib/shim-signed/mok/MOK.priv` and `MOK.der`, generated by `update-secureboot-policy --new-key`. Debian's dkms 3.2 defaults to `/var/lib/dkms/mok.key` and `mok.pub` (dkms `prepare_mok()`). If you have already enrolled a DKMS key, you can sign with that one instead.

## 7. Execution commands

### 7.1 Build, create the key and sign (in the VM)

```bash
cd labs/lab-09-module-signing
./run.sh --dry-run prepare
sudo ./run.sh prepare            # asks for a one-time MOK password (twice)
```

The equivalent manual steps:

```bash
make -C src
cp src/lab09_hello.ko src/lab09_hello-unsigned.ko
sudo install -d -m 0700 /root/lks-lab09
sudo openssl req -new -x509 -nodes -utf8 -sha256 -days 3650 -batch \
     -config src/mok.genkey -outform DER \
     -out /root/lks-lab09/MOK.der -keyout /root/lks-lab09/MOK.priv
cp src/lab09_hello.ko src/lab09_hello-signed.ko
# generic, every distribution:
sudo /lib/modules/$(uname -r)/build/scripts/sign-file sha512 \
     /root/lks-lab09/MOK.priv /root/lks-lab09/MOK.der src/lab09_hello-signed.ko
# Ubuntu alternative (same arguments):
sudo kmodsign sha512 /root/lks-lab09/MOK.priv /root/lks-lab09/MOK.der src/lab09_hello-signed.ko
modinfo -F signer src/lab09_hello-signed.ko
sudo mokutil --import /root/lks-lab09/MOK.der
sudo mokutil --list-new
```

`sign-file` signs the file in place. It strips nothing, and running it on an already signed module appends a second signature that is never checked. Always sign a fresh copy.

### 7.2 Test before enrollment (optional but instructive)

```bash
sudo ./run.sh test     # both copies are refused: the key is not trusted yet
```

### 7.3 Enroll at boot

1. `sudo reboot` and watch the console.
2. In the blue **Shim UEFI key management** screen, press a key within 10 s. Then choose **Enroll MOK**, **View key 0** (check the CN is `LKS lab 09 module signing key`), **Continue**, **Yes**, type the password, and choose **Reboot**.
3. Back in the OS: `mokutil --test-key /root/lks-lab09/MOK.der`.

### 7.4 Test after enrollment

```bash
sudo ./run.sh test
sudo ./verify.sh
```

### 7.5 Without Secure Boot (optional variant)

```bash
sudo ./run.sh enforce && sudo reboot
cat /sys/module/module/parameters/sig_enforce     # Y
sudo ./run.sh test
```

Without Secure Boot, shim does not export MokList, so the kernel cannot see your MOK. The signed module is then rejected too ("module with unavailable key"). That shows MOK trust depends on the boot chain.

## 8. Expected output

Signing run recorded on the **lab host** (Ubuntu 22.04, 6.8.0-149 headers, OpenSSL 3.0.2). The key was a throwaway in a scratch directory and was deleted afterwards. Nothing was loaded and nothing was enrolled.

```text
$ openssl x509 -inform DER -in MOK.der -noout -subject -ext extendedKeyUsage,keyUsage
subject=O=LKS lab, CN=LKS lab 09 module signing key, emailAddress=lab09@example.invalid
X509v3 Key Usage:
    Digital Signature
X509v3 Extended Key Usage:
    Code Signing, 1.3.6.1.4.1.2312.16.1.2
$ modinfo -F signer lab09_hello.ko          # before signing: empty
$ sign-file sha512 MOK.priv MOK.der lab09_hello.ko
$ modinfo lab09_hello.ko | grep -E 'sig|signer'
sig_id:         PKCS#7
signer:         LKS lab 09 module signing key
sig_key:        4A:38:3B:AC:FD:23:50:05:80:4E:FC:FE:83:3D:B8:D1:29:D9:67:89
sig_hashalgo:   sha512
signature:      57:45:07:B4:09:B0:34:65:38:4C:42:77:7D:43:88:AD:F3:0D:D8:C6:
$ tail -c 28 lab09_hello.ko | strings
~Module signature appended~
$ kmodsign sha512 MOK.priv MOK.der lab09_hello.ko && modinfo -F signer lab09_hello.ko
LKS lab 09 module signing key
```

`run.sh test` in the Secure Boot VM, after enrollment. This is the expected output, which comes from the kernel messages quoted in section 4 and was not recorded on the host:

```text
Secure Boot : SecureBoot enabled
Lockdown    : none [integrity] confidentiality
sig_enforce : N
MOK state   : /root/lks-lab09/MOK.der is already enrolled
tainted     : 0 (before)
[lab] unsigned module (expected: refused when sig_enforce=Y or lockdown is active)
    insmod lab09_hello-unsigned.ko: REFUSED: insmod: ERROR: could not insert module ...: Operation not permitted
[lab] signed module (expected: loaded once the MOK is enrolled)
    insmod lab09_hello-signed.ko: loaded
tainted     : 4096 (after)
Lockdown: insmod: unsigned module loading is restricted; see man kernel_lockdown.7
lab09_hello: loaded (signature accepted or not enforced)
lab09_hello: unloaded
```

With `module.sig_enforce=1` the unsigned module fails earlier, with `Key was rejected by service` (`EKEYREJECTED`), and the log reads `Loading of unsigned module is rejected`. The taint value 4096 is `O` (an out-of-tree module was loaded). It is **not** `E` (8192), because the signature verified.

## 9. Verification

`sudo ./verify.sh` checks:

- the signed copy has `sig_id` `PKCS#7`;
- the signer is the lab CN;
- the unsigned copy has no signature;
- the private key file has mode 0600;
- Secure Boot is enabled;
- the MOK is enrolled;
- enforcement is active (`sig_enforce=Y` or lockdown is `integrity`/`confidentiality`);
- the lab module is not left loaded.

Inspect the keyrings by hand (needs `keyutils`):

```bash
sudo keyctl show %:.machine            # MOK here if MokListTrustedRT (5.18+)
sudo keyctl show %:.platform           # db certs (+ MOK on kernels without .machine)
sudo keyctl show %:.builtin_trusted_keys
sudo dmesg | grep -iE 'MOK|machine|platform keyring|Loaded X.509'
mokutil --list-enrolled | grep -A1 'Subject:'
```

Decode a module signature offline:

```bash
perl /lib/modules/$(uname -r)/build/scripts/extract-module-sig.pl -s src/lab09_hello-signed.ko > sig.p7
openssl cms -cmsout -inform DER -in sig.p7 -print | grep -E 'algorithm|issuer'
```

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `mokutil: EFI variables are not supported on this system` | The VM booted in legacy BIOS mode. | Recreate it with `--uefi --secure-boot`. |
| MokManager screen never appears | `mokutil --import` was not confirmed, or the 10 s timeout expired, or you used SSH only. | Run `mokutil --list-new`, then reboot with the console open. |
| Signed module still refused: `Loading of module with unavailable key is rejected` | The MOK went to `.platform` (no `MokListTrustedRT`), or the kernel lacks `CONFIG_INTEGRITY_MACHINE_KEYRING`. | `sudo mokutil --trust-mok`, reboot and confirm. Check `keyctl show %:.machine`. |
| `Key was rejected by service` for a signed module | The signature is present but invalid: the module was modified after signing (for example stripped), or the hash is unsupported. | Rebuild and re-sign a fresh copy. Do not `strip` after signing. |
| `sign-file: ... No such file` | Headers not installed. | Install `linux-headers-$(uname -r)` / `kernel-devel-$(uname -r)`. |
| `At main.c:… - Unable to load private key` | Wrong key format or passphrase. | The lab key uses `-nodes` (no passphrase), so check the path. |
| Taint shows `E` (8192) | An unsigned module was loaded while not enforced. | Expected without Secure Boot or `sig_enforce`. |

## 11. Cleanup

```bash
sudo ./cleanup.sh --dry-run
sudo ./cleanup.sh               # rmmod, mokutil --delete, revert sig_enforce, make clean
sudo ./cleanup.sh --delete-key  # also destroys /root/lks-lab09 (private key)
sudo reboot                     # confirm "Delete MOK" in MokManager
labs/common/vm/destroy-vm.sh lab09   # on the host
```

## 12. Security analysis

**What signing gives you.** Only code that a key in the kernel's trusted keyrings has blessed can enter ring 0 through `init_module`/`finit_module`. Combined with lockdown, this also closes the classic bypasses: writing to `/dev/mem` or `/dev/kmem`, `kexec`-ing an unsigned kernel, and hibernation-image tampering. Without lockdown, root can still load arbitrary code by other routes, which makes module signing alone a weak boundary against root.

**What MOK changes.** Each MOK is a key the machine owner adds to the boot trust chain. It is only as safe as its private key:

- Keep the key **off** the machine, or at least root-only. Better still, use a hardware token through a PKCS#11 URI (`sign-file` accepts a `pkcs11:` URI instead of a file).
- Limit its scope with the module-signing-only EKU.
- Set an expiry.
- Revoke it with `mokutil --delete`, or by adding it to MokListX with `mokutil --mokx`.

A DKMS key generated automatically on every machine (`/var/lib/dkms/mok.key`) means a root compromise yields a key the kernel trusts for future boots. That is persistence across the reboot that would otherwise have cleaned the system.

**Attacks not mitigated.**

- Vulnerabilities in correctly signed modules: bring-your-own-vulnerable-driver.
- Loading a signed but old module that is vulnerable. Module signatures have no revocation list beyond dbx/MokListX for the key itself.
- Kernel exploits that disable checks at run time.
- Attacks on the firmware or shim themselves. dbx and SBAT updates handle those (see [../../docs/17-secure-boot/README.md](../../docs/17-secure-boot/README.md)).

**Auditability.**

- `modinfo -F signer` names the key on disk.
- `/proc/sys/kernel/tainted` bit 13 (`E`) shows that an unsigned module was loaded at some point.
- With the audit subsystem, `finit_module` and `init_module` produce `KERN_MODULE` records.
- IMA can additionally measure or appraise modules (`func=MODULE_CHECK`, see lab 21).

## 13. Further exercises

1. Turn on `CONFIG_MODULE_SIG_FORCE=y` in a custom kernel (lab 01) and compare it with `module.sig_enforce=1`. Which one can root undo without a reboot? Neither can be undone at run time; explain why.
2. Sign with a key held in a SoftHSM or YubiKey PIV slot: `sign-file sha512 'pkcs11:token=…;object=…' MOK.der mod.ko`.
3. Create a second MOK **without** the module-only EKU, enroll it, and use `sbsign` to sign a GRUB image with it. Observe whether your shim accepts it.
4. Revoke the lab key with `mokutil --mokx --import MOK.der`, then check that the signed module is refused.
5. Enable IMA appraisal of modules (`ima_policy=secure_boot` or a custom `appraise func=MODULE_CHECK appraise_type=imasig`) and compare the result with the PKCS#7 path.
6. Write a DKMS `POST_BUILD` hook (or use `/etc/dkms/framework.conf` `mok_signing_key`/`mok_certificate`) that signs with the lab key.

See also: [../../docs/17-secure-boot/README.md](../../docs/17-secure-boot/README.md), `../../scripts/hardening/sign-module.sh`, [lab 08 (lockdown)](../lab-08-kernel-lockdown/README.md), [lab 10](../lab-10-secure-c-driver/README.md).

## Verification log

- These steps ran on the lab host: building the module against the 6.8.0-149 headers, generating the key with `src/mok.genkey`, signing with `scripts/sign-file sha512` and with `kmodsign` (`dpkg -S /usr/bin/kmodsign` → `sbsigntool`), and reading `modinfo` and `extract-module-sig.pl` output. The scratch key and the build output were deleted afterwards. Nothing was loaded and nothing was enrolled.
- `run.sh --dry-run prepare|test|enforce` and `cleanup.sh --dry-run` ran on the host. A real `run.sh prepare` was refused by the VM guard.
- The messages and errnos come from kernel/module/signing.c, kernel/module/main.c and security/lockdown/lockdown.c (v6.12, v6.18). Taint `E` is bit 13 = 8192 (tainted-kernels.rst). `.machine` keyring logic: machine_keyring.c (since v5.18) and keyring_handler.c (v6.12). mokutil `--trust-mok`/`--untrust-mok`: mokutil(1).
- Package and path facts: Debian `linux-kbuild-6.12.N+deb13` contains `scripts/sign-file` (checked with `dpkg -c` in a Debian 13 container). Rocky `sbsigntools` comes only from EPEL. Debian dkms 3.2.2 key path is from `dkms.in`.
- **Not tested:** the MokManager enrollment and the insmod results in a Secure Boot VM. These need a UEFI VM with a console, so the expected output in section 8 for those steps is reconstructed from the source messages.
- Open items: `[VERIFY: shim release that introduced the EKU restriction]`; `[VERIFY: Ubuntu dkms uses the same prepare_mok() paths]`; `[VERIFY: glibc strerror text "Key was rejected by service" for EKEYREJECTED]`.

## References

- Kernel documentation, *Kernel module signing facility*: https://docs.kernel.org/admin-guide/module-signing.html
- Kernel documentation, *Tainted kernels*: https://docs.kernel.org/admin-guide/tainted-kernels.html
- Kernel documentation, *The kernel's command-line parameters* (`module.sig_enforce`, `lockdown=`): https://docs.kernel.org/admin-guide/kernel-parameters.html
- Kernel source, `kernel/module/signing.c` (v6.12): https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/plain/kernel/module/signing.c?h=v6.12
- Kernel source, `security/integrity/platform_certs/machine_keyring.c`: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/plain/security/integrity/platform_certs/machine_keyring.c?h=v6.12
- kernel_lockdown(7): https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html
- mokutil(1) man page source: https://raw.githubusercontent.com/lcp/mokutil/master/man/mokutil.1
- Ubuntu kmodsign(1): https://manpages.ubuntu.com/manpages/noble/man1/kmodsign.1.html
- Ubuntu blog, *How to sign things for Secure Boot*: https://ubuntu.com/blog/how-to-sign-things-for-secure-boot
- Debian dkms `dkms.in` (3.2.2-1~deb13u1): https://salsa.debian.org/debian/dkms/-/raw/debian/3.2.2-1_deb13u1/dkms.in
