# Lab 01: Build a Hardened Kernel

> **Kernel baseline:** 6.12 LTS (tested with 6.12.121) / 6.18 LTS (7.x notes marked) · **Distributions:** Debian 13 (primary), Ubuntu 24.04, Fedora, Rocky 9/10 · **Tools:** GCC ≥ 12 (for `INIT_STACK_ALL_ZERO`), GNU make, gpg ≥ 2.2, kernel-hardening-checker ≥ 0.6.10 · **Architectures:** x86_64, ARM64 · **Maturity:** stable (upstream Kconfig, KSPP recommendations) · **Verified:** 2026-12-10 against kernel.org signature page, linux-6.12.121 (`scripts/kconfig/merge_config.sh`, `scripts/package/`, `kernel/configs/hardening.config`), kspp.github.io, github.com/a13xp0p0v/kernel-hardening-checker

**Lab card:** VM: Debian 13 (`--distro debian13 --cpus 4 --memory 8192 --disk 60`), Fedora works too · Duration: 2–3 h (mostly compile time) · Difficulty: intermediate · SPEC §24 lab 1, §4.3 · **[LAB ONLY]** installs a kernel and changes the boot menu

**Contents:** [1](#1-objectives) · [2](#2-prerequisites) · [3](#3-required-packages) · [4](#4-architecture) · [5](#5-source-code) · [6](#6-configuration) · [7](#7-execution-commands) · [8](#8-expected-output) · [9](#9-verification) · [10](#10-troubleshooting) · [11](#11-cleanup) · [12](#12-security-analysis) · [13](#13-further-exercises)

## 1. Objectives

1. Download a stable kernel from kernel.org and **verify its OpenPGP signature** against the release signer's key fingerprint. A checksum from the same server is not enough.
2. Start from the distribution config (the known-good hardware and feature set) and **merge a KSPP-style hardening fragment** with `scripts/kconfig/merge_config.sh`. Then read the list of requests that Kconfig dependencies **silently rejected**.
3. Build installable packages with `make bindeb-pkg` (Debian/Ubuntu) or `make binrpm-pkg` (Fedora/Rocky), install them in the VM and boot the result.
4. Verify the outcome three ways: the shipped `/boot/config-*`, runtime effects (`sig_enforce`, `/proc/kcore`, boot log), and an independent checker, `kernel-hardening-checker` (formerly `kconfig-hardened-check`).

## 2. Prerequisites

- A disposable VM. Create it from the repository root:
  `labs/common/vm/create-vm.sh --distro debian13 --name lab01 --cpus 4 --memory 8192 --disk 60`.
  Leave Secure Boot **off**: a self-built kernel is not signed by a key in the firmware `db` or MOK list, so shim refuses to boot it. Signing your own kernel and MOK enrollment are covered in [lab 09](../lab-09-module-signing/README.md) and [17 Secure Boot](../../docs/17-secure-boot/README.md).
- Copy the repository into the VM over the SSH port recorded by `create-vm.sh` (rsync or scp; the exact command is in [labs/common/README.md](../common/README.md)), then `labs/common/vm/ssh-vm.sh lab01`.
- Disk: about 25 GB for the tree plus objects with debug info, about 8 GB without (the default here).
- Background: [03 Kernel hardening](../../docs/03-kernel-hardening/README.md) for every symbol in the fragment, and [09 Memory security](../../docs/09-memory-security/README.md).
- Optional: the repository-wide configs in [`../../configs/kernel/`](../../configs/kernel/). This lab ships its own fragment so it stays self-contained.

## 3. Required packages

Build dependencies come from the kernel's own packaging: `Build-Depends` in `scripts/package/mkdebian` and `BuildRequires` in `scripts/package/kernel.spec` in 6.12. The toolchain helper installs the same set: `sudo labs/common/install-toolchain.sh --group kernel-build`.

| Family | Command |
|---|---|
| Debian 13 / Ubuntu 24.04 | `sudo apt install build-essential bc bison flex libssl-dev libelf-dev dwarves rsync cpio kmod debhelper gnupg xz-utils curl` |
| Fedora / Rocky 9 / Rocky 10 | `sudo dnf install gcc make bc bison flex openssl openssl-devel elfutils-libelf-devel dwarves perl python3 rsync rpm-build gnupg2 xz curl` (Rocky: `dwarves` lives in AppStream `[VERIFY: Rocky 9 repo]`) |
| SUSE/openSUSE | `sudo zypper install -t pattern devel_kernel` plus `rpm-build` `[VERIFY: pattern contents]` |
| Arch | `sudo pacman -S base-devel bc cpio pahole libelf xz gnupg` (Arch names dwarves `pahole`) |
| Gentoo | `emerge --ask sys-devel/bc sys-devel/bison sys-devel/flex dev-libs/openssl virtual/libelf dev-util/pahole` `[VERIFY]` |
| Alpine | `apk add build-base bc bison flex openssl-dev elfutils-dev perl pahole gnupg xz` `[VERIFY: pahole name]` |
| Void | `xbps-install base-devel bc bison flex openssl-devel elfutils-devel pahole` `[VERIFY]` |
| NixOS | build through `boot.kernelPatches`/`structuredExtraConfig` rather than by hand (see [25 Distribution matrix](../../docs/25-distribution-matrix/README.md)) |

**kernel-hardening-checker** (upstream: https://github.com/a13xp0p0v/kernel-hardening-checker; versions per [Repology](https://repology.org/project/kernel-hardening-checker/versions), checked 2026-12-10):

| Distribution | How |
|---|---|
| Debian 13 | `sudo apt install -t trixie-backports kernel-hardening-checker` (0.6.17.1; not in trixie main) |
| Ubuntu 24.04 | not packaged (only 26.04+). Use `pipx install git+https://github.com/a13xp0p0v/kernel-hardening-checker` |
| Fedora / Rocky | not packaged. Use `python3 -m venv ~/khc && ~/khc/bin/pip install git+https://github.com/a13xp0p0v/kernel-hardening-checker` |
| Arch | `pacman -S kernel-hardening-checker` (extra) |
| Gentoo | `emerge --ask app-admin/kernel-hardening-checker` |
| Alpine | `apk add kernel-hardening-checker` (community) |
| NixOS | `pkgs.kernel-hardening-checker` |
| Any | `git clone` the repository and run `./bin/kernel-hardening-checker` |

## 4. Architecture

```mermaid
flowchart TD
  A["cdn.kernel.org<br/>linux-6.12.N.tar.xz + .tar.sign"] --> B{"xz -cd | gpg --verify<br/>VALIDSIG fingerprint in<br/>Linus/Greg allow-list?"}
  B -- no --> X[abort, delete download]
  B -- yes --> C[extract tree]
  D["/boot/config-$(uname -r)<br/>distro baseline"] --> E[make olddefconfig]
  C --> E
  E --> F["scripts/config: clear vendor cert paths,<br/>LOCALVERSION=-lab01, no debug info"]
  F --> G["merge_config.sh .config<br/>hardening-lab.config + hardening-ARCH.config"]
  G --> H[[Value requested ... not in final .config]]
  G --> I["make -j bindeb-pkg / binrpm-pkg"]
  I --> J["apt/dnf install package<br/>postinst: initramfs + GRUB / kernel-install"]
  J --> K["reboot -> verify.sh:<br/>/boot/config, sig_enforce, /proc/kcore,<br/>kernel-hardening-checker"]
```

Why start from the distro config instead of `defconfig`: the distro config already enables the drivers your VM boots with (virtio, the filesystems, device-mapper) and the distro's LSM choices. `defconfig` is a minimal developer config. It often lacks your root filesystem's driver as a module in an initramfs-friendly form, and it changes dozens of security-relevant defaults at once, so you can no longer attribute a difference to the fragment.

## 5. Source code

| File | Role |
|---|---|
| [`hardening-lab.config`](hardening-lab.config) | Architecture-independent fragment: about 55 requests (LSM basics, module signing enforcement, memory permissions, heap and stack hardening, integrity checks, attack-surface removal) |
| [`hardening-x86_64.config`](hardening-x86_64.config) | `[ARCH: x86_64]` PTI, retpoline, SLS, IBT, user shadow stack, vsyscall=none, no LDT and no `iopl()` |
| [`hardening-arm64.config`](hardening-arm64.config) | `[ARCH: arm64]` KPTI (`UNMAP_KERNEL_AT_EL0`), SW PAN, PAC, BTI, MTE, EPAN, Shadow Call Stack |
| [`run.sh`](run.sh) | `--step fetch|config|build|install|all`, `--version`, `--workdir`, `--localmodconfig`, `--keep-debug-info`, `--jobs`, `--dry-run` |
| [`verify.sh`](verify.sh) | Read-only. Checks every fragment line against a config (`--config FILE`) or against the running kernel plus runtime effects. `--khc` adds kernel-hardening-checker. |
| [`cleanup.sh`](cleanup.sh) | Purges the lab kernel package (it refuses while you run it). `--purge-workdir` deletes the tree. |

Every symbol in the three fragments was checked against the linux-6.12.121 Kconfig files (2026-12-10). The fragment follows upstream `kernel/configs/hardening.config` (also available as `make hardening.config` since 6.7) and adds KSPP items that upstream leaves out because they cost performance or compatibility: `INIT_ON_FREE_DEFAULT_ON`, `MODULE_SIG_FORCE`, `BUG_ON_DATA_CORRUPTION`, no `KEXEC`, no `HIBERNATION`.

The signature check in `run.sh` (trimmed):

```bash
status="$(xz -cd -- "$tarball" | gpg --status-fd 1 --verify -- "$sig" - 2>/dev/null)" \
    || lks_die "signature verification FAILED"
fpr="$(awk '$2 == "VALIDSIG" {print $NF}' <<<"$status" | head -n1)"   # primary-key fingerprint
[[ " $TRUSTED_FPRS " == *" $fpr "* ]] || lks_die "good signature, but by unexpected key $fpr"
```

It pins the **primary-key fingerprint** from the `VALIDSIG` status line. A "Good signature" alone would also accept any key that happens to be in your keyring.

## 6. Configuration

The fragment, by group, with the reason for each choice. Details are in [03 Kernel hardening](../../docs/03-kernel-hardening/README.md).

| Group | Symbols | Why / trade-off |
|---|---|---|
| Module signing | `MODULE_SIG`, `MODULE_SIG_FORCE`, `MODULE_SIG_ALL`, `MODULE_SIG_SHA512` | The build generates `certs/signing_key.pem` and signs every in-tree module during `modules_install`. With FORCE, unsigned or DKMS modules fail with `EKEYREJECTED`. **Keep the key if you want to sign out-of-tree modules later, or delete it to make the module set immutable.** |
| W^X | `STRICT_KERNEL_RWX`, `STRICT_MODULE_RWX`, `DEBUG_WX` | `DEBUG_WX` prints `x86/mm: Checked W+X mappings: passed, no W+X pages found.` at boot |
| Heap | `SLAB_FREELIST_*`, `SLAB_BUCKETS` (6.11+), `RANDOM_KMALLOC_CACHES`, `INIT_ON_ALLOC/FREE_DEFAULT_ON` | Init-on-free costs a few % on allocation-heavy loads. You can override it at boot with `init_on_free=0`. |
| Stack | `STACKPROTECTOR_STRONG`, `VMAP_STACK`, `INIT_STACK_ALL_ZERO`, `RANDOMIZE_KSTACK_OFFSET_DEFAULT`, `ZERO_CALL_USED_REGS` | `INIT_STACK_ALL_ZERO` needs `-ftrivial-auto-var-init=zero`: **GCC ≥ 12 or Clang ≥ 16**. Debian 13 ships GCC 14. |
| Integrity checks | `LIST_HARDENED`, `BUG_ON_DATA_CORRUPTION`, `UBSAN_BOUNDS`+`UBSAN_TRAP`, `PAGE_TABLE_CHECK_ENFORCED`, `KFENCE` | These turn silent corruption into an oops. Pair them with `panic_on_oops=1` (or `oops=panic`) on the command line if you want fail-closed behavior. |
| Attack surface | no `PROC_KCORE`, `LEGACY_PTYS`, `LDISC_AUTOLOAD`, `DEVPORT`, `KEXEC`, `HIBERNATION`; `STRICT_DEVMEM`+`IO_STRICT_DEVMEM`; `BPF_UNPRIV_DEFAULT_OFF`; `PROC_MEM_NO_FORCE` | Removing kexec also removes kdump. Removing hibernation removes swsusp, which lockdown blocks anyway. |
| x86_64 | PTI, retpoline, `MITIGATION_SLS`, `X86_KERNEL_IBT`, `X86_USER_SHADOW_STACK`, `LEGACY_VSYSCALL_NONE`, no `MODIFY_LDT_SYSCALL`/`X86_IOPL_IOPERM` | No LDT breaks Wine/DOSEMU 16-bit code. The `MITIGATION_*` names are 6.9+ (before that `PAGE_TABLE_ISOLATION`, `SLS`). |
| arm64 | KPTI, SW PAN, PAC, BTI, MTE, EPAN, `SHADOW_CALL_STACK` | SCS needs GCC ≥ 12 or Clang. MTE only acts on CPUs that implement it. |

Deliberately **not** in the fragment:

- `LOCK_DOWN_KERNEL_FORCE_*`: forcing lockdown at build time is irreversible for that kernel. [Lab 08](../lab-08-kernel-lockdown/README.md) explores it with `lockdown=` instead.
- `CFI_CLANG`: only with `make LLVM=1` (Clang ≥ 15 for kCFI on x86_64). From 6.18 the symbol is `CONFIG_CFI`. See exercise 3.
- `STATIC_USERMODEHELPER`: it needs a vetted helper binary at a fixed path. Without one, coredump pipes and modprobe requests break.
- LSM selection: left as the distro has it (`CONFIG_LSM` from Debian). Labs 03–07 change it at boot with `lsm=`.

`run.sh --step config` also does three things that are not hardening but are needed to build a distro-based config: it empties `SYSTEM_TRUSTED_KEYS` and `SYSTEM_REVOCATION_KEYS` (Debian's config points at `debian/certs/*.pem`, which is absent from upstream), sets `LOCALVERSION=-lab01`, and disables debug info (and therefore `DEBUG_INFO_BTF`) unless you pass `--keep-debug-info`. **Keep debug info if you plan to do the eBPF labs (12, 13) on this kernel**, because CO-RE needs `/sys/kernel/btf/vmlinux`.

## 7. Execution commands

Inside the VM, as your normal user (the build must not run as root):

```bash
cd ~/enforcing-linux/labs/lab-01-hardened-kernel-build
sudo ../common/install-toolchain.sh --group kernel-build       # or the table in section 3

# Pick the latest 6.12.y (the script defaults to 6.12.121, tested 2026-12-10):
curl -s https://www.kernel.org/releases.json | python3 -c \
  'import sys,json; print([r["version"] for r in json.load(sys.stdin)["releases"] if r["version"].startswith("6.12.")])'

./run.sh --dry-run                                  # read the plan first
./run.sh --step fetch  --version 6.12.121           # download + verify + extract
./run.sh --step config --version 6.12.121           # baseline + fragments, prints verify table
./run.sh --step build  --version 6.12.121 --jobs "$(nproc)"
sudo ./run.sh --step install --version 6.12.121

# Make it the default and reboot
#   Debian/Ubuntu: GRUB lists it under "Advanced options"; the newest version usually sorts first.
#   Fedora/Rocky:  sudo grubby --set-default /boot/vmlinuz-6.12.121-lab01
sudo reboot
```

Manual equivalent of the signature step (what you would do without the script):

```bash
gpg --locate-keys torvalds@kernel.org gregkh@kernel.org
xz -cd linux-6.12.121.tar.xz | gpg --verify linux-6.12.121.tar.sign -
# Optional mirror-integrity check (NOT a substitute for the developer signature):
curl -fLO https://cdn.kernel.org/pub/linux/kernel/v6.x/sha256sums.asc
gpg --verify sha256sums.asc && grep ' linux-6.12.121.tar.xz$' sha256sums.asc | sha256sum -c -
```

Shortcut for a faster first build: `./run.sh --step config --localmodconfig` keeps only the modules loaded now (plus USB and filesystems through `LMC_KEEP`). It is 3–5x faster, but the resulting kernel will not support hardware you did not use while configuring.

## 8. Expected output

**Signature verification**: real output for linux-6.12.121, 2026-12-10:

```text
gpg: Signature made dim. 06 déc. 2026 01:08:35 CET
gpg:                using RSA key 647F28654894E3BD457199BE38DBBDC86092693E
gpg: Good signature from "Greg Kroah-Hartman <gregkh@kernel.org>" [unknown]
gpg: WARNING: This key is not certified with a trusted signature!
gpg:          There is no indication that the signature belongs to the owner.
Primary key fingerprint: 647F 2865 4894 E3BD 4571  99BE 38DB BDC8 6092 693E
```

The `WARNING` is normal: you have not certified Greg's key in your web of trust. The script's fingerprint pin is what makes the result meaningful. The SHA-256 of that tarball matched `sha256sums.asc`: `7b2d2012e6ec4014dd5c4762100e110bc48ee03852ca687afde8a21e85d62608`.

**Merge step**: real output, merging the fragments into the Ubuntu 6.8 config on the lab host with linux-6.12.121 and GCC 11.4. There were 21 "redefined" notices and 23 "not in final .config" notices. Excerpt:

```text
Value of CONFIG_MODULE_SIG_FORCE is redefined by fragment .../hardening-lab.config:
Previous value: # CONFIG_MODULE_SIG_FORCE is not set
New value: CONFIG_MODULE_SIG_FORCE=y

Value of CONFIG_KEXEC is redefined by fragment .../hardening-lab.config:
Previous value: CONFIG_KEXEC=y
New value: # CONFIG_KEXEC is not set
...
Value requested for CONFIG_PROC_MEM_ALWAYS_FORCE not in final .config
Requested value:  CONFIG_PROC_MEM_ALWAYS_FORCE=y
Actual value:     # CONFIG_PROC_MEM_ALWAYS_FORCE is not set
Value requested for CONFIG_INIT_STACK_ALL_ZERO not in final .config
Requested value:  CONFIG_INIT_STACK_ALL_ZERO=y
Actual value:
```

Most "not in final .config" lines refer to the **base** config's dependents (`PM_STD_PARTITION` disappears with `HIBERNATION`, the `DEBUG_INFO_*` sub-options with debug info) and are expected. The one that matters is `INIT_STACK_ALL_ZERO`. GCC 11 lacks `-ftrivial-auto-var-init=zero`, so `CC_HAS_AUTO_VAR_INIT_ZERO` is false and Kconfig fell back to `INIT_STACK_NONE`, with no error. **This is why you must always read the merge report.** With Debian 13's GCC 14 the line disappears.

`verify.sh --config .config` on that merged config: `66 PASS`, `1 check(s) failed.` (`[FAIL] CONFIG_INIT_STACK_ALL_ZERO=y`).

For comparison, the same verify against the **unmodified** Ubuntu 6.8 config gave 43 PASS and 24 FAIL. Examples: `MODULE_SIG_FORCE`, `INIT_ON_FREE_DEFAULT_ON`, `LIST_HARDENED`, `KEXEC` enabled, and `MITIGATION_SLS`, which is absent because 6.8 still calls it `SLS`.

**After reboot** (expected on the VM; not run on the lab host, see the verification log):

```text
$ uname -r
6.12.121-lab01
$ sudo dmesg | grep -E 'mem auto-init|W\+X|Kernel is locked'
mem auto-init: stack:all(zero), heap alloc:on, heap free:on
x86/mm: Checked W+X mappings: passed, no W+X pages found.
$ cat /sys/module/module/parameters/sig_enforce
Y
$ ls /proc/kcore
ls: cannot access '/proc/kcore': No such file or directory
```

## 9. Verification

```bash
./verify.sh                    # fragment vs /boot/config-$(uname -r) + runtime checks
sudo ./verify.sh --khc         # as root (dmesg) and with kernel-hardening-checker
```

Pass criteria: every fragment line PASSes (or is explained by the toolchain, like `INIT_STACK_ALL_ZERO` on GCC < 12). The runtime block must show `*-lab01`, `sig_enforce=Y`, no `/proc/kcore` and `heap alloc:on, heap free:on`.

Independent check with kernel-hardening-checker. Upstream documents these options: `-c` config, `-l` cmdline, `-s` sysctl output, `-m show_fail|show_ok|verbose|json`, `-a` autodetect the running kernel, `-g ARCH` generate a fragment.

```bash
kernel-hardening-checker -c /boot/config-$(uname -r) -l /proc/cmdline -s <(sudo sysctl -a) -m show_fail
kernel-hardening-checker -a          # same, autodetected
```

It ends with a line such as `[+] Config check is finished: 'OK' - N / 'FAIL' - M`. Expect remaining FAILs that this lab chose not to address: lockdown not forced, `CFI_CLANG` off with GCC, LSM recommendations (`SECURITY_SELINUX`/`SECURITY_TOMOYO` disabled), and command-line items such as `slab_nomerge`, `iommu.passthrough=0` and `mitigations=auto,nosmt`. Each one is a documented trade-off, not an oversight. `[VERIFY: exact OK/FAIL counts on a Debian 13 lab01 kernel]`

Also confirm the modules really are signed: `modinfo -F signer xfs` prints `Build time autogenerated kernel key`.

## 10. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `make[...]: *** No rule to make target 'debian/certs/debian-uefi-certs.pem'` | `SYSTEM_TRUSTED_KEYS` still points at a vendor file. Re-run `--step config`, or `scripts/config --set-str SYSTEM_TRUSTED_KEYS ""`. |
| `BTF: .tmp_vmlinux.btf: pahole (pahole) is not available` | Install `dwarves` (Arch: `pahole`), or build without debug info (the default). |
| `gpg: Can't check signature: No public key` | WKD lookup failed (proxy, no DNS). Import the key from https://www.kernel.org/signature.html and check the fingerprint by hand. |
| Merge report lists your symbol as "not in final .config" | A dependency is missing (`make menuconfig`, then `/SYMBOL` shows "Depends on"), or the symbol does not exist in this version: run `grep -rn "config SYMBOL" --include=Kconfig*`. |
| VM does not boot the new kernel (black screen with Secure Boot) | Unsigned kernel under shim. Disable Secure Boot for this VM or sign the kernel (lab 09). |
| Boot drops to an initramfs shell | The root filesystem or virtio driver is missing, typical after `localmodconfig` or `defconfig`. Boot the distro kernel from GRUB and rebuild from the full distro config. |
| `insmod: ERROR: could not insert module: Key was rejected by service` | Expected with `MODULE_SIG_FORCE` for unsigned or DKMS modules. Sign them (lab 09) or do not use FORCE in this VM. |
| Build OOM-killed | Lower `--jobs` (about 2 GB RAM per job with debug info). |

## 11. Cleanup

```bash
sudo reboot                     # choose the distribution kernel in GRUB first
sudo ./cleanup.sh --dry-run     # shows: apt-get purge -y linux-image-6.12.121-lab01 (or dnf remove kernel-6.12.121_lab01)
sudo ./cleanup.sh --purge-workdir
```

The package's `postrm` (Debian) or `%preun` → `kernel-install remove` (RPM) removes the boot entry and the initramfs. Destroying the VM (`labs/common/vm/destroy-vm.sh lab01`) is the most thorough cleanup.

## 12. Security analysis

- **Supply chain.** The signature check protects against a compromised mirror or CDN, and the pinned fingerprint against a substituted key. It does not protect against a compromised developer key or malicious code merged upstream. For that, rely on reproducible builds and on review. kernel.org's `sha256sums.asc` is signed by an autosigner key and only proves mirror consistency.
- **Hardening is mitigation, not prevention.** These options make memory-corruption bugs harder to exploit: they randomize layout, add integrity checks and remove primitives. They do not remove the bugs. A data-only attack or a logic bug (for example an LSM bypass) is unaffected.
- **Build key custody.** `certs/signing_key.pem` in the build tree can sign modules that this kernel will accept. Treat the build VM as part of the trusted computing base: delete the key after the build or keep it offline.
- **Silent downgrades.** Kconfig never fails on an unsatisfiable request; it drops it. The real example above (`INIT_STACK_ALL_ZERO` with GCC 11) shows why you must read the merge report and `verify.sh` before you deploy.
- **Operational cost.** No kexec means no kdump. No hibernation is no loss on servers. `INIT_ON_FREE` and `UBSAN_TRAP` cost CPU and can turn latent bugs into crashes, which is the point in a hardened system but needs a staged rollout.
- **What a distro kernel gives you that this one does not.** Signed by the distro's Secure Boot key, security updates every few days, and tested hardware coverage. A self-built kernel only improves security if you **also** keep rebuilding it with every stable release.

## 13. Further exercises

1. Generate a fragment straight from the checker: `kernel-hardening-checker -g X86_64 > khc.config`. Merge it instead of `hardening-lab.config` and compare the merge reports.
2. Repeat with `make hardening.config` (upstream fragment) on top of `defconfig` in a second tree. Diff the two `.config` files with `scripts/diffconfig`.
3. Build with Clang: `make LLVM=1` plus `CONFIG_CFI_CLANG=y` (6.12; `CONFIG_CFI` from 6.18). Check the boot log for kCFI or FineIBT and test with `lkdtm` (`CFI_FORWARD_PROTO`).
4. Add `CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY=y`, then repeat lab 08 and note what is now impossible to undo.
5. ARM64: cross-compile with `make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- bindeb-pkg` (`install-toolchain.sh --group cross`) using `hardening-arm64.config`.
6. Measure the cost: compare `hackbench` or a kernel compile with `init_on_free=1` vs `init_on_free=0` on the command line.

### Verification log

- Signature, checksum and merge outputs above were produced on 2026-12-10 with linux-6.12.121 in the scratchpad of the lab host. The kernel was **not** built, installed or booted on the lab host: no VM was available to this author, and the host is not a lab VM. The "after reboot" block is the expected output from the 6.12 sources (`mm/mm_init.c` `report_meminit()`, `arch/x86/mm/dump_pagetables.c`).
- `bindeb-pkg` Build-Depends and `binrpm-pkg` BuildRequires: `scripts/package/mkdebian` and `scripts/package/kernel.spec` (6.12.121). The RPM file name `kernel-<KERNELRELEASE with - → _>` comes from `kernel.spec`.
- kernel-hardening-checker CLI options: project README on GitHub. Distribution availability: Repology, 2026-12-10.
- Open items: `[VERIFY: exact OK/FAIL counts on a Debian 13 lab01 kernel]`, `[VERIFY: Rocky 9 dwarves repo]`, `[VERIFY: Gentoo/Alpine/Void build-dependency names]`.

### References

- kernel.org. *Linux kernel releases PGP signatures*. https://www.kernel.org/signature.html
- Kernel docs. *Kernel Build System / kconfig*. https://docs.kernel.org/kbuild/kconfig.html
- KSPP. *Recommended Settings*. https://kspp.github.io/Recommended_Settings
- a13xp0p0v. *kernel-hardening-checker*. https://github.com/a13xp0p0v/kernel-hardening-checker
- Upstream fragment: `kernel/configs/hardening.config`. https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/configs/hardening.config?h=linux-6.12.y
- Debian Kernel Handbook, chapter 4 (building). https://kernel-team.pages.debian.net/kernel-handbook/ch-common-tasks.html
