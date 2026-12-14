# configs/kernel — hardened kernel configuration fragments

> **Kernel baseline:** 6.18 LTS and mainline 7.4-rc6 (compat fragment for 6.12 LTS; notes for Ubuntu 6.8) ·
> **Tools:** `scripts/kconfig/merge_config.sh` (in-tree), GNU make, Clang/LLVM ≥ 17.0.1 or GCC ≥ 8.1 (mainline minimums) ·
> **Architectures:** x86_64, ARM64 · **Maturity:** upstream options only, no out-of-tree patches ·
> **Verified:** 2026-12-10 against the Kconfig files of v6.12, v6.18 and v7.4-rc6 (github.com/torvalds/linux) and against `/usr/src/linux-hwe-6.8-headers-6.8.0-149` (Ubuntu 22.04 HWE)

These are **Kconfig fragments**: partial `.config` files that are merged on top of a base configuration (a `defconfig`, a distribution config, or your own). The chapter that explains every option is [`docs/03-kernel-hardening/`](../../docs/03-kernel-hardening/README.md). The script that checks a running or built kernel against these recommendations is [`scripts/kernel/check-kconfig.sh`](../../scripts/kernel/check-kconfig.sh).

## Contents

1. [Files](#1-files)
2. [How merge_config.sh works](#2-how-merge_configsh-works)
3. [Recipes](#3-recipes)
4. [Expected warnings](#4-expected-warnings)
5. [Older kernels and vendor kernels](#5-older-kernels-and-vendor-kernels)
6. [Verifying the result](#6-verifying-the-result)
7. [Design decisions and trade-offs](#7-design-decisions-and-trade-offs)
8. [Validation record](#8-validation-record)

## 1. Files

| File | Purpose | Use in production? |
|---|---|---|
| `hardened-x86_64.config` | Complete production hardening fragment for x86_64: LSMs, lockdown, module signing, memory permissions, KASLR, heap/stack/CFI hardening, IOMMU, attack-surface reduction. | Yes |
| `hardened-arm64.config` | The same for ARM64, with PAC, BTI, MTE/KASAN_HW_TAGS, Shadow Call Stack, KPTI (`UNMAP_KERNEL_AT_EL0`), SMMU. | Yes |
| `lsm-apparmor.config` | Overrides the major LSM: AppArmor instead of SELinux. Merge after the arch fragment. | Yes |
| `compat-6.12.config` | Restores protections whose symbols were renamed after 6.12 (`CFI_CLANG`, `GCC_PLUGIN_STACKLEAK`). Merge last for 6.12.y. | Yes (6.12 only) |
| `debug-sanitizers.config` | KASAN (generic), UBSAN (report mode), KFENCE, lockdep, debug objects, KCOV, `WERROR`. | **No** `[LAB ONLY]` |
| `debug-kcsan.config` | KCSAN data-race detector (mutually exclusive with KASAN). | **No** `[LAB ONLY]` |
| `debug-kmsan.config` | KMSAN uninitialized-memory detector, Clang + x86_64 only (exclusive with KASAN/KCSAN and with auto-init). | **No** `[LAB ONLY]` `[ARCH: x86_64]` |

Every `CONFIG_*` line in these files is a real Kconfig symbol in at least one of the target kernels. A symbol that only exists in some targets (because it was introduced or renamed) is commented in place; see [section 4](#4-expected-warnings).

## 2. How merge_config.sh works

`scripts/kconfig/merge_config.sh` (in every kernel tree since 3.x) does the following:

1. It concatenates the base config and each fragment **in order**. A later fragment overrides an earlier one, and the script prints `Value of CONFIG_X is redefined by fragment ...` (silence it with `-Q`, or turn it into an error with `-s`).
2. Unless `-m` is given, it runs `make alldefconfig` (or `allnoconfig` with `-n`) with `KCONFIG_ALLCONFIG` pointing at the merged file. Kconfig then resolves every `depends on`, `select` and `default`.
3. It compares each requested value with the final `.config` and prints `Value requested for CONFIG_X not in final .config` for every value Kconfig refused. **Read these warnings.** They are the only sign that a dependency (compiler feature, architecture, `EXPERT`) was missing.

Useful options: `-m` (merge only, then run `make olddefconfig` yourself), `-O <dir>` (output directory, for `O=` builds), `-r` (list redundant entries), `-y` (built-in wins over module), `-s` (strict: fail on redefinition).

```mermaid
flowchart LR
  B[base .config<br/>defconfig or distro config] --> M[merge_config.sh]
  F1[hardened-ARCH.config] --> M
  F2[lsm-apparmor.config<br/>optional] --> M
  F3[compat-6.12.config<br/>6.12 only] --> M
  M -->|KCONFIG_ALLCONFIG| K[make alldefconfig / olddefconfig<br/>Kconfig resolves depends/select]
  K --> C[final .config]
  C --> W{requested == final?}
  W -- no --> Warn[warning: value not in final .config<br/>missing dependency or symbol]
  W -- yes --> OK[build]
```

## 3. Recipes

All commands run as an unprivileged user in a kernel source tree. Building a kernel never needs root; only installing it does.

### 3.1 x86_64, Clang (reference build)

```bash
cd linux-6.18.y                       # or a mainline tree
make LLVM=1 defconfig                 # or: cp /boot/config-$(uname -r) .config && make LLVM=1 olddefconfig
./scripts/kconfig/merge_config.sh -m .config \
    /path/to/configs/kernel/hardened-x86_64.config
make LLVM=1 olddefconfig
make LLVM=1 -j"$(nproc)"
```

### 3.2 ARM64 (cross-build from x86_64 with LLVM; no cross GCC needed)

```bash
make ARCH=arm64 LLVM=1 defconfig
ARCH=arm64 ./scripts/kconfig/merge_config.sh -m .config \
    /path/to/configs/kernel/hardened-arm64.config
make ARCH=arm64 LLVM=1 olddefconfig
make ARCH=arm64 LLVM=1 -j"$(nproc)" Image modules
```

With GCC, use `ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu-` instead of `LLVM=1`. The cross compiler package names are:

| Family | Command |
|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install gcc-aarch64-linux-gnu` |
| RHEL/Fedora/CentOS Stream/Rocky/Alma | `dnf install gcc-aarch64-linux-gnu` (Fedora; on RHEL clones the package is in EPEL `[VERIFY: EPEL availability per release]`) |
| SUSE/openSUSE | `zypper install cross-aarch64-gcc<version>` `[VERIFY: exact versioned package name]` |
| Arch/Manjaro | `pacman -S aarch64-linux-gnu-gcc` |
| Gentoo | `crossdev --target aarch64-unknown-linux-gnu` (package `sys-devel/crossdev`) |
| Alpine | not packaged as a glibc cross toolchain; use `LLVM=1` with `apk add clang lld llvm` |
| Void | `xbps-install cross-aarch64-linux-gnu` |
| NixOS | `pkgsCross.aarch64-multiplatform.stdenv.cc` |

The LLVM route needs only `clang`, `lld` and `llvm` (for `llvm-ar`, `llvm-objcopy`, ...), which every family packages under those names (`apt install clang lld llvm`, `dnf install clang lld llvm`, `zypper install clang lld llvm`, `pacman -S clang lld llvm`, `emerge sys-devel/clang sys-devel/lld` (newer Gentoo: `llvm-core/clang`, `llvm-core/lld`) `[VERIFY: Gentoo category move]`, `apk add clang lld llvm`, `xbps-install clang lld llvm`, Nix `pkgs.clang pkgs.lld pkgs.llvm`).

### 3.3 AppArmor instead of SELinux

```bash
./scripts/kconfig/merge_config.sh -m .config \
    configs/kernel/hardened-x86_64.config configs/kernel/lsm-apparmor.config
make LLVM=1 olddefconfig
```

### 3.4 6.12 LTS

```bash
./scripts/kconfig/merge_config.sh -m .config \
    configs/kernel/hardened-x86_64.config configs/kernel/compat-6.12.config
make LLVM=1 olddefconfig
```

### 3.5 Fuzzing / sanitizer kernel `[LAB ONLY]`

```bash
./scripts/kconfig/merge_config.sh -m .config \
    configs/kernel/hardened-x86_64.config configs/kernel/debug-sanitizers.config
make LLVM=1 olddefconfig
```

Build separate kernels for KCSAN (`debug-kcsan.config`) and KMSAN (`debug-kmsan.config`): Kconfig refuses to combine them with KASAN.

### 3.6 Starting from a distribution config

Distribution configs enable thousands of drivers as modules, and the fragment does not remove them. Start from the distribution config, merge the fragment, then review what the fragment changed:

```bash
cp /boot/config-"$(uname -r)" .config
./scripts/kconfig/merge_config.sh -m .config configs/kernel/hardened-x86_64.config
make olddefconfig
./scripts/diffconfig /boot/config-"$(uname -r)" .config | less
```

`scripts/diffconfig` is in-tree and prints `-SYM`, `+SYM` and `SYM old -> new` lines.

## 4. Expected warnings

Validated on 2026-12-10 (details in [`status/validation-A.md`](../../status/validation-A.md)). Each remaining "not in final .config" message has a known cause:

| Requested symbol | Kernel(s) where it is dropped | Reason | Action |
|---|---|---|---|
| `CONFIG_KMALLOC_PARTITION_CACHES` | ≤ 7.1 | Introduced in 7.2 (rename of `RANDOM_KMALLOC_CACHES`). | None; the old name is honored. |
| `CONFIG_RANDOM_KMALLOC_CACHES` | ≥ 7.2 | Transitional symbol; it is never written to `.config`. | None; the new name is honored. |
| `CONFIG_DEBUG_WX` | 7.4-rc6 | Replaced by `CONFIG_CHECK_WX` (mm/Kconfig), which defaults to `STRICT_KERNEL_RWX` and was `y` in all our test merges. `[VERIFY: still so in 7.4 final]` | None. |
| `CONFIG_KSTACK_ERASE` | all, with Clang ≤ 19 or GCC without plugin headers | `depends on GCC_PLUGINS \|\| CC_HAS_SANCOV_STACK_DEPTH_CALLBACK`. Clang 19 lacks `-fsanitize-coverage-stack-depth-callback-min`. | Use a newer Clang `[VERIFY: first Clang release with the flag]` or GCC with plugin headers (`gcc-<ver>-plugin-dev` on Debian/Ubuntu). |
| `CONFIG_CFI` | ≤ 6.17; any GCC without `-fsanitize=kcfi` | Introduced in 6.18 (was `CFI_CLANG`). | 6.12: merge `compat-6.12.config`. |
| `CONFIG_HARDENED_USERCOPY_DEFAULT_ON` | ≤ 6.14 | Introduced in 6.15; before that `hardened_usercopy=` defaulted to on whenever `HARDENED_USERCOPY=y`. | None. |
| `CONFIG_INIT_STACK_ALL_ZERO` | GCC < 12 | Needs `-ftrivial-auto-var-init=zero`. | Use GCC ≥ 12 or Clang. |
| `CONFIG_RANDSTRUCT_FULL` | GCC without plugins; Clang < 16 | `depends on CC_HAS_RANDSTRUCT \|\| GCC_PLUGINS`. | Use Clang ≥ 16 or GCC with plugins. |
| `CONFIG_GCC_PLUGINS`, `CONFIG_GCC_PLUGIN_STACKLEAK` | Clang builds | GCC-only. | Expected with `LLVM=1`. |
| `CONFIG_DEFAULT_SECURITY_SELINUX` | with `lsm-apparmor.config` | Overridden by design (choice). | None. |
| `CONFIG_ARM64_SW_TTBR0_PAN`, `CONFIG_KASAN_HW_TAGS` | with `debug-kcsan.config` | `ARM64_SW_TTBR0_PAN` depends on `!KCSAN`; KASAN is off for KCSAN. | Expected in a KCSAN lab kernel. |

## 5. Older kernels and vendor kernels

Upstream renamed or removed several hardening symbols. The table lists what changed after the 6.8 kernel used on the lab host (Ubuntu 22.04 HWE). Versions were determined by fetching the Kconfig files of each tag.

| Old symbol (≤ version) | New symbol (≥ version) | Notes |
|---|---|---|
| `CONFIG_PAGE_TABLE_ISOLATION` (≤ 6.8) | `CONFIG_MITIGATION_PAGE_TABLE_ISOLATION` (6.9) | x86 `MITIGATION_*` rename. arm64 keeps `UNMAP_KERNEL_AT_EL0`. |
| `CONFIG_SLS` (≤ 6.8) | `CONFIG_MITIGATION_SLS` (6.9) | x86. |
| `CONFIG_CFI_CLANG` (≤ 6.17) | `CONFIG_CFI` (6.18) | Old name is transitional from 6.18. |
| `CONFIG_GCC_PLUGIN_STACKLEAK` (≤ 6.16) | `CONFIG_KSTACK_ERASE` (6.17) | `GCC_PLUGIN_STACKLEAK` became a non-visible `def_bool KSTACK_ERASE`. |
| `CONFIG_STACKLEAK_METRICS`, `CONFIG_STACKLEAK_RUNTIME_DISABLE` | `CONFIG_KSTACK_ERASE_METRICS`, `CONFIG_KSTACK_ERASE_RUNTIME_DISABLE` (6.17) | |
| `CONFIG_RANDOM_KMALLOC_CACHES` (6.6–7.1) | `CONFIG_KMALLOC_PARTITION_CACHES` (7.2) | Transitional. |
| `CONFIG_DEBUG_WX` (≤ 7.3) | `CONFIG_CHECK_WX` (7.4-rc) | `[VERIFY: 7.4 final]` |
| `CONFIG_DEBUG_CREDENTIALS` (≤ 6.6) | removed in **6.7** | Not 6.8, as sometimes stated: present in v6.6 `lib/Kconfig.debug`, absent in v6.7. |
| `CONFIG_SLAB` | removed (6.8) | SLUB is the only allocator; `CONFIG_SLUB` is `def_bool y`. The `SLAB_FREELIST_*` options depend on `!SLUB_TINY`. |
| — | `CONFIG_SLAB_BUCKETS` (6.11) | |
| — | `CONFIG_PROC_MEM_NO_FORCE` (6.12) | **Backported** into Ubuntu 6.8.0-149: the Kconfig is present in that vendor tree. A version number does not prove the feature set. |
| — | `CONFIG_HARDENED_USERCOPY_DEFAULT_ON` (6.15) | |
| `CONFIG_GCC_PLUGIN_STRUCTLEAK*` | removed (present in 6.8, absent in 7.4-rc6) | Superseded by `INIT_STACK_ALL_ZERO`. |

For **Ubuntu 22.04/24.04 (6.8)**, use the 6.8 names: `CONFIG_PAGE_TABLE_ISOLATION`, `CONFIG_SLS`, `CONFIG_CFI_CLANG`, `CONFIG_GCC_PLUGIN_STACKLEAK`. Also note that Ubuntu carries the out-of-tree `CONFIG_LOCK_DOWN_IN_SECURE_BOOT` (present in Ubuntu's 6.8 Kconfig, absent from mainline) `[OUT-OF-TREE]`. It enables integrity lockdown automatically when UEFI Secure Boot is active. Fedora and RHEL carry a similar patch `[VERIFY: symbol name in Fedora/RHEL kernels]`.

The fragment also uses `"# CONFIG_X is not set"` lines for interfaces that are already gone in newer kernels (for example `CONFIG_USELIB` in `compat-6.12.config`). On a kernel where the symbol does not exist, such a line is ignored silently.

## 6. Verifying the result

Before building:

```bash
scripts/kernel/check-kconfig.sh --config .config               # text report
scripts/kernel/check-kconfig.sh --config .config --json | jq .  # machine-readable
```

On the running kernel (no root needed when `/boot/config-*` is readable or `/proc/config.gz` exists):

```bash
scripts/kernel/check-kconfig.sh            # auto-detects /proc/config.gz or /boot/config-$(uname -r)
cat /sys/kernel/security/lsm               # active LSM order (securityfs; usually world-readable)
cat /sys/kernel/security/lockdown          # e.g. "none [integrity] confidentiality"
grep . /sys/devices/system/cpu/vulnerabilities/*
```

## 7. Design decisions and trade-offs

- **Availability over silent corruption.** `PANIC_ON_OOPS=y` and `BUG_ON_DATA_CORRUPTION=y` turn detected corruption into a crash. This is correct for a server behind a load balancer, and wrong for a single-instance appliance without a watchdog. Remove both if you cannot accept reboots.
- **Lockdown integrity, not confidentiality.** Confidentiality mode blocks `LOCKDOWN_KPROBES`, `LOCKDOWN_BPF_READ_KERNEL`, `LOCKDOWN_PERF` and `LOCKDOWN_TRACEFS` (see `enum lockdown_reason` in `include/linux/security.h`). That breaks most eBPF observability and EDR agents. Use confidentiality on systems with no tracing needs.
- **Modules stay enabled but must be signed.** `CONFIG_MODULES` is not disabled (KSPP's strongest recommendation) because nearly every general-purpose deployment needs modules. Combine `MODULE_SIG_FORCE` with `kernel.modules_disabled=1` after boot where the hardware set is fixed.
- **No 32-bit compat.** `IA32_EMULATION` (x86) and `COMPAT` (arm64) are off. This breaks 32-bit binaries, Steam/Wine-style workloads and some legacy vendor agents.
- **`RANDSTRUCT_FULL`** breaks binary compatibility with any module not built from the same tree and seed. It suits self-built kernels and is unsuitable for distributions that ship third-party binary modules.
- **BPF LSM is enabled** (with its dependencies `KPROBES`, `FTRACE`, `KPROBE_EVENTS`, `PERF_EVENTS`) because systemd and container security tooling use it. Unprivileged BPF stays off (`BPF_UNPRIV_DEFAULT_OFF=y`).
- **debugfs is off.** This also removes blktrace (`BLK_DEV_IO_TRACE` selects `DEBUG_FS`). As a softer alternative, keep debugfs built in and boot with `debugfs=off`, or set `CONFIG_DEBUG_FS_ALLOW_NONE=y`.

## 8. Validation record

Commands, toolchains and complete warning lists are in [`status/validation-A.md`](../../status/validation-A.md). In summary: `defconfig` + `merge_config.sh -m` + `olddefconfig` were run for x86_64 and arm64 on v6.12 (with `compat-6.12.config`), v6.18 and v7.4-rc6 with Clang 19.1.7 / LLD (in a disposable container), and for x86_64 on v6.18 and v7.4-rc6 with the host's GCC 11.4. All dropped values are the ones listed in [section 4](#4-expected-warnings). No kernel was compiled or booted from these configurations on the lab host.
