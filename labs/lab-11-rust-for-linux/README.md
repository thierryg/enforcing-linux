# Lab 11 — Rust-for-Linux: the in-tree samples and an out-of-tree Rust module

> **Kernel baseline:** 6.18 LTS (primary for this lab), 6.12 LTS (differences noted); 7.0 notes marked · **Distributions:** Debian 13 (recommended), Fedora 43, Ubuntu 24.04 LTS (versioned toolchain packages) · **Tools:** rustc ≥ 1.78, bindgen ≥ 0.65.1, Clang/LLD/LLVM, rust-src, GNU make, flex, bison, pahole · **Architectures:** x86_64, ARM64 · **Maturity:** `[EXPERIMENTAL]` in 6.12 and 6.18 (the "experiment" was formally concluded in 7.0) · **Verified:** 2026-12-10 against git.kernel.org stable trees v6.12/v6.14/v6.17/v6.18 (samples/rust, rust/macros/module.rs, init/Kconfig, Documentation/process/changes.rst, Documentation/rust/quick-start.rst), commit 9fa7153c31a3, LWN 1050174, packages.debian.org, packages.ubuntu.com, packages.fedoraproject.org

**Lab card:** VM `debian13` (8 GiB RAM, 4+ vCPUs, 60 GiB disk, **no** Secure Boot) · 2–3 h (most of it is the kernel build) · advanced · SPEC §13.2, §24 (lab 11) · `[LAB ONLY]` `[EXPERIMENTAL]`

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

- Build a 6.18 LTS kernel with `CONFIG_RUST=y` using `LLVM=1`, after `make rustavailable` has checked the toolchain.
- Enable `CONFIG_SAMPLES_RUST`, then build and load the in-tree samples `rust_minimal` and `rust_misc_device`, and drive the misc device from C.
- Build and load an **out-of-tree** Rust module (`obj-m` plus a `.rs` file) that uses only APIs present in both 6.12 and 6.18.
- Explain what Rust removes from the C driver vulnerability list (lab 10) and what it does not, and explain the maturity status of Rust support per kernel version.

## 2. Prerequisites

- VM: `labs/common/vm/create-vm.sh --distro debian13 --name lab11 --memory 8192 --cpus 4 --disk 60`. Connect with `labs/common/vm/ssh-vm.sh lab11`. To copy the repository into the VM, see `labs/common/README.md`.
- **No Secure Boot.** The self-built kernel is not signed by a key that shim trusts. Lab 09 shows the MOK route if you want it.
- Install the toolchains: `sudo labs/common/install-toolchain.sh --group kernel-build`, `--group clang` and `--group rust`.
- **Why a custom kernel:** the stock Debian 13 kernel (6.12) is built **without** `CONFIG_RUST`. The trixie `debian/config/config` has no `CONFIG_RUST` line, so the default is off. Fedora's kernel-ark `os-build` configuration has `CONFIG_RUST=y`, but this lab does not depend on it `[VERIFY: CONFIG_RUST in the exact Fedora 43 kernel build]`. The repository's lab host (Ubuntu 22.04, 6.8, rustc 1.75) cannot build any of this: rustc 1.75 is below the 1.78 minimum.
- Kernel build basics: see [lab 01](../lab-01-hardened-kernel-build/README.md).

## 3. Required packages

| Family | Command |
|---|---|
| Debian 13 | `apt install build-essential flex bison bc libelf-dev libssl-dev dwarves cpio kmod rsync curl xz-utils gpg clang lld llvm libclang-dev rustc rust-src bindgen rustfmt rust-clippy` |
| Ubuntu 24.04 | `apt install build-essential flex bison bc libelf-dev libssl-dev dwarves cpio kmod rsync curl xz-utils gpg clang lld llvm libclang-dev rustc-1.80 rust-1.80-src bindgen-0.65 rustfmt-1.80 rust-1.80-clippy`. The plain `rustc` package is 1.75, which is too old. Pass `RUSTC=rustc-1.80 BINDGEN=bindgen-0.65 RUST_LIB_SRC=/usr/src/rustc-$(rustc-1.80 --version \| cut -d' ' -f2)/library`. |
| Fedora 43 | `dnf install gcc make flex bison bc elfutils-libelf-devel openssl-devel dwarves cpio kmod rsync curl xz gnupg2 clang lld llvm clang-devel rust rust-src bindgen-cli rustfmt clippy` |
| Rocky 9 / 10 | `rust`, `rust-src`, `clang`, `lld` and `llvm` are in AppStream. `bindgen-cli` is not packaged `[VERIFY]`: use `cargo install --locked bindgen-cli`. |
| openSUSE Tumbleweed | `zypper install rust rust-src rust-bindgen clang lld llvm` `[VERIFY: package names]` |
| Arch | `pacman -S base-devel bc cpio pahole rust rust-src rust-bindgen clang lld llvm` `[VERIFY: rust-src is part of the rust package on Arch]` |
| Any (upstream toolchain) | `rustup toolchain install <ver>; rustup component add rust-src; cargo install --locked bindgen-cli` |

Versions verified on 2026-12-10:

| Distribution | rustc | bindgen | clang/LLVM |
|---|---|---|---|
| Debian 13 | 1.85.1 | 0.71.1 | 19 |
| Ubuntu 24.04 | 1.75.0 (`rustc`), 1.80.1 (`rustc-1.80`) | 0.66.1 (`bindgen`), 0.65.1 (`bindgen-0.65`) | 18 |
| Fedora 43 | 1.100.0 | 0.72.1 | 21 |

The minimums in `Documentation/process/changes.rst` are **rustc 1.78.0** and **bindgen 0.65.1**, identical in v6.12 and v6.18.

## 4. Architecture

```mermaid
flowchart TB
  subgraph TC[Toolchain in the VM]
    RC[rustc + rust-src<br/>core/alloc rebuilt for the kernel]
    BG[bindgen + libclang<br/>C headers → Rust FFI]
    LLVM[clang / ld.lld<br/>LLVM=1]
  end
  subgraph TREE[linux-6.18 tree, CONFIG_RUST=y]
    KCRATE[rust/kernel crate<br/>safe abstractions]
    BIND[rust/bindings<br/>generated, unsafe]
    MAC[rust/macros<br/>module!, pin_init, …]
    S1[samples/rust/rust_minimal.rs]
    S2[samples/rust/rust_misc_device.rs]
  end
  OOT[src/rust_lab11.rs<br/>obj-m := rust_lab11.o]
  RC & BG & LLVM --> TREE
  BIND --> KCRATE --> S1 & S2
  MAC --> S1 & S2
  KCRATE -->|.rmeta of the SAME rustc| OOT
  S1 & S2 & OOT --> KO[.ko modules]
  KO -->|insmod / modprobe| K[running 6.18 kernel]
  S2 --> DEV[/dev/rust-misc-device/]
  T[src/test_rust_misc.c] -->|ioctl HELLO / GET / SET| DEV
```

A Rust module talks to the kernel only through the `kernel` crate. That crate wraps the `bindings` crate, which bindgen generates from the C headers. Drivers are expected to stay in safe Rust. The `unsafe` blocks are concentrated in the abstractions, each with a `// SAFETY:` justification, and that is where review effort goes.

## 5. Source code

### 5.1 In-tree samples: what exists in which version

| File in `samples/rust/` | v6.12 | v6.18 | Kconfig symbol |
|---|---|---|---|
| `rust_minimal.rs` | yes | yes | `SAMPLE_RUST_MINIMAL` |
| `rust_print.rs` (6.12) / `rust_print_main.rs` + `rust_print_events.c` (6.18) | yes | yes | `SAMPLE_RUST_PRINT` |
| `rust_misc_device.rs` | no (added in **v6.14**) | yes | `SAMPLE_RUST_MISC_DEVICE` |
| `rust_dma.rs`, `rust_driver_pci.rs`, `rust_driver_platform.rs`, `rust_driver_faux.rs`, `rust_driver_auxiliary.rs`, `rust_driver_usb.rs`, `rust_configfs.rs`, `rust_debugfs.rs`, `rust_debugfs_scoped.rs` | no | yes | `SAMPLE_RUST_DMA`, `…_DRIVER_PCI`, `…_DRIVER_PLATFORM`, `…_DRIVER_FAUX`, `…_DRIVER_AUXILIARY`, `…_DRIVER_USB`, `…_CONFIGFS`, `…_DEBUGFS`, `…_DEBUGFS_SCOPED` |

On **v6.12** you can only do the `rust_minimal` part of this lab. `run.sh samples` detects that and skips the misc device.

`rust_minimal.rs` differs between the two LTS kernels in exactly three lines:

| | v6.12 | v6.18 |
|---|---|---|
| `module!` author key | `author: "Rust for Linux Contributors"` | `authors: ["Rust for Linux Contributors"]` |
| field type | `numbers: Vec<i32>` | `numbers: KVec<i32>` |
| constructor | `Vec::new()` then `push(72, GFP_KERNEL)?` | `KVec::new()` then `push(72, GFP_KERNEL)?` |

`rust_misc_device.rs` (v6.18) registers `/dev/rust-misc-device` through `MiscDeviceRegistration::register` inside a `PinInit` initializer. It implements `read_iter`/`write_iter` and three ioctls: `RUST_MISC_DEV_HELLO` `_IO('|', 0x80)`, `RUST_MISC_DEV_GET_VALUE` `_IOR('|', 0x81, int)` and `RUST_MISC_DEV_SET_VALUE` `_IOW('|', 0x82, int)`. [`src/test_rust_misc.c`](src/test_rust_misc.c) follows the C test program in the sample's header comment: HELLO, GET, increment, SET, GET again and compare, then an unknown ioctl that must fail.

### 5.2 The out-of-tree module

[`src/rust_lab11.rs`](src/rust_lab11.rs):

```rust
use kernel::prelude::*;

module! {
    type: RustLab11,
    name: "rust_lab11",
    authors: ["Linux Kernel Security and System Hardening, lab 11"],
    description: "Out-of-tree Rust module (lab 11)",
    license: "GPL",
}

struct RustLab11 { loads: u32 }

impl kernel::Module for RustLab11 {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        pr_info!("rust_lab11: init (out-of-tree Rust module)\n");
        let loads = 0u32.checked_add(1).ok_or(EINVAL)?;
        Ok(RustLab11 { loads })
    }
}

impl Drop for RustLab11 {
    fn drop(&mut self) { pr_info!("rust_lab11: exit (loads={})\n", self.loads); }
}
```

API audit:

- `kernel::prelude` re-exports `pr_info!`, `module!`, `Result`, `ThisModule` and the error constants such as `EINVAL`.
- The init signature `fn init(_module: &'static ThisModule) -> Result<Self>` is identical in v6.12 and v6.18 (both versions of `rust_minimal.rs` use it).
- `module!` accepts the keys `type`, `name`, `authors`, `description`, `license`, `alias` and `firmware` in v6.18 (`rust/macros/module.rs`). An unknown key makes the macro panic with "Unknown key".
- `author:` was still accepted in v6.16 and was dropped in **v6.17**, which is why `run.sh oot` rewrites the key on older kernels. The module deliberately avoids allocation APIs, because `Vec` became `KVec` with the kernel allocator API in v6.13.

[`src/Makefile`](src/Makefile) uses the standard Kbuild pattern. `obj-m := rust_lab11.o` and the absence of a `.c` file make Kbuild compile `rust_lab11.rs`. There is also a `rust-analyzer` target: the v6.18 top-level Makefile handles `KBUILD_EXTMOD` in its `rust-analyzer` rule. `Documentation/rust/quick-start.rst` (v6.18) documents only the in-tree flow; the out-of-tree build relies on the generic external-module mechanism (`Documentation/kbuild/modules.rst`) together with the `CONFIG_RUST` help text, which says CONFIG_RUST "is also required to be able to load external kernel modules written in Rust".

## 6. Configuration

`init/Kconfig`, `config RUST` dependencies:

| Dependency | v6.12 | v6.18 |
|---|---|---|
| `HAVE_RUST`, `RUST_IS_AVAILABLE` | yes | yes |
| `MODVERSIONS` | `!MODVERSIONS` | `!MODVERSIONS \|\| GENDWARFKSYMS` (and `select EXTENDED_MODVERSIONS if MODVERSIONS`) |
| `RANDSTRUCT` / `GCC_PLUGIN_RANDSTRUCT` | must be off | must be off |
| `DEBUG_INFO_BTF` | `!DEBUG_INFO_BTF \|\| PAHOLE_HAS_LANG_EXCLUDE` | `!DEBUG_INFO_BTF \|\| (PAHOLE_HAS_LANG_EXCLUDE && !LTO)` |
| CFI | `!CFI_CLANG \|\| HAVE_CFI_ICALL_NORMALIZE_INTEGERS_RUSTC` | same, with `CFI_CLANG` renamed `CFI` |
| others | `!CALL_PADDING \|\| RUSTC_VERSION >= 108100`, `!KASAN_SW_TAGS`, `!(MITIGATION_RETHUNK && KASAN) \|\| RUSTC_VERSION >= 108300` | same |
| `depends on EXPERT` | no | no |

What `run.sh build` does to the configuration:

1. Starts from `/boot/config-$(uname -r)`, runs `olddefconfig`, then `localmodconfig`, keeping only the modules the VM currently uses. This makes the build roughly 5× shorter.
2. Clears `SYSTEM_TRUSTED_KEYS` and `SYSTEM_REVOCATION_KEYS`. The Debian config points at `debian/certs/…`, which a vanilla tree does not have.
3. Enables `RUST`, `SAMPLES` and `SAMPLES_RUST`, and sets `SAMPLE_RUST_MINIMAL=m` (plus `SAMPLE_RUST_MISC_DEVICE=m` on 6.14+).
4. On kernels older than 6.15, disables `MODVERSIONS`.
5. Runs `olddefconfig` again and checks that `CONFIG_RUST=y` survived. Kconfig silently drops a symbol whose dependencies are not met.

Ubuntu 24.04 needs the versioned toolchain variables. `run.sh` passes `RUSTC`, `BINDGEN` and `RUST_LIB_SRC` through to every `make` call:

```bash
export RUSTC=rustc-1.80 BINDGEN=bindgen-0.65
export RUST_LIB_SRC=/usr/src/rustc-$(rustc-1.80 --version | cut -d' ' -f2)/library
```

## 7. Execution commands

### 7.1 Fetch the sources (as a normal user)

```bash
cd labs/lab-11-rust-for-linux
KVER=6.18 ./run.sh fetch      # → ~/lks-lab11/linux-6.18
```

Signature check: kernel.org signs the **uncompressed** tarball. Import the developer keys as described at https://www.kernel.org/signature.html, for example `gpg --locate-keys torvalds@kernel.org gregkh@kernel.org`, before `fetch`, or re-run the check by hand:

```bash
xz -cd ~/lks-lab11/linux-6.18.tar.xz | gpg --verify ~/lks-lab11/linux-6.18.tar.sign -
```

To pin a stable point release instead, use `KVER=6.18.N` (cdn.kernel.org path `v6.x/linux-6.18.N.tar.xz`).

### 7.2 Check the toolchain, configure and build (as a normal user)

```bash
make -C ~/lks-lab11/linux-6.18 LLVM=1 rustavailable    # "Rust is available!"
KVER=6.18 ./run.sh build
```

### 7.3 Install and reboot (root)

```bash
sudo KVER=6.18 WORK=$HOME/lks-lab11 ./run.sh install
sudo reboot            # choose "Linux 6.18.0" in GRUB
uname -r               # 6.18.0
```

### 7.4 In-tree samples and the out-of-tree module (root)

```bash
sudo ./run.sh samples
sudo ./run.sh oot
sudo ./verify.sh
```

Manual equivalents:

```bash
sudo modprobe rust_minimal && sudo dmesg | tail -n 3 && sudo modprobe -r rust_minimal
sudo modprobe rust_misc_device && ls -l /dev/rust-misc-device && sudo src/test_rust_misc
make -C src KDIR=/lib/modules/$(uname -r)/build LLVM=1
modinfo src/rust_lab11.ko
sudo insmod src/rust_lab11.ko && sudo rmmod rust_lab11 && sudo dmesg | grep rust_lab11
```

## 8. Expected output

Expected output in the VM. This was **not** recorded: the lab host cannot build a Rust kernel. The `rust_minimal` lines follow the sample's `pr_info!` calls.

```text
$ make LLVM=1 rustavailable
Rust is available!
$ sudo modprobe rust_minimal; sudo modprobe -r rust_minimal; sudo dmesg | tail -n 4
rust_minimal: Rust minimal sample (init)
rust_minimal: Am I built-in? false
rust_minimal: My numbers are [72, 108, 200]
rust_minimal: Rust minimal sample (exit)
$ sudo src/test_rust_misc
initial value: 0
value after SET: 1 (match)
unknown ioctl rejected: Inappropriate ioctl for device
Success
$ modinfo src/rust_lab11.ko | grep -E 'name|description|license|vermagic'
description:    Out-of-tree Rust module (lab 11)
license:        GPL
name:           rust_lab11
vermagic:       6.18.0 SMP preempt mod_unload ...
$ sudo dmesg | grep rust_lab11
rust_lab11: rust_lab11: init (out-of-tree Rust module)
rust_lab11: rust_lab11: exit (loads=1)
```

The doubled prefix is expected. `pr_info!` already prepends the module name (it uses `KBUILD_MODNAME`, like C's `pr_fmt`), so a real driver would drop the manual prefix. Doing that is exercise 1. The `rust_misc_device` sample also logs its own `pr_info!` lines for open, ioctl and release `[VERIFY: exact rust_misc_device log strings in v6.18]`.

## 9. Verification

`./verify.sh` (read-only) checks:

- the running kernel has `CONFIG_RUST=y` and `CONFIG_SAMPLE_RUST_MINIMAL=m`;
- `rust_minimal` is installed;
- `src/rust_lab11.ko` exists and carries the expected description;
- no lab module is left loaded.

Further checks:

```bash
grep -E '^CONFIG_RUST=|^CONFIG_RUSTC_VERSION=|^CONFIG_BINDGEN_VERSION_TEXT=' /boot/config-$(uname -r)
cat /proc/sys/kernel/tainted        # 4096 (O) after loading the out-of-tree module
ls /sys/module/rust_lab11 2>/dev/null || echo "not loaded"
```

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `make rustavailable`: `Rust compiler 'rustc' is too old` | rustc is older than 1.78 (Ubuntu's plain `rustc` is 1.75). | Ubuntu: `RUSTC=rustc-1.80`. Elsewhere: `rustup`. |
| `Source code for the 'core' standard library could not be found` | rust-src is missing. | `apt install rust-src` / `dnf install rust-src`, or set `RUST_LIB_SRC=`. |
| `libclang (used by the Rust bindings generator 'bindgen') could not be found` | libclang is missing. | `libclang-dev` / `clang-devel`. |
| `CONFIG_RUST` disappears after `olddefconfig` | A dependency is unmet (MODVERSIONS on 6.12, RANDSTRUCT, BTF with LTO on 6.18, `RUST_IS_AVAILABLE` false). | `make LLVM=1 menuconfig`, then search for `RUST` (`/RUST`) and read "Depends on". |
| `error[E0514]: found crate 'kernel' compiled by an incompatible version of rustc` when building the out-of-tree module | The module was built with a different rustc than the kernel. | Use the same `RUSTC` for both. Rust has no stable ABI. |
| `error: Unknown key "author"` / `"authors"` | Wrong `module!` key for this kernel version. | `run.sh oot` rewrites it. By hand: `authors: [..]` for ≥ 6.17, `author:` for ≤ 6.16. |
| `modprobe: FATAL: Module rust_misc_device not found` | Kernel older than 6.14, or `SAMPLE_RUST_MISC_DEVICE` not set. | Use 6.18, or skip that part. |
| `make install` does nothing useful on Fedora | Not expected: `installkernel` calls `kernel-install`. | Check `/boot/loader/entries/` (BLS) instead of `grub.cfg`. |
| Boot hangs on the new kernel | `localmodconfig` dropped a driver needed at boot (for example a virtio storage module not loaded when you ran it). | Boot the distribution kernel from GRUB. Then run `localmodconfig` with all needed modules loaded, or build from the full distribution config. |

## 11. Cleanup

```bash
sudo ./cleanup.sh --dry-run
sudo ./cleanup.sh                          # rmmod, make clean, restore rust_lab11.rs
# after booting back into the distribution kernel:
sudo KVER=6.18 ./cleanup.sh --remove-kernel
rm -rf ~/lks-lab11                         # source tree and tarballs (~6 GiB)
labs/common/vm/destroy-vm.sh lab11         # on the host
```

## 12. Security analysis

**What Rust removes, compared with the C driver of lab 10.** In safe Rust the compiler rules out these bug classes:

- use-after-free and double free, through ownership and `Drop`;
- data races on shared state, because `Send`/`Sync` must be proven and locks such as `kernel::sync::Mutex<T>` *own* the data they protect, so unlocked access does not compile;
- out-of-bounds indexing, which becomes a checked panic instead of silent corruption;
- use of uninitialized memory;
- forgotten cleanup on error paths, which RAII handles.

The `PinInit` machinery in `rust_misc_device` makes self-referential kernel objects (mutexes, list heads) impossible to move after initialization, a frequent source of subtle C bugs.

**What Rust does not remove.**

- Logic errors: a missing capability check, a wrong permission on a device node, TOCTOU between two user copies. Rust's `UserSlice` abstraction pushes you toward reading user memory once, but cannot stop you from reading it twice.
- Bugs inside `unsafe` blocks and in the C code that the bindings call.
- Integer overflow in release builds, unless `CONFIG_RUST_OVERFLOW_CHECKS=y` (on by default) or you use explicit `checked_*` as the lab module does.
- Panics. A Rust panic in kernel context becomes a kernel BUG/oops, which is a denial of service rather than memory corruption.
- Side channels, DMA from malicious devices, and supply-chain compromise of the toolchain, since rustc and bindgen become part of the trusted computing base.

**Maturity and status.**

- **6.12 / 6.18:** Rust support is upstream but documented as an *experiment*. `Documentation/rust/index.rst` in those trees still carries "The Rust experiment" section, so treat it as `[EXPERIMENTAL]`. Abstractions change between releases, as the `author` → `authors` and `Vec` → `KVec` changes in this very lab show, and out-of-tree Rust modules carry no API stability promise. That is no different from C, but the churn is higher.
- **7.0 and later:** after the 2025 Maintainers Summit (LWN, "The state of the kernel Rust experiment"), Miguel Ojeda's commit "rust: conclude the Rust experiment" (9fa7153c31a3, dated 2025-12-13) removed the experiment wording. It was merged for **v7.0** through the `rust-6.20-7.0` pull. That ends the experiment label; it does not make every abstraction complete. Check `rust/kernel/` in your exact tree before you rely on an interface `[VERIFY: mainline 7.x]`.

**Operational security.** A `CONFIG_RUST=y` kernel built this way is unsigned, so it is incompatible with Secure Boot unless you sign it (lab 09) or use the distribution's Rust-enabled kernel. Rust modules go through the same module signing path as C modules.

## 13. Further exercises

1. Remove the duplicated `rust_lab11:` prefix and confirm in `dmesg` that `pr_info!` adds the module name itself.
2. Add a `kernel::sync::Mutex<u64>` counter, declared with `new_mutex!` and pinned via `#[pin_data]` and `try_pin_init!`. Try to access the inner value without `lock()` and read the compiler error.
3. Port lab 10's driver to Rust on 6.18 using `kernel::miscdevice::{MiscDevice, MiscDeviceRegistration}`, following `rust_misc_device.rs`. Add a capability check with the abstractions that actually exist in your tree. Before you write code, `grep -rn "fn capable\|CAP_SYS_ADMIN" rust/kernel/`, and do not assume an API exists.
4. Build the same out-of-tree module against 6.12 (`KVER=6.12`) and list every source change you had to make.
5. Run `make LLVM=1 CLIPPY=1` on the samples and fix every warning in your own module.
6. Compare the generated assembly of a bounds-checked slice access with the C equivalent (`make LLVM=1 samples/rust/rust_minimal.s`) `[VERIFY: .s target for Rust objects]`.

See also: [../../examples/rust/kernel/](../../examples/rust/kernel/), [../../docs/15-drivers-rust/README.md](../../docs/15-drivers-rust/README.md), [lab 10](../lab-10-secure-c-driver/README.md).

## Verification log

- Sample lists and Kconfig symbols were checked at `samples/rust/` for v6.12 and v6.18. `rust_misc_device.rs` returns 404 at v6.13 and is present at v6.14. The `rust_minimal.rs` text was compared between v6.12 and v6.18. The `module!` keys were checked in `rust/macros/module.rs`: `author` is present at v6.16 and absent at v6.17. The `config RUST` dependencies come from `init/Kconfig` at v6.12 and v6.18. The minimum versions come from `Documentation/process/changes.rst`: rustc 1.78.0 and bindgen 0.65.1 in both trees. Sources: git.kernel.org stable tree, plain views.
- The end of the experiment is commit 9fa7153c31a3 (2025-12-13), merged for v7.0. `Documentation/rust/index.rst` still says "experiment" at v6.19 and no longer does at v7.0.
- Packages were checked on packages.debian.org (trixie), packages.ubuntu.com (noble) and packages.fedoraproject.org (f43). Debian 13 has no `CONFIG_RUST` (salsa kernel-team `debian/6.12/trixie` config).
- `src/test_rust_misc.c` compiled on the lab host with the strict flags from CONTRIBUTING (and the binary was then deleted). `run.sh --dry-run` was run for every step, and `cleanup.sh --dry-run` on the host. A real `run.sh fetch` was refused by the VM guard. shellcheck reports no findings.
- **Not tested:** the kernel build, loading the samples and the out-of-tree module. All of these need a `CONFIG_RUST=y` kernel and rustc ≥ 1.78, and the lab host has 6.8 with rustc 1.75. `rust_lab11.rs` was **not compiled** and was reviewed only against the v6.18 and v6.12 sources.
- Open items: `[VERIFY: CONFIG_RUST in the exact Fedora 43 kernel build]`, `[VERIFY]` Rocky/openSUSE/Arch package names, `[VERIFY: exact rust_misc_device log strings in v6.18]`, `[VERIFY: .s target for Rust objects]`.

## References

- Kernel documentation, *Rust* (index) and *Quick Start*: https://docs.kernel.org/rust/index.html , https://docs.kernel.org/rust/quick-start.html
- Kernel documentation, *Minimal requirements to compile the Kernel*: https://docs.kernel.org/process/changes.html
- Kernel documentation, *Building External Modules*: https://docs.kernel.org/kbuild/modules.html
- `samples/rust/` at v6.18: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/samples/rust?h=v6.18
- `samples/rust/` at v6.12: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/samples/rust?h=v6.12
- `rust/macros/module.rs` at v6.18: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain/rust/macros/module.rs?h=v6.18
- Commit "rust: conclude the Rust experiment": https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=9fa7153c31a3e5fe578b83d23bc9f185fde115da
- LWN, *The state of the kernel Rust experiment* (2025): https://lwn.net/Articles/1050174/
- Rust for Linux project: https://rust-for-linux.com/
- kernel.org, *Linux kernel releases PGP signatures*: https://www.kernel.org/signature.html
