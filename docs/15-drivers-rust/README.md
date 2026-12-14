# 15 — Rust-for-Linux Drivers

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (examples pinned to **v6.18**; notes for 7.x marked) ·
> **Distributions:** any distribution kernel built with `CONFIG_RUST=y`; lab host Ubuntu 22.04.5
> HWE (6.8.0-149-generic) has `CONFIG_RUST` **not set** ·
> **Tools:** rustc ≥ 1.78.0, bindgen ≥ 0.65.1 (v6.10–v6.18 minimums), LLVM/Clang (`LLVM=1`),
> `rust-src` · **Architectures:** x86_64, ARM64 (also arm v7, loongarch, riscv64, um) ·
> **Maturity:** infrastructure mainline since 6.1; "experiment" declared concluded Dec 2025;
> individual drivers range from experimental (`rnull`) to production-targeted (Rust Binder) ·
> **Verified:** 2026-12-10 against the kernel tree at tags v6.1–v6.18 (github.com/torvalds/linux),
> `Documentation/rust/`, the CVE record for CVE-2025-68260, LWN.net and LKML archives

SPEC mapping: §13.2 (Rust drivers). Companion chapter: [14 — Kernel Driver Security in C](../14-drivers-c/README.md).
Code: [`examples/rust/kernel/`](../../examples/rust/kernel/README.md).

## Contents

- [Overview](#overview)
- Sections
  - [15.1 History, toolchain policy and `CONFIG_RUST`](15.1-history-and-toolchain.md)
  - [15.2 The `kernel` crate: abstractions by version](15.2-kernel-crate-abstractions.md)
  - [15.3 Reference drivers (in-tree and out-of-tree)](15.3-reference-drivers.md)
  - [15.4 C vs Rust drivers: a kernel security comparison](15.4-c-vs-rust-security.md)
  - [15.5 Building and testing Rust kernel modules](15.5-building-rust-modules.md)
- [Mechanism card: Rust-for-Linux](#mechanism-card-rust-for-linux)
- [Architecture of a Rust driver](#architecture-of-a-rust-driver)
- [Examples](#examples)
- [Security analysis](#security-analysis)
- [Distribution notes](#distribution-notes)
- [Verification log](#verification-log)
- [References](#references)

## Overview

Rust-for-Linux lets drivers be written in Rust on top of a `kernel` crate that wraps C kernel APIs
in safe abstractions. Merged in **6.1** with almost nothing usable for drivers, it grew in steps:
locks and `Arc` (6.3–6.4), `UserSlice` and `Device` (6.11), own allocator types `KBox`/`KVec` and
`miscdevice` (6.13), PCI/platform driver core (6.14), DMA (6.15), auxiliary/DRM (6.16), USB/IRQ and
`read_iter`/`write_iter` for misc devices (6.18). See the full matrix in
[15.2](15.2-kernel-crate-abstractions.md#availability-matrix).

Two practical conclusions for this encyclopedia's baselines:

- **6.12 LTS** is too early for Rust character or PCI drivers (no `miscdevice`, no `KVec`, no
  `pci`/`platform` abstractions).
- **6.18 LTS** is the first LTS with a reasonably complete driver surface; all examples are pinned
  to it.

Security in one paragraph: safe Rust eliminates most memory-safety bug classes that dominate C
driver CVEs, but risk remains in `unsafe` code (CVE-2025-68260 in Rust Binder), in abstractions that
mis-model C lifetimes (the v6.18 `miscdevice` vtable leaves `fops.owner` NULL), in panics (DoS), and
in everything that is logic, authorization, hardware or resource exhaustion. Details in
[15.4](15.4-c-vs-rust-security.md).

## Mechanism card: Rust-for-Linux

| Row | Content |
|---|---|
| **Security objective** | Eliminate memory-safety and data-race bugs in driver code by writing it in safe Rust, confining `unsafe` code to reviewed abstractions in `rust/kernel/`. |
| **Threat model** | Unprivileged or partially privileged user space reaching a driver through `open`/`read`/`write`/`ioctl`/`mmap`; malformed device input; concurrent callers. Driver authors are assumed fallible but not malicious. |
| **Attacks mitigated** | Buffer overflows, out-of-bounds reads, use-after-free and double free of Rust-owned objects, uninitialized memory disclosure, data races in safe code, refcount imbalance (`Arc`/`ARef`), format-string bugs, unchecked errors/NULL, double fetch on user memory (discouraged by `UserSliceReader`). |
| **Attacks NOT mitigated** | Bugs in `unsafe` blocks and abstractions (CVE-2025-68260; missing `fops.owner` in v6.18 `miscdevice`); logic and authorization flaws; higher-level races and TOCTOU; deadlocks; panics as DoS; unbounded resource use; kernel pointer leaks; DMA attacks; speculative-execution gadgets; compromised toolchain. |
| **Kernel implementation** | `rust/kernel/` (abstractions), `rust/bindings/` (bindgen FFI), `rust/helpers/` (C shims), `rust/macros/` (`module!`, `#[vtable]`), `rust/pin-init/`; Kbuild rules compile `.rs` objects; `init/Kconfig: config RUST`. |
| **User-space integration** | None specific: Rust drivers expose the same UAPI (device nodes, ioctls, sysfs/debugfs) as C. Modules are normal `.ko` files handled by kmod, udev and module signing. |
| **Configuration** | `CONFIG_RUST=y` (requires `RUST_IS_AVAILABLE`, `!RANDSTRUCT`, `!MODVERSIONS \|\| GENDWARFKSYMS`, …); `CONFIG_RUST_OVERFLOW_CHECKS`, `CONFIG_RUST_DEBUG_ASSERTIONS`; per-driver symbols (`ANDROID_BINDER_IPC_RUST`, `NOVA_CORE`, `DRM_TYR`, …). |
| **Deployment** | Build the kernel with `make LLVM=1` and a supported `rustc`/`bindgen`; out-of-tree Rust modules must be built against that exact tree and compiler. Distribution kernels: check `/boot/config-*`. |
| **Performance impact** | Comparable to C in published reference drivers (rnull, NVMe) `[UNVERIFIED: no benchmark run here]`; bounds checks and overflow checks (if enabled) add small costs; build time increases. |
| **Operational complexity** | Additional toolchain (rustc, bindgen, libclang, rust-src) pinned to a minimum version; no stable Rust ABI, so modules are compiler-specific; API churn between kernel versions (e.g. `UserPtr` in 6.17). |
| **Compatibility constraints** | Incompatible with `CONFIG_RANDSTRUCT` and `KASAN_SW_TAGS` in v6.18; kCFI needs integer normalization; architectures limited to those in `Documentation/rust/arch-support.rst`; many subsystems lack abstractions. |
| **Auditability** | `unsafe` blocks are greppable and must carry `// SAFETY:` comments; `make LLVM=1 CLIPPY=1`, `rustfmtcheck`, KUnit/doctests; standard kernel tooling (lockdep, KASAN, kmemleak) applies. |
| **Failure modes** | Rust `panic!` → oops (reboot if `panic_on_oops=1`); toolchain mismatch → build failure or module rejection; unsound abstraction → memory corruption invisible to driver authors; silent `CONFIG_RUST` drop when a dependency is unmet. |

## Architecture of a Rust driver

```mermaid
flowchart TB
  U[User space: open/read/write/ioctl] --> VFS[VFS: struct file_operations]
  VFS --> VT["Abstraction vtable (unsafe extern C fns)<br/>rust/kernel/miscdevice.rs: MiscdeviceVTable"]
  VT -->|"borrow private_data as T::Ptr<br/>wrap file as &File"| DRV["Driver (safe Rust)<br/>impl MiscDevice for MyDev"]
  DRV --> K["kernel crate: Mutex, KVec, UserSlice, Credential, dev_info!"]
  K -->|"unsafe FFI with // SAFETY:"| B[rust/bindings + rust/helpers]
  B --> C[C kernel: misc_register, mutex_lock, _copy_from_user, kmalloc]
```

The trust boundary that matters for review is the edge between the `kernel` crate and the C side: the
driver's safety depends on every `unsafe` block above C being correct.

## Examples

All pinned to v6.18; none compiled on the lab host (no `CONFIG_RUST`); user-space C tests compiled.

| Directory | Demonstrates |
|---|---|
| [`01-minimal`](../../examples/rust/kernel/01-minimal/README.md) | `module!`, `Module`, `KVec` with GFP flags, `Drop` as exit, checked arithmetic |
| [`02-misc-device`](../../examples/rust/kernel/02-misc-device/README.md) | `MiscDevice` with `read_iter`/`write_iter`/`ioctl`, bounded write size, open-time credentials, `_IOC_SIZE`-bounded copies |
| [`03-mutex-state`](../../examples/rust/kernel/03-mutex-state/README.md) | `InPlaceModule`, `Mutex`, `SpinLock`, `Arc`, guards, `try_lock`, `pin_chain` |
| [`04-safe-usercopy`](../../examples/rust/kernel/04-safe-usercopy/README.md) | `UserSliceReader::{read, read_all, strcpy_into_buf}`, `UserSliceWriter`, fixed-width ioctl ABI, zero `unsafe` |

## Security analysis

**Protects:** memory safety of driver logic written in safe Rust; correct pairing of
acquire/release (locks, allocations, refcounts, registrations) through RAII; user-copy length
bounds; typed per-file state.

**Does not protect:** see the "Attacks NOT mitigated" row above and [15.4](15.4-c-vs-rust-security.md).
In particular, a security architect must not treat "written in Rust" as a substitute for the
chapter 14 audit checklist (§13.3): authorization, ioctl ABI design, resource limits, DMA/IOMMU and
lifetime at module unload all still need review — the latter demonstrably so in v6.18.

**Hardening trade-off:** enabling `CONFIG_RUST` forbids `CONFIG_RANDSTRUCT` in v6.18. For a kernel
that ships no Rust driver, leaving `CONFIG_RUST` off keeps RANDSTRUCT available and shrinks the
toolchain TCB.

## Distribution notes

- Lab host: Ubuntu 22.04.5 HWE, kernel 6.8.0-149-generic, `CONFIG_RUST` not set (read from
  `/lib/modules/6.8.0-149-generic/build/.config`), `rustc` 1.75, no `rustfmt`, no `bindgen`.
- Kernel config of other distributions: `[UNVERIFIED]` — check with
  `grep CONFIG_RUST= /boot/config-$(uname -r)`. Android GKI kernels are the most likely
  production users of Rust Binder `[UNVERIFIED]`.
- Toolchain packages per distribution: [15.5](15.5-building-rust-modules.md#toolchain-installation-per-distribution).

## Verification log

| Claim | Source | Result |
|---|---|---|
| First appearance of each `rust/kernel/*` file and driver | `git cat-file -e <tag>:<path>` on a blobless clone, tags v6.1–v6.18 | Verified (matrix in 15.1/15.2) |
| First appearance of APIs (`InPlaceModule`, `authors`, `UserPtr` newtype, `strcpy_into_buf`, `read_iter`, `mmap`, `dev_*!`, `Core`/`Bound`, `GlobalLock`, `FromBytes`) | `git show <tag>:<file> \| grep` per tag | Verified |
| Minimum rustc/bindgen per version | `scripts/min-tool-version.sh` and `Documentation/process/changes.rst` at v6.1–v6.18 | Verified |
| `CONFIG_RUST` dependencies | `init/Kconfig` @ v6.18 | Verified (quoted) |
| Arch support | `Documentation/rust/arch-support.rst` @ v6.18 | Verified |
| Every API used in `examples/rust/kernel/` | `rust/kernel/{lib,prelude,miscdevice,uaccess,ioctl,iov,cred,task,sync,alloc/kvec,init}.rs`, `rust/macros/module.rs`, `rust/pin-init/src/lib.rs` @ v6.18 | Verified by reading; not compiled |
| `fops.owner` NULL in Rust `miscdevice` | `rust/kernel/miscdevice.rs` @ v6.18 (`VTABLE`), LKML patch series 2026 | Verified in source; fix merge status `[VERIFY]` |
| CVE-2025-68260 details | cveawg.mitre.org JSON record | Verified; "first Rust CVE" wording from press `[VERIFY]` |
| Rust experiment concluded | LWN 2025-12-13; LKML "[PATCH] rust: conclude the Rust experiment" | Verified (search snippets); release containing the doc change `[VERIFY]` |
| No safe `capable()` in `rust/kernel` @ v6.18 | `grep -rn capable rust/kernel` | Verified |

Open `[VERIFY]` items: merge release of the `fops.owner` fix; release that removes "The Rust
experiment" from `Documentation/rust/index.rst`; primary-source wording for "first Rust CVE";
Nova/Tyr feature level; `irq.rs` API surface; Rust NVMe out-of-tree location; per-distribution
`CONFIG_RUST` status and Rust artifacts in headers packages; mainline 7.x abstractions (module
parameters, capability wrappers).

Conflicts between memory and sources (source wins): (1) `rust/kernel/platform.rs` first appears in
**6.14**, not 6.15; (2) the `author` key was not removed in 6.15 — `authors` was added and both
are accepted in 6.18; (3) `device.rs` first appears in 6.11.

## References

- Linux kernel, `Documentation/rust/` (index, quick-start, general-information, coding-guidelines,
  arch-support, testing), v6.18. <https://docs.kernel.org/rust/index.html> and
  <https://github.com/torvalds/linux/tree/v6.18/Documentation/rust>
- Linux kernel source, `rust/` and `samples/rust/`, v6.18. <https://github.com/torvalds/linux/tree/v6.18/rust>
- `scripts/min-tool-version.sh`, `Documentation/process/changes.rst`, v6.1–v6.18.
- Rust-for-Linux project site. <https://rust-for-linux.com/>
- Rust-for-Linux out-of-tree module template. <https://github.com/Rust-for-Linux/rust-out-of-tree-module>
- Rust-for-Linux unstable features tracking issue. <https://github.com/Rust-for-Linux/linux/issues/2>
- CVE-2025-68260 record. <https://cveawg.mitre.org/api/cve/CVE-2025-68260>; NVD: <https://nvd.nist.gov/vuln/detail/CVE-2025-68260>
- Fix commit (6.18.1): <https://git.kernel.org/stable/c/3428831264096d32f830a7fcfc7885dd263e511a>
- J. Corbet, "The state of the kernel Rust experiment", LWN.net, 2025-12-13. <https://lwn.net/Articles/1050174/>
- M. Ojeda, "[PATCH] rust: conclude the Rust experiment", LKML, 2025-12-13. <https://lkml.iu.edu/hypermail/linux/kernel/2512.1/06411.html>
- "[PATCH RFC v3 03/15] rust: miscdevice: fix use after free because missing .owner", LKML, January 2026. <https://lkml.iu.edu/hypermail/linux/kernel/2601.1/07073.html>
- kernel.org LLVM+Rust toolchains. <https://kernel.org/pub/tools/llvm/rust/>
- Asahi Linux. <https://asahilinux.org/>, kernel tree <https://github.com/AsahiLinux/linux>
