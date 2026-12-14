# Rust Kernel Module Examples (Rust-for-Linux, pinned to Linux v6.18)

Companion code for [docs/15 — Rust-for-Linux Drivers](../../../docs/15-drivers-rust/README.md).

| Directory | Module | Demonstrates |
|---|---|---|
| [`01-minimal`](01-minimal/README.md) | `lks_rust_minimal` | `module!`, `kernel::Module`, `KVec` + GFP flags, `Drop` as exit, checked arithmetic |
| [`02-misc-device`](02-misc-device/README.md) | `lks_rust_misc` | `MiscDevice` (`open`, `read_iter`, `write_iter`, `ioctl`), bounded writes, open-time credentials |
| [`03-mutex-state`](03-mutex-state/README.md) | `lks_rust_mutex` | `InPlaceModule`, `Mutex`, `SpinLock`, `Arc`, RAII guards, `try_lock`, `pin_chain` |
| [`04-safe-usercopy`](04-safe-usercopy/README.md) | `lks_rust_usercopy` | `UserSliceReader`/`UserSliceWriter`, `strcpy_into_buf`, fixed-width ioctl ABI, no `unsafe` |

## Build status on the lab host — read this first

**These Rust modules have NOT been compiled.** The lab host runs Ubuntu 22.04.5 HWE with kernel
6.8.0-149-generic, which is built **without `CONFIG_RUST`**, predates the APIs used here
(`miscdevice` 6.13, `read_iter`/`write_iter` 6.18, `UserPtr` newtype 6.17), and has `rustc` 1.75
(v6.18 needs ≥ 1.78.0) with no `bindgen` and no `rustfmt`.

What *was* done on the host (see `status/validation-E.md`):

- every kernel API used was checked by reading the v6.18 sources (`rust/kernel/…`,
  `rust/macros/module.rs`, `rust/pin-init/`, `samples/rust/rust_misc_device.rs`);
- each `.rs` file was parsed by the host `rustc` 1.75 (`--emit=metadata`): only name-resolution
  errors (the `kernel` crate is absent), no syntax errors — this is a parse check, **not** a build;
- the C user-space test programs of 02 and 04 were compiled with
  `-Wall -Wextra -Werror -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now`
  (GCC 11.4) and with `FORTIFY=3` (GCC 12.3): clean.

## Prerequisites (VM)

- A kernel built from tag **v6.18** with `CONFIG_RUST=y` and `make LLVM=1` (procedure:
  [docs/15/15.5](../../../docs/15-drivers-rust/15.5-building-rust-modules.md#build-a-rust-enabled-v618-kernel)).
- The same `rustc` (≥ 1.78.0), `bindgen` (≥ 0.65.1), `rust-src` and LLVM used to build that kernel.
- `make LLVM=1 rustavailable` succeeds in the kernel tree.

## Build (unprivileged)

```sh
make -C 01-minimal KDIR=/path/to/linux-v6.18          # each directory has its own Makefile
make -C 02-misc-device KDIR=/path/to/linux-v6.18      # also builds the C test program
make -C 02-misc-device test-prog                      # C test only (works on any host)
```

Alternatively copy a `.rs` file into `samples/rust/` of the v6.18 tree and add a Kconfig entry and
`obj-$(CONFIG_…) += file.o` (the `samples/rust` pattern).

## Run

`[LAB ONLY]` `[ROOT REQUIRED: loading/unloading modules needs CAP_SYS_MODULE]` — only in a
disposable VM. Each README gives the exact sequence and expected output.

**Unload rule:** close every file descriptor on `/dev/lks-rust-*` before `rmmod`. In v6.18 the Rust
`miscdevice` abstraction does not set `file_operations.owner`, so the kernel does not pin the module
while files are open; unloading with an open fd is a use-after-free
([details](../../../docs/15-drivers-rust/15.2-kernel-crate-abstractions.md#miscdevice)).

## Porting to other kernel versions

| Kernel | Change needed |
|---|---|
| 6.17 | No `read_iter`/`write_iter` in `MiscDevice` (02 must drop them); no `kernel::iov`, no `fs::Kiocb` |
| 6.13–6.16 | Also: `UserPtr` is `usize` (use `UserSlice::new(arg, len)`), no `strcpy_into_buf` (04), `ARef` is `kernel::types::ARef`, `module!` uses `author:` before 6.15 |
| ≤ 6.12 | Not portable: no `miscdevice`, no `KVec`/`KBox`, no `File`/`Credential` |
