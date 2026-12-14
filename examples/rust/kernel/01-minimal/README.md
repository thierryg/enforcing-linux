# 01 — Minimal Rust Kernel Module (`lks_rust_minimal`)

**Pinned kernel:** Linux v6.18 (`CONFIG_RUST=y`, `make LLVM=1`). Minimum for this file: 6.15
(`authors` key in `module!`); 6.13 if `authors:` is replaced by `author:`.

**Not compiled on the lab host** — Ubuntu 22.04.5 HWE kernel 6.8.0-149-generic has no
`CONFIG_RUST`, and the host `rustc` is 1.75 (< 1.78.0). See [../README.md](../README.md).

## Purpose

The smallest useful Rust module: lifecycle through `kernel::Module::init` and `Drop`, logging with
`pr_info!`, and fallible allocation with explicit GFP flags.

## Security property demonstrated

- Allocation failure is a `Result` that must be handled (`?`), not a NULL that may be ignored.
- Memory is released by `Drop` exactly once: no leak on an error path, no double free.
- Arithmetic overflow policy is explicit (`checked_mul`), independent of
  `CONFIG_RUST_OVERFLOW_CHECKS`.

APIs (verified @ v6.18): `module!` (`rust/macros/module.rs`), `kernel::Module`
(`rust/kernel/lib.rs`), `KVec::{with_capacity, push, len}` (`rust/kernel/alloc/kvec.rs`),
`GFP_KERNEL` and `EOVERFLOW` via `kernel::prelude`.

## Build (unprivileged, in the VM or on a build host with the v6.18 Rust build tree)

```sh
make KDIR=/path/to/linux-v6.18        # → lks_rust_minimal.ko
modinfo ./lks_rust_minimal.ko         # license: GPL, author, description, vermagic 6.18.0
```

## Install and test

`[LAB ONLY]` `[ROOT REQUIRED: insmod/rmmod need CAP_SYS_MODULE]` — disposable VM only.

```sh
sudo insmod ./lks_rust_minimal.ko
sudo dmesg | tail -n 2
sudo rmmod lks_rust_minimal
sudo dmesg | tail -n 2
```

## Expected output

Rust `pr_*!` macros prefix each line with the module name (`"%s: %pA"` with `__LOG_PREFIX` in
`rust/kernel/print.rs`):

```text
lks_rust_minimal: init
lks_rust_minimal: stored 4 values
lks_rust_minimal: values = [0, 10, 20, 30]
lks_rust_minimal: exit
```

## Cleanup

```sh
sudo rmmod lks_rust_minimal 2>/dev/null || true   # [LAB ONLY] [ROOT REQUIRED]
make clean KDIR=/path/to/linux-v6.18
```

## Security analysis

Protects against: leaks and double frees of the vector, unchecked allocation failure, silent
integer wrap in the value computation. Does not protect against: anything not modeled here. Loading
any module requires `CAP_SYS_MODULE`; with `CONFIG_MODULE_SIG_FORCE=y` or lockdown the `.ko` must be
signed (see [15.5](../../../../docs/15-drivers-rust/15.5-building-rust-modules.md#signing-rust-modules)).
