# 03 — Mutex-, SpinLock- and Arc-Protected State (`lks_rust_mutex`)

**Pinned kernel:** Linux v6.18 (`CONFIG_RUST=y`, `make LLVM=1`). Minimum: 6.15 (`authors` key;
`InPlaceModule` 6.13, `Mutex`/`SpinLock` 6.4, `Arc` 6.3).

**Not compiled on the lab host** (no `CONFIG_RUST`; `rustc` 1.75). See [../README.md](../README.md).

## Purpose

A module whose object holds a `Mutex<Stats>`, a `SpinLock<u64>` and an `Arc<Mutex<Config>>`.
At load time it records four events against a limit of three and prints the result.

## Security properties demonstrated

| Property | How (APIs verified @ v6.18) |
|---|---|
| Data cannot be accessed without its lock | Data is inside `Mutex<T>`/`SpinLock<T>` (`rust/kernel/sync/lock.rs`); `lock()` returns a guard |
| Lock always released | Guards unlock on drop, including the early `return Err(ENOSPC)` path |
| No sleeping under a spinlock (by convention) | Allocation (`push(.., GFP_KERNEL)`) only under the `Mutex`; the spinlock section only increments a counter |
| Pinned in-place initialization | `kernel::InPlaceModule` + `try_pin_init!` + `new_mutex!`/`new_spinlock!` (lockdep class per call site) |
| Balanced reference counting | `Arc::pin_init`, `clone()`, drop (`rust/kernel/sync/arc.rs`, `refcount_t` underneath) |
| Overflow-checked accumulation | `checked_add` → `EOVERFLOW` |

## Build (unprivileged)

```sh
make KDIR=/path/to/linux-v6.18        # → lks_rust_mutex.ko
```

## Install and test

`[LAB ONLY]` `[ROOT REQUIRED: insmod/rmmod need CAP_SYS_MODULE]` — VM only. Recommended VM kernel
options: `CONFIG_PROVE_LOCKING=y`, `CONFIG_DEBUG_ATOMIC_SLEEP=y`.

```sh
sudo insmod ./lks_rust_mutex.ko
sudo rmmod lks_rust_mutex
sudo dmesg | tail -n 8
```

## Expected output

```text
lks_rust_mutex: init
lks_rust_mutex: config shared: true
lks_rust_mutex: recorded 10
lks_rust_mutex: recorded 20
lks_rust_mutex: recorded 30
lks_rust_mutex: rejected 40 (ENOSPC)
lks_rust_mutex: 3 events, total 60
lks_rust_mutex: exit, hits = 3
```

The `Debug` rendering of `Error` (`ENOSPC`) comes from `impl fmt::Debug for Error` in
`rust/kernel/error.rs` `[VERIFY: exact formatting]`. No lockdep or "sleeping function called from
invalid context" splat must appear.

## Cleanup

```sh
sudo rmmod lks_rust_mutex 2>/dev/null || true   # [LAB ONLY] [ROOT REQUIRED]
make clean KDIR=/path/to/linux-v6.18
```

## Security analysis

The type system guarantees mutual exclusion for the protected data and release of every lock. It
does **not** guarantee: lock ordering (lockdep still needed), absence of sleeping under the
`SpinLock` (a `GFP_KERNEL` allocation there would compile; `CONFIG_DEBUG_ATOMIC_SLEEP` catches it
at run time), IRQ safety (v6.18 `SpinLock` does not disable interrupts), or atomicity across two
lock sections (`record()` reads `limit` and then takes `stats` separately; a concurrent limit
change between the two is a logic race that safe Rust allows).
