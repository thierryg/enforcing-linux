// SPDX-License-Identifier: GPL-2.0

//! Mutex-, SpinLock- and Arc-protected state in a Rust module (pinned to Linux v6.18).
//!
//! Demonstrates, with APIs verified against v6.18 sources:
//! - `kernel::InPlaceModule` (`rust/kernel/lib.rs`, since v6.13) so that the
//!   module object can contain pinned locks;
//! - `Mutex<T>` / `new_mutex!` (`rust/kernel/sync/lock/mutex.rs`, since v6.4)
//!   and `SpinLock<T>` / `new_spinlock!` (`rust/kernel/sync/lock/spinlock.rs`);
//! - `Lock::lock()` and `Lock::try_lock()` returning RAII guards
//!   (`rust/kernel/sync/lock.rs`);
//! - `Arc<T>` with `Arc::pin_init` (via `InPlaceInit`, `rust/kernel/init.rs`)
//!   and `Arc::ptr_eq` (`rust/kernel/sync/arc.rs`).
//!
//! The protected data lives *inside* the lock: there is no way to reach
//! `Stats::opens` without holding `stats`, and the guard releases the lock
//! on every return path, including `?` early returns.

use kernel::{
    new_mutex, new_spinlock,
    prelude::*,
    sync::{Arc, Mutex, SpinLock},
};

module! {
    type: LksRustMutex,
    name: "lks_rust_mutex",
    authors: ["Linux Kernel Security encyclopedia contributors"],
    description: "Mutex/SpinLock/Arc protected state with RAII guards",
    license: "GPL",
}

/// State that may sleep while held (allocation with GFP_KERNEL is allowed).
struct Stats {
    events: KVec<u32>,
    total: u64,
}

/// A shared, reference-counted configuration object.
struct Config {
    limit: usize,
}

#[pin_data(PinnedDrop)]
struct LksRustMutex {
    #[pin]
    stats: Mutex<Stats>,
    /// Short critical sections only; never sleep under a spinlock.
    #[pin]
    hits: SpinLock<u64>,
    /// Shared ownership: every clone holds a reference (refcount_t underneath).
    config: Arc<Mutex<Config>>,
}

impl LksRustMutex {
    /// Record one event, enforcing the configured limit.
    fn record(&self, value: u32) -> Result {
        let limit = self.config.lock().limit; // guard dropped at end of statement

        let mut stats = self.stats.lock();
        if stats.events.len() >= limit {
            return Err(ENOSPC); // guard released here as well
        }
        stats.events.push(value, GFP_KERNEL)?; // may sleep: fine under a Mutex
        stats.total = stats.total.checked_add(u64::from(value)).ok_or(EOVERFLOW)?;
        drop(stats);

        // Counter update under the spinlock; no allocation, no sleeping.
        let mut hits = self.hits.lock();
        *hits = hits.wrapping_add(1);
        Ok(())
    }
}

impl kernel::InPlaceModule for LksRustMutex {
    fn init(_module: &'static ThisModule) -> impl PinInit<Self, Error> {
        pr_info!("init\n");

        try_pin_init!(Self {
            stats <- new_mutex!(Stats {
                events: KVec::new(),
                total: 0,
            }),
            hits <- new_spinlock!(0),
            config: Arc::pin_init(new_mutex!(Config { limit: 3 }), GFP_KERNEL)?,
        })
        .pin_chain(|this: Pin<&mut Self>| {
            let this = this.into_ref().get_ref();

            // A second owner of the same configuration (refcount now 2).
            let shared = this.config.clone();
            pr_info!(
                "config shared: {}\n",
                Arc::ptr_eq(&shared, &this.config)
            );

            for v in [10, 20, 30, 40] {
                match this.record(v) {
                    Ok(()) => pr_info!("recorded {}\n", v),
                    Err(e) => pr_info!("rejected {} ({:?})\n", v, e),
                }
            }

            // try_lock() succeeds because no guard is alive at this point.
            if let Some(stats) = this.stats.try_lock() {
                pr_info!(
                    "{} events, total {}\n",
                    stats.events.len(),
                    stats.total
                );
            }
            Ok(())
            // `shared` dropped here: refcount back to 1.
        })
    }
}

#[pinned_drop]
impl PinnedDrop for LksRustMutex {
    fn drop(self: Pin<&mut Self>) {
        pr_info!("exit, hits = {}\n", *self.hits.lock());
    }
}
