// SPDX-License-Identifier: GPL-2.0

//! Minimal Rust kernel module (pinned to Linux v6.18).
//!
//! Demonstrates:
//! - the `module!` macro (keys verified in `rust/macros/module.rs` @ v6.18:
//!   `type`, `name`, `authors`, `description`, `license`, `alias`, `firmware`);
//! - the `kernel::Module` trait (`rust/kernel/lib.rs` @ v6.18);
//! - fallible allocation with `KVec` and explicit GFP flags
//!   (`rust/kernel/alloc/kvec.rs` @ v6.18, introduced in v6.13);
//! - teardown through `Drop` instead of a separate `module_exit()` function.
//!
//! Modeled on `samples/rust/rust_minimal.rs` @ v6.18.

use kernel::prelude::*;

module! {
    type: LksRustMinimal,
    name: "lks_rust_minimal",
    authors: ["Linux Kernel Security encyclopedia contributors"],
    description: "Minimal Rust module: init, fallible allocation, Drop-based exit",
    license: "GPL",
}

/// Upper bound on the number of elements we allocate. Even in a toy module
/// every size that drives an allocation is bounded.
const LKS_NR_VALUES: usize = 4;

struct LksRustMinimal {
    values: KVec<u32>,
}

impl kernel::Module for LksRustMinimal {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        pr_info!("init\n");

        // `with_capacity` and `push` take explicit GFP flags and return
        // `Result<_, AllocError>`: an allocation failure is a value the
        // compiler forces us to handle, not a NULL pointer we may forget to test.
        let mut values = KVec::with_capacity(LKS_NR_VALUES, GFP_KERNEL)?;
        for i in 0..LKS_NR_VALUES {
            // `checked_mul` makes the overflow policy explicit. With
            // CONFIG_RUST_OVERFLOW_CHECKS=y a plain `*` would panic on overflow;
            // without it, it would wrap silently.
            let v = u32::try_from(i)
                .ok()
                .and_then(|i| i.checked_mul(10))
                .ok_or(EOVERFLOW)?;
            values.push(v, GFP_KERNEL)?;
        }

        pr_info!("stored {} values\n", values.len());
        Ok(LksRustMinimal { values })
    }
}

impl Drop for LksRustMinimal {
    fn drop(&mut self) {
        // `values` is freed automatically after this function returns:
        // there is no kfree() to forget and no double free to commit.
        pr_info!("values = {:?}\n", self.values);
        pr_info!("exit\n");
    }
}
