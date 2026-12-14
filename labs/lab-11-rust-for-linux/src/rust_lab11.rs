// SPDX-License-Identifier: GPL-2.0

//! Lab 11 - a minimal out-of-tree Rust kernel module.
//!
//! Deliberately limited to APIs present, with the same signatures, from
//! v6.12 to v6.18: `kernel::prelude`, the `module!` macro, the
//! `kernel::Module` trait, `pr_info!`, `ThisModule`, `Result` and `Drop`.
//! The only difference between the two LTS kernels is the `module!` key:
//! `authors: [..]` (required since v6.17) versus `author: ".."` (v6.12 ..
//! v6.16). This file uses the v6.18 form; `run.sh oot` rewrites it for
//! older kernels.

use kernel::prelude::*;

module! {
    type: RustLab11,
    name: "rust_lab11",
    authors: ["Linux Kernel Security and System Hardening, lab 11"],
    description: "Out-of-tree Rust module (lab 11)",
    license: "GPL",
}

struct RustLab11 {
    loads: u32,
}

impl kernel::Module for RustLab11 {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        pr_info!("rust_lab11: init (out-of-tree Rust module)\n");
        // A checked arithmetic operation: overflow is an error, not UB.
        let loads = 0u32.checked_add(1).ok_or(EINVAL)?;
        Ok(RustLab11 { loads })
    }
}

impl Drop for RustLab11 {
    fn drop(&mut self) {
        // Runs exactly once at rmmod: the type system ties cleanup to the
        // lifetime of the module object, there is no separate exit hook to
        // forget.
        pr_info!("rust_lab11: exit (loads={})\n", self.loads);
    }
}
