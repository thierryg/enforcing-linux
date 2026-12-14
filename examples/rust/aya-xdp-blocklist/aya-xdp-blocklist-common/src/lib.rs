// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
//! Types shared by the Rust eBPF program and the user-space loader.
//! Layouts match examples/ebpf/common/fw_shared.h so that the C object and the
//! Rust object are interchangeable.
#![no_std]

/// Value stored in the LPM tries: a hit counter (same as the C example).
pub type Hits = u64;

/// Ring-buffer event (subset of `struct fw_event` in fw_shared.h).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DropEvent {
    pub ts_ns: u64,
    pub ifindex: u32,
    pub l3_proto: u16,
    pub l4_proto: u8,
    pub reason: u8,
    pub saddr: [u8; 16],
}

#[cfg(feature = "user")]
// SAFETY: plain-old-data, #[repr(C)], no padding-dependent invariants.
unsafe impl aya::Pod for DropEvent {}
