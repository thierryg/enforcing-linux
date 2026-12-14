// SPDX-License-Identifier: GPL-2.0-only
//! Types shared by the eBPF programs and the user-space loader. Same layout
//! rules as the C version (src/lsm_policy.h of the libbpf engine): fixed-width
//! fields, `#[repr(C)]`, explicit padding, no implicit holes (aya::Pod
//! requires that the type has no padding or uninitialized bytes).
#![no_std]

/// Kernel-internal dev_t (`MAJOR << 20 | MINOR`) + inode number.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InodeKey {
    pub dev: u64,
    pub ino: u64,
}

/// Value of FILE_DENY: 0 = all cgroups, otherwise one cgroup v2 id.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FileRule {
    pub cgroup_id: u64,
}

/// Value of NET_DENY_V4: 0 = every port, otherwise one destination port.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NetRule {
    pub port: u16,
    pub _pad: [u8; 6],
}

pub const HOOK_OPEN: u32 = 1;
pub const HOOK_CONNECT: u32 = 2;

/// Ring-buffer record (48 bytes, no holes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub cgroup_id: u64,
    pub tgid: u32,
    pub hook: u32,
    pub verdict: i32,
    pub port: u16,
    pub _pad: u16,
    pub dev: u64,
    pub ino: u64,
    pub addr_v4: [u8; 4],
    pub _pad2: [u8; 4],
}

#[cfg(feature = "user")]
mod pod {
    // SAFETY: all types are repr(C), contain only integers and have explicit
    // padding fields, so every bit pattern is valid and there are no holes.
    unsafe impl aya::Pod for super::InodeKey {}
    unsafe impl aya::Pod for super::FileRule {}
    unsafe impl aya::Pod for super::NetRule {}
    unsafe impl aya::Pod for super::Event {}
}
