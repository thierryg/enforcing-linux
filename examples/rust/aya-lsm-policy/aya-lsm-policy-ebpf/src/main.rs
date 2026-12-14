// SPDX-License-Identifier: GPL-2.0-only
//! Aya port (subset) of the cookbook BPF LSM policy engine:
//!   lsm/file_open       deny open() of {dev, ino} listed in FILE_DENY
//!   lsm/socket_connect  deny IPv4 connect() to CIDRs listed in NET_DENY_V4
//! Events go to the EVENTS ring buffer. Maps are pinned by name; the loader
//! sets the pin directory (/sys/fs/bpf/aya_lsm_policy).
//!
//! Written against aya-ebpf 0.3.0 (API checked in its published source).
//! [UNVERIFIED: not compiled] the lab host has rustc 1.75, no nightly, no
//! bpf-linker; see README.md.
//!
//! Kernel types come from `src/vmlinux.rs`, generated for the TARGET kernel
//! with `aya-tool generate file inode super_block sockaddr sockaddr_in`.
//! aya-ebpf 0.3.0 emits no CO-RE field relocations for Rust code, so those
//! offsets are fixed at build time: regenerate vmlinux.rs for every kernel
//! you deploy to (contrast with the libbpf version, which is CO-RE).
#![no_std]
#![no_main]

#[allow(non_upper_case_globals, non_snake_case, non_camel_case_types, dead_code)]
mod vmlinux;

use aya_ebpf::{
    helpers::{bpf_get_current_cgroup_id, bpf_get_current_pid_tgid, bpf_probe_read_kernel},
    macros::{lsm, map},
    maps::{HashMap, LpmTrie, RingBuf, lpm_trie::Key},
    programs::LsmContext,
};
use aya_lsm_policy_common::{Event, FileRule, HOOK_CONNECT, HOOK_OPEN, InodeKey, NetRule};
use vmlinux::{file, inode, sockaddr, sockaddr_in, super_block};

const EACCES: i32 = 13;
const AF_INET: u16 = 2;
const BPF_F_NO_PREALLOC: u32 = 1;

#[map]
static FILE_DENY: HashMap<InodeKey, FileRule> = HashMap::pinned(4096, 0);

#[map]
static NET_DENY_V4: LpmTrie<[u8; 4], NetRule> = LpmTrie::pinned(4096, BPF_F_NO_PREALLOC);

#[map]
static EVENTS: RingBuf = RingBuf::pinned(256 * 1024, 0);

/// 0 = audit only, 1 = enforce. A single-entry map would be the
/// production choice (see the C version); a 1-entry HashMap keeps the
/// example short: key 0 -> mode.
#[map]
static MODE: HashMap<u32, u32> = HashMap::pinned(1, 0);

#[inline(always)]
fn enforcing() -> bool {
    // SAFETY: plain u32 value, read-only use.
    matches!(unsafe { MODE.get(&0) }, Some(1))
}

#[inline(always)]
fn emit(hook: u32, verdict: i32, key: InodeKey, addr: [u8; 4], port: u16) {
    if let Some(mut slot) = EVENTS.reserve::<Event>(0) {
        slot.write(Event {
            cgroup_id: unsafe { bpf_get_current_cgroup_id() },
            tgid: (bpf_get_current_pid_tgid() >> 32) as u32,
            hook,
            verdict,
            port,
            _pad: 0,
            dev: key.dev,
            ino: key.ino,
            addr_v4: addr,
            _pad2: [0; 4],
        });
        slot.submit(0);
    }
}

#[lsm(hook = "file_open")]
pub fn lsmpol_open(ctx: LsmContext) -> i32 {
    // LSM_HOOK(int, 0, file_open, struct file *file) + trailing `int ret`.
    let ret: i32 = ctx.arg(1);
    if ret != 0 {
        return ret;
    }
    try_open(&ctx).unwrap_or(0) // fail-open on read errors, as in C
}

fn try_open(ctx: &LsmContext) -> Result<i32, i32> {
    let f: *const file = ctx.arg(0);
    // SAFETY: probe reads of kernel memory; faults return Err, never crash.
    let ino_ptr: *const inode = unsafe { bpf_probe_read_kernel(&(*f).f_inode)? };
    let sb: *const super_block = unsafe { bpf_probe_read_kernel(&(*ino_ptr).i_sb)? };
    let key = InodeKey {
        dev: unsafe { bpf_probe_read_kernel(&(*sb).s_dev)? } as u64,
        ino: unsafe { bpf_probe_read_kernel(&(*ino_ptr).i_ino)? } as u64,
    };
    // SAFETY: value copied out immediately.
    let rule = match unsafe { FILE_DENY.get(&key) } {
        Some(r) => *r,
        None => return Ok(0),
    };
    if rule.cgroup_id != 0 && rule.cgroup_id != unsafe { bpf_get_current_cgroup_id() } {
        return Ok(0);
    }
    let verdict = if enforcing() { -EACCES } else { 0 };
    emit(HOOK_OPEN, verdict, key, [0; 4], 0);
    Ok(verdict)
}

#[lsm(hook = "socket_connect")]
pub fn lsmpol_connect(ctx: LsmContext) -> i32 {
    // LSM_HOOK(int, 0, socket_connect, struct socket *sock,
    //          struct sockaddr *address, int addrlen) + trailing `int ret`.
    let ret: i32 = ctx.arg(3);
    if ret != 0 {
        return ret;
    }
    try_connect(&ctx).unwrap_or(0)
}

fn try_connect(ctx: &LsmContext) -> Result<i32, i32> {
    let addr: *const sockaddr = ctx.arg(1);
    let addrlen: i32 = ctx.arg(2);

    if addrlen < core::mem::size_of::<sockaddr_in>() as i32 {
        return Ok(0); // too short for AF_INET: not ours to judge
    }
    let family: u16 = unsafe { bpf_probe_read_kernel(&(*addr).sa_family)? };
    if family != AF_INET {
        return Ok(0); // AF_UNSPEC, AF_INET6 (handled only in the C version), ...
    }
    let sin: sockaddr_in = unsafe { bpf_probe_read_kernel(addr as *const sockaddr_in)? };
    let ip: [u8; 4] = sin.sin_addr.s_addr.to_ne_bytes(); // network order bytes
    let port = u16::from_be(sin.sin_port);

    let rule = match NET_DENY_V4.get(&Key::new(32, ip)) {
        Some(r) => *r,
        None => return Ok(0),
    };
    if rule.port != 0 && rule.port != port {
        return Ok(0);
    }
    let verdict = if enforcing() { -EACCES } else { 0 };
    emit(HOOK_CONNECT, verdict, InodeKey { dev: 0, ino: 0 }, ip, port);
    Ok(verdict)
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
