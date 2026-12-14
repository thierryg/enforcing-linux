// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
//! XDP source blocklist in Rust with aya-ebpf — the same policy, map names and
//! program name as examples/ebpf/xdp-01-blocklist (IPv4/IPv6 LPM tries), so the
//! same user-space loader works with either object. [UNVERIFIED: not compiled
//! on the lab host — needs nightly + bpf-linker; API per aya-ebpf 0.1]
#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::lpm_trie::{Key, LpmTrie},
    programs::XdpContext,
};
use aya_xdp_blocklist_common::Hits;

const ETH_HLEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;

#[map]
static blocklist_v4: LpmTrie<[u8; 4], Hits> = LpmTrie::with_max_entries(65536, 0);
#[map]
static blocklist_v6: LpmTrie<[u8; 16], Hits> = LpmTrie::with_max_entries(65536, 0);

/// Bounds-checked pointer to `T` at `offset` — the verifier requires the
/// explicit `start + offset + size <= end` comparison before any access.
#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Option<*const T> {
    let start = ctx.data();
    let end = ctx.data_end();
    if start + offset + core::mem::size_of::<T>() > end {
        return None;
    }
    Some((start + offset) as *const T)
}

#[xdp]
pub fn xdp_blocklist(ctx: XdpContext) -> u32 {
    try_blocklist(&ctx).unwrap_or(xdp_action::XDP_DROP) // malformed: fail closed
}

#[inline(always)]
fn try_blocklist(ctx: &XdpContext) -> Option<u32> {
    // SAFETY: every pointer comes from ptr_at(), which checked it against data_end.
    let proto = u16::from_be(unsafe { *ptr_at::<u16>(ctx, 12)? });
    match proto {
        ETH_P_IP => {
            let saddr = unsafe { *ptr_at::<[u8; 4]>(ctx, ETH_HLEN + 12)? };
            if blocklist_v4.get(&Key::new(32, saddr)).is_some() {
                return Some(xdp_action::XDP_DROP);
            }
        }
        ETH_P_IPV6 => {
            let saddr = unsafe { *ptr_at::<[u8; 16]>(ctx, ETH_HLEN + 8)? };
            if blocklist_v6.get(&Key::new(128, saddr)).is_some() {
                return Some(xdp_action::XDP_DROP);
            }
        }
        _ => {}
    }
    Some(xdp_action::XDP_PASS)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
