// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
//! Aya user-space loader for the XDP blocklist.
//!
//!   aya-xdp-blocklist OBJ IFACE CIDR [CIDR...]
//!
//! OBJ is either the C object (examples/ebpf/xdp-01-blocklist/xdp_blocklist.bpf.o)
//! or the Rust object built from ../aya-xdp-blocklist-ebpf (same map names and
//! program name: `xdp_blocklist`, `blocklist_v4`, `blocklist_v6`). Aya is a
//! pure-Rust loader: it does not link libbpf; it parses the ELF/BTF and issues
//! bpf(2) itself. The program is attached in SKB (generic) mode through an XDP
//! link, which Aya drops (detaches) when `Bpf` goes out of scope.
//!
//! [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]

use std::error::Error;
use std::net::IpAddr;
use std::thread::sleep;
use std::time::Duration;

use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::programs::{Xdp, XdpFlags};
use aya::Bpf;
use aya_xdp_blocklist_common::Hits;

enum Cidr {
    V4(u32, [u8; 4]),
    V6(u32, [u8; 16]),
}

fn parse_cidr(s: &str) -> Result<Cidr, Box<dyn Error>> {
    let (addr, plen) = match s.split_once('/') {
        Some((a, p)) => (a.parse::<IpAddr>()?, Some(p.parse::<u32>()?)),
        None => (s.parse::<IpAddr>()?, None),
    };
    Ok(match addr {
        IpAddr::V4(a) => {
            let p = plen.unwrap_or(32);
            if p > 32 {
                return Err("IPv4 prefix length > 32".into());
            }
            Cidr::V4(p, a.octets())
        }
        IpAddr::V6(a) => {
            let p = plen.unwrap_or(128);
            if p > 128 {
                return Err("IPv6 prefix length > 128".into());
            }
            Cidr::V6(p, a.octets())
        }
    })
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: {} OBJ IFACE CIDR [CIDR...]", args[0]);
        std::process::exit(2);
    }
    let cidrs = args[3..]
        .iter()
        .map(|c| parse_cidr(c))
        .collect::<Result<Vec<_>, _>>()?;

    let data = std::fs::read(&args[1])?;
    let mut bpf = Bpf::load(&data)?;
    {
        let mut v4: LpmTrie<_, [u8; 4], Hits> =
            LpmTrie::try_from(bpf.map_mut("blocklist_v4").ok_or("no blocklist_v4")?)?;
        for c in &cidrs {
            if let Cidr::V4(p, a) = c {
                // Aya's Key<K> is {prefix_len: u32, data: K}: the same layout as
                // struct lpm_v4_key; the address bytes stay in network order.
                v4.insert(&Key::new(*p, *a), 0, 0)?;
            }
        }
    }
    {
        let mut v6: LpmTrie<_, [u8; 16], Hits> =
            LpmTrie::try_from(bpf.map_mut("blocklist_v6").ok_or("no blocklist_v6")?)?;
        for c in &cidrs {
            if let Cidr::V6(p, a) = c {
                v6.insert(&Key::new(*p, *a), 0, 0)?;
            }
        }
    }
    let prog: &mut Xdp = bpf
        .program_mut("xdp_blocklist")
        .ok_or("program xdp_blocklist not found")?
        .try_into()?;
    prog.load()?;
    prog.attach(&args[2], XdpFlags::SKB_MODE)?;
    eprintln!("attached to {}; Ctrl-C (or SIGTERM) to detach", args[2]);
    loop {
        sleep(Duration::from_secs(3600));
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_cidr, Cidr};

    #[test]
    fn parses_v4_and_v6() {
        assert!(matches!(parse_cidr("192.0.2.0/24").unwrap(), Cidr::V4(24, [192, 0, 2, 0])));
        assert!(matches!(parse_cidr("2001:db8::/32").unwrap(), Cidr::V6(32, _)));
        assert!(parse_cidr("10.0.0.0/40").is_err());
    }
}
