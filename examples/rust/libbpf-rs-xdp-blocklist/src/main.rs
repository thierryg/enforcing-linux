// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
//! libbpf-rs loader for the C object built in examples/ebpf/xdp-01-blocklist.
//!
//!   libbpf-rs-xdp-blocklist OBJ IFINDEX CIDR [CIDR...]
//!
//! Opens the precompiled `xdp_blocklist.bpf.o` (CO-RE, built by clang), loads
//! it through libbpf (vendored by libbpf-sys), inserts the CIDRs into the LPM
//! tries and attaches the program with a bpf_link (XDP link, kernel 5.9).
//! The link is dropped (= detached) when the process exits.
//!
//! [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]

use std::error::Error;
use std::net::IpAddr;
use std::thread::sleep;
use std::time::Duration;

use libbpf_rs::{MapFlags, ObjectBuilder};

/// LPM trie key: `__u32 prefixlen` (host order) followed by the address bytes
/// in network order (kernel/bpf/lpm_trie.c).
fn lpm_key(cidr: &str) -> Result<(bool, Vec<u8>), Box<dyn Error>> {
    let (addr, plen) = match cidr.split_once('/') {
        Some((a, p)) => (a.parse::<IpAddr>()?, Some(p.parse::<u32>()?)),
        None => (cidr.parse::<IpAddr>()?, None),
    };
    let (v6, bytes, max): (bool, Vec<u8>, u32) = match addr {
        IpAddr::V4(a) => (false, a.octets().to_vec(), 32),
        IpAddr::V6(a) => (true, a.octets().to_vec(), 128),
    };
    let plen = plen.unwrap_or(max);
    if plen > max {
        return Err(format!("prefix length {plen} > {max}").into());
    }
    let mut key = plen.to_ne_bytes().to_vec();
    key.extend_from_slice(&bytes);
    Ok((v6, key))
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: {} OBJ IFINDEX CIDR [CIDR...]", args[0]);
        std::process::exit(2);
    }
    let ifindex: i32 = args[2].parse()?;
    // Validate every CIDR before touching the kernel.
    let keys = args[3..]
        .iter()
        .map(|c| lpm_key(c))
        .collect::<Result<Vec<_>, _>>()?;

    let mut obj = ObjectBuilder::default().open_file(&args[1])?.load()?;
    for (v6, key) in &keys {
        let name = if *v6 { "blocklist_v6" } else { "blocklist_v4" };
        let map = obj.map_mut(name).ok_or(format!("map {name} not found"))?;
        map.update(key, &0u64.to_ne_bytes(), MapFlags::ANY)?;
    }
    let prog = obj
        .prog_mut("xdp_blocklist")
        .ok_or("program xdp_blocklist not found")?;
    let _link = prog.attach_xdp(ifindex)?;
    eprintln!("attached to ifindex {ifindex}; Ctrl-C to detach");
    loop {
        sleep(Duration::from_secs(3600));
    }
}

#[cfg(test)]
mod tests {
    use super::lpm_key;

    #[test]
    fn v4_key_layout() {
        let (v6, k) = lpm_key("192.0.2.0/24").unwrap();
        assert!(!v6);
        assert_eq!(&k[..4], &24u32.to_ne_bytes());
        assert_eq!(&k[4..], &[192, 0, 2, 0]);
    }

    #[test]
    fn v6_host_default() {
        let (v6, k) = lpm_key("2001:db8::1").unwrap();
        assert!(v6);
        assert_eq!(&k[..4], &128u32.to_ne_bytes());
        assert_eq!(k.len(), 20);
    }

    #[test]
    fn rejects_bad_prefix() {
        assert!(lpm_key("192.0.2.0/33").is_err());
    }
}
