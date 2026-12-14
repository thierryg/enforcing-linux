// SPDX-License-Identifier: GPL-2.0-only
//! User-space loader for the Aya BPF LSM example.
//!
//!   aya-lsm-policy [--enforce] [--deny-open PATH]... [--deny-connect A.B.C.D[:PORT]]...
//!
//! Loads the eBPF object (embedded at build time), pins its maps under
//! /sys/fs/bpf/aya_lsm_policy, installs the rules, attaches both programs
//! and prints ring-buffer events until killed. The links are owned by this
//! process: when it exits, the kernel detaches the programs (the pinned
//! maps remain until removed with `rm -r /sys/fs/bpf/aya_lsm_policy`).
//!
//! Written against aya 0.16.0 (API checked in its published source).
//! [UNVERIFIED: not compiled] needs rustc >= 1.98 (edition 2024); the lab
//! host has 1.75.
//!
//! [LAB ONLY] [ROOT REQUIRED: CAP_BPF + CAP_PERFMON to load BPF_PROG_TYPE_LSM,
//! write access to bpffs for pinning]
use std::{fs, os::unix::fs::MetadataExt, thread, time::Duration};

use anyhow::{Context, Result, anyhow, bail};
use aya::{
    Btf, EbpfLoader, include_bytes_aligned,
    maps::{HashMap, LpmTrie, RingBuf, lpm_trie::Key},
    programs::Lsm,
};
use aya_lsm_policy_common::{Event, FileRule, HOOK_OPEN, InodeKey, NetRule};

const PIN_DIR: &str = "/sys/fs/bpf/aya_lsm_policy";

/// stat(2) st_dev (user-space dev_t) -> kernel-internal sb->s_dev.
fn kdev(st_dev: u64) -> u64 {
    let (major, minor) = (libc::major(st_dev) as u64, libc::minor(st_dev) as u64);
    (major << 20) | (minor & 0xfffff)
}

fn parse_v4(spec: &str) -> Result<([u8; 4], u16)> {
    let (ip, port) = match spec.split_once(':') {
        Some((ip, p)) => (ip, p.parse::<u16>().context("port")?),
        None => (spec, 0),
    };
    let ip: std::net::Ipv4Addr = ip.parse().context("IPv4 address")?;
    Ok((ip.octets(), port))
}

fn main() -> Result<()> {
    let mut enforce = false;
    let mut deny_open = Vec::new();
    let mut deny_connect = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--enforce" => enforce = true,
            "--deny-open" => deny_open.push(args.next().ok_or(anyhow!("--deny-open PATH"))?),
            "--deny-connect" => {
                deny_connect.push(parse_v4(&args.next().ok_or(anyhow!("--deny-connect IP"))?)?)
            }
            _ => bail!("usage: aya-lsm-policy [--enforce] [--deny-open PATH]... [--deny-connect IP[:PORT]]..."),
        }
    }

    // 0700: anyone able to open the pins can rewrite the policy.
    fs::create_dir_all(PIN_DIR).context("create pin dir")?;
    fs::set_permissions(PIN_DIR, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;

    let mut ebpf = EbpfLoader::new()
        .default_map_pin_directory(PIN_DIR)
        .load(include_bytes_aligned!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../aya-lsm-policy-ebpf/target/bpfel-unknown-none/release/aya-lsm-policy"
        )))
        .context("load eBPF object")?;

    // Rules first, then attach: no window where the hooks run on empty maps.
    {
        let mut mode: HashMap<_, u32, u32> =
            HashMap::try_from(ebpf.map_mut("MODE").context("MODE map")?)?;
        mode.insert(&0, &u32::from(enforce), 0)?;
    }
    {
        let mut files: HashMap<_, InodeKey, FileRule> =
            HashMap::try_from(ebpf.map_mut("FILE_DENY").context("FILE_DENY map")?)?;
        for p in &deny_open {
            let md = fs::metadata(p).with_context(|| format!("stat {p}"))?;
            let key = InodeKey { dev: kdev(md.dev()), ino: md.ino() };
            files.insert(&key, &FileRule { cgroup_id: 0 }, 0)?;
        }
    }
    {
        let mut nets: LpmTrie<_, [u8; 4], NetRule> =
            LpmTrie::try_from(ebpf.map_mut("NET_DENY_V4").context("NET_DENY_V4 map")?)?;
        for (ip, port) in &deny_connect {
            nets.insert(&Key::new(32, *ip), &NetRule { port: *port, _pad: [0; 6] }, 0)?;
        }
    }

    let btf = Btf::from_sys_fs().context("kernel BTF (CONFIG_DEBUG_INFO_BTF)")?;
    for (prog, hook) in [("lsmpol_open", "file_open"), ("lsmpol_connect", "socket_connect")] {
        let p: &mut Lsm = ebpf.program_mut(prog).context(prog)?.try_into()?;
        p.load(hook, &btf).with_context(|| format!("load {prog}"))?;
        p.attach().with_context(|| format!("attach {prog}"))?;
    }
    println!("attached ({}); Ctrl-C to detach", if enforce { "enforce" } else { "audit" });

    let mut rb = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map")?)?;
    loop {
        while let Some(item) = rb.next() {
            if item.len() < core::mem::size_of::<Event>() {
                continue;
            }
            // SAFETY: Event is Pod; read_unaligned copes with any alignment.
            let e: Event = unsafe { core::ptr::read_unaligned(item.as_ptr().cast()) };
            if e.hook == HOOK_OPEN {
                println!("open    tgid={} cgroup={} dev={}:{} ino={} ret={}",
                         e.tgid, e.cgroup_id, e.dev >> 20, e.dev & 0xfffff, e.ino, e.verdict);
            } else {
                let a = e.addr_v4;
                println!("connect tgid={} cgroup={} daddr={}.{}.{}.{} dport={} ret={}",
                         e.tgid, e.cgroup_id, a[0], a[1], a[2], a[3], e.port, e.verdict);
            }
        }
        // Simple polling keeps the example free of an async runtime; RingBuf
        // implements AsFd, so epoll/tokio::AsyncFd can replace this sleep.
        thread::sleep(Duration::from_millis(200));
    }
}
