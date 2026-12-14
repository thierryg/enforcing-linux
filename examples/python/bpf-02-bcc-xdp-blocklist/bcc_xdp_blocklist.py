#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
"""bcc_xdp_blocklist.py — the xdp-01 IPv4 blocklist written with BCC.

BCC compiles the embedded C at runtime with its bundled LLVM, so the target needs
kernel headers (or BTF) and the full BCC toolchain at run time. That is the main
operational difference from libbpf + CO-RE, which ships a precompiled object.

  bcc_xdp_blocklist.py IFACE CIDR [CIDR...] [--skb]

[ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN (+ CAP_SYS_ADMIN on some BCC versions)] [LAB ONLY]
"""
from __future__ import annotations

import argparse
import ctypes
import ipaddress
import sys
import time
from typing import Any

BPF_TEXT = r"""
#include <uapi/linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>

struct lpm_key { u32 prefixlen; u32 addr; };
BPF_LPM_TRIE(blocklist, struct lpm_key, u64, 65536);
BPF_PERCPU_ARRAY(stats, u64, 2);            /* 0 pass, 1 drop */

int xdp_blocklist(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    struct iphdr *iph = data + sizeof(*eth);
    struct lpm_key key = { .prefixlen = 32 };
    u32 idx = 0;
    u64 *hits, *cnt;

    if ((void *)(iph + 1) > data_end || eth->h_proto != htons(ETH_P_IP))
        goto pass;
    key.addr = iph->saddr;
    hits = blocklist.lookup(&key);
    if (hits) {
        __sync_fetch_and_add(hits, 1);
        idx = 1;
        cnt = stats.lookup(&idx);
        if (cnt) *cnt += 1;
        return XDP_DROP;
    }
pass:
    cnt = stats.lookup(&idx);
    if (cnt) *cnt += 1;
    return XDP_PASS;
}
"""

XDP_FLAGS_SKB_MODE = 1 << 1
XDP_FLAGS_DRV_MODE = 1 << 2


class LpmKey(ctypes.Structure):
    _fields_ = [("prefixlen", ctypes.c_uint32), ("addr", ctypes.c_uint32)]


def make_key(cidr: str) -> LpmKey:
    net = ipaddress.IPv4Network(cidr, strict=False)
    # addr must hold the network-order bytes: reinterpret the packed bytes natively.
    return LpmKey(net.prefixlen, int.from_bytes(net.network_address.packed, sys.byteorder))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="BCC XDP IPv4 blocklist")
    ap.add_argument("iface")
    ap.add_argument("cidr", nargs="+")
    ap.add_argument("--skb", action="store_true", help="generic (skb) XDP mode")
    args = ap.parse_args(argv)
    keys = [make_key(c) for c in args.cidr]          # validate before loading

    try:
        from bcc import BPF  # type: ignore[import-not-found]
    except ImportError:
        print("error: BCC Python bindings not installed (see README)", file=sys.stderr)
        return 1

    flags = XDP_FLAGS_SKB_MODE if args.skb else XDP_FLAGS_DRV_MODE
    b: Any = BPF(text=BPF_TEXT)
    fn = b.load_func("xdp_blocklist", BPF.XDP)
    table = b.get_table("blocklist")
    for k in keys:
        table[k] = ctypes.c_uint64(0)
    b.attach_xdp(args.iface, fn, flags)
    print(f"attached to {args.iface}; Ctrl-C to detach", file=sys.stderr)
    try:
        while True:
            time.sleep(2)
            stats = b.get_table("stats")
            pas = sum(stats[ctypes.c_int(0)])
            drop = sum(stats[ctypes.c_int(1)])
            print(f"pass={pas} drop={drop}", flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        b.remove_xdp(args.iface, flags)
    return 0


if __name__ == "__main__":
    sys.exit(main())
