#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
"""bpfmapctl.py — manage the pinned LPM blocklists of the eBPF firewall examples
from Python, with no third-party dependency (ctypes over the raw bpf(2) syscall).

Works with:
  examples/ebpf/xdp-01-blocklist   maps blocklist_v4 / blocklist_v6, value __u64 hits
  examples/ebpf/ctl-09-control-plane   maps block_v4 / block_v6, value {expires_ns, hits}

  bpfmapctl.py add  PINDIR CIDR [--ttl SECONDS]
  bpfmapctl.py del  PINDIR CIDR
  bpfmapctl.py list PINDIR
  bpfmapctl.py key  CIDR            # print the encoded LPM key (no privileges)

[ROOT REQUIRED: CAP_BPF while kernel.unprivileged_bpf_disabled != 0, plus file
permission on PINDIR] [LAB ONLY]
"""
from __future__ import annotations

import argparse
import ctypes
import ipaddress
import os
import platform
import struct
import sys
import time
from typing import Iterator, Optional

# include/uapi/linux/bpf.h: enum bpf_cmd
BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_UPDATE_ELEM = 2
BPF_MAP_DELETE_ELEM = 3
BPF_MAP_GET_NEXT_KEY = 4
BPF_OBJ_GET = 7
BPF_OBJ_GET_INFO_BY_FD = 15
BPF_ANY = 0
BPF_MAP_TYPE_LPM_TRIE = 11

SYS_BPF = {"x86_64": 321, "aarch64": 280}
ATTR_SIZE = 128  # larger than every attr used; trailing bytes must be zero

_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long


class BpfError(OSError):
    pass


def _sys_bpf(cmd: int, attr: "ctypes.Array[ctypes.c_char]") -> int:
    nr = SYS_BPF.get(platform.machine())
    if nr is None:
        raise BpfError(f"unsupported architecture {platform.machine()}")
    ret = _libc.syscall(nr, cmd, ctypes.byref(attr), ATTR_SIZE)
    if ret < 0:
        err = ctypes.get_errno()
        raise BpfError(err, os.strerror(err))
    return int(ret)


def _attr(fmt: str, *values: int) -> "ctypes.Array[ctypes.c_char]":
    buf = ctypes.create_string_buffer(ATTR_SIZE)
    struct.pack_into(fmt, buf, 0, *values)
    return buf


def obj_get(path: str) -> int:
    p = ctypes.create_string_buffer(path.encode())
    # struct { __aligned_u64 pathname; __u32 bpf_fd; __u32 file_flags; }
    return _sys_bpf(BPF_OBJ_GET, _attr("=QII", ctypes.addressof(p), 0, 0))


class MapInfo:
    def __init__(self, fd: int) -> None:
        info = ctypes.create_string_buffer(88)
        # struct { __u32 bpf_fd; __u32 info_len; __aligned_u64 info; }
        _sys_bpf(BPF_OBJ_GET_INFO_BY_FD,
                 _attr("=IIQ", fd, len(info), ctypes.addressof(info)))
        (self.type, self.id, self.key_size, self.value_size,
         self.max_entries, self.map_flags) = struct.unpack_from("=6I", info, 0)
        self.name = info.raw[24:40].split(b"\0", 1)[0].decode()


def _elem(cmd: int, fd: int, key: bytes, value: Optional["ctypes.Array[ctypes.c_char]"],
          flags: int = 0) -> None:
    k = ctypes.create_string_buffer(key, len(key))
    vaddr = ctypes.addressof(value) if value is not None else 0
    # struct { __u32 map_fd; __aligned_u64 key; __aligned_u64 value; __u64 flags; }
    _sys_bpf(cmd, _attr("=IxxxxQQQ", fd, ctypes.addressof(k), vaddr, flags))


def lpm_key(cidr: str) -> tuple[int, bytes]:
    """Return (family, key bytes): __u32 prefixlen (host order) + address (network order)."""
    net = ipaddress.ip_network(cidr, strict=False)
    return net.version, struct.pack("=I", net.prefixlen) + net.network_address.packed


def map_paths(pindir: str, version: int) -> list[str]:
    suffix = "v4" if version == 4 else "v6"
    return [os.path.join(pindir, f"{base}_{suffix}") for base in ("blocklist", "block")]


def open_lpm(pindir: str, version: int) -> tuple[int, MapInfo]:
    for path in map_paths(pindir, version):
        if os.path.exists(path):
            fd = obj_get(path)
            info = MapInfo(fd)
            if info.type != BPF_MAP_TYPE_LPM_TRIE:
                os.close(fd)
                raise BpfError(f"{path} is not an LPM trie (type {info.type})")
            return fd, info
    raise FileNotFoundError(f"no blocklist map for IPv{version} under {pindir}")


def encode_value(info: MapInfo, ttl: Optional[int]) -> "ctypes.Array[ctypes.c_char]":
    if info.value_size == 8:          # xdp-01: __u64 hit counter
        if ttl:
            raise BpfError("this map has no expiry field (xdp-01); omit --ttl")
        return ctypes.create_string_buffer(struct.pack("=Q", 0), 8)
    if info.value_size == 16:         # ctl-09: struct fw_block {expires_ns, hits}
        expires = 0
        if ttl:
            # CLOCK_MONOTONIC is the clock of bpf_ktime_get_ns().
            expires = time.clock_gettime_ns(time.CLOCK_MONOTONIC) + ttl * 1_000_000_000
        return ctypes.create_string_buffer(struct.pack("=QQ", expires, 0), 16)
    raise BpfError(f"unexpected value size {info.value_size}")


def iter_keys(fd: int, key_size: int) -> Iterator[bytes]:
    prev: Optional[bytes] = None
    while True:
        nxt = ctypes.create_string_buffer(key_size)
        k = ctypes.create_string_buffer(prev, key_size) if prev is not None else None
        kaddr = ctypes.addressof(k) if k is not None else 0
        try:
            _sys_bpf(BPF_MAP_GET_NEXT_KEY,
                     _attr("=IxxxxQQQ", fd, kaddr, ctypes.addressof(nxt), 0))
        except BpfError as e:
            if e.errno == 2:  # ENOENT: end of map
                return
            raise
        prev = nxt.raw
        yield prev


def cmd_add(args: argparse.Namespace) -> int:
    version, key = lpm_key(args.cidr)
    fd, info = open_lpm(args.pindir, version)
    try:
        _elem(BPF_MAP_UPDATE_ELEM, fd, key, encode_value(info, args.ttl), BPF_ANY)
    finally:
        os.close(fd)
    print(f"added {ipaddress.ip_network(args.cidr, strict=False)} to {info.name}")
    return 0


def cmd_del(args: argparse.Namespace) -> int:
    version, key = lpm_key(args.cidr)
    fd, info = open_lpm(args.pindir, version)
    try:
        _elem(BPF_MAP_DELETE_ELEM, fd, key, None)
    finally:
        os.close(fd)
    print(f"deleted {ipaddress.ip_network(args.cidr, strict=False)} from {info.name}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    for version in (4, 6):
        try:
            fd, info = open_lpm(args.pindir, version)
        except FileNotFoundError:
            continue
        try:
            for key in iter_keys(fd, info.key_size):
                val = ctypes.create_string_buffer(info.value_size)
                _elem(BPF_MAP_LOOKUP_ELEM, fd, key, val)
                plen = struct.unpack_from("=I", key)[0]
                addr = ipaddress.ip_address(key[4:4 + (4 if version == 4 else 16)])
                hits = struct.unpack_from("=Q", val.raw, info.value_size - 8)[0]
                print(f"{info.name} {addr}/{plen} hits={hits}")
        finally:
            os.close(fd)
    return 0


def cmd_key(args: argparse.Namespace) -> int:
    version, key = lpm_key(args.cidr)
    print(f"IPv{version} key: {key.hex(' ')}")
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("add"); p.add_argument("pindir"); p.add_argument("cidr")
    p.add_argument("--ttl", type=int, default=None, help="ban duration (ctl-09 maps only)")
    p.set_defaults(fn=cmd_add)
    p = sub.add_parser("del"); p.add_argument("pindir"); p.add_argument("cidr")
    p.set_defaults(fn=cmd_del)
    p = sub.add_parser("list"); p.add_argument("pindir"); p.set_defaults(fn=cmd_list)
    p = sub.add_parser("key"); p.add_argument("cidr"); p.set_defaults(fn=cmd_key)
    args = ap.parse_args(argv)
    try:
        return int(args.fn(args))
    except (BpfError, OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
