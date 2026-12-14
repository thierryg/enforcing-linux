"""Network checks (SPEC §20.3). Mirrors scripts/network/network-audit.sh."""
from __future__ import annotations

import os
import re
from typing import List, Tuple

from .engine import Context, Outcome, check, skip_root
from .host import Unreadable
from .model import CheckDef, Status

IFF_PROMISC = 0x100


def _ifaces(ctx: Context) -> List[str]:
    return ctx.host.listdir("/sys/class/net")


def _first(ctx: Context, p: str, default: str = "") -> str:
    try:
        v = ctx.host.read_first(p)
    except Unreadable:
        return default
    return default if v is None else v


@check("NET-001")
def net_001(ctx: Context, c: CheckDef) -> Outcome:
    ifs = _ifaces(ctx)
    if not ifs:
        return Status.SKIPPED, "/sys/class/net unavailable"
    return Status.INFO, f"{len(ifs)} interfaces: " + " ".join(f"{i}({_first(ctx, f'/sys/class/net/{i}/operstate', '?')})" for i in ifs)


@check("NET-002")
def net_002(ctx: Context, c: CheckDef) -> Outcome:
    ifs = _ifaces(ctx)
    if not ifs:
        return Status.SKIPPED, "/sys/class/net unavailable"
    promisc, bridged = [], []
    for i in ifs:
        try:
            fl = int(_first(ctx, f"/sys/class/net/{i}/flags", "0"), 0)
        except ValueError:
            fl = 0
        if fl & IFF_PROMISC:
            (bridged if ctx.host.exists(f"/sys/class/net/{i}/brport") else promisc).append(i)
    note = ""
    if bridged:
        shown = " ".join(bridged[:6]) + (f" ... (+{len(bridged) - 6} more)" if len(bridged) > 6 else "")
        note = f" ({len(bridged)} bridge ports promiscuous by design: {shown})"
    if not promisc:
        return Status.PASS, f"no promiscuous non-bridge interfaces{note}"
    return Status.WARN, f"promiscuous: {' '.join(promisc)}{note}"


@check("NET-003")
def net_003(ctx: Context, c: CheckDef) -> Outcome:
    v4 = ctx.host.run(["ip", "-4", "route", "show", "table", "all"])
    if v4 is None:
        return Status.SKIPPED, "ip (iproute2) not installed"
    v6 = ctx.host.run(["ip", "-6", "route", "show", "table", "all"]) or ""
    n4 = len([ln for ln in v4.splitlines() if not re.match(r"(local|broadcast)", ln)])
    n6 = len([ln for ln in v6.splitlines() if not re.match(r"(local|multicast)", ln)])

    def defaults(fam: str) -> str:
        out = ctx.host.run(["ip", fam, "route", "show", "default"]) or ""
        return " ".join(f"{p[2]}@{p[4]}" for p in (ln.split() for ln in out.splitlines()) if len(p) > 4) or "none"

    return Status.INFO, f"IPv4 routes: {n4} (default via {defaults('-4')}); IPv6 routes: {n6} (default via {defaults('-6')})"


@check("NET-004")
def net_004(ctx: Context, c: CheckDef) -> Outcome:
    if not ctx.host.is_root:
        return skip_root("reading the nftables ruleset needs CAP_NET_ADMIN")
    rs = ctx.host.run(["nft", "-a", "list", "ruleset"])
    if rs is None:
        return Status.SKIPPED, "nft not installed"
    if not rs.strip():
        return Status.FAIL, "nftables ruleset is empty"
    if any("hook input" in ln and "policy drop" in ln for ln in rs.splitlines()):
        return Status.PASS, "an input-hook chain has policy drop"
    if "hook input" in rs and re.search(r"^\s*(drop|reject)", rs, re.M):
        return Status.WARN, "input chain exists with explicit drop/reject rules but policy accept"
    return Status.FAIL, "no input-hook chain with a drop policy"


@check("NET-005")
def net_005(ctx: Context, c: CheckDef) -> Outcome:
    if not ctx.host.is_root:
        return skip_root("listing iptables rules needs CAP_NET_ADMIN")
    legacy = (ctx.host.run(["iptables-legacy-save"]) or "").count("\n-A")
    nft = (ctx.host.run(["nft", "list", "ruleset"]) or "").count("chain ")
    if legacy > 0 and nft > 0:
        return Status.FAIL, f"iptables-legacy has {legacy} rules and nftables has {nft} chains"
    return Status.PASS, f"single backend in use (legacy rules: {legacy}, nft chains: {nft})"


def parse_proc_net(text: str, proto: str) -> List[Tuple[str, int]]:
    """Return (proto, port) for wildcard listeners in a /proc/net/{tcp,udp}[6] table."""
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 4 or ":" not in f[1]:
            continue
        addr, port = f[1].split(":")
        state = f[3]
        listening = (proto.startswith("tcp") and state == "0A") or (proto.startswith("udp") and state == "07")
        if listening and set(addr) == {"0"}:
            out.append((proto, int(port, 16)))
    return out


@check("NET-006")
def net_006(ctx: Context, c: CheckDef) -> Outcome:
    found = set()
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        try:
            t = ctx.host.read_text(f"/proc/net/{proto}")
        except Unreadable:
            continue
        if t:
            found.update(parse_proc_net(t, proto))
    items = [f"{p}:{n}" for p, n in sorted(found)]
    if not items:
        return Status.PASS, "no wildcard listeners"
    shown = " ".join(items[:25]) + (f" ... (+{len(items) - 25} more)" if len(items) > 25 else "")
    return Status.WARN, f"wildcard listeners: {shown}"


@check("NET-007")
def net_007(ctx: Context, c: CheckDef) -> Outcome:
    try:
        cnt = ctx.host.sysctl("net.netfilter.nf_conntrack_count")
        mx = ctx.host.sysctl("net.netfilter.nf_conntrack_max")
    except Unreadable:
        return skip_root("conntrack sysctls unreadable")
    if cnt is None:
        return Status.NA, "conntrack not loaded"
    m = int(mx or 0)
    if m <= 0:
        return Status.SKIPPED, "nf_conntrack_max unreadable"
    pct = int(cnt) * 100 // m
    st = Status.FAIL if pct >= 80 else Status.PASS
    return st, f"conntrack {cnt}/{m} entries ({pct}%)"


@check("NET-008")
def net_008(ctx: Context, c: CheckDef) -> Outcome:
    named = " ".join(ln.split()[0] for ln in (ctx.host.run(["ip", "netns", "list"]) or "").splitlines() if ln.strip())
    ids = set()
    for pid in ctx.host.listdir("/proc"):
        if pid.isdigit():
            try:
                ids.add(os.readlink(ctx.host.path(f"/proc/{pid}/ns/net")))
            except OSError:
                pass
    note = "" if ctx.host.is_root else f" (only namespaces of processes readable by uid {ctx.host.uid})"
    return Status.INFO, f"named: {named or 'none'}; distinct visible: {len(ids)}{note}"


@check("NET-009")
def net_009(ctx: Context, c: CheckDef) -> Outcome:
    out = ctx.host.run(["ip", "-d", "-o", "link", "show"])
    if out is None:
        return Status.SKIPPED, "ip not installed"
    hits = []
    for ln in out.splitlines():
        if re.search(r"prog/xdp|xdpgeneric|xdpdrv|xdpoffload|xdp ", ln):
            name = ln.split(": ")[1].split("@")[0] if ": " in ln else "?"
            m = re.search(r"prog/xdp[a-z]* id \d+", ln)
            hits.append(f"{name}({m.group(0) if m else ''})")
    if not hits:
        return Status.PASS, "no XDP programs attached"
    return Status.INFO, "XDP attached: " + " ".join(hits)


@check("NET-010")
def net_010(ctx: Context, c: CheckDef) -> Outcome:
    if not ctx.host.have("tc"):
        return Status.SKIPPED, "tc not installed"
    hits = []
    for i in _ifaces(ctx):
        f = (ctx.host.run(["tc", "filter", "show", "dev", i, "ingress"]) or "") + \
            (ctx.host.run(["tc", "filter", "show", "dev", i, "egress"]) or "")
        if f.strip():
            hits.append(f"{i}({f.count('bpf')} bpf)")
    if not hits:
        return Status.PASS, "no tc ingress/egress filters"
    return Status.INFO, "tc filters on: " + " ".join(hits)


@check("NET-011")
def net_011(ctx: Context, c: CheckDef) -> Outcome:
    if not ctx.host.is_root:
        return skip_root("bpftool prog needs CAP_BPF/CAP_SYS_ADMIN")
    out = ctx.host.run(["bpftool", "prog", "show"])
    if out is None:
        return Status.SKIPPED, "bpftool not installed"
    progs = [ln.split()[1] for ln in out.splitlines() if re.match(r"^\d+:", ln) and len(ln.split()) > 1]
    types = {}
    for t in progs:
        types[t] = types.get(t, 0) + 1
    return Status.INFO, f"{len(progs)} BPF programs: " + (" ".join(f"{k}={v}" for k, v in sorted(types.items())) or "none")
