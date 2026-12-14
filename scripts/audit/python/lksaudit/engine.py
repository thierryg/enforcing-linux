"""Check registry, data-driven evaluators, runner and scoring."""
from __future__ import annotations

import fnmatch
import traceback
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from .catalog import Param, compare, parse_param, ver_ge
from .detect import Platform
from .host import Host, Unreadable
from .model import CheckDef, Result, Severity, Status, Summary

Outcome = Tuple[Status, str]


@dataclass
class Context:
    host: Host
    platform: Platform
    deep: bool = False
    scan_paths: List[str] = field(default_factory=lambda: "/bin /sbin /usr /lib /lib64 /opt /etc /var /srv /boot".split())


CheckFn = Callable[[Context, CheckDef], Outcome]
REGISTRY: Dict[str, CheckFn] = {}


def check(check_id: str) -> Callable[[CheckFn], CheckFn]:
    """Decorator registering a custom check implementation."""

    def deco(fn: CheckFn) -> CheckFn:
        if check_id in REGISTRY:
            raise RuntimeError(f"duplicate implementation for {check_id}")
        REGISTRY[check_id] = fn
        return fn

    return deco


def skip_root(why: str = "") -> Outcome:
    return Status.SKIPPED, "needs root" + (f": {why}" if why else "")


def constraints_ok(ctx: Context, p: Param) -> Optional[str]:
    """Return None when the check applies, else a reason string."""
    arch, kv = ctx.host.arch(), ctx.host.kernel_version()
    if p.arch and arch not in p.arch.split(","):
        return f"not applicable on {arch} (only {p.arch})"
    if p.minver and not ver_ge(kv, p.minver):
        return f"not applicable: kernel {kv} < {p.minver}"
    if p.maxver and ver_ge(kv, p.maxver):
        return f"not applicable: kernel {kv} >= {p.maxver} (option removed/superseded)"
    if p.family and ctx.platform.family not in p.family.split(","):
        return f"not applicable on family {ctx.platform.family} (only {p.family})"
    return None


def eval_sysctl(ctx: Context, c: CheckDef) -> Outcome:
    p = parse_param(c.param)
    why = constraints_ok(ctx, p)
    if why:
        return Status.NA, why
    try:
        val = ctx.host.sysctl(p.key)
    except Unreadable:
        return skip_root(f"{p.key} is mode 0600")
    if val is None:
        return Status.NA, f"{p.key} not present on this kernel"
    if compare(val, p.op, p.value):
        return Status.PASS, f"{p.key} = {val} (expected {p.op} {p.value})"
    if p.alt and compare(val, "in", p.alt):
        return Status.WARN, f"{p.key} = {val} (acceptable, but {p.op} {p.value} preferred)"
    return Status.FAIL, f"{p.key} = {val} (expected {p.op} {p.value})"


def eval_kconfig(ctx: Context, c: CheckDef) -> Outcome:
    p = parse_param(c.param)
    why = constraints_ok(ctx, p)
    if why:
        return Status.NA, why
    cfg = ctx.host.kconfig()
    if cfg is None:
        return Status.SKIPPED, "kernel config not available (/proc/config.gz, /boot/config-*)"
    sym = p.key
    if "/" in sym:  # renamed symbol: first defined wins
        cands = sym.split("/")
        sym = next((s for s in cands if s in cfg), cands[0])
    val = cfg.get(sym, "n")
    if p.op == "unset":
        if val == "n":
            return Status.PASS, f"{sym} is not set"
        return Status.FAIL, f"{sym}={val} (should not be set in production)"
    if compare(val, p.op, p.value):
        return Status.PASS, f"{sym}={val}"
    if p.alt and compare(val, "in", p.alt):
        return Status.WARN, f"{sym}={val} (acceptable; {p.value} preferred)"
    return Status.FAIL, f"{sym}={val} (expected {p.op} {p.value})"


def run_one(ctx: Context, c: CheckDef) -> Result:
    try:
        if c.kind == "sysctl":
            st, det = eval_sysctl(ctx, c)
        elif c.kind == "kconfig":
            st, det = eval_kconfig(ctx, c)
        elif c.kind == "custom":
            fn = REGISTRY.get(c.id)
            if fn is None:
                return Result(c, Status.ERROR, "no implementation")
            st, det = fn(ctx, c)
        else:
            return Result(c, Status.ERROR, f"unknown kind {c.kind!r}")
    except Unreadable as exc:
        st, det = skip_root(f"{exc} unreadable")
    except Exception as exc:  # pragma: no cover - defensive: never abort the whole audit
        st, det = Status.ERROR, f"{type(exc).__name__}: {exc} @ {traceback.format_exc(limit=1).splitlines()[-1]}"
    return Result(c, st, " ".join(str(det).split()))


def select(catalog: Iterable[CheckDef], modules: Optional[List[str]] = None,
           checks: Optional[List[str]] = None, exclude: Optional[List[str]] = None) -> List[CheckDef]:
    out = []
    for c in catalog:
        if modules and c.module not in modules:
            continue
        if checks and not any(fnmatch.fnmatchcase(c.id, pat) for pat in checks):
            continue
        if exclude and any(fnmatch.fnmatchcase(c.id, pat) for pat in exclude):
            continue
        out.append(c)
    return out


def run(ctx: Context, checks: Iterable[CheckDef]) -> List[Result]:
    return [run_one(ctx, c) for c in checks]


def summarize(results: List[Result]) -> Summary:
    """Same formula as scripts/reporting/render.sh (see docs/21-audit scoring)."""
    counts = {s.value: 0 for s in Status}
    earned = possible = lost = 0
    worst: Optional[Severity] = None
    for r in results:
        counts[r.status.value] += 1
        w = r.check.severity.weight
        if r.status == Status.PASS:
            earned += 2 * w
            possible += 2 * w
        elif r.status == Status.WARN:
            earned += w
            possible += 2 * w
        elif r.status == Status.FAIL:
            possible += 2 * w
            if worst is None or r.check.severity.rank > worst.rank:
                worst = r.check.severity
        elif r.status in (Status.SKIPPED, Status.ERROR):
            lost += 2 * w
    score = round(100.0 * earned / possible, 1) if possible else None
    coverage = round(100.0 * possible / (possible + lost), 1) if possible else 0.0
    return Summary(len(results), counts, score, coverage, worst.value if worst else "none")


def exit_code(summary: Summary, fail_on: str = "low") -> int:
    rank = {"none": -1, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    worst = rank[summary.worst_failed_severity]
    if worst < rank[fail_on]:
        return 0
    return 2 if worst >= 3 else 1
