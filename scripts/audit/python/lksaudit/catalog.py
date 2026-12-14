"""Loader for the shared check catalog (scripts/audit/catalog.psv)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .model import CheckDef, Severity

DEFAULT_CATALOG = Path(__file__).resolve().parent.parent.parent / "catalog.psv"


def load_catalog(path: Optional[os.PathLike] = None) -> List[CheckDef]:
    """Parse catalog.psv. Raises ValueError on malformed rows."""
    p = Path(path) if path else DEFAULT_CATALOG
    out: List[CheckDef] = []
    seen: set = set()
    with p.open(encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            f = line.split("|")
            if len(f) != 10:
                raise ValueError(f"{p}:{lineno}: expected 10 fields, got {len(f)}")
            if f[0] in seen:
                raise ValueError(f"{p}:{lineno}: duplicate id {f[0]}")
            seen.add(f[0])
            out.append(
                CheckDef(
                    id=f[0],
                    module=f[1],
                    severity=Severity(f[2]),
                    needs_root=f[3],
                    kind=f[4],
                    param=f[5],
                    title=f[6],
                    rationale=f[7],
                    remediation=f[8],
                    references=[r for r in f[9].split(";") if r],
                )
            )
    return out


@dataclass
class Param:
    """Parsed `param` column: "<key> <op> <value>;arch=..;minver=..;maxver=..;family=..;alt=.."."""

    key: str
    op: str
    value: str
    arch: Optional[str] = None
    minver: Optional[str] = None
    maxver: Optional[str] = None
    family: Optional[str] = None
    alt: Optional[str] = None


def parse_param(param: str) -> Param:
    parts = param.split(";")
    expr = parts[0].split()
    if len(expr) == 2 and expr[1] == "unset":
        key, op, value = expr[0], "unset", ""
    elif len(expr) == 3:
        key, op, value = expr
    else:
        raise ValueError(f"bad param expression: {param!r}")
    extras: Dict[str, str] = {}
    for item in parts[1:]:
        if "=" in item:
            k, v = item.split("=", 1)
            extras[k] = v
    return Param(key, op, value, extras.get("arch"), extras.get("minver"),
                 extras.get("maxver"), extras.get("family"), extras.get("alt"))


def version_tuple(v: str) -> Tuple[int, ...]:
    out = []
    for piece in v.split("."):
        num = ""
        for ch in piece:
            if ch.isdigit():
                num += ch
            else:
                break
        out.append(int(num) if num else 0)
    return tuple(out)


def ver_ge(a: str, b: str) -> bool:
    ta, tb = version_tuple(a), version_tuple(b)
    n = max(len(ta), len(tb))
    return ta + (0,) * (n - len(ta)) >= tb + (0,) * (n - len(tb))


def compare(value: str, op: str, expected: str) -> bool:
    if op == "==":
        return value == expected
    if op == "!=":
        return value != expected
    if op in (">=", "<="):
        try:
            v, e = int(value), int(expected)
        except ValueError:
            return False
        return v >= e if op == ">=" else v <= e
    if op == "in":
        return value in expected.split(",")
    return False
