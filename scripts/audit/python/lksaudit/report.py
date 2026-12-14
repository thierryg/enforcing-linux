"""Report rendering (text, JSON, CSV) and minimal JSON-schema validation."""
from __future__ import annotations

import csv
import io
import json
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .detect import Platform
from .model import Result, Status, Summary

SCHEMA_PATH = Path(__file__).resolve().parent / "schema" / "report.schema.json"
DISCLAIMER = ("The score is an operational indicator for trend tracking, not a certification "
              "or a compliance result.")


def build_report(platform: Platform, results: List[Result], summary: Summary,
                 hostname: Optional[str] = None, generated_at: Optional[str] = None) -> Dict[str, Any]:
    return {
        "schema_version": "1.0",
        "tool": {"name": "lks-audit", "implementation": "python", "version": __version__},
        "generated_at": generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": {
            "hostname": hostname if hostname is not None else socket.gethostname(),
            "distro_id": platform.distro_id,
            "distro_name": platform.distro_name,
            "distro_version": platform.distro_version,
            "family": platform.family,
            "pkg_manager": platform.pkg_manager,
            "init": platform.init,
            "virt": platform.virt,
            "kernel_release": platform.kernel_release,
            "arch": platform.arch,
            "lsm": platform.lsm,
            "privileged": platform.privileged,
        },
        "summary": summary.to_dict(),
        "results": [r.to_dict() for r in results],
    }


def render_json(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def render_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["id", "module", "severity", "status", "title", "detail", "remediation", "references"])
    for r in report["results"]:
        w.writerow([r["id"], r["module"], r["severity"], r["status"], r["title"], r["detail"],
                    r["remediation"], ";".join(r["references"])])
    return buf.getvalue()


def render_text(report: Dict[str, Any], quiet: bool = False, verbose: int = 0) -> str:
    h, s = report["host"], report["summary"]
    out = [f"Linux Kernel Security audit (lks-audit {report['tool']['version']}, python implementation)",
           f"Host: {h['hostname']} | {h['distro_name']} | kernel {h['kernel_release']} {h['arch']} | "
           f"LSM: {h['lsm']} | privileged: {str(h['privileged']).lower()}",
           f"Generated: {report['generated_at']}"]
    last = None
    for r in report["results"]:
        if quiet and r["status"] not in ("FAIL", "WARN", "ERROR"):
            continue
        if r["module"] != last:
            out.append(f"\n== {r['module']} ==")
            last = r["module"]
        out.append(f"{r['status']:<8} {r['id']:<8} {r['severity']:<7} {r['title']}")
        out.append(" " * 26 + r["detail"])
        if r["status"] in ("FAIL", "WARN") and (verbose or r["status"] == "FAIL"):
            out.append(" " * 26 + "fix: " + r["remediation"])
            if verbose:
                out.append(" " * 26 + "why: " + r["rationale"])
                out.append(" " * 26 + "ref: " + ";".join(r["references"]))
    out.append("\n== summary ==")
    out.append(f"checks {s['total']}: PASS {s['pass']}, FAIL {s['fail']}, WARN {s['warn']}, INFO {s['info']}, "
               f"SKIPPED {s['skipped']}, N/A {s['na']}, ERROR {s['error']}")
    out.append(f"security score: {s['score']}/100 (coverage {s['coverage']}% of weighted checks)")
    out.append(DISCLAIMER)
    if s["skipped"] and not h["privileged"]:
        out.append("Some checks were SKIPPED because they need root; re-run as root for full coverage.")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------- validation --
def _type_ok(value: Any, t: Any) -> bool:
    types = t if isinstance(t, list) else [t]
    for ty in types:
        if ty == "object" and isinstance(value, dict):
            return True
        if ty == "array" and isinstance(value, list):
            return True
        if ty == "string" and isinstance(value, str):
            return True
        if ty == "boolean" and isinstance(value, bool):
            return True
        if ty == "integer" and isinstance(value, int) and not isinstance(value, bool):
            return True
        if ty == "number" and isinstance(value, (int, float)) and not isinstance(value, bool):
            return True
        if ty == "null" and value is None:
            return True
    return False


def validate(instance: Any, schema: Optional[Dict[str, Any]] = None, path: str = "$") -> List[str]:
    """Validate against the subset of JSON Schema used by report.schema.json
    (type, required, properties, additionalProperties=false, items, enum, minimum, maximum, pattern).
    Returns a list of error strings (empty = valid). No third-party dependency."""
    import re

    if schema is None:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    errs: List[str] = []
    if "type" in schema and not _type_ok(instance, schema["type"]):
        return [f"{path}: expected {schema['type']}, got {type(instance).__name__}"]
    if "enum" in schema and instance not in schema["enum"]:
        errs.append(f"{path}: {instance!r} not in {schema['enum']}")
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errs.append(f"{path}: {instance} < {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errs.append(f"{path}: {instance} > {schema['maximum']}")
    if isinstance(instance, str) and "pattern" in schema and not re.search(schema["pattern"], instance):
        errs.append(f"{path}: {instance!r} does not match {schema['pattern']}")
    if isinstance(instance, dict):
        for k in schema.get("required", []):
            if k not in instance:
                errs.append(f"{path}: missing required '{k}'")
        props = schema.get("properties", {})
        for k, v in instance.items():
            if k in props:
                errs.extend(validate(v, props[k], f"{path}.{k}"))
            elif schema.get("additionalProperties") is False:
                errs.append(f"{path}: unexpected property '{k}'")
    if isinstance(instance, list) and "items" in schema:
        for i, v in enumerate(instance):
            errs.extend(validate(v, schema["items"], f"{path}[{i}]"))
    return errs


STATUSES = [s.value for s in Status]
