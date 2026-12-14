"""Command-line interface for lksaudit (options mirror scripts/audit/lks-audit)."""
from __future__ import annotations

import argparse
import json
import logging
import sys
from typing import List, Optional

from . import __version__, checks_kernel, checks_network, checks_system  # noqa: F401  (register checks)
from .catalog import load_catalog
from .detect import detect
from .engine import Context, exit_code, run, select, summarize
from .host import Host
from .report import build_report, render_csv, render_json, render_text, validate

LOG = logging.getLogger("lksaudit")


def _split(v: Optional[str]) -> Optional[List[str]]:
    return [x.strip() for x in v.split(",") if x.strip()] if v else None


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="lksaudit", description="Read-only Linux kernel/system security audit "
                                "(Python implementation of lks-audit). The score is an operational "
                                "indicator, not a certification.")
    p.add_argument("-m", "--modules", help="comma list: kernel,system,network")
    p.add_argument("-c", "--checks", help="comma list of ids or globs (KSC-*)")
    p.add_argument("-x", "--exclude", help="comma list of ids or globs to skip")
    p.add_argument("-f", "--format", choices=["text", "json", "csv"], default="text")
    p.add_argument("-o", "--output", help="write the report to this file")
    p.add_argument("-l", "--log", help="append a log to this file")
    p.add_argument("-v", "--verbose", action="count", default=0)
    p.add_argument("-q", "--quiet", action="store_true")
    p.add_argument("--deep", action="store_true", help="run slow checks (package verification)")
    p.add_argument("--scan-paths", help="space-separated directories for filesystem scans")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], default="low")
    p.add_argument("--list", action="store_true", help="print the catalog and exit")
    p.add_argument("--unprivileged", action="store_true", help="behave as non-root even as uid 0")
    p.add_argument("--root", default="", help="read /proc,/sys,/etc below this directory (fixtures)")
    p.add_argument("--kernel-release", help="override uname -r (tests)")
    p.add_argument("--catalog", help="alternative catalog.psv")
    p.add_argument("--validate", metavar="REPORT", help="validate a JSON report against the schema and exit")
    p.add_argument("--version", action="version", version=f"lksaudit {__version__}")
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    a = parse_args(argv)
    level = logging.WARNING if a.quiet else (logging.DEBUG if a.verbose >= 2 else
                                             logging.INFO if a.verbose else logging.WARNING)
    handlers: List[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    if a.log:
        try:
            handlers.append(logging.FileHandler(a.log))
        except OSError as exc:
            print(f"lksaudit: cannot write log {a.log}: {exc}", file=sys.stderr)
            return 4
    logging.basicConfig(level=level, format="%(asctime)s [%(levelname)s] %(message)s", handlers=handlers)

    if a.validate:
        try:
            with open(a.validate, encoding="utf-8") as fh:
                errs = validate(json.load(fh))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"lksaudit: {exc}", file=sys.stderr)
            return 4
        for e in errs:
            print(e)
        print("valid" if not errs else f"{len(errs)} error(s)")
        return 0 if not errs else 1

    try:
        catalog = load_catalog(a.catalog)
    except (OSError, ValueError) as exc:
        print(f"lksaudit: {exc}", file=sys.stderr)
        return 4
    if a.list:
        for c in catalog:
            print(f"{c.id:<8} {c.module:<8} {c.severity.value:<8} {c.needs_root:<4} {c.title}")
        print(f"\n{len(catalog)} checks")
        return 0

    host = Host(root=a.root, kernel_release=a.kernel_release, force_unprivileged=a.unprivileged)
    platform = detect(host)
    ctx = Context(host=host, platform=platform, deep=a.deep)
    if a.scan_paths:
        ctx.scan_paths = a.scan_paths.split()
    chosen = select(catalog, _split(a.modules), _split(a.checks), _split(a.exclude))
    if not chosen:
        print("lksaudit: no checks selected", file=sys.stderr)
        return 3
    LOG.info("auditing %s (family %s), kernel %s, privileged=%s", platform.distro_name, platform.family,
             platform.kernel_release, platform.privileged)
    results = run(ctx, chosen)
    summary = summarize(results)
    report = build_report(platform, results, summary)
    LOG.info("score %s/100 coverage %s%%", summary.score, summary.coverage)
    text = {"json": render_json, "csv": render_csv}.get(a.format)
    out = text(report) if text else render_text(report, quiet=a.quiet, verbose=a.verbose)
    if a.output:
        try:
            with open(a.output, "w", encoding="utf-8") as fh:
                fh.write(out)
        except OSError as exc:
            print(f"lksaudit: cannot write {a.output}: {exc}", file=sys.stderr)
            return 4
    else:
        sys.stdout.write(out)
    return exit_code(summary, a.fail_on)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
