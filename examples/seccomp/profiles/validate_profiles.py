#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Validate (and optionally run under) the OCI seccomp profiles in ./oci/.

    python3 validate_profiles.py [--unistd PATH] [profile.json ...]
    python3 validate_profiles.py --run oci/custom-daemon.json -- ./custom-daemon/echod 8099

Static checks (no libseccomp needed):
  * JSON structure: defaultAction, architectures, syscalls[].names/action/args
  * every syscall name exists in the x86_64 syscall table (asm/unistd_64.h)
  * no name appears twice in the same rule
  * no syscall has BOTH an unconditional rule and conditional rules
    (libseccomp silently lets the unconditional one win)
  * no rule uses the default action (libseccomp rejects it with -EACCES)

Dynamic check (uses the runtime library libseccomp.so.2 through ctypes, which
is installed on almost every distribution even without the -dev package):
  * every rule is accepted by seccomp_rule_add_array() for every listed
    architecture, and the filter compiles (seccomp_export_bpf)
  * --run: set no_new_privs, load the profile into the current process the
    way runc does, then execvp() the command. This exercises the profile on
    the host without a container runtime.
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
DEFAULT_UNISTD = "/usr/include/x86_64-linux-gnu/asm/unistd_64.h"

ACTIONS = {
    "SCMP_ACT_KILL": 0x00000000, "SCMP_ACT_KILL_THREAD": 0x00000000,
    "SCMP_ACT_KILL_PROCESS": 0x80000000, "SCMP_ACT_TRAP": 0x00030000,
    "SCMP_ACT_ERRNO": 0x00050000, "SCMP_ACT_TRACE": 0x7FF00000,
    "SCMP_ACT_LOG": 0x7FFC0000, "SCMP_ACT_ALLOW": 0x7FFF0000,
    "SCMP_ACT_NOTIFY": 0x7FC00000,
}
OPS = {"SCMP_CMP_NE": 1, "SCMP_CMP_LT": 2, "SCMP_CMP_LE": 3, "SCMP_CMP_EQ": 4,
       "SCMP_CMP_GE": 5, "SCMP_CMP_GT": 6, "SCMP_CMP_MASKED_EQ": 7}
ARCH_TOKENS = {"SCMP_ARCH_X86_64": 0xC000003E, "SCMP_ARCH_AARCH64": 0xC00000B7,
               "SCMP_ARCH_X86": 0x40000003, "SCMP_ARCH_X32": 0x4000003E,
               "SCMP_ARCH_ARM": 0x40000028}


class ArgCmp(ctypes.Structure):
    _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_int),
                ("datum_a", ctypes.c_uint64), ("datum_b", ctypes.c_uint64)]


def load_table(path: str) -> set[str]:
    names: set[str] = set()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            m = re.match(r"#define __NR_(\w+)\s+\d+", line)
            if m:
                names.add(m.group(1))
    return names


def action_value(rule: dict[str, Any], key: str = "action") -> int:
    base = ACTIONS[rule[key]]
    if rule[key] == "SCMP_ACT_ERRNO":
        return base | (int(rule.get("errnoRet", rule.get("defaultErrnoRet", 1))) & 0xFFFF)
    return base


def static_check(path: Path, table: set[str]) -> list[str]:
    errs: list[str] = []
    prof = json.loads(path.read_text(encoding="utf-8"))
    for key in ("defaultAction", "architectures", "syscalls"):
        if key not in prof:
            errs.append(f"missing {key}")
    if errs:
        return errs
    if prof["defaultAction"] not in ACTIONS:
        errs.append(f"bad defaultAction {prof['defaultAction']}")
    for a in prof["architectures"]:
        if a not in ARCH_TOKENS:
            errs.append(f"unknown architecture {a}")
    default = {"action": prof["defaultAction"], "errnoRet": prof.get("defaultErrnoRet", 1)}
    unconditional: dict[str, int] = {}
    conditional: dict[str, int] = {}
    for i, r in enumerate(prof["syscalls"]):
        if r.get("action") not in ACTIONS:
            errs.append(f"rule {i}: bad action {r.get('action')}")
            continue
        names = r.get("names", [])
        if len(names) != len(set(names)):
            errs.append(f"rule {i}: duplicate names")
        if action_value(r) == action_value(default):
            errs.append(f"rule {i}: action equals defaultAction (libseccomp: -EACCES)")
        for a in r.get("args", []) or []:
            if a.get("op") not in OPS or not 0 <= int(a.get("index", -1)) <= 5:
                errs.append(f"rule {i}: bad arg {a}")
        idx = [a["index"] for a in r.get("args", []) or []]
        if len(idx) != len(set(idx)):
            errs.append(f"rule {i}: two comparisons on one argument (libseccomp: -EINVAL)")
        target = conditional if r.get("args") else unconditional
        for n in names:
            if n not in table:
                errs.append(f"rule {i}: '{n}' is not an x86_64 syscall")
            if not r.get("args") and n in unconditional:
                errs.append(f"rule {i}: '{n}' listed unconditionally twice")
            target[n] = i
    for n in sorted(set(unconditional) & set(conditional)):
        errs.append(f"'{n}' has an unconditional rule AND conditional rules "
                    "(conditional ones would be ignored)")
    return errs


def libseccomp() -> ctypes.CDLL | None:
    candidates = [ctypes.util.find_library("seccomp"), "libseccomp.so.2",
                  "/usr/lib/x86_64-linux-gnu/libseccomp.so.2", "/usr/lib64/libseccomp.so.2",
                  "/usr/lib/aarch64-linux-gnu/libseccomp.so.2", "/usr/lib/libseccomp.so.2"]
    lib = None
    for name in candidates:
        if not name:
            continue
        try:
            lib = ctypes.CDLL(name, use_errno=True)
            break
        except OSError:
            continue
    if lib is None:
        return None
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_arch_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.seccomp_arch_remove.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.seccomp_arch_native.restype = ctypes.c_uint32
    lib.seccomp_attr_set.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32]
    lib.seccomp_syscall_resolve_name_arch.argtypes = [ctypes.c_uint32, ctypes.c_char_p]
    lib.seccomp_rule_add_array.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int,
                                           ctypes.c_uint, ctypes.POINTER(ArgCmp)]
    lib.seccomp_export_bpf.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    return lib


def build(lib: ctypes.CDLL, prof: dict[str, Any], strict: bool = True) -> tuple[int, list[str]]:
    """Build a libseccomp context like runc does. Returns (ctx, warnings)."""
    warn: list[str] = []
    default = action_value({"action": prof["defaultAction"],
                            "errnoRet": prof.get("defaultErrnoRet", 1)})
    ctx = lib.seccomp_init(default)
    if not ctx:
        raise RuntimeError("seccomp_init failed")
    native = lib.seccomp_arch_native()
    tokens = [ARCH_TOKENS[a] for a in prof["architectures"]]
    for t in tokens:
        if t != native:
            rc = lib.seccomp_arch_add(ctx, t)
            if rc not in (0, -17):  # -EEXIST
                raise RuntimeError(f"seccomp_arch_add({t:#x}) = {rc}")
    if native not in tokens:
        lib.seccomp_arch_remove(ctx, native)
    # SCMP_FLTATR_CTL_NNP = 3: we set NNP ourselves with prctl in --run
    lib.seccomp_attr_set(ctx, 3, 0)
    for i, r in enumerate(prof["syscalls"]):
        act = action_value(r)
        args = r.get("args") or []
        arr = (ArgCmp * max(1, len(args)))()
        for j, a in enumerate(args):
            arr[j] = ArgCmp(a["index"], OPS[a["op"]], a["value"], a.get("valueTwo", 0))
        for n in r["names"]:
            resolvable = [t for t in tokens
                          if lib.seccomp_syscall_resolve_name_arch(t, n.encode()) >= 0]
            if not resolvable:
                warn.append(f"rule {i}: '{n}' unknown on all listed arches (skipped, as runc does)")
                continue
            nr = lib.seccomp_syscall_resolve_name_arch(native if native in resolvable
                                                       else resolvable[0], n.encode())
            rc = lib.seccomp_rule_add_array(ctx, act, nr, len(args), arr)
            if rc != 0:
                msg = f"rule {i}: seccomp_rule_add({n}) = {rc} ({os.strerror(-rc)})"
                if strict:
                    lib.seccomp_release(ctx)
                    raise RuntimeError(msg)
                warn.append(msg)
    return ctx, warn


def dynamic_check(lib: ctypes.CDLL, path: Path) -> tuple[list[str], list[str]]:
    prof = json.loads(path.read_text(encoding="utf-8"))
    try:
        ctx, warn = build(lib, prof)
    except RuntimeError as exc:
        return [str(exc)], []
    with tempfile.TemporaryFile() as tf:
        rc = lib.seccomp_export_bpf(ctx, tf.fileno())
        size = tf.tell()
    lib.seccomp_release(ctx)
    if rc != 0:
        return [f"seccomp_export_bpf = {rc}"], warn
    warn.insert(0, f"compiled to {size // 8} cBPF instructions for {len(prof['architectures'])} arch(es)")
    return [], warn


def run_under(profile: Path, cmd: list[str]) -> int:
    lib = libseccomp()
    if lib is None:
        print("libseccomp.so.2 not found", file=sys.stderr)
        return 125
    prof = json.loads(profile.read_text(encoding="utf-8"))
    ctx, warn = build(lib, prof)
    for w in warn:
        print(f"warning: {w}", file=sys.stderr)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        print("prctl(PR_SET_NO_NEW_PRIVS) failed", file=sys.stderr)
        return 125
    rc = lib.seccomp_load(ctx)
    if rc != 0:
        print(f"seccomp_load = {rc}", file=sys.stderr)
        return 125
    os.execvp(cmd[0], cmd)
    return 127  # not reached


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--unistd", default=DEFAULT_UNISTD, help="x86_64 asm/unistd_64.h")
    ap.add_argument("--run", metavar="PROFILE", help="load PROFILE then exec the command after --")
    ap.add_argument("profiles", nargs="*")
    ns, rest = ap.parse_known_args()
    if ns.run:
        if rest and rest[0] == "--":
            rest = rest[1:]
        cmd = rest or ns.profiles
        if not cmd:
            ap.error("--run needs a command after --")
        return run_under(Path(ns.run), cmd)
    table = load_table(ns.unistd)
    paths = [Path(p) for p in ns.profiles] or sorted((HERE / "oci").glob("*.json"))
    lib = libseccomp()
    bad = 0
    for p in paths:
        errs = static_check(p, table)
        info: list[str] = []
        if not errs and lib is not None:
            derrs, info = dynamic_check(lib, p)
            errs += derrs
        status = "FAIL" if errs else "ok"
        print(f"{p.name:28s} {status}")
        for e in errs:
            print(f"    error: {e}")
        for w in info:
            print(f"    {w}")
        bad += bool(errs)
    if lib is None:
        print("note: libseccomp.so.2 not found, dynamic checks skipped")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
