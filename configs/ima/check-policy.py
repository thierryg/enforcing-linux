#!/usr/bin/env python3
"""Offline syntax checker for IMA policy files.

Checks each rule against the grammar of Documentation/ABI/testing/ima_policy
(kernel 6.12 baseline). It is a lint, not the kernel parser: the kernel's
ima_parse_rule() (security/integrity/ima/ima_policy.c) remains authoritative,
and also rejects combinations this script does not model.

Usage: check-policy.py FILE [FILE...]     exit 0 = clean, 1 = errors found
"""
from __future__ import annotations

import re
import sys

ACTIONS = {"measure", "dont_measure", "appraise", "dont_appraise",
           "audit", "dont_audit", "hash", "dont_hash"}
FUNCS = {"FILE_CHECK", "PATH_CHECK", "MMAP_CHECK", "MMAP_CHECK_REQPROT", "BPRM_CHECK",
         "CREDS_CHECK", "MODULE_CHECK", "FIRMWARE_CHECK", "KEXEC_KERNEL_CHECK",
         "KEXEC_INITRAMFS_CHECK", "POLICY_CHECK", "KEXEC_CMDLINE", "KEY_CHECK",
         "CRITICAL_DATA", "SETXATTR_CHECK", "FILE_MMAP"}
MASKS = {"MAY_EXEC", "MAY_WRITE", "MAY_READ", "MAY_APPEND"}
TEMPLATES = {"ima", "ima-ng", "ima-ngv2", "ima-sig", "ima-sigv2", "ima-buf",
             "ima-modsig", "evm-sig"}
APPRAISE_TYPES = {"imasig", "imasig|modsig", "sigv3"}
HASHES = {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "rmd160",
          "sm3", "streebog256", "streebog512", "wp512"}
HEX = re.compile(r"^0x[0-9a-fA-F]+$")
NUM = re.compile(r"^[0-9]+$")
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def check_option(key: str, val: str | None, action: str) -> str | None:
    """Return an error message, or None if the option is valid."""
    if key in {"permit_directio"}:
        return None if val is None else f"{key} takes no value"
    if val is None:
        return f"{key} needs a value"
    if key == "func":
        return None if val in FUNCS else f"unknown func {val}"
    if key == "mask":
        return None if val.lstrip("^") in MASKS else f"unknown mask {val}"
    if key == "fsmagic":
        return None if HEX.match(val) else "fsmagic must be hex (0x...)"
    if key == "fsuuid":
        return None if UUID.match(val) else "fsuuid must be a UUID"
    if key in {"fsname", "fs_subtype", "label", "keyrings"}:
        if key == "keyrings" and action != "measure":
            return "keyrings= is only valid with measure"
        return None
    if key in {"uid", "euid", "gid", "egid", "fowner", "fgroup", "pcr"}:
        return None if NUM.match(val) else f"{key} must be decimal"
    if key in {"subj_user", "subj_role", "subj_type", "obj_user", "obj_role", "obj_type"}:
        return None
    if key == "template":
        if action != "measure":
            return "template= is only valid with measure"
        return None if val in TEMPLATES else f"unknown template {val}"
    if key == "appraise_type":
        return None if val in APPRAISE_TYPES else f"unknown appraise_type {val}"
    if key == "appraise_flag":
        return None if val == "check_blacklist" else f"unknown appraise_flag {val}"
    if key == "appraise_algos":
        bad = [a for a in val.split(",") if a not in HASHES]
        return None if not bad else f"unknown hash(es) {bad}"
    if key == "digest_type":
        return None if val == "verity" else "digest_type must be verity"
    return f"unknown option {key}"


def check_file(path: str) -> int:
    errors = 0
    try:
        with open(path, encoding="ascii") as fh:
            lines = fh.readlines()
    except (OSError, UnicodeDecodeError) as exc:
        print(f"{path}: cannot read: {exc}")
        return 1
    for lineno, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        tokens = line.split()
        action = tokens[0]
        if action not in ACTIONS:
            print(f"{path}:{lineno}: unknown action {action!r}")
            errors += 1
            continue
        has_verity = False
        for tok in tokens[1:]:
            key, sep, val = tok.partition("=")
            if key.endswith((">", "<")):  # uid>, fowner< ... comparison operators
                key = key[:-1]
            err = check_option(key, val if sep else None, action)
            if err:
                print(f"{path}:{lineno}: {err}")
                errors += 1
            if key == "digest_type":
                has_verity = True
            if key == "appraise_type" and val == "sigv3" and not has_verity:
                print(f"{path}:{lineno}: appraise_type=sigv3 requires digest_type=verity before it")
                errors += 1
        if "appraise_type=imasig|modsig" in line and not re.search(
                r"func=(MODULE_CHECK|KEXEC_KERNEL_CHECK|KEXEC_INITRAMFS_CHECK)\b", line):
            print(f"{path}:{lineno}: modsig is only valid for MODULE_CHECK/KEXEC_KERNEL_CHECK/KEXEC_INITRAMFS_CHECK")
            errors += 1
    return errors


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    total = sum(check_file(p) for p in argv[1:])
    print(f"{total} error(s) in {len(argv) - 1} file(s)")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
