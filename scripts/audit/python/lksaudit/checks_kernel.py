"""Kernel checks (SPEC §20.1). Mirrors scripts/audit/kernel.sh."""
from __future__ import annotations

import re
from typing import List, Optional

from .catalog import version_tuple, ver_ge
from .engine import Context, Outcome, check, skip_root
from .host import Unreadable
from .model import CheckDef, Status

TAINT_DESC = [
    "P:proprietary module", "F:module force-loaded", "S:kernel running on out-of-spec system",
    "R:module force-unloaded", "M:machine check", "B:bad page", "U:user-requested taint",
    "D:kernel died (oops/BUG)", "A:ACPI table overridden", "W:kernel warning", "C:staging driver",
    "I:firmware bug workaround", "O:out-of-tree module", "E:unsigned module", "L:soft lockup",
    "K:live patched", "X:auxiliary (distro)", "T:built with struct randomization plugin", "N:in-kernel test",
]
# P F R D E: integrity-relevant taints -> FAIL; others WARN.
TAINT_FAIL_MASK = (1 << 0) | (1 << 1) | (1 << 3) | (1 << 7) | (1 << 13)

WEAKENING_PARAMS = set("""
mitigations=off nokaslr nopti pti=off nosmep nosmap noexec=off nospectre_v1 nospectre_v2 spectre_v2=off
spectre_v2_user=off spec_store_bypass_disable=off l1tf=off mds=off tsx_async_abort=off retbleed=off
selinux=0 apparmor=0 enforcing=0 security=none lsm= module.sig_enforce=0 lockdown=none init_on_alloc=0
slab_nomerge=0 page_poison=0 vsyscall=emulate debugfs=on iommu=off intel_iommu=off amd_iommu=off
randomize_kstack_offset=off kfence.sample_interval=0 nosmt=0 ima_appraise=off ima_appraise=fix evm=fix
integrity_audit=0 audit=0
""".split())


def taint_decode(t: int) -> str:
    return ", ".join(f"bit{i} {d}" for i, d in enumerate(TAINT_DESC) if (t >> i) & 1)


def _lsm(ctx: Context) -> str:
    try:
        return (ctx.host.read_first("/sys/kernel/security/lsm") or "").strip()
    except Unreadable:
        return ""


def _safe_first(ctx: Context, p: str) -> Optional[str]:
    try:
        return ctx.host.read_first(p)
    except Unreadable:
        return None


@check("KRN-001")
def krn_001(ctx: Context, c: CheckDef) -> Outcome:
    h = ctx.host
    return Status.INFO, f"release {h.kernel_release()} (upstream base {h.kernel_version()}) on {h.arch()}"


@check("KRN-002")
def krn_002(ctx: Context, c: CheckDef) -> Outcome:
    cfg = ctx.host.kconfig()
    if cfg is None:
        return Status.FAIL, f"no /proc/config.gz and no /boot/config-{ctx.host.kernel_release()}"
    return Status.PASS, f"config read from {ctx.host.kconfig_source} ({len(cfg)} symbols)"


def _kernel_sort_key(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v))


@check("KRN-003")
def krn_003(ctx: Context, c: CheckDef) -> Outcome:
    running = ctx.host.kernel_release()
    found: List[str] = []
    for name in ctx.host.listdir("/boot"):
        for pre in ("vmlinuz-", "vmlinux-", "kernel-"):
            if name.startswith(pre) and "rescue" not in name:
                found.append(name[len(pre):])
    if not found:
        found = ctx.host.listdir("/lib/modules")
    if not found:
        return Status.NA, "no installed kernel images found in /boot or /lib/modules (container or custom boot)"
    newest = max(found, key=_kernel_sort_key)
    if newest == running or _kernel_sort_key(running) >= _kernel_sort_key(newest):
        return Status.PASS, f"running {running} is the newest of {len(found)} installed kernel(s)"
    return Status.FAIL, f"running {running} but {newest} is installed: reboot pending"


@check("KRN-010")
def krn_010(ctx: Context, c: CheckDef) -> Outcome:
    lsm = _lsm(ctx)
    if not lsm:
        return Status.SKIPPED, "/sys/kernel/security/lsm not readable (securityfs not mounted?)"
    if set(lsm.split(",")) & {"selinux", "apparmor", "smack", "tomoyo"}:
        return Status.PASS, f"active LSMs: {lsm}"
    return Status.FAIL, f"no major (MAC) LSM active: {lsm}"


@check("KRN-011")
def krn_011(ctx: Context, c: CheckDef) -> Outcome:
    cmd = _safe_first(ctx, "/proc/cmdline") or ""
    over = [w for w in cmd.split() if w.split("=")[0] in ("lsm", "security", "selinux", "apparmor")]
    cfg = ctx.host.kconfig() or {}
    return Status.INFO, (f"order: {_lsm(ctx) or 'unknown'}; CONFIG_LSM={cfg.get('CONFIG_LSM', 'unknown')}; "
                         f"boot overrides: {' '.join(over) or 'none'}")


@check("KRN-012")
def krn_012(ctx: Context, c: CheckDef) -> Outcome:
    lsm = _lsm(ctx).split(",")
    enf = _safe_first(ctx, "/sys/fs/selinux/enforce")
    if "selinux" not in lsm and not enf:
        return Status.NA, "SELinux not active"
    if enf == "1":
        return Status.PASS, f"SELinux enforcing (policy {_safe_first(ctx, '/sys/fs/selinux/policyvers') or '?'})"
    if enf == "0":
        return Status.FAIL, "SELinux permissive: denials are logged but not enforced"
    return Status.WARN, "SELinux listed but /sys/fs/selinux/enforce unreadable (no policy loaded?)"


def _aa_profiles(ctx: Context) -> Optional[str]:
    try:
        return ctx.host.read_text("/sys/kernel/security/apparmor/profiles")
    except Unreadable:
        return None


@check("KRN-013")
def krn_013(ctx: Context, c: CheckDef) -> Outcome:
    lsm = _lsm(ctx).split(",")
    en = _safe_first(ctx, "/sys/module/apparmor/parameters/enabled")
    if "apparmor" not in lsm and en != "Y":
        return Status.NA, "AppArmor not active"
    prof = _aa_profiles(ctx)
    if prof is None:
        if ctx.host.is_root:
            return Status.WARN, "AppArmor enabled; profile list unreadable"
        return skip_root("AppArmor enabled; the profile list (and enforce/complain counts) is root-only")
    lines = [ln for ln in prof.splitlines() if ln.strip()]
    enforce = sum("(enforce)" in ln for ln in lines)
    complain = sum("(complain)" in ln for ln in lines)
    if not lines:
        return Status.FAIL, "AppArmor enabled but no profiles loaded"
    if enforce == 0:
        return Status.FAIL, f"{len(lines)} profiles, none enforcing ({complain} complain)"
    return Status.PASS, f"{len(lines)} profiles loaded: {enforce} enforce, {complain} complain"


@check("KRN-014")
def krn_014(ctx: Context, c: CheckDef) -> Outcome:
    lsm = _lsm(ctx).split(",")
    if _safe_first(ctx, "/sys/fs/selinux/enforce") == "1":
        return Status.PASS, "SELinux enforcing"
    if "apparmor" in lsm:
        prof = _aa_profiles(ctx)
        if prof:
            n = prof.count("(enforce)")
            if n:
                return Status.PASS, f"AppArmor with {n} enforced profiles"
        else:
            if ctx.host.is_root:
                return Status.WARN, "AppArmor active; no profile list"
            return skip_root("AppArmor active; enforced-profile count is root-only")
    if {"smack", "tomoyo"} & set(lsm):
        return Status.WARN, "Smack/TOMOYO active: verify policy mode manually"
    return Status.FAIL, f"no enforcing MAC policy found (LSMs: {','.join(lsm) or 'unknown'})"


@check("KRN-015")
def krn_015(ctx: Context, c: CheckDef) -> Outcome:
    v = _safe_first(ctx, "/sys/kernel/security/lockdown")
    if v is None:
        return Status.NA, "lockdown LSM not available"
    m = re.search(r"\[([a-z]+)\]", v)
    mode = m.group(1) if m else ""
    if mode in ("integrity", "confidentiality"):
        return Status.PASS, f"lockdown={mode}"
    if mode == "none":
        return Status.FAIL, f"lockdown=none (options: {v})"
    return Status.WARN, f"unrecognized lockdown state: {v}"


def _lsm_present(ctx: Context, name: str) -> Outcome:
    lsm = _lsm(ctx)
    if not lsm:
        return Status.SKIPPED, "LSM list unavailable"
    if name in lsm.split(","):
        return Status.PASS, f"{name} active"
    return Status.FAIL, f"{name} not in active LSM list"


@check("KRN-016")
def krn_016(ctx: Context, c: CheckDef) -> Outcome:
    return _lsm_present(ctx, "landlock")


@check("KRN-017")
def krn_017(ctx: Context, c: CheckDef) -> Outcome:
    return _lsm_present(ctx, "yama")


@check("KRN-020")
def krn_020(ctx: Context, c: CheckDef) -> Outcome:
    t = _safe_first(ctx, "/proc/sys/kernel/tainted")
    if not t or not t.isdigit():
        return Status.SKIPPED, "kernel.tainted unreadable"
    v = int(t)
    if v == 0:
        return Status.PASS, "kernel not tainted"
    st = Status.FAIL if v & TAINT_FAIL_MASK else Status.WARN
    return st, f"tainted={v}: {taint_decode(v)}"


def _module_taints(ctx: Context) -> dict:
    out = {}
    for m in ctx.host.listdir("/sys/module"):
        t = _safe_first(ctx, f"/sys/module/{m}/taint")
        if t is not None:
            out[m] = t
    return out


@check("KRN-021")
def krn_021(ctx: Context, c: CheckDef) -> Outcome:
    mods = ctx.host.read_text("/proc/modules")
    if mods is None:
        return Status.SKIPPED, "/proc/modules unreadable"
    n = len([ln for ln in mods.splitlines() if ln.strip()])
    oot = [m for m, t in _module_taints(ctx).items() if "O" in t]
    return Status.INFO, f"{n} modules loaded; out-of-tree: {' '.join(oot) or 'none'}"


@check("KRN-022")
def krn_022(ctx: Context, c: CheckDef) -> Outcome:
    unsigned = [m for m, t in _module_taints(ctx).items() if "E" in t]
    via = "taint"
    if not unsigned and ctx.host.have("modinfo"):
        via = "taint+modinfo"
        nosig = []
        for line in (ctx.host.read_text("/proc/modules") or "").splitlines():
            name = line.split(" ", 1)[0]
            fn = (ctx.host.run(["modinfo", "-F", "filename", name]) or "").strip()
            if not fn or fn == "(builtin)":
                continue
            if not (ctx.host.run(["modinfo", "-F", "sig_id", name]) or "").strip():
                nosig.append(name)
        if nosig:
            return Status.WARN, (f"no taint E, but modinfo shows no signature for: {' '.join(nosig)} "
                                 "(file may differ from loaded image)")
    if unsigned:
        return Status.FAIL, f"unsigned modules loaded: {' '.join(unsigned)}"
    return Status.PASS, f"no unsigned modules ({via})"


@check("KRN-023")
def krn_023(ctx: Context, c: CheckDef) -> Outcome:
    se = _safe_first(ctx, "/sys/module/module/parameters/sig_enforce")
    lock = _safe_first(ctx, "/sys/kernel/security/lockdown")
    cfg = (ctx.host.kconfig() or {}).get("CONFIG_MODULE_SIG_FORCE", "n")
    if se == "Y":
        return Status.PASS, f"module.sig_enforce=Y (CONFIG_MODULE_SIG_FORCE={cfg}, lockdown: {lock or 'n/a'})"
    if cfg == "y":
        return Status.PASS, "CONFIG_MODULE_SIG_FORCE=y"
    if lock and ("[integrity]" in lock or "[confidentiality]" in lock):
        return Status.PASS, "enforced by lockdown"
    if se is None and lock is None:
        return Status.SKIPPED, "cannot read sig_enforce or lockdown"
    return Status.FAIL, f"unsigned modules can be loaded (sig_enforce={se or '?'}, lockdown: {lock or 'n/a'})"


@check("KRN-030")
def krn_030(ctx: Context, c: CheckDef) -> Outcome:
    cmd = _safe_first(ctx, "/proc/cmdline")
    if cmd is None:
        return Status.SKIPPED, "/proc/cmdline unreadable"
    bad = [w for w in cmd.split() if w in WEAKENING_PARAMS]
    if bad:
        return Status.FAIL, "weakening parameters: " + " ".join(bad)
    return Status.PASS, f"no weakening parameters in: {cmd}"


@check("KRN-031")
def krn_031(ctx: Context, c: CheckDef) -> Outcome:
    d = "/sys/devices/system/cpu/vulnerabilities"
    names = ctx.host.listdir(d)
    if not names:
        return Status.NA, "no vulnerabilities directory (non-x86/arm64 or old kernel)"
    vuln = []
    for n in names:
        v = _safe_first(ctx, f"{d}/{n}") or ""
        if v.startswith("Vulnerable"):
            vuln.append(f"{n}: {v}")
    if vuln:
        return Status.FAIL, "; ".join(vuln)
    return Status.PASS, f"{len(names)} entries, none reports Vulnerable"


@check("KRN-060")
def krn_060(ctx: Context, c: CheckDef) -> Outcome:
    try:
        text = ctx.host.read_text("/proc/kallsyms")
    except Unreadable:
        return Status.PASS, "/proc/kallsyms not readable"
    if text is None:
        return Status.PASS, "/proc/kallsyms not present"
    if ctx.host.is_root:
        return Status.SKIPPED, "running as root: cannot judge unprivileged exposure (see KSC-003)"
    addr = ""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] in ("T", "t"):
            addr = parts[0]
            break
    if not addr:
        return Status.WARN, "kallsyms empty"
    if set(addr) == {"0"}:
        return Status.PASS, "kallsyms addresses zeroed for this user"
    return Status.FAIL, f"kernel text addresses visible to uid {ctx.host.uid} (e.g. {addr})"


@check("KRN-061")
def krn_061(ctx: Context, c: CheckDef) -> Outcome:
    mi = ctx.host.read_text("/proc/self/mountinfo") or ""
    if " - debugfs " not in mi:
        return Status.PASS, "debugfs not mounted"
    if ctx.host.is_root:
        return Status.WARN, "debugfs mounted (root view; check permissions for other users)"
    try:
        entries = ctx.host.listdir("/sys/kernel/debug")
    except Unreadable:
        entries = []
    if entries:
        return Status.FAIL, f"debugfs mounted and listable by uid {ctx.host.uid}"
    return Status.WARN, f"debugfs mounted but not accessible to uid {ctx.host.uid}"


@check("KRN-062")
def krn_062(ctx: Context, c: CheckDef) -> Outcome:
    if ctx.host.is_root:
        return Status.SKIPPED, "running as root: cannot judge unprivileged access"
    for d in ("/sys/kernel/tracing", "/sys/kernel/debug/tracing"):
        try:
            with open(ctx.host.path(d + "/trace"), "rb"):
                return Status.FAIL, f"{d}/trace readable by uid {ctx.host.uid}"
        except OSError:
            continue
    return Status.PASS, f"tracefs not readable by uid {ctx.host.uid}"


@check("KRN-063")
def krn_063(ctx: Context, c: CheckDef) -> Outcome:
    present = [d for d in ("/dev/mem", "/dev/kmem", "/dev/port") if ctx.host.exists(d)]
    cfg = ctx.host.kconfig() or {}
    sd, isd = cfg.get("CONFIG_STRICT_DEVMEM", "?"), cfg.get("CONFIG_IO_STRICT_DEVMEM", "?")
    if "/dev/kmem" in present:
        return Status.FAIL, "/dev/kmem present"
    if not present:
        return Status.PASS, "no raw memory devices"
    if sd == "y" and isd == "y":
        return Status.PASS, f"{' '.join(present)} present, STRICT_DEVMEM=y IO_STRICT_DEVMEM=y"
    if sd == "y":
        return Status.WARN, f"{' '.join(present)} present, STRICT_DEVMEM=y IO_STRICT_DEVMEM={isd}"
    return Status.FAIL, f"{' '.join(present)} present, STRICT_DEVMEM={sd}"


__all__ = ["taint_decode", "version_tuple", "ver_ge"]
