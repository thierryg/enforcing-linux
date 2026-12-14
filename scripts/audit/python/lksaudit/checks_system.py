"""System checks (SPEC §20.2). Mirrors scripts/audit/system.sh."""
from __future__ import annotations

import glob
import os
import re
import stat
import time
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Tuple

from .engine import Context, Outcome, check, skip_root
from .host import Unreadable
from .model import CheckDef, Status

SUID_EXPECTED = set("""
su sudo sudoedit passwd chsh chfn newgrp gpasswd mount umount fusermount fusermount3 pkexec ping ping6
traceroute6.iputils crontab at expiry chage unix_chkpwd pam_timestamp_check ssh-keysign ssh-agent
dbus-daemon-launch-helper polkit-agent-helper-1 Xorg.wrap write wall bsd-write mount.nfs mount.cifs ntfs-3g
staprun snap-confine utempter chromium-sandbox chrome-sandbox dotlockfile mlocate plocate locate lockdev
usernetctl newuidmap newgidmap userhelper grub2-set-bootflag pppd mail-lock mail-unlock mail-touchlock
lppasswd vmware-user-suid-wrapper Xorg qemu-bridge-helper ksu sg screen tmux
""".split())

ROOT_EQUIV_GROUPS = {"docker", "lxd", "disk", "libvirt", "kvm", "shadow", "incus-admin", "incus"}


def lst(items: List[str], n: int = 15) -> str:
    s = " ".join(items[:n])
    if len(items) > n:
        s += f" ... (+{len(items) - n} more)"
    return s


# ------------------------------------------------------------- fs scanner --
@dataclass
class ScanResult:
    suid: List[str] = field(default_factory=list)
    ww_files: List[str] = field(default_factory=list)
    ww_dirs_nosticky: List[str] = field(default_factory=list)
    unowned: List[str] = field(default_factory=list)
    denied: int = 0


_SCAN_CACHE: Dict[Tuple[str, ...], ScanResult] = {}


def _known_ids() -> Tuple[set, set]:
    import grp
    import pwd
    return {p.pw_uid for p in pwd.getpwall()}, {g.gr_gid for g in grp.getgrall()}


def scan(ctx: Context) -> ScanResult:
    """Single walk over scan paths (same filesystem per root), cached per run."""
    roots = tuple(str(ctx.host.path(p)) for p in ctx.scan_paths)
    if roots in _SCAN_CACHE:
        return _SCAN_CACHE[roots]
    res = ScanResult()
    uids, gids = _known_ids() if ctx.host.is_live else (set(), set())
    seen_dev_ino = set()
    prune = {"proc", "sys", "dev", "run"}

    def onerror(err: OSError) -> None:
        res.denied += 1

    for root in roots:
        if not os.path.isdir(root) or os.path.islink(root):
            continue
        try:
            rdev = os.lstat(root).st_dev
        except OSError:
            continue
        for dirpath, dirnames, filenames in os.walk(root, onerror=onerror):
            keep = []
            for d in dirnames:
                full = os.path.join(dirpath, d)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if d in prune or st.st_dev != rdev or stat.S_ISLNK(st.st_mode):
                    continue
                if (st.st_dev, st.st_ino) in seen_dev_ino:
                    continue
                seen_dev_ino.add((st.st_dev, st.st_ino))
                keep.append(d)
                _classify(res, full, st, uids, gids, ctx)
            dirnames[:] = keep
            for f in filenames:
                full = os.path.join(dirpath, f)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                _classify(res, full, st, uids, gids, ctx)
    _SCAN_CACHE[roots] = res
    return res


def _classify(res: ScanResult, path: str, st: os.stat_result, uids: set, gids: set, ctx: Context) -> None:
    m = st.st_mode
    rel = path[len(ctx.host.root):] if ctx.host.root else path
    if stat.S_ISREG(m):
        if m & (stat.S_ISUID | stat.S_ISGID):
            res.suid.append(rel)
        if m & stat.S_IWOTH:
            res.ww_files.append(rel)
    elif stat.S_ISDIR(m):
        if m & stat.S_IWOTH and not m & stat.S_ISVTX:
            res.ww_dirs_nosticky.append(rel)
    if uids and (st.st_uid not in uids or st.st_gid not in gids):
        res.unowned.append(rel)


def partial_note(res: ScanResult) -> str:
    return f" [partial: {res.denied} unreadable paths, run as root for full coverage]" if res.denied else ""


# --------------------------------------------------------------- accounts --
def _rows(ctx: Context, path: str) -> Optional[List[List[str]]]:
    t = ctx.host.read_text(path)
    if t is None:
        return None
    return [ln.split(":") for ln in t.splitlines() if ln and not ln.startswith("#")]


def _dups(rows: List[List[str]], idx: int) -> List[str]:
    c: Dict[str, int] = {}
    for r in rows:
        if len(r) > 2:
            c[r[idx]] = c.get(r[idx], 0) + 1
    return sorted(k for k, v in c.items() if v > 1)


@check("SYS-001")
def sys_001(ctx: Context, c: CheckDef) -> Outcome:
    rows = _rows(ctx, "/etc/passwd")
    if rows is None:
        return Status.SKIPPED, "/etc/passwd unreadable"
    u = [r[0] for r in rows if len(r) > 2 and r[2] == "0"]
    if u == ["root"]:
        return Status.PASS, "only root has UID 0"
    return Status.FAIL, f"UID 0 accounts: {' '.join(u) or 'none'}"


@check("SYS-002")
def sys_002(ctx: Context, c: CheckDef) -> Outcome:
    rows = _rows(ctx, "/etc/passwd")
    if rows is None:
        return Status.SKIPPED, "/etc/passwd unreadable"
    d = _dups(rows, 2)
    return (Status.FAIL, f"duplicate UIDs: {' '.join(d)}") if d else (Status.PASS, "no duplicate UIDs")


@check("SYS-003")
def sys_003(ctx: Context, c: CheckDef) -> Outcome:
    rows = _rows(ctx, "/etc/group")
    if rows is None:
        return Status.SKIPPED, "/etc/group unreadable"
    d = _dups(rows, 2)
    return (Status.FAIL, f"duplicate GIDs: {' '.join(d)}") if d else (Status.PASS, "no duplicate GIDs")


@check("SYS-004")
def sys_004(ctx: Context, c: CheckDef) -> Outcome:
    p, g = _rows(ctx, "/etc/passwd"), _rows(ctx, "/etc/group")
    if p is None or g is None:
        return Status.SKIPPED, "account files unreadable"
    du, dg = _dups(p, 0), _dups(g, 0)
    if not du and not dg:
        return Status.PASS, "no duplicate names"
    return Status.FAIL, f"duplicate users: {' '.join(du) or 'none'}; duplicate groups: {' '.join(dg) or 'none'}"


@check("SYS-005")
def sys_005(ctx: Context, c: CheckDef) -> Outcome:
    if not ctx.host.exists("/etc/shadow"):
        return Status.NA, "/etc/shadow absent"
    try:
        rows = _rows(ctx, "/etc/shadow") or []
    except Unreadable:
        return skip_root("/etc/shadow is not readable")
    e = [r[0] for r in rows if len(r) > 1 and r[1] == ""]
    return (Status.FAIL, f"empty hashes: {' '.join(e)}") if e else (Status.PASS, "no empty password hashes")


@check("SYS-006")
def sys_006(ctx: Context, c: CheckDef) -> Outcome:
    rows = _rows(ctx, "/etc/passwd")
    if rows is None:
        return Status.SKIPPED, "/etc/passwd unreadable"
    uid_min = 1000
    ld = ctx.host.read_text("/etc/login.defs") or ""
    m = re.search(r"^\s*UID_MIN\s+(\d+)", ld, re.M)
    if m:
        uid_min = int(m.group(1))
    bad = []
    for r in rows:
        if len(r) < 7 or not r[2].isdigit():
            continue
        uid, shell = int(r[2]), r[6]
        if 0 < uid < uid_min and r[0] not in ("sync", "shutdown", "halt") and shell and \
                not re.search(r"(nologin|false|true|sync|shutdown|halt)$", shell):
            bad.append(f"{r[0]}({shell})")
    if not bad:
        return Status.PASS, f"no system accounts with a login shell (UID_MIN={uid_min})"
    return Status.FAIL, "system accounts with shells: " + " ".join(bad)


@check("SYS-007")
def sys_007(ctx: Context, c: CheckDef) -> Outcome:
    rows = _rows(ctx, "/etc/group")
    if rows is None:
        return Status.SKIPPED, "/etc/group unreadable"
    hits = [f"{r[0]}:[{r[3]}]" for r in rows if len(r) > 3 and r[0] in ROOT_EQUIV_GROUPS and r[3]]
    if not hits:
        return Status.PASS, "no members in root-equivalent groups"
    return Status.WARN, (f"members: {' '.join(hits)} (docker/lxd/disk/incus are root-equivalent; "
                         "libvirt/kvm grant VM/device control)")


@check("SYS-008")
def sys_008(ctx: Context, c: CheckDef) -> Outcome:
    found = []
    for f in ("/etc/passwd", "/etc/group", "/etc/shadow"):
        try:
            t = ctx.host.read_text(f) or ""
        except Unreadable:
            continue
        if any(ln.startswith("+") for ln in t.splitlines()):
            found.append(f)
    return (Status.FAIL, f"'+' entries in: {' '.join(found)}") if found else (Status.PASS, "no '+' entries")


def _mode(ctx: Context, p: str, follow: bool = False) -> Optional[int]:
    try:
        st = os.stat(ctx.host.path(p)) if follow else os.lstat(ctx.host.path(p))
    except OSError:
        return None
    return stat.S_IMODE(st.st_mode)


@check("SYS-009")
def sys_009(ctx: Context, c: CheckDef) -> Outcome:
    issues = []
    for f in ("/etc/passwd", "/etc/group"):
        m = _mode(ctx, f)
        if m is not None and m & 0o022:
            issues.append(f"{f} mode {m:o} (group/other writable)")
    for f in ("/etc/shadow", "/etc/gshadow"):
        m = _mode(ctx, f)
        if m is None:
            continue
        if m & 0o007:
            issues.append(f"{f} mode {m:o} (other has access)")
        if m & 0o020:
            issues.append(f"{f} mode {m:o} (group writable)")
    if issues:
        return Status.FAIL, "; ".join(issues)
    return Status.PASS, "permissions of passwd/group/shadow/gshadow are restrictive"


@check("SYS-010")
def sys_010(ctx: Context, c: CheckDef) -> Outcome:
    r = scan(ctx)
    unexpected = [p for p in r.suid if os.path.basename(p) not in SUID_EXPECTED]
    if not unexpected:
        return Status.PASS, f"{len(r.suid)} SUID/SGID files, all in the expected set{partial_note(r)}"
    return Status.WARN, f"{len(r.suid)} SUID/SGID files; review {len(unexpected)}: {lst(unexpected)}{partial_note(r)}"


@check("SYS-011")
def sys_011(ctx: Context, c: CheckDef) -> Outcome:
    if not ctx.host.have("getcap"):
        return Status.SKIPPED, "getcap not installed (libcap2-bin / libcap)"
    roots = [str(ctx.host.path(p)) for p in ctx.scan_paths if os.path.isdir(ctx.host.path(p))]
    out = ctx.host.run(["getcap", "-r", *roots], timeout=600) or ""
    items = [ln for ln in out.splitlines() if ln.strip()]
    if not items:
        return Status.PASS, "no file capabilities found"
    return Status.INFO, f"{len(items)} file(s) with capabilities: {lst(items, 10)}"


@check("SYS-012")
def sys_012(ctx: Context, c: CheckDef) -> Outcome:
    r = scan(ctx)
    if not r.ww_files:
        return Status.PASS, f"no world-writable files under: {' '.join(ctx.scan_paths)}{partial_note(r)}"
    return Status.FAIL, f"{len(r.ww_files)} world-writable files: {lst(r.ww_files, 10)}{partial_note(r)}"


@check("SYS-013")
def sys_013(ctx: Context, c: CheckDef) -> Outcome:
    r = scan(ctx)
    if not r.ww_dirs_nosticky:
        return Status.PASS, f"all world-writable directories are sticky{partial_note(r)}"
    return Status.FAIL, (f"{len(r.ww_dirs_nosticky)} world-writable dirs without sticky bit: "
                         f"{lst(r.ww_dirs_nosticky, 10)}{partial_note(r)}")


@check("SYS-014")
def sys_014(ctx: Context, c: CheckDef) -> Outcome:
    if not ctx.host.is_live:
        return Status.SKIPPED, "owner database of an offline root is not evaluated"
    r = scan(ctx)
    if not r.unowned:
        return Status.PASS, f"no unowned files{partial_note(r)}"
    return Status.FAIL, f"{len(r.unowned)} unowned: {lst(r.unowned, 10)}{partial_note(r)}"


# --------------------------------------------------------------- services --
def unit_active(ctx: Context, unit: str) -> bool:
    return ctx.host.run_rc(["systemctl", "is-active", "--quiet", unit]) == 0


def systemd_running(ctx: Context) -> bool:
    return ctx.host.is_live and os.path.isdir("/run/systemd/system") and ctx.host.have("systemctl")


@check("SYS-020")
def sys_020(ctx: Context, c: CheckDef) -> Outcome:
    out = ctx.host.run(["ss", "-Htuln"])
    if out is None:
        return Status.SKIPPED, "ss (iproute2) not installed"
    lines = [ln for ln in out.splitlines() if ln.strip()]
    wild = sorted({f"{ln.split()[0]}/{ln.split()[4]}" for ln in lines
                   if len(ln.split()) > 4 and re.match(r"(0\.0\.0\.0|\*|\[::\]|::):", ln.split()[4])})
    extra = "" if ctx.host.is_root else " (process names need root)"
    return Status.INFO, f"{len(lines)} listening sockets; non-loopback wildcard: {' '.join(wild) or 'none'}{extra}"


@check("SYS-021")
def sys_021(ctx: Context, c: CheckDef) -> Outcome:
    active = []
    if systemd_running(ctx):
        for s in ("nftables", "firewalld", "ufw", "iptables", "ip6tables", "netfilter-persistent", "shorewall"):
            if unit_active(ctx, s):
                active.append(s)
        if "ufw" in active:
            conf = ctx.host.read_text("/etc/ufw/ufw.conf") or ""
            if not re.search(r"^ENABLED=yes", conf, re.M):
                active.remove("ufw")
    else:
        for s in ("nftables", "iptables", "firewalld", "awall"):
            if ctx.host.exists(f"/etc/runlevels/default/{s}"):
                active.append(f"{s}(openrc)")
    if active:
        return Status.PASS, f"active firewall service(s): {' '.join(active)} (rules verified by NET-004 as root)"
    return Status.FAIL, "no nftables/firewalld/ufw/iptables service active (Docker-managed rules alone are not a host policy)"


@check("SYS-022")
def sys_022(ctx: Context, c: CheckDef) -> Outcome:
    if systemd_running(ctx) and unit_active(ctx, "auditd"):
        return Status.PASS, "auditd active (rule set needs root: auditctl -l)"
    if ctx.host.exists("/etc/audit"):
        return Status.FAIL, "audit installed but auditd not active"
    return Status.FAIL, "auditd not installed"


# -------------------------------------------------------------------- SSH --
def sshd_files(ctx: Context) -> List[str]:
    main = "/etc/ssh/sshd_config"
    text = ctx.host.read_text(main)
    if text is None:
        return []
    files = []
    for line in text.splitlines():
        m = re.match(r"\s*include\s+(.*)$", line, re.I)
        if m:
            for inc in m.group(1).split():
                if not inc.startswith("/"):
                    inc = "/etc/ssh/" + inc
                for f in sorted(glob.glob(str(ctx.host.path(inc)))):
                    files.append(f[len(ctx.host.root):] if ctx.host.root else f)
    files.append(main)
    return files


def sshd_get(ctx: Context, key: str, default: str) -> str:
    key = key.lower()
    for f in sshd_files(ctx):
        try:
            t = ctx.host.read_text(f) or ""
        except Unreadable:
            continue
        for line in t.splitlines():
            parts = line.split()
            if not parts or parts[0].startswith("#"):
                continue
            if parts[0].lower() == "match":
                break
            if parts[0].lower() == key and len(parts) > 1:
                return parts[1].lower()
    return default


def _ssh_check(ctx: Context, key: str, default: str, ok: str) -> Outcome:
    try:
        present = ctx.host.read_text("/etc/ssh/sshd_config") is not None
    except Unreadable:
        return skip_root("sshd_config unreadable")
    if not present:
        return Status.NA, "OpenSSH server not installed"
    v = sshd_get(ctx, key, default)
    if re.fullmatch(ok, v):
        return Status.PASS, f"{key} {v} (global; Match blocks not evaluated)"
    return Status.FAIL, f"{key} {v}"


@check("SYS-030")
def sys_030(ctx: Context, c: CheckDef) -> Outcome:
    return _ssh_check(ctx, "PermitRootLogin", "prohibit-password",
                      "no|prohibit-password|without-password|forced-commands-only")


@check("SYS-031")
def sys_031(ctx: Context, c: CheckDef) -> Outcome:
    return _ssh_check(ctx, "PasswordAuthentication", "yes", "no")


@check("SYS-032")
def sys_032(ctx: Context, c: CheckDef) -> Outcome:
    return _ssh_check(ctx, "PermitEmptyPasswords", "no", "no")


@check("SYS-033")
def sys_033(ctx: Context, c: CheckDef) -> Outcome:
    return _ssh_check(ctx, "X11Forwarding", "no", "no")


@check("SYS-034")
def sys_034(ctx: Context, c: CheckDef) -> Outcome:
    try:
        present = ctx.host.read_text("/etc/ssh/sshd_config") is not None
    except Unreadable:
        present = False
    if not present:
        return Status.NA, "OpenSSH server not installed or unreadable"
    v = sshd_get(ctx, "MaxAuthTries", "6")
    if v.isdigit() and int(v) <= 4:
        return Status.PASS, f"MaxAuthTries {v}"
    return Status.FAIL, f"MaxAuthTries {v} (default 6)"


@check("SYS-035")
def sys_035(ctx: Context, c: CheckDef) -> Outcome:
    if not ctx.host.exists("/etc/ssh/sshd_config"):
        return Status.NA, "OpenSSH server not installed"
    issues = []
    m = _mode(ctx, "/etc/ssh/sshd_config")
    if m is not None and m & 0o022:
        issues.append(f"sshd_config mode {m:o}")
    for f in sorted(glob.glob(str(ctx.host.path("/etc/ssh/ssh_host_*_key")))):
        mm = stat.S_IMODE(os.lstat(f).st_mode)
        if mm & 0o007:
            issues.append(f"{os.path.basename(f)} mode {mm:o}")
        if os.access(f, os.R_OK) and not ctx.host.is_root:
            issues.append(f"{os.path.basename(f)} readable by uid {ctx.host.uid}")
    if issues:
        return Status.FAIL, "; ".join(issues)
    return Status.PASS, "sshd_config not group/world-writable; private host keys not world-accessible"


# -------------------------------------------------------------------- PAM --
def _pam_text(ctx: Context) -> Optional[Dict[str, str]]:
    names = ctx.host.listdir("/etc/pam.d")
    if not names:
        return None
    out = {}
    for n in names:
        try:
            out[f"/etc/pam.d/{n}"] = ctx.host.read_text(f"/etc/pam.d/{n}") or ""
        except Unreadable:
            continue
    return out


def _pam_grep(texts: Dict[str, str], rx: str) -> List[str]:
    r = re.compile(rx, re.M)
    return [f for f, t in texts.items() if r.search(t)]


@check("SYS-040")
def sys_040(ctx: Context, c: CheckDef) -> Outcome:
    t = _pam_text(ctx)
    if t is None:
        return Status.NA, "no /etc/pam.d"
    hits = _pam_grep(t, r"^[^#\n]*pam_unix\.so.*\bnullok")
    return (Status.FAIL, f"nullok in: {' '.join(hits)}") if hits else (Status.PASS, "no nullok on pam_unix")


@check("SYS-041")
def sys_041(ctx: Context, c: CheckDef) -> Outcome:
    t = _pam_text(ctx)
    if t is None:
        return Status.NA, "no /etc/pam.d"
    if _pam_grep(t, r"^[^#\n]*pam_(faillock|tally2)\.so"):
        return Status.PASS, "pam_faillock/pam_tally2 configured"
    return Status.FAIL, "no pam_faillock or pam_tally2 in /etc/pam.d"


@check("SYS-042")
def sys_042(ctx: Context, c: CheckDef) -> Outcome:
    t = _pam_text(ctx)
    if t is None:
        return Status.NA, "no /etc/pam.d"
    if _pam_grep(t, r"^[^#\n]*pam_(pwquality|passwdqc|cracklib)\.so"):
        return Status.PASS, "password quality module configured"
    return Status.FAIL, "no pam_pwquality/pam_passwdqc/pam_cracklib"


# ------------------------------------------------------------------- sudo --
def _sudoers(ctx: Context) -> Tuple[Optional[str], bool]:
    """Return (text, partial). text None -> unreadable main file."""
    try:
        text = ctx.host.read_text("/etc/sudoers") or ""
    except Unreadable:
        return None, False
    partial = False
    try:
        for n in ctx.host.listdir("/etc/sudoers.d"):
            try:
                text += "\n" + (ctx.host.read_text(f"/etc/sudoers.d/{n}") or "")
            except Unreadable:
                partial = True
    except Unreadable:
        partial = True
    return text, partial


@check("SYS-050")
def sys_050(ctx: Context, c: CheckDef) -> Outcome:
    if not ctx.host.exists("/etc/sudoers"):
        return Status.NA, "sudo not installed"
    t, partial = _sudoers(ctx)
    if t is None:
        return skip_root("/etc/sudoers is mode 0440")
    hits = [" ".join(ln.split()) for ln in t.splitlines() if re.match(r"^[^#]*(NOPASSWD|!authenticate)", ln)]
    note = " (sudoers.d unreadable: partial)" if partial else ""
    return (Status.FAIL, f"rules: {';'.join(hits)}{note}") if hits else (Status.PASS, f"no NOPASSWD/!authenticate{note}")


@check("SYS-051")
def sys_051(ctx: Context, c: CheckDef) -> Outcome:
    if not ctx.host.exists("/etc/sudoers"):
        return Status.NA, "sudo not installed"
    t, _ = _sudoers(ctx)
    if t is None:
        return skip_root("/etc/sudoers is mode 0440")
    miss = []
    if not re.search(r"^[^#\n]*Defaults.*\buse_pty", t, re.M):
        miss.append("use_pty")
    if not re.search(r"^[^#\n]*Defaults.*\b(logfile|log_output|log_server)", t, re.M):
        miss.append("logfile/log_output")
    return (Status.FAIL, f"missing Defaults: {' '.join(miss)}") if miss else (Status.PASS, "use_pty and logging set")


# ---------------------------------------------------------------- systemd --
@check("SYS-060")
def sys_060(ctx: Context, c: CheckDef) -> Outcome:
    if not (systemd_running(ctx) and ctx.host.have("systemd-analyze")):
        return Status.NA, "systemd not running"
    out = ctx.host.run(["systemd-analyze", "security", "--no-pager"], timeout=180) or ""
    rows = [ln.split() for ln in out.splitlines() if ".service" in ln]
    if not rows:
        return Status.SKIPPED, "systemd-analyze security produced no output"
    unsafe = [r[0] for r in rows if len(r) >= 2 and r[-2] == "UNSAFE"]
    exposed = sum(1 for r in rows if len(r) >= 2 and r[-2] == "EXPOSED")
    if not unsafe:
        return Status.PASS, f"{len(rows)} services, none UNSAFE ({exposed} EXPOSED)"
    st = Status.FAIL if len(unsafe) * 2 > len(rows) else Status.WARN
    return st, f"{len(unsafe)}/{len(rows)} services UNSAFE: {lst(unsafe, 12)}"


# ----------------------------------------------------------------- mounts --
def mount_opts(ctx: Context, mp: str) -> Optional[Tuple[str, List[str]]]:
    t = ctx.host.read_text("/proc/self/mountinfo")
    if t is None:
        raise Unreadable("/proc/self/mountinfo")
    found = None
    for line in t.splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        lf, rf = left.split(), right.split()
        if len(lf) > 5 and lf[4] == mp:
            opts = lf[5].split(",") + (rf[2].split(",") if len(rf) > 2 else [])
            found = (rf[0], opts)
    return found


def _mount_check(ctx: Context, mp: str, req: List[str], nomount: Status) -> Outcome:
    r = mount_opts(ctx, mp)
    if r is None:
        return nomount, f"{mp} is not a separate mount (options cannot be enforced)"
    fstype, opts = r
    missing = [o for o in req if o not in opts]
    if not missing:
        return Status.PASS, f"{mp} {fstype} has {' '.join(req)}"
    return Status.FAIL, f"{mp} ({fstype}) missing: {' '.join(missing)}"


@check("SYS-070")
def sys_070(ctx: Context, c: CheckDef) -> Outcome:
    return _mount_check(ctx, "/tmp", ["nodev", "nosuid", "noexec"], Status.FAIL)


@check("SYS-071")
def sys_071(ctx: Context, c: CheckDef) -> Outcome:
    return _mount_check(ctx, "/dev/shm", ["nodev", "nosuid", "noexec"], Status.FAIL)


@check("SYS-072")
def sys_072(ctx: Context, c: CheckDef) -> Outcome:
    return _mount_check(ctx, "/var/tmp", ["nodev", "nosuid", "noexec"], Status.WARN)


@check("SYS-073")
def sys_073(ctx: Context, c: CheckDef) -> Outcome:
    return _mount_check(ctx, "/home", ["nodev", "nosuid"], Status.WARN)


@check("SYS-074")
def sys_074(ctx: Context, c: CheckDef) -> Outcome:
    r = mount_opts(ctx, "/proc")
    if r is None:
        return Status.SKIPPED, "/proc mount not found"
    if any(re.fullmatch(r"hidepid=(2|invisible|ptraceable)", o) for o in r[1]):
        return Status.PASS, "/proc mounted with hidepid"
    return Status.FAIL, f"/proc without hidepid ({','.join(r[1])})"


# ------------------------------------------------------------------- cron --
CRON_PATHS = ["/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
              "/etc/cron.weekly", "/etc/cron.monthly", "/etc/anacrontab"]


def _owner(st: os.stat_result) -> str:
    import pwd
    try:
        return pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        return str(st.st_uid)


@check("SYS-080")
def sys_080(ctx: Context, c: CheckDef) -> Outcome:
    issues, unread = [], 0
    for f in CRON_PATHS:
        p = ctx.host.path(f)
        try:
            st = os.stat(p)
        except OSError:
            continue
        if st.st_uid != 0:
            issues.append(f"{f} owner {_owner(st)}")
        if stat.S_IMODE(st.st_mode) & 0o022:
            issues.append(f"{f} mode {stat.S_IMODE(st.st_mode):o} writable by group/other")
        if stat.S_ISDIR(st.st_mode):
            try:
                names = sorted(os.listdir(p))
            except PermissionError:
                unread += 1
                continue
            for n in names:
                try:
                    s2 = os.stat(os.path.join(p, n))  # follow symlinks (targets matter)
                except OSError:
                    continue
                if s2.st_uid != 0:
                    issues.append(f"{f}/{n} owner {_owner(s2)}")
                if stat.S_IMODE(s2.st_mode) & 0o022:
                    issues.append(f"{f}/{n} mode {stat.S_IMODE(s2.st_mode):o}")
    note = f" [partial: {unread} directories unreadable, needs root]" if unread else ""
    if issues:
        return Status.FAIL, lst(issues, 10) + note
    return Status.PASS, "cron files owned by root and not group/world-writable" + note


@check("SYS-081")
def sys_081(ctx: Context, c: CheckDef) -> Outcome:
    miss = []
    if (ctx.host.exists("/etc/crontab") or ctx.host.exists("/etc/cron.d")) and not ctx.host.exists("/etc/cron.allow"):
        miss.append("cron.allow")
    if (ctx.host.have("at") or ctx.host.exists("/etc/at.deny")) and not ctx.host.exists("/etc/at.allow"):
        miss.append("at.allow")
    return (Status.FAIL, f"missing: {' '.join(miss)}") if miss else (Status.PASS, "allow lists present (or cron/at absent)")


@check("SYS-082")
def sys_082(ctx: Context, c: CheckDef) -> Outcome:
    timers: List[str] = []
    if systemd_running(ctx):
        out = ctx.host.run(["systemctl", "list-timers", "--all", "--no-legend", "--no-pager"]) or ""
        for ln in out.splitlines():
            t = next((w for w in ln.split() if w.endswith(".timer")), None)
            if t:
                timers.append(t)
    rx = re.compile(r"^\s*[0-9*@]", re.M)
    jobs = 0
    try:
        jobs += len(rx.findall(ctx.host.read_text("/etc/crontab") or ""))
    except Unreadable:
        pass
    try:
        for n in ctx.host.listdir("/etc/cron.d"):
            try:
                jobs += len(rx.findall(ctx.host.read_text(f"/etc/cron.d/{n}") or ""))
            except Unreadable:
                pass
    except Unreadable:
        pass
    spool = "readable" if os.access(ctx.host.path("/var/spool/cron"), os.R_OK) else "needs root"
    return Status.INFO, f"{len(timers)} systemd timers: {lst(timers, 12)}; {jobs} system crontab entries; user crontabs: {spool}"


# --------------------------------------------------------------- packages --
def _grep_files(ctx: Context, patterns: List[str], rx: str) -> List[str]:
    r = re.compile(rx, re.M | re.I)
    hits = []
    for pat in patterns:
        for f in sorted(glob.glob(str(ctx.host.path(pat)))):
            try:
                with open(f, encoding="utf-8", errors="replace") as fh:
                    if r.search(fh.read()):
                        hits.append(f[len(ctx.host.root):] if ctx.host.root else f)
            except OSError:
                continue
    return hits


@check("SYS-090")
def sys_090(ctx: Context, c: CheckDef) -> Outcome:
    pm = ctx.platform.pkg_manager
    if pm == "apt":
        issues = _grep_files(ctx, ["/etc/apt/sources.list", "/etc/apt/sources.list.d/*.list",
                                   "/etc/apt/sources.list.d/*.sources"],
                             r"^[^#\n]*(trusted=yes|Trusted:\s*yes|allow-insecure=yes)")
        issues += _grep_files(ctx, ["/etc/apt/apt.conf.d/*"], r'^[^#/\n]*AllowUnauthenticated\s+"?(true|1)')
    elif pm in ("dnf", "yum"):
        issues = _grep_files(ctx, ["/etc/dnf/dnf.conf", "/etc/yum.conf", "/etc/yum.repos.d/*.repo"],
                             r"^\s*gpgcheck\s*=\s*(0|false|no)")
    elif pm == "zypper":
        issues = _grep_files(ctx, ["/etc/zypp/repos.d/*.repo"], r"^\s*gpgcheck\s*=\s*0")
        issues += _grep_files(ctx, ["/etc/zypp/zypp.conf"], r"^\s*gpgcheck\s*=\s*(off|false|0)")
    elif pm == "pacman":
        issues = _grep_files(ctx, ["/etc/pacman.conf"], r"^\s*SigLevel\s*=.*Never")
    elif pm == "apk":
        issues = _grep_files(ctx, ["/etc/apk/repositories"], r"^\s*http://")
    else:
        return Status.NA, f"package manager {pm} not covered"
    if issues:
        return Status.FAIL, "signature checking weakened in: " + " ".join(issues)
    return Status.PASS, f"{pm} signature verification not disabled"


@check("SYS-091")
def sys_091(ctx: Context, c: CheckDef) -> Outcome:
    if not ctx.deep:
        return Status.SKIPPED, "slow check; enable with --deep"
    pm = ctx.platform.pkg_manager
    argv = {"apt": ["dpkg", "--verify"], "dnf": ["rpm", "-Va"], "yum": ["rpm", "-Va"], "zypper": ["rpm", "-Va"],
            "apk": ["apk", "audit", "--system"]}.get(pm)
    if not argv:
        return Status.NA, f"no verifier for {pm}"
    out = ctx.host.run(argv, timeout=1800)
    if out is None:
        return Status.ERROR, f"{argv[0]} unavailable or timed out"
    bad = [ln for ln in out.splitlines() if not re.match(r"^\S+\s+c\s", ln) and re.search(r"5|missing", ln)]
    partial = "" if ctx.host.is_root else " [partial: unreadable files are skipped unprivileged]"
    if not bad:
        return Status.PASS, "no modified non-config package files" + partial
    return Status.FAIL, f"{len(bad)} modified files: {lst([b.split()[-1] for b in bad], 10)}{partial}"


@check("SYS-092")
def sys_092(ctx: Context, c: CheckDef) -> Outcome:
    pm = ctx.platform.pkg_manager
    if pm == "apt":
        sim = ctx.host.run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], timeout=300)
        if sim is None:
            return Status.SKIPPED, "apt-get missing"
        inst = [ln for ln in sim.splitlines() if ln.startswith("Inst ")]
        n = sum(1 for ln in inst if "security" in ln.lower())
        try:
            age = int((time.time() - os.stat(ctx.host.path("/var/lib/apt/lists")).st_mtime) / 86400)
        except OSError:
            age = -1
        detail = f"{n} security / {len(inst)} total pending (package lists {age} days old; apt update needs root)"
    elif pm in ("dnf", "yum"):
        out = ctx.host.run([pm, "-q", "-C", "updateinfo", "list", "--security"], timeout=300) or ""
        n = len(re.findall(r"^(FEDORA|RHSA|ALSA|RLSA|ELSA|ALAS|[A-Z]+-[0-9]{4})", out, re.M))
        detail = f"{n} security advisories pending (from cache)"
    elif pm == "zypper":
        out = ctx.host.run(["zypper", "--non-interactive", "--no-refresh", "lp", "-g", "security"], timeout=300) or ""
        n = out.count("| security")
        detail = f"{n} security patches pending"
    elif pm == "apk":
        out = ctx.host.run(["apk", "version", "-l", "<"]) or ""
        n = max(0, len([ln for ln in out.splitlines() if ln.strip()]) - 1)
        detail = f"{n} packages upgradable (apk has no security flag)"
    elif pm == "pacman":
        out = ctx.host.run(["arch-audit", "-u"])
        if out is None:
            return Status.SKIPPED, "install arch-audit for security-update status"
        n = len([ln for ln in out.splitlines() if ln.strip()])
        detail = f"{n} vulnerable packages with fixes (arch-audit)"
    else:
        return Status.NA, f"package manager {pm} not covered"
    return (Status.PASS, detail) if n == 0 else (Status.FAIL, detail)


@check("SYS-093")
def sys_093(ctx: Context, c: CheckDef) -> Outcome:
    pm = ctx.platform.pkg_manager
    ok = ""
    if pm == "apt":
        if _grep_files(ctx, ["/etc/apt/apt.conf.d/*"], r'APT::Periodic::Unattended-Upgrade\s+"1"'):
            ok = "unattended-upgrades enabled"
    elif pm in ("dnf", "yum"):
        for t in ("dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer", "yum-cron"):
            if ctx.host.run_rc(["systemctl", "is-enabled", "--quiet", t]) == 0:
                ok = f"{t} enabled"
    elif pm == "zypper":
        if ctx.host.run_rc(["systemctl", "is-enabled", "--quiet", "transactional-update.timer"]) == 0:
            ok = "transactional-update.timer"
    else:
        return Status.NA, f"no standard automatic-update mechanism checked for {pm}"
    return (Status.PASS, ok) if ok else (Status.FAIL, "no automatic security updates configured")


@check("SYS-094")
def sys_094(ctx: Context, c: CheckDef) -> Outcome:
    if ctx.host.exists("/var/run/reboot-required"):
        try:
            pk = " ".join((ctx.host.read_text("/var/run/reboot-required.pkgs") or "").split())
        except Unreadable:
            pk = ""
        return Status.FAIL, "reboot required" + (f" by: {pk}" if pk else "")
    if ctx.host.have("needs-restarting"):
        rc = ctx.host.run_rc(["needs-restarting", "-r"])
        return (Status.PASS, "needs-restarting -r: no reboot needed") if rc == 0 else \
            (Status.FAIL, "needs-restarting -r reports a reboot is needed")
    if ctx.platform.family == "debian":
        return Status.PASS, "no /var/run/reboot-required flag"
    return Status.SKIPPED, "no reboot indicator for this distribution (see KRN-003)"


def _cat_glob(ctx: Context, patterns: List[str]) -> str:
    out = []
    for pat in patterns:
        for f in sorted(glob.glob(str(ctx.host.path(pat)))):
            try:
                with open(f, encoding="utf-8", errors="replace") as fh:
                    out.append(fh.read())
            except OSError:
                pass
    return "\n".join(out)


@check("SYS-095")
def sys_095(ctx: Context, c: CheckDef) -> Outcome:
    hard = ""
    for ln in _cat_glob(ctx, ["/etc/security/limits.conf", "/etc/security/limits.d/*.conf"]).splitlines():
        p = ln.split()
        if len(p) >= 4 and p[0] == "*" and p[1] == "hard" and p[2] == "core":
            hard = p[3]
    st = ""
    for ln in _cat_glob(ctx, ["/etc/systemd/coredump.conf", "/etc/systemd/coredump.conf.d/*.conf"]).splitlines():
        m = re.match(r"^\s*Storage\s*=\s*(\S+)", ln)
        if m:
            st = m.group(1)
    try:
        sd = ctx.host.sysctl("fs.suid_dumpable") or "?"
    except Unreadable:
        sd = "?"
    if hard == "0" and st in ("", "none"):
        return Status.PASS, f"hard core 0; coredump Storage={st or 'default'}; suid_dumpable={sd}"
    if st == "none":
        return Status.PASS, f"systemd-coredump Storage=none; suid_dumpable={sd}"
    return Status.FAIL, f"limits hard core={hard or 'unset'}; coredump Storage={st or 'default'}; suid_dumpable={sd}"


@check("SYS-096")
def sys_096(ctx: Context, c: CheckDef) -> Outcome:
    t = ctx.host.read_text("/etc/login.defs")
    if t is None:
        return Status.NA, "/etc/login.defs absent"
    vals = re.findall(r"^\s*UMASK\s+(\S+)", t, re.M)
    u = vals[-1] if vals else ""
    if re.fullmatch(r"[0-7]{3,4}", u) and u[-1] == "7" and int(u[-2], 8) & 2:
        return Status.PASS, f"UMASK {u}"
    return Status.FAIL, f"UMASK {u or 'unset'} (expected 027 or 077)"


def iter_scan_paths(ctx: Context) -> Iterator[str]:  # pragma: no cover - helper for extensions
    yield from ctx.scan_paths
