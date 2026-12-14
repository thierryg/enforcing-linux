"""Distribution / platform detection (Python twin of scripts/distribution/detect.sh)."""
from __future__ import annotations

import os
import shutil
from dataclasses import asdict, dataclass
from typing import Dict, Optional

from .host import Host, Unreadable

FAMILY_MAP: Dict[str, str] = {}
for _fam, _ids in {
    "debian": "debian ubuntu linuxmint lmde kali devuan raspbian pop elementary zorin tails parrot pureos neon",
    "rhel": "rhel fedora centos rocky almalinux ol amzn qubes circle eurolinux cloudlinux scientific",
    "suse": "suse sles sled opensuse opensuse-leap opensuse-tumbleweed opensuse-microos sle-micro",
    "arch": "arch manjaro endeavouros garuda artix archarm",
    "gentoo": "gentoo funtoo",
    "alpine": "alpine postmarketos",
    "void": "void",
    "nixos": "nixos",
    "guix": "guix",
    "clear": "clear-linux-os",
    "slackware": "slackware",
    "openwrt": "openwrt",
    "yocto": "poky yocto",
    "buildroot": "buildroot",
    "chromeos": "chromeos chromiumos",
}.items():
    for _i in _ids.split():
        FAMILY_MAP[_i] = _fam

PKG_BY_FAMILY = {
    "debian": "apt", "rhel": "dnf", "suse": "zypper", "arch": "pacman", "gentoo": "portage",
    "alpine": "apk", "void": "xbps", "nixos": "nix", "guix": "guix", "clear": "swupd",
    "slackware": "slackpkg", "openwrt": "opkg", "yocto": "none", "buildroot": "none",
    "android": "none", "chromeos": "none",
}


def parse_os_release(text: str) -> Dict[str, str]:
    """Parse os-release KEY=VALUE lines without evaluating them."""
    out: Dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        out[k] = v
    return out


def family_of(distro_id: str, id_like: str) -> str:
    for tok in [distro_id] + id_like.split():
        if tok in FAMILY_MAP:
            return FAMILY_MAP[tok]
    return "unknown"


@dataclass
class Platform:
    distro_id: str = "unknown"
    distro_like: str = ""
    distro_name: str = "unknown"
    distro_version: str = ""
    family: str = "unknown"
    variant: str = ""
    pkg_manager: str = "unknown"
    init: str = "unknown"
    virt: str = "none"
    kernel_release: str = ""
    arch: str = ""
    lsm: str = ""
    privileged: bool = False

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _safe(host: Host, p: str) -> Optional[str]:
    try:
        return host.read_text(p)
    except Unreadable:
        return None


def detect(host: Host) -> Platform:
    pf = Platform(kernel_release=host.kernel_release(), arch=host.arch(), privileged=host.is_root)
    osr = _safe(host, "/etc/os-release") or _safe(host, "/usr/lib/os-release")
    if osr:
        d = parse_os_release(osr)
        pf.distro_id = d.get("ID", "unknown")
        pf.distro_like = d.get("ID_LIKE", "")
        pf.distro_name = d.get("PRETTY_NAME", d.get("NAME", "unknown"))
        pf.distro_version = d.get("VERSION_ID", "")
    owrt = _safe(host, "/etc/openwrt_release")
    if owrt:
        d = parse_os_release(owrt)
        pf.distro_id = "openwrt"
        pf.distro_version = d.get("DISTRIB_RELEASE", pf.distro_version)
    if pf.distro_id == "unknown":
        for f, did in (("/etc/slackware-version", "slackware"), ("/etc/alpine-release", "alpine"),
                       ("/etc/gentoo-release", "gentoo")):
            t = _safe(host, f)
            if t:
                pf.distro_id, pf.distro_name = did, t.strip()
                break
    lsb = _safe(host, "/etc/lsb-release")
    if lsb and "CHROMEOS_RELEASE_NAME=" in lsb:
        d = parse_os_release(lsb)
        pf.distro_id = "chromeos"
        pf.distro_version = d.get("CHROMEOS_RELEASE_VERSION", pf.distro_version)
        pf.distro_name = f"ChromeOS {pf.distro_version}"
    if pf.distro_id == "unknown":
        bp = _safe(host, "/system/build.prop")
        if bp:
            d = parse_os_release(bp)
            pf.distro_id = "android"
            pf.distro_version = d.get("ro.build.version.release", "")
            pf.distro_name = f"Android {pf.distro_version}"
    pf.family = "android" if pf.distro_id == "android" else family_of(pf.distro_id, pf.distro_like)
    if pf.distro_id == "linuxmint" and "ubuntu" not in pf.distro_like:
        pf.variant = "lmde"
    if pf.family == "gentoo":
        try:
            if "hardened" in os.readlink(host.path("/etc/portage/make.profile")):
                pf.variant = "hardened"
        except OSError:
            pass
    pm = PKG_BY_FAMILY.get(pf.family, "unknown")
    if pm == "dnf" and host.is_live and not shutil.which("dnf") and shutil.which("yum"):
        pm = "yum"
    if pm == "opkg" and (host.exists("/usr/bin/apk") or host.exists("/sbin/apk")):
        pm = "apk"
    pf.pkg_manager = pm
    if host.exists("/run/systemd/system"):
        pf.init = "systemd"
    elif host.is_live:
        comm = (_safe(host, "/proc/1/comm") or "").strip()
        pf.init = {"openrc-init": "openrc", "runit": "runit", "s6-svscan": "s6", "procd": "procd"}.get(comm, comm or "unknown")
        if comm == "init" and host.exists("/run/openrc"):
            pf.init = "openrc"
    elif host.exists("/run/openrc"):
        pf.init = "openrc"
    if host.exists("/.dockerenv"):
        pf.virt = "container:docker"
    elif host.exists("/run/.containerenv"):
        pf.virt = "container:podman"
    lsm = _safe(host, "/sys/kernel/security/lsm")
    pf.lsm = lsm.strip() if lsm else "unavailable"
    return pf
