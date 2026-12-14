#!/usr/bin/env bash
# shellcheck disable=SC2034  # variables are consumed by the sourcing script
# scripts/distribution/detect.sh — read-only distribution/platform detection.
#
# Usage (standalone):  detect.sh [--json | --shell] [--root DIR]
# Usage (library):     source detect.sh; lks_detect_all; echo "$LKS_DISTRO_FAMILY"
#
# Detects: distribution id/name/version, family (debian, rhel, suse, arch, gentoo,
# alpine, void, nixos, guix, clear, slackware, openwrt, yocto, buildroot, android,
# chromeos), package manager, init system, kernel release, architecture, active
# LSMs, container/VM hint and whether the caller is privileged.
#
# Sources of truth, in order: /etc/os-release (/usr/lib/os-release), then
# distribution-specific files (/etc/openwrt_release, /etc/slackware-version,
# /etc/gentoo-release, /etc/alpine-release, /system/build.prop, /etc/lsb-release
# with CHROMEOS_*). Never writes anything.

# --------------------------------------------------------------------------
: "${LKS_ROOT:=}"

lks__dp() { printf '%s%s' "$LKS_ROOT" "$1"; }

# Read KEY from an os-release style file without sourcing it (no code execution).
lks__osr_get() {
    local file=$1 key=$2 line val
    [[ -r $file ]] || return 1
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line == "$key="* ]] || continue
        val=${line#*=}
        val=${val#\"}; val=${val%\"}; val=${val#\'}; val=${val%\'}
        printf '%s' "$val"
        return 0
    done <"$file"
    return 1
}

# Map ID + ID_LIKE to a family. Echo family.
lks_family_of() {
    local id=$1 like=$2 tok
    for tok in $id $like; do
        case $tok in
            debian|ubuntu|linuxmint|lmde|kali|devuan|raspbian|pop|elementary|zorin|tails|parrot|pureos|neon) echo debian; return ;;
            rhel|fedora|centos|rocky|almalinux|ol|amzn|qubes|circle|eurolinux|cloudlinux|scientific) echo rhel; return ;;
            suse|sles|sled|opensuse|opensuse-leap|opensuse-tumbleweed|opensuse-microos|sle-micro) echo suse; return ;;
            arch|manjaro|endeavouros|garuda|artix|archarm) echo arch; return ;;
            gentoo|funtoo) echo gentoo; return ;;
            alpine|postmarketos) echo alpine; return ;;
            void) echo void; return ;;
            nixos) echo nixos; return ;;
            guix) echo guix; return ;;
            clear-linux-os) echo clear; return ;;
            slackware) echo slackware; return ;;
            openwrt) echo openwrt; return ;;
            poky|yocto) echo yocto; return ;;
            buildroot) echo buildroot; return ;;
            chromeos|chromiumos) echo chromeos; return ;;
        esac
    done
    echo unknown
}

lks_detect_os() {
    local osr=""
    for f in /etc/os-release /usr/lib/os-release; do
        [[ -r $(lks__dp "$f") ]] && { osr=$(lks__dp "$f"); break; }
    done
    LKS_DISTRO_ID=unknown LKS_DISTRO_LIKE="" LKS_DISTRO_NAME=unknown LKS_DISTRO_VERSION="" LKS_DISTRO_CODENAME=""
    if [[ -n $osr ]]; then
        LKS_DISTRO_ID=$(lks__osr_get "$osr" ID || echo unknown)
        LKS_DISTRO_LIKE=$(lks__osr_get "$osr" ID_LIKE || true)
        LKS_DISTRO_NAME=$(lks__osr_get "$osr" PRETTY_NAME || lks__osr_get "$osr" NAME || echo unknown)
        LKS_DISTRO_VERSION=$(lks__osr_get "$osr" VERSION_ID || true)
        LKS_DISTRO_CODENAME=$(lks__osr_get "$osr" VERSION_CODENAME || true)
    fi
    # Distribution-specific fallbacks and refinements.
    local f
    f=$(lks__dp /etc/openwrt_release)
    if [[ -r $f ]]; then
        LKS_DISTRO_ID=openwrt
        LKS_DISTRO_VERSION=$(lks__osr_get "$f" DISTRIB_RELEASE || echo "$LKS_DISTRO_VERSION")
        [[ $LKS_DISTRO_NAME == unknown ]] && LKS_DISTRO_NAME="OpenWrt $LKS_DISTRO_VERSION"
    fi
    f=$(lks__dp /etc/slackware-version)
    if [[ $LKS_DISTRO_ID == unknown && -r $f ]]; then
        LKS_DISTRO_ID=slackware; LKS_DISTRO_NAME=$(head -n1 "$f"); LKS_DISTRO_VERSION=${LKS_DISTRO_NAME##* }
    fi
    f=$(lks__dp /etc/alpine-release)
    if [[ $LKS_DISTRO_ID == unknown && -r $f ]]; then
        LKS_DISTRO_ID=alpine; LKS_DISTRO_VERSION=$(head -n1 "$f"); LKS_DISTRO_NAME="Alpine Linux $LKS_DISTRO_VERSION"
    fi
    f=$(lks__dp /etc/gentoo-release)
    if [[ $LKS_DISTRO_ID == unknown && -r $f ]]; then
        LKS_DISTRO_ID=gentoo; LKS_DISTRO_NAME=$(head -n1 "$f")
    fi
    # Hardened Gentoo: the selected profile path contains "hardened".
    if [[ $LKS_DISTRO_ID == gentoo ]]; then
        local prof; prof=$(readlink "$(lks__dp /etc/portage/make.profile)" 2>/dev/null || true)
        [[ $prof == *hardened* ]] && LKS_DISTRO_VARIANT=hardened
    fi
    # LMDE reports ID=linuxmint with ID_LIKE=debian (no ubuntu).
    if [[ $LKS_DISTRO_ID == linuxmint && $LKS_DISTRO_LIKE != *ubuntu* ]]; then LKS_DISTRO_VARIANT=lmde; fi
    # ChromeOS: /etc/lsb-release carries CHROMEOS_RELEASE_NAME.
    f=$(lks__dp /etc/lsb-release)
    if [[ -r $f ]] && grep -q '^CHROMEOS_RELEASE_NAME=' "$f" 2>/dev/null; then
        LKS_DISTRO_ID=chromeos
        LKS_DISTRO_VERSION=$(lks__osr_get "$f" CHROMEOS_RELEASE_VERSION || echo "$LKS_DISTRO_VERSION")
        LKS_DISTRO_NAME="ChromeOS $LKS_DISTRO_VERSION"
    fi
    # Android: no os-release; /system/build.prop or getprop.
    if [[ $LKS_DISTRO_ID == unknown ]] && [[ -r $(lks__dp /system/build.prop) ]]; then
        LKS_DISTRO_ID=android
        LKS_DISTRO_VERSION=$(lks__osr_get "$(lks__dp /system/build.prop)" ro.build.version.release || true)
        LKS_DISTRO_NAME="Android $LKS_DISTRO_VERSION"
    fi
    if [[ $LKS_DISTRO_ID == android ]]; then LKS_DISTRO_FAMILY=android
    else LKS_DISTRO_FAMILY=$(lks_family_of "$LKS_DISTRO_ID" "$LKS_DISTRO_LIKE"); fi
    : "${LKS_DISTRO_VARIANT:=}"
    # Qubes dom0 identifies as ID=qubes; template VMs report their own distribution.
    if [[ -e $(lks__dp /usr/share/qubes/marker-vm) ]]; then LKS_DISTRO_VARIANT=${LKS_DISTRO_VARIANT:-qubes-vm}; fi
}

lks_detect_pkgmgr() {
    LKS_PKG_MANAGER=unknown
    local pm
    case $LKS_DISTRO_FAMILY in
        debian)    pm=apt ;;
        rhel)      if command -v dnf >/dev/null 2>&1 || [[ -e $(lks__dp /usr/bin/dnf) ]]; then pm=dnf; else pm=yum; fi ;;
        suse)      pm=zypper ;;
        arch)      pm=pacman ;;
        gentoo)    pm=portage ;;
        alpine)    pm=apk ;;
        void)      pm=xbps ;;
        nixos)     pm=nix ;;
        guix)      pm=guix ;;
        clear)     pm=swupd ;;
        slackware) pm=slackpkg ;;
        openwrt)   pm=opkg; [[ -e $(lks__dp /usr/bin/apk) || -e $(lks__dp /sbin/apk) ]] && pm=apk ;;
        yocto|buildroot) pm=none ;;
        android)   pm=none ;;
        chromeos)  pm=none ;;
        *)         pm=unknown ;;
    esac
    # Fallback: probe binaries when the family is unknown.
    if [[ $pm == unknown ]]; then
        local c
        for c in apt-get dnf yum zypper pacman emerge apk xbps-install nix-env opkg; do
            if command -v "$c" >/dev/null 2>&1; then pm=$c; break; fi
        done
        case $pm in apt-get) pm=apt;; emerge) pm=portage;; xbps-install) pm=xbps;; nix-env) pm=nix;; esac
    fi
    LKS_PKG_MANAGER=$pm
}

lks_detect_init() {
    LKS_INIT=unknown
    local comm=""
    if [[ -z $LKS_ROOT ]]; then
        comm=$(cat /proc/1/comm 2>/dev/null || true)
    fi
    if [[ -d $(lks__dp /run/systemd/system) ]]; then LKS_INIT=systemd
    else
        case $comm in
            systemd)      LKS_INIT=systemd ;;
            openrc-init)  LKS_INIT=openrc ;;
            runit|runit-init) LKS_INIT=runit ;;
            s6-svscan|s6-linux-init) LKS_INIT=s6 ;;
            procd)        LKS_INIT=procd ;;
            init)
                if [[ -d $(lks__dp /run/openrc) ]]; then LKS_INIT=openrc
                elif [[ -d $(lks__dp /etc/runit) ]]; then LKS_INIT=runit
                else LKS_INIT=sysvinit-or-busybox; fi ;;
            busybox)      LKS_INIT=busybox ;;
            tini|dumb-init|sleep|bash|sh) LKS_INIT="container($comm)" ;;
            "")           if [[ -d $(lks__dp /run/openrc) ]]; then LKS_INIT=openrc; fi ;;
            *)            LKS_INIT=$comm ;;
        esac
    fi
}

lks_detect_virt() {
    LKS_VIRT=none
    if [[ -e $(lks__dp /.dockerenv) ]]; then LKS_VIRT=container:docker
    elif [[ -e $(lks__dp /run/.containerenv) ]]; then LKS_VIRT=container:podman
    elif command -v systemd-detect-virt >/dev/null 2>&1 && [[ -z $LKS_ROOT ]]; then
        LKS_VIRT=$(systemd-detect-virt 2>/dev/null || true); LKS_VIRT=${LKS_VIRT:-none}
    elif grep -qa 'container=' "$(lks__dp /proc/1/environ)" 2>/dev/null; then LKS_VIRT=container
    fi
}

lks_detect_kernel() {
    LKS_KERNEL_RELEASE_D=${LKS_KERNEL_RELEASE:-$(uname -r)}
    LKS_ARCH_D=${LKS_ARCH:-$(uname -m)}
    LKS_LSM_LIST=""
    local f; f=$(lks__dp /sys/kernel/security/lsm)
    if [[ -r $f ]]; then LKS_LSM_LIST=$(tr -d '\n' <"$f" 2>/dev/null || true); fi
    [[ -n $LKS_LSM_LIST ]] || LKS_LSM_LIST=unavailable
}

lks_detect_all() {
    lks_detect_os
    lks_detect_pkgmgr
    lks_detect_init
    lks_detect_virt
    lks_detect_kernel
    if [[ $(id -u) -eq 0 && ${LKS_FORCE_UNPRIV:-0} -eq 0 ]]; then LKS_PRIVILEGED=true; else LKS_PRIVILEGED=false; fi
}

lks__jesc() {
    local s=$1
    s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\n'/\\n}; s=${s//$'\t'/\\t}; s=${s//$'\r'/\\r}
    printf '%s' "$s"
}

lks_detect_print() {
    local fmt=${1:-shell} k
    local keys=(LKS_DISTRO_ID LKS_DISTRO_LIKE LKS_DISTRO_NAME LKS_DISTRO_VERSION LKS_DISTRO_CODENAME
                LKS_DISTRO_FAMILY LKS_DISTRO_VARIANT LKS_PKG_MANAGER LKS_INIT LKS_VIRT
                LKS_KERNEL_RELEASE_D LKS_ARCH_D LKS_LSM_LIST LKS_PRIVILEGED)
    if [[ $fmt == json ]]; then
        printf '{'
        local first=1 name
        for k in "${keys[@]}"; do
            name=${k#LKS_}; name=${name%_D}; name=${name,,}
            (( first )) || printf ','
            first=0
            printf '"%s":"%s"' "$name" "$(lks__jesc "${!k}")"
        done
        printf '}\n'
    else
        for k in "${keys[@]}"; do printf '%s=%q\n' "$k" "${!k}"; done
    fi
}

# ------------------------------------------------------------------- main ---
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -euo pipefail
    fmt=shell
    while (( $# )); do
        case $1 in
            --json)  fmt=json ;;
            --shell) fmt=shell ;;
            --root)  LKS_ROOT=${2:?--root needs a directory}; shift ;;
            -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
            *) echo "detect.sh: unknown option $1" >&2; exit 3 ;;
        esac
        shift
    done
    lks_detect_all
    lks_detect_print "$fmt"
fi
