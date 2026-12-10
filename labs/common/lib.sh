#!/usr/bin/env bash
# labs/common/lib.sh — shared helpers for every lab script.
#
# Source it from a lab script:
#   # shellcheck source=../common/lib.sh
#   . "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
#   lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]}"
#   lks_require_lab_vm            # call BEFORE any state-changing action
#
# Contract:
#   * --dry-run            print state-changing commands instead of running them
#                          (LKS_DRY_RUN=1). Dry runs are allowed on any host.
#   * --i-am-in-a-lab-vm   explicit override of the VM check (for bare-metal lab boxes
#                          or nested setups where systemd-detect-virt reports "none").
#   * Real runs refuse to start unless `systemd-detect-virt --vm` reports a hypervisor
#     or the override flag is present. Containers are NOT accepted: most labs change
#     kernel state that a container shares with its host.
#
# This file only defines functions and variables; sourcing it changes nothing.

# Guard against double sourcing.
if [[ -n "${LKS_LIB_LOADED:-}" ]]; then
    return 0
fi
LKS_LIB_LOADED=1

LKS_DRY_RUN="${LKS_DRY_RUN:-0}"
LKS_LAB_VM_OVERRIDE=0
LKS_VERBOSE="${LKS_VERBOSE:-0}"
LKS_ARGS=()

lks_log()  { printf '[lab] %s\n' "$*" >&2; }
lks_warn() { printf '[lab] WARNING: %s\n' "$*" >&2; }
lks_die()  { printf '[lab] ERROR: %s\n' "$*" >&2; exit 1; }
lks_ok()   { printf '[PASS] %s\n' "$*"; }
lks_fail() { printf '[FAIL] %s\n' "$*"; }

# lks_parse_common_args "$@" — strips the common flags, leaves the rest in LKS_ARGS.
lks_parse_common_args() {
    LKS_ARGS=()
    local a
    for a in "$@"; do
        case "$a" in
            --dry-run)          LKS_DRY_RUN=1 ;;
            --i-am-in-a-lab-vm) LKS_LAB_VM_OVERRIDE=1 ;;
            --verbose|-v)       LKS_VERBOSE=1 ;;
            *)                  LKS_ARGS+=("$a") ;;
        esac
    done
    export LKS_DRY_RUN LKS_LAB_VM_OVERRIDE LKS_VERBOSE
}

# lks_virt_type — prints the hypervisor name, or "none".
lks_virt_type() {
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        systemd-detect-virt --vm 2>/dev/null || true
    else
        echo "unknown"
    fi
}

# lks_require_lab_vm — exit unless we are in a VM, the override flag was given,
# or this is a dry run (dry runs never change state).
lks_require_lab_vm() {
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        lks_log "dry run: VM check skipped, no state will be changed"
        return 0
    fi
    if [[ "$LKS_LAB_VM_OVERRIDE" == 1 ]]; then
        lks_warn "VM check overridden by --i-am-in-a-lab-vm; you accept the risk"
        return 0
    fi
    local v
    v="$(lks_virt_type)"
    case "$v" in
        none|unknown|"")
            lks_die "refusing to change state: systemd-detect-virt --vm reports '${v:-nothing}'.
       Run this lab in a disposable VM (see labs/common/README.md),
       or pass --i-am-in-a-lab-vm if this machine really is a throwaway lab box.
       Use --dry-run to see what would be done." ;;
        *)  lks_log "virtualization detected: $v — continuing" ;;
    esac
}

# lks_run CMD... — run a state-changing command, or print it in dry-run mode.
lks_run() {
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        printf '[dry-run] %s\n' "$*"
        return 0
    fi
    [[ "$LKS_VERBOSE" == 1 ]] && printf '[run] %s\n' "$*" >&2
    "$@"
}

# lks_need_root — state-changing lab steps run as root INSIDE the lab VM.
lks_need_root() {
    [[ "$LKS_DRY_RUN" == 1 ]] && return 0
    [[ "$(id -u)" -eq 0 ]] || lks_die "this step needs root inside the lab VM (run: sudo $0 ...)"
}

# lks_need_cmd CMD... — fail early with a clear message.
lks_need_cmd() {
    local c missing=0
    for c in "$@"; do
        if ! command -v "$c" >/dev/null 2>&1; then
            lks_warn "missing command: $c"
            missing=1
        fi
    done
    [[ "$missing" == 0 ]] || lks_die "install the missing commands (see labs/common/install-toolchain.sh)"
}

# lks_detect_distro — sets LKS_DISTRO_ID, LKS_DISTRO_VERSION, LKS_DISTRO_FAMILY.
# Families: debian, rhel, suse, arch, gentoo, alpine, void, nixos, unknown.
lks_detect_distro() {
    LKS_DISTRO_ID=unknown LKS_DISTRO_VERSION="" LKS_DISTRO_FAMILY=unknown
    if [[ -r /etc/os-release ]]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        LKS_DISTRO_ID="${ID:-unknown}"
        LKS_DISTRO_VERSION="${VERSION_ID:-}"
        local ids=" ${ID:-} ${ID_LIKE:-} "
        case "$ids" in
            *" debian "*|*" ubuntu "*)                 LKS_DISTRO_FAMILY=debian ;;
            *" rhel "*|*" fedora "*|*" centos "*|*" amzn "*) LKS_DISTRO_FAMILY=rhel ;;
            *" suse "*|*" opensuse "*|*" sles "*|*" opensuse-tumbleweed "*|*" opensuse-leap "*) LKS_DISTRO_FAMILY=suse ;;
            *" arch "*)                                LKS_DISTRO_FAMILY=arch ;;
            *" gentoo "*)                              LKS_DISTRO_FAMILY=gentoo ;;
            *" alpine "*)                              LKS_DISTRO_FAMILY=alpine ;;
            *" void "*)                                LKS_DISTRO_FAMILY=void ;;
            *" nixos "*)                               LKS_DISTRO_FAMILY=nixos ;;
        esac
    fi
    export LKS_DISTRO_ID LKS_DISTRO_VERSION LKS_DISTRO_FAMILY
}

# lks_pkg_install PKG... — install with the native package manager (inside the VM).
lks_pkg_install() {
    lks_detect_distro
    case "$LKS_DISTRO_FAMILY" in
        debian) lks_run env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@" ;;
        rhel)   lks_run dnf install -y "$@" ;;
        suse)   lks_run zypper --non-interactive install "$@" ;;
        arch)   lks_run pacman -S --needed --noconfirm "$@" ;;
        alpine) lks_run apk add "$@" ;;
        void)   lks_run xbps-install -y "$@" ;;
        gentoo) lks_run emerge --noreplace "$@" ;;
        nixos)  lks_die "NixOS: add the packages to environment.systemPackages and run nixos-rebuild" ;;
        *)      lks_die "unsupported distribution: $LKS_DISTRO_ID" ;;
    esac
}

# lks_backup FILE — copy FILE to FILE.lks-bak once, so cleanup.sh can restore it.
lks_backup() {
    local f="$1"
    [[ -e "$f" ]] || return 0
    [[ -e "$f.lks-bak" ]] && return 0
    lks_run cp -a -- "$f" "$f.lks-bak"
}

# lks_restore FILE — restore FILE from FILE.lks-bak if present.
lks_restore() {
    local f="$1"
    [[ -e "$f.lks-bak" ]] || return 0
    lks_run mv -f -- "$f.lks-bak" "$f"
}

# lks_check DESC CMD... — verification helper: prints PASS/FAIL, counts failures.
LKS_FAILURES=0
lks_check() {
    local desc="$1"; shift
    if "$@" >/dev/null 2>&1; then
        lks_ok "$desc"
    else
        lks_fail "$desc"
        LKS_FAILURES=$((LKS_FAILURES + 1))
    fi
}

# lks_summary — exit status for verify.sh: 0 all passed, 1 otherwise.
lks_summary() {
    if [[ "$LKS_FAILURES" -eq 0 ]]; then
        printf '\nAll checks passed.\n'
        return 0
    fi
    printf '\n%d check(s) failed.\n' "$LKS_FAILURES"
    return 1
}
