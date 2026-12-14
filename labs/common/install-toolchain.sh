#!/usr/bin/env bash
# labs/common/install-toolchain.sh — install the kernel-security development toolchain
# (SPEC §25) INSIDE A LAB VM.
#
# Usage:
#   sudo ./install-toolchain.sh [--group G]... [--all] [--rustup] [--no-extra-repos]
#                               [--dry-run] [--i-am-in-a-lab-vm] [--list]
#
# Groups (repeat --group or use commas, e.g. --group kernel-build,clang,bpf):
#   kernel-build    gcc, make, bc, bison, flex, OpenSSL and libelf headers, pahole, cpio, rsync...
#   clang           clang, llvm, lld (LLVM=1 builds, BPF backend)
#   bpf             libbpf headers, bpftool, bpftrace, headers for the running kernel
#   rust            rustc, cargo, rust-src, bindgen, rustfmt, clippy (Rust-for-Linux)
#   analysis        sparse, coccinelle, smatch, cppcheck, clang static analyzer
#   debug           gdb, qemu-system-x86_64 / aarch64, qemu-img
#   cross           aarch64 cross binutils + gcc (or a note to use LLVM=1)
#   security-tools  lynis, aide, auditd, OpenSCAP + SSG, SELinux/AppArmor tools, nftables,
#                   mokutil, sbsigntool, tpm2-tools, ima-evm-utils, libseccomp, checksec...
# Default when no --group is given: kernel-build.
#
# Safety: changes system state (package installation), so it calls lks_require_lab_vm
# before doing anything; on a non-VM host it refuses unless --dry-run (prints only) or
# --i-am-in-a-lab-vm is given. Every package name below was checked on the official
# package index of the distribution on 2026-12-10 (sources next to each table).

set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$(readlink -f "$0")")/lib.sh"

lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

ALL_GROUPS="kernel-build clang bpf rust analysis debug cross security-tools"
GROUPS_SEL=()
USE_RUSTUP=0
EXTRA_REPOS=1
LIST=0

usage() { sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --group)
            [[ $# -ge 2 ]] || lks_die "--group needs a value"
            IFS=',' read -r -a _g <<<"$2"
            GROUPS_SEL+=("${_g[@]}")
            shift 2 ;;
        --group=*)
            IFS=',' read -r -a _g <<<"${1#--group=}"
            GROUPS_SEL+=("${_g[@]}")
            shift ;;
        --all)            read -r -a GROUPS_SEL <<<"$ALL_GROUPS"; shift ;;
        --rustup)         USE_RUSTUP=1; shift ;;
        --no-extra-repos) EXTRA_REPOS=0; shift ;;
        --list)           LIST=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        *)                usage >&2; lks_die "unknown argument: $1" ;;
    esac
done
[[ ${#GROUPS_SEL[@]} -gt 0 ]] || GROUPS_SEL=(kernel-build)
for g in "${GROUPS_SEL[@]}"; do
    [[ " $ALL_GROUPS " == *" $g "* ]] || lks_die "unknown group '$g' (valid: $ALL_GROUPS)"
done

# ---------------------------------------------------------------------------
# Distribution variant
# ---------------------------------------------------------------------------
lks_detect_distro
MAJOR="${LKS_DISTRO_VERSION%%.*}"
KREL="$(uname -r)"
case "$LKS_DISTRO_FAMILY:$LKS_DISTRO_ID" in
    debian:ubuntu)                        VARIANT=ubuntu ;;
    debian:*)                             VARIANT=debian ;;
    rhel:fedora)                          VARIANT=fedora ;;
    rhel:rocky|rhel:rhel|rhel:almalinux|rhel:centos|rhel:ol) VARIANT=el ;;
    rhel:*)                               VARIANT=el ;;
    suse:*)                               VARIANT=suse ;;
    arch:*)                               VARIANT=arch ;;
    alpine:*)                             VARIANT=alpine ;;
    *)                                    VARIANT=unsupported ;;
esac

# Notes printed at the end for tools that are not packaged on this distribution.
NOTES=()
note() { NOTES+=("$*"); }

# pkgs_for GROUP — sets PKG_LINE to the package list for $VARIANT and records notes.
# (It must run in the current shell, not in $(...), so that NOTES survive.)
PKG_LINE=""
out() { PKG_LINE="$*"; }
# ---------------------------------------------------------------------------
# Sources (all checked 2026-12-10):
#   Debian 13 "trixie":  https://packages.debian.org/trixie/<pkg>  (madison: qa.debian.org/madison.php)
#   Ubuntu 24.04 "noble": https://packages.ubuntu.com/noble/<pkg>   (madison, ubuntu table)
#   Fedora 45:           https://packages.fedoraproject.org/ (mdapi.fedoraproject.org/f45/pkg/<pkg>)
#   Rocky 9 / 10:        https://download.rockylinux.org/pub/rocky/{9,10}/{BaseOS,AppStream,CRB}/
#                        EPEL: https://packages.fedoraproject.org/ (mdapi epel9 / epel10)
#   openSUSE Tumbleweed: https://download.opensuse.org/tumbleweed/repo/oss/ (software.opensuse.org)
#   Arch Linux:          https://archlinux.org/packages/ (AUR: https://aur.archlinux.org/)
#   Alpine 3.25:         https://pkgs.alpinelinux.org/packages (main + community)
# ---------------------------------------------------------------------------
pkgs_for() {
    local g="$1"
    PKG_LINE=""
    case "$g:$VARIANT" in
    # ---- kernel-build ------------------------------------------------------
    kernel-build:debian|kernel-build:ubuntu)
        # pahole is the binary package (dwarves is a transitional/source name).
        out build-essential bc bison flex libssl-dev libelf-dev pahole cpio rsync kmod \
             libncurses-dev git xz-utils zstd lz4 python3 perl ;;
    kernel-build:fedora|kernel-build:el)
        out gcc make bc bison flex openssl openssl-devel elfutils-libelf-devel elfutils-devel \
             dwarves cpio rsync kmod ncurses-devel git xz zstd lz4 perl python3 ;;
    kernel-build:suse)
        out gcc make bc bison flex libopenssl-devel libelf-devel dwarves cpio rsync kmod \
             ncurses-devel git xz zstd lz4 perl ;;
    kernel-build:arch)
        out base-devel bc bison flex cpio pahole libelf openssl rsync kmod ncurses git xz zstd \
             lz4 perl python ;;
    kernel-build:alpine)
        out build-base bc bison flex openssl-dev elfutils-dev pahole cpio rsync kmod ncurses-dev \
             git xz zstd lz4 perl python3 linux-headers diffutils findutils ;;

    # ---- clang -------------------------------------------------------------
    clang:debian|clang:ubuntu|clang:fedora|clang:el|clang:suse|clang:arch)
        out clang llvm lld ;;
    clang:alpine)
        # Alpine 3.25 ships version-suffixed LLVM packages (clang23, llvm23, lld23).
        note "alpine: LLVM is version-suffixed; build with LLVM=1 if clang/ld.lld are on PATH, else PATH=/usr/lib/llvm23/bin:\$PATH [VERIFY: Alpine LLVM install path]"
        out clang23 llvm23 lld23 ;;

    # ---- bpf ---------------------------------------------------------------
    bpf:debian)
        out libbpf-dev bpftool bpftrace "linux-headers-$KREL" ;;
    bpf:ubuntu)
        # Ubuntu ships bpftool inside linux-tools-<kernel release> (wrapper in linux-tools-common).
        out libbpf-dev bpftrace linux-tools-common "linux-tools-$KREL" "linux-headers-$KREL" ;;
    bpf:fedora)
        out libbpf-devel bpftool bpftrace "kernel-devel-$KREL" kernel-headers ;;
    bpf:el)
        # libbpf-devel is in CRB on Rocky 9 and 10.
        out libbpf-devel bpftool bpftrace "kernel-devel-$KREL" kernel-headers ;;
    bpf:suse)
        out libbpf-devel bpftool bpftrace kernel-default-devel ;;
    bpf:arch)
        # Arch names the bpftool package "bpf". Pick linux-lts-headers for the LTS kernel.
        out libbpf bpf bpftrace linux-headers ;;
    bpf:alpine)
        note "alpine: kernel module headers are linux-lts-dev (linux-lts) or linux-virt-dev (linux-virt); adjust to your kernel flavour"
        out libbpf-dev bpftool bpftrace linux-lts-dev ;;

    # ---- rust --------------------------------------------------------------
    rust:debian)
        # trixie: rustc 1.85, bindgen 0.71 (kernel minimum: rustc 1.78, bindgen 0.65.1).
        out rustc cargo rust-src bindgen rustfmt rust-clippy ;;
    rust:ubuntu)
        # Documentation/rust/quick-start.rst: 24.04 needs the versioned packages.
        note "ubuntu 24.04: build with  make LLVM=1 RUSTC=rustc-1.80 RUSTDOC=rustdoc-1.80 BINDGEN=bindgen-0.65"
        note "ubuntu 24.04: export RUST_LIB_SRC=/usr/src/rustc-\$(rustc-1.80 --version | cut -d' ' -f2)/library"
        out rustc-1.80 rust-1.80-src bindgen-0.65 rustfmt-1.80 rust-1.80-clippy ;;
    rust:fedora|rust:el)
        # bindgen-cli is in CRB on Rocky 9/10.
        out rust cargo rust-src bindgen-cli rustfmt clippy ;;
    rust:suse)
        out rust cargo rust-src rust-bindgen ;;
    rust:arch)
        out rust rust-src rust-bindgen ;;
    rust:alpine)
        out rust cargo rust-src rust-bindgen ;;

    # ---- analysis ----------------------------------------------------------
    analysis:debian|analysis:ubuntu)
        note "$VARIANT: smatch is not packaged; build it: git clone https://github.com/error27/smatch && make -C smatch"
        out sparse coccinelle cppcheck clang-tools ;;
    analysis:fedora)
        out sparse coccinelle smatch cppcheck clang-analyzer clang-tools-extra ;;
    analysis:el)
        if [[ "$MAJOR" == 9 ]]; then
            note "el9: coccinelle is not packaged (not in EPEL 9); build from https://github.com/coccinelle/coccinelle or use a Fedora VM"
            out sparse smatch cppcheck clang-analyzer clang-tools-extra   # sparse/smatch/cppcheck: EPEL 9
        else
            note "el$MAJOR: sparse, smatch and coccinelle are not packaged (not in EPEL $MAJOR as of 2026-12-10); build from source or use a Fedora VM"
            out cppcheck clang-analyzer clang-tools-extra                 # cppcheck: EPEL 10
        fi ;;
    analysis:suse)
        out sparse coccinelle smatch cppcheck clang-tools ;;
    analysis:arch)
        note "arch: coccinelle and smatch are AUR-only (https://aur.archlinux.org/packages/coccinelle, /smatch); scan-build ships with clang"
        out sparse cppcheck clang ;;
    analysis:alpine)
        note "alpine: coccinelle and smatch are not packaged; build from source"
        out sparse cppcheck clang23-analyzer clang23-extra-tools ;;

    # ---- debug -------------------------------------------------------------
    debug:debian|debug:ubuntu)
        out gdb qemu-system-x86 qemu-system-arm qemu-utils ;;   # qemu-system-arm includes aarch64
    debug:fedora)
        out gdb qemu-system-x86 qemu-system-aarch64 qemu-img ;;
    debug:el)
        note "el$MAJOR: qemu-system-aarch64 is not packaged; RHEL-family qemu-kvm only emulates the host architecture"
        out gdb qemu-kvm qemu-img ;;
    debug:suse)
        out gdb qemu-x86 qemu-arm qemu-tools ;;
    debug:arch)
        out gdb qemu-system-x86 qemu-system-aarch64 qemu-img ;;
    debug:alpine)
        out gdb qemu-system-x86_64 qemu-system-aarch64 qemu-img ;;

    # ---- cross -------------------------------------------------------------
    cross:debian|cross:ubuntu)
        out gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu ;;
    cross:fedora|cross:el)
        # Fedora's (and EPEL's) cross GCC is for building kernels only: no cross glibc.
        out gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu ;;
    cross:suse)
        note "suse: cross compilers are version-suffixed (cross-aarch64-gcc14/15/16); prefix is aarch64-suse-linux- [VERIFY: prefix]"
        out cross-aarch64-gcc15 cross-aarch64-binutils ;;
    cross:arch)
        out aarch64-linux-gnu-gcc aarch64-linux-gnu-binutils ;;
    cross:alpine)
        note "alpine: no aarch64-linux cross GCC is packaged (gcc-aarch64-none-elf is bare-metal); use: make LLVM=1 ARCH=arm64"
        out "" ;;

    # ---- security-tools ----------------------------------------------------
    security-tools:debian)
        note "debian 13: kernel-hardening-checker is in trixie-backports (apt install -t trixie-backports kernel-hardening-checker)"
        out lynis aide auditd openscap-scanner ssg-debderived apparmor-utils policycoreutils setools \
             selinux-utils nftables keyutils mokutil sbsigntool tpm2-tools ima-evm-utils libseccomp-dev \
             checksec strace libcap-ng-utils trace-cmd ;;
    security-tools:ubuntu)
        note "ubuntu 24.04: kernel-hardening-checker is not packaged; use pipx install git+https://github.com/a13xp0p0v/kernel-hardening-checker"
        out lynis aide auditd openscap-scanner ssg-debderived apparmor-utils policycoreutils setools \
             selinux-utils nftables keyutils mokutil sbsigntool tpm2-tools ima-evm-utils libseccomp-dev \
             checksec strace libcap-ng-utils trace-cmd ;;
    security-tools:fedora)
        out lynis aide audit openscap-scanner scap-security-guide checksec policycoreutils \
             setools-console nftables keyutils mokutil pesign sbsigntools tpm2-tools ima-evm-utils \
             libseccomp-devel strace libcap-ng-utils trace-cmd ;;
    security-tools:el)
        # lynis, checksec, sbsigntools: EPEL.
        out lynis aide audit openscap-scanner scap-security-guide checksec policycoreutils \
             setools-console nftables keyutils mokutil pesign sbsigntools tpm2-tools ima-evm-utils \
             libseccomp-devel strace libcap-ng-utils trace-cmd ;;
    security-tools:suse)
        out lynis aide audit openscap-utils scap-security-guide checksec apparmor-utils apparmor-parser \
             policycoreutils setools-console nftables keyutils mokutil pesign sbsigntools tpm2.0-tools \
             evmctl libseccomp-devel strace libcap-ng-utils trace-cmd ;;
    security-tools:arch)
        note "arch: aide, policycoreutils, setools, ima-evm-utils and scap-security-guide are AUR-only"
        out lynis audit openscap checksec apparmor nftables keyutils mokutil sbsigntools tpm2-tools \
             libseccomp strace libcap-ng trace-cmd kernel-hardening-checker ;;
    security-tools:alpine)
        note "alpine: lynis, aide, checksec, trace-cmd and SELinux userspace are not packaged"
        out audit openscap apparmor apparmor-utils nftables keyutils mokutil sbsigntool tpm2-tools \
             ima-evm-utils libseccomp-dev strace libcap-ng-utils ;;
    *)
        out "" ;;
    esac
}

if [[ "$LIST" == 1 ]]; then
    lks_log "distribution: $LKS_DISTRO_ID $LKS_DISTRO_VERSION (variant $VARIANT)"
    for g in "${GROUPS_SEL[@]}"; do
        pkgs_for "$g"
        printf '%-15s %s\n' "$g" "$PKG_LINE"
    done
    if [[ ${#NOTES[@]} -gt 0 ]]; then printf '  note: %s\n' "${NOTES[@]}"; fi
    exit 0
fi

# ---------------------------------------------------------------------------
# Safety gate: nothing below runs on a non-VM host (except --dry-run).
# ---------------------------------------------------------------------------
lks_require_lab_vm
lks_need_root

[[ "$VARIANT" != unsupported ]] || lks_die "unsupported distribution '$LKS_DISTRO_ID' (family $LKS_DISTRO_FAMILY). Gentoo/Void/NixOS: see docs/24-laboratories/24.1-development-environment.md"

lks_log "distribution: $LKS_DISTRO_ID $LKS_DISTRO_VERSION (variant $VARIANT), kernel $KREL"
lks_log "groups: ${GROUPS_SEL[*]}"

# ---------------------------------------------------------------------------
# Repository preparation
# ---------------------------------------------------------------------------
case "$VARIANT" in
    debian|ubuntu) lks_run apt-get update ;;
    el)
        if [[ "$EXTRA_REPOS" == 1 ]]; then
            # CRB carries libbpf-devel and bindgen-cli; EPEL carries sparse, smatch, cppcheck,
            # lynis, checksec, sbsigntools and the aarch64 cross toolchain.
            lks_log "enabling CRB and EPEL (pass --no-extra-repos to skip)"
            lks_run dnf install -y dnf-plugins-core
            lks_run dnf config-manager --set-enabled crb
            lks_run dnf install -y epel-release
        else
            lks_warn "--no-extra-repos: packages from CRB/EPEL will fail to install"
        fi ;;
    suse)   lks_run zypper --non-interactive refresh ;;
    arch)   lks_run pacman -Syu --noconfirm ;;   # never -Sy alone (partial upgrades)
    alpine) lks_run apk update ;;
esac

# ---------------------------------------------------------------------------
# Install
# ---------------------------------------------------------------------------
PKGS=()
for g in "${GROUPS_SEL[@]}"; do
    pkgs_for "$g"
    read -r -a _p <<<"$PKG_LINE"
    [[ ${#_p[@]} -gt 0 ]] && PKGS+=("${_p[@]}")
done
# de-duplicate, keep order
declare -A _seen=()
UNIQ=()
for p in "${PKGS[@]+"${PKGS[@]}"}"; do
    [[ -n "$p" && -z "${_seen[$p]:-}" ]] || continue
    _seen[$p]=1
    UNIQ+=("$p")
done

if [[ ${#UNIQ[@]} -gt 0 ]]; then
    lks_log "installing ${#UNIQ[@]} packages"
    lks_pkg_install "${UNIQ[@]}"
fi

# ---------------------------------------------------------------------------
# Rust via rustup (preferred for kernel work: pin the exact version the tree wants)
# ---------------------------------------------------------------------------
if [[ "$USE_RUSTUP" == 1 ]]; then
    case "$VARIANT" in
        debian|ubuntu|fedora|suse|arch|alpine) lks_pkg_install rustup ;;
        el) note "el: rustup is not packaged; install it as the lab user from https://rustup.rs (verify the script before running it)" ;;
    esac
    note "rustup (run as the unprivileged lab user, inside the kernel tree):"
    note "  rustup override set \$(scripts/min-tool-version.sh rustc)   # or a newer stable"
    note "  rustup component add rust-src rustfmt clippy"
    note "  cargo install --locked bindgen-cli"
    note "  make LLVM=1 rustavailable"
fi

lks_log "done."
if [[ ${#NOTES[@]} -gt 0 ]]; then
    printf '\nNotes for %s:\n' "$VARIANT"
    printf '  - %s\n' "${NOTES[@]}"
fi
