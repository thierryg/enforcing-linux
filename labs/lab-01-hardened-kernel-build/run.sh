#!/usr/bin/env bash
# lab-01 run.sh — download, verify, configure, build and install a hardened kernel.
#
# Usage (inside the lab VM):
#   ./run.sh [--step fetch|config|build|all] [--version 6.12.N] [--workdir DIR]
#            [--localmodconfig] [--keep-debug-info] [--jobs N] [--dry-run]
#   sudo ./run.sh --step install [--version 6.12.N] [--workdir DIR]
#
#   fetch    download linux-VER.tar.xz + .tar.sign from cdn.kernel.org, verify the
#            OpenPGP signature against the stable/mainline maintainer keys, extract
#   config   start from /boot/config-$(uname -r) (or defconfig), merge the lab fragments
#   build    make bindeb-pkg (Debian/Ubuntu) or make binrpm-pkg (Fedora/Rocky)
#   install  install the resulting package (needs root)
#   all      fetch + config + build (unprivileged); then run --step install with sudo
#
# Build as an unprivileged user. Only the install step needs root.
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

LAB_DIR="$(dirname "$(readlink -f "$0")")"
STEP=all
VERSION="${LAB01_VERSION:-6.12.121}"
WORKDIR="${LAB01_WORKDIR:-$HOME/lab01}"
LOCALMOD=0
KEEP_DEBUG=0
JOBS="$(nproc 2>/dev/null || echo 2)"
LOCALVERSION="-lab01"

# OpenPGP fingerprints of the kernel.org release signers (https://www.kernel.org/signature.html).
#   Linus Torvalds:      ABAF 11C6 5A29 70B1 30AB  E3C4 79BE 3E43 0041 1886  (mainline, x.y)
#   Greg Kroah-Hartman:  647F 2865 4894 E3BD 4571  99BE 38DB BDC8 6092 693E  (stable, x.y.z)
TRUSTED_FPRS="ABAF11C65A2970B130ABE3C479BE3E4300411886 647F28654894E3BD457199BE38DBBDC86092693E"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --step)            STEP="${2:?}"; shift 2 ;;
        --version)         VERSION="${2:?}"; shift 2 ;;
        --workdir)         WORKDIR="${2:?}"; shift 2 ;;
        --jobs)            JOBS="${2:?}"; shift 2 ;;
        --localmodconfig)  LOCALMOD=1; shift ;;
        --keep-debug-info) KEEP_DEBUG=1; shift ;;
        -h|--help)         sed -n '2,18p' "$0"; exit 0 ;;
        *) lks_die "unknown argument: $1" ;;
    esac
done
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || lks_die "bad --version '$VERSION'"
case "$STEP" in fetch|config|build|install|all) ;; *) lks_die "bad --step '$STEP'" ;; esac

SRC="$WORKDIR/linux-$VERSION"
MAJOR="${VERSION%%.*}"
URL_BASE="https://cdn.kernel.org/pub/linux/kernel/v${MAJOR}.x"

# Everything below writes files or changes the system: guard first.
lks_require_lab_vm

kernel_arch() {
    case "$(uname -m)" in
        x86_64)  echo x86_64 ;;
        aarch64) echo arm64 ;;
        *) lks_die "unsupported architecture $(uname -m) (lab covers x86_64 and arm64)" ;;
    esac
}

step_fetch() {
    lks_need_cmd curl gpg xz tar
    lks_run mkdir -p -- "$WORKDIR"
    local tarball="$WORKDIR/linux-$VERSION.tar.xz" sig="$WORKDIR/linux-$VERSION.tar.sign"
    [[ -e "$tarball" ]] || lks_run curl --proto '=https' --tlsv1.2 -fL -o "$tarball" "$URL_BASE/linux-$VERSION.tar.xz"
    [[ -e "$sig" ]]     || lks_run curl --proto '=https' --tlsv1.2 -fL -o "$sig" "$URL_BASE/linux-$VERSION.tar.sign"

    # Import the signers' keys through WKD (Web Key Directory) on kernel.org.
    lks_run gpg --locate-keys torvalds@kernel.org gregkh@kernel.org

    # The .tar.sign signs the UNCOMPRESSED tar, so decompress on the fly.
    lks_log "verifying OpenPGP signature of linux-$VERSION.tar"
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        printf '[dry-run] xz -cd %s | gpg --status-fd 1 --verify %s -\n' "$tarball" "$sig"
    else
        local status fpr
        status="$(xz -cd -- "$tarball" | gpg --status-fd 1 --verify -- "$sig" - 2>/dev/null)" \
            || lks_die "signature verification FAILED for $tarball — delete it and download again"
        fpr="$(awk '$2 == "VALIDSIG" {print $NF}' <<<"$status" | head -n1)"
        [[ -n "$fpr" ]] || lks_die "no VALIDSIG status line from gpg"
        [[ " $TRUSTED_FPRS " == *" $fpr "* ]] \
            || lks_die "good signature, but by unexpected key $fpr (not a kernel.org release key)"
        lks_log "good signature by primary key $fpr"
    fi
    [[ -d "$SRC" ]] || lks_run tar -xJf "$tarball" -C "$WORKDIR"
}

step_config() {
    lks_need_cmd make gcc flex bison bc
    [[ -d "$SRC" || "$LKS_DRY_RUN" == 1 ]] || lks_die "$SRC missing: run --step fetch first"
    local arch base
    arch="$(kernel_arch)"
    base="/boot/config-$(uname -r)"
    if [[ -r "$base" ]]; then
        lks_log "base config: $base (distribution kernel)"
        lks_run cp -- "$base" "$SRC/.config"
        lks_run make -C "$SRC" olddefconfig
    else
        lks_log "no $base: starting from defconfig"
        lks_run make -C "$SRC" defconfig
    fi
    if [[ "$LOCALMOD" == 1 ]]; then
        # Keep only modules loaded right now: 3-5x faster build, but hardware or
        # features not in use now (USB sticks, other filesystems) will be missing.
        lks_run make -C "$SRC" LMC_KEEP="drivers/usb:fs" localmodconfig
    fi
    # Distribution configs reference the vendor's certificate files, which are not in
    # the upstream tree. Empty them so the build generates its own signing key.
    lks_run "$SRC/scripts/config" --file "$SRC/.config" \
        --set-str SYSTEM_TRUSTED_KEYS "" --set-str SYSTEM_REVOCATION_KEYS "" \
        --set-str LOCALVERSION "$LOCALVERSION" --disable LOCALVERSION_AUTO
    if [[ "$KEEP_DEBUG" == 0 ]]; then
        # Debug info makes the build 2-4x slower and the packages GBs larger.
        # Side effect: DEBUG_INFO_BTF goes away, so CO-RE eBPF tools need a BTF-enabled kernel.
        lks_run "$SRC/scripts/config" --file "$SRC/.config" \
            --disable DEBUG_INFO --disable DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT \
            --disable DEBUG_INFO_DWARF4 --disable DEBUG_INFO_DWARF5 --enable DEBUG_INFO_NONE
    fi
    # Merge the lab fragments. Without -m, merge_config.sh runs "make alldefconfig"
    # and prints "Value requested for CONFIG_X not in final .config" for every
    # request that Kconfig dependencies overrode.
    lks_run env -C "$SRC" ./scripts/kconfig/merge_config.sh .config \
        "$LAB_DIR/hardening-lab.config" "$LAB_DIR/hardening-$arch.config"
    lks_run make -C "$SRC" olddefconfig
    if [[ "$LKS_DRY_RUN" == 0 ]]; then
        "$LAB_DIR/verify.sh" --config "$SRC/.config" || \
            lks_warn "some fragment requests did not survive (read the list above)"
    fi
}

pkg_target() {
    lks_detect_distro
    case "$LKS_DISTRO_FAMILY" in
        debian) echo bindeb-pkg ;;
        rhel|suse) echo binrpm-pkg ;;
        *) lks_die "no package target for $LKS_DISTRO_ID: use 'make -j && make modules_install install' by hand" ;;
    esac
}

step_build() {
    [[ "$(id -u)" -ne 0 || "$LKS_DRY_RUN" == 1 ]] || lks_warn "building as root is unnecessary: build as a normal user"
    local target
    target="$(pkg_target)"
    lks_log "building $target with -j$JOBS (30-120 min on 4 vCPUs)"
    lks_run make -C "$SRC" -j"$JOBS" "$target"
    lks_log "packages: $( [[ $target == bindeb-pkg ]] && echo "$WORKDIR/*.deb" || echo "$SRC/rpmbuild/RPMS/*/" )"
}

step_install() {
    lks_need_root
    local target
    target="$(pkg_target)"
    if [[ "$target" == bindeb-pkg ]]; then
        local deb="" f
        for f in "$WORKDIR/linux-image-${VERSION}${LOCALVERSION}"_*.deb; do
            if [[ -e "$f" && "$f" != *-dbg_* ]]; then deb="$f"; fi
        done
        [[ -n "$deb" || "$LKS_DRY_RUN" == 1 ]] || lks_die "no linux-image deb in $WORKDIR: run --step build first"
        lks_run apt-get install -y "${deb:-$WORKDIR/linux-image-${VERSION}${LOCALVERSION}_VERSION_ARCH.deb}"
    else
        local rpm="" f
        for f in "$SRC"/rpmbuild/RPMS/*/kernel-"${VERSION}${LOCALVERSION//-/_}"*.rpm; do
            if [[ -e "$f" && "$f" != *-headers-* && "$f" != *-devel-* ]]; then rpm="$f"; fi
        done
        [[ -n "$rpm" || "$LKS_DRY_RUN" == 1 ]] || lks_die "no kernel rpm under $SRC/rpmbuild/RPMS: run --step build first"
        lks_run dnf install -y "${rpm:-$SRC/rpmbuild/RPMS/ARCH/kernel-VERSION.rpm}"
    fi
    lks_log "installed. The new kernel is NOT the default on every distro: pick it in the boot menu"
    lks_log "or set it with grub-set-default / grubby --set-default, then reboot and run ./verify.sh"
}

case "$STEP" in
    fetch)   step_fetch ;;
    config)  step_config ;;
    build)   step_build ;;
    install) step_install ;;
    all)     step_fetch; step_config; step_build
             lks_log "next: sudo $0 --step install --version $VERSION --workdir $WORKDIR" ;;
esac
