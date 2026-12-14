#!/usr/bin/env bash
# Lab 11 - build a CONFIG_RUST=y kernel, load the Rust samples, then build
# and load an out-of-tree Rust module.  [LAB ONLY]
#
# Usage: ./run.sh [--dry-run] [--i-am-in-a-lab-vm] <step>
#   fetch    download linux-$KVER.tar.xz (+ .tar.sign) into $WORK   (user)
#   build    configure (localmodconfig + Rust) and build with LLVM=1 (user)
#   install  modules_install + install                             (root)
#   samples  after rebooting into the new kernel: load rust_minimal and
#            rust_misc_device, run the misc-device test             (root)
#   oot      build and load src/rust_lab11.rs out of tree           (root)
# Environment: KVER (default 6.18), WORK (default $HOME/lks-lab11),
#   JOBS (default nproc), RUSTC/BINDGEN/RUST_LIB_SRC (Ubuntu 24.04, README 6)
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

LAB_DIR="$(dirname "$(readlink -f "$0")")"
KVER="${KVER:-6.18}"
WORK="${WORK:-$HOME/lks-lab11}"
TREE="$WORK/linux-$KVER"
JOBS="${JOBS:-$(nproc)}"
STEP="${1:-}"
MAKEVARS=(LLVM=1)
[[ -n "${RUSTC:-}" ]]        && MAKEVARS+=("RUSTC=$RUSTC")
[[ -n "${BINDGEN:-}" ]]      && MAKEVARS+=("BINDGEN=$BINDGEN")
[[ -n "${RUST_LIB_SRC:-}" ]] && MAKEVARS+=("RUST_LIB_SRC=$RUST_LIB_SRC")

usage() { sed -n '3,16p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ -n "$STEP" ]] || usage
[[ "$KVER" =~ ^6\.[0-9]+(\.[0-9]+)?$ ]] || lks_die "KVER must look like 6.18 or 6.12.40"

lks_require_lab_vm      # before ANY state change (also for builds: hours of CPU, GBs of disk)

kmajor_minor() { local v="${1#6.}"; echo "${v%%.*}"; }   # 6.18.3 -> 18

step_fetch() {
    lks_need_cmd curl xz
    local base="https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$KVER"
    lks_run mkdir -p "$WORK"
    lks_run curl -fL --proto '=https' -o "$WORK/linux-$KVER.tar.xz" "$base.tar.xz"
    lks_run curl -fL --proto '=https' -o "$WORK/linux-$KVER.tar.sign" "$base.tar.sign"
    if command -v gpg >/dev/null 2>&1 && [[ "$LKS_DRY_RUN" != 1 ]]; then
        # The signature covers the uncompressed tar (kernel.org/signature.html).
        if xz -cd "$WORK/linux-$KVER.tar.xz" | gpg --verify "$WORK/linux-$KVER.tar.sign" - ; then
            lks_log "signature verified"
        else
            lks_warn "signature NOT verified: import the release keys first (README 7.1), or accept the risk in this lab"
        fi
    fi
    lks_run tar -C "$WORK" -xf "$WORK/linux-$KVER.tar.xz"
}

step_build() {
    [[ "$LKS_DRY_RUN" == 1 ]] || lks_need_cmd make clang ld.lld rustc "${BINDGEN:-bindgen}" flex bison bc
    [[ "$LKS_DRY_RUN" == 1 || -d "$TREE" ]] || lks_die "run '$0 fetch' first"
    [[ "$(id -u)" -ne 0 ]] || lks_warn "building as root is unnecessary; prefer a normal user"
    lks_log "toolchain check (make rustavailable)"
    lks_run make -C "$TREE" "${MAKEVARS[@]}" rustavailable

    lks_log "start from the running distro config, keep only loaded modules"
    lks_run cp "/boot/config-$(uname -r)" "$TREE/.config"
    lks_run make -C "$TREE" "${MAKEVARS[@]}" olddefconfig
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        lks_run make -C "$TREE" "${MAKEVARS[@]}" localmodconfig
    else
        yes '' | make -C "$TREE" "${MAKEVARS[@]}" localmodconfig >/dev/null
    fi

    local sc="$TREE/scripts/config" minor
    minor="$(kmajor_minor "$KVER")"
    lks_log "enable Rust and the samples; remove distro-only signing settings"
    lks_run "$sc" --file "$TREE/.config" \
        --set-str SYSTEM_TRUSTED_KEYS "" --set-str SYSTEM_REVOCATION_KEYS "" \
        --enable RUST --enable SAMPLES --enable SAMPLES_RUST \
        --module SAMPLE_RUST_MINIMAL
    if (( minor >= 14 )); then
        lks_run "$sc" --file "$TREE/.config" --module SAMPLE_RUST_MISC_DEVICE
    fi
    if (( minor < 15 )); then
        # 6.12: CONFIG_RUST depends on !MODVERSIONS (GENDWARFKSYMS came later).
        lks_run "$sc" --file "$TREE/.config" --disable MODVERSIONS
    fi
    lks_run make -C "$TREE" "${MAKEVARS[@]}" olddefconfig
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        grep -E '^CONFIG_RUST=|^CONFIG_SAMPLE_RUST_(MINIMAL|MISC_DEVICE)=' "$TREE/.config" \
            || lks_die "CONFIG_RUST did not stick: run 'make LLVM=1 menuconfig' and read the RUST dependencies (README 10)"
    fi
    lks_log "build with $JOBS jobs (expect 20-90 minutes)"
    lks_run make -C "$TREE" "${MAKEVARS[@]}" -j"$JOBS"
}

step_install() {
    lks_need_root
    [[ "$LKS_DRY_RUN" == 1 || -f "$TREE/vmlinux" ]] || lks_die "no built kernel in $TREE: run '$0 build' first"
    lks_run make -C "$TREE" "${MAKEVARS[@]}" modules_install
    lks_run make -C "$TREE" "${MAKEVARS[@]}" install
    lks_log "reboot and pick the new kernel (uname -r should end in $KVER), then: sudo $0 samples"
}

step_samples() {
    lks_need_root
    lks_need_cmd modprobe gcc
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        grep -q '^CONFIG_RUST=y' "/boot/config-$(uname -r)" 2>/dev/null \
            || lks_die "running kernel $(uname -r) is not CONFIG_RUST=y: reboot into the lab kernel"
    fi
    lks_run modprobe rust_minimal
    lks_run modprobe -r rust_minimal
    if modinfo rust_misc_device >/dev/null 2>&1 || [[ "$LKS_DRY_RUN" == 1 ]]; then
        lks_run modprobe rust_misc_device
        lks_run gcc -std=c11 -Wall -Wextra -Werror -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
            -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now \
            -o "$LAB_DIR/src/test_rust_misc" "$LAB_DIR/src/test_rust_misc.c"
        lks_run "$LAB_DIR/src/test_rust_misc"
        lks_run modprobe -r rust_misc_device
    else
        lks_warn "rust_misc_device not available (added in v6.14; 6.12 has only rust_minimal and rust_print)"
    fi
    [[ "$LKS_DRY_RUN" == 1 ]] || dmesg | grep -E 'rust_minimal|rust_misc_device' | tail -n 12
}

step_oot() {
    lks_need_root
    local kdir minor src="$LAB_DIR/src"
    kdir="/lib/modules/$(uname -r)/build"
    minor="$(uname -r | sed -E 's/^6\.([0-9]+).*/\1/')"
    if [[ "$minor" =~ ^[0-9]+$ ]] && (( minor < 17 )); then
        lks_log "kernel 6.$minor: module! uses 'author:' (rewrite the 6.18 'authors:' key)"
        lks_run sed -i -E 's/^    authors: \["(.*)"\],/    author: "\1",/' "$src/rust_lab11.rs"
    fi
    lks_run make -C "$src" KDIR="$kdir" "${MAKEVARS[@]}"
    lks_run modinfo "$src/rust_lab11.ko"
    lks_run insmod "$src/rust_lab11.ko"
    lks_run rmmod rust_lab11
    [[ "$LKS_DRY_RUN" == 1 ]] || dmesg | grep rust_lab11 | tail -n 4
}

case "$STEP" in
    fetch)   step_fetch ;;
    build)   step_build ;;
    install) step_install ;;
    samples) step_samples ;;
    oot)     step_oot ;;
    *)       usage ;;
esac
