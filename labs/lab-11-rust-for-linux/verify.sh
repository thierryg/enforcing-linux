#!/usr/bin/env bash
# Lab 11 - read-only checks on the running Rust-enabled kernel.
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
CFG="/boot/config-$(uname -r)"
cfg()          { grep -q "^$1" "$CFG" 2>/dev/null || zgrep -q "^$1" /proc/config.gz 2>/dev/null; }
sample_mod()   { modinfo rust_minimal >/dev/null 2>&1; }
oot_built()    { [[ -f "$SRC/rust_lab11.ko" ]]; }
oot_is_rust()  { modinfo -F description "$SRC/rust_lab11.ko" | grep -q 'Rust'; }
none_loaded()  { ! grep -qE '^(rust_minimal|rust_misc_device|rust_lab11) ' /proc/modules; }

lks_check "running kernel has CONFIG_RUST=y"           cfg CONFIG_RUST=y
lks_check "CONFIG_SAMPLE_RUST_MINIMAL is m"             cfg CONFIG_SAMPLE_RUST_MINIMAL=m
lks_check "rust_minimal module is installed"            sample_mod
lks_check "out-of-tree rust_lab11.ko was built"         oot_built
lks_check "rust_lab11.ko has the expected modinfo"      oot_is_rust
lks_check "no lab Rust module left loaded"              none_loaded
lks_summary
