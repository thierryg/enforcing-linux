#!/usr/bin/env bash
# Lab 10 - read-only checks of the loaded driver.
# Usage: ./verify.sh   (root is needed only to read dmesg on restricted hosts)
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

DEV=/dev/lks_lab10
mode_is_0600()   { [[ "$(stat -c %a "$DEV")" == 600 ]]; }
owner_is_root()  { [[ "$(stat -c %U:%G "$DEV")" == root:root ]]; }
is_chardev()     { [[ -c "$DEV" ]]; }
module_loaded()  { grep -q '^lab10_drv ' /proc/modules; }
not_world_open() { ! [[ -r "$DEV" && "$(id -u)" -ne 0 ]]; }
license_gpl()    { [[ "$(modinfo -F license lab10_drv 2>/dev/null || modinfo -F license "$(dirname "$(readlink -f "$0")")/src/lab10_drv.ko")" == GPL ]]; }

lks_check "module lab10_drv is loaded"            module_loaded
lks_check "$DEV is a character device"            is_chardev
lks_check "$DEV mode is 0600 (miscdevice.mode)"   mode_is_0600
lks_check "$DEV is owned by root:root"            owner_is_root
lks_check "$DEV not readable by this non-root user" not_world_open
lks_check "module license is GPL"                 license_gpl
lks_summary
