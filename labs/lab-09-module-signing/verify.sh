#!/usr/bin/env bash
# Lab 09 - read-only verification of the module-signing setup.
# Usage: sudo ./verify.sh   (root is needed to read the MOK key directory)
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
KEYDIR="${LKS_LAB09_KEYDIR:-/root/lks-lab09}"
MOD=lab09_hello

has_sig()       { [[ "$(modinfo -F sig_id "$SRC/$MOD-signed.ko")" == "PKCS#7" ]]; }
right_signer()  { [[ "$(modinfo -F signer "$SRC/$MOD-signed.ko")" == "LKS lab 09 module signing key" ]]; }
unsigned_bare() { [[ -z "$(modinfo -F sig_id "$SRC/$MOD-unsigned.ko")" ]]; }
sb_enabled()    { mokutil --sb-state 2>/dev/null | grep -q 'SecureBoot enabled'; }
mok_enrolled()  { mokutil --test-key "$KEYDIR/MOK.der" 2>&1 | grep -q 'already enrolled'; }
enforcing()     { [[ "$(cat /sys/module/module/parameters/sig_enforce 2>/dev/null)" == Y ]] \
                  || grep -q '\[integrity\]\|\[confidentiality\]' /sys/kernel/security/lockdown; }
key_private()   { [[ "$(stat -c %a "$KEYDIR/MOK.priv")" == 600 ]]; }
not_loaded()    { ! grep -q "^$MOD " /proc/modules; }

lks_check "signed module carries a PKCS#7 signature"      has_sig
lks_check "signer is the lab MOK"                           right_signer
lks_check "unsigned copy has no signature"                  unsigned_bare
lks_check "MOK private key is mode 0600"                    key_private
lks_check "Secure Boot is enabled"                          sb_enabled
lks_check "lab MOK is enrolled (mokutil --test-key)"        mok_enrolled
lks_check "unsigned modules are refused (sig_enforce or lockdown)" enforcing
lks_check "lab module is not left loaded"                   not_loaded
lks_summary
