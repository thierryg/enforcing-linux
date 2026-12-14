#!/usr/bin/env bash
# Lab 21 - read-only checks of IMA/EVM state. Run as root inside the lab VM
# (securityfs IMA files and the TPM are root-only). Changes nothing.
# Usage: sudo ./verify.sh [--expect-policy]   (--expect-policy: after 'run.sh policy')
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

IMA=/sys/kernel/security/ima
MNT=/mnt/lks-ima
EXPECT_POLICY=0
[[ "${1:-}" == --expect-policy ]] && EXPECT_POLICY=1

# IMA and EVM appear in the LSM list since 6.9 (converted to LSMs); before that, test securityfs.
ima_lsm()       { grep -q 'ima' /sys/kernel/security/lsm || [[ -d "$IMA" ]]; }
cmdline_tcb()   { grep -qE '(^| )ima_policy=[^ ]*tcb' /proc/cmdline; }
list_grows()    { [[ "$(cat "$IMA/runtime_measurements_count")" -gt 1 ]]; }
boot_agg()      { head -n 1 "$IMA/ascii_runtime_measurements" | grep -q ' boot_aggregate$'; }
sha256_ng()     { sed -n 2p "$IMA/ascii_runtime_measurements" | grep -qE ' ima-ng sha256:[0-9a-f]{64} '; }
pcr10_nonzero() { tpm2_pcrread sha256:10 2>/dev/null | grep -E '10 *:' | grep -qv '0x0000000000000000000000000000000000000000000000000000000000000000'; }
tpm_present()   { [[ -c /dev/tpm0 || -c /dev/tpmrm0 ]]; }
ima_keyring()   { keyctl show %:.ima >/dev/null 2>&1; }
labeled()       { getfattr -n security.ima -e hex "$MNT/good" 2>/dev/null | grep -q '^security.ima=0x04'; }
denied()        { ! "$MNT/$1" 2>/dev/null; }
allowed()       { "$MNT/good"; }
# Without CONFIG_IMA_WRITE_POLICY/READ_POLICY the kernel removes the policy file after a
# successful update (security/integrity/ima/ima_fs.c: ima_release_policy()).
policy_done()   { dmesg | grep -q 'ima: policy update completed'; }

lks_check "IMA active (LSM list 6.9+, else securityfs dir)"  ima_lsm
lks_check "TPM device node present (/dev/tpm0 or tpmrm0)"   tpm_present
lks_check "booted with ima_policy=tcb (or appraise_tcb)"    cmdline_tcb
lks_check "first entry is boot_aggregate"                   boot_agg
lks_check "measurement list has more than boot_aggregate"   list_grows
lks_check "entries use ima-ng with sha256 file digests"     sha256_ng
lks_check "PCR 10 (sha256 bank) is not all zeros"           pcr10_nonzero
lks_check ".ima keyring exists"                             ima_keyring
if [[ "$EXPECT_POLICY" == 1 ]]; then
    lks_check "lab file 'good' has a type 0x04 security.ima" labeled
    lks_check "labeled program executes"                     allowed
    lks_check "unlabeled program is denied (EACCES)"         denied unlabeled
    lks_check "tampered program is denied (EACCES)"          denied tampered
    lks_check "kernel logged 'ima: policy update completed'" policy_done
fi
lks_summary
