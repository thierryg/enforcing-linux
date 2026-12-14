#!/usr/bin/env bash
# Lab 12 - read-only checks: kernel prerequisites, built artifacts, and that
# no lab program was left loaded. Run as root for the bpftool checks.
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
CFG="/boot/config-$(uname -r)"

has_btf()        { [[ -r /sys/kernel/btf/vmlinux ]]; }
cfg_on()         { grep -q "^$1=y" "$CFG" 2>/dev/null || zgrep -q "^$1=y" /proc/config.gz 2>/dev/null; }
unpriv_off()     { [[ "$(cat /proc/sys/kernel/unprivileged_bpf_disabled)" != 0 ]]; }
jit_hardened()   { [[ "$(cat /proc/sys/net/core/bpf_jit_harden 2>/dev/null || echo 0)" != 0 ]]; }
obj_has_btf()    { bpftool btf dump file "$SRC/execsnoop.bpf.o" >/dev/null; }
obj_is_bpf()     { file "$SRC/execsnoop.bpf.o" | grep -q 'eBPF'; }
loader_pie()     { readelf -d "$SRC/execsnoop" | grep -q 'FLAGS_1.*PIE'; }
loader_now()     { readelf -d "$SRC/execsnoop" | grep -q 'BIND_NOW'; }
nothing_left()   { ! bpftool prog show 2>/dev/null | grep -q 'name handle_exec'; }

lks_check "kernel exposes BTF (/sys/kernel/btf/vmlinux)"     has_btf
lks_check "CONFIG_BPF_SYSCALL=y"                             cfg_on CONFIG_BPF_SYSCALL
lks_check "CONFIG_DEBUG_INFO_BTF=y"                          cfg_on CONFIG_DEBUG_INFO_BTF
lks_check "unprivileged BPF disabled (sysctl != 0)"          unpriv_off
lks_warn_jit() { jit_hardened || lks_warn "net.core.bpf_jit_harden=0 (consider 2 for production; see README 12)"; }
lks_warn_jit
lks_check "execsnoop.bpf.o is an eBPF ELF object"            obj_is_bpf
lks_check "execsnoop.bpf.o carries BTF (CO-RE)"              obj_has_btf
lks_check "loader is PIE"                                    loader_pie
lks_check "loader is full RELRO (BIND_NOW)"                  loader_now
lks_check "no lab program left loaded (bpftool prog show)"   nothing_left
lks_summary
