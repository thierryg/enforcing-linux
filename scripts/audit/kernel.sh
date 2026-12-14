# shellcheck shell=bash
# scripts/audit/kernel.sh — kernel audit module (SPEC §20.1). Sourced by lks-audit.
#
# Custom checks are functions named check_<ID with - replaced by _>; they receive the
# check id as $1 and must call lks_emit exactly once. Data-driven sysctl/kconfig checks
# (KSC-*, KCF-*) are evaluated by lib.sh from catalog.psv and need no code here.
# Read-only: only /proc, /sys, /boot and modinfo(8) are read.

check_KRN_001() {
    local rel arch kv
    rel=$(lks_kernel_release); arch=$(lks_arch); kv=$(lks_kernel_version)
    lks_emit "$1" INFO "release $rel (upstream base $kv) on $arch"
}

check_KRN_002() {
    lks_load_kconfig || true
    if [[ $LKS_KCONFIG_SOURCE != none ]]; then
        lks_emit "$1" PASS "config read from ${LKS_KCONFIG_SOURCE#"$LKS_ROOT"} (${#LKS_KCONFIG[@]} symbols)"
    else
        lks_emit "$1" FAIL "no /proc/config.gz and no /boot/config-$(lks_kernel_release)"
    fi
}

check_KRN_003() {
    local running newest k list=()
    running=$(lks_kernel_release)
    local d; d=$(lks_path /boot)
    for k in "$d"/vmlinuz-* "$d"/vmlinux-* "$d"/kernel-*; do
        [[ -e $k ]] || continue
        k=${k##*/}; k=${k#vmlinuz-}; k=${k#vmlinux-}; k=${k#kernel-}
        [[ $k == *rescue* ]] && continue
        list+=("$k")
    done
    d=$(lks_path /lib/modules)
    if (( ${#list[@]} == 0 )) && [[ -d $d ]]; then
        for k in "$d"/*/; do k=${k%/}; list+=("${k##*/}"); done
    fi
    if (( ${#list[@]} == 0 )); then
        lks_emit "$1" NA "no installed kernel images found in /boot or /lib/modules (container or custom boot)"; return
    fi
    newest=$(printf '%s\n' "${list[@]}" | sort -V | tail -n1)
    if [[ $newest == "$running" ]] || lks_ver_ge "$running" "$newest"; then
        lks_emit "$1" PASS "running $running is the newest of ${#list[@]} installed kernel(s)"
    else
        lks_emit "$1" FAIL "running $running but $newest is installed: reboot pending"
    fi
}

lks__lsm_list() { lks_read /sys/kernel/security/lsm 2>/dev/null || true; }

check_KRN_010() {
    local lsm; lsm=$(lks__lsm_list)
    if [[ -z $lsm ]]; then
        if [[ -r $(lks_path /proc/self/attr/current) ]]; then
            lks_emit "$1" WARN "securityfs lsm file unavailable (securityfs not mounted or kernel < 4.15)"
        else
            lks_emit "$1" SKIPPED "/sys/kernel/security/lsm not readable (securityfs not mounted?)"
        fi
        return
    fi
    if [[ ",$lsm," =~ ,(selinux|apparmor|smack|tomoyo), ]]; then
        lks_emit "$1" PASS "active LSMs: $lsm"
    else
        lks_emit "$1" FAIL "no major (MAC) LSM active: $lsm"
    fi
}

check_KRN_011() {
    local cmd lsm over="" cfg
    cmd=$(lks_read /proc/cmdline || true); lsm=$(lks__lsm_list)
    local w; for w in $cmd; do case $w in lsm=*|security=*|selinux=*|apparmor=*) over+="$w ";; esac; done
    lks_load_kconfig || true
    cfg=${LKS_KCONFIG[CONFIG_LSM]:-unknown}
    lks_emit "$1" INFO "order: ${lsm:-unknown}; CONFIG_LSM=$cfg; boot overrides: ${over:-none}"
}

check_KRN_012() {
    local lsm; lsm=$(lks__lsm_list)
    local enf; enf=$(lks_read /sys/fs/selinux/enforce 2>/dev/null || true)
    if [[ ",$lsm," != *,selinux,* && -z $enf ]]; then lks_emit "$1" NA "SELinux not active"; return; fi
    case $enf in
        1) lks_emit "$1" PASS "SELinux enforcing (policy $(lks_read /sys/fs/selinux/policyvers 2>/dev/null || echo '?'))" ;;
        0) lks_emit "$1" FAIL "SELinux permissive: denials are logged but not enforced" ;;
        *) lks_emit "$1" WARN "SELinux listed but /sys/fs/selinux/enforce unreadable (no policy loaded?)" ;;
    esac
}

check_KRN_013() {
    local lsm en prof rc
    lsm=$(lks__lsm_list)
    en=$(lks_read /sys/module/apparmor/parameters/enabled 2>/dev/null || true)
    if [[ ",$lsm," != *,apparmor,* && $en != Y ]]; then lks_emit "$1" NA "AppArmor not active"; return; fi
    local pf; pf=$(lks_path /sys/kernel/security/apparmor/profiles)
    rc=0; prof=$(cat "$pf" 2>/dev/null) || rc=$?
    if (( rc != 0 )); then
        if lks_is_root; then lks_emit "$1" WARN "AppArmor enabled; profile list unreadable ($pf)"
        else lks_skip_root "$1" "AppArmor enabled; the profile list (and enforce/complain counts) is root-only"; fi
        return
    fi
    local enforce complain total
    total=$(grep -c . <<<"$prof" || true)
    enforce=$(grep -c '(enforce)' <<<"$prof" || true)
    complain=$(grep -c '(complain)' <<<"$prof" || true)
    if (( total == 0 )); then lks_emit "$1" FAIL "AppArmor enabled but no profiles loaded"
    elif (( enforce == 0 )); then lks_emit "$1" FAIL "$total profiles, none enforcing ($complain complain)"
    else lks_emit "$1" PASS "$total profiles loaded: $enforce enforce, $complain complain"; fi
}

check_KRN_014() {
    local lsm enf aa n=0
    lsm=$(lks__lsm_list)
    enf=$(lks_read /sys/fs/selinux/enforce 2>/dev/null || true)
    [[ $enf == 1 ]] && { lks_emit "$1" PASS "SELinux enforcing"; return; }
    if [[ ",$lsm," == *,apparmor,* ]]; then
        aa=$(cat "$(lks_path /sys/kernel/security/apparmor/profiles)" 2>/dev/null || true)
        n=$(grep -c '(enforce)' <<<"$aa" || true)
        (( n > 0 )) && { lks_emit "$1" PASS "AppArmor with $n enforced profiles"; return; }
        if [[ -z $aa ]]; then
            if lks_is_root; then lks_emit "$1" WARN "AppArmor active; no profile list"; else lks_skip_root "$1" "AppArmor active; enforced-profile count is root-only"; fi
            return
        fi
    fi
    if [[ ",$lsm," =~ ,(smack|tomoyo), ]]; then lks_emit "$1" WARN "Smack/TOMOYO active: verify policy mode manually"; return; fi
    lks_emit "$1" FAIL "no enforcing MAC policy found (LSMs: ${lsm:-unknown})"
}

check_KRN_015() {
    local v mode
    if ! v=$(lks_read /sys/kernel/security/lockdown 2>/dev/null); then
        lks_emit "$1" NA "lockdown LSM not available"; return; fi
    mode=$(grep -o '\[[a-z]*\]' <<<"$v" | tr -d '[]' || true)
    case $mode in
        integrity|confidentiality) lks_emit "$1" PASS "lockdown=$mode" ;;
        none) lks_emit "$1" FAIL "lockdown=none (options: $v)" ;;
        *) lks_emit "$1" WARN "unrecognized lockdown state: $v" ;;
    esac
}

check_KRN_016() {
    local lsm; lsm=$(lks__lsm_list)
    [[ -z $lsm ]] && { lks_emit "$1" SKIPPED "LSM list unavailable"; return; }
    if [[ ",$lsm," == *,landlock,* ]]; then lks_emit "$1" PASS "landlock active"
    else lks_emit "$1" FAIL "landlock not in active LSM list"; fi
}

check_KRN_017() {
    local lsm; lsm=$(lks__lsm_list)
    [[ -z $lsm ]] && { lks_emit "$1" SKIPPED "LSM list unavailable"; return; }
    if [[ ",$lsm," == *,yama,* ]]; then lks_emit "$1" PASS "yama active"
    else lks_emit "$1" FAIL "yama not in active LSM list"; fi
}

# Taint bit -> letter/meaning (Documentation/admin-guide/tainted-kernels.rst).
LKS_TAINT_DESC=(
  "P:proprietary module" "F:module force-loaded" "S:kernel running on out-of-spec system" "R:module force-unloaded"
  "M:machine check" "B:bad page" "U:user-requested taint" "D:kernel died (oops/BUG)" "A:ACPI table overridden"
  "W:kernel warning" "C:staging driver" "I:firmware bug workaround" "O:out-of-tree module" "E:unsigned module"
  "L:soft lockup" "K:live patched" "X:auxiliary (distro)" "T:built with struct randomization plugin" "N:in-kernel test"
)

lks_taint_decode() {
    local t=$1 i out=""
    for (( i=0; i<${#LKS_TAINT_DESC[@]}; i++ )); do
        (( (t >> i) & 1 )) && out+="bit$i ${LKS_TAINT_DESC[$i]}, "
    done
    printf '%s' "${out%, }"
}

check_KRN_020() {
    local t; t=$(lks_read /proc/sys/kernel/tainted || echo "")
    [[ $t =~ ^[0-9]+$ ]] || { lks_emit "$1" SKIPPED "kernel.tainted unreadable"; return; }
    if (( t == 0 )); then lks_emit "$1" PASS "kernel not tainted"; return; fi
    local d; d=$(lks_taint_decode "$t")
    # Bits that indicate integrity loss: P F R D E (0,1,3,7,13). Others are informational.
    if (( t & ( (1<<0)|(1<<1)|(1<<3)|(1<<7)|(1<<13) ) )); then lks_emit "$1" FAIL "tainted=$t: $d"
    else lks_emit "$1" WARN "tainted=$t: $d"; fi
}

check_KRN_021() {
    local f n oot=() m t
    f=$(lks_path /proc/modules)
    [[ -r $f ]] || { lks_emit "$1" SKIPPED "/proc/modules unreadable"; return; }
    n=$(wc -l <"$f")
    for t in "$(lks_path /sys/module)"/*/taint; do
        [[ -r $t ]] || continue
        m=${t%/taint}; m=${m##*/}
        [[ $(cat "$t" 2>/dev/null) == *O* ]] && oot+=("$m")
    done
    lks_emit "$1" INFO "$n modules loaded; out-of-tree: ${oot[*]:-none}"
}

check_KRN_022() {
    local t m unsigned=() via=taint
    for t in "$(lks_path /sys/module)"/*/taint; do
        [[ -r $t ]] || continue
        m=${t%/taint}; m=${m##*/}
        [[ $(cat "$t" 2>/dev/null) == *E* ]] && unsigned+=("$m")
    done
    # Cross-check with modinfo signatures (reads module files; unprivileged is fine).
    if (( ${#unsigned[@]} == 0 )) && lks_have modinfo && [[ -z $LKS_ROOT ]]; then
        local nosig=() name
        while read -r name _; do
            # Built-in modules have no file; modinfo -F filename prints "(builtin)".
            local fn; fn=$(modinfo -F filename "$name" 2>/dev/null || true)
            [[ -z $fn || $fn == "(builtin)" ]] && continue
            [[ -n $(modinfo -F sig_id "$name" 2>/dev/null || true) ]] || nosig+=("$name")
        done < <(cat /proc/modules 2>/dev/null || true)
        via="taint+modinfo"
        if (( ${#nosig[@]} > 0 )); then
            lks_emit "$1" WARN "no taint E, but modinfo shows no signature for: ${nosig[*]} (file may differ from loaded image)"; return
        fi
    fi
    if (( ${#unsigned[@]} )); then lks_emit "$1" FAIL "unsigned modules loaded: ${unsigned[*]}"
    else lks_emit "$1" PASS "no unsigned modules ($via)"; fi
}

check_KRN_023() {
    local se lock cfg
    se=$(lks_read /sys/module/module/parameters/sig_enforce 2>/dev/null || true)
    lock=$(lks_read /sys/kernel/security/lockdown 2>/dev/null || true)
    lks_load_kconfig || true
    cfg=${LKS_KCONFIG[CONFIG_MODULE_SIG_FORCE]:-n}
    if [[ $se == Y ]]; then lks_emit "$1" PASS "module.sig_enforce=Y (CONFIG_MODULE_SIG_FORCE=$cfg, lockdown: ${lock:-n/a})"
    elif [[ $cfg == y ]]; then lks_emit "$1" PASS "CONFIG_MODULE_SIG_FORCE=y"
    elif [[ $lock == *"[integrity]"* || $lock == *"[confidentiality]"* ]]; then lks_emit "$1" PASS "enforced by lockdown"
    elif [[ -z $se && -z $lock ]]; then lks_emit "$1" SKIPPED "cannot read sig_enforce or lockdown"
    else lks_emit "$1" FAIL "unsigned modules can be loaded (sig_enforce=${se:-?}, lockdown: ${lock:-n/a})"; fi
}

check_KRN_030() {
    local cmd w bad=()
    cmd=$(lks_read /proc/cmdline) || { lks_emit "$1" SKIPPED "/proc/cmdline unreadable"; return; }
    for w in $cmd; do
        case $w in
            mitigations=off|nokaslr|nopti|pti=off|nosmep|nosmap|noexec=off|nospectre_v1|nospectre_v2|spectre_v2=off|\
            spectre_v2_user=off|spec_store_bypass_disable=off|l1tf=off|mds=off|tsx_async_abort=off|retbleed=off|\
            selinux=0|apparmor=0|enforcing=0|security=none|lsm=|module.sig_enforce=0|lockdown=none|\
            init_on_alloc=0|slab_nomerge=0|page_poison=0|vsyscall=emulate|debugfs=on|iommu=off|intel_iommu=off|\
            amd_iommu=off|randomize_kstack_offset=off|kfence.sample_interval=0|nosmt=0|ima_appraise=off|\
            ima_appraise=fix|evm=fix|integrity_audit=0|audit=0)
                bad+=("$w") ;;
        esac
    done
    if (( ${#bad[@]} )); then lks_emit "$1" FAIL "weakening parameters: ${bad[*]}"
    else lks_emit "$1" PASS "no weakening parameters in: $cmd"; fi
}

check_KRN_031() {
    local d f v vuln=() n=0
    d=$(lks_path /sys/devices/system/cpu/vulnerabilities)
    [[ -d $d ]] || { lks_emit "$1" NA "no vulnerabilities directory (non-x86/arm64 or old kernel)"; return; }
    for f in "$d"/*; do
        [[ -r $f ]] || continue
        n=$((n+1))
        v=$(cat "$f" 2>/dev/null || true)
        [[ $v == Vulnerable* ]] && vuln+=("${f##*/}: $v")
    done
    if (( ${#vuln[@]} )); then lks_emit "$1" FAIL "$(printf '%s; ' "${vuln[@]}")"
    else lks_emit "$1" PASS "$n entries, none reports Vulnerable"; fi
}

check_KRN_060() {
    local f line addr
    f=$(lks_path /proc/kallsyms)
    [[ -r $f ]] || { lks_emit "$1" PASS "/proc/kallsyms not readable"; return; }
    line=$(grep -m1 ' [Tt] ' "$f" 2>/dev/null || true)
    addr=${line%% *}
    if lks_is_root; then
        lks_emit "$1" SKIPPED "running as root: cannot judge unprivileged exposure (see KSC-003)"
    elif [[ -z $addr ]]; then lks_emit "$1" WARN "kallsyms empty"
    elif [[ $addr =~ ^0+$ ]]; then lks_emit "$1" PASS "kallsyms addresses zeroed for this user"
    else lks_emit "$1" FAIL "kernel text addresses visible to uid $(id -u) (e.g. $addr)"; fi
}

check_KRN_061() {
    local mi mounted="" d
    mi=$(lks_path /proc/self/mountinfo)
    grep -q ' - debugfs ' "$mi" 2>/dev/null && mounted=yes
    d=$(lks_path /sys/kernel/debug)
    if [[ -z $mounted ]]; then lks_emit "$1" PASS "debugfs not mounted"
    elif lks_is_root; then lks_emit "$1" WARN "debugfs mounted (root view; check permissions for other users)"
    elif ls "$d" >/dev/null 2>&1 && [[ -n $(ls -A "$d" 2>/dev/null) ]]; then lks_emit "$1" FAIL "debugfs mounted and listable by uid $(id -u)"
    else lks_emit "$1" WARN "debugfs mounted but not accessible to uid $(id -u)"; fi
}

check_KRN_062() {
    local d
    if lks_is_root; then lks_emit "$1" SKIPPED "running as root: cannot judge unprivileged access"; return; fi
    for d in /sys/kernel/tracing /sys/kernel/debug/tracing; do
        d=$(lks_path "$d")
        if [[ -r $d/trace ]]; then lks_emit "$1" FAIL "${d#"$LKS_ROOT"}/trace readable by uid $(id -u)"; return; fi
    done
    lks_emit "$1" PASS "tracefs not readable by uid $(id -u)"
}

check_KRN_063() {
    local present=() d
    for d in /dev/mem /dev/kmem /dev/port; do [[ -e $(lks_path "$d") ]] && present+=("$d"); done
    lks_load_kconfig || true
    local sd=${LKS_KCONFIG[CONFIG_STRICT_DEVMEM]:-?} isd=${LKS_KCONFIG[CONFIG_IO_STRICT_DEVMEM]:-?}
    if [[ " ${present[*]} " == *" /dev/kmem "* ]]; then lks_emit "$1" FAIL "/dev/kmem present"
    elif (( ${#present[@]} == 0 )); then lks_emit "$1" PASS "no raw memory devices"
    elif [[ $sd == y && $isd == y ]]; then lks_emit "$1" PASS "${present[*]} present, STRICT_DEVMEM=y IO_STRICT_DEVMEM=y"
    elif [[ $sd == y ]]; then lks_emit "$1" WARN "${present[*]} present, STRICT_DEVMEM=y IO_STRICT_DEVMEM=$isd"
    else lks_emit "$1" FAIL "${present[*]} present, STRICT_DEVMEM=$sd"; fi
}
