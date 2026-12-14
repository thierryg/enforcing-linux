#!/usr/bin/env bash
# mitigations-report.sh — read-only report of memory-safety and speculative-execution
# mitigations on the running Linux host (x86_64 and ARM64).
#
# Part of "Linux Kernel Security & System Hardening", chapter 09 (docs/09-memory-security).
#
# What it reads (never writes):
#   * /proc/cpuinfo                               CPU feature flags (x86 "flags", ARM64 "Features")
#   * /sys/devices/system/cpu/vulnerabilities/*   kernel's own mitigation status, every file present
#   * /sys/devices/system/cpu/smt/control         SMT state
#   * /proc/cmdline                               mitigation-related boot parameters
#   * /proc/sys/...                               hardening sysctls (some are root-readable only)
#   * /boot/config-$(uname -r) or /proc/config.gz kernel build configuration
#
# It needs no privileges. Values that an unprivileged user cannot read are reported
# as "unreadable", never guessed.
#
# Exit codes:
#   0  no high-severity finding
#   1  at least one high-severity finding (a "Vulnerable" sysfs entry, mitigations=off,
#      nopti/nosmep-style parameters, or randomize_va_space != 2)
#   2  usage error
#   3  not running on Linux / essential interfaces missing (/proc/cpuinfo)
#
# Usage: mitigations-report.sh [--text|--json] [--quiet] [--config FILE] [--help]

set -euo pipefail

readonly PROG="${0##*/}"
readonly VERSION="1.0.0"

FORMAT="text"
QUIET=0
KCONFIG_FILE=""

usage() {
    cat <<EOF
$PROG $VERSION — read-only memory/speculation mitigation report

Usage: $PROG [OPTIONS]

  --text           human-readable output (default)
  --json           machine-readable JSON on stdout
  --quiet          text mode: print only findings and the summary line
  --config FILE    kernel config to inspect (default: /boot/config-\$(uname -r),
                   then /proc/config.gz)
  -h, --help       show this help

Exit codes: 0 no high finding, 1 high finding(s), 2 usage error, 3 unsupported host.
This script never modifies the system and never needs root.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --text) FORMAT="text" ;;
        --json) FORMAT="json" ;;
        --quiet|-q) QUIET=1 ;;
        --config)
            [[ $# -ge 2 ]] || { echo "$PROG: --config needs an argument" >&2; exit 2; }
            KCONFIG_FILE="$2"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "$PROG: unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

if [[ "$(uname -s)" != "Linux" || ! -r /proc/cpuinfo ]]; then
    echo "$PROG: this script requires Linux with a readable /proc/cpuinfo" >&2
    exit 3
fi

# ---------------------------------------------------------------- helpers

json_escape() {
    # Escape a string for inclusion inside JSON double quotes.
    local s="$1" out="" c i
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\t'/\\t}"
    s="${s//$'\r'/\\r}"
    # Strip any remaining control characters.
    for (( i = 0; i < ${#s}; i++ )); do
        c="${s:i:1}"
        if [[ "$c" < $'\x20' ]]; then continue; fi
        out+="$c"
    done
    printf '%s' "$out"
}

# Findings: "severity|area|item|message"
declare -a FINDINGS=()
HIGH=0
add_finding() {
    local sev="$1" area="$2" item="$3" msg="$4"
    FINDINGS+=("$sev|$area|$item|$msg")
    [[ "$sev" == "high" ]] && HIGH=$((HIGH + 1))
    return 0
}

ARCH="$(uname -m)"
KREL="$(uname -r)"
HOST_CPU="unknown"
if grep -qm1 '^model name' /proc/cpuinfo; then
    HOST_CPU="$(grep -m1 '^model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//')"
elif grep -qm1 '^CPU implementer' /proc/cpuinfo; then
    HOST_CPU="implementer=$(grep -m1 '^CPU implementer' /proc/cpuinfo | awk '{print $NF}') part=$(grep -m1 '^CPU part' /proc/cpuinfo | awk '{print $NF}')"
fi

# ---------------------------------------------------------------- CPU flags

declare -a CPUFLAG_NAMES=() CPUFLAG_STATE=() CPUFLAG_DESC=()
cpu_line=""
case "$ARCH" in
    x86_64|i?86)
        cpu_line="$(grep -m1 '^flags' /proc/cpuinfo | cut -d: -f2- || true)"
        flag_table=(
            "nx:No-eXecute page bit (NX/XD)"
            "smep:Supervisor Mode Execution Prevention"
            "smap:Supervisor Mode Access Prevention"
            "umip:User-Mode Instruction Prevention (SGDT/SIDT/SLDT/SMSW/STR)"
            "pku:Protection Keys for Userspace (hardware)"
            "ospke:Protection keys enabled by the OS"
            "ibt:CET Indirect Branch Tracking (hardware)"
            "user_shstk:CET user-space shadow stack enabled by the kernel (6.6+)"
            "pti:Kernel page-table isolation active (shown only when PTI is in use)"
            "ibrs:Indirect Branch Restricted Speculation"
            "ibrs_enhanced:Enhanced IBRS (eIBRS)"
            "ibpb:Indirect Branch Prediction Barrier"
            "stibp:Single Thread Indirect Branch Predictors"
            "ssbd:Speculative Store Bypass Disable"
            "md_clear:VERW clears CPU buffers (MDS microcode)"
            "flush_l1d:IA32_FLUSH_CMD L1D flush"
            "arch_capabilities:IA32_ARCH_CAPABILITIES MSR present"
            "retpoline:Retpoline (legacy flag on older kernels)"
            "la57:5-level paging"
            "sme:AMD Secure Memory Encryption"
            "sev:AMD Secure Encrypted Virtualization"
            "rtm:Intel TSX RTM present"
        )
        ;;
    aarch64|arm64)
        cpu_line="$(grep -m1 '^Features' /proc/cpuinfo | cut -d: -f2- || true)"
        flag_table=(
            "paca:Pointer authentication, address key (FEAT_PAuth)"
            "pacg:Pointer authentication, generic key"
            "bti:Branch Target Identification (FEAT_BTI)"
            "mte:Memory Tagging Extension (FEAT_MTE2 for user space)"
            "mte3:MTE asymmetric mode (FEAT_MTE3)"
            "ssbs:Speculative Store Bypass Safe"
            "sb:Speculation Barrier instruction"
            "dit:Data Independent Timing"
            "gcs:Guarded Control Stack (user shadow stack, 6.13+)"
        )
        ;;
    *)
        flag_table=()
        ;;
esac
padded=" ${cpu_line} "
for entry in "${flag_table[@]}"; do
    name="${entry%%:*}"; desc="${entry#*:}"
    CPUFLAG_NAMES+=("$name"); CPUFLAG_DESC+=("$desc")
    if [[ "$padded" == *" $name "* ]]; then CPUFLAG_STATE+=("present"); else CPUFLAG_STATE+=("absent"); fi
done

# ---------------------------------------------------------------- vulnerabilities

declare -a VULN_NAMES=() VULN_STATUS=() VULN_CLASS=()
VULN_DIR=/sys/devices/system/cpu/vulnerabilities
if [[ -d "$VULN_DIR" ]]; then
    for f in "$VULN_DIR"/*; do
        [[ -f "$f" ]] || continue
        name="${f##*/}"
        status="$(cat "$f" 2>/dev/null || echo "unreadable")"
        case "$status" in
            "Not affected"*) class="not_affected" ;;
            "Mitigation"*)   class="mitigated" ;;
            "Vulnerable"*)   class="vulnerable" ;;
            "Unknown"*)      class="unknown" ;;
            *)               class="other" ;;
        esac
        VULN_NAMES+=("$name"); VULN_STATUS+=("$status"); VULN_CLASS+=("$class")
        if [[ "$class" == "vulnerable" ]]; then
            add_finding high vulnerabilities "$name" "$status"
        fi
    done
else
    add_finding info vulnerabilities "-" "$VULN_DIR not present (kernel < 4.15 or not exposed)"
fi

SMT="unknown"
[[ -r /sys/devices/system/cpu/smt/control ]] && SMT="$(cat /sys/devices/system/cpu/smt/control)"

# ---------------------------------------------------------------- command line

CMDLINE="$(cat /proc/cmdline 2>/dev/null || echo "")"
declare -a CMD_PARAMS=()
# Parameters that weaken or tune mitigations (kernel-parameters.txt).
cmd_patterns='^(mitigations|nopti|pti|nosmep|nosmap|noexec|nokaslr|kaslr|nospectre_v1|nospectre_v2|spectre_v2|spectre_v2_user|spectre_bhi|spec_store_bypass_disable|nospec_store_bypass_disable|ssbd|l1tf|mds|tsx|tsx_async_abort|mmio_stale_data|srbds|retbleed|spec_rstack_overflow|gather_data_sampling|reg_file_data_sampling|indirect_target_selection|tsa|vmscape|kpti|rodata|init_on_alloc|init_on_free|randomize_kstack_offset|slab_nomerge|page_alloc.shuffle|hardened_usercopy|page_poison|vsyscall|cfi|ibt|arm64.nopauth|arm64.nobti|arm64.nomte|nosmt|lockdown|module.sig_enforce|slub_debug|slab_debug)(=|$)'
for tok in $CMDLINE; do
    if [[ "$tok" =~ $cmd_patterns ]]; then
        CMD_PARAMS+=("$tok")
        case "$tok" in
            mitigations=off|nopti|pti=off|nosmep|nosmap|noexec=off|nokaslr|nospectre_v1|nospectre_v2|spectre_v2=off|kpti=0|kpti=off|rodata=off|hardened_usercopy=off|init_on_alloc=0)
                add_finding high cmdline "$tok" "boot parameter disables a memory or speculation mitigation" ;;
            *=off)
                add_finding medium cmdline "$tok" "boot parameter disables a specific mitigation" ;;
        esac
    fi
done

# ---------------------------------------------------------------- sysctls

# name|recommended|comparison(eq|ge|info)|note
sysctl_table=(
    "kernel.randomize_va_space|2|eq|full user ASLR (stack, mmap, vDSO, heap/brk)"
    "kernel.kptr_restrict|1|ge|hide kernel pointers in /proc and printk %pK"
    "kernel.dmesg_restrict|1|ge|restrict dmesg to CAP_SYSLOG"
    "kernel.perf_event_paranoid|2|ge|restrict perf events (Debian/Ubuntu also accept 3/4)"
    "kernel.unprivileged_bpf_disabled|1|ge|forbid unprivileged bpf() (2 = admin may re-enable)"
    "kernel.yama.ptrace_scope|1|ge|Yama ptrace restriction"
    "vm.mmap_min_addr|65536|ge|NULL-page mapping floor (ARM64 commonly 32768)"
    "vm.unprivileged_userfaultfd|0|eq|userfaultfd is a heap-race primitive"
    "kernel.kexec_load_disabled|1|info|1 blocks kexec_load until reboot"
    "kernel.io_uring_disabled|2|info|io_uring attack surface (6.6+)"
    "net.core.bpf_jit_harden|2|ge|constant blinding in the BPF JIT (root-readable)"
    "vm.mmap_rnd_bits|-|info|mmap randomization entropy bits (root-readable)"
    "vm.mmap_rnd_compat_bits|-|info|compat mmap entropy bits (root-readable)"
    "kernel.kexec_load_limit_panic|-|info|6.7+ limit on kexec loads [presence varies]"
)
declare -a SYS_NAMES=() SYS_VALUES=() SYS_STATE=() SYS_REC=()
for entry in "${sysctl_table[@]}"; do
    IFS='|' read -r name rec cmp note <<<"$entry"
    path="/proc/sys/${name//.//}"
    if [[ ! -e "$path" ]]; then
        val="absent"; state="absent"
    elif ! val="$(cat "$path" 2>/dev/null)"; then
        val="unreadable"; state="unreadable"
    else
        val="$(printf '%s' "$val" | tr -s '\t ' ' ')"
        state="info"
        if [[ "$cmp" == "eq" ]]; then
            [[ "$val" == "$rec" ]] && state="ok" || state="weak"
        elif [[ "$cmp" == "ge" && "$val" =~ ^-?[0-9]+$ ]]; then
            (( val >= rec )) && state="ok" || state="weak"
        fi
    fi
    SYS_NAMES+=("$name"); SYS_VALUES+=("$val"); SYS_STATE+=("$state"); SYS_REC+=("$rec")
    if [[ "$state" == "weak" ]]; then
        if [[ "$name" == "kernel.randomize_va_space" ]]; then
            add_finding high sysctl "$name" "value $val, recommended $rec ($note)"
        else
            add_finding medium sysctl "$name" "value $val, recommended $rec ($note)"
        fi
    fi
done

# ---------------------------------------------------------------- kconfig

KCFG_SOURCE="none"
kcfg_text=""
if [[ -n "$KCONFIG_FILE" ]]; then
    if [[ -r "$KCONFIG_FILE" ]]; then
        if [[ "$KCONFIG_FILE" == *.gz ]]; then kcfg_text="$(zcat "$KCONFIG_FILE")"; else kcfg_text="$(cat "$KCONFIG_FILE")"; fi
        KCFG_SOURCE="$KCONFIG_FILE"
    else
        echo "$PROG: cannot read $KCONFIG_FILE" >&2; exit 2
    fi
elif [[ -r "/boot/config-$KREL" ]]; then
    kcfg_text="$(cat "/boot/config-$KREL")"; KCFG_SOURCE="/boot/config-$KREL"
elif [[ -r /proc/config.gz ]]; then
    kcfg_text="$(zcat /proc/config.gz)"; KCFG_SOURCE="/proc/config.gz"
fi

# symbol[|alternative...]:recommended(y|n|any):arch(all|x86|arm64):note
# Alternatives cover renames (e.g. PAGE_TABLE_ISOLATION -> MITIGATION_PAGE_TABLE_ISOLATION in 6.9).
kconfig_table=(
    "RANDOMIZE_BASE:y:all:KASLR"
    "RANDOMIZE_MEMORY:y:x86:randomize direct map/vmalloc/vmemmap bases"
    "STRICT_KERNEL_RWX:y:all:kernel text RO+X, data NX"
    "STRICT_MODULE_RWX:y:all:module text RO+X, data NX"
    "DEBUG_WX:y:all:warn on W+X mappings at boot"
    "VMAP_STACK:y:all:guard pages around kernel stacks"
    "RANDOMIZE_KSTACK_OFFSET:y:all:per-syscall kernel stack offset (5.13+)"
    "RANDOMIZE_KSTACK_OFFSET_DEFAULT:y:all:enabled without randomize_kstack_offset=on"
    "STACKPROTECTOR_STRONG:y:all:kernel stack canaries"
    "SHADOW_CALL_STACK:y:arm64:Clang shadow call stack"
    "KSTACK_ERASE|GCC_PLUGIN_STACKLEAK:y:all:erase kernel stack on syscall exit"
    "INIT_STACK_ALL_ZERO:y:all:zero-init stack variables"
    "INIT_ON_ALLOC_DEFAULT_ON:y:all:zero heap/page allocations"
    "INIT_ON_FREE_DEFAULT_ON:y:all:wipe on free (higher cost)"
    "ZERO_CALL_USED_REGS:y:all:clear caller-used registers on return"
    "HARDENED_USERCOPY:y:all:bounds-check copy_{to,from}_user against slab/stack"
    "FORTIFY_SOURCE:y:all:compile-time/run-time bounds checks on str/mem functions"
    "SLAB_FREELIST_HARDENED:y:all:obfuscated SLUB freelist pointers"
    "SLAB_FREELIST_RANDOM:y:all:randomized freelist order"
    "RANDOM_KMALLOC_CACHES:y:all:multiple kmalloc copies chosen by call site (6.6+)"
    "SLAB_BUCKETS:y:all:dedicated buckets for user-controlled sizes (6.11+)"
    "SLAB_MERGE_DEFAULT:n:all:cache merging eases cross-cache reuse"
    "SHUFFLE_PAGE_ALLOCATOR:y:all:page allocator free-list shuffling"
    "LIST_HARDENED:y:all:list-corruption checks (6.6+)"
    "BUG_ON_DATA_CORRUPTION:y:all:BUG instead of WARN on detected corruption"
    "SCHED_STACK_END_CHECK:y:all:detect stack end overwrite"
    "UBSAN_BOUNDS:y:all:array bounds trapping"
    "KFENCE:y:all:sampling memory-safety detector"
    "PAGE_TABLE_ISOLATION|MITIGATION_PAGE_TABLE_ISOLATION:y:x86:KPTI"
    "UNMAP_KERNEL_AT_EL0|MITIGATION_UNMAP_KERNEL_AT_EL0:y:arm64:ARM64 KPTI"
    "X86_KERNEL_IBT:y:x86:kernel CET IBT (5.18+)"
    "X86_USER_SHADOW_STACK:y:x86:user CET shadow stack (6.6+)"
    "CFI_CLANG:y:all:kernel control-flow integrity (kCFI, 6.1+)"
    "X86_UMIP:y:x86:UMIP"
    "X86_INTEL_MEMORY_PROTECTION_KEYS:y:x86:user protection keys"
    "LEGACY_VSYSCALL_NONE:y:x86:no legacy vsyscall page (XONLY is acceptable)"
    "CPU_MITIGATIONS|SPECULATION_MITIGATIONS:y:x86:master switch for CPU mitigations"
    "MITIGATION_RETPOLINE|RETPOLINE:y:x86:retpolines"
    "MITIGATION_RETHUNK|RETHUNK:y:x86:return thunks"
    "MITIGATION_SRSO|CPU_SRSO:y:x86:SRSO (AMD Inception)"
    "MITIGATION_SPECTRE_BHI|SPECTRE_BHI_ON:y:x86:Branch History Injection"
    "MITIGATION_RFDS:y:x86:Register File Data Sampling"
    "MITIGATION_ITS:y:x86:Indirect Target Selection"
    "MITIGATION_TSA:y:x86:Transient Scheduler Attacks"
    "MITIGATION_VMSCAPE:y:x86:VMSCAPE"
    "MITIGATION_GDS|GDS_FORCE_MITIGATION:any:x86:GDS (force = disable AVX if no microcode)"
    "ARM64_PAN:y:arm64:Privileged Access Never"
    "ARM64_PTR_AUTH:y:arm64:user pointer authentication"
    "ARM64_PTR_AUTH_KERNEL:y:arm64:kernel pointer authentication (5.7+)"
    "ARM64_BTI:y:arm64:user BTI"
    "ARM64_BTI_KERNEL:y:arm64:kernel BTI"
    "ARM64_MTE:y:arm64:Memory Tagging Extension"
    "ARM64_E0PD:y:arm64:FEAT_E0PD (cheaper than KPTI against Meltdown-class)"
    "ARM64_SW_TTBR0_PAN:any:arm64:PAN emulation for pre-ARMv8.1 cores"
    "MITIGATE_SPECTRE_BRANCH_HISTORY:y:arm64:Spectre-BHB on ARM64"
    "SECURITY_DMESG_RESTRICT:y:all:dmesg_restrict default"
    "PROC_KCORE:n:all:/proc/kcore exposes kernel memory to root"
    "DEVMEM:n:all:/dev/mem"
    "STRICT_DEVMEM:y:all:restrict /dev/mem when present"
    "IO_STRICT_DEVMEM:y:all:also block in-use I/O ranges"
)
declare -a KC_NAMES=() KC_VALUES=() KC_STATE=() KC_REC=() KC_NOTE=()
arch_tag="other"
case "$ARCH" in x86_64|i?86) arch_tag="x86" ;; aarch64|arm64) arch_tag="arm64" ;; esac

kcfg_value() {
    # Echo y/m/<value>/n("is not set")/absent for CONFIG_$1.
    local sym="$1" line
    line="$(grep -E "^(CONFIG_${sym}=|# CONFIG_${sym} is not set)" <<<"$kcfg_text" | head -n1 || true)"
    if [[ -z "$line" ]]; then echo "absent"
    elif [[ "$line" == "# "* ]]; then echo "n"
    else echo "${line#*=}"
    fi
}

if [[ -n "$kcfg_text" ]]; then
    for entry in "${kconfig_table[@]}"; do
        IFS=':' read -r syms rec arch note <<<"$entry"
        [[ "$arch" == "all" || "$arch" == "$arch_tag" ]] || continue
        chosen="${syms%%|*}"; val="absent"
        IFS='|' read -r -a alts <<<"$syms"
        for s in "${alts[@]}"; do
            v="$(kcfg_value "$s")"
            if [[ "$v" != "absent" ]]; then chosen="$s"; val="$v"; break; fi
        done
        if [[ "$rec" == "any" ]]; then state="info"
        elif [[ "$val" == "absent" ]]; then
            if [[ "$rec" == "n" ]]; then state="ok"; else state="absent"; fi
        elif [[ "$rec" == "y" && ( "$val" == "y" || "$val" == "m" ) ]]; then state="ok"
        elif [[ "$rec" == "n" && "$val" == "n" ]]; then state="ok"
        else state="weak"
        fi
        KC_NAMES+=("CONFIG_$chosen"); KC_VALUES+=("$val"); KC_STATE+=("$state"); KC_REC+=("$rec"); KC_NOTE+=("$note")
    done
else
    add_finding info kconfig "-" "no readable kernel config (/boot/config-$KREL or /proc/config.gz)"
fi

# ---------------------------------------------------------------- output

count_state() { local want="$1"; shift; local n=0 x; for x in "$@"; do [[ "$x" == "$want" ]] && n=$((n + 1)); done; echo "$n"; }

if [[ "$FORMAT" == "json" ]]; then
    printf '{\n'
    printf '  "tool": "%s",\n  "version": "%s",\n' "$PROG" "$VERSION"
    printf '  "generated": "%s",\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf '  "host": {"kernel": "%s", "arch": "%s", "cpu": "%s", "smt": "%s", "euid": %d},\n' \
        "$(json_escape "$KREL")" "$(json_escape "$ARCH")" "$(json_escape "$HOST_CPU")" "$(json_escape "$SMT")" "$EUID"
    printf '  "cpu_flags": ['
    for i in "${!CPUFLAG_NAMES[@]}"; do
        [[ $i -gt 0 ]] && printf ','
        printf '\n    {"flag": "%s", "state": "%s", "description": "%s"}' \
            "${CPUFLAG_NAMES[$i]}" "${CPUFLAG_STATE[$i]}" "$(json_escape "${CPUFLAG_DESC[$i]}")"
    done
    printf '\n  ],\n  "vulnerabilities": ['
    for i in "${!VULN_NAMES[@]}"; do
        [[ $i -gt 0 ]] && printf ','
        printf '\n    {"name": "%s", "class": "%s", "status": "%s"}' \
            "${VULN_NAMES[$i]}" "${VULN_CLASS[$i]}" "$(json_escape "${VULN_STATUS[$i]}")"
    done
    printf '\n  ],\n  "cmdline": {"raw": "%s", "mitigation_params": [' "$(json_escape "$CMDLINE")"
    for i in "${!CMD_PARAMS[@]}"; do
        [[ $i -gt 0 ]] && printf ', '
        printf '"%s"' "$(json_escape "${CMD_PARAMS[$i]}")"
    done
    printf ']},\n  "sysctls": ['
    for i in "${!SYS_NAMES[@]}"; do
        [[ $i -gt 0 ]] && printf ','
        printf '\n    {"name": "%s", "value": "%s", "recommended": "%s", "state": "%s"}' \
            "${SYS_NAMES[$i]}" "$(json_escape "${SYS_VALUES[$i]}")" "${SYS_REC[$i]}" "${SYS_STATE[$i]}"
    done
    printf '\n  ],\n  "kconfig": {"source": "%s", "options": [' "$(json_escape "$KCFG_SOURCE")"
    for i in "${!KC_NAMES[@]}"; do
        [[ $i -gt 0 ]] && printf ','
        printf '\n    {"name": "%s", "value": "%s", "recommended": "%s", "state": "%s", "note": "%s"}' \
            "${KC_NAMES[$i]}" "$(json_escape "${KC_VALUES[$i]}")" "${KC_REC[$i]}" "${KC_STATE[$i]}" "$(json_escape "${KC_NOTE[$i]}")"
    done
    printf '\n  ]},\n  "findings": ['
    for i in "${!FINDINGS[@]}"; do
        IFS='|' read -r sev area item msg <<<"${FINDINGS[$i]}"
        [[ $i -gt 0 ]] && printf ','
        printf '\n    {"severity": "%s", "area": "%s", "item": "%s", "message": "%s"}' \
            "$sev" "$area" "$(json_escape "$item")" "$(json_escape "$msg")"
    done
    printf '\n  ],\n  "summary": {"vulnerable": %d, "mitigated": %d, "not_affected": %d, "kconfig_weak_or_absent": %d, "high_findings": %d}\n}\n' \
        "$(count_state vulnerable "${VULN_CLASS[@]+"${VULN_CLASS[@]}"}")" \
        "$(count_state mitigated "${VULN_CLASS[@]+"${VULN_CLASS[@]}"}")" \
        "$(count_state not_affected "${VULN_CLASS[@]+"${VULN_CLASS[@]}"}")" \
        "$(( $(count_state weak "${KC_STATE[@]+"${KC_STATE[@]}"}") + $(count_state absent "${KC_STATE[@]+"${KC_STATE[@]}"}") ))" \
        "$HIGH"
else
    if [[ $QUIET -eq 0 ]]; then
        printf '== Memory & speculation mitigation report (%s %s) ==\n' "$PROG" "$VERSION"
        printf 'Kernel: %s  Arch: %s  SMT: %s  EUID: %d\nCPU: %s\n\n' "$KREL" "$ARCH" "$SMT" "$EUID" "$HOST_CPU"
        printf -- '-- CPU flags --\n'
        for i in "${!CPUFLAG_NAMES[@]}"; do
            printf '  %-18s %-8s %s\n' "${CPUFLAG_NAMES[$i]}" "${CPUFLAG_STATE[$i]}" "${CPUFLAG_DESC[$i]}"
        done
        printf '\n-- %s --\n' "$VULN_DIR"
        for i in "${!VULN_NAMES[@]}"; do
            printf '  %-28s [%-12s] %s\n' "${VULN_NAMES[$i]}" "${VULN_CLASS[$i]}" "${VULN_STATUS[$i]}"
        done
        printf '\n-- Kernel command line --\n  %s\n' "$CMDLINE"
        printf '  mitigation-related parameters: %s\n' "${CMD_PARAMS[*]:-(none: kernel defaults apply)}"
        printf '\n-- sysctls --\n'
        for i in "${!SYS_NAMES[@]}"; do
            printf '  %-34s %-12s rec=%-6s [%s]\n' "${SYS_NAMES[$i]}" "${SYS_VALUES[$i]}" "${SYS_REC[$i]}" "${SYS_STATE[$i]}"
        done
        printf '\n-- Kernel config (%s) --\n' "$KCFG_SOURCE"
        for i in "${!KC_NAMES[@]}"; do
            printf '  %-42s %-7s rec=%-3s [%-8s] %s\n' "${KC_NAMES[$i]}" "${KC_VALUES[$i]}" "${KC_REC[$i]}" "${KC_STATE[$i]}" "${KC_NOTE[$i]}"
        done
        printf '\n'
    fi
    printf -- '-- Findings --\n'
    if [[ ${#FINDINGS[@]} -eq 0 ]]; then
        printf '  (none)\n'
    else
        for f in "${FINDINGS[@]}"; do
            IFS='|' read -r sev area item msg <<<"$f"
            printf '  [%-6s] %-15s %-30s %s\n' "$sev" "$area" "$item" "$msg"
        done
    fi
    printf '\nSummary: vulnerable=%s mitigated=%s not_affected=%s kconfig_weak_or_absent=%s high_findings=%s\n' \
        "$(count_state vulnerable "${VULN_CLASS[@]+"${VULN_CLASS[@]}"}")" \
        "$(count_state mitigated "${VULN_CLASS[@]+"${VULN_CLASS[@]}"}")" \
        "$(count_state not_affected "${VULN_CLASS[@]+"${VULN_CLASS[@]}"}")" \
        "$(( $(count_state weak "${KC_STATE[@]+"${KC_STATE[@]}"}") + $(count_state absent "${KC_STATE[@]+"${KC_STATE[@]}"}") ))" \
        "$HIGH"
    printf 'Note: "absent" kconfig entries may simply not exist in this kernel version; see docs/09-memory-security.\n'
fi

[[ $HIGH -gt 0 ]] && exit 1
exit 0
