#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# check-kconfig.sh -- compare a kernel configuration with the hardening
# recommendations of "Linux Kernel Security & System Hardening", chapter 03
# (docs/03-kernel-hardening/, configs/kernel/hardened-*.config).
#
# READ-ONLY. Never modifies the system, never needs root.
#
# Config sources (first match wins unless --config is given):
#   /proc/config.gz  (CONFIG_IKCONFIG_PROC=y)
#   /boot/config-$(uname -r)
#   /lib/modules/$(uname -r)/build/.config
#
# Exit codes:
#   0  every applicable check passed (or only findings below --fail-on level)
#   1  usage error
#   2  configuration not found or unreadable
#   3  at least one FAIL at or above the --fail-on severity (default: high)
#
# Result states per check:
#   PASS    value matches the recommendation
#   FAIL    value differs from the recommendation
#   ABSENT  symbol does not appear at all in the config: it does not exist in
#           this kernel version/architecture, or its dependencies are not met.
#           Not counted as a failure; review it manually.
#   SKIP    check does not apply to the detected architecture
#
# Tested with bash 5.1, GNU coreutils/grep/sed/gzip; shellcheck 0.11 clean.

set -euo pipefail

readonly VERSION="1.0.0"
PROG="${0##*/}"
readonly PROG

CONFIG_FILE=""
FORMAT="text"
QUIET=0
VERBOSE=0
ARCH=""
FAIL_ON="high"

usage() {
	cat <<EOF
Usage: $PROG [options]

Compare a kernel .config with the chapter 03 hardening recommendations.

Options:
  -c, --config FILE   kernel config to check (plain or .gz); default: auto-detect
  -a, --arch ARCH     x86_64 or arm64; default: derived from the config
  -j, --json          JSON output (one object; validate with: jq .)
  -t, --text          text output (default)
  -f, --fail-on SEV   lowest severity that makes the exit code 3:
                      high (default), medium, low, none
  -q, --quiet         text mode: print only FAIL lines and the summary
  -v, --verbose       text mode: also print the rationale of every check
  -V, --version       print version and exit
  -h, --help          this help

Exit codes: 0 ok, 1 usage error, 2 config not found, 3 failures >= --fail-on.
EOF
}

die_usage() { printf '%s: %s\n' "$PROG" "$1" >&2; usage >&2; exit 1; }

while [[ $# -gt 0 ]]; do
	case "$1" in
	-c | --config) [[ $# -ge 2 ]] || die_usage "missing argument for $1"; CONFIG_FILE="$2"; shift 2 ;;
	-a | --arch) [[ $# -ge 2 ]] || die_usage "missing argument for $1"; ARCH="$2"; shift 2 ;;
	-j | --json) FORMAT="json"; shift ;;
	-t | --text) FORMAT="text"; shift ;;
	-f | --fail-on) [[ $# -ge 2 ]] || die_usage "missing argument for $1"; FAIL_ON="$2"; shift 2 ;;
	-q | --quiet) QUIET=1; shift ;;
	-v | --verbose) VERBOSE=1; shift ;;
	-V | --version) printf '%s %s\n' "$PROG" "$VERSION"; exit 0 ;;
	-h | --help) usage; exit 0 ;;
	*) die_usage "unknown option: $1" ;;
	esac
done

case "$FAIL_ON" in high | medium | low | none) ;; *) die_usage "invalid --fail-on: $FAIL_ON" ;; esac
case "$ARCH" in "" | x86_64 | arm64) ;; aarch64) ARCH="arm64" ;; *) die_usage "unsupported --arch: $ARCH" ;; esac

# ---------------------------------------------------------------------------
# Locate and load the configuration into an associative array.
# ---------------------------------------------------------------------------
KREL="$(uname -r)"
if [[ -z "$CONFIG_FILE" ]]; then
	for cand in /proc/config.gz "/boot/config-$KREL" "/lib/modules/$KREL/build/.config"; do
		if [[ -r "$cand" ]]; then CONFIG_FILE="$cand"; break; fi
	done
	SOURCE_KIND="running kernel $KREL"
else
	SOURCE_KIND="file"
fi
if [[ -z "$CONFIG_FILE" ]]; then
	printf '%s: no readable kernel config found (tried /proc/config.gz, /boot/config-%s, /lib/modules/%s/build/.config)\n' \
		"$PROG" "$KREL" "$KREL" >&2
	exit 2
fi
if [[ ! -r "$CONFIG_FILE" ]]; then
	printf '%s: cannot read %s\n' "$PROG" "$CONFIG_FILE" >&2
	exit 2
fi

declare -A CFG=()
load_config() {
	local line key val
	while IFS= read -r line; do
		if [[ "$line" =~ ^(CONFIG_[A-Za-z0-9_]+)=(.*)$ ]]; then
			key="${BASH_REMATCH[1]}"; val="${BASH_REMATCH[2]}"
			CFG["$key"]="$val"
		elif [[ "$line" =~ ^#\ (CONFIG_[A-Za-z0-9_]+)\ is\ not\ set$ ]]; then
			CFG["${BASH_REMATCH[1]}"]="n"
		fi
	done
}
if [[ "$CONFIG_FILE" == *.gz ]]; then
	command -v zcat >/dev/null 2>&1 || { printf '%s: zcat not found\n' "$PROG" >&2; exit 2; }
	load_config < <(zcat -- "$CONFIG_FILE") || { printf '%s: cannot decompress %s\n' "$PROG" "$CONFIG_FILE" >&2; exit 2; }
else
	load_config <"$CONFIG_FILE"
fi
if [[ ${#CFG[@]} -eq 0 ]]; then
	printf '%s: %s contains no CONFIG_ lines\n' "$PROG" "$CONFIG_FILE" >&2
	exit 2
fi

if [[ -z "$ARCH" ]]; then
	if [[ "${CFG[CONFIG_X86_64]:-}" == "y" ]]; then ARCH="x86_64"
	elif [[ "${CFG[CONFIG_ARM64]:-}" == "y" ]]; then ARCH="arm64"
	else ARCH="other"; fi
fi
KVER_IN_CONFIG=""
if [[ "$SOURCE_KIND" == "file" ]]; then
	KVER_IN_CONFIG="$( { if [[ "$CONFIG_FILE" == *.gz ]]; then zcat -- "$CONFIG_FILE"; else cat -- "$CONFIG_FILE"; fi; } |
		sed -n 's/^# Linux\/[^ ]* \([0-9][^ ]*\) Kernel Configuration$/\1/p' | head -n 1 || true)"
else
	KVER_IN_CONFIG="$KREL"
fi

# ---------------------------------------------------------------------------
# Rules. Fields separated by '|':
#   1 symbols   one or more names separated by ',' (renamed symbols: first
#               present name is used; list newest name first)
#   2 expected  y | n (not set or absent) | y,m | =VALUE (exact) | ~WORD (string
#               contains WORD as a comma-separated item) | >=N (integer)
#   3 severity  high | medium | low
#   4 arch      all | x86_64 | arm64
#   5 category
#   6 rationale (one line)
# ---------------------------------------------------------------------------
RULES=(
	"CONFIG_SECURITY|y|high|all|lsm|LSM framework; required by every MAC module, Yama, Landlock, lockdown"
	"CONFIG_SECURITYFS|y|medium|all|lsm|securityfs exposes /sys/kernel/security (lsm, lockdown, policy loading)"
	"CONFIG_SECURITY_YAMA|y|high|all|lsm|ptrace scope restrictions (kernel.yama.ptrace_scope)"
	"CONFIG_SECURITY_LANDLOCK|y|medium|all|lsm|unprivileged sandboxing API for applications"
	"CONFIG_SECURITY_LOCKDOWN_LSM|y|high|all|lsm|bright line between uid 0 and kernel memory"
	"CONFIG_SECURITY_LOCKDOWN_LSM_EARLY|y|medium|all|lsm|lockdown enforced before other LSMs and early boot params"
	"CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY,CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY|y|medium|all|lsm|lockdown on by default without relying on Secure Boot detection (either mode passes)"
	"CONFIG_LSM|~lockdown|medium|all|lsm|CONFIG_LSM must list lockdown or it is never initialized"
	"CONFIG_LSM|~yama|medium|all|lsm|CONFIG_LSM must list yama"
	"CONFIG_LSM|~landlock|low|all|lsm|CONFIG_LSM should list landlock"
	"CONFIG_SECURITY_SELINUX_DEVELOP|n|low|all|lsm|SELinux permissive-at-boot development mode off"
	"CONFIG_SECURITY_SELINUX_DEBUG|n|low|all|lsm|SELinux debug code off"
	"CONFIG_SECURITY_DMESG_RESTRICT|y|medium|all|infoleak|kernel.dmesg_restrict=1 by default"
	"CONFIG_INTEGRITY|y|low|all|lsm|integrity subsystem (IMA/EVM, platform keyrings)"
	"CONFIG_MODULE_SIG|y|high|all|modules|module signature verification"
	"CONFIG_MODULE_SIG_FORCE|y|high|all|modules|reject unsigned modules (without it they only taint)"
	"CONFIG_MODULE_SIG_ALL|y|low|all|modules|sign all modules at modules_install"
	"CONFIG_MODULE_SIG_SHA512,CONFIG_MODULE_SIG_SHA3_512,CONFIG_MODULE_SIG_SHA384,CONFIG_MODULE_SIG_SHA3_384|y|low|all|modules|strong module signature hash"
	"CONFIG_MODULE_FORCE_LOAD|n|medium|all|modules|no forced loading of modules with mismatched version info"
	"CONFIG_STRICT_KERNEL_RWX|y|high|all|memperm|kernel text RO, data NX"
	"CONFIG_STRICT_MODULE_RWX|y|high|all|memperm|module text RO, data NX"
	"CONFIG_CHECK_WX,CONFIG_DEBUG_WX|y|low|all|memperm|warn on W+X mappings at boot"
	"CONFIG_RANDOMIZE_BASE|y|high|all|kaslr|KASLR of the kernel image"
	"CONFIG_RANDOMIZE_MEMORY|y|medium|x86_64|kaslr|randomize direct map, vmalloc and vmemmap bases"
	"CONFIG_VMAP_STACK|y|high|all|stack|guard pages around kernel stacks"
	"CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT|y|medium|all|stack|per-syscall kernel stack offset randomization on by default"
	"CONFIG_MITIGATION_PAGE_TABLE_ISOLATION,CONFIG_PAGE_TABLE_ISOLATION|y|high|x86_64|spectre|KPTI (Meltdown); renamed in 6.9"
	"CONFIG_UNMAP_KERNEL_AT_EL0|y|high|arm64|spectre|KPTI on arm64"
	"CONFIG_MITIGATION_RETPOLINE,CONFIG_RETPOLINE|y|high|x86_64|spectre|Spectre v2 retpolines"
	"CONFIG_MITIGATION_SLS,CONFIG_SLS|y|low|x86_64|spectre|straight-line speculation mitigation"
	"CONFIG_CPU_MITIGATIONS|y|high|all|spectre|master switch for CPU vulnerability mitigations"
	"CONFIG_SLAB_FREELIST_RANDOM|y|medium|all|heap|randomized slab freelist order"
	"CONFIG_SLAB_FREELIST_HARDENED|y|high|all|heap|obfuscated freelist pointers, double-free check"
	"CONFIG_SLAB_BUCKETS|y|medium|all|heap|separate kmalloc buckets for user-controlled sizes (6.11+)"
	"CONFIG_KMALLOC_PARTITION_CACHES,CONFIG_RANDOM_KMALLOC_CACHES|y|medium|all|heap|multiple kmalloc cache copies (renamed in 7.2)"
	"CONFIG_SLAB_MERGE_DEFAULT|n|medium|all|heap|no slab cache merging (same as slab_nomerge)"
	"CONFIG_SHUFFLE_PAGE_ALLOCATOR|y|low|all|heap|page allocator freelist randomization (needs page_alloc.shuffle=1)"
	"CONFIG_HARDENED_USERCOPY|y|high|all|usercopy|bounds-check copy_{to,from}_user against slab/stack objects"
	"CONFIG_HARDENED_USERCOPY_DEFAULT_ON|y|low|all|usercopy|hardened_usercopy=on by default (6.15+)"
	"CONFIG_FORTIFY_SOURCE|y|high|all|usercopy|compile/run-time bounds checks for str*/mem*"
	"CONFIG_INIT_ON_ALLOC_DEFAULT_ON|y|medium|all|init|zero heap memory on allocation"
	"CONFIG_INIT_ON_FREE_DEFAULT_ON|y|low|all|init|zero heap memory on free (3-5% cost)"
	"CONFIG_INIT_STACK_ALL_ZERO|y|medium|all|init|zero-initialize all stack variables"
	"CONFIG_KSTACK_ERASE,CONFIG_GCC_PLUGIN_STACKLEAK|y|low|all|init|erase kernel stack on syscall exit (renamed in 6.17)"
	"CONFIG_ZERO_CALL_USED_REGS|y|low|all|cfi|zero caller-used registers on return"
	"CONFIG_STACKPROTECTOR_STRONG|y|high|all|stack|strong stack canaries"
	"CONFIG_CFI,CONFIG_CFI_CLANG|y|medium|all|cfi|kCFI forward-edge control-flow integrity (Clang; renamed in 6.18)"
	"CONFIG_CFI_PERMISSIVE|n|high|all|cfi|CFI violations must not be warnings only"
	"CONFIG_X86_KERNEL_IBT|y|medium|x86_64|cfi|CET indirect branch tracking in the kernel"
	"CONFIG_X86_USER_SHADOW_STACK|y|low|x86_64|cfi|CET shadow stack support for user space"
	"CONFIG_SHADOW_CALL_STACK|y|medium|arm64|cfi|return-address protection (SCS)"
	"CONFIG_ARM64_PTR_AUTH_KERNEL|y|medium|arm64|cfi|pointer authentication in the kernel"
	"CONFIG_ARM64_BTI_KERNEL|y|medium|arm64|cfi|branch target identification in the kernel"
	"CONFIG_ARM64_SW_TTBR0_PAN|y|medium|arm64|memperm|software PAN emulation"
	"CONFIG_ARM64_MTE|y|low|arm64|heap|memory tagging (user space and KASAN_HW_TAGS)"
	"CONFIG_ARM64_E0PD|y|low|arm64|spectre|E0PD: fault EL0 accesses to kernel half"
	"CONFIG_RANDSTRUCT_FULL,CONFIG_RANDSTRUCT_PERFORMANCE|y|low|all|layout|structure layout randomization (self-built kernels)"
	"CONFIG_LIST_HARDENED|y|medium|all|integrity|linked-list integrity checks (6.6+)"
	"CONFIG_BUG_ON_DATA_CORRUPTION|y|medium|all|integrity|BUG instead of WARN on detected corruption"
	"CONFIG_SCHED_STACK_END_CHECK|y|low|all|integrity|detect kernel stack end overwrite on schedule"
	"CONFIG_UBSAN_BOUNDS|y|low|all|bounds|array-bounds checking"
	"CONFIG_UBSAN_TRAP|y|low|all|bounds|trap (not report) on UBSAN violation in production"
	"CONFIG_KFENCE|y|low|all|heap|sampling heap error detector, production-safe"
	"CONFIG_IOMMU_DEFAULT_DMA_STRICT|y|medium|all|dma|strict IOTLB invalidation"
	"CONFIG_IOMMU_DEFAULT_PASSTHROUGH|n|medium|all|dma|no IOMMU passthrough by default"
	"CONFIG_INTEL_IOMMU_DEFAULT_ON|y|medium|x86_64|dma|Intel VT-d on by default"
	"CONFIG_EFI_DISABLE_PCI_DMA|y|low|all|dma|no bus-mastering between EFI exit and IOMMU setup"
	"CONFIG_STRICT_DEVMEM|y|high|all|surface|/dev/mem restricted to device memory"
	"CONFIG_IO_STRICT_DEVMEM|y|medium|all|surface|/dev/mem cannot touch claimed I/O regions"
	"CONFIG_PROC_MEM_NO_FORCE|y|low|all|surface|/proc/PID/mem cannot override page protections"
	"CONFIG_PROC_KCORE|n|medium|all|surface|no /proc/kcore"
	"CONFIG_COMPAT_BRK|n|medium|all|surface|keep brk randomization"
	"CONFIG_COMPAT_VDSO|n|low|all|surface|keep vDSO randomization"
	"CONFIG_LEGACY_VSYSCALL_NONE|y|medium|x86_64|surface|no fixed-address vsyscall page"
	"CONFIG_MODIFY_LDT_SYSCALL|n|low|x86_64|surface|no modify_ldt(2)"
	"CONFIG_IA32_EMULATION|n|low|x86_64|surface|no 32-bit syscall ABI"
	"CONFIG_X86_X32_ABI|n|low|x86_64|surface|no x32 syscall ABI"
	"CONFIG_COMPAT|n|low|arm64|surface|no AArch32 syscall ABI"
	"CONFIG_LEGACY_PTYS|n|low|all|surface|devpts only"
	"CONFIG_LEGACY_TIOCSTI|n|medium|all|surface|no TIOCSTI keystroke injection"
	"CONFIG_LDISC_AUTOLOAD|n|medium|all|surface|no autoloading of TTY line disciplines"
	"CONFIG_BINFMT_MISC|n|low|all|surface|no binfmt_misc"
	"CONFIG_KEXEC|n|low|all|surface|no kexec_load(2) of arbitrary images"
	"CONFIG_HIBERNATION|n|low|all|surface|no hibernation image (lockdown blocks it anyway)"
	"CONFIG_ACPI_CUSTOM_METHOD|n|high|all|surface|no arbitrary ACPI method injection (removed upstream in 6.x)"
	"CONFIG_DEVKMEM|n|high|all|surface|no /dev/kmem (removed upstream in 5.13)"
	"CONFIG_SECCOMP_FILTER|y|high|all|surface|seccomp-BPF for user-space attack-surface reduction"
	"CONFIG_BPF_JIT_ALWAYS_ON|y|medium|all|bpf|no BPF interpreter (Spectre v2 gadget)"
	"CONFIG_BPF_UNPRIV_DEFAULT_OFF|y|medium|all|bpf|kernel.unprivileged_bpf_disabled defaults to 2"
	"CONFIG_DEBUG_FS|n|low|all|surface|no debugfs in production"
	"CONFIG_DEFAULT_MMAP_MIN_ADDR|>=65536|medium|all|memperm|NULL-page mapping protection"
	"CONFIG_SYN_COOKIES|y|low|all|network|SYN flood resistance"
	"CONFIG_PANIC_ON_OOPS|y|low|all|integrity|do not continue after an Oops"
)

sev_rank() { case "$1" in high) echo 3 ;; medium) echo 2 ;; low) echo 1 ;; *) echo 0 ;; esac; }
FAIL_RANK="$(sev_rank "$FAIL_ON")"
[[ "$FAIL_ON" == "none" ]] && FAIL_RANK=99

json_escape() {
	local s="$1"
	s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; s="${s//$'\t'/\\t}"; s="${s//$'\n'/\\n}"; s="${s//$'\r'/\\r}"
	printf '%s' "$s"
}

n_pass=0 n_fail=0 n_absent=0 n_skip=0 n_fail_gate=0
declare -a RESULTS=()   # each: status|symbol|actual|expected|severity|category|rationale

evaluate() {
	local syms="$1" expect="$2" sev="$3" arch="$4" cat="$5" why="$6"
	local sym="" actual="" status="" s
	if [[ "$arch" != "all" && "$arch" != "$ARCH" ]]; then
		RESULTS+=("SKIP|${syms%%,*}||$expect|$sev|$cat|$why"); n_skip=$((n_skip + 1)); return
	fi
	IFS=',' read -r -a cand <<<"$syms"
	# Prefer a candidate that is set to y/m/value, then one present at all.
	for s in "${cand[@]}"; do
		if [[ -n "${CFG[$s]+x}" && "${CFG[$s]}" != "n" ]]; then sym="$s"; break; fi
	done
	if [[ -z "$sym" ]]; then
		for s in "${cand[@]}"; do
			if [[ -n "${CFG[$s]+x}" ]]; then sym="$s"; break; fi
		done
	fi
	if [[ -z "$sym" ]]; then
		sym="${cand[0]}"
		if [[ "$expect" == "n" ]]; then status="PASS"; actual="(absent)"
		else status="ABSENT"; actual="(absent)"; fi
	else
		actual="${CFG[$sym]}"
		case "$expect" in
		y) [[ "$actual" == "y" ]] && status="PASS" || status="FAIL" ;;
		n) [[ "$actual" == "n" ]] && status="PASS" || status="FAIL" ;;
		y,m) [[ "$actual" == "y" || "$actual" == "m" ]] && status="PASS" || status="FAIL" ;;
		=*) [[ "$actual" == "${expect#=}" ]] && status="PASS" || status="FAIL" ;;
		~*)
			local list="${actual#\"}"; list="${list%\"}"
			if [[ ",$list," == *",${expect#\~},"* ]]; then status="PASS"; else status="FAIL"; fi ;;
		\>=*)
			if [[ "$actual" =~ ^[0-9]+$ ]] && ((actual >= ${expect#>=})); then status="PASS"; else status="FAIL"; fi ;;
		*) status="FAIL" ;;
		esac
	fi
	case "$status" in
	PASS) n_pass=$((n_pass + 1)) ;;
	ABSENT) n_absent=$((n_absent + 1)) ;;
	FAIL)
		n_fail=$((n_fail + 1))
		if (($(sev_rank "$sev") >= FAIL_RANK)); then n_fail_gate=$((n_fail_gate + 1)); fi ;;
	esac
	RESULTS+=("$status|$sym|$actual|$expect|$sev|$cat|$why")
}

for r in "${RULES[@]}"; do
	IFS='|' read -r f_syms f_exp f_sev f_arch f_cat f_why <<<"$r"
	evaluate "$f_syms" "$f_exp" "$f_sev" "$f_arch" "$f_cat" "$f_why"
done

applicable=$((n_pass + n_fail))
score=0
if ((applicable > 0)); then score=$((100 * n_pass / applicable)); fi

if [[ "$FORMAT" == "json" ]]; then
	printf '{\n'
	printf '  "tool": "%s",\n  "version": "%s",\n' "$PROG" "$VERSION"
	printf '  "config_file": "%s",\n' "$(json_escape "$CONFIG_FILE")"
	printf '  "source": "%s",\n' "$(json_escape "$SOURCE_KIND")"
	printf '  "kernel_version": "%s",\n' "$(json_escape "$KVER_IN_CONFIG")"
	printf '  "arch": "%s",\n' "$ARCH"
	printf '  "fail_on": "%s",\n' "$FAIL_ON"
	printf '  "summary": {"pass": %d, "fail": %d, "absent": %d, "skip": %d, "fail_gating": %d, "score_percent": %d},\n' \
		"$n_pass" "$n_fail" "$n_absent" "$n_skip" "$n_fail_gate" "$score"
	printf '  "checks": [\n'
	first=1
	for e in "${RESULTS[@]}"; do
		IFS='|' read -r st sy ac ex sv ca wh <<<"$e"
		[[ $first -eq 1 ]] || printf ',\n'
		first=0
		printf '    {"status": "%s", "symbol": "%s", "actual": "%s", "expected": "%s", "severity": "%s", "category": "%s", "rationale": "%s"}' \
			"$st" "$(json_escape "$sy")" "$(json_escape "$ac")" "$(json_escape "$ex")" "$sv" "$ca" "$(json_escape "$wh")"
	done
	printf '\n  ]\n}\n'
else
	if [[ $QUIET -eq 0 ]]; then
		printf 'Kernel config hardening check (%s %s)\n' "$PROG" "$VERSION"
		printf '  config : %s (%s)\n' "$CONFIG_FILE" "$SOURCE_KIND"
		[[ -n "$KVER_IN_CONFIG" ]] && printf '  kernel : %s\n' "$KVER_IN_CONFIG"
		printf '  arch   : %s\n\n' "$ARCH"
		printf '%-7s %-7s %-45s %-14s %s\n' STATUS SEV SYMBOL ACTUAL EXPECTED
	fi
	for e in "${RESULTS[@]}"; do
		IFS='|' read -r st sy ac ex sv ca wh <<<"$e"
		if [[ $QUIET -eq 1 && "$st" != "FAIL" ]]; then continue; fi
		if [[ "$st" == "SKIP" && $VERBOSE -eq 0 ]]; then continue; fi
		printf '%-7s %-7s %-45s %-14s %s\n' "$st" "$sv" "$sy" "${ac:0:14}" "$ex"
		if [[ $VERBOSE -eq 1 ]]; then printf '        [%s] %s\n' "$ca" "$wh"; fi
	done
	printf '\nSummary: %d pass, %d fail (%d at or above "%s"), %d absent, %d skipped (arch). Score: %d%% of applicable checks.\n' \
		"$n_pass" "$n_fail" "$n_fail_gate" "$FAIL_ON" "$n_absent" "$n_skip" "$score"
	if [[ $QUIET -eq 0 ]]; then
		printf 'The score is an operational indicator of configuration drift, not a certification.\n'
		printf 'ABSENT = symbol not in this config (older/newer kernel, other arch, unmet dependency): review manually.\n'
	fi
fi

if ((n_fail_gate > 0)); then exit 3; fi
exit 0
