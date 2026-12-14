#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# driver-audit.sh - read-only kernel driver security audit.
#
# Part of "Linux Kernel Security & System Hardening", chapter 14
# (docs/14-drivers-c/14.8-driver-audit.md).
#
# Two independent parts:
#
#   1. Static heuristics (--src DIR, repeatable): grep-based checks for
#      risky patterns in a driver source tree (*.c, *.h). C comments are
#      blanked before matching so that documentation does not trigger
#      findings. These are heuristics: every finding needs human review,
#      and the absence of findings proves nothing. Use them to triage, then
#      run sparse (make C=2), smatch, Coccinelle and a KASAN/syzkaller
#      build.
#
#   2. Runtime inventory (--runtime): loaded modules, kernel taint flags
#      (/proc/sys/kernel/tainted, /sys/module/*/taint), out-of-tree and
#      unsigned modules (modinfo), module-loading posture (signature
#      enforcement, lockdown, modules_disabled), IOMMU/DMA protection and
#      world-writable device nodes or module parameters.
#
# The script never modifies the system, never loads or unloads anything
# and needs no privileges. Some runtime data (for example securityfs or
# a mode-0600 /boot/config) may be unreadable to an unprivileged user; such
# checks report "unreadable" instead of failing.
#
# Exit status: 0 = no HIGH finding, 1 = at least one HIGH finding,
#              2 = usage error.

set -euo pipefail

readonly VERSION="1.0.0"
PROG=$(basename "$0")
readonly PROG

SRC_DIRS=()
DO_RUNTIME=0
NO_COLOR=0
N_HIGH=0
N_MED=0
N_LOW=0
N_INFO=0

usage() {
	cat <<EOF
Usage: $PROG [--src DIR]... [--runtime] [--no-color] [-h|--version]

  --src DIR    run static heuristics on the driver sources under DIR
               (repeatable)
  --runtime    inventory the running kernel (default when no --src given)
  --no-color   plain output (also when stdout is not a terminal)
  -h, --help   this help
  --version    print the version

Read-only; no root needed. Exit 1 if any HIGH finding is reported.
EOF
}

while [[ $# -gt 0 ]]; do
	case "$1" in
	--src)
		[[ $# -ge 2 ]] || { usage >&2; exit 2; }
		[[ -d "$2" ]] || { echo "$PROG: not a directory: $2" >&2; exit 2; }
		SRC_DIRS+=("$2")
		shift 2
		;;
	--runtime) DO_RUNTIME=1; shift ;;
	--no-color) NO_COLOR=1; shift ;;
	-h | --help) usage; exit 0 ;;
	--version) echo "$PROG $VERSION"; exit 0 ;;
	*) usage >&2; exit 2 ;;
	esac
done

[[ ${#SRC_DIRS[@]} -eq 0 ]] && DO_RUNTIME=1

if [[ -t 1 && $NO_COLOR -eq 0 ]]; then
	C_RED=$'\e[31m'; C_YEL=$'\e[33m'; C_BLU=$'\e[34m'
	C_BLD=$'\e[1m'; C_RST=$'\e[0m'
else
	C_RED=""; C_YEL=""; C_BLU=""; C_BLD=""; C_RST=""
fi

section() { printf '\n%s== %s ==%s\n' "$C_BLD" "$1" "$C_RST"; }

# finding SEVERITY ID LOCATION MESSAGE
finding() {
	local sev=$1 id=$2 loc=$3 msg=$4 col=""
	case "$sev" in
	HIGH) col=$C_RED; N_HIGH=$((N_HIGH + 1)) ;;
	MEDIUM) col=$C_YEL; N_MED=$((N_MED + 1)) ;;
	LOW) col=$C_BLU; N_LOW=$((N_LOW + 1)) ;;
	*) N_INFO=$((N_INFO + 1)) ;;
	esac
	printf '%s%-6s%s %-6s %s: %s\n' "$col" "$sev" "$C_RST" "$id" "$loc" "$msg"
}

info() { printf '  %-34s %s\n' "$1" "$2"; }

# Print FILE with C comments removed and string literals emptied ("..."
# becomes ""), preserving line numbers. String literals that contain
# comment markers are rare in drivers and are not handled. With a second
# argument "keepstr", string literals are kept.
strip_comments() {
	awk -v keepstr="${2:-}" '
	BEGIN { inc = 0 }
	{
		line = $0; out = ""
		while (length(line) > 0) {
			if (inc) {
				p = index(line, "*/")
				if (p == 0) { line = ""; break }
				line = substr(line, p + 2); inc = 0
			} else {
				p1 = index(line, "/*"); p2 = index(line, "//")
				if (p1 == 0 && p2 == 0) { out = out line; line = ""; break }
				if (p2 > 0 && (p1 == 0 || p2 < p1)) {
					out = out substr(line, 1, p2 - 1); line = ""; break
				}
				out = out substr(line, 1, p1 - 1)
				line = substr(line, p1 + 2); inc = 1
			}
		}
		if (keepstr == "") gsub(/"([^"\\]|\\.)*"/, "\"\"", out)
		print out
	}' "$1"
}

# check FILE STRIPPED SEV ID ERE MESSAGE
check() {
	local file=$1 stripped=$2 sev=$3 id=$4 re=$5 msg=$6 ln
	while IFS=: read -r ln _; do
		[[ -n "$ln" ]] && finding "$sev" "$id" "$file:$ln" "$msg"
	done < <(grep -nE -- "$re" "$stripped" || true)
}

static_audit() {
	local dir=$1 f tmp tmps ln n_files=0
	section "Static heuristics: $dir"
	tmp=$(mktemp)
	tmps=$(mktemp)
	# shellcheck disable=SC2064
	trap "rm -f '$tmp' '$tmps'" RETURN

	while IFS= read -r -d '' f; do
		case "$f" in *.mod.c) continue ;; esac
		n_files=$((n_files + 1))
		strip_comments "$f" >"$tmp"
		strip_comments "$f" keepstr >"$tmps"

		# Memory-unsafe string and format functions.
		check "$f" "$tmp" HIGH DA001 '(^|[^_a-z0-9])(strcpy|strcat|sprintf|vsprintf|gets)[[:space:]]*\(' \
			"unbounded string function; use strscpy()/scnprintf()/sysfs_emit()"
		check "$f" "$tmp" MEDIUM DA002 '(^|[^_a-z0-9])(strncpy|strlcpy|strncat)[[:space:]]*\(' \
			"strncpy() may not NUL-terminate; strlcpy() was removed in 6.8; use strscpy()"
		# User copies whose result is ignored: the call starts a statement
		# (the previous non-blank line ends with ; { } or a label).
		while IFS= read -r ln; do
			finding HIGH DA003 "$f:$ln" "return value of user-copy helper ignored (must become -EFAULT)"
		done < <(awk '
			/^[[:space:]]*(copy_from_user|copy_to_user|get_user|put_user|clear_user)[[:space:]]*\(/ {
				if (prev ~ /[;{}:][[:space:]]*$/ || prev == "") print NR
			}
			/[^[:space:]]/ { prev = $0 }' "$tmp")
		check "$f" "$tmp" HIGH DA004 '(^|[^_a-z0-9])(__copy_from_user|__copy_to_user|__get_user|__put_user|__clear_user)[[:space:]]*\(' \
			"unchecked user-access variant: needs a prior access_ok() and a strong reason"
		check "$f" "$tmp" MEDIUM DA005 'copy_from_user[[:space:]]*\([^,]+,[^,]+,[[:space:]]*(count|len|size|length|n)[[:space:]]*\)' \
			"copy length taken directly from the caller: verify it is bounded by the destination size"
		# Allocation size arithmetic.
		check "$f" "$tmp" MEDIUM DA006 '(kmalloc|kzalloc|vmalloc|vzalloc|kvmalloc|kvzalloc|devm_kzalloc|devm_kmalloc)[[:space:]]*\([^;]*[a-zA-Z0-9_)][[:space:]]*\*[[:space:]]*[a-zA-Z0-9_(]' \
			"open-coded multiplication in allocation size: use kmalloc_array()/array_size()/struct_size()"
		check "$f" "$tmp" LOW DA007 '(^|[^_a-z0-9])kmalloc[[:space:]]*\(' \
			"kmalloc() does not zero memory: check that no uninitialized bytes reach user space"
		# Permissions.
		check "$f" "$tmp" HIGH DA008 '(^|[^0-9a-fA-Fx])0?(666|777|662|646|622|602)([^0-9]|$)|S_IWUGO|S_IRWXUGO|S_IWOTH' \
			"world-writable mode (device node, sysfs, debugfs, procfs or module_param)"
		check "$f" "$tmp" MEDIUM DA009 'ns_capable[[:space:]]*\([[:space:]]*current_user_ns[[:space:]]*\(' \
			"ns_capable(current_user_ns()) is satisfied by any user namespace root; only for namespace-owned resources"
		check "$f" "$tmp" INFO DA010 '(^|[^_a-z0-9])capable[[:space:]]*\(' \
			"capable() checks the calling task; inside read/write/ioctl prefer file_ns_capable(file, ...)"
		# ioctl conventions.
		check "$f" "$tmp" MEDIUM DA011 'VERIFY_(READ|WRITE)' \
			"three-argument access_ok() (removed in 5.0): code predates current uaccess rules"
		check "$f" "$tmp" HIGH DA012 '(^|[^_a-z0-9])(set_fs|get_fs|KERNEL_DS)[[:space:]]*[(;]' \
			"set_fs()/KERNEL_DS address-limit override: removed from mainline, historically exploitable"
		# Pointer and information disclosure.
		check "$f" "$tmps" HIGH DA013 '%px' \
			"%px prints a raw kernel address (defeats KASLR); use %p (hashed) or nothing"
		check "$f" "$tmp" MEDIUM DA014 'simple_strto(u?l|u?ll)[[:space:]]*\(' \
			"simple_strto*() has no error reporting; use kstrto*()"
		check "$f" "$tmp" MEDIUM DA015 '(^|[^_a-z0-9])sprintf[[:space:]]*\([[:space:]]*buf[[:space:]]*,' \
			"sysfs show(): use sysfs_emit()/sysfs_emit_at()"
		# Lifetime.
		check "$f" "$tmp" MEDIUM DA016 'atomic_t[[:space:]]+[a-z_]*(ref|refcnt|refcount|usage)[a-z_]*[[:space:]]*;' \
			"atomic_t used as a reference count: use refcount_t (saturates instead of wrapping)"
		# Memory mapping and DMA: always worth a manual review.
		check "$f" "$tmp" HIGH DA017 '(remap_pfn_range|io_remap_pfn_range|vm_iomap_memory|remap_vmalloc_range)[[:space:]]*\(' \
			"mmap of physical/kernel memory: verify vm_pgoff/size bounds, vm_flags (VM_IO|VM_DONTEXPAND|VM_DONTDUMP) and page protections"
		check "$f" "$tmp" INFO DA018 '(dma_alloc_coherent|dma_map_single|dma_map_page|dma_map_sg|dma_set_mask)' \
			"DMA mapping: device-writable memory; review buffer ownership, sizes read back from the device, and IOMMU assumptions"
		check "$f" "$tmp" LOW DA019 'debugfs_create_' \
			"debugfs entry: never rely on it in production; it is unavailable under lockdown confidentiality"
		check "$f" "$tmp" MEDIUM DA020 '(^|[^_a-z0-9])(BUG|BUG_ON)[[:space:]]*\(' \
			"BUG()/BUG_ON() on a recoverable condition crashes the kernel; return an error or WARN_ON_ONCE()"
	done < <(find "$dir" -type f \( -name '*.c' -o -name '*.h' \) -print0 | sort -z)

	# File-level checks.
	while IFS= read -r -d '' f; do
		strip_comments "$f" >"$tmp"
		if grep -qE 'struct file_operations' "$tmp" && ! grep -qE '\.owner[[:space:]]*=' "$tmp"; then
			finding LOW DA021 "$f" "file_operations without .owner = THIS_MODULE (module may unload while files are open)"
		fi
		if grep -qE 'unlocked_ioctl' "$tmp" && grep -qE 'default:[[:space:]]*$' "$tmp" &&
			awk '/default:[[:space:]]*$/ { getline; if ($0 ~ /return[[:space:]]+-EINVAL/) found = 1 } END { exit !found }' "$tmp"; then
			finding LOW DA022 "$f" "ioctl default case returns -EINVAL: unknown commands must return -ENOTTY"
		fi
		if grep -qE 'kmem_cache_create[[:space:]]*\(' "$tmp" && grep -qE 'copy_(to|from)_user' "$tmp"; then
			finding INFO DA023 "$f" "kmem_cache_create() with user copies in the same file: whitelist the user-visible field with kmem_cache_create_usercopy()/KMEM_CACHE_USERCOPY()"
		fi
		if grep -qE 'compat_ioctl[[:space:]]*=' "$tmp"; then :; elif grep -qE 'unlocked_ioctl[[:space:]]*=' "$tmp"; then
			finding INFO DA024 "$f" "unlocked_ioctl without compat_ioctl: 32-bit callers get -ENOTTY (use compat_ptr_ioctl if the ABI is layout-neutral)"
		fi
	done < <(find "$dir" -type f -name '*.c' ! -name '*.mod.c' -print0 | sort -z)

	info "files scanned:" "$n_files"
}

# ---------------------------------------------------------------- runtime

readonly TAINT_LETTERS="PFSRMBUDAWCIOELKXTNJ"
readonly -a TAINT_TEXT=(
	"proprietary module loaded" "module force loaded"
	"out-of-spec system" "module force unloaded" "machine check exception"
	"bad page" "taint requested by user space" "kernel died recently (OOPS/BUG)"
	"ACPI table overridden" "kernel warning" "staging driver loaded"
	"firmware workaround applied" "out-of-tree module loaded"
	"unsigned module loaded" "soft lockup" "live patched"
	"auxiliary (distribution-defined)" "randstruct build"
	"in-kernel test run" "fwctl mutating debug operation"
)

read_file() {	# read_file PATH -> content or "unreadable"/"absent"
	if [[ -r "$1" ]]; then
		tr -d '\n' <"$1" 2>/dev/null || echo "unreadable"
	elif [[ -e "$1" ]]; then
		echo "unreadable"
	else
		echo "absent"
	fi
}

runtime_audit() {
	local t i bit kver cfg m mt signer sev c opt v d f known
	local n_mod=0 n_oot=0 n_unsigned=0 cmdline
	kver=$(uname -r)
	section "Runtime inventory: kernel $kver ($(uname -m))"

	# Taint.
	t=$(read_file /proc/sys/kernel/tainted)
	info "kernel.tainted:" "$t"
	if [[ "$t" =~ ^[0-9]+$ ]]; then
		for ((i = 0; i < ${#TAINT_LETTERS}; i++)); do
			bit=$((1 << i))
			if (((t & bit) != 0)); then
				case "${TAINT_LETTERS:i:1}" in
				P | F | R | D | M | B) sev=HIGH ;;
				O | E | C | W | L) sev=MEDIUM ;;
				*) sev=INFO ;;
				esac
				finding "$sev" TAINT "bit $i (${TAINT_LETTERS:i:1})" "${TAINT_TEXT[$i]}"
			fi
		done
	fi

	# Module loading posture.
	section "Module loading posture"
	info "kernel.modules_disabled:" "$(read_file /proc/sys/kernel/modules_disabled)"
	info "module.sig_enforce:" "$(read_file /sys/module/module/parameters/sig_enforce)"
	info "lockdown:" "$(read_file /sys/kernel/security/lockdown)"
	info "kernel.kptr_restrict:" "$(read_file /proc/sys/kernel/kptr_restrict)"
	info "kernel.dmesg_restrict:" "$(read_file /proc/sys/kernel/dmesg_restrict)"
	if [[ "$(read_file /sys/module/module/parameters/sig_enforce)" == "N" ]]; then
		finding MEDIUM MODSIG "module.sig_enforce" "unsigned modules can be loaded (taint E only)"
	fi

	cfg=""
	for c in "/boot/config-$kver" "/lib/modules/$kver/build/.config"; do
		[[ -r "$c" ]] && { cfg=$c; break; }
	done
	if [[ -n "$cfg" ]]; then
		info "kernel config:" "$cfg"
		for opt in MODULE_SIG MODULE_SIG_FORCE MODULE_SIG_ALL SECURITY_LOCKDOWN_LSM \
			SECURITY_LOADPIN STRICT_DEVMEM IO_STRICT_DEVMEM HARDENED_USERCOPY \
			FORTIFY_SOURCE UBSAN_BOUNDS INIT_ON_ALLOC_DEFAULT_ON INIT_STACK_ALL_ZERO \
			LIST_HARDENED BUG_ON_DATA_CORRUPTION IOMMU_DEFAULT_DMA_STRICT \
			IOMMU_DEFAULT_DMA_LAZY IOMMU_DEFAULT_PASSTHROUGH INTEL_IOMMU_DEFAULT_ON \
			STAGING DEBUG_FS; do
			v=$(grep -E "^(# )?CONFIG_${opt}[= ]" "$cfg" | head -n1 || true)
			[[ -z "$v" ]] && v="(not present in this kernel)"
			info "CONFIG_$opt" "$v"
		done
	else
		info "kernel config:" "unreadable (no /boot/config-$kver or build/.config)"
	fi

	# Loaded modules.
	section "Loaded modules"
	if [[ -r /proc/modules ]]; then
		while read -r m _; do
			n_mod=$((n_mod + 1))
			mt=$(read_file "/sys/module/$m/taint")
			[[ "$mt" == "absent" || "$mt" == "unreadable" ]] && mt=""
			if [[ -n "$mt" ]]; then
				signer=""
				if command -v modinfo >/dev/null 2>&1; then
					signer=$(modinfo -F signer "$m" 2>/dev/null || true)
				fi
				[[ "$mt" == *O* ]] && n_oot=$((n_oot + 1))
				[[ "$mt" == *E* ]] && n_unsigned=$((n_unsigned + 1))
				case "$mt" in
				*P*) sev=HIGH ;;
				*E* | *C*) sev=MEDIUM ;;
				*) sev=LOW ;;
				esac
				finding "$sev" MODTAINT "$m" "taint=$mt signer=${signer:-none}"
			fi
		done </proc/modules
	else
		info "/proc/modules:" "unreadable"
	fi
	info "modules loaded:" "$n_mod"
	info "out-of-tree (O):" "$n_oot"
	info "unsigned (E):" "$n_unsigned"

	# IOMMU and DMA protection.
	section "IOMMU / DMA protection"
	cmdline=$(read_file /proc/cmdline)
	info "iommu-related cmdline:" "$(tr ' ' '\n' <<<"$cmdline" | grep -E '^(iommu|intel_iommu|amd_iommu|iommu\.strict|iommu\.passthrough)' | tr '\n' ' ' || true)"
	if [[ -d /sys/class/iommu ]]; then
		info "IOMMU units:" "$(find /sys/class/iommu -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)"
	else
		info "IOMMU units:" "none (/sys/class/iommu absent)"
	fi
	info "IOMMU groups:" "$(find /sys/kernel/iommu_groups -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)"
	if [[ -d /sys/kernel/iommu_groups ]] && [[ -z "$(ls -A /sys/kernel/iommu_groups 2>/dev/null)" ]]; then
		finding MEDIUM IOMMU "/sys/kernel/iommu_groups" "no IOMMU groups: DMA from devices is not translated"
	fi
	for d in /sys/bus/thunderbolt/devices/domain*; do
		[[ -e "$d" ]] || continue
		info "$(basename "$d") security:" "$(read_file "$d/security")"
		info "$(basename "$d") iommu_dma_protection:" "$(read_file "$d/iommu_dma_protection")"
	done

	# World-writable device nodes and module parameters.
	section "World-writable interfaces"
	known='^/dev/(null|zero|full|random|urandom|tty|ptmx|net/tun|fuse|kvm|vhost-net|vhost-vsock|udmabuf|uhid|uinput|rfkill|dri/renderD[0-9]+|pts/.*|shm/.*|mqueue/.*)$'
	while IFS= read -r f; do
		if [[ "$f" =~ $known ]]; then
			info "expected world-writable:" "$f"
		else
			finding MEDIUM WWDEV "$f" "world-writable device node: confirm the driver validates every operation"
		fi
	done < <(find /dev -xdev \( -type c -o -type b \) -perm -0002 2>/dev/null | sort)
	while IFS= read -r f; do
		finding HIGH WWPARAM "$f" "world-writable module parameter"
	done < <(find /sys/module -path '*/parameters/*' -perm -0002 2>/dev/null | sort)
}

main() {
	local d
	printf '%s%s %s%s  (read-only; uid=%s)\n' "$C_BLD" "$PROG" "$VERSION" "$C_RST" "$(id -u)"
	for d in "${SRC_DIRS[@]}"; do
		static_audit "$d"
	done
	[[ $DO_RUNTIME -eq 1 ]] && runtime_audit
	section "Summary"
	info "HIGH:" "$N_HIGH"
	info "MEDIUM:" "$N_MED"
	info "LOW:" "$N_LOW"
	info "INFO:" "$N_INFO"
	[[ $N_HIGH -eq 0 ]]
}

main
