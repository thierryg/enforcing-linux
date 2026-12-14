#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# attack-surface-inventory.sh -- read-only inventory of the kernel attack
# surface reachable from the current host (chapter 02 of "Linux Kernel
# Security & System Hardening", docs/02-linux-security-architecture/).
#
# READ-ONLY: reads /proc, /sys, /dev metadata and runs ss/getcap/find in
# read-only mode. Never writes, never loads modules, never needs root.
# Probes that need privileges degrade to "n/a (permission denied)".
#
# Sections: kernel and LSM basics; loaded modules; syscall exposure; ioctl-heavy
# device nodes accessible to the current user; pseudo-filesystem mounts
# (debugfs, tracefs, securityfs, bpffs, configfs); BPF/perf/info-leak sysctls;
# netlink families; setuid/setgid and file-capability binaries; listening
# sockets; USB/Thunderbolt authorization.
#
# Exit codes:
#   0  inventory complete
#   1  usage error
#   2  inventory complete but some probes failed or were not permitted
#
# Tested: bash 5.1, Ubuntu 22.04 (kernel 6.8), shellcheck 0.11 clean.

set -euo pipefail

readonly VERSION="1.0.0"
PROG="${0##*/}"
readonly PROG
FORMAT="text"
QUIET=0
VERBOSE=0
FIND_TIMEOUT=60
PARTIAL=0

usage() {
	cat <<EOF
Usage: $PROG [options]

Read-only inventory of the kernel attack surface on this host.

Options:
  -t, --text        human-readable output (default)
  -j, --json        JSON output (validate with: jq .)
  -q, --quiet       text mode: only section summaries
  -v, --verbose     text mode: list every item (modules, binaries, devices)
  -T, --find-timeout SEC  timeout for the setuid/setgid search (default 60)
  -V, --version     print version and exit
  -h, --help        this help

Exit codes: 0 complete, 1 usage error, 2 complete with failed/denied probes.
EOF
}

die_usage() { printf '%s: %s\n' "$PROG" "$1" >&2; usage >&2; exit 1; }

while [[ $# -gt 0 ]]; do
	case "$1" in
	-t | --text) FORMAT="text"; shift ;;
	-j | --json) FORMAT="json"; shift ;;
	-q | --quiet) QUIET=1; shift ;;
	-v | --verbose) VERBOSE=1; shift ;;
	-T | --find-timeout)
		[[ $# -ge 2 && "$2" =~ ^[0-9]+$ ]] || die_usage "--find-timeout needs a number"
		FIND_TIMEOUT="$2"; shift 2 ;;
	-V | --version) printf '%s %s\n' "$PROG" "$VERSION"; exit 0 ;;
	-h | --help) usage; exit 0 ;;
	*) die_usage "unknown option: $1" ;;
	esac
done

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
json_escape() {
	local s="$1"
	s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; s="${s//$'\t'/\\t}"; s="${s//$'\n'/\\n}"; s="${s//$'\r'/\\r}"
	printf '%s' "$s"
}

# read_file PATH -> prints content, or "n/a (permission denied)" / "n/a (absent)"
read_file() {
	local p="$1"
	if [[ ! -e "$p" ]]; then printf 'n/a (absent)'; return 0; fi
	if [[ ! -r "$p" ]]; then printf 'n/a (permission denied)'; PARTIAL=1; return 0; fi
	local v
	if v="$(tr -d '\0' <"$p" 2>/dev/null)"; then printf '%s' "${v%$'\n'}"
	else printf 'n/a (permission denied)'; PARTIAL=1; fi
}

# sysctl_get dotted.name
sysctl_get() {
	local p="/proc/sys/${1//.//}"
	read_file "$p"
}

# Ordered key/value store per section, rendered at the end.
declare -a SEC_ORDER=()
declare -A SEC_TITLE=()
declare -A KV=()          # "section|key" -> value
declare -A KV_ORDER=()    # section -> space-separated keys
declare -A LISTS=()       # "section|key" -> newline-separated items

section() { SEC_ORDER+=("$1"); SEC_TITLE["$1"]="$2"; KV_ORDER["$1"]=""; }
put() { KV["$1|$2"]="$3"; KV_ORDER["$1"]+="$2 "; }
put_list() { LISTS["$1|$2"]="$3"; KV_ORDER["$1"]+="$2 "; }

count_lines() { if [[ -z "$1" ]]; then echo 0; else printf '%s\n' "$1" | wc -l | tr -d ' '; fi; }

# ---------------------------------------------------------------------------
# 1. Kernel and LSM basics
# ---------------------------------------------------------------------------
section kernel "Kernel and LSM basics"
put kernel release "$(uname -r)"
put kernel machine "$(uname -m)"
put kernel lsm_active "$(read_file /sys/kernel/security/lsm)"
put kernel lockdown "$(read_file /sys/kernel/security/lockdown)"
put kernel tainted "$(sysctl_get kernel.tainted)"
cmdline="$(read_file /proc/cmdline)"
put kernel cmdline "$cmdline"
weak=""
for w in nokaslr nopti pti=off mitigations=off nosmap nosmep init_on_alloc=0 hardened_usercopy=off \
	iommu=off iommu.passthrough=1 selinux=0 apparmor=0 debugfs=on kfence.sample_interval=0; do
	if [[ " $cmdline " == *" $w "* ]]; then weak+="$w "; fi
done
put kernel cmdline_weakening "${weak:-none}"

# ---------------------------------------------------------------------------
# 2. Loaded modules
# ---------------------------------------------------------------------------
section modules "Loaded kernel modules"
mods=""
if [[ -r /proc/modules ]]; then
	mods="$(awk '{print $1}' /proc/modules | sort)"
	put modules count "$(count_lines "$mods")"
else
	put modules count "n/a (permission denied)"; PARTIAL=1
fi
# Modules that historically carry large or frequently exploited attack surface.
notable=""
for m in dccp sctp rds tipc n_hdlc ax25 netrom rose x25 appletalk ipx can bluetooth \
	nf_tables vsock vmw_vsock_vmci_transport kvm kvm_intel kvm_amd usbip_host vhost_net \
	vhost_vsock floppy firewire_core thunderbolt cramfs freevxfs hfs hfsplus jffs2 udf ksmbd; do
	if printf '%s\n' "$mods" | grep -qx "$m"; then notable+="$m"$'\n'; fi
done
notable="${notable%$'\n'}"
put modules notable_count "$(count_lines "$notable")"
put_list modules notable "$notable"
[[ $VERBOSE -eq 1 ]] && put_list modules all "$mods"
put modules modules_disabled "$(sysctl_get kernel.modules_disabled)"
put modules sig_enforce "$(read_file /sys/module/module/parameters/sig_enforce)"

# ---------------------------------------------------------------------------
# 3. Syscall exposure
# ---------------------------------------------------------------------------
section syscalls "System call exposure"
seccomp_line="$(grep -E '^Seccomp:' /proc/self/status 2>/dev/null | awk '{print $2}' || true)"
put syscalls seccomp_supported "$([[ -n "$seccomp_line" ]] && echo yes || echo no)"
put syscalls seccomp_actions "$(read_file /proc/sys/kernel/seccomp/actions_avail)"
kcfg=""
for c in /proc/config.gz "/boot/config-$(uname -r)"; do [[ -r "$c" ]] && { kcfg="$c"; break; }; done
cfg_val() {
	local sym="$1" line=""
	[[ -z "$kcfg" ]] && { echo "unknown"; return; }
	if [[ "$kcfg" == *.gz ]]; then line="$(zcat -- "$kcfg" 2>/dev/null | grep -E "^(CONFIG_$sym=|# CONFIG_$sym is not set)" || true)"
	else line="$(grep -E "^(CONFIG_$sym=|# CONFIG_$sym is not set)" "$kcfg" 2>/dev/null || true)"; fi
	case "$line" in "") echo "absent" ;; "# "*) echo "n" ;; *) echo "${line#*=}" ;; esac
}
put syscalls config_source "${kcfg:-none readable}"
case "$(uname -m)" in
x86_64)
	put syscalls compat_ia32 "$(cfg_val IA32_EMULATION)"
	put syscalls compat_x32 "$(cfg_val X86_X32_ABI)" ;;
aarch64)
	put syscalls compat_aarch32 "$(cfg_val COMPAT)" ;;
*)
	put syscalls compat "$(cfg_val COMPAT)" ;;
esac
put syscalls io_uring_disabled "$(sysctl_get kernel.io_uring_disabled)"
put syscalls max_user_namespaces "$(sysctl_get user.max_user_namespaces)"
put syscalls unprivileged_userns_clone "$(sysctl_get kernel.unprivileged_userns_clone)"
put syscalls apparmor_restrict_unprivileged_userns "$(sysctl_get kernel.apparmor_restrict_unprivileged_userns)"
put syscalls unprivileged_userfaultfd "$(sysctl_get vm.unprivileged_userfaultfd)"

# ---------------------------------------------------------------------------
# 4. ioctl-heavy device nodes accessible to the current user
# ---------------------------------------------------------------------------
section devices "ioctl-heavy device nodes (current user access)"
dev_rw=""; dev_ro=""; dev_none=""
for d in /dev/kvm /dev/dri/card* /dev/dri/renderD* /dev/fuse /dev/net/tun /dev/uinput /dev/uhid \
	/dev/loop-control /dev/vhost-net /dev/vhost-vsock /dev/vsock /dev/userfaultfd /dev/mem /dev/kmem \
	/dev/port /dev/cpu/0/msr /dev/kfd /dev/nvidia* /dev/vfio/vfio /dev/bus/usb/*/* /dev/mapper/control \
	/dev/btrfs-control /dev/snd/seq /dev/ppp /dev/hwrng /dev/tpm0 /dev/tpmrm0; do
	[[ -e "$d" ]] || continue
	if [[ -r "$d" && -w "$d" ]]; then dev_rw+="$d"$'\n'
	elif [[ -r "$d" || -w "$d" ]]; then dev_ro+="$d"$'\n'
	else dev_none+="$d"$'\n'; fi
done
dev_rw="${dev_rw%$'\n'}"; dev_ro="${dev_ro%$'\n'}"; dev_none="${dev_none%$'\n'}"
put devices read_write_count "$(count_lines "$dev_rw")"
put devices partial_count "$(count_lines "$dev_ro")"
put devices no_access_count "$(count_lines "$dev_none")"
put_list devices read_write "$dev_rw"
put_list devices partial "$dev_ro"
[[ $VERBOSE -eq 1 ]] && put_list devices no_access "$dev_none"

# ---------------------------------------------------------------------------
# 5. Pseudo-filesystems
# ---------------------------------------------------------------------------
section pseudofs "Pseudo-filesystem mounts"
mi="$(cat /proc/self/mountinfo 2>/dev/null || true)"
for fs in debugfs tracefs securityfs bpf configfs pstore efivarfs; do
	mp="$(printf '%s\n' "$mi" | awk -v t="$fs" '{for(i=1;i<=NF;i++) if($i=="-"){ if($(i+1)==t) print $5; break }}' | sort -u | paste -sd, -)"
	if [[ -z "$mp" ]]; then put pseudofs "$fs" "not mounted"
	else
		first="${mp%%,*}"
		if [[ -r "$first" && -x "$first" ]]; then acc="listable by current user"; else acc="not listable by current user"; fi
		put pseudofs "$fs" "$mp ($acc)"
	fi
done
put pseudofs proc_kcore "$([[ -e /proc/kcore ]] && echo present || echo absent)"
put pseudofs proc_hidepid "$(printf '%s\n' "$mi" | awk '$5=="/proc"{print $NF}' | grep -o 'hidepid=[^,]*' | head -n1 || true)"

# ---------------------------------------------------------------------------
# 6. BPF / perf / info-leak sysctls
# ---------------------------------------------------------------------------
section sysctls "BPF, perf and information-leak sysctls"
for s in kernel.unprivileged_bpf_disabled net.core.bpf_jit_enable net.core.bpf_jit_harden \
	kernel.perf_event_paranoid kernel.kptr_restrict kernel.dmesg_restrict kernel.yama.ptrace_scope \
	vm.unprivileged_userfaultfd kernel.modules_disabled kernel.kexec_load_disabled \
	kernel.randomize_va_space kernel.sysrq dev.tty.ldisc_autoload dev.tty.legacy_tiocsti \
	fs.protected_symlinks fs.protected_hardlinks fs.protected_fifos fs.protected_regular \
	fs.suid_dumpable kernel.warn_limit kernel.oops_limit; do
	put sysctls "$s" "$(sysctl_get "$s")"
done

# ---------------------------------------------------------------------------
# 7. Netlink families
# ---------------------------------------------------------------------------
section netlink "Netlink families with open sockets"
declare -A NLNAME=([0]=ROUTE [2]=USERSOCK [4]=SOCK_DIAG [5]=NFLOG [6]=XFRM [7]=SELINUX [8]=ISCSI
	[9]=AUDIT [10]=FIB_LOOKUP [11]=CONNECTOR [12]=NETFILTER [13]=IP6_FW [14]=DNRTMSG
	[15]=KOBJECT_UEVENT [16]=GENERIC [18]=SCSITRANSPORT [19]=ECRYPTFS [20]=RDMA [21]=CRYPTO [22]=SMC)
if [[ -r /proc/net/netlink ]]; then
	nl="$(awk 'NR>1{print $2}' /proc/net/netlink | sort -n | uniq -c | awk '{print $2":"$1}')"
	out=""
	while IFS=: read -r proto cnt; do
		[[ -z "$proto" ]] && continue
		out+="${NLNAME[$proto]:-proto$proto} ($proto): $cnt sockets"$'\n'
	done <<<"$nl"
	out="${out%$'\n'}"
	put netlink families_count "$(count_lines "$out")"
	put_list netlink families "$out"
else
	put netlink families_count "n/a (permission denied)"; PARTIAL=1
fi
put netlink note "Only families with open sockets in this netns are listed; others autoload on first use"

# ---------------------------------------------------------------------------
# 8. setuid/setgid and file-capability binaries
# ---------------------------------------------------------------------------
section privbins "Privileged binaries"
search_dirs=()
for d in /usr/bin /usr/sbin /bin /sbin /usr/lib /usr/libexec /usr/local/bin /usr/local/sbin /opt; do
	if [[ -d "$d" && ! -L "$d" ]]; then search_dirs+=("$d"); fi
done
suid=""; sgid=""; find_rc=0
if command -v timeout >/dev/null 2>&1; then
	suid="$(timeout "$FIND_TIMEOUT" find "${search_dirs[@]}" -xdev -type f -perm -4000 2>/dev/null | sort -u)" || find_rc=$?
	sgid="$(timeout "$FIND_TIMEOUT" find "${search_dirs[@]}" -xdev -type f -perm -2000 2>/dev/null | sort -u)" || find_rc=$?
else
	suid="$(find "${search_dirs[@]}" -xdev -type f -perm -4000 2>/dev/null | sort -u)" || find_rc=$?
	sgid="$(find "${search_dirs[@]}" -xdev -type f -perm -2000 2>/dev/null | sort -u)" || find_rc=$?
fi
# find exits 1 on unreadable directories (expected for an unprivileged user).
if [[ $find_rc -ne 0 ]]; then PARTIAL=1; fi
put privbins search_dirs "${search_dirs[*]}"
put privbins setuid_count "$(count_lines "$suid")"
put privbins setgid_count "$(count_lines "$sgid")"
put privbins search_complete "$([[ $find_rc -eq 0 ]] && echo yes || echo "no (rc=$find_rc: unreadable dirs or timeout)")"
put_list privbins setuid "$suid"
[[ $VERBOSE -eq 1 ]] && put_list privbins setgid "$sgid"
if command -v getcap >/dev/null 2>&1; then
	caps="$(getcap -r "${search_dirs[@]}" 2>/dev/null | sort -u || true)"
	put privbins file_caps_count "$(count_lines "$caps")"
	put_list privbins file_caps "$caps"
else
	put privbins file_caps_count "n/a (getcap not installed: libcap2-bin / libcap / libcap-progs)"
fi

# ---------------------------------------------------------------------------
# 9. Listening sockets
# ---------------------------------------------------------------------------
section sockets "Listening sockets"
if command -v ss >/dev/null 2>&1; then
	lst="$(ss -H -tuln 2>/dev/null | awk '{print $1" "$5}' | sort -u || true)"
	put sockets source "ss -H -tuln"
else
	lst="$(awk 'NR>1 && $4=="0A"{print "tcp "$2}' /proc/net/tcp /proc/net/tcp6 2>/dev/null | sort -u || true)"
	put sockets source "/proc/net/tcp{,6} (hex addresses)"
fi
put sockets count "$(count_lines "$lst")"
put sockets non_loopback_count "$(printf '%s\n' "$lst" | grep -cvE '127\.0\.0\.[0-9]+:|\[::1\]:|^$' || true)"
put_list sockets listening "$lst"
put sockets note "Owning processes need root (ss -p); not collected"

# ---------------------------------------------------------------------------
# 10. USB / Thunderbolt authorization
# ---------------------------------------------------------------------------
section usb "USB and Thunderbolt authorization"
usb_auth=""
for h in /sys/bus/usb/devices/usb*; do
	[[ -e "$h/authorized_default" ]] || continue
	usb_auth+="${h##*/}: authorized_default=$(read_file "$h/authorized_default")"$'\n'
done
usb_auth="${usb_auth%$'\n'}"
put usb root_hubs "$(count_lines "$usb_auth")"
put_list usb authorized_default "$usb_auth"
tb=""
for d in /sys/bus/thunderbolt/devices/domain*; do
	[[ -e "$d/security" ]] || continue
	tb+="${d##*/}: security=$(read_file "$d/security")"$'\n'
done
tb="${tb%$'\n'}"
put usb thunderbolt_domains "${tb:-none}"
put usb iommu_groups "$(find /sys/kernel/iommu_groups -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d ' ')"

# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
if [[ "$FORMAT" == "json" ]]; then
	printf '{\n  "tool": "%s",\n  "version": "%s",\n  "partial": %s,\n  "sections": {\n' \
		"$PROG" "$VERSION" "$([[ $PARTIAL -eq 1 ]] && echo true || echo false)"
	sfirst=1
	for s in "${SEC_ORDER[@]}"; do
		[[ $sfirst -eq 1 ]] || printf ',\n'
		sfirst=0
		printf '    "%s": {\n      "title": "%s"' "$s" "$(json_escape "${SEC_TITLE[$s]}")"
		read -r -a keys <<<"${KV_ORDER[$s]}"
		for k in "${keys[@]}"; do
			if [[ -n "${LISTS[$s|$k]+x}" ]]; then
				printf ',\n      "%s": [' "$(json_escape "$k")"
				ifirst=1
				if [[ -n "${LISTS[$s|$k]}" ]]; then
					while IFS= read -r item; do
						[[ $ifirst -eq 1 ]] || printf ', '
						ifirst=0
						printf '"%s"' "$(json_escape "$item")"
					done <<<"${LISTS[$s|$k]}"
				fi
				printf ']'
			else
				printf ',\n      "%s": "%s"' "$(json_escape "$k")" "$(json_escape "${KV[$s|$k]}")"
			fi
		done
		printf '\n    }'
	done
	printf '\n  }\n}\n'
else
	printf 'Kernel attack-surface inventory (%s %s), user=%s, %s\n' "$PROG" "$VERSION" "$(id -un)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	for s in "${SEC_ORDER[@]}"; do
		printf '\n== %s ==\n' "${SEC_TITLE[$s]}"
		read -r -a keys <<<"${KV_ORDER[$s]}"
		for k in "${keys[@]}"; do
			if [[ -n "${LISTS[$s|$k]+x}" ]]; then
				[[ $QUIET -eq 1 ]] && continue
				printf '  %s:\n' "$k"
				if [[ -n "${LISTS[$s|$k]}" ]]; then
					while IFS= read -r item; do printf '    - %s\n' "$item"; done <<<"${LISTS[$s|$k]}"
				else
					printf '    (none)\n'
				fi
			else
				printf '  %-40s %s\n' "$k" "${KV[$s|$k]}"
			fi
		done
	done
	if [[ $PARTIAL -eq 1 ]]; then
		printf '\nNote: some probes were denied or incomplete (expected without root). Exit code 2.\n'
	fi
fi

if [[ $PARTIAL -eq 1 ]]; then exit 2; fi
exit 0
