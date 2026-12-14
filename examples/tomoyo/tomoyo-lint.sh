#!/usr/bin/env bash
# tomoyo-lint.sh - offline keyword/structure checker for TOMOYO 2.x policy files.
#
# It never touches /sys/kernel/security/tomoyo and needs no privilege.
# It is a *lightweight* lint: it validates directive keywords, permission
# classes, numeric ranges and line structure against tables copied from the
# mainline kernel (security/tomoyo/common.c, file.c, network.c, domain.c,
# Linux 7.3.8). It does NOT parse pathname patterns, conditions or IP
# addresses in full. Use tomoyo-checkpolicy(8) from tomoyo-tools for a
# complete parse of domain and exception policy.
#
# Why this matters: the kernel's policy writer (tomoyo_write_control()) only
# reports -EPERM; any other per-line error is silently ignored, so a typo in
# a policy file is dropped without a message when it is loaded.
#
# Usage:
#   tomoyo-lint.sh [-k KSRC] FILE...
#     The file type is taken from the basename: domain_policy*, exception_policy*,
#     profile*, manager*, stat*.
#   tomoyo-lint.sh -k KSRC --check-tables
#     Compare the embedded keyword tables with a kernel source tree.
#
# Exit status: 0 = no error, 1 = at least one error, 2 = usage error.

set -euo pipefail

readonly PROG="${0##*/}"

# ---- Keyword tables (from Linux 7.3.8 security/tomoyo) ----------------------
# common.c: tomoyo_path_keyword[]          (path ACL, "file <op> <path>")
readonly -a PATH_OPS=(execute read write append unlink getattr rmdir truncate symlink chroot unmount)
# file.c: tomoyo_pp2mac[]                   (two-path ACL)
readonly -a PATH2_OPS=(link rename pivot_root)
# file.c: tomoyo_pn2mac[]                   (path + number ACL)
readonly -a PATHNUM_OPS=(create mkdir mkfifo mksock ioctl chmod chown chgrp)
# file.c: tomoyo_pnnn2mac[]                 (path + mode + major + minor ACL)
readonly -a MKDEV_OPS=(mkblock mkchar)
# common.c: tomoyo_socket_keyword[] / network.c: tomoyo_proto_keyword[]
readonly -a NET_OPS=(bind listen connect send)
readonly -a NET_PROTOS=(stream dgram raw seqpacket)
# common.c: tomoyo_transition_type[]
readonly -a TRANSITION_KW=(no_reset_domain reset_domain no_initialize_domain initialize_domain no_keep_domain keep_domain)
# common.c: tomoyo_group_name[]
readonly -a GROUP_KW=(path_group number_group address_group)
# common.c: tomoyo_mode[]
readonly -a MODES=(disabled learning permissive enforcing)
# common.c: tomoyo_mac_keywords[] (profile CONFIG::<category>::<keyword>)
readonly -a MAC_FILE=(execute open create unlink getattr mkdir rmdir mkfifo mksock truncate symlink mkblock mkchar link rename chmod chown chgrp ioctl chroot mount unmount pivot_root)
readonly -a MAC_NETWORK=(inet_stream_bind inet_stream_listen inet_stream_connect inet_dgram_bind inet_dgram_send inet_raw_bind inet_raw_send unix_stream_bind unix_stream_listen unix_stream_connect unix_dgram_bind unix_dgram_send unix_seqpacket_bind unix_seqpacket_listen unix_seqpacket_connect)
readonly -a MAC_MISC=(env)
readonly -a MAC_CATEGORIES=(file network misc)

errors=0
warnings=0

usage() {
	printf 'Usage: %s [-k KSRC] FILE...\n       %s -k KSRC --check-tables\n' "$PROG" "$PROG" >&2
	exit 2
}

err() {  # file line message
	printf '%s:%s: ERROR: %s\n' "$1" "$2" "$3"
	errors=$((errors + 1))
}

warn() {
	printf '%s:%s: WARNING: %s\n' "$1" "$2" "$3"
	warnings=$((warnings + 1))
}

in_list() {  # word list...
	local w="$1" x
	shift
	for x in "$@"; do
		[[ "$w" == "$x" ]] && return 0
	done
	return 1
}

# All '/'-separated permissions must belong to the same class.
perm_class() {  # perms -> prints class name or "mixed"/"unknown"
	local perms="$1" p cls="" this
	local IFS='/'
	for p in $perms; do
		if in_list "$p" "${PATH_OPS[@]}"; then this=path
		elif in_list "$p" "${PATH2_OPS[@]}"; then this=path2
		elif in_list "$p" "${PATHNUM_OPS[@]}"; then this=pathnum
		elif in_list "$p" "${MKDEV_OPS[@]}"; then this=mkdev
		elif [[ "$p" == mount ]]; then this=mount
		else
			printf 'unknown:%s' "$p"
			return
		fi
		if [[ -n "$cls" && "$cls" != "$this" ]]; then
			printf 'mixed'
			return
		fi
		cls="$this"
	done
	printf '%s' "$cls"
}

is_uint_le() {  # value max
	[[ "$1" =~ ^[0-9]+$ ]] && (( 10#$1 <= $2 ))
}

# Check one ACL body (after optional "acl_group N "): "file ...", "network ...", "misc ...", "task ...".
check_acl() {  # file line text
	local f="$1" n="$2" t="$3"
	local -a w
	read -r -a w <<<"$t"
	case "${w[0]}" in
	file)
		[[ ${#w[@]} -ge 3 ]] || { err "$f" "$n" "file ACL needs an operation and a path"; return; }
		local cls
		cls="$(perm_class "${w[1]}")"
		case "$cls" in
		unknown:*) err "$f" "$n" "unknown file operation '${cls#unknown:}'" ;;
		mixed) err "$f" "$n" "operations '${w[1]}' mix ACL classes (path / path2 / path+number / mkdev / mount); split the line" ;;
		path2) [[ ${#w[@]} -ge 4 ]] || err "$f" "$n" "'${w[1]}' needs two pathnames" ;;
		pathnum) [[ ${#w[@]} -ge 4 ]] || err "$f" "$n" "'${w[1]}' needs a pathname and a number (mode, ioctl cmd, uid or gid)" ;;
		mkdev) [[ ${#w[@]} -ge 6 ]] || err "$f" "$n" "'${w[1]}' needs pathname, mode, major and minor" ;;
		mount) [[ ${#w[@]} -ge 6 ]] || err "$f" "$n" "'mount' needs device, dir, fstype and flags" ;;
		path) : ;;
		esac
		[[ "${w[2]}" == /* || "${w[2]}" == @* || "${w[2]}" == *:* || "${w[2]}" == \\* ]] ||
			warn "$f" "$n" "pathname '${w[2]}' is neither absolute, a @group nor a pseudo path (proc:/, socket:[...])"
		;;
	network)
		[[ ${#w[@]} -ge 5 ]] || { err "$f" "$n" "network ACL is too short"; return; }
		in_list "${w[1]}" inet unix || { err "$f" "$n" "network family must be 'inet' or 'unix', got '${w[1]}'"; return; }
		in_list "${w[2]}" "${NET_PROTOS[@]}" || err "$f" "$n" "unknown socket type '${w[2]}'"
		local p IFS='/'
		for p in ${w[3]}; do
			in_list "$p" "${NET_OPS[@]}" || err "$f" "$n" "unknown network operation '$p'"
		done
		unset IFS
		# Valid (family, type, op) triples follow tomoyo_mac_keywords[]:
		# stream/seqpacket: bind listen connect; dgram/raw: bind send;
		# inet has no seqpacket, unix has no raw.
		if [[ "${w[1]}" == inet ]]; then
			[[ ${#w[@]} -ge 6 ]] || err "$f" "$n" "inet ACL needs an address and a port (protocol number for raw)"
			[[ "${w[2]}" != seqpacket ]] || err "$f" "$n" "inet seqpacket is not mediated by TOMOYO"
		else
			[[ "${w[2]}" != raw ]] || err "$f" "$n" "unix raw does not exist"
		fi
		case "${w[2]}" in
		stream | seqpacket)
			[[ "${w[3]}" != *send* ]] || err "$f" "$n" "'send' is not checked for ${w[2]} sockets" ;;
		dgram | raw)
			[[ "${w[3]}" != *listen* && "${w[3]}" != *connect* ]] ||
				err "$f" "$n" "listen/connect are not checked for ${w[2]} sockets" ;;
		esac
		;;
	misc)
		[[ "${w[1]:-}" == env && ${#w[@]} -ge 3 ]] || err "$f" "$n" "only 'misc env NAME' exists in TOMOYO 2.x"
		;;
	task)
		[[ "${w[1]:-}" == manual_domain_transition && "${w[2]:-}" == \<* ]] ||
			err "$f" "$n" "only 'task manual_domain_transition <domain>' exists in TOMOYO 2.x"
		;;
	capability | ipc | signal)
		err "$f" "$n" "'${w[0]}' ACLs belong to TOMOYO 1.8 / AKARI / CaitSith, not mainline TOMOYO 2.x"
		;;
	*)
		err "$f" "$n" "unknown directive '${w[0]}'"
		;;
	esac
}

check_domain_policy() {
	local f="$1" src="$1" n=0 line in_domain=0
	while IFS= read -r line || [[ -n "$line" ]]; do
		n=$((n + 1))
		[[ -z "${line//[[:space:]]/}" ]] && continue
		[[ "$line" == \#* ]] && { warn "$f" "$n" "comment lines are not part of the kernel grammar (silently dropped on load)"; continue; }
		if [[ "$line" == \<* ]]; then
			[[ "$line" =~ ^\<[^\>]+\>( /[^ ]+)*$ ]] || err "$f" "$n" "malformed domainname '$line'"
			in_domain=1
			continue
		fi
		(( in_domain )) || { err "$f" "$n" "ACL before any domain header"; continue; }
		case "$line" in
		use_profile\ *)
			is_uint_le "${line#use_profile }" 255 || err "$f" "$n" "use_profile must be 0..255" ;;
		use_group\ *)
			is_uint_le "${line#use_group }" 255 || err "$f" "$n" "use_group must be 0..255" ;;
		quota_exceeded | transition_failed) : ;;
		*) check_acl "$f" "$n" "$line" ;;
		esac
	done <"$src"
}

check_exception_policy() {
	local f="$1" src="$1" n=0 line kw rest
	while IFS= read -r line || [[ -n "$line" ]]; do
		n=$((n + 1))
		[[ -z "${line//[[:space:]]/}" ]] && continue
		[[ "$line" == \#* ]] && { warn "$f" "$n" "comment lines are not part of the kernel grammar"; continue; }
		# Optional policy namespace prefix "<ns> ".
		if [[ "$line" == \<* ]]; then
			line="${line#* }"
		fi
		kw="${line%% *}"
		rest="${line#* }"
		if in_list "$kw" "${TRANSITION_KW[@]}"; then
			if [[ "$rest" != *" from "* ]]; then
				if in_list "$kw" keep_domain no_keep_domain; then
					warn "$f" "$n" "write '$kw any from <domain>' (canonical form printed by the kernel)"
				else
					err "$f" "$n" "'$kw' needs 'PROGRAM from DOMAIN|any'"
				fi
			fi
		elif in_list "$kw" "${GROUP_KW[@]}"; then
			local -a g
			read -r -a g <<<"$rest"
			[[ ${#g[@]} -eq 2 ]] || err "$f" "$n" "'$kw' needs exactly a group name and a member"
			[[ "${g[0]:-}" =~ ^[A-Za-z0-9_]+$ ]] || warn "$f" "$n" "unusual group name '${g[0]:-}'"
		elif [[ "$kw" == aggregator ]]; then
			local -a a
			read -r -a a <<<"$rest"
			[[ ${#a[@]} -eq 2 ]] || err "$f" "$n" "aggregator needs ORIGINAL_PATTERN AGGREGATED_NAME"
			[[ "${a[1]:-}" != *\\* ]] || err "$f" "$n" "aggregated name must not contain wildcards"
		elif [[ "$kw" == acl_group ]]; then
			local idx="${rest%% *}"
			is_uint_le "$idx" 255 || err "$f" "$n" "acl_group index must be 0..255"
			check_acl "$f" "$n" "${rest#* }"
		else
			err "$f" "$n" "unknown exception policy keyword '$kw'"
		fi
	done <"$src"
}

check_profile() {
	local f="$1" src="$1" n=0 line key val idx name
	while IFS= read -r line || [[ -n "$line" ]]; do
		n=$((n + 1))
		[[ -z "${line//[[:space:]]/}" ]] && continue
		if [[ "$line" == PROFILE_VERSION=* ]]; then
			[[ "${line#PROFILE_VERSION=}" == 20150505 ]] || warn "$f" "$n" "only PROFILE_VERSION=20150505 is defined in mainline"
			continue
		fi
		[[ "$line" =~ ^(\<[^\>]+\>\ )?([0-9]+)-([A-Za-z:_]+)=(.*)$ ]] || { err "$f" "$n" "expected N-KEY=VALUE"; continue; }
		idx="${BASH_REMATCH[2]}"
		key="${BASH_REMATCH[3]}"
		val="${BASH_REMATCH[4]}"
		is_uint_le "$idx" 255 || err "$f" "$n" "profile number must be 0..255"
		case "$key" in
		COMMENT) : ;;
		PREFERENCE)
			[[ "$val" =~ ^\{.*\}$ ]] || err "$f" "$n" "PREFERENCE value must be { ... }"
			local tok
			for tok in ${val//[\{\}]/}; do
				[[ "$tok" =~ ^(max_audit_log|max_learning_entry)=[0-9]+$ ]] || err "$f" "$n" "unknown preference '$tok'"
			done ;;
		CONFIG | CONFIG::*)
			if [[ "$key" == CONFIG::* ]]; then
				name="${key#CONFIG::}"
				if [[ "$name" == *::* ]]; then
					local cat="${name%%::*}" op="${name#*::}"
					case "$cat" in
					file) in_list "$op" "${MAC_FILE[@]}" || err "$f" "$n" "unknown file control '$op'" ;;
					network) in_list "$op" "${MAC_NETWORK[@]}" || err "$f" "$n" "unknown network control '$op'" ;;
					misc) in_list "$op" "${MAC_MISC[@]}" || err "$f" "$n" "unknown misc control '$op'" ;;
					*) err "$f" "$n" "unknown category '$cat'" ;;
					esac
				else
					in_list "$name" "${MAC_CATEGORIES[@]}" || err "$f" "$n" "unknown category '$name'"
				fi
			fi
			[[ "$val" =~ ^\{.*\}$ ]] || err "$f" "$n" "CONFIG value must be { ... }"
			local tok2 seen_mode=0
			for tok2 in ${val//[\{\}]/}; do
				case "$tok2" in
				mode=*) in_list "${tok2#mode=}" "${MODES[@]}" || err "$f" "$n" "unknown mode '${tok2#mode=}'"; seen_mode=1 ;;
				grant_log=yes | grant_log=no | reject_log=yes | reject_log=no | use_default) : ;;
				*) err "$f" "$n" "unknown CONFIG token '$tok2'" ;;
				esac
			done
			if (( ! seen_mode )) && [[ "$val" != *use_default* ]]; then
				warn "$f" "$n" "no mode= given; the entry keeps its previous mode"
			fi ;;
		*) err "$f" "$n" "unknown profile key '$key'" ;;
		esac
	done <"$src"
}

check_manager() {
	local f="$1" src="$1" n=0 line
	while IFS= read -r line || [[ -n "$line" ]]; do
		n=$((n + 1))
		[[ -z "${line//[[:space:]]/}" ]] && continue
		case "$line" in
		manage_by_non_root) warn "$f" "$n" "manage_by_non_root lets non-root manager programs edit policy" ;;
		/*) [[ "$line" != *" "* ]] || err "$f" "$n" "manager program must be a single absolute path" ;;
		\<*) : ;;
		*) err "$f" "$n" "manager entry must be an absolute program path or a domainname" ;;
		esac
	done <"$src"
}

check_stat() {
	local f="$1" src="$1" n=0 line
	while IFS= read -r line || [[ -n "$line" ]]; do
		n=$((n + 1))
		[[ -z "${line//[[:space:]]/}" || "$line" == \#* ]] && continue
		[[ "$line" =~ ^Memory\ used\ by\ (policy|audit\ log|query\ message):\ +[0-9]+$ ]] ||
			err "$f" "$n" "expected 'Memory used by {policy|audit log|query message}: BYTES'"
	done <"$src"
}

# Compare embedded tables with a kernel tree (sanity check for newer kernels).
check_tables() {
	local ksrc="$1" common="$1/security/tomoyo/common.c"
	[[ -r "$common" ]] || { printf '%s: cannot read %s\n' "$PROG" "$common" >&2; exit 2; }
	local w missing=0
	for w in "${PATH_OPS[@]}" "${PATH2_OPS[@]}" "${PATHNUM_OPS[@]}" "${MKDEV_OPS[@]}" \
		"${NET_OPS[@]}" "${MODES[@]}" "${MAC_NETWORK[@]}" "${MAC_FILE[@]}"; do
		if ! grep -q "= \"$w\"" "$common"; then
			printf 'table word not found in %s: %s\n' "$common" "$w"
			missing=$((missing + 1))
		fi
	done
	for w in "${TRANSITION_KW[@]}" "${GROUP_KW[@]}"; do
		grep -q "\"$w \"" "$common" || { printf 'keyword not found: %s\n' "$w"; missing=$((missing + 1)); }
	done
	if (( missing )); then
		printf '%d keyword(s) differ from %s\n' "$missing" "$ksrc"
		exit 1
	fi
	printf 'All embedded keyword tables match %s\n' "$ksrc"
	exit 0
}

main() {
	local ksrc="" check=0
	while [[ $# -gt 0 ]]; do
		case "$1" in
		-k) [[ $# -ge 2 ]] || usage; ksrc="$2"; shift 2 ;;
		--check-tables) check=1; shift ;;
		-h | --help) usage ;;
		--) shift; break ;;
		-*) usage ;;
		*) break ;;
		esac
	done
	if (( check )); then
		[[ -n "$ksrc" ]] || usage
		check_tables "$ksrc"
	fi
	[[ $# -ge 1 ]] || usage
	local f base
	for f in "$@"; do
		[[ -r "$f" ]] || { printf '%s: cannot read %s\n' "$PROG" "$f" >&2; exit 2; }
		base="${f##*/}"
		case "$base" in
		domain_policy*) check_domain_policy "$f" ;;
		exception_policy*) check_exception_policy "$f" ;;
		profile*) check_profile "$f" ;;
		manager*) check_manager "$f" ;;
		stat*) check_stat "$f" ;;
		*) printf '%s: cannot infer policy type from file name: %s\n' "$PROG" "$f" >&2; exit 2 ;;
		esac
	done
	printf 'Total: %d error(s), %d warning(s)\n' "$errors" "$warnings"
	(( errors == 0 ))
}

main "$@"
