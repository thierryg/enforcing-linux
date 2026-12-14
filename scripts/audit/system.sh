# shellcheck shell=bash
# scripts/audit/system.sh — system audit module (SPEC §20.2). Sourced by lks-audit.
# Read-only. Unprivileged runs degrade gracefully: unreadable data -> SKIPPED (needs root).

# SUID/SGID binaries commonly shipped by distributions (basename match). Anything else is
# reported for review; this is an allow-list for triage, not a statement that these are safe.
LKS_SUID_EXPECTED=" su sudo sudoedit passwd chsh chfn newgrp gpasswd mount umount fusermount fusermount3
 pkexec ping ping6 traceroute6.iputils crontab at expiry chage unix_chkpwd pam_timestamp_check
 ssh-keysign ssh-agent dbus-daemon-launch-helper polkit-agent-helper-1 Xorg.wrap write wall bsd-write
 mount.nfs mount.cifs ntfs-3g staprun snap-confine utempter chromium-sandbox chrome-sandbox
 dotlockfile mlocate plocate locate lockdev usernetctl newuidmap newgidmap userhelper
 grub2-set-bootflag pppd mail-lock mail-unlock mail-touchlock lppasswd vmware-user-suid-wrapper
 Xorg qemu-bridge-helper ksu sg screen tmux "

lks__scan_roots() {
    local r out=()
    for r in $LKS_SCAN_PATHS; do
        r=$(lks_path "$r")
        [[ -d $r && ! -L $r ]] && out+=("$r")
    done
    printf '%s\n' "${out[@]}"
}

# lks__find <find predicates...> : find on scan roots, same filesystem, ignoring errors.
# Prints matches; sets nothing. Permission errors are counted in $LKS_WORKDIR/find.err.
lks__find() {
    local roots; mapfile -t roots < <(lks__scan_roots)
    (( ${#roots[@]} )) || return 0
    find "${roots[@]}" -xdev \( -path '*/proc' -o -path '*/sys' -o -path '*/dev' -o -path '*/run' \) -prune -o "$@" -print 2>>"$LKS_WORKDIR/find.err" || true
}
lks__find_partial_note() {
    local n=0
    [[ -s $LKS_WORKDIR/find.err ]] && n=$(grep -c 'Permission denied' "$LKS_WORKDIR/find.err" || true)
    : >"$LKS_WORKDIR/find.err"
    (( n > 0 )) && printf ' [partial: %s unreadable paths, run as root for full coverage]' "$n"
    return 0
}
lks__listw() { # max "space separated words": like lks__list, for strings
    local -a a=(); read -r -a a <<<"$2" || true
    lks__list "$1" "${a[@]}"
}
lks__list() { # cap list length in details
    local max=${1:-15}; shift
    local n=$# s
    s=$(printf '%s ' "${@:1:max}")
    (( n > max )) && s+="... (+$((n-max)) more)"
    printf '%s' "$s"
}

# ----------------------------------------------------------------- accounts --
lks__passwd() { lks_path /etc/passwd; }

check_SYS_001() {
    local f; f=$(lks__passwd)
    [[ -r $f ]] || { lks_emit "$1" SKIPPED "/etc/passwd unreadable"; return; }
    local u; u=$(awk -F: '$3 == 0 { printf "%s ", $1 }' "$f")
    u=${u% }
    if [[ $u == root ]]; then lks_emit "$1" PASS "only root has UID 0"
    else lks_emit "$1" FAIL "UID 0 accounts: ${u:-none}"; fi
}

lks__dups() { # file field -> duplicates
    awk -F: -v f="$2" '!/^#/ && NF>2 { c[$f]++ } END { for (k in c) if (c[k] > 1) printf "%s ", k }' "$1"
}
check_SYS_002() {
    local f d; f=$(lks__passwd); [[ -r $f ]] || { lks_emit "$1" SKIPPED "/etc/passwd unreadable"; return; }
    d=$(lks__dups "$f" 3)
    if [[ -z $d ]]; then lks_emit "$1" PASS "no duplicate UIDs"; else lks_emit "$1" FAIL "duplicate UIDs: $d"; fi
}
check_SYS_003() {
    local f d; f=$(lks_path /etc/group); [[ -r $f ]] || { lks_emit "$1" SKIPPED "/etc/group unreadable"; return; }
    d=$(lks__dups "$f" 3)
    if [[ -z $d ]]; then lks_emit "$1" PASS "no duplicate GIDs"; else lks_emit "$1" FAIL "duplicate GIDs: $d"; fi
}
check_SYS_004() {
    local p g du dg; p=$(lks__passwd); g=$(lks_path /etc/group)
    [[ -r $p && -r $g ]] || { lks_emit "$1" SKIPPED "account files unreadable"; return; }
    du=$(lks__dups "$p" 1); dg=$(lks__dups "$g" 1)
    if [[ -z $du$dg ]]; then lks_emit "$1" PASS "no duplicate names"
    else lks_emit "$1" FAIL "duplicate users: ${du:-none}; duplicate groups: ${dg:-none}"; fi
}
check_SYS_005() {
    local f; f=$(lks_path /etc/shadow)
    [[ -e $f ]] || { lks_emit "$1" NA "/etc/shadow absent"; return; }
    [[ -r $f ]] || { lks_skip_root "$1" "/etc/shadow is not readable"; return; }
    local e; e=$(awk -F: '$2 == "" { printf "%s ", $1 }' "$f")
    if [[ -z $e ]]; then lks_emit "$1" PASS "no empty password hashes"; else lks_emit "$1" FAIL "empty hashes: $e"; fi
}
check_SYS_006() {
    local f min=1000 ld; f=$(lks__passwd); [[ -r $f ]] || { lks_emit "$1" SKIPPED "/etc/passwd unreadable"; return; }
    ld=$(lks_path /etc/login.defs)
    [[ -r $ld ]] && min=$(awk '$1=="UID_MIN"{print $2}' "$ld" | head -n1) && min=${min:-1000}
    local bad
    bad=$(awk -F: -v min="$min" '$3 > 0 && $3 < min && $1 != "sync" && $1 != "shutdown" && $1 != "halt" &&
         $7 !~ /(nologin|false|true|sync|shutdown|halt)$/ && $7 != "" { printf "%s(%s) ", $1, $7 }' "$f")
    if [[ -z $bad ]]; then lks_emit "$1" PASS "no system accounts with a login shell (UID_MIN=$min)"
    else lks_emit "$1" FAIL "system accounts with shells: $bad"; fi
}
check_SYS_007() {
    local f; f=$(lks_path /etc/group); [[ -r $f ]] || { lks_emit "$1" SKIPPED "/etc/group unreadable"; return; }
    local out
    out=$(awk -F: '$1 ~ /^(docker|lxd|disk|libvirt|kvm|shadow|incus-admin|incus)$/ && $4 != "" { printf "%s:[%s] ", $1, $4 }' "$f")
    if [[ -z $out ]]; then lks_emit "$1" PASS "no members in root-equivalent groups"
    else lks_emit "$1" WARN "members: $out(docker/lxd/disk/incus are root-equivalent; libvirt/kvm grant VM/device control)"; fi
}
check_SYS_008() {
    local f found=""
    for f in /etc/passwd /etc/group /etc/shadow; do
        local p; p=$(lks_path "$f"); [[ -r $p ]] || continue
        grep -q '^+' "$p" && found+="$f "
    done
    if [[ -z $found ]]; then lks_emit "$1" PASS "no '+' entries"; else lks_emit "$1" FAIL "'+' entries in: $found"; fi
}
check_SYS_009() {
    local issues=() f p m
    for f in /etc/passwd /etc/group; do
        p=$(lks_path "$f"); [[ -e $p ]] || continue
        m=$(stat -c '%a' "$p")
        (( 8#$m & 8#022 )) && issues+=("$f mode $m (group/other writable)")
    done
    for f in /etc/shadow /etc/gshadow; do
        p=$(lks_path "$f"); [[ -e $p ]] || continue
        m=$(stat -c '%a' "$p")
        (( 8#$m & 8#007 )) && issues+=("$f mode $m (other has access)")
        (( 8#$m & 8#020 )) && issues+=("$f mode $m (group writable)")
    done
    if (( ${#issues[@]} )); then lks_emit "$1" FAIL "$(printf '%s; ' "${issues[@]}")"
    else lks_emit "$1" PASS "permissions of passwd/group/shadow/gshadow are restrictive"; fi
}

# ------------------------------------------------------------- filesystem ----
check_SYS_010() {
    local files=() f unexpected=() note
    mapfile -t files < <(lks__find -type f \( -perm -4000 -o -perm -2000 \))
    note=$(lks__find_partial_note)
    for f in "${files[@]}"; do
        [[ $LKS_SUID_EXPECTED == *" ${f##*/} "* ]] || unexpected+=("${f#"$LKS_ROOT"}")
    done
    if (( ${#unexpected[@]} == 0 )); then lks_emit "$1" PASS "${#files[@]} SUID/SGID files, all in the expected set$note"
    else lks_emit "$1" WARN "${#files[@]} SUID/SGID files; review ${#unexpected[@]}: $(lks__list 15 "${unexpected[@]}")$note"; fi
}
check_SYS_011() {
    lks_have getcap || { lks_emit "$1" SKIPPED "getcap not installed (libcap2-bin / libcap)"; return; }
    local roots out n
    mapfile -t roots < <(lks__scan_roots)
    out=$(getcap -r "${roots[@]}" 2>/dev/null | sed "s#^$LKS_ROOT##" || true)
    n=$(grep -c . <<<"$out" || true)
    if (( n == 0 )); then lks_emit "$1" PASS "no file capabilities found"
    else
        local items; mapfile -t items <<<"$out"
        lks_emit "$1" INFO "$n file(s) with capabilities: $(lks__list 10 "${items[@]}")"
    fi
}
check_SYS_012() {
    local files note
    mapfile -t files < <(lks__find -type f -perm -0002)
    note=$(lks__find_partial_note)
    if (( ${#files[@]} == 0 )); then lks_emit "$1" PASS "no world-writable files under: $LKS_SCAN_PATHS$note"
    else lks_emit "$1" FAIL "${#files[@]} world-writable files: $(lks__list 10 "${files[@]#"$LKS_ROOT"}")$note"; fi
}
check_SYS_013() {
    local dirs note
    mapfile -t dirs < <(lks__find -type d -perm -0002 ! -perm -1000)
    note=$(lks__find_partial_note)
    if (( ${#dirs[@]} == 0 )); then lks_emit "$1" PASS "all world-writable directories are sticky$note"
    else lks_emit "$1" FAIL "${#dirs[@]} world-writable dirs without sticky bit: $(lks__list 10 "${dirs[@]#"$LKS_ROOT"}")$note"; fi
}
check_SYS_014() {
    local files note
    mapfile -t files < <(lks__find \( -nouser -o -nogroup \))
    note=$(lks__find_partial_note)
    if (( ${#files[@]} == 0 )); then lks_emit "$1" PASS "no unowned files$note"
    else lks_emit "$1" FAIL "${#files[@]} unowned: $(lks__list 10 "${files[@]#"$LKS_ROOT"}")$note"; fi
}

# ---------------------------------------------------------------- services ---
check_SYS_020() {
    lks_have ss || { lks_emit "$1" SKIPPED "ss (iproute2) not installed"; return; }
    local out wild n
    out=$(ss -Htuln 2>/dev/null || true)
    n=$(grep -c . <<<"$out" || true)
    wild=$(awk '{ print $1"/"$5 }' <<<"$out" | grep -E '/(0\.0\.0\.0|\*|\[::\]|::):' | sort -u | tr '\n' ' ' || true)
    local extra=""; lks_is_root || extra=" (process names need root)"
    lks_emit "$1" INFO "$n listening sockets; non-loopback wildcard: ${wild:-none}$extra"
}
lks__unit_active() { lks_have systemctl && systemctl is-active --quiet "$1" 2>/dev/null; }
check_SYS_021() {
    local s active=()
    if lks_have systemctl && [[ -d /run/systemd/system ]]; then
        for s in nftables firewalld ufw iptables ip6tables netfilter-persistent shorewall; do
            lks__unit_active "$s" && active+=("$s")
        done
        if [[ " ${active[*]} " == *" ufw "* ]] && [[ -r /etc/ufw/ufw.conf ]] && ! grep -q '^ENABLED=yes' /etc/ufw/ufw.conf; then
            active=("${active[@]/ufw/}"); fi
    elif [[ -d /etc/init.d ]]; then
        for s in nftables iptables firewalld awall; do [[ -e /etc/runlevels/default/$s ]] && active+=("$s(openrc)"); done
    fi
    local joined="${active[*]}"; joined=${joined// /}
    if [[ -n $joined ]]; then lks_emit "$1" PASS "active firewall service(s): ${active[*]} (rules verified by NET-004 as root)"
    else lks_emit "$1" FAIL "no nftables/firewalld/ufw/iptables service active (Docker-managed rules alone are not a host policy)"; fi
}
check_SYS_022() {
    if lks__unit_active auditd; then lks_emit "$1" PASS "auditd active (rule set needs root: auditctl -l)"
    elif [[ -d $(lks_path /etc/audit) ]]; then lks_emit "$1" FAIL "audit installed but auditd not active"
    else lks_emit "$1" FAIL "auditd not installed"; fi
}

# --------------------------------------------------------------------- SSH ---
# Effective sshd value for KEY: first occurrence wins (sshd semantics); includes are
# expanded in order. Match blocks are ignored (global value only). Prints value or default.
lks__sshd_files() {
    local main; main=$(lks_path /etc/ssh/sshd_config)
    [[ -r $main ]] || return 1
    local line inc f
    while IFS= read -r line || [[ -n $line ]]; do
        if [[ ${line,,} =~ ^[[:space:]]*include[[:space:]]+(.*)$ ]]; then
            for inc in ${BASH_REMATCH[1]}; do
                [[ $inc == /* ]] || inc=/etc/ssh/$inc
                for f in $(lks_path "$inc"); do [[ -r $f ]] && printf '%s\n' "$f"; done
            done
        fi
    done <"$main"
    printf '%s\n' "$main"
}
lks_sshd_get() {
    local key=${1,,} def=$2 files f
    mapfile -t files < <(lks__sshd_files) || true
    for f in "${files[@]}"; do
        local v
        v=$(awk -v k="$key" 'tolower($1)=="match"{exit} tolower($1)==k { print $2; exit }' "$f" 2>/dev/null)
        [[ -n $v ]] && { printf '%s' "${v,,}"; return 0; }
    done
    printf '%s' "$def"
}
lks__sshd_present() { [[ -r $(lks_path /etc/ssh/sshd_config) ]]; }
lks__ssh_check() { # id key default pass-regex
    local id=$1 key=$2 def=$3 re=$4 v
    if ! lks__sshd_present; then
        if [[ -e $(lks_path /etc/ssh/sshd_config) ]]; then lks_skip_root "$id" "sshd_config unreadable"
        else lks_emit "$id" NA "OpenSSH server not installed"; fi
        return
    fi
    v=$(lks_sshd_get "$key" "$def")
    if [[ $v =~ ^($re)$ ]]; then lks_emit "$id" PASS "$key $v (global; Match blocks not evaluated)"
    else lks_emit "$id" FAIL "$key $v"; fi
}
# Defaults: OpenSSH >= 7.0 PermitRootLogin prohibit-password; PasswordAuthentication yes.
check_SYS_030() { lks__ssh_check "$1" PermitRootLogin prohibit-password 'no|prohibit-password|without-password|forced-commands-only'; }
check_SYS_031() { lks__ssh_check "$1" PasswordAuthentication yes 'no'; }
check_SYS_032() { lks__ssh_check "$1" PermitEmptyPasswords no 'no'; }
check_SYS_033() { lks__ssh_check "$1" X11Forwarding no 'no'; }
check_SYS_034() {
    if ! lks__sshd_present; then lks_emit "$1" NA "OpenSSH server not installed or unreadable"; return; fi
    local v; v=$(lks_sshd_get MaxAuthTries 6)
    if [[ $v =~ ^[0-9]+$ ]] && (( v <= 4 )); then lks_emit "$1" PASS "MaxAuthTries $v"
    else lks_emit "$1" FAIL "MaxAuthTries $v (default 6)"; fi
}
check_SYS_035() {
    local d issues=() f m unread=0
    d=$(lks_path /etc/ssh)
    [[ -e $d/sshd_config ]] || { lks_emit "$1" NA "OpenSSH server not installed"; return; }
    m=$(stat -c '%a' "$d/sshd_config"); (( 8#$m & 8#022 )) && issues+=("sshd_config mode $m")
    for f in "$d"/ssh_host_*_key; do
        [[ -e $f ]] || continue
        m=$(stat -c '%a' "$f")
        (( 8#$m & 8#007 )) && issues+=("${f##*/} mode $m")
        [[ -r $f ]] && ! lks_is_root && issues+=("${f##*/} readable by uid $(id -u)")
        [[ -r $f ]] || unread=$((unread+1))
    done
    if (( ${#issues[@]} )); then lks_emit "$1" FAIL "$(printf '%s; ' "${issues[@]}")"
    else lks_emit "$1" PASS "sshd_config not group/world-writable; private host keys not world-accessible"; fi
}

# --------------------------------------------------------------------- PAM ---
lks__pam_files() { local d; d=$(lks_path /etc/pam.d); [[ -d $d ]] && grep -l . "$d"/* 2>/dev/null; }
check_SYS_040() {
    local files hits
    mapfile -t files < <(lks__pam_files) || true
    (( ${#files[@]} )) || { lks_emit "$1" NA "no /etc/pam.d"; return; }
    hits=$(grep -lE '^[^#]*pam_unix\.so.*\bnullok' "${files[@]}" 2>/dev/null | sed "s#^$LKS_ROOT##" | tr '\n' ' ' || true)
    if [[ -z $hits ]]; then lks_emit "$1" PASS "no nullok on pam_unix"; else lks_emit "$1" FAIL "nullok in: $hits"; fi
}
check_SYS_041() {
    local files
    mapfile -t files < <(lks__pam_files) || true
    (( ${#files[@]} )) || { lks_emit "$1" NA "no /etc/pam.d"; return; }
    if grep -qE '^[^#]*pam_(faillock|tally2)\.so' "${files[@]}" 2>/dev/null; then lks_emit "$1" PASS "pam_faillock/pam_tally2 configured"
    else lks_emit "$1" FAIL "no pam_faillock or pam_tally2 in /etc/pam.d"; fi
}
check_SYS_042() {
    local files
    mapfile -t files < <(lks__pam_files) || true
    (( ${#files[@]} )) || { lks_emit "$1" NA "no /etc/pam.d"; return; }
    if grep -qE '^[^#]*pam_(pwquality|passwdqc|cracklib)\.so' "${files[@]}" 2>/dev/null; then lks_emit "$1" PASS "password quality module configured"
    else lks_emit "$1" FAIL "no pam_pwquality/pam_passwdqc/pam_cracklib"; fi
}

# -------------------------------------------------------------------- sudo ---
lks__sudoers_text() {
    local f d; f=$(lks_path /etc/sudoers); d=$(lks_path /etc/sudoers.d)
    [[ -r $f ]] || return 2
    cat "$f"
    if [[ -d $d ]]; then
        [[ -r $d && -x $d ]] || return 3
        local x; for x in "$d"/*; do [[ -f $x && -r $x ]] && cat "$x"; done
    fi
    return 0
}
check_SYS_050() {
    [[ -e $(lks_path /etc/sudoers) ]] || { lks_emit "$1" NA "sudo not installed"; return; }
    local t rc=0; t=$(lks__sudoers_text) || rc=$?
    (( rc == 2 )) && { lks_skip_root "$1" "/etc/sudoers is mode 0440"; return; }
    local hits; hits=$(grep -E '^[^#]*(NOPASSWD|!authenticate)' <<<"$t" | tr -s ' \t' ' ' | tr '\n' ';' || true)
    local note=""; (( rc == 3 )) && note=" (sudoers.d unreadable: partial)"
    if [[ -z $hits ]]; then lks_emit "$1" PASS "no NOPASSWD/!authenticate$note"; else lks_emit "$1" FAIL "rules: $hits$note"; fi
}
check_SYS_051() {
    [[ -e $(lks_path /etc/sudoers) ]] || { lks_emit "$1" NA "sudo not installed"; return; }
    local t rc=0 miss=(); t=$(lks__sudoers_text) || rc=$?
    (( rc == 2 )) && { lks_skip_root "$1" "/etc/sudoers is mode 0440"; return; }
    grep -qE '^[^#]*Defaults.*\buse_pty' <<<"$t" || miss+=(use_pty)
    grep -qE '^[^#]*Defaults.*\b(logfile|log_output|log_server)' <<<"$t" || miss+=(logfile/log_output)
    if (( ${#miss[@]} == 0 )); then lks_emit "$1" PASS "use_pty and logging set"; else lks_emit "$1" FAIL "missing Defaults: ${miss[*]}"; fi
}

# ----------------------------------------------------------------- systemd ---
check_SYS_060() {
    lks_have systemd-analyze && [[ -d /run/systemd/system ]] || { lks_emit "$1" NA "systemd not running"; return; }
    local out unsafe total exposed
    out=$(timeout 120 systemd-analyze security --no-pager 2>/dev/null || true)
    [[ -n $out ]] || { lks_emit "$1" SKIPPED "systemd-analyze security produced no output"; return; }
    total=$(grep -cE '\.service' <<<"$out" || true)
    unsafe=$(awk '/\.service/ && $(NF-1)=="UNSAFE" {print $1}' <<<"$out" | tr '\n' ' ')
    exposed=$(awk '/\.service/ && $(NF-1)=="EXPOSED" {c++} END{print c+0}' <<<"$out")
    local nu; nu=$(wc -w <<<"$unsafe")
    if (( nu == 0 )); then lks_emit "$1" PASS "$total services, none UNSAFE ($exposed EXPOSED)"
    elif (( nu * 2 > total )); then lks_emit "$1" FAIL "$nu/$total services UNSAFE: $(lks__listw 12 "$unsafe")"
    else lks_emit "$1" WARN "$nu/$total services UNSAFE: $(lks__listw 12 "$unsafe")"; fi
}

# ------------------------------------------------------------------ mounts ---
# lks__mntopts MOUNTPOINT -> "fstype opts" for the mount at exactly that path (last wins).
lks__mntopts() {
    local mp=$1 mi; mi=$(lks_path /proc/self/mountinfo)
    [[ -r $mi ]] || return 2
    awk -v mp="$mp" '$5 == mp { split($0, a, " - "); split(a[2], b, " "); line = b[1] " " $6 "," b[3] } END { if (line != "") print line; else exit 1 }' "$mi"
}
lks__mount_check() { # id mountpoint required-opts(space) severity-if-missing-mount(FAIL|WARN|NA)
    local id=$1 mp=$2 req=$3 nomount=$4 r opts missing=()
    if ! opts=$(lks__mntopts "$mp"); then
        if [[ $nomount == NA ]]; then lks_emit "$id" NA "$mp is not a separate mount"
        else lks_emit "$id" "$nomount" "$mp is not a separate mount (options cannot be enforced)"; fi
        return
    fi
    for r in $req; do [[ ",${opts#* }," == *",$r,"* ]] || missing+=("$r"); done
    if (( ${#missing[@]} == 0 )); then lks_emit "$id" PASS "$mp ${opts%% *} has $req"
    else lks_emit "$id" FAIL "$mp (${opts%% *}) missing: ${missing[*]}"; fi
}
check_SYS_070() { lks__mount_check "$1" /tmp "nodev nosuid noexec" FAIL; }
check_SYS_071() { lks__mount_check "$1" /dev/shm "nodev nosuid noexec" FAIL; }
check_SYS_072() { lks__mount_check "$1" /var/tmp "nodev nosuid noexec" WARN; }
check_SYS_073() { lks__mount_check "$1" /home "nodev nosuid" WARN; }
check_SYS_074() {
    local opts; opts=$(lks__mntopts /proc) || { lks_emit "$1" SKIPPED "mountinfo unreadable"; return; }
    if [[ $opts =~ hidepid=(2|invisible|ptraceable) ]]; then lks_emit "$1" PASS "/proc mounted with hidepid"
    else lks_emit "$1" FAIL "/proc without hidepid (${opts#* })"; fi
}

# -------------------------------------------------------------------- cron ---
check_SYS_080() {
    local issues=() f m o unread=0
    for f in /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/anacrontab; do
        local p; p=$(lks_path "$f"); [[ -e $p ]] || continue
        m=$(stat -L -c '%a' "$p"); o=$(stat -L -c '%U' "$p")
        [[ $o == root ]] || issues+=("$f owner $o")
        (( 8#$m & 8#022 )) && issues+=("$f mode $m writable by group/other")
        if [[ -d $p ]]; then
            [[ -r $p && -x $p ]] || { unread=$((unread+1)); continue; }
            local x
            for x in "$p"/*; do
                [[ -e $x ]] || continue
                m=$(stat -L -c '%a' "$x" 2>/dev/null || echo 0); o=$(stat -L -c '%U' "$x" 2>/dev/null || echo '?')
                [[ $o == root ]] || issues+=("${x#"$LKS_ROOT"} owner $o")
                (( 8#$m & 8#022 )) && issues+=("${x#"$LKS_ROOT"} mode $m")
            done
        fi
    done
    local note=""; (( unread )) && note=" [partial: $unread directories unreadable, needs root]"
    if (( ${#issues[@]} )); then lks_emit "$1" FAIL "$(lks__list 10 "${issues[@]}")$note"
    else lks_emit "$1" PASS "cron files owned by root and not group/world-writable$note"; fi
}
check_SYS_081() {
    local miss=()
    if [[ -e $(lks_path /etc/crontab) || -d $(lks_path /etc/cron.d) ]]; then
        [[ -e $(lks_path /etc/cron.allow) ]] || miss+=(cron.allow); fi
    if lks_have at || [[ -e $(lks_path /etc/at.deny) ]]; then
        [[ -e $(lks_path /etc/at.allow) ]] || miss+=(at.allow); fi
    if (( ${#miss[@]} == 0 )); then lks_emit "$1" PASS "allow lists present (or cron/at absent)"
    else lks_emit "$1" FAIL "missing: ${miss[*]}"; fi
}
check_SYS_082() {
    local timers="" jobs=0 n=0
    if lks_have systemctl && [[ -d /run/systemd/system ]]; then
        timers=$(systemctl list-timers --all --no-legend --no-pager 2>/dev/null | awk '{for(i=1;i<=NF;i++) if ($i ~ /\.timer$/) {print $i; break}}' | tr '\n' ' ' || true)
        n=$(wc -w <<<"$timers")
    fi
    local p; p=$(lks_path /etc/crontab)
    [[ -r $p ]] && jobs=$(grep -cE '^[[:space:]]*[0-9*@]' "$p" || true)
    local d; d=$(lks_path /etc/cron.d)
    [[ -d $d && -r $d ]] && jobs=$(( jobs + $(cat "$d"/* 2>/dev/null | grep -cE '^[[:space:]]*[0-9*@]' || true) ))
    local spool="readable"; [[ -r $(lks_path /var/spool/cron) ]] || spool="needs root"
    lks_emit "$1" INFO "$n systemd timers: $(lks__listw 12 "$timers"); $jobs system crontab entries; user crontabs: $spool"
}

# ---------------------------------------------------------------- packages ---
check_SYS_090() {
    local issues=()
    case ${LKS_PKG_MANAGER:-unknown} in
        apt)
            local f
            for f in "$(lks_path /etc/apt/sources.list)" "$(lks_path /etc/apt/sources.list.d)"/*.list "$(lks_path /etc/apt/sources.list.d)"/*.sources; do
                [[ -r $f ]] || continue
                grep -qiE '^[^#]*(trusted=yes|Trusted:[[:space:]]*yes|allow-insecure=yes)' "$f" && issues+=("${f#"$LKS_ROOT"}")
            done
            grep -rqiE '^[^#/]*AllowUnauthenticated[[:space:]]+"?(true|1)' "$(lks_path /etc/apt/apt.conf.d)" 2>/dev/null && issues+=("apt.conf.d AllowUnauthenticated") ;;
        dnf|yum)
            local f; for f in "$(lks_path /etc/dnf/dnf.conf)" "$(lks_path /etc/yum.conf)" "$(lks_path /etc/yum.repos.d)"/*.repo; do
                [[ -r $f ]] || continue
                grep -qE '^[[:space:]]*gpgcheck[[:space:]]*=[[:space:]]*(0|false|no)' "$f" && issues+=("${f#"$LKS_ROOT"}")
            done ;;
        zypper)
            local f; for f in "$(lks_path /etc/zypp/repos.d)"/*.repo; do
                [[ -r $f ]] || continue
                grep -qE '^[[:space:]]*gpgcheck[[:space:]]*=[[:space:]]*0' "$f" && issues+=("${f#"$LKS_ROOT"}")
            done
            grep -qE '^[[:space:]]*gpgcheck[[:space:]]*=[[:space:]]*(off|false|0)' "$(lks_path /etc/zypp/zypp.conf)" 2>/dev/null && issues+=(zypp.conf) ;;
        pacman)
            grep -qE '^[[:space:]]*SigLevel[[:space:]]*=.*Never' "$(lks_path /etc/pacman.conf)" 2>/dev/null && issues+=("pacman.conf SigLevel Never") ;;
        apk)
            local f; f=$(lks_path /etc/apk/repositories)
            [[ -r $f ]] && grep -qE '^[[:space:]]*http://' "$f" && issues+=("plain-http repositories (signatures still verified)") ;;
        *) lks_emit "$1" NA "package manager ${LKS_PKG_MANAGER:-unknown} not covered"; return ;;
    esac
    if (( ${#issues[@]} )); then lks_emit "$1" FAIL "signature checking weakened in: ${issues[*]}"
    else lks_emit "$1" PASS "${LKS_PKG_MANAGER} signature verification not disabled"; fi
}
check_SYS_091() {
    if [[ $LKS_DEEP -ne 1 ]]; then lks_emit "$1" SKIPPED "slow check; enable with --deep"; return; fi
    local out rc=0 n
    case ${LKS_PKG_MANAGER:-unknown} in
        apt)  out=$(timeout 1800 dpkg --verify 2>/dev/null) || rc=$? ;;
        dnf|yum|zypper) out=$(timeout 1800 rpm -Va 2>/dev/null) || rc=$? ;;
        apk)  out=$(timeout 1800 apk audit --system 2>/dev/null) || rc=$? ;;
        pacman) out=$(timeout 1800 pacman -Qkk 2>&1 | grep -v ' 0 altered files') || rc=$? ;;
        *) lks_emit "$1" NA "no verifier for ${LKS_PKG_MANAGER:-unknown}"; return ;;
    esac
    (( rc == 124 )) && { lks_emit "$1" ERROR "verification timed out"; return; }
    # Ignore configuration files (dpkg/rpm mark them with ' c ').
    out=$(grep -vE '^\S+\s+c\s' <<<"$out" | grep -E '5|missing' || true)
    n=$(grep -c . <<<"$out" || true)
    local partial=""; lks_is_root || partial=" [partial: unreadable files are skipped unprivileged]"
    if (( n == 0 )); then lks_emit "$1" PASS "no modified non-config package files$partial"
    else lks_emit "$1" FAIL "$n modified files: $(lks__listw 10 "$(awk '{print $NF}' <<<"$out" | tr '\n' ' ')")$partial"; fi
}
check_SYS_092() {
    local n="" detail=""
    case ${LKS_PKG_MANAGER:-unknown} in
        apt)
            lks_have apt-get || { lks_emit "$1" SKIPPED "apt-get missing"; return; }
            local sim; sim=$(LC_ALL=C apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null || true)
            n=$(grep -E '^Inst ' <<<"$sim" | grep -ciE 'security' || true)
            local all; all=$(grep -c '^Inst ' <<<"$sim" || true)
            local age=""; local st; st=$(stat -c %Y "$(lks_path /var/lib/apt/lists)" 2>/dev/null || echo 0)
            age=$(( ( $(date +%s) - st ) / 86400 ))
            detail="$n security / $all total pending (package lists ${age} days old; apt update needs root)" ;;
        dnf|yum)
            local out; out=$(timeout 300 "$LKS_PKG_MANAGER" -q -C updateinfo list --security 2>/dev/null || true)
            n=$(grep -cE '^(FEDORA|RHSA|ALSA|RLSA|ELSA|ALAS|[A-Z]+-[0-9]{4})' <<<"$out" || true)
            detail="$n security advisories pending (from cache)" ;;
        zypper)
            local out; out=$(timeout 300 zypper --non-interactive --no-refresh lp -g security 2>/dev/null || true)
            n=$(grep -c '| security' <<<"$out" || true); detail="$n security patches pending" ;;
        apk)
            local out; out=$(apk version -l '<' 2>/dev/null | tail -n +2 || true)
            n=$(grep -c . <<<"$out" || true); detail="$n packages upgradable (apk has no security flag)" ;;
        pacman)
            if lks_have arch-audit; then n=$(arch-audit -u 2>/dev/null | grep -c . || true); detail="$n vulnerable packages with fixes (arch-audit)"
            else lks_emit "$1" SKIPPED "install arch-audit for security-update status"; return; fi ;;
        *) lks_emit "$1" NA "package manager ${LKS_PKG_MANAGER:-unknown} not covered"; return ;;
    esac
    if [[ $n =~ ^[0-9]+$ ]] && (( n == 0 )); then lks_emit "$1" PASS "$detail"
    else lks_emit "$1" FAIL "$detail"; fi
}
check_SYS_093() {
    local ok=""
    case ${LKS_PKG_MANAGER:-unknown} in
        apt)
            if grep -rqsE 'APT::Periodic::Unattended-Upgrade[[:space:]]+"1"' "$(lks_path /etc/apt/apt.conf.d)"; then ok="unattended-upgrades enabled"; fi ;;
        dnf|yum)
            local t; for t in dnf-automatic.timer dnf-automatic-install.timer dnf5-automatic.timer yum-cron; do
                lks_have systemctl && systemctl is-enabled --quiet "$t" 2>/dev/null && ok="$t enabled"; done ;;
        zypper)
            lks_have systemctl && systemctl is-enabled --quiet transactional-update.timer 2>/dev/null && ok="transactional-update.timer" ;;
        *) lks_emit "$1" NA "no standard automatic-update mechanism checked for ${LKS_PKG_MANAGER:-unknown}"; return ;;
    esac
    if [[ -n $ok ]]; then lks_emit "$1" PASS "$ok"; else lks_emit "$1" FAIL "no automatic security updates configured"; fi
}
check_SYS_094() {
    local f; f=$(lks_path /var/run/reboot-required)
    if [[ -e $f ]]; then
        local pk; pk=$(tr '\n' ' ' <"$(lks_path /var/run/reboot-required.pkgs)" 2>/dev/null || true)
        lks_emit "$1" FAIL "reboot required${pk:+ by: $pk}"; return
    fi
    if lks_have needs-restarting && [[ -z $LKS_ROOT ]]; then
        if needs-restarting -r >/dev/null 2>&1; then lks_emit "$1" PASS "needs-restarting -r: no reboot needed"
        else lks_emit "$1" FAIL "needs-restarting -r reports a reboot is needed"; fi
        return
    fi
    if [[ ${LKS_DISTRO_FAMILY:-} == debian ]]; then lks_emit "$1" PASS "no /var/run/reboot-required flag"
    else lks_emit "$1" SKIPPED "no reboot indicator for this distribution (see KRN-003)"; fi
}
check_SYS_095() {
    local hard="" st=""
    hard=$(cat "$(lks_path /etc/security/limits.conf)" "$(lks_path /etc/security/limits.d)"/*.conf 2>/dev/null |
           awk '$1=="*" && $2=="hard" && $3=="core" {v=$4} END{print v}' || true)
    st=$(cat "$(lks_path /etc/systemd/coredump.conf)" "$(lks_path /etc/systemd/coredump.conf.d)"/*.conf 2>/dev/null |
           awk -F= '/^[[:space:]]*Storage/ {v=$2} END{print v}' || true)
    local sd; sd=$(lks_sysctl_get fs.suid_dumpable 2>/dev/null || echo '?')
    if [[ $hard == 0 && ( -z $st || $st == none ) ]]; then lks_emit "$1" PASS "hard core 0; coredump Storage=${st:-default}; suid_dumpable=$sd"
    elif [[ $st == none ]]; then lks_emit "$1" PASS "systemd-coredump Storage=none; suid_dumpable=$sd"
    else lks_emit "$1" FAIL "limits hard core=${hard:-unset}; coredump Storage=${st:-default}; suid_dumpable=$sd"; fi
}
check_SYS_096() {
    local f u; f=$(lks_path /etc/login.defs)
    [[ -r $f ]] || { lks_emit "$1" NA "/etc/login.defs absent"; return; }
    u=$(awk '$1=="UMASK"{print $2}' "$f" | tail -n1)
    # Pass when "other" is fully masked (7) and group write is masked (027, 077, 0027...).
    local g=${u: -2:1} o=${u: -1}
    if [[ $u =~ ^[0-7]{3,4}$ && $o == 7 ]] && (( 8#$g & 2 )); then lks_emit "$1" PASS "UMASK $u"
    else lks_emit "$1" FAIL "UMASK ${u:-unset} (expected 027 or 077)"; fi
}
