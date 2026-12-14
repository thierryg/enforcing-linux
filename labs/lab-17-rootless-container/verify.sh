#!/usr/bin/env bash
# Lab 17 - checks of the rootless setup. Run as root; container checks run as
# the lab user in a throwaway --rm container (no host state is changed).
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

LUSER="${LKS_LAB17_USER:-lks-rootless}"
IMAGE=localhost/lks-probe:17
as_user() { systemd-run --machine="$LUSER@" --quiet --user --collect --pipe --wait "$@"; }

UID_L="$(id -u "$LUSER" 2>/dev/null || echo none)"
MAP="$(as_user podman unshare cat /proc/self/uid_map 2>/dev/null || true)"
OUT="$(as_user podman run --rm --cap-drop=all --security-opt no-new-privileges \
        --read-only --tmpfs /tmp "$IMAGE" 2>/dev/null || true)"
VER="$(as_user podman version --format '{{.Client.Version}}' 2>/dev/null || echo 0)"

user_ok()      { [[ "$UID_L" != none ]]; }
subuid_ok()    { grep -qE "^$LUSER:[0-9]+:[0-9]+$" /etc/subuid; }
subgid_ok()    { grep -qE "^$LUSER:[0-9]+:[0-9]+$" /etc/subgid; }
linger_ok()    { [[ -e "/var/lib/systemd/linger/$LUSER" ]]; }
map_root()     { awk -v u="$UID_L" 'NR==1 && $1==0 && $2==u && $3==1 {ok=1} END{exit !ok}' <<<"$MAP"; }
map_range()    { awk 'NR==2 && $1==1 && $3>=65536 {ok=1} END{exit !ok}' <<<"$MAP"; }
probe()        { grep -qE "$1" <<<"$OUT"; }
pasta_default() {
    [[ "${VER%%.*}" -lt 5 ]] && return 0      # Podman 4.x: slirp4netns is the default
    grep -Eq 'default_rootless_network_cmd *= *"slirp4netns"' \
        /etc/containers/containers.conf "/home/$LUSER/.config/containers/containers.conf" 2>/dev/null && return 1
    return 0
}

lks_check "user $LUSER exists"                               user_ok
lks_check "/etc/subuid has a range for $LUSER"               subuid_ok
lks_check "/etc/subgid has a range for $LUSER"               subgid_ok
lks_check "linger enabled (user manager runs without login)" linger_ok
lks_check "userns: container root = host uid $UID_L"         map_root
lks_check "userns: 65536 subordinate uids mapped from 1"     map_range
lks_check "hardened run: CapEff is zero"                     probe '^CapEff:[[:space:]]+0000000000000000'
lks_check "hardened run: CapBnd is zero"                     probe '^CapBnd:[[:space:]]+0000000000000000'
lks_check "hardened run: NoNewPrivs 1"                       probe '^NoNewPrivs:[[:space:]]+1'
lks_check "hardened run: seccomp filter mode (2)"            probe '^Seccomp:[[:space:]]+2'
lks_check "hardened run: read-only root filesystem"          probe '^rootfs: +read-only'
lks_check "Podman >= 5 keeps pasta as rootless network"      pasta_default
printf 'podman %s\n' "$VER"
lks_summary
