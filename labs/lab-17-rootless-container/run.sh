#!/usr/bin/env bash
# Lab 17 - rootless Podman: a dedicated user with subordinate IDs, its user
# namespace, its network stack, and a hardened container (no capabilities,
# no_new_privs, read-only rootfs, default seccomp, SELinux/AppArmor).
# [LAB ONLY] Creates the user lks-rootless and enables lingering for it.
#
# Usage: sudo ./run.sh [--dry-run] [--i-am-in-a-lab-vm] <step>
#   prepare   install packages, create lks-rootless, check /etc/subuid and
#             /etc/subgid, enable linger, copy src/ to the user's home
#   inspect   as lks-rootless: uid_map, podman info, network mode, LSM state
#   build     as lks-rootless: podman build src/Containerfile
#   harden    as lks-rootless: run the probe with default settings, then hardened
#   all       prepare, inspect, build, harden
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

SRC="$(dirname "$(readlink -f "$0")")/src"
LUSER="${LKS_LAB17_USER:-lks-rootless}"
SUBID_START="${LKS_LAB17_SUBID_START:-524288}"   # used only if useradd allocated none
SUBID_COUNT=65536
IMAGE=localhost/lks-probe:17
STEP="${1:-}"

usage() { sed -n '7,14p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ -n "$STEP" ]] || usage

lks_require_lab_vm      # before ANY state change
lks_need_root
lks_detect_distro

# Run a command as the lab user inside a real systemd login session, so that
# XDG_RUNTIME_DIR, the user D-Bus and cgroup v2 delegation exist. "sudo -u" or
# "su -c" lack them (Podman troubleshooting guide, "rootless+cgroupv2").
as_user() {
    lks_run systemd-run --machine="$LUSER@" --quiet --user --collect --pipe --wait "$@"
}
user_home() { getent passwd "$LUSER" | cut -d: -f6; }

step_prepare() {
    case "$LKS_DISTRO_FAMILY" in
        debian) lks_pkg_install podman passt slirp4netns uidmap systemd-container ;;
        rhel)   lks_pkg_install podman passt shadow-utils systemd-container ;;
        suse)   lks_pkg_install podman passt shadow systemd-container ;;
        arch)   lks_pkg_install podman passt ;;
        *)      lks_warn "install podman and passt with your package manager" ;;
    esac
    if [[ "$LKS_DRY_RUN" == 1 ]] || ! getent passwd "$LUSER" >/dev/null; then
        lks_run useradd -m -s /bin/bash -c "Lab 17 rootless containers" "$LUSER"
    fi
    # Recent shadow-utils useradd allocates 65536 subordinate IDs per new user
    # (SUB_UID_MIN/MAX/COUNT in /etc/login.defs). Add a range only if missing.
    local f
    for f in subuid subgid; do
        if [[ "$LKS_DRY_RUN" == 1 ]] || ! grep -q "^$LUSER:" "/etc/$f"; then
            local opt=--add-subuids; [[ "$f" == subgid ]] && opt=--add-subgids
            lks_run usermod "$opt" "$SUBID_START-$((SUBID_START + SUBID_COUNT - 1))" "$LUSER"
        fi
    done
    [[ "$LKS_DRY_RUN" == 1 ]] || grep -H "^$LUSER:" /etc/subuid /etc/subgid
    # Lingering starts user@UID.service now and at boot: /run/user/UID and the
    # user manager exist without an interactive login.
    lks_run loginctl enable-linger "$LUSER"
    local home; home="$(user_home || echo "/home/$LUSER")"
    lks_run install -d -m 0750 -o "$LUSER" -g "$LUSER" "$home/lab17" "$home/lab17/data"
    lks_run install -m 0644 -o "$LUSER" -g "$LUSER" "$SRC/Containerfile" "$home/lab17/Containerfile"
    lks_run install -m 0755 -o "$LUSER" -g "$LUSER" "$SRC/probe.sh" "$home/lab17/probe.sh"
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        local uid _; uid="$(id -u "$LUSER")"
        for _ in $(seq 1 20); do [[ -d "/run/user/$uid" ]] && break; sleep 0.5; done
        [[ -d "/run/user/$uid" ]] || lks_die "/run/user/$uid missing: is systemd-logind running?"
    fi
}

step_inspect() {
    lks_log "identity and subordinate ranges"
    # shellcheck disable=SC2016  # expanded by the user's shell, not here
    as_user /bin/sh -c 'id; grep "^$(id -un):" /etc/subuid /etc/subgid'
    lks_log "user namespace of rootless Podman (inside / outside / length)"
    as_user podman unshare cat /proc/self/uid_map /proc/self/gid_map
    lks_log "podman info (security-relevant fields)"
    as_user podman info --format \
'version:        {{.Version.Version}}
rootless:       {{.Host.Security.Rootless}}
cgroups:        {{.Host.CgroupsVersion}} via {{.Host.CgroupManager}}
storage driver: {{.Store.GraphDriverName}}
seccomp:        {{.Host.Security.SECCOMPEnabled}} {{.Host.Security.SECCOMPProfilePath}}
selinux:        {{.Host.Security.SELinuxEnabled}}
apparmor:       {{.Host.Security.AppArmorEnabled}}
net backend:    {{.Host.NetworkBackend}}'
    lks_log "default rootless network of a container (pasta on Podman >= 5, slirp4netns on 4.x)"
    as_user /bin/sh -c "podman run -d --rm --name lks17-net docker.io/library/alpine:3.22 sleep 30 >/dev/null &&
        podman inspect --format 'NetworkMode: {{.HostConfig.NetworkMode}}' lks17-net;
        podman stop -t 0 lks17-net >/dev/null 2>&1 || true"
}

step_build() {
    local home; home="$(user_home || echo "/home/$LUSER")"
    as_user podman build -t "$IMAGE" "$home/lab17"
}

step_harden() {
    local home; home="$(user_home || echo "/home/$LUSER")"
    lks_log "1) default rootless run: Podman's 11 default capabilities, seccomp on"
    as_user podman run --rm "$IMAGE"
    lks_log "give container uid 10001 the data directory (podman unshare runs chown inside the userns)"
    as_user podman unshare chown 10001:10001 "$home/lab17/data"
    lks_log "2) hardened: --cap-drop=all, no-new-privileges, read-only rootfs, small /tmp, limits"
    # :Z gives the directory a private SELinux label (container_file_t with this
    # container's MCS categories). On AppArmor systems the option is ignored.
    as_user podman run --rm --name lks17-hardened \
        --cap-drop=all \
        --security-opt no-new-privileges \
        --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m \
        --pids-limit 64 --memory 64m \
        -v "$home/lab17/data:/data:Z" \
        "$IMAGE"
    lks_log "3) on the host: who owns the file the container (uid 10001) wrote?"
    lks_run ls -ln "$home/lab17/data"
    lks_log "container uid 10001 = host uid <subuid start> + 10000 (mapping line '1 <start> 65536')"
}

case "$STEP" in
    prepare) step_prepare ;;
    inspect) step_inspect ;;
    build)   step_build ;;
    harden)  step_harden ;;
    all)     step_prepare; step_inspect; step_build; step_harden ;;
    *)       usage ;;
esac
