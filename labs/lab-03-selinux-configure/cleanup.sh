#!/usr/bin/env bash
# Lab 03 - undo the lab: remove the vhost, the web root, the port and
# fcontext customizations, reset the boolean, make sure SELinux is enforcing.  [LAB ONLY]
# Usage: sudo ./cleanup.sh [--dry-run] [--i-am-in-a-lab-vm] [--remove-packages]
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

WEBROOT=/srv/lab03www
PORT=8093
REMOVE_PKGS=0
[[ "${1:-}" == --remove-packages ]] && REMOVE_PKGS=1

lks_require_lab_vm
lks_need_root

lks_run systemctl stop lks-lab03-backend.service 2>/dev/null || true
lks_run rm -f /etc/httpd/conf.d/lks-lab03.conf
lks_run systemctl stop httpd || true
lks_run sh -c "semanage port -d -t http_port_t -p tcp $PORT 2>/dev/null || true"
lks_run sh -c "semanage fcontext -d '${WEBROOT}(/.*)?' 2>/dev/null || true"
lks_run setsebool -P httpd_can_network_connect off
lks_run rm -rf -- "$WEBROOT" /root/lab03-staging
lks_run setenforce 1
if [[ "$REMOVE_PKGS" == 1 ]]; then
    lks_run dnf remove -y httpd setroubleshoot-server
fi
lks_log "cleanup complete (packages kept unless --remove-packages)"
