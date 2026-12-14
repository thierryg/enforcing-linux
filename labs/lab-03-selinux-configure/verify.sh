#!/usr/bin/env bash
# Lab 03 - read-only verification of the SELinux configuration.
# Usage: sudo ./verify.sh   (root is needed for semanage and ausearch)
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

WEBROOT=/srv/lab03www
PORT=8093

enforcing()     { [[ "$(getenforce 2>/dev/null)" == Enforcing ]]; }
cfg_enforcing() { grep -q '^SELINUX=enforcing' /etc/selinux/config; }
port_labeled()  { semanage port -l -C 2>/dev/null | grep -E '^http_port_t' | grep -qw "$PORT"; }
fc_rule()       { semanage fcontext -l -C 2>/dev/null | grep -qF "${WEBROOT}(/.*)?"; }
on_disk_label() { [[ "$(stat -c %C "$WEBROOT/index.html" 2>/dev/null)" == *:httpd_sys_content_t:* ]]; }
label_matches() { [[ -d "$WEBROOT" ]] && [[ -z "$(restorecon -Rnv "$WEBROOT" 2>/dev/null)" ]]; }   # -n: report only
bool_on()       { getsebool httpd_can_network_connect 2>/dev/null | grep -q -- '--> on'; }
# shellcheck disable=SC2009  # we need the SELinux context column (-Z)
httpd_domain()  { ps -eZ | grep -q 'httpd_t.*httpd'; }
page_ok()       { [[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/")" == 200 ]]; }
no_new_avc()    { command -v ausearch >/dev/null && ! ausearch -m AVC -ts recent -c httpd >/dev/null 2>&1; }

lks_check "SELinux is enforcing now (getenforce)"                    enforcing
lks_check "SELinux is enforcing at boot (/etc/selinux/config)"       cfg_enforcing
lks_check "tcp/$PORT is labeled http_port_t (local customization)"   port_labeled
lks_check "persistent fcontext rule exists for $WEBROOT"             fc_rule
lks_check "index.html is httpd_sys_content_t on disk"                on_disk_label
lks_check "restorecon -n reports no drift under $WEBROOT"            label_matches
lks_check "httpd_can_network_connect is on"                          bool_on
lks_check "httpd runs in the httpd_t domain"                         httpd_domain
lks_check "GET http://127.0.0.1:$PORT/ returns 200"                  page_ok
lks_check "no httpd AVC denial in the last 10 minutes"               no_new_avc
lks_summary
