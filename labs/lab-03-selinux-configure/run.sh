#!/usr/bin/env bash
# Lab 03 - configure SELinux on Fedora / Rocky: modes, booleans, port and file
# contexts, AVC analysis. A web root is deliberately mislabeled, then fixed.  [LAB ONLY]
#
# Usage: sudo ./run.sh [--dry-run] [--i-am-in-a-lab-vm] <step>
#   inspect   read-only: getenforce, sestatus, booleans, port and file contexts
#   setup     install httpd + tools, create a MISLABELED web root and an
#             httpd vhost on an UNLABELED port (httpd will fail to start)
#   diagnose  read-only: ausearch -m AVC, sealert, matchpathcon, ls -Z
#   fix       semanage port + semanage fcontext + restorecon, start httpd
#   boolean   reverse-proxy demo: denied until httpd_can_network_connect=on
#   modes     permissive vs enforcing on the same request (setenforce)
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

WEBROOT=/srv/lab03www
STAGING=/root/lab03-staging
PORT=8093          # not in http_port_t on the targeted policy
BACKEND_PORT=8094  # backend for the boolean demo
VHOST=/etc/httpd/conf.d/lks-lab03.conf
STEP="${1:-}"

usage() { sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; exit 2; }
[[ -n "$STEP" ]] || usage

show() { printf '\n$ %s\n' "$*"; "$@" 2>&1 || true; }   # read-only display helper
curl_code() { curl -s -o /dev/null -w '%{http_code}' "$1" || true; }

step_inspect() {
    show getenforce
    show sestatus
    show grep -E '^SELINUX(TYPE)?=' /etc/selinux/config
    show getsebool httpd_can_network_connect httpd_can_network_relay httpd_enable_homedirs
    show semanage boolean -l -C                  # locally customized booleans only
    show sh -c "semanage port -l | grep -E '^http_port_t'"
    show sh -c "semanage port -l | grep -w $PORT || echo 'tcp/$PORT: no explicit type (unreserved_port_t)'"
    show matchpathcon /var/www/html /srv/anything "$WEBROOT"
    show ls -dZ /var/www/html /srv
    show sh -c 'ps -eZ | grep -E "httpd|sshd" | head -n 5'
}

step_setup() {
    lks_require_lab_vm
    lks_need_root
    lks_detect_distro
    [[ "$LKS_DISTRO_FAMILY" == rhel || "$LKS_DRY_RUN" == 1 ]] \
        || lks_die "this lab targets Fedora / Rocky (found $LKS_DISTRO_ID)"
    lks_pkg_install httpd curl policycoreutils policycoreutils-python-utils \
        setroubleshoot-server setools-console audit python3
    lks_run systemctl enable --now auditd

    lks_log "1/3 create content under /root (admin_home_t) and MOVE it: mv keeps the label"
    lks_run install -d -m 0755 "$STAGING"
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        printf '[dry-run] write %s/index.html and %s/backend.txt\n' "$STAGING" "$STAGING"
    else
        printf '<h1>LKS lab 03</h1>\n' > "$STAGING/index.html"
        printf 'served through the proxy\n' > "$STAGING/backend.txt"
    fi
    lks_run rm -rf -- "$WEBROOT"
    lks_run mv "$STAGING" "$WEBROOT"
    lks_run chmod -R a+rX "$WEBROOT"     # DAC allows: any failure from now on is MAC

    lks_log "2/3 httpd vhost on tcp/$PORT, with a reverse proxy to 127.0.0.1:$BACKEND_PORT"
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        printf '[dry-run] write %s\n' "$VHOST"
    else
        cat > "$VHOST" <<CONF
# LKS lab 03 - removed by cleanup.sh
Listen $PORT
<VirtualHost *:$PORT>
    DocumentRoot "$WEBROOT"
    <Directory "$WEBROOT">
        Require all granted
    </Directory>
    ProxyPass        "/backend/" "http://127.0.0.1:$BACKEND_PORT/"
    ProxyPassReverse "/backend/" "http://127.0.0.1:$BACKEND_PORT/"
</VirtualHost>
CONF
    fi
    lks_run apachectl -t

    lks_log "3/3 start httpd: expected to FAIL (name_bind on unreserved_port_t)"
    if ! lks_run systemctl restart httpd; then
        lks_log "httpd failed as expected; next: sudo $0 diagnose"
    fi
}

step_diagnose() {
    lks_need_root
    show systemctl --no-pager --lines=3 status httpd
    show ausearch -m AVC,USER_AVC -ts recent -i
    show sh -c "ausearch -m AVC -ts recent --raw | audit2why"
    show sh -c "sealert -a /var/log/audit/audit.log | grep -E '^SELinux is preventing|semanage|restorecon|setsebool' | sort -u | head -n 20"
    show ls -laZ "$WEBROOT"
    show matchpathcon "$WEBROOT" "$WEBROOT/index.html"
    show sesearch -A -s httpd_t -t admin_home_t -c file
    show sesearch -A -s httpd_t -t httpd_sys_content_t -c file -p read
}

step_fix() {
    lks_require_lab_vm
    lks_need_root
    lks_log "1/3 label the port (persistent, stored in the local policy store)"
    lks_run sh -c "semanage port -a -t http_port_t -p tcp $PORT 2>/dev/null || semanage port -m -t http_port_t -p tcp $PORT"
    lks_log "2/3 add a persistent file-context rule, then apply it"
    lks_run semanage fcontext -a -t httpd_sys_content_t "${WEBROOT}(/.*)?"
    lks_run restorecon -Rv "$WEBROOT"
    lks_log "3/3 start httpd and fetch the page"
    lks_run systemctl restart httpd
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        echo "GET / -> HTTP $(curl_code "http://127.0.0.1:$PORT/")   (expected 200)"
        semanage fcontext -l -C; semanage port -l -C
    fi
}

step_boolean() {
    lks_require_lab_vm
    lks_need_root
    lks_run systemd-run --unit=lks-lab03-backend --collect \
        python3 -m http.server "$BACKEND_PORT" --bind 127.0.0.1 --directory "$WEBROOT"
    lks_run setsebool -P httpd_can_network_connect off
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        sleep 1
        echo "proxy with boolean off -> HTTP $(curl_code "http://127.0.0.1:$PORT/backend/backend.txt")   (expected 503)"
        ausearch -m AVC -ts recent -i 2>/dev/null | grep name_connect | tail -n 1 || true
    fi
    lks_run setsebool -P httpd_can_network_connect on
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        echo "proxy with boolean on  -> HTTP $(curl_code "http://127.0.0.1:$PORT/backend/backend.txt")   (expected 200)"
        getsebool httpd_can_network_connect
    fi
}

step_modes() {
    lks_require_lab_vm
    lks_need_root
    lks_log "mislabel one file on purpose (chcon is NOT persistent; restorecon undoes it)"
    lks_run chcon -t user_home_t "$WEBROOT/index.html"
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        echo "enforcing : GET / -> HTTP $(curl_code "http://127.0.0.1:$PORT/")   (expected 403)"
    fi
    lks_run setenforce 0
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        echo "permissive: GET / -> HTTP $(curl_code "http://127.0.0.1:$PORT/")   (expected 200, AVC logged with permissive=1)"
        ausearch -m AVC -ts recent 2>/dev/null | grep -o 'permissive=[01]' | sort | uniq -c || true
    fi
    lks_run setenforce 1
    lks_run restorecon -v "$WEBROOT/index.html"
    if [[ "$LKS_DRY_RUN" != 1 ]]; then
        echo "restored  : GET / -> HTTP $(curl_code "http://127.0.0.1:$PORT/")   (expected 200)"
        getenforce
    fi
}

case "$STEP" in
    inspect)  step_inspect ;;
    setup)    step_setup ;;
    diagnose) step_diagnose ;;
    fix)      step_fix ;;
    boolean)  step_boolean ;;
    modes)    step_modes ;;
    *)        usage ;;
esac
