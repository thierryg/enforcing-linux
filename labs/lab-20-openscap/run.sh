#!/usr/bin/env bash
# Lab 20 - OpenSCAP + SCAP Security Guide: pick the right data stream for this
# distribution, evaluate a CIS or ANSSI-BP-028 profile, write an HTML report,
# and generate (not apply) bash and Ansible remediations for the failures.
# [LAB ONLY] Assessment by default. --remediate changes the VM, irreversibly.
#
# Usage: sudo ./run.sh [--dry-run] [--i-am-in-a-lab-vm] [options]
#   --profile ID      XCCDF profile (short id, e.g. cis_server_l1, anssi_bp28_minimal)
#   --content FILE    use this data stream instead of the detected one
#   --upstream        use the ComplianceAsCode release zip even if a package exists
#   --list-profiles   print the profiles of the selected data stream and stop
#   --remediate       after the assessment, run oscap --remediate, then re-assess
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

WORK="${LKS_LAB20_DIR:-/root/lks-lab20}"
SSG_VERSION="${LKS_SSG_VERSION:-0.1.83}"
SSG_URL="https://github.com/ComplianceAsCode/content/releases/download/v${SSG_VERSION}"
PKG_DIR=/usr/share/xml/scap/ssg/content
PROFILE="" CONTENT="" UPSTREAM=0 LIST=0 REMEDIATE=0

usage() { sed -n '7,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
while [[ $# -gt 0 ]]; do
    case "$1" in
        --profile)       PROFILE="${2:?}"; shift ;;
        --content)       CONTENT="${2:?}"; shift ;;
        --upstream)      UPSTREAM=1 ;;
        --list-profiles) LIST=1 ;;
        --remediate)     REMEDIATE=1 ;;
        -h|--help)       usage ;;
        *)               lks_warn "unknown argument: $1"; usage ;;
    esac
    shift
done

lks_require_lab_vm      # package installation, downloads and --remediate change state
lks_need_root           # many OVAL checks read root-only files
lks_detect_distro
MAJOR="${LKS_DISTRO_VERSION%%.*}"

# Product id (data stream ssg-<product>-ds.xml), default profile, packages, and
# whether the distribution package ships content for this release (checked
# 2026-12-14: Debian 13 ssg-debian 0.1.76 stops at debian12; Ubuntu 24.04
# ssg-debderived 0.1.71 stops at ubuntu2204).
case "$LKS_DISTRO_ID" in
    rocky)     PRODUCT="rl$MAJOR"     DEF=cis_server_l1     PKGS=(openscap-scanner scap-security-guide) PACKAGED=1 ;;
    rhel)      PRODUCT="rhel$MAJOR"   DEF=cis_server_l1     PKGS=(openscap-scanner scap-security-guide) PACKAGED=1 ;;
    almalinux) PRODUCT="almalinux$MAJOR" DEF=cis_server_l1  PKGS=(openscap-scanner scap-security-guide) PACKAGED=1 ;;
    fedora)    PRODUCT=fedora         DEF=cis_server_l1       PKGS=(openscap-scanner scap-security-guide) PACKAGED=1 ;;
    debian)    PRODUCT="debian$MAJOR" DEF=cis_level1_server PKGS=(openscap-scanner curl unzip ca-certificates) PACKAGED=0 ;;
    ubuntu)    PRODUCT="ubuntu${LKS_DISTRO_VERSION//./}" DEF=cis_level1_server PKGS=(openscap-scanner curl unzip ca-certificates) PACKAGED=0 ;;
    *)         [[ -n "$CONTENT" ]] || lks_die "no mapping for $LKS_DISTRO_ID: pass --content FILE --profile ID"
               PRODUCT=custom DEF="" PKGS=(); PACKAGED=1 ;;
esac
PROFILE="${PROFILE:-$DEF}"
[[ -n "$PROFILE" ]] || lks_die "pass --profile ID"
[[ "$PROFILE" == xccdf_* ]] || PROFILE="xccdf_org.ssgproject.content_profile_$PROFILE"
lks_log "distribution $LKS_DISTRO_ID $LKS_DISTRO_VERSION -> product $PRODUCT, profile $PROFILE"

[[ ${#PKGS[@]} -eq 0 ]] || lks_pkg_install "${PKGS[@]}"
lks_run install -d -m 0700 "$WORK"

fetch_upstream() {   # download, verify, extract ssg-$PRODUCT-ds.xml into $WORK
    local zip="scap-security-guide-${SSG_VERSION}.zip"
    lks_log "content: ComplianceAsCode $SSG_VERSION release zip (about 210 MB)"
    lks_run curl -fsSL -o "$WORK/$zip" "$SSG_URL/$zip"
    lks_run curl -fsSL -o "$WORK/$zip.sha512" "$SSG_URL/$zip.sha512"
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        printf '[dry-run] (cd %s && sha512sum -c %s.sha512)\n' "$WORK" "$zip"
    else
        (cd "$WORK" && sha512sum -c "$zip.sha512") || lks_die "checksum mismatch for $zip"
    fi
    lks_run unzip -j -o "$WORK/$zip" "scap-security-guide-${SSG_VERSION}/ssg-${PRODUCT}-ds.xml" -d "$WORK"
    CONTENT="$WORK/ssg-${PRODUCT}-ds.xml"
}

if [[ -z "$CONTENT" ]]; then
    if [[ "$PACKAGED" == 1 && "$UPSTREAM" == 0 ]]; then
        CONTENT="$PKG_DIR/ssg-${PRODUCT}-ds.xml"
    elif [[ -s "$WORK/ssg-${PRODUCT}-ds.xml" ]]; then
        CONTENT="$WORK/ssg-${PRODUCT}-ds.xml"
    else
        fetch_upstream
    fi
fi
[[ "$LKS_DRY_RUN" == 1 || -s "$CONTENT" ]] || lks_die "data stream not found: $CONTENT (try --upstream)"
lks_log "data stream: $CONTENT"

if [[ "$LKS_DRY_RUN" == 1 ]]; then
    printf '[dry-run] oscap info --profiles %s\n' "$CONTENT"
else
    oscap info "$CONTENT" | sed -n '1,12p'
    if [[ "$LIST" == 1 ]]; then oscap info --profiles "$CONTENT"; exit 0; fi
    oscap info --profiles "$CONTENT" | grep -q "^${PROFILE}:" ||
        lks_die "profile $PROFILE is not in $CONTENT (see --list-profiles)"
fi

SHORT="${PROFILE#xccdf_org.ssgproject.content_profile_}"
RES="$WORK/results-$SHORT.xml" ARF="$WORK/arf-$SHORT.xml" HTML="$WORK/report-$SHORT.html"
RESULT_ID="xccdf_org.open-scap_testresult_$PROFILE"

evaluate() {   # evaluate SUFFIX [extra oscap args...]; oscap: 0 all pass, 2 some fail, 1 error
    local sfx="$1"; shift
    local rc=0
    lks_log "evaluating $SHORT$sfx (several minutes)"
    local cmd=(oscap xccdf eval --profile "$PROFILE" "$@"
               --results "${RES%.xml}$sfx.xml" --results-arf "${ARF%.xml}$sfx.xml"
               --report "${HTML%.html}$sfx.html" "$CONTENT")
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        lks_run "${cmd[@]}"; return 0
    fi
    "${cmd[@]}" > "$WORK/oscap-$SHORT$sfx.log" 2>&1 || rc=$?
    case "$rc" in
        0) lks_log "all evaluated rules passed" ;;
        2) lks_log "evaluation complete, some rules failed (oscap exit 2: expected)" ;;
        *) lks_die "oscap failed with exit $rc, see $WORK/oscap-$SHORT$sfx.log" ;;
    esac
    printf '%-15s %s\n' result count
    grep -oE '<result>[a-z]+</result>' "${RES%.xml}$sfx.xml" | sed -E 's/<\/?result>//g' | grep -v notselected | sort | uniq -c |
        awk '{printf "%-15s %s\n", $2, $1}'
    grep -oE '<score [^>]*>[0-9.]+' "${RES%.xml}$sfx.xml" | sed -E 's/.*>/score          /'
}

evaluate ""

lks_log "generating remediations for the FAILED rules only (nothing is applied)"
lks_run oscap xccdf generate fix --fix-type bash --result-id "$RESULT_ID" \
    --output "$WORK/fix-$SHORT.sh" "$RES"
lks_run oscap xccdf generate fix --fix-type ansible --result-id "$RESULT_ID" \
    --output "$WORK/fix-$SHORT.yml" "$RES"
lks_log "report:   $HTML   (copy it to the host: scp, or labs/common/vm/ssh-vm.sh)"
lks_log "fixes:    $WORK/fix-$SHORT.sh  $WORK/fix-$SHORT.yml  (review before use)"

if [[ "$REMEDIATE" == 1 ]]; then
    lks_warn "REMEDIATION: oscap will change sshd, PAM, sysctl, mount options, audit and more."
    lks_warn "It cannot be undone by cleanup.sh. Snapshot or destroy the VM afterwards."
    evaluate "-remediated" --remediate
    lks_log "re-assessing after remediation (some fixes need a reboot to take effect)"
    evaluate "-after"
else
    lks_log "assessment only. To apply fixes in this VM: sudo $0 --profile $SHORT --remediate"
fi
