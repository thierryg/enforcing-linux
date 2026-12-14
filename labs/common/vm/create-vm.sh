#!/usr/bin/env bash
# labs/common/vm/create-vm.sh — create a disposable, unprivileged QEMU/KVM lab VM.
#
# Usage:
#   create-vm.sh --distro <debian13|ubuntu2404|fedora|rocky9|rocky10> --name <name>
#                [--memory MiB] [--cpus N] [--disk GiB] [--ssh-key PATH]
#                [--uefi] [--secure-boot] [--tpm] [--no-wait] [--dry-run]
#
# What it does (all as the invoking, unprivileged user):
#   1. downloads the distribution's official x86_64 cloud image into
#      ${LKS_VM_DIR}/images (cached, named by checksum), and verifies it against the
#      distribution's published checksum file, whose OpenPGP signature is verified
#      too where the distribution signs it (Ubuntu, Fedora, Rocky; Debian does not
#      sign its cloud-image SHA512SUMS);
#   2. creates a qcow2 overlay (copy-on-write) so the cached image is never modified;
#   3. builds a cloud-init NoCloud seed ISO (user "lab", your SSH key + a per-VM key,
#      passwordless sudo INSIDE the guest only);
#   4. starts QEMU with user-mode networking (no bridge, no tap, no root), forwarding
#      127.0.0.1:<free port> to guest port 22, with KVM if /dev/kvm is usable,
#      otherwise TCG (slow);
#   5. optionally: UEFI (OVMF), Secure Boot with Microsoft keys enrolled, and an
#      emulated TPM 2.0 (swtpm, unprivileged UNIX socket).
#
# VM state lives in ${LKS_VM_DIR:-$HOME/.local/share/lks-lab-vms}/<name>/.
# Companion scripts: ssh-vm.sh, destroy-vm.sh, list-vms.sh (same directory).
#
# This script runs on the HOST and therefore does NOT call lks_require_lab_vm:
# it changes nothing outside ${LKS_VM_DIR} and never needs root.

set -euo pipefail

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
# shellcheck source=../lib.sh
. "$SCRIPT_DIR/../lib.sh"

lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"

# bash >= 5.2: '&' in a ${var//pat/rep} replacement means "the match"; disable that.
shopt -u patsub_replacement 2>/dev/null || true

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------
LKS_VM_DIR="$(readlink -m "${LKS_VM_DIR:-$HOME/.local/share/lks-lab-vms}")"
IMG_DIR="$LKS_VM_DIR/images"
DISTRO=""
NAME=""
MEMORY=4096
CPUS=2
DISK=20
SSH_KEY=""
UEFI=0
SECURE_BOOT=0
TPM=0
WAIT=1

usage() {
    cat <<'EOF'
Usage: create-vm.sh --distro <debian13|ubuntu2404|fedora|rocky9|rocky10> --name <name>
                    [--memory MiB] [--cpus N] [--disk GiB] [--ssh-key PATH]
                    [--uefi] [--secure-boot] [--tpm] [--no-wait] [--dry-run]

  --distro D        debian13   Debian 13 "trixie" genericcloud (kernel 6.12)
                    ubuntu2404 Ubuntu 24.04 LTS "noble" server cloud image
                    fedora     current Fedora Cloud Base Generic (auto-detected;
                               override with LKS_FEDORA_RELEASE=NN)
                    rocky9     Rocky Linux 9 GenericCloud Base
                    rocky10    Rocky Linux 10 GenericCloud Base
  --name N          VM name: [a-z0-9][a-z0-9-]{0,31}
  --memory MiB      guest RAM (default 4096)
  --cpus N          vCPUs (default 2)
  --disk GiB        virtual size of the overlay disk (default 20)
  --ssh-key PATH    public key to authorize for user "lab" (default: the first of
                    ~/.ssh/id_ed25519.pub, id_ecdsa.pub, id_rsa.pub; a per-VM key is
                    always generated as well and used by ssh-vm.sh)
  --uefi            boot with OVMF (UEFI) instead of SeaBIOS
  --secure-boot     UEFI Secure Boot, Microsoft keys enrolled (implies --uefi)
  --tpm             attach an emulated TPM 2.0 (needs swtpm)
  --no-wait         do not wait for SSH / cloud-init after starting
  --dry-run         print every action, download and change nothing
  --verbose         print commands as they run

Environment: LKS_VM_DIR (default ~/.local/share/lks-lab-vms), LKS_FEDORA_RELEASE.
EOF
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
need_arg() { [[ $# -ge 2 && -n "$2" ]] || lks_die "option $1 needs a value (see --help)"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --distro)      need_arg "$@"; DISTRO="$2"; shift 2 ;;
        --name)        need_arg "$@"; NAME="$2"; shift 2 ;;
        --memory)      need_arg "$@"; MEMORY="$2"; shift 2 ;;
        --cpus)        need_arg "$@"; CPUS="$2"; shift 2 ;;
        --disk)        need_arg "$@"; DISK="$2"; shift 2 ;;
        --ssh-key)     need_arg "$@"; SSH_KEY="$2"; shift 2 ;;
        --uefi)        UEFI=1; shift ;;
        --secure-boot) SECURE_BOOT=1; UEFI=1; shift ;;
        --tpm)         TPM=1; shift ;;
        --no-wait)     WAIT=0; shift ;;
        -h|--help)     usage; exit 0 ;;
        *)             usage >&2; lks_die "unknown argument: $1" ;;
    esac
done

[[ -n "$DISTRO" ]] || { usage >&2; lks_die "--distro is required"; }
[[ -n "$NAME"   ]] || { usage >&2; lks_die "--name is required"; }
[[ "$NAME" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]] || lks_die "invalid --name '$NAME' (use [a-z0-9-], max 32 chars)"
[[ "$MEMORY" =~ ^[0-9]+$ && "$MEMORY" -ge 1024 ]] || lks_die "--memory must be an integer >= 1024 (MiB)"
[[ "$CPUS"   =~ ^[0-9]+$ && "$CPUS"   -ge 1    ]] || lks_die "--cpus must be a positive integer"
[[ "$DISK"   =~ ^[0-9]+$ && "$DISK"   -ge 10   ]] || lks_die "--disk must be an integer >= 10 (GiB)"

[[ "$(id -u)" -ne 0 ]] || lks_die "do not run create-vm.sh as root: the whole design is unprivileged"
[[ "$(uname -m)" == x86_64 ]] || lks_die "this provisioner targets x86_64 hosts/guests only (host: $(uname -m))"

VM_DIR="$LKS_VM_DIR/$NAME"
[[ ! -e "$VM_DIR" ]] || lks_die "VM '$NAME' already exists in $VM_DIR (destroy it with destroy-vm.sh $NAME)"

# ---------------------------------------------------------------------------
# Distribution table (verified 2026-12-10, see labs/common/README.md)
# ---------------------------------------------------------------------------
# IMG_URL       image URL
# SUM_URL       checksum file URL
# SUM_ALGO      sha256 | sha512
# SIG_MODE      none | detached | clearsign
# SIG_URL       detached signature URL (detached mode)
# KEY_URL       OpenPGP public key URL (fetched over HTTPS, then fingerprint-pinned)
# KEY_FPR       expected PRIMARY key fingerprint of the signer
# IMG_FILE      file name as listed in the checksum file
DISTRO_LABEL="" IMG_URL="" SUM_URL="" SUM_ALGO="" SIG_MODE="none" SIG_URL="" KEY_URL="" KEY_FPR="" IMG_FILE=""

# Fedora primary keys, from https://fedoraproject.org/fedora.gpg (2026-12-10).
fedora_fpr() {
    case "$1" in
        43) echo C6E7F081CF80E13146676E88829B606631645531 ;;
        44) echo 36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6 ;;
        45) echo 4F50A6114CD5C6976A7F1179655A4B02F577861E ;;
        46) echo D924B10D3E810DABDD8B56B596E7E91491211FCE ;;
        *)  echo "" ;;
    esac
}

fetch_stdout() {   # URL -> stdout (read-only; also used during --dry-run)
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 --connect-timeout 20 "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O - "$1"
    else
        return 1
    fi
}

resolve_fedora() {
    local base="https://dl.fedoraproject.org/pub/fedora/linux/releases"
    local rel="${LKS_FEDORA_RELEASE:-}" listing file sum
    if [[ -z "$rel" ]]; then
        # Highest release directory that has a Cloud/x86_64 image directory.
        local r
        for r in $(fetch_stdout "$base/" 2>/dev/null | grep -oE 'href="[0-9]+/"' | grep -oE '[0-9]+' | sort -rn | head -3); do
            if fetch_stdout "$base/$r/Cloud/x86_64/images/" 2>/dev/null | grep -q 'Fedora-Cloud-Base-Generic-'; then
                rel="$r"; break
            fi
        done
    fi
    if [[ -z "$rel" ]]; then
        rel=45
        lks_warn "could not auto-detect the current Fedora release; assuming $rel (set LKS_FEDORA_RELEASE)"
    fi
    listing="$(fetch_stdout "$base/$rel/Cloud/x86_64/images/" 2>/dev/null || true)"
    file="$(printf '%s\n' "$listing" | grep -oE "Fedora-Cloud-Base-Generic-$rel-[0-9.]+\.x86_64\.qcow2" | sort -u | tail -1)"
    sum="$(printf '%s\n' "$listing" | grep -oE "Fedora-Cloud-$rel-[0-9.]+-x86_64-CHECKSUM" | sort -u | tail -1)"
    if [[ -z "$file" || -z "$sum" ]]; then
        [[ "$LKS_DRY_RUN" == 1 ]] || lks_die "could not find the Fedora $rel Cloud Base Generic image in $base/$rel/Cloud/x86_64/images/"
        file="Fedora-Cloud-Base-Generic-$rel-<compose>.x86_64.qcow2"
        sum="Fedora-Cloud-$rel-<compose>-x86_64-CHECKSUM"
    fi
    DISTRO_LABEL="Fedora $rel Cloud Base Generic"
    IMG_FILE="$file"
    IMG_URL="$base/$rel/Cloud/x86_64/images/$file"
    SUM_URL="$base/$rel/Cloud/x86_64/images/$sum"
    SUM_ALGO=sha256
    SIG_MODE=clearsign
    KEY_URL="https://fedoraproject.org/fedora.gpg"
    KEY_FPR="$(fedora_fpr "$rel")"
    [[ -n "$KEY_FPR" ]] || lks_warn "no pinned key fingerprint for Fedora $rel: the signature will be checked against fedora.gpg only"
}

case "$DISTRO" in
    debian13)
        DISTRO_LABEL="Debian 13 (trixie) genericcloud"
        IMG_FILE="debian-13-genericcloud-amd64.qcow2"
        IMG_URL="https://cloud.debian.org/images/cloud/trixie/latest/$IMG_FILE"
        SUM_URL="https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS"
        SUM_ALGO=sha512
        SIG_MODE=none   # Debian publishes no signature for cloud-image checksums
        ;;
    ubuntu2404)
        DISTRO_LABEL="Ubuntu 24.04 LTS (noble) server cloud image"
        IMG_FILE="noble-server-cloudimg-amd64.img"
        IMG_URL="https://cloud-images.ubuntu.com/noble/current/$IMG_FILE"
        SUM_URL="https://cloud-images.ubuntu.com/noble/current/SHA256SUMS"
        SUM_ALGO=sha256
        SIG_MODE=detached
        SIG_URL="https://cloud-images.ubuntu.com/noble/current/SHA256SUMS.gpg"
        # "UEC Image Automatic Signing Key <cdimage@ubuntu.com>"
        KEY_FPR="D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81"
        KEY_URL="https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$KEY_FPR"
        ;;
    fedora)
        resolve_fedora
        ;;
    rocky9|rocky10)
        v="${DISTRO#rocky}"
        DISTRO_LABEL="Rocky Linux $v GenericCloud Base"
        IMG_FILE="Rocky-$v-GenericCloud-Base.latest.x86_64.qcow2"
        IMG_URL="https://download.rockylinux.org/pub/rocky/$v/images/x86_64/$IMG_FILE"
        SUM_URL="$IMG_URL.CHECKSUM"
        SUM_ALGO=sha256
        SIG_MODE=detached
        SIG_URL="$IMG_URL.CHECKSUM.asc"
        KEY_URL="https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-$v"
        if [[ "$v" == 9 ]]; then
            KEY_FPR="21CB256AE16FC54C6E652949702D426D350D275D"   # Rocky Release key 2022
        else
            KEY_FPR="FC226859C0860BF0DDB95B085B106C736FEDFC85"   # Release Engineering (Rocky Linux 10)
        fi
        ;;
    *)
        lks_die "unsupported --distro '$DISTRO' (debian13|ubuntu2404|fedora|rocky9|rocky10)"
        ;;
esac

# ---------------------------------------------------------------------------
# Host capabilities
# ---------------------------------------------------------------------------
ACCEL=tcg
CPU_MODEL=max
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    ACCEL=kvm
    CPU_MODEL=host
else
    lks_warn "/dev/kvm is not accessible: falling back to TCG emulation (10-50x slower)."
    lks_warn "Fix: load kvm_intel/kvm_amd, enable VT-x/AMD-V, and add yourself to the 'kvm' group."
fi

QEMU_BIN="qemu-system-x86_64"
if ! command -v "$QEMU_BIN" >/dev/null 2>&1; then
    for c in /usr/libexec/qemu-kvm /usr/bin/qemu-kvm; do
        [[ -x "$c" ]] && { QEMU_BIN="$c"; break; }
    done
fi

pick_iso_tool() {
    local t
    for t in cloud-localds genisoimage xorriso mkisofs; do
        command -v "$t" >/dev/null 2>&1 && { echo "$t"; return 0; }
    done
    return 1
}

if [[ "$LKS_DRY_RUN" != 1 ]]; then
    command -v "$QEMU_BIN" >/dev/null 2>&1 || [[ -x "$QEMU_BIN" ]] || lks_die "QEMU not found (see the host requirements table in labs/common/README.md)"
    lks_need_cmd qemu-img ssh ssh-keygen
    command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || lks_die "curl or wget is required"
    if [[ "$SUM_ALGO" == sha512 ]]; then lks_need_cmd sha512sum; else lks_need_cmd sha256sum; fi
    [[ "$SIG_MODE" == none ]] || lks_need_cmd gpg
    pick_iso_tool >/dev/null || lks_die "need one of: cloud-localds, genisoimage, xorriso, mkisofs"
    [[ "$TPM" == 0 ]] || lks_need_cmd swtpm
fi

# ---------------------------------------------------------------------------
# OVMF discovery
# ---------------------------------------------------------------------------
# Preferred: the QEMU firmware descriptors (docs/interop/firmware.json in QEMU),
# installed by the ovmf / edk2-ovmf packages on Debian, Ubuntu, Fedora, RHEL, Arch
# and openSUSE. Fallback: well-known file names per distribution.
OVMF_CODE="" OVMF_VARS="" OVMF_FMT="raw" OVMF_ENROLLED=0 OVMF_SMM=0

find_ovmf_json() {   # $1 = 1 for Secure Boot
    command -v python3 >/dev/null 2>&1 || return 1
    python3 -I - "$1" <<'PY'
import glob, json, os, sys
want_sb = sys.argv[1] == "1"
dirs = [os.path.join(os.environ.get("XDG_CONFIG_HOME", os.path.expanduser("~/.config")), "qemu/firmware"),
        "/etc/qemu/firmware", "/usr/share/qemu/firmware"]
seen, cands = set(), []
for d in dirs:
    for p in sorted(glob.glob(os.path.join(d, "*.json"))):
        b = os.path.basename(p)
        if b in seen:          # same rule as QEMU/libvirt: earlier dirs override
            continue
        seen.add(b)
        try:
            j = json.load(open(p))
        except Exception:
            continue
        if "uefi" not in j.get("interface-types", []):
            continue
        m = j.get("mapping", {})
        if m.get("device") != "flash" or m.get("mode", "split") != "split":
            continue
        ex, nv = m.get("executable", {}), m.get("nvram-template", {})
        if not ex.get("filename") or not nv.get("filename"):
            continue
        if not any(t.get("architecture") == "x86_64" and
                   any(x.startswith("pc-q35") for x in t.get("machines", []))
                   for t in j.get("targets", [])):
            continue
        f = set(j.get("features", []))
        if f & {"amd-sev-es", "amd-sev-snp", "intel-tdx"}:
            continue
        sb = "secure-boot" in f
        if sb != want_sb:
            continue
        if not (os.path.exists(ex["filename"]) and os.path.exists(nv["filename"])):
            continue
        enrolled = "enrolled-keys" in f
        cands.append((0 if (enrolled or not want_sb) else 1, b, ex["filename"], nv["filename"],
                      ex.get("format", "raw"), int(enrolled), int("requires-smm" in f)))
if not cands:
    sys.exit(1)
cands.sort()
c = cands[0]
print(c[2], c[3], c[4], c[5], c[6])
PY
}

find_ovmf_fallback() {   # $1 = 1 for Secure Boot
    local pairs
    if [[ "$1" == 1 ]]; then
        pairs=(
            # Debian 12/13, Ubuntu 22.04+: ovmf package (MS keys enrolled in *.ms.fd)
            "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd /usr/share/OVMF/OVMF_VARS_4M.ms.fd raw 1"
            # Fedora / RHEL 9-10 / Rocky: edk2-ovmf, 4 MiB qcow2 and 2 MiB raw builds
            "/usr/share/edk2/ovmf/OVMF_CODE_4M.secboot.qcow2 /usr/share/edk2/ovmf/OVMF_VARS_4M.secboot.qcow2 qcow2 1"
            "/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd /usr/share/edk2/ovmf/OVMF_VARS.secboot.fd raw 1"
            # Arch: edk2-ovmf ships no pre-enrolled variable store (setup mode)
            "/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd /usr/share/edk2/x64/OVMF_VARS.4m.fd raw 0"
        )
    else
        pairs=(
            "/usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_VARS_4M.fd raw 0"
            "/usr/share/OVMF/OVMF_CODE.fd /usr/share/OVMF/OVMF_VARS.fd raw 0"
            "/usr/share/edk2/ovmf/OVMF_CODE_4M.qcow2 /usr/share/edk2/ovmf/OVMF_VARS_4M.qcow2 qcow2 0"
            "/usr/share/edk2/ovmf/OVMF_CODE.fd /usr/share/edk2/ovmf/OVMF_VARS.fd raw 0"
            "/usr/share/edk2/x64/OVMF_CODE.4m.fd /usr/share/edk2/x64/OVMF_VARS.4m.fd raw 0"
        )
    fi
    local p c v f e
    for p in "${pairs[@]}"; do
        read -r c v f e <<<"$p"
        if [[ -r "$c" && -r "$v" ]]; then
            echo "$c $v $f $e $1"
            return 0
        fi
    done
    return 1
}

if [[ "$UEFI" == 1 ]]; then
    ovmf_line="$(find_ovmf_json "$SECURE_BOOT" || find_ovmf_fallback "$SECURE_BOOT" || true)"
    if [[ -z "$ovmf_line" ]]; then
        [[ "$LKS_DRY_RUN" == 1 ]] || lks_die "no OVMF firmware found (install ovmf / edk2-ovmf; see labs/common/README.md)"
        lks_warn "dry run: no OVMF firmware found on this host; a real run would fail"
        OVMF_CODE="<OVMF_CODE>" OVMF_VARS="<OVMF_VARS>"
    else
        read -r OVMF_CODE OVMF_VARS OVMF_FMT OVMF_ENROLLED OVMF_SMM <<<"$ovmf_line"
    fi
    if [[ "$SECURE_BOOT" == 1 ]]; then
        OVMF_SMM=1   # the Secure Boot builds of OVMF require SMM emulation
        if [[ "$OVMF_ENROLLED" != 1 ]]; then
            lks_warn "the Secure Boot variable store has no enrolled keys: firmware starts in SETUP MODE"
            lks_warn "and will NOT enforce signatures until you enroll PK/KEK/db (see labs/common/README.md)."
        fi
    fi
fi

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
download() {   # URL DEST
    local url="$1" dest="$2" tmp
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        printf '[dry-run] download %s -> %s\n' "$url" "$dest"
        return 0
    fi
    tmp="$dest.part.$$"
    lks_log "downloading $url"
    if command -v curl >/dev/null 2>&1; then
        local progress=(-sS)
        [[ -t 2 ]] && progress=(--progress-bar)
        curl -fL "${progress[@]}" --retry 3 --connect-timeout 30 -o "$tmp" "$url" || { rm -f "$tmp"; lks_die "download failed: $url"; }
    else
        wget -q --show-progress -O "$tmp" "$url" || { rm -f "$tmp"; lks_die "download failed: $url"; }
    fi
    mv -f "$tmp" "$dest"
}

# checksum_for FILE NAME — parse GNU ("hash  name" / "hash *name") or BSD
# ("SHA256 (name) = hash") checksum lines.
checksum_for() {
    awk -v n="$2" '
        $1 ~ /^SHA(256|512)$/ && $2 == "(" n ")" && $3 == "=" { print $4; exit }
        NF == 2 && ($2 == n || $2 == "*" n) && $1 ~ /^[0-9a-fA-F]+$/ { print $1; exit }
    ' "$1"
}

# gpg_verify KEYFILE FPR MODE FILE [SIG] OUT — verifies, prints the signer, and for
# clearsigned files writes ONLY the signed content to OUT (text outside the signed
# block is discarded, so it cannot be used to smuggle in a forged checksum).
gpg_verify() {
    local keyfile="$1" fpr="$2" mode="$3" file="$4" sig="$5" out="$6"
    local gh status primary
    gh="$(mktemp -d "${TMPDIR:-/tmp}/lks-gpg.XXXXXX")"
    chmod 700 "$gh"
    if ! gpg --homedir "$gh" --batch --quiet --import "$keyfile" 2>/dev/null; then
        rm -rf "$gh"
        lks_die "could not import OpenPGP key $keyfile"
    fi
    if [[ "$mode" == clearsign ]]; then
        status="$(gpg --homedir "$gh" --batch --status-fd 1 --output "$out" --yes --decrypt "$file" 2>/dev/null || true)"
    else
        status="$(gpg --homedir "$gh" --batch --status-fd 1 --verify "$sig" "$file" 2>/dev/null || true)"
        cp -f "$file" "$out"
    fi
    rm -rf "$gh"
    primary="$(printf '%s\n' "$status" | awk '$2 == "VALIDSIG" { print $12; exit }')"
    [[ -n "$primary" ]] || { rm -f "$out"; lks_die "OpenPGP signature verification FAILED for $file"; }
    if [[ -n "$fpr" && "${primary^^}" != "${fpr^^}" ]]; then
        rm -f "$out"
        lks_die "signature made by unexpected key $primary (expected $fpr)"
    fi
    lks_log "good OpenPGP signature on $(basename "$file") by primary key $primary"
}

port_in_use() {
    local p="$1"
    if command -v ss >/dev/null 2>&1; then
        [[ -n "$(ss -Hltn "sport = :$p" 2>/dev/null)" ]]
    else
        (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null
    fi
}

pick_port() {
    local p d used
    for ((p = 2222; p < 2322; p++)); do
        used=0
        for d in "$LKS_VM_DIR"/*/ssh_port; do
            [[ -r "$d" ]] || continue
            [[ "$(cat "$d")" == "$p" ]] && { used=1; break; }
        done
        [[ "$used" == 0 ]] || continue
        port_in_use "$p" && continue
        echo "$p"
        return 0
    done
    return 1
}

render_user_data() {   # TEMPLATE OUT HOSTNAME KEYFILE...
    local tmpl="$1" out="$2" host="$3"; shift 3
    local keys="" k line
    for k in "$@"; do
        [[ -r "$k" ]] || continue
        while IFS= read -r line || [[ -n "$line" ]]; do
            [[ "$line" =~ ^(ssh-|ecdsa-|sk-) ]] || continue
            keys+="      - ${line}"$'\n'
        done <"$k"
    done
    [[ -n "$keys" ]] || lks_die "no usable SSH public key found"
    local content
    content="$(<"$tmpl")"
    content="${content//@HOSTNAME@/$host}"
    content="${content//@SSH_AUTHORIZED_KEYS@/${keys%$'\n'}}"
    printf '%s\n' "$content" >"$out"
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
lks_log "VM name      : $NAME  ($VM_DIR)"
lks_log "distribution : $DISTRO_LABEL"
lks_log "image        : $IMG_URL"
lks_log "checksum     : $SUM_URL ($SUM_ALGO, signature: $SIG_MODE${KEY_FPR:+, key $KEY_FPR})"
lks_log "resources    : ${MEMORY} MiB RAM, $CPUS vCPU, ${DISK} GiB disk, accel=$ACCEL"
lks_log "firmware     : $([[ "$UEFI" == 1 ]] && echo "UEFI $OVMF_CODE (vars template $OVMF_VARS, $OVMF_FMT)" || echo "SeaBIOS")"
lks_log "secure boot  : $([[ "$SECURE_BOOT" == 1 ]] && echo "on (keys enrolled: $OVMF_ENROLLED)" || echo off)   tpm: $([[ "$TPM" == 1 ]] && echo "swtpm TPM 2.0" || echo none)"

# ---------------------------------------------------------------------------
# 1. Image download and verification
# ---------------------------------------------------------------------------
lks_run mkdir -p "$IMG_DIR/keys"
lks_run chmod 700 "$LKS_VM_DIR"

SUM_FILE="$IMG_DIR/$DISTRO.$(basename "${SUM_URL%%\?*}")"
VERIFIED_SUMS="$SUM_FILE.verified"
download "$SUM_URL" "$SUM_FILE"

if [[ "$SIG_MODE" != none ]]; then
    KEY_FILE="$IMG_DIR/keys/$DISTRO.asc"
    [[ "$LKS_DRY_RUN" == 1 || -s "$KEY_FILE" ]] || download "$KEY_URL" "$KEY_FILE"
    [[ "$LKS_DRY_RUN" != 1 || -s "$KEY_FILE" ]] || printf '[dry-run] download %s -> %s (once)\n' "$KEY_URL" "$KEY_FILE"
    if [[ "$SIG_MODE" == detached ]]; then
        download "$SIG_URL" "$SUM_FILE.sig"
    fi
    if [[ "$LKS_DRY_RUN" == 1 ]]; then
        printf '[dry-run] gpg --verify (%s) %s, require primary key %s\n' "$SIG_MODE" "$SUM_FILE" "${KEY_FPR:-<any key in $KEY_URL>}"
    else
        gpg_verify "$KEY_FILE" "$KEY_FPR" "$SIG_MODE" "$SUM_FILE" "$SUM_FILE.sig" "$VERIFIED_SUMS"
    fi
else
    lks_warn "$DISTRO_LABEL: the checksum file is not signed by the distribution; integrity relies on HTTPS to the official host"
    lks_run cp -f "$SUM_FILE" "$VERIFIED_SUMS"
fi

if [[ "$LKS_DRY_RUN" == 1 ]]; then
    EXPECTED="<${SUM_ALGO}-from-checksum-file>"
    BASE_IMG="$IMG_DIR/${IMG_FILE%.*}.<hash16>.qcow2"
    printf '[dry-run] %ssum check of the image against %s\n' "$SUM_ALGO" "$VERIFIED_SUMS"
    download "$IMG_URL" "$BASE_IMG"
else
    EXPECTED="$(checksum_for "$VERIFIED_SUMS" "$IMG_FILE")"
    [[ -n "$EXPECTED" ]] || lks_die "$IMG_FILE is not listed in $SUM_URL"
    BASE_IMG="$IMG_DIR/${IMG_FILE%.*}.${EXPECTED:0:16}.qcow2"
    if [[ -s "$BASE_IMG" ]]; then
        lks_log "using cached image $BASE_IMG (re-verifying)"
        target="$BASE_IMG"
    else
        target="$BASE_IMG.tmp"
        download "$IMG_URL" "$target"
    fi
    lks_log "verifying $SUM_ALGO of $(basename "$target")"
    ACTUAL="$("${SUM_ALGO}sum" "$target" | awk '{print $1}')"
    if [[ "${ACTUAL,,}" != "${EXPECTED,,}" ]]; then
        rm -f "$target"
        lks_die "checksum MISMATCH for $IMG_FILE (expected $EXPECTED, got $ACTUAL); file deleted"
    fi
    if [[ "$target" != "$BASE_IMG" ]]; then
        mv -f "$target" "$BASE_IMG"
        chmod 0444 "$BASE_IMG"
    fi
    lks_log "image verified: $SUM_ALGO $EXPECTED"
fi

# ---------------------------------------------------------------------------
# 2. VM directory, overlay disk, keys, seed ISO
# ---------------------------------------------------------------------------
lks_run mkdir -p "$VM_DIR"
lks_run chmod 700 "$VM_DIR"
lks_run qemu-img create -q -f qcow2 -F qcow2 -b "$BASE_IMG" "$VM_DIR/disk.qcow2" "${DISK}G"

# Per-VM key (no passphrase, lab only): ssh-vm.sh always works, even without an agent.
lks_run ssh-keygen -q -t ed25519 -N "" -C "lks-lab-$NAME" -f "$VM_DIR/id_ed25519"

USER_PUB=""
if [[ -n "$SSH_KEY" ]]; then
    [[ -r "$SSH_KEY" ]] || lks_die "--ssh-key $SSH_KEY is not readable"
    [[ "$SSH_KEY" == *.pub ]] || lks_warn "--ssh-key should point to a PUBLIC key (*.pub)"
    USER_PUB="$SSH_KEY"
else
    for k in "$HOME/.ssh/id_ed25519.pub" "$HOME/.ssh/id_ecdsa.pub" "$HOME/.ssh/id_rsa.pub"; do
        [[ -r "$k" ]] && { USER_PUB="$k"; break; }
    done
fi
[[ -n "$USER_PUB" ]] && lks_log "authorizing your public key $USER_PUB for user lab"

TMPL_DIR="$SCRIPT_DIR/cloud-init"
INSTANCE_ID="lks-$NAME-$(date +%s)"
if [[ "$LKS_DRY_RUN" == 1 ]]; then
    printf '[dry-run] render %s -> %s/user-data (user lab, keys: %s)\n' \
        "$TMPL_DIR/user-data.tmpl" "$VM_DIR" "$VM_DIR/id_ed25519.pub${USER_PUB:+ $USER_PUB}"
    printf '[dry-run] render %s -> %s/meta-data (instance-id %s)\n' "$TMPL_DIR/meta-data.tmpl" "$VM_DIR" "$INSTANCE_ID"
else
    render_user_data "$TMPL_DIR/user-data.tmpl" "$VM_DIR/user-data" "$NAME" \
        "$VM_DIR/id_ed25519.pub" ${USER_PUB:+"$USER_PUB"}
    md="$(<"$TMPL_DIR/meta-data.tmpl")"
    md="${md//@INSTANCE_ID@/$INSTANCE_ID}"
    md="${md//@HOSTNAME@/$NAME}"
    printf '%s\n' "$md" >"$VM_DIR/meta-data"
    # Catch template mistakes before booting (cloud-init silently ignores bad YAML).
    if command -v python3 >/dev/null 2>&1 && python3 -I -c 'import yaml' 2>/dev/null; then
        python3 -I -c 'import sys, yaml; yaml.safe_load(open(sys.argv[1]))' "$VM_DIR/user-data" \
            || lks_die "rendered $VM_DIR/user-data is not valid YAML"
    fi
fi

ISO_TOOL="$(pick_iso_tool || echo genisoimage)"
case "$ISO_TOOL" in
    cloud-localds)
        lks_run cloud-localds "$VM_DIR/seed.iso" "$VM_DIR/user-data" "$VM_DIR/meta-data" ;;
    xorriso)
        lks_run xorriso -as mkisofs -quiet -output "$VM_DIR/seed.iso" -volid cidata -joliet -rock \
            "$VM_DIR/user-data" "$VM_DIR/meta-data" ;;
    *)  # genisoimage and mkisofs share this syntax
        lks_run "$ISO_TOOL" -quiet -output "$VM_DIR/seed.iso" -volid cidata -joliet -rock \
            "$VM_DIR/user-data" "$VM_DIR/meta-data" ;;
esac

# ---------------------------------------------------------------------------
# 3. Firmware variables and TPM
# ---------------------------------------------------------------------------
VARS_FILE=""
if [[ "$UEFI" == 1 ]]; then
    VARS_FILE="$VM_DIR/OVMF_VARS.$OVMF_FMT"
    lks_run cp -f "$OVMF_VARS" "$VARS_FILE"
    lks_run chmod 0600 "$VARS_FILE"
fi

if [[ "$TPM" == 1 ]]; then
    lks_run mkdir -p "$VM_DIR/tpm"
    lks_run chmod 700 "$VM_DIR/tpm"
    # swtpm creates a fresh TPM 2.0 state on first start. We deliberately do not run
    # swtpm_setup --create-ek-cert: as a normal user it writes a local CA under
    # ~/.config, outside the VM directory. The TPM therefore has no EK certificate,
    # which is fine for measured boot, IMA and sealing exercises.
fi

# ---------------------------------------------------------------------------
# 4. QEMU command line (also written to start.sh to restart a stopped VM)
# ---------------------------------------------------------------------------
SSH_PORT="$(pick_port || true)"
[[ -n "$SSH_PORT" ]] || lks_die "no free localhost port in 2222-2321"

MACHINE="q35,accel=$ACCEL"
[[ "$OVMF_SMM" == 1 ]] && MACHINE+=",smm=on"

QEMU=(
    "$QEMU_BIN"
    -name "lks-$NAME,process=lks-$NAME"
    -machine "$MACHINE"
    -cpu "$CPU_MODEL"
    -smp "$CPUS"
    -m "$MEMORY"
    -nodefaults
    -display none
    -vga none
    -device virtio-rng-pci
    -drive "if=virtio,file=$VM_DIR/disk.qcow2,format=qcow2,discard=unmap"
    -drive "if=virtio,file=$VM_DIR/seed.iso,format=raw,readonly=on"
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22"
    -device "virtio-net-pci,netdev=net0"
    -serial "file:$VM_DIR/console.log"
    -monitor "unix:$VM_DIR/monitor.sock,server,nowait"
    -pidfile "$VM_DIR/qemu.pid"
    -daemonize
)
if [[ "$UEFI" == 1 ]]; then
    if [[ "$OVMF_SMM" == 1 ]]; then
        QEMU+=(-global "driver=cfi.pflash01,property=secure,value=on"
               -global ICH9-LPC.disable_s3=1)
    fi
    QEMU+=(-drive "if=pflash,unit=0,format=$OVMF_FMT,readonly=on,file=$OVMF_CODE"
           -drive "if=pflash,unit=1,format=$OVMF_FMT,file=$VARS_FILE")
fi
if [[ "$TPM" == 1 ]]; then
    QEMU+=(-chardev "socket,id=chrtpm,path=$VM_DIR/swtpm.sock"
           -tpmdev "emulator,id=tpm0,chardev=chrtpm"
           -device "tpm-tis,tpmdev=tpm0")
fi

SWTPM=(swtpm socket --tpm2
       --tpmstate "dir=$VM_DIR/tpm"
       --ctrl "type=unixio,path=$VM_DIR/swtpm.sock"
       --log "file=$VM_DIR/swtpm.log,level=1"
       --pid "file=$VM_DIR/swtpm.pid"
       --daemon)

write_start_script() {
    {
        printf '#!/usr/bin/env bash\n'
        printf '# Restart the stopped lab VM %s (generated by create-vm.sh).\n' "$NAME"
        printf 'set -euo pipefail\n'
        printf 'cd %q\n' "$VM_DIR"
        if [[ "$TPM" == 1 ]]; then
            printf '%q ' "${SWTPM[@]}"; printf '\n'
            # shellcheck disable=SC2016  # literal loop written into start.sh
            printf 'for _ in $(seq 50); do [[ -S %q ]] && break; sleep 0.1; done\n' "$VM_DIR/swtpm.sock"
        fi
        printf '%q ' "${QEMU[@]}"; printf '\n'
    } >"$VM_DIR/start.sh"
    chmod 0700 "$VM_DIR/start.sh"
}

if [[ "$LKS_DRY_RUN" == 1 ]]; then
    [[ "$TPM" == 1 ]] && printf '[dry-run] %s\n' "${SWTPM[*]}"
    printf '[dry-run] %s\n' "${QEMU[*]}"
    printf '[dry-run] record ssh_port=%s in %s/ssh_port; write %s/vm.env and start.sh\n' "$SSH_PORT" "$VM_DIR" "$VM_DIR"
    lks_log "dry run complete: nothing was downloaded, created or started"
    exit 0
fi

echo "$SSH_PORT" >"$VM_DIR/ssh_port"
{
    printf 'NAME=%q\nDISTRO=%q\nDISTRO_LABEL=%q\nIMAGE=%q\nIMAGE_URL=%q\nIMAGE_%s=%q\n' \
        "$NAME" "$DISTRO" "$DISTRO_LABEL" "$BASE_IMG" "$IMG_URL" "${SUM_ALGO^^}" "$EXPECTED"
    printf 'SSH_PORT=%q\nMEMORY=%q\nCPUS=%q\nDISK=%q\nACCEL=%q\n' "$SSH_PORT" "$MEMORY" "$CPUS" "$DISK" "$ACCEL"
    printf 'UEFI=%q\nSECURE_BOOT=%q\nTPM=%q\nOVMF_CODE=%q\nCREATED=%q\n' \
        "$UEFI" "$SECURE_BOOT" "$TPM" "$OVMF_CODE" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} >"$VM_DIR/vm.env"
write_start_script

if [[ "$TPM" == 1 ]]; then
    "${SWTPM[@]}"
    for _ in $(seq 50); do [[ -S "$VM_DIR/swtpm.sock" ]] && break; sleep 0.1; done
    [[ -S "$VM_DIR/swtpm.sock" ]] || lks_die "swtpm did not create $VM_DIR/swtpm.sock (see $VM_DIR/swtpm.log)"
fi

[[ "$LKS_VERBOSE" == 1 ]] && printf '[run] %s\n' "${QEMU[*]}" >&2
if ! "${QEMU[@]}"; then
    [[ -r "$VM_DIR/swtpm.pid" ]] && kill "$(cat "$VM_DIR/swtpm.pid")" 2>/dev/null || true
    lks_die "QEMU failed to start (VM files kept in $VM_DIR; remove with destroy-vm.sh $NAME)"
fi
lks_log "QEMU started (pid $(cat "$VM_DIR/qemu.pid")), SSH forwarded on 127.0.0.1:$SSH_PORT"

# ---------------------------------------------------------------------------
# 5. Wait for SSH and cloud-init
# ---------------------------------------------------------------------------
if [[ "$WAIT" == 0 ]]; then
    lks_log "not waiting; connect later with: $SCRIPT_DIR/ssh-vm.sh $NAME"
    exit 0
fi

timeout_s=300
[[ "$ACCEL" == kvm ]] || timeout_s=1800
SSH_OPTS=(-q -p "$SSH_PORT" -i "$VM_DIR/id_ed25519" -o IdentitiesOnly=yes
          -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$VM_DIR/known_hosts"
          -o ConnectTimeout=5 -o BatchMode=yes -o LogLevel=ERROR)
lks_log "waiting up to ${timeout_s}s for SSH (console log: $VM_DIR/console.log)"
start=$SECONDS
until ssh "${SSH_OPTS[@]}" lab@127.0.0.1 true 2>/dev/null; do
    if ! kill -0 "$(cat "$VM_DIR/qemu.pid" 2>/dev/null || echo 0)" 2>/dev/null; then
        lks_die "QEMU exited during boot; see $VM_DIR/console.log"
    fi
    (( SECONDS - start < timeout_s )) || lks_die "timed out waiting for SSH; see $VM_DIR/console.log"
    sleep 5
done
lks_log "SSH is up after $((SECONDS - start))s; waiting for cloud-init to finish"
rc=0
ssh "${SSH_OPTS[@]}" lab@127.0.0.1 'cloud-init status --wait >/dev/null 2>&1' || rc=$?
case "$rc" in
    0) lks_log "cloud-init finished" ;;
    2) lks_warn "cloud-init finished with recoverable errors (run: ssh-vm.sh $NAME cloud-init status --long)" ;;
    *) lks_warn "cloud-init status returned $rc (run: ssh-vm.sh $NAME cloud-init status --long)" ;;
esac

lks_log "VM '$NAME' is ready:"
lks_log "  $SCRIPT_DIR/ssh-vm.sh $NAME                 # interactive shell as 'lab'"
lks_log "  $SCRIPT_DIR/ssh-vm.sh $NAME uname -r        # run one command"
lks_log "  $SCRIPT_DIR/destroy-vm.sh $NAME             # stop and delete the VM"
