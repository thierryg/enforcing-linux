#!/usr/bin/env bash
# sign-module.sh: sign a Linux kernel module (.ko, .ko.zst, .ko.xz, .ko.gz) with the
# kernel's own scripts/sign-file, then check the appended signature.
#
# Part of "Linux Kernel Security & System Hardening", chapter 17 (docs/17-secure-boot/).
#
# SAFETY MODEL
#   * DRY-RUN BY DEFAULT. Without --apply, nothing is written. The script only checks
#     its inputs and prints the commands it would run.
#   * It never loads a module, never enrolls a key (MOK/db), never touches EFI variables
#     or the TPM, and never needs root. Enrolling the certificate is a separate,
#     deliberate step (see the hint printed at the end, and 17.4 in the chapter).
#   * The module is signed into a NEW file (default: <name>.signed.ko[.ext]), unless
#     --in-place is given.
#
# Exit codes: 0 success, 1 runtime error, 2 usage error.
set -euo pipefail

readonly PROG="${0##*/}"
readonly MAGIC='~Module signature appended~'
readonly MAGIC_LEN=28   # strlen(MAGIC) + '\n'
readonly SIGINFO_LEN=12 # sizeof(struct module_signature), include/linux/module_signature.h

APPLY=0
IN_PLACE=0
FORCE=0
HASH="sha256"
KEY=""
CERT=""
OUTPUT=""
SIGN_FILE=""
GEN_KEY_DIR=""
GEN_KEY_CN="Lab module signing key (throwaway)"
MODULE=""
TMPDIR_CREATED=""

usage() {
	cat <<EOF
Usage:
  $PROG [options] --key KEY.pem --cert CERT.der MODULE.ko[.zst|.xz|.gz]
  $PROG [options] --gen-key DIR

Sign a kernel module with scripts/sign-file. Dry-run unless --apply is given.

Options:
  --apply              Really write files (default: dry-run, print only).
  --key PATH           Private key (PEM) or PKCS#11 URI ("pkcs11:...").
                       A passphrase can be passed in KBUILD_SIGN_PIN.
  --cert PATH          X.509 certificate matching the key (DER or PEM).
  --hash ALGO          Digest: sha256 (default), sha384, sha512 (also sha3-256/384/512 with
                       kernels >= 6.7 [VERIFY: sha3 module signing version]).
  --output PATH        Where to write the signed module (default: NAME.signed.ko[.ext]).
  --in-place           Replace MODULE itself (mutually exclusive with --output).
  --force              Re-sign a module that already has a signature (the old one is stripped).
  --sign-file PATH     sign-file binary (default: /usr/lib/modules/\$(uname -r)/build/scripts/sign-file,
                       then /usr/src/linux-headers-\$(uname -r)/scripts/sign-file).
  --gen-key DIR        Create a throwaway RSA-4096 key and DER certificate in DIR,
                       using the same X.509 extensions as the kernel's certs/default_x509.genkey.
  --cn NAME            Common Name for --gen-key.
  -h, --help           This help.

Examples:
  $PROG --gen-key ./keys --apply
  $PROG --key ./keys/signing_key.pem --cert ./keys/signing_key.x509 hello.ko            # dry-run
  $PROG --key ./keys/signing_key.pem --cert ./keys/signing_key.x509 hello.ko --apply    # sign
EOF
}

log()  { printf '[%s] %s\n' "$PROG" "$*"; }
warn() { printf '[%s] WARNING: %s\n' "$PROG" "$*" >&2; }
die()  { printf '[%s] ERROR: %s\n' "$PROG" "$*" >&2; exit 1; }
usage_die() { printf '[%s] ERROR: %s\n' "$PROG" "$*" >&2; usage >&2; exit 2; }

# Print a command; run it only in --apply mode.
run() {
	if (( APPLY )); then
		log "run: $*"
		"$@"
	else
		log "dry-run: would run: $*"
	fi
}

cleanup() {
	if [[ -n "$TMPDIR_CREATED" && -d "$TMPDIR_CREATED" ]]; then
		rm -rf -- "$TMPDIR_CREATED"
	fi
}
trap cleanup EXIT

need() { command -v "$1" >/dev/null 2>&1 || die "required tool not found: $1"; }

parse_args() {
	while (( $# )); do
		case "$1" in
			--apply) APPLY=1 ;;
			--in-place) IN_PLACE=1 ;;
			--force) FORCE=1 ;;
			--key) KEY="${2:?--key needs a value}"; shift ;;
			--cert) CERT="${2:?--cert needs a value}"; shift ;;
			--hash) HASH="${2:?--hash needs a value}"; shift ;;
			--output) OUTPUT="${2:?--output needs a value}"; shift ;;
			--sign-file) SIGN_FILE="${2:?--sign-file needs a value}"; shift ;;
			--gen-key) GEN_KEY_DIR="${2:?--gen-key needs a value}"; shift ;;
			--cn) GEN_KEY_CN="${2:?--cn needs a value}"; shift ;;
			-h|--help) usage; exit 0 ;;
			--) shift; break ;;
			-*) usage_die "unknown option: $1" ;;
			*) [[ -z "$MODULE" ]] || usage_die "only one module per invocation"; MODULE="$1" ;;
		esac
		shift
	done
	if (( $# )); then
		[[ -z "$MODULE" && $# -eq 1 ]] || usage_die "only one module per invocation"
		MODULE="$1"
	fi
}

gen_key() {
	need openssl
	local dir="$1"
	local cfg="$dir/x509.genkey"
	log "generating a throwaway signing key in $dir (CN=\"$GEN_KEY_CN\")"
	if [[ -e "$dir/signing_key.pem" ]]; then
		die "$dir/signing_key.pem already exists; refusing to overwrite a key"
	fi
	if (( ! APPLY )); then
		log "dry-run: would create $cfg, $dir/signing_key.pem (mode 0600) and $dir/signing_key.x509 (DER)"
		log "dry-run: would run: openssl req -new -nodes -utf8 -sha256 -days 365 -batch -x509 -config $cfg -outform DER -out $dir/signing_key.x509 -keyout $dir/signing_key.pem"
		return 0
	fi
	mkdir -p -- "$dir"
	chmod 0700 -- "$dir"
	# Same extensions as the kernel's certs/default_x509.genkey.
	cat >"$cfg" <<EOF
[ req ]
default_bits = 4096
distinguished_name = req_distinguished_name
prompt = no
string_mask = utf8only
x509_extensions = myexts

[ req_distinguished_name ]
CN = $GEN_KEY_CN

[ myexts ]
basicConstraints=critical,CA:FALSE
keyUsage=digitalSignature
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF
	( umask 077
	  openssl req -new -nodes -utf8 -sha256 -days 365 -batch -x509 \
		-config "$cfg" -outform DER -out "$dir/signing_key.x509" \
		-keyout "$dir/signing_key.pem" ) || die "openssl req failed"
	log "created $dir/signing_key.pem and $dir/signing_key.x509"
	openssl x509 -inform DER -in "$dir/signing_key.x509" -noout -subject -fingerprint -sha256 || true
	log "NOTE: this key is for lab use only. Keep production keys in an HSM or a PKCS#11 token."
}

find_sign_file() {
	if [[ -n "$SIGN_FILE" ]]; then
		[[ -x "$SIGN_FILE" ]] || die "sign-file not executable: $SIGN_FILE"
		return 0
	fi
	local rel cand
	rel="$(uname -r)"
	for cand in "/usr/lib/modules/$rel/build/scripts/sign-file" \
		    "/lib/modules/$rel/build/scripts/sign-file" \
		    "/usr/src/linux-headers-$rel/scripts/sign-file" \
		    "/usr/src/kernels/$rel/scripts/sign-file"; do
		if [[ -x "$cand" ]]; then SIGN_FILE="$cand"; return 0; fi
	done
	die "scripts/sign-file not found; install the kernel headers/devel package or pass --sign-file"
}

# has_signature FILE: true if FILE ends with the module signature magic.
has_signature() {
	local f="$1" size
	size=$(stat -c %s -- "$f")
	(( size > MAGIC_LEN )) || return 1
	[[ "$(tail -c "$MAGIC_LEN" -- "$f" | head -c $((MAGIC_LEN - 1)))" == "$MAGIC" ]]
}

# strip_signature FILE: remove an appended signature. Layout at the end of the file:
#   [PKCS#7 blob (sig_len bytes)][struct module_signature (12 bytes)][MAGIC "\n" (28 bytes)]
# struct module_signature = { u8 algo, hash, id_type, signer_len, key_id_len, __pad[3]; __be32 sig_len; }
strip_signature() {
	local f="$1" size sig_len keep
	size=$(stat -c %s -- "$f")
	sig_len=$(tail -c $((MAGIC_LEN + 4)) -- "$f" | head -c 4 | od -An -tu1 | \
		awk '{ printf "%d", (($1 * 256 + $2) * 256 + $3) * 256 + $4 }')
	keep=$((size - MAGIC_LEN - SIGINFO_LEN - sig_len))
	(( sig_len > 0 && keep > 0 )) || die "corrupt signature trailer in $f (sig_len=$sig_len)"
	log "stripping existing signature ($sig_len-byte PKCS#7 blob) from working copy"
	truncate -s "$keep" -- "$f"
}

check_inputs() {
	[[ -f "$MODULE" ]] || die "module not found: $MODULE"
	[[ -n "$KEY" ]] || usage_die "--key is required"
	[[ -n "$CERT" ]] || usage_die "--cert is required"
	if [[ "$KEY" != pkcs11:* ]]; then
		[[ -r "$KEY" ]] || die "key not readable: $KEY"
		local mode
		mode=$(stat -c %a -- "$KEY")
		if (( (8#$mode & 8#077) != 0 )); then
			warn "private key $KEY is group/world accessible (mode $mode); use chmod 600"
		fi
	fi
	[[ -r "$CERT" ]] || die "certificate not readable: $CERT"
	case "$HASH" in
		sha256|sha384|sha512|sha3-256|sha3-384|sha3-512) ;;
		sha1|sha224) die "refusing weak or deprecated digest $HASH (SHA-1 module signing is deprecated; removed from Kconfig and sign-file in 7.0)" ;;
		*) die "unsupported digest: $HASH" ;;
	esac
	(( IN_PLACE == 0 || ${#OUTPUT} == 0 )) || usage_die "--in-place and --output are mutually exclusive"
	need openssl
	need modinfo
}

# Print the certificate and make sure it is usable for code signing.
inspect_cert() {
	local fmt=DER
	if ! openssl x509 -inform DER -in "$CERT" -noout >/dev/null 2>&1; then
		openssl x509 -inform PEM -in "$CERT" -noout >/dev/null 2>&1 \
			|| die "$CERT is neither a DER nor a PEM X.509 certificate"
		fmt=PEM
	fi
	log "certificate ($fmt):"
	openssl x509 -inform "$fmt" -in "$CERT" -noout -subject -enddate -fingerprint -sha256 | sed 's/^/    /'
	if ! openssl x509 -inform "$fmt" -in "$CERT" -noout -checkend 0 >/dev/null; then
		warn "certificate has expired (the kernel does not check X.509 validity dates for module signatures, but your policy should)"
	fi
	if [[ "$KEY" != pkcs11:* ]]; then
		local kpub cpub
		kpub=$(openssl pkey -in "$KEY" -pubout 2>/dev/null | sha256sum) || die "cannot read private key $KEY (wrong passphrase?)"
		cpub=$(openssl x509 -inform "$fmt" -in "$CERT" -noout -pubkey | sha256sum)
		[[ "$kpub" == "$cpub" ]] || die "key and certificate do not match"
		log "key and certificate match"
	fi
}

main() {
	parse_args "$@"

	if (( APPLY )); then log "mode: APPLY (files will be written)"; else log "mode: DRY-RUN (nothing is written; add --apply)"; fi

	if [[ -n "$GEN_KEY_DIR" ]]; then
		gen_key "$GEN_KEY_DIR"
		[[ -n "$MODULE" ]] || exit 0
	fi
	[[ -n "$MODULE" ]] || usage_die "no module given"

	check_inputs
	find_sign_file
	log "sign-file: $SIGN_FILE"
	inspect_cert

	# Work out the compression and the output name.
	local base ext=""
	base="${MODULE##*/}"
	case "$base" in
		*.ko) ext="" ;;
		*.ko.zst) ext=".zst"; need zstd ;;
		*.ko.xz) ext=".xz"; need xz ;;
		*.ko.gz) ext=".gz"; need gzip ;;
		*) die "not a kernel module name (*.ko[.zst|.xz|.gz]): $base" ;;
	esac
	if (( IN_PLACE )); then
		OUTPUT="$MODULE"
	elif [[ -z "$OUTPUT" ]]; then
		OUTPUT="${MODULE%.ko"$ext"}.signed.ko$ext"
	fi
	log "module: $MODULE -> $OUTPUT (digest $HASH)"

	TMPDIR_CREATED=$(mktemp -d "${TMPDIR:-/tmp}/sign-module.XXXXXX")
	local work="$TMPDIR_CREATED/module.ko"
	case "$ext" in
		"") cp -- "$MODULE" "$work" ;;
		.zst) zstd -q -d -c -- "$MODULE" >"$work" ;;
		.xz) xz -d -c -- "$MODULE" >"$work" ;;
		.gz) gzip -d -c -- "$MODULE" >"$work" ;;
	esac
	[[ "$(head -c 4 -- "$work" | od -An -c | tr -d ' ')" == '177ELF' ]] || die "$MODULE is not an ELF object"
	modinfo -F vermagic "$work" >/dev/null 2>&1 || warn "no .modinfo/vermagic found; is this really a kernel module?"
	log "vermagic: $(modinfo -F vermagic "$work" 2>/dev/null || echo unknown)"

	if has_signature "$work"; then
		log "module is already signed by: $(modinfo -F signer "$work" 2>/dev/null || echo unknown)"
		(( FORCE )) || die "refusing to re-sign without --force"
		strip_signature "$work"
	fi

	if (( ! APPLY )); then
		log "dry-run: would run: $SIGN_FILE $HASH $KEY $CERT <decompressed copy> && write $OUTPUT"
		log "dry-run complete; inputs look valid. Re-run with --apply to sign."
		exit 0
	fi

	"$SIGN_FILE" "$HASH" "$KEY" "$CERT" "$work" || die "sign-file failed"
	has_signature "$work" || die "signature magic missing after sign-file"

	case "$ext" in
		"") run cp -- "$work" "$OUTPUT" ;;
		.zst) zstd -q -f -19 -o "$OUTPUT" -- "$work" ;;
		.xz) xz -c --check=crc32 -- "$work" >"$OUTPUT" ;; # the kernel's xz decompressor wants CRC32
		.gz) gzip -9 -n -c -- "$work" >"$OUTPUT" ;;
	esac

	log "signed. Trailer and metadata:"
	tail -c "$MAGIC_LEN" -- "$work" | od -An -c | sed 's/^/    /'
	printf '    signer:      %s\n' "$(modinfo -F signer "$work")"
	printf '    sig_key:     %s\n' "$(modinfo -F sig_key "$work")"
	printf '    sig_hashalgo:%s\n' " $(modinfo -F sig_hashalgo "$work")"
	cat <<EOF

Next steps (NOT done by this script):
  * For the kernel to trust this signature, the certificate must be in a trusted keyring:
    built in (.builtin_trusted_keys), enrolled as a MOK (.platform/.machine via shim), or in db.
    [ROOT REQUIRED: MOK enrollment changes firmware state]  mokutil --import ${CERT}
    then confirm in MokManager at the next boot. [LAB ONLY] on a disposable machine.
  * With module.sig_enforce=1 or kernel lockdown (Secure Boot), unsigned or untrusted
    modules are rejected with EKEYREJECTED / "Key was rejected by service".
EOF
}

main "$@"
