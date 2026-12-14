#!/usr/bin/env bash
# Download Linux 6.12.y, verify it, apply the enforcer series and build.
# Runs as an unprivileged user; never installs or boots anything.
#
#   scripts/fetch-verify-build.sh WORKDIR [6.12.SUBLEVEL] [vmlinux|bzImage|enforcer]
#
# The default target "enforcer" builds only security/enforcer/ (W=1).
set -euo pipefail

work=${1:?usage: $0 WORKDIR [6.12.N] [enforcer|vmlinux|bzImage]}
ver=${2:-6.12.121}
target=${3:-enforcer}
here=$(cd "$(dirname "$0")/.." && pwd)
cdn=https://cdn.kernel.org/pub/linux/kernel/v6.x
tarball=linux-$ver.tar.xz
src=$work/linux-$ver
out=$work/build-$ver

case $ver in
6.12.*) ;;
*) echo "this series is pinned to 6.12.y; got $ver" >&2; exit 2 ;;
esac

mkdir -p "$work"
cd "$work"

# 1. Fetch and verify: the signed checksum list, then the tarball.
export GNUPGHOME="$work/gnupg"
mkdir -p "$GNUPGHOME"
chmod 700 "$GNUPGHOME"
[ -f sha256sums.asc ] || curl -fsSLO "$cdn/sha256sums.asc"
# The checksum list is signed by the kernel.org checksum autosigner.
# WKD retrieval is trust-on-first-use: compare the fingerprint with
# https://www.kernel.org/signature.html before trusting it.
gpg --batch --auto-key-locate clear,wkd --locate-keys autosigner@kernel.org >/dev/null
gpg --batch --verify sha256sums.asc
[ -f "$tarball" ] || curl -fsSLO "$cdn/$tarball"
grep " $tarball\$" sha256sums.asc | sha256sum -c -

# 2. Extract and apply.
if [ ! -d "$src" ]; then
	tar -xf "$tarball"
	(cd "$src" && for p in "$here"/patches/*.patch; do
		patch -p1 --forward --quiet < "$p"
	done)
fi

# 3. Configure: defconfig + enforcer. CONFIG_LSM must be set explicitly:
#    olddefconfig keeps an existing CONFIG_LSM string even when the Kconfig
#    default changes.
mkdir -p "$out"
make -C "$src" O="$out" defconfig
"$src"/scripts/config --file "$out/.config" \
	--enable SECURITY --enable SECURITYFS --enable SECURITY_NETWORK \
	--enable AUDIT --enable SECURITY_ENFORCER \
	--set-str LSM "landlock,lockdown,yama,loadpin,safesetid,selinux,smack,tomoyo,apparmor,ipe,enforcer,bpf"
make -C "$src" O="$out" olddefconfig
grep -q '^CONFIG_SECURITY_ENFORCER=y' "$out/.config"

# 4. Build.
jobs=$(nproc)
case $target in
enforcer) make -C "$src" O="$out" W=1 security/enforcer/ ;;
vmlinux)  make -C "$src" O="$out" -j"$jobs" vmlinux ;;
bzImage)  make -C "$src" O="$out" -j"$jobs" bzImage ;;
*) echo "unknown target $target" >&2; exit 2 ;;
esac
echo "done: $out"
