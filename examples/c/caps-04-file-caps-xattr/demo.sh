#!/usr/bin/env bash
# demo.sh - namespaced (v3) file capabilities, end to end, without root.
#
# 1. copy /bin/grep into a private temp dir (a file we own);
# 2. from inside `unshare -Ur`, write cap_net_raw+ep (the kernel converts
#    the v2 blob into a v3 blob with rootid = our host uid);
# 3. show that the capability is honored only when the binary is executed
#    in a user namespace whose uid 0 maps to that rootid, and never on the
#    host. SECBIT_NOROOT is set so that "uid 0 in the namespace" does not
#    grant the full root set and hide the effect.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

cp /bin/grep "$tmp/grep_caps"
cp /bin/grep "$tmp/grep_plain"

"$here/filecaps" --set-userns "$tmp/grep_caps"
echo "--- host view of the same xattr:"
"$here/filecaps" "$tmp/grep_caps"

show() { "$1" -E '^Cap(Prm|Eff)' /proc/self/status | tr '\n' ' '; echo; }

echo "--- executed on the host (init user namespace):"
printf '  grep_caps : '; show "$tmp/grep_caps"
echo "--- executed in a new userns (0 -> $(id -u)) with SECBIT_NOROOT:"
printf '  grep_caps : '
unshare -Ur setpriv --securebits +noroot "$tmp/grep_caps" \
	-E '^Cap(Prm|Eff)' /proc/self/status | tr '\n' ' '; echo
printf '  grep_plain: '
unshare -Ur setpriv --securebits +noroot "$tmp/grep_plain" \
	-E '^Cap(Prm|Eff)' /proc/self/status | tr '\n' ' '; echo
