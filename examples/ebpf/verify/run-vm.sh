#!/usr/bin/env bash
# run-vm.sh — load and test every eBPF example inside a disposable QEMU VM.
#
# Why a VM: loading a BPF program needs CAP_BPF (and the lab host runs with
# kernel.unprivileged_bpf_disabled=2), and attaching XDP/tc/cgroup programs
# changes kernel state. The guest boots the SAME kernel image as the host
# (downloaded from the distribution archive, no root needed), so the in-kernel
# verifier that judges the programs is the one that would judge them on the
# host. Nothing is loaded into or attached on the host kernel.
#
# Usage: ./run-vm.sh [-k VMLINUZ] [-o LOGFILE] [-t TIMEOUT_S] [-f REGEX]
#   -k  kernel image to boot (default: fetch linux-image-unsigned-$(uname -r)
#       with `apt-get download` into the cache; Debian/Ubuntu only)
#   -o  serial console log (default: ./out/vm-<timestamp>.log)
#   -t  QEMU timeout in seconds (default 300)
#   -f  only include example directories whose name matches REGEX
#       (default: every examples/ebpf/*/ directory with a *.bpf.o)
# Environment: LKS_VM_CACHE (default ${XDG_CACHE_HOME:-~/.cache}/lks-ebpf-vm)
#              LKS_VM_EXTRA  optional directory copied to /extra in the guest;
#                            /extra/run.sh is executed after the built-in tests
#                            (used for the Rust/libbpf-rs loader test)
#
# Requirements: qemu-system-x86_64 (KVM used when /dev/kvm is writable, TCG
# otherwise), busybox-static (/bin/busybox must be a static binary), cpio,
# gzip, and `make` already run in examples/ebpf (objects + verify/vmtest).
# Exit status: 0 if the guest reported zero failures, 1 otherwise.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ebpf=$(cd "$here/.." && pwd)
kver=$(uname -r)
cache=${LKS_VM_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/lks-ebpf-vm}
kernel=""
timeout_s=300
filter='.*'
log="$here/out/vm-$(date +%Y%m%d-%H%M%S).log"

while getopts "k:o:t:f:h" opt; do
	case $opt in
	k) kernel=$OPTARG ;;
	o) log=$OPTARG ;;
	t) timeout_s=$OPTARG ;;
	f) filter=$OPTARG ;;
	*) sed -n '2,25p' "$0"; exit 2 ;;
	esac
done

tmp="" stage=""
cleanup() { rm -rf "${tmp:-/nonexistent}" "${stage:-/nonexistent}" "${stage:+$stage.cpio.gz}"; }
trap cleanup EXIT
die() { echo "run-vm.sh: $*" >&2; exit 1; }
command -v qemu-system-x86_64 >/dev/null || die "qemu-system-x86_64 not installed"
command -v cpio >/dev/null || die "cpio not installed"
[[ -x $here/vmtest ]] || die "build first: make -C $ebpf"
busybox=$(command -v busybox || true)
[[ -n $busybox ]] || die "busybox not installed (Debian/Ubuntu: busybox-static)"
if ldd "$busybox" >/dev/null 2>&1; then
	die "$busybox is dynamically linked; install busybox-static"
fi

# 1. Kernel image (unprivileged download; the .deb is only unpacked, never installed).
if [[ -z $kernel ]]; then
	kernel="$cache/vmlinuz-$kver"
	if [[ ! -f $kernel ]]; then
		command -v apt-get >/dev/null || die "no -k given and apt-get unavailable"
		mkdir -p "$cache"
		tmp=$(mktemp -d)
		( cd "$tmp" && apt-get download "linux-image-unsigned-$kver" >/dev/null 2>&1 ) \
			|| ( cd "$tmp" && apt-get download "linux-image-$kver" >/dev/null ) \
			|| die "cannot download a kernel image package for $kver"
		dpkg-deb -x "$tmp"/linux-image-*.deb "$tmp/x"
		cp "$tmp/x/boot/vmlinuz-$kver" "$kernel"
		chmod 0600 "$kernel"
	fi
fi
[[ -r $kernel ]] || die "kernel image $kernel not readable"

# 2. initramfs: static busybox + static vmtest + every compiled BPF object.
stage=$(mktemp -d)
mkdir -p "$stage"/{bin,obj,proc,sys,dev,tmp,run}
cp "$busybox" "$stage/bin/busybox"
cp "$here/vmtest" "$stage/bin/vmtest"
nobj=0
while IFS= read -r -d '' o; do
	d=$(basename "$(dirname "$o")")
	[[ $d =~ $filter ]] || continue
	cp "$o" "$stage/obj/${d}__$(basename "$o")"
	nobj=$((nobj + 1))
done < <(find "$ebpf" -mindepth 2 -maxdepth 2 -name '*.bpf.o' -not -path '*/verify/*' -print0)
(( nobj > 0 )) || die "no *.bpf.o found; run make in $ebpf first"

if [[ -n ${LKS_VM_EXTRA:-} ]]; then
	[[ -f $LKS_VM_EXTRA/run.sh ]] || die "LKS_VM_EXTRA must contain run.sh"
	cp -r "$LKS_VM_EXTRA" "$stage/extra"
fi

# Optional attach-and-trigger smoke tests for tracing objects (if present).
# trace-06 is load-tested only: it reports opens matching a .rodata prefix
# that only its own loader sets.
cat > "$stage/attach-tests" <<'EOF'
trace-01-exec__trace_exec.bpf.o /bin/true
trace-02-connect__trace_connect.bpf.o nc -w 1 127.0.0.1 9
trace-05-cred-change__trace_cred.bpf.o vmtest setuid
trace-03-drop-reasons__drop_reasons.bpf.o nc -u -w 1 127.0.0.1 9
trace-07-error-injection-demo__errinj.bpf.o unshare -U true
EOF

cat > "$stage/init" <<'EOF'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs dev /dev 2>/dev/null
mount -t bpf bpf /sys/fs/bpf
mount -t cgroup2 cgroup2 /sys/fs/cgroup
mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null
ip link set lo up
ip addr add 192.0.2.1/32 dev lo
ip addr add 198.51.100.1/32 dev lo
echo "=== guest kernel: $(uname -r)"
echo "=== bpf_jit_enable=$(cat /proc/sys/net/core/bpf_jit_enable) jit_harden=$(cat /proc/sys/net/core/bpf_jit_harden)"
echo "=== LOAD (in-kernel verifier)"
vmtest load /obj
echo "=== FUNCTIONAL TESTS"
vmtest test /obj
echo "=== ATTACH SMOKE TESTS"
while read -r obj cmd; do
	[ -f "/obj/$obj" ] && vmtest attach "/obj/$obj" $cmd
done < /attach-tests
if [ -x /extra/run.sh ]; then echo "=== EXTRA TESTS"; /extra/run.sh; fi
echo "=== VMTEST DONE"
poweroff -f
EOF
chmod +x "$stage/init"
( cd "$stage" && find . | cpio -o -H newc --quiet | gzip -1 ) > "$stage.cpio.gz"

# 3. Boot.
accel=(-accel tcg)
[[ -w /dev/kvm ]] && accel=(-enable-kvm -cpu host)
mkdir -p "$(dirname "$log")"
echo "booting $kernel with $nobj BPF objects (log: $log)" >&2
timeout "$timeout_s" qemu-system-x86_64 "${accel[@]}" -m 1024 -smp 2 \
	-kernel "$kernel" -initrd "$stage.cpio.gz" \
	-append "console=ttyS0 quiet panic=-1 lsm=lockdown,capability,landlock,yama,apparmor,bpf" \
	-nographic -no-reboot -nic none </dev/null 2>&1 | tr -d '\r' | tee "$log" \
	| grep -E '^(PASS|FAIL|SKIP|SUMMARY|INFO|===)' || true

grep -q '^=== VMTEST DONE' "$log" || die "guest did not finish (see $log)"
fails=$(grep -c '^FAIL' "$log" || true)
echo "guest reported $(grep -c '^PASS' "$log" || true) PASS, $fails FAIL" >&2
[[ $fails -eq 0 ]]
