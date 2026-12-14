# shellcheck shell=bash
# SPDX-License-Identifier: MIT
#
# Shared safety guard for tests/sanity/{kselftest,ltp}-in-vm.sh.
# Sourced, not executed.
#
# Kernel test suites (kselftest, LTP) load modules, change sysctls, inject
# faults, fill memory and can oops or hang the kernel under test. They must
# run in a disposable virtual machine. A *container* is NOT sufficient: it
# shares the host kernel, so a kernel crash in a container is a host crash.
#
# lab_guard ALLOW_FLAG
#   Returns normally when running in a VM (or when ALLOW_FLAG is 1, i.e. the
#   operator passed --i-am-in-a-lab-vm). Otherwise prints an explanation and
#   exits with status 3.
#
# LKS_FORCE_VIRT=<name|none> overrides detection (used by the test harness).

detect_virt() {
	if [[ -n "${LKS_FORCE_VIRT:-}" ]]; then
		printf '%s\n' "$LKS_FORCE_VIRT"; return 0
	fi
	local v=""
	if command -v systemd-detect-virt >/dev/null 2>&1; then
		# --container first: a container on a VM still shares a kernel we
		# are about to crash, and a container on bare metal is the host.
		if v=$(systemd-detect-virt --container 2>/dev/null) && [[ "$v" != "none" ]]; then
			printf 'container:%s\n' "$v"; return 0
		fi
		v=$(systemd-detect-virt --vm 2>/dev/null || true)
		[[ -n "$v" ]] && { printf '%s\n' "$v"; return 0; }
	fi
	# Fallbacks without systemd.
	if [[ -f /.dockerenv || -f /run/.containerenv ]]; then echo "container:unknown"; return 0; fi
	if grep -qw hypervisor /proc/cpuinfo 2>/dev/null; then echo "vm:cpuid-hypervisor"; return 0; fi
	local vendor=""
	vendor=$(cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name 2>/dev/null | tr '\n' ' ' || true)
	case "$vendor" in
		*QEMU*|*KVM*|*VMware*|*VirtualBox*|*innotek*|*Xen*|*"Virtual Machine"*|*Bochs*|*Parallels*|*Cloud\ Hypervisor*)
			echo "vm:dmi"; return 0 ;;
	esac
	echo "none"
}

lab_guard() {
	local allow=${1:-0} virt
	virt=$(detect_virt)
	case "$virt" in
		none|container:*)
			if [[ "$allow" == "1" ]]; then
				printf 'WARNING: virtualization=%s but --i-am-in-a-lab-vm was given; proceeding.\n' "$virt" >&2
				return 0
			fi
			cat >&2 <<EOF
$(basename -- "$0"): refusing to run kernel tests here (virtualization detected: ${virt}).
These tests can oops, hang or corrupt the running kernel and change system
state. Run them in a disposable VM (see 'vng' mode, which boots one for you),
or pass --i-am-in-a-lab-vm if this really is a throw-away lab machine.
A container is not a VM: it shares the host kernel.
EOF
			exit 3 ;;
		*)
			printf 'lab guard: virtualization=%s, proceeding.\n' "$virt" >&2 ;;
	esac
}

# summarize_tap FILE -> prints "pass=N fail=N skip=N xfail=N" from TAP/KTAP lines
summarize_tap() {
	local f=$1
	awk '
		/^[[:space:]]*(# )?ok [0-9]+/ { if ($0 ~ /# *SKIP/) s++; else if ($0 ~ /# *XFAIL/) x++; else p++ }
		/^[[:space:]]*(# )?not ok [0-9]+/ { if ($0 ~ /# *SKIP/) s++; else if ($0 ~ /# *XFAIL/) x++; else f++ }
		END { printf "pass=%d fail=%d skip=%d xfail=%d\n", p, f, s, x }' "$f"
}
