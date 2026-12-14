# bpf-01-pinned-map-ctl — Python control plane over raw `bpf(2)` (no dependencies)

**Purpose.** Update the pinned LPM blocklists of
[`xdp-01-blocklist`](../../ebpf/xdp-01-blocklist/README.md) and
[`ctl-09-control-plane`](../../ebpf/ctl-09-control-plane/README.md) from Python, with temporary
bans. This is how a fail2ban/CrowdSec-style decision engine can drive an eBPF data plane without
reloading it.

**Security property.** Policy changes need only access to the pinned maps (`BPF_OBJ_GET` on a
bpffs path plus the `bpf(2)` permission checks), not the right to load or attach programs. The
script never loads BPF code. Map type and value size are checked through `BPF_OBJ_GET_INFO_BY_FD`
before any write, so the script refuses to write into an unexpected map.

## Design

- `ctypes` wrapper for `syscall(__NR_bpf, cmd, attr, size)`: x86_64 = 321, aarch64 = 280. The
  attr layouts mirror `include/uapi/linux/bpf.h`, and the 128-byte attr buffer is zero-padded
  because the kernel rejects non-zero trailing bytes (`bpf_check_uarg_tail_zero()`).
- LPM key = `__u32 prefixlen` (host order) + address (network order), as required by
  `kernel/bpf/lpm_trie.c`.
- `--ttl` writes `expires_ns = CLOCK_MONOTONIC + ttl`, the clock of `bpf_ktime_get_ns()`
  (ctl-09 maps only).

## Prerequisites

Python ≥ 3.9 (tested with 3.14 from the lab host's linuxbrew and 3.10 syntax-compatible), Linux
x86_64 or aarch64. No packages needed. For mypy: Debian/Ubuntu `apt install mypy`, Fedora/RHEL
`dnf install python3-mypy`, or `pip install mypy`.

## Usage

```sh
make check                                    # py_compile + unit tests + mypy --strict (unprivileged)
python3 bpfmapctl.py key 203.0.113.0/24       # IPv4 key: 18 00 00 00 cb 00 71 00
# [ROOT REQUIRED: CAP_BPF + read/write on the pin dir] [LAB ONLY]
sudo python3 bpfmapctl.py add  /sys/fs/bpf/fwctl 203.0.113.0/24 --ttl 600
sudo python3 bpfmapctl.py list /sys/fs/bpf/fwctl
sudo python3 bpfmapctl.py del  /sys/fs/bpf/fwctl 203.0.113.0/24
```

## Expected output (actual, lab host, unprivileged parts)

```
test_host_route ... ok
test_missing_pindir ... ok
test_v4_key ... ok
test_v6_key ... ok
Ran 4 tests in 0.004s   OK
mypy --strict bpfmapctl.py  →  Success: no issues found in 1 source file
```

The live-map path (`add`/`del`/`list` on real pinned maps) was **not run**: it needs CAP_BPF, and
the VM harness has no Python interpreter. The C control plane `fwctl`, which performs the same
operations, is exercised in the VM.

## Security analysis

- Whoever can run this script against the pin directory controls the firewall. Keep the pin
  directory at 0700 root, or delegate to a dedicated group, and remember that
  `unprivileged_bpf_disabled` still requires CAP_BPF for the `bpf()` call itself `[VERIFY: per-command
  permission checks after the 6.x bpf() permission refactor]`.
- No input reaches the kernel unvalidated: CIDRs go through `ipaddress`, and value sizes are
  checked against `BPF_OBJ_GET_INFO_BY_FD`.
