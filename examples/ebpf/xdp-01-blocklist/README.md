# xdp-01-blocklist — IPv4/IPv6 CIDR source blocklist in XDP

**Purpose.** Drop every packet whose source address falls into a blocked CIDR, in the driver's
receive path, before an `sk_buff` exists.

**Security property.** Blocked sources never reach GRO, tc, netfilter, conntrack or any socket.
That protects the conntrack table and the CPU during floods from known-bad networks. Longest-prefix
matching uses `BPF_MAP_TYPE_LPM_TRIE` (`kernel/bpf/lpm_trie.c`, kernel 4.11), one trie per family.

## Files

| File | Role |
|---|---|
| `xdp_blocklist.bpf.c` | XDP program: parse Ethernet (+2 VLAN tags), look up the source in `blocklist_v4`/`blocklist_v6`, count, emit a ring-buffer event on drop |
| `xdp_blocklist.c` | Loader: skeleton open → set `.rodata` → load → insert `-b` CIDRs → pin maps → `bpf_xdp_attach()` → consume the ring buffer → detach/unpin on SIGINT |
| `xdp_blocklist.h` | stats indexes, reason codes |
| `../common/fw_shared.h` | `struct lpm_v4_key`, `struct lpm_v6_key`, `struct fw_event` |

Maps: `blocklist_v4`, `blocklist_v6` (LPM, `BPF_F_NO_PREALLOC` is mandatory for LPM tries; the
value is a hit counter updated with `__sync_fetch_and_add`), `stats` (per-CPU array, no atomics
needed), `events` (ring buffer, 256 KiB, kernel 5.8).

## Prerequisites

Kernel ≥ 5.8 (ring buffer), `CONFIG_BPF_SYSCALL`, `CONFIG_DEBUG_INFO_BTF`. Packages: see
[../README.md](../README.md#prerequisites-per-distribution).

## Build / run / cleanup

```sh
make                                     # xdp_blocklist.bpf.o, .skel.h, xdp_blocklist
# [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY] — use the veth lab in ../README.md
sudo ip netns exec fw ./xdp_blocklist -i veth0 -m skb -b 192.0.2.2/32 -b 2001:db8:bad::/48
# Ctrl-C detaches XDP and removes /sys/fs/bpf/xdp_blocklist
```

While it runs, the maps are pinned at `/sys/fs/bpf/xdp_blocklist/` (mode 0700), so another tool can
change the policy without reloading the program. Two ways to do it:

```sh
sudo bpftool map update pinned /sys/fs/bpf/xdp_blocklist/blocklist_v4 \
     key hex 18 00 00 00 c6 33 64 00 value hex 00 00 00 00 00 00 00 00   # 198.51.100.0/24
sudo python3 ../../python/bpf-01-pinned-map-ctl/bpfmapctl.py add /sys/fs/bpf/xdp_blocklist 198.51.100.0/24
```

## Expected output

Loader (illustrative format):
```
attached to veth0 (ifindex 2), maps pinned in /sys/fs/bpf/xdp_blocklist
drop ifindex=2 reason=1 src=192.0.2.2
```
QEMU harness (actual, 6.8.0-149-generic):
```
PASS load xdp-01-blocklist__xdp_blocklist.bpf.o/xdp_blocklist type=xdp verified_insns=713 xlated=1904B jited=1130B
PASS xdp_blocklist: v4 src in 10/8 dropped -> 1
PASS xdp_blocklist: v4 src outside list passed -> 2
PASS xdp_blocklist: v6 src in 2001:db8::/32 dropped -> 1
PASS xdp_blocklist: v6 src outside list passed -> 2
PASS xdp_blocklist: IPv4 IHL<5 dropped as malformed -> 1
```

## Security analysis

- **Protects against**: floods and scans from known networks (threat-intel feeds, fail2ban or
  CrowdSec decisions). The cost is one trie lookup per packet.
- **Does not protect against**: spoofed sources (a source blocklist is useless against randomized
  spoofing; use [xdp-03](../xdp-03-ratelimit-synguard/README.md) and SYN cookies), or attackers
  outside the list. Egress is not filtered: XDP sees ingress only.
- **Event export under attack**: events use `BPF_RB_NO_WAKEUP` and reservations fail silently
  when the buffer is full. The per-CPU counters stay exact, so a flood cannot turn the logging
  path into a DoS of the loader. Use `-q` to disable events entirely.
- **IPv6**: only the fixed header is parsed, which is enough for a source match. Extension headers
  are not walked here.
- **Failure mode**: if the loader is killed with SIGKILL, the legacy netlink XDP attachment
  **stays** on the interface (it is not a `bpf_link`) and so do the pins. Remove them with
  `ip link set dev veth0 xdp off` and `rm -r /sys/fs/bpf/xdp_blocklist`.
  [ctl-09](../ctl-09-control-plane/README.md) discusses link-based alternatives.
