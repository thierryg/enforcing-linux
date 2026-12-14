# xdp-03-ratelimit-synguard — per-source rate limiting and SYN-flood guard in XDP

**Purpose.** Bound the packet rate and the SYN rate per source, and bound the total SYN rate. Drop
TCP flag combinations that no conforming stack emits.

**Security property.** A single source (an IPv4 /32 or an IPv6 /64) cannot exceed `src_pps`
packets/s or `src_syn_pps` SYNs/s. A distributed or spoofed SYN flood cannot push more than
`global_syn_pps` SYNs/s into the listen queues. The kernel's SYN cookies
(`net.ipv4.tcp_syncookies=1`) remain the last line of defense behind this program.

## Design

- `src_rate`: `BPF_MAP_TYPE_LRU_HASH` (131072 entries). Under a spoofed-source flood, inserts evict
  the least recently used entries (`kernel/bpf/bpf_lru_list.c`) instead of failing. A plain hash
  would fill up, and every new source would then bypass accounting.
- Fixed 1-second windows. Counters use `__sync_fetch_and_add` (BPF atomic add). The window reset is
  a plain store and can race between CPUs, which can over-admit by at most one window's budget per
  CPU. `bpf_spin_lock` is not usable in an LRU hash value on 6.8. That is an accepted trade-off for
  DDoS mitigation and is documented in the source.
- IPv6 sources are keyed by /64: an attacker typically controls a whole /64, so per-/128 limits are
  trivially evaded.
- Order of checks: flag sanity → global SYN budget → per-source SYN budget → per-source packet
  budget.
- Tunables are `.rodata` (`-p`, `-s`, `-g`): the verifier sees them as constants.

**Not a SYN proxy.** This program drops; it does not answer SYNs with cookies. For a real XDP SYN
proxy see the kernel selftest `tools/testing/selftests/bpf/progs/xdp_synproxy_kern.c`
(`bpf_tcp_raw_gen_syncookie_ipv4()`/`_ipv6()`, kernel 6.0) or nftables `synproxy`
([examples/nftables](../../nftables/README.md)).

## Build / run

```sh
make
# [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]
sudo ip netns exec fw ./xdp_ratelimit -i veth0 -m skb -p 2000 -s 20 -g 10000
# from the peer namespace: hping3 -S -p 80 --faster 192.0.2.1   (counts drop_src_syn)
```

## Expected output (QEMU harness, actual)

```
PASS load xdp-03-ratelimit-synguard__xdp_ratelimit.bpf.o/xdp_ratelimit type=xdp verified_insns=6178 …
PASS xdp_ratelimit: 25 SYNs/1s from one source: 20 passed, SYN #21 dropped (src_syn_pps=20)
PASS xdp_ratelimit: TCP NULL scan dropped -> 1
PASS xdp_ratelimit: SYN+FIN dropped -> 1
PASS xdp_ratelimit: ACK from fresh source passed -> 2
```

## Security analysis

- **Spoofing**: per-source limits do not stop randomized-source floods; the global SYN budget does,
  at the price of also dropping legitimate SYNs during the attack (availability trade-off). SYN
  cookies let legitimate clients complete the handshake despite that.
- **Collateral damage**: CGNAT and NAT64 gateways concentrate many users behind one IPv4 address.
  Size `src_pps` for them, or exempt them with an allowlist (an extension left to the reader:
  an LPM lookup before `account()`).
- **State exhaustion**: LRU eviction resets the counters of evicted sources. An attacker with more
  addresses than the map size can recycle budgets. The global SYN budget bounds the damage.
