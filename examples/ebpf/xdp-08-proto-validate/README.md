# xdp-08-proto-validate — protocol validation ("packet sanitizer") in XDP

**Purpose.** Drop malformed packets, and packets no legitimate stack emits, before the kernel
parses them. Count every anomaly per reason.

## Checks

| Reason (`enum val_reason`) | Rule | Reference |
|---|---|---|
| `truncated` | header does not fit in the frame | — |
| `ip_version` | version ≠ EtherType family | RFC 791 / 8200 |
| `ip_ihl` | IHL < 5 | RFC 791 |
| `ip_totlen` | tot_len < IHL·4 or beyond the frame | `ip_rcv_core()` does the same |
| `ttl0` | TTL / hop limit 0 on receipt | RFC 1812 §5.3.1 |
| `martian_src` | 0/8, 127/8, 224/4, 255.255.255.255, ::1, ff00::/8 | RFC 1812 §5.3.7, RFC 4291 |
| `land` | saddr == daddr | LAND attack (1997) |
| `tiny_frag` | TCP fragment offset 1, or a first fragment too short for the TCP header | RFC 1858 §3 |
| `ip6_plen` | payload_len beyond the frame | RFC 8200 |
| `ip6_rh0` | Routing Header type 0 | RFC 5095 (deprecated; the stack rejects it since 2.6.22 `[VERIFY]`) |
| `ip6_exthdr` | more than 4 extension headers | RFC 7112 / RFC 9098 operational guidance |
| `tcp_doff`, `tcp_flags`, `tcp_port0` | data offset < 5; NULL, SYN+FIN, SYN+RST, FIN without ACK; port 0 | RFC 9293 |
| `udp_len`, `udp_port0` | UDP length < 8 or > datagram; port 0 | RFC 768 |

Checksums are not verified (NIC offload; full-payload `bpf_csum_diff` would cost more than it saves).

### Verifier lesson captured in the code

The first version computed `l3 + bpf_ntohs(iph->tot_len) > data_end` and was **rejected** by
the 6.8 verifier:

```
32: (dc) r4 = be16 r4                 ; R4_w=scalar()
34: (0f) r5 += r4
math between pkt pointer and register with unbounded min value is not allowed
```

After the byte swap (`be16`), the verifier no longer knows that the value is ≤ 0xffff, and adding
an unbounded scalar to a packet pointer is forbidden. The fix compares lengths instead of pointers:
`tot > (__u32)(data_end - l3)` (pkt_end − pkt is a bounded scalar). See
[11.2](../../../docs/11-ebpf/11.2-verifier.md).

## Build / run

```sh
make
# [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]
sudo ip netns exec fw ./xdp_validate -i veth0 -m skb
```

## Expected output (QEMU harness, actual — 16 cases)

```
PASS xdp_validate: valid IPv4 SYN passed -> 2
PASS xdp_validate: valid IPv6 SYN passed -> 2
PASS xdp_validate: LAND (src == dst) dropped -> 1
PASS xdp_validate: martian src 127.0.0.1 dropped -> 1
PASS xdp_validate: SYN+FIN dropped -> 1
PASS xdp_validate: XMAS scan dropped -> 1
PASS xdp_validate: IHL 4 dropped -> 1
PASS xdp_validate: tot_len beyond frame dropped -> 1
PASS xdp_validate: TTL 0 dropped -> 1
PASS xdp_validate: TCP dport 0 dropped -> 1
PASS xdp_validate: RFC 1858 fragment offset 1 dropped -> 1
PASS xdp_validate: UDP length beyond datagram dropped -> 1
PASS xdp_validate: IPv6 routing header type 0 dropped -> 1
PASS xdp_validate: IPv6 multicast source dropped -> 1
PASS xdp_validate: IPv6 payload_len beyond frame dropped -> 1
```

## Security analysis

- Most of these packets would also be rejected by the stack. The value is earlier, cheaper drops
  during floods, plus per-reason telemetry that netfilter does not give you for free.
- `martian_src` on a host that legitimately receives 0.0.0.0 sources (a DHCP server sees DHCPDISCOVER
  from 0.0.0.0) breaks DHCP. Remove 0/8 from `martian_v4()` on DHCP servers.
- RFC 1918 sources are **not** treated as martians here, because that is a per-interface decision.
  Use fib-based anti-spoofing (nftables `fib saddr . iif oif missing drop`, see
  [10.11](../../../docs/10-network-security/10.11-nftables-reference-rulesets.md)) or `rp_filter`.
