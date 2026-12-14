# xdp-02-port-filter — stateless L4 destination-port allowlist in XDP

**Purpose.** Only new inbound connections to explicitly opened TCP/UDP ports get past the driver.

**Security property.** Closed ports are invisible at line rate: SYNs and UDP datagrams to
non-allowed ports are dropped before the stack answers with RST or ICMP port-unreachable.
That defeats cheap SYN/UDP scans and protects services that bind to all ports by mistake.

## Policy (exact semantics)

| Packet | Verdict |
|---|---|
| TCP with SYN set and ACK clear, `port_policy[dport] & PORT_ALLOW_TCP` | PASS |
| TCP SYN to any other port | DROP |
| TCP with ACK set | PASS (stateless approximation of "established") |
| UDP to a port with `PORT_ALLOW_UDP` | PASS |
| UDP whose **source** port is in `udp_reply_ports` (e.g. 53, 123) | PASS (replies to the host's queries) |
| other UDP | DROP |
| IPv4 later fragment / IPv6 fragment | DROP (default) or PASS with `-F` |
| ICMP, ICMPv6, ARP, other EtherTypes | PASS (never break ND/PMTUD) |

`port_policy` is a 65536-entry `BPF_MAP_TYPE_ARRAY`. A lookup is an index operation, and array
elements cannot be deleted, so a buggy control plane cannot open a hole by deleting an entry.

## Build / run

```sh
make
# [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]
sudo ip netns exec fw ./xdp_port_filter -i veth0 -m skb -t 22,443 -u 51820 -r 53,123
```
Ctrl-C detaches. Counters are printed every 2 s:
`pass=… drop_tcp=… drop_udp=… drop_frag=… pass_non_ip=…`.

## Expected output (QEMU harness, actual)

```
PASS load xdp-02-port-filter__xdp_port_filter.bpf.o/xdp_port_filter type=xdp verified_insns=4536 …
PASS xdp_port_filter: SYN to allowed tcp/22 passed -> 2
PASS xdp_port_filter: SYN to closed tcp/23 dropped -> 1
PASS xdp_port_filter: ACK to tcp/23 passed (stateless) -> 2
PASS xdp_port_filter: UDP to closed udp/53 dropped -> 1
PASS xdp_port_filter: UDP reply from sport 53 passed -> 2
PASS xdp_port_filter: IPv4 later fragment dropped -> 1
PASS xdp_port_filter: v6 SYN to tcp/22 passed -> 2
PASS xdp_port_filter: v6 SYN to tcp/25 dropped -> 1
```

## Security analysis

- **Stateless limits**: ACK/FIN/RST probes (`nmap -sA`, `-sF`) pass and get an RST from the
  stack, which reveals that the host is alive. A spoofed UDP packet with source port 53 passes the
  reply rule. Both are inherent to stateless filtering. Pair this program with a stateful layer
  (nftables `ct state`, or [tc-04-conntrack](../tc-04-conntrack/README.md)).
- **Fragments**: a non-first fragment has no L4 header, so a port policy cannot apply to it.
  Dropping fragments is the safe default. Passing them (`-F`) relies on netfilter after
  defragmentation (`nf_defrag_ipv4`).
- **IPv6 extension headers**: up to 4 are walked (bounded loop). Longer chains are dropped as
  unparseable. That is correct per RFC 7112 for headers that do not fit in the first fragment,
  and conservative otherwise.
