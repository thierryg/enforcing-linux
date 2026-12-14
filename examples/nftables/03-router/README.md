# 03-router — SOHO / branch router (LAN ↔ WAN)

Ruleset: [`ruleset.nft`](ruleset.nft) · Design notes: [10.11](../../../docs/10-network-security/10.11-nftables-reference-rulesets.md)

## Threat model
Internet scans and floods; bogon and spoofed sources from the ISP side; LAN hosts spoofing addresses (BCP 38); a rogue RA from the LAN; router management exposed to the WAN; and NAT helper abuse.

## Topology and assumptions
```
LAN 192.168.10.0/24, 2001:db8:10::/64 — [lan0] router [wan0] — ISP (DHCPv4, DHCPv6-PD, RA)
```
The router itself serves DNS, DHCP, DHCPv6 and NTP to the LAN. IPv4 is masqueraded. IPv6 is routed end to end, without NAT.

## Variables to adapt
`WAN_IF`, `LAN_IF`, `LAN_NET4`, `LAN_NET6` (your delegated prefix), and `MGMT_WAN4/6` (remote admins). If your WAN address is in RFC 1918 or CGNAT space, remove `10.0.0.0/8` or `100.64.0.0/10` from `bogons4`.

## What each section does
- **flowtable `ft`** on `wan0` and `lan0`. `meta l4proto { tcp, udp } flow add @ft` in forward moves established flows to the ingress fast path. The first packets still traverse the whole policy. Add `flags offload;` for hardware offload on capable NICs.
- **ct helper `ftp-std`**, assigned explicitly in `lan_out` for TCP/21. Automatic helper assignment has been off by default since 4.7.
- **`pre_raw`**: drops bogons and the LAN's own prefixes arriving from the WAN, applies strict RPF (which enforces BCP 38 on LAN ingress), and `notrack`s SSH SYNs on the WAN.
- **`input`**: SYNPROXY for WAN SSH, the `ct state` vmap, then per-interface dispatch `iifname vmap { lan0 : jump lan_in, wan0 : jump wan_in }`. Router solicitations are accepted only from the LAN and router advertisements only from the WAN, both with hop limit 255.
- **`forward`**, **policy drop**:
  - flowtable, then `ct state`;
  - **transit ICMPv6 per RFC 4890 §4.3.1**: errors always, echo rate-limited, every other ICMPv6 dropped (link-local ND and MLD must never be routed);
  - LAN→WAN through `lan_out` (blocks SMTP and SMB);
  - `ct status dnat` for explicit port forwards.
- **NAT**: `nat_pre` holds a commented port-forward template; `nat_post` masquerades `LAN_NET4` out of `wan0`.
- **`output`**: `oif lo` comes first, because SYNPROXY replays the client SYN to the local sshd with the client's address. It then allows the untracked SYN-ACKs, and enforces that the source is a local address.

## Test it in a netns lab
`../functional-test.sh router` builds lanhost ↔ rtr ↔ wanhost namespaces and checks four things: LAN→WAN TCP/443 is forwarded and masqueraded; LAN→WAN SMB is rejected; unsolicited WAN→LAN is dropped; and WAN SSH from outside `MGMT_WAN` is dropped.

## Known limitations
- Offloaded flows **bypass the forward chain**. After tightening the policy, flush affected conntrack entries (`conntrack -D …`) or reload.
- Strict RPF breaks multihomed or asymmetric routing. Use loose mode there.
- Without NPTv6, IPv6 LAN hosts are globally addressed. The stateful forward policy is what protects them.

## Functional-test finding

SYNPROXY on WAN SSH applies only to `MGMT_WAN4/6`. SYNPROXY completes handshakes before the input policy, so proxying every source would make tcp/22 look open to the whole Internet. See [10.11 §4.1](../../../docs/10-network-security/10.11-nftables-reference-rulesets.md#41-two-synproxy-traps-found-by-the-functional-tests-2026-12-14).
