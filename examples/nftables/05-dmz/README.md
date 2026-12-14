# 05-dmz — three-legged perimeter firewall

Ruleset: [`ruleset.nft`](ruleset.nft) · Design notes: [10.11](../../../docs/10-network-security/10.11-nftables-reference-rulesets.md)

## Threat model
Assume the DMZ hosts **will** be compromised. The firewall must do four things:
1. publish only the intended services;
2. absorb SYN and connection floods aimed at them;
3. stop a compromised DMZ host from reaching the LAN or opening arbitrary outbound sessions;
4. keep its own management plane reachable only from the LAN admin subnet.

## Topology and assumptions
```
Internet — [wan0 192.0.2.1] FW [dmz0 172.30.0.0/24, 2001:db8:30::/64] — web .10, mail .25, resolver .53
                            [lan0 10.10.0.0/16, 2001:db8:10::/56] — admins 10.10.99.0/24, internal MX 10.10.1.25
```
IPv4 is published by DNAT from the firewall's public address. IPv6 uses a **routed** DMZ /64, without NAT.

## Variables to adapt
Interfaces, `PUBLIC4`, the DMZ, LAN and admin prefixes, the host addresses (`WEB*`, `MAIL*`, `RESOLVER*`, `INTERNAL_MX4`) and `MIRRORS4/6`.

## What each section does
- **NAT**: TCP 80/443 and UDP 443 are DNATed to `WEB4` and TCP 25 to `MAIL4`. DMZ and LAN traffic is SNATed to `PUBLIC4`.
- **SYNPROXY in FORWARD** for the IPv6 web server. The pure SYN to `WEB6` is `notrack`ed in raw prerouting, and the forward chain answers it with a syncookie. Only validated handshakes are replayed to the server. This is impossible for the IPv4 DNAT path, because untracked packets are never NATed, so IPv4 relies on the per-source `ct count` and rate meters instead, plus the server's own syncookies.
- **Zone pairs**:
  - `wan_to_dmz`: published services only, through `web_limits` and `smtp_limits`. `ct status dnat` ensures that IPv4 traffic arrived through a DNAT rule.
  - `dmz_to_wan`: a per-host egress allowlist (the resolver may do DNS, the mail relay may do SMTP, everyone may reach mirrors and NTP). Anything else is logged and rejected.
  - `dmz_to_lan`: **deny**, except the relay → internal MX on TCP 25. Every attempt is logged at level `alert`, because it means a DMZ host is probably compromised.
  - `lan_to_dmz`: users reach the services; admins get SSH.
- **`output`**: exempts the packets that SYNPROXY emits on behalf of both endpoints before the "source must be local" check.

## Test it in a netns lab
`validate.sh` loads the ruleset into a kernel with dummy `wan0`, `dmz0` and `lan0` devices. A traffic test needs four namespaces (wan, fw, dmz, lan), following the pattern in `functional-test.sh`. One test to add: a DMZ→LAN attempt on TCP 22 must be dropped and logged.

## Known limitations
- `mss 1440` assumes a 1500-byte MTU path to IPv6 clients (1500 − 40 − 20). Adjust it for tunnels.
- NTP from the DMZ is open to any server. Pin it to your pool.
- There is no L7 inspection. Put a reverse proxy or WAF in front of the web server.
