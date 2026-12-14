# 04-gateway — multi-zone Internet gateway

Ruleset: [`ruleset.nft`](ruleset.nft) · Design notes: [10.11](../../../docs/10-network-security/10.11-nftables-reference-rulesets.md)

## Threat model
Everything in [03-router](../03-router/), plus:
- lateral movement between zones (guest → staff, user → management);
- C2 and exfiltration over arbitrary ports;
- DNS bypass (direct port 53, DoT on 853) that evades the filtering resolver;
- abuse of the gateway's management plane from user zones.

## Topology and assumptions
Zones: `wan0` (Internet), `lan0` (staff, 10.10.0.0/16), `guest0` (guest Wi-Fi, 10.20.0.0/22), `mgmt0` (out-of-band management, 10.99.0.0/24), each with an IPv6 prefix. The gateway runs the resolver, DHCP, NTP and an optional proxy, and terminates IPsec.

## Variables to adapt
Interface names, zone prefixes, `SMTP_RELAY4`, `PROXY4`, and the egress port sets (`lan_egress_tcp/udp`, `guest_egress_tcp/udp`).

## What each section does
- **Zone-pair dispatch** in forward: `iifname . oifname vmap { "lan0" . "wan0" : jump lan_to_wan, … }`. It is a single hash lookup on a concatenated key, and any pair that is not listed falls to `policy drop`. Pairs that are explicitly denied (guest↔lan, user→mgmt, wan→inside) are written out for readability and auditing.
- **`lan_to_wan`**: DNS, DoT and NTP to the Internet are rejected, which forces the gateway's resolver; SMTP is allowed only from the relay (and logged otherwise); FTP is allowed with the explicit helper; then the port allowlists. Everything else is logged and rejected.
- **`guest_to_wan`**: `ct count over 200` per client, web and QUIC only, rate-limited echo.
- **`mgmt_to_wan`** allows vendor updates only. **`mgmt_to_lan`** allows administration protocols.
- **Threat-intel sets** `threat4/6` (interval, timeout, auto-merge) drop traffic in both directions in raw prerouting. They are fed at runtime, for example by `crowdsec-firewall-bouncer` in nftables mode or by a cron job.
- **`table inet synproxy_guard`** is a separate table that protects the gateway's HTTPS management UI on `mgmt0`. Its input chain runs at priority `filter - 1`, before the main input chain.
- **NAT**: all inside zones are masqueraded. A transparent proxy redirect is included as a commented template.

## Test it in a netns lab
`validate.sh` loads the ruleset with dummy `wan0`, `lan0`, `guest0` and `mgmt0` devices, which the flowtable needs. Two traffic tests are worth adding: a three-namespace extension of `functional-test.sh router` that adds a `guest0` leg and checks guest→lan is rejected, and guest→wan:80 is accepted.

## Known limitations
- Port allowlists do not stop tunnelling over 443. Pair them with an explicit proxy and TLS inspection policy where that is legal, or with DNS-based filtering.
- ECH and DoH bypass the DNS controls. Block known DoH endpoints with a set, or use a resolver policy.
- Interface names in vmaps must match exactly (no wildcards in nftables 1.0.2 sets: wildcards like `"br-*"` are accepted only in single `iifname` matches).
