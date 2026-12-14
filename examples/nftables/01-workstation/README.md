# 01-workstation — hardened desktop/laptop ruleset

Ruleset: [`ruleset.nft`](ruleset.nft) · Design notes: [10.11](../../../docs/10-network-security/10.11-nftables-reference-rulesets.md) · Validation: `../validate.sh 01-workstation/ruleset.nft`

## Threat model
The host lives on untrusted L2 segments (café, hotel and conference Wi-Fi) and offers no network services, apart from optional SSH from a trusted home or office prefix. Threats:
- port scans and exploitation of services that were left listening by accident (CUPS, Avahi, development servers bound to `0.0.0.0`);
- rogue IPv6 router advertisements and ICMP redirects;
- spoofed sources;
- malware that sends spam directly to MX hosts, or reaches out over SMB/NetBIOS.

## Topology and assumptions
- Any number of interfaces (Wi-Fi, Ethernet, VPN). The rules are interface-agnostic.
- Addresses come from DHCPv4, SLAAC or DHCPv6. The raw chain exempts DHCPv4 replies and `::`-sourced ND/MLD from the RPF check.
- There are no bridges and no containers. Docker or libvirt users should start from [07](../07-container-host/).

## Variables to adapt
| define | Meaning |
|---|---|
| `TRUSTED_LAN4` / `TRUSTED_LAN6` | Prefixes allowed to SSH in (defaults: 192.168.1.0/24, fd00:1::/64) |
| `SSH_PORT` | SSH port (also the SYNPROXY port) |

## What each section does
| Chain | Hook/prio | Purpose |
|---|---|---|
| `pre_raw` | prerouting / raw (−300) | DHCP and DAD exemptions; strict RPF `fib saddr . iif oif missing drop` (v4 **and** v6; IPv6 has no `rp_filter`); `notrack` of pure SYNs to SYNPROXY ports |
| `input` | input / filter (0), **policy drop** | loopback; SYNPROXY; `ct state` vmap; bad TCP flags; ICMP/ICMPv6 dispatch; DHCPv6 client; SSH from trusted prefixes; rate-limited log |
| `ssh_in` | regular | per-source meters (`update @ssh_meter4/6 … limit rate over 6/minute`); IPv6 aggregated per /64 |
| `icmp_in` / `icmpv6_in` | regular | RFC 4890 §4.4 host profile. ND/IND/SEND need hop limit 255, MLD/MRD need a link-local source, echo is rate limited, redirect and node-info are dropped |
| `forward` | forward, **policy drop** | a workstation does not route |
| `output` | output, policy accept | blocks TCP 25 (logged), SMB/NetBIOS/telnet, and packets whose source is not a local address (`fib saddr type != local`) |

## Test it in a netns lab
`../functional-test.sh workstation` builds a client↔dut veth pair inside `unshare -Urn` and checks four things: SSH from the trusted LAN through SYNPROXY works over IPv4 and IPv6, TCP/80 inbound is dropped, outbound SMTP is rejected, and submission on 587 is allowed. Results are in `status/validation-D.md`.

Manual checks on a lab VM: `nft list ruleset`; `nft list set inet filter ssh_meter4`; `journalctl -k | grep nft:ws:`.

## Known limitations
- Egress is not allowlisted, because that breaks desktop applications. Pair this ruleset with an application-level firewall (OpenSnitch) if per-program egress control is needed.
- Strict RPF can break asymmetric VPN setups, such as split tunnels with policy routing. Switch to loose mode (`fib saddr oif missing drop`) if it does.
- SYNPROXY needs `nf_conntrack_tcp_loose=0` (see the sysctls in the [top README](../README.md)).
- mDNS, KDE Connect and similar services stay closed until you uncomment or add them.
