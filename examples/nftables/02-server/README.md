# 02-server — Internet-facing web server

Ruleset: [`ruleset.nft`](ruleset.nft) · Design notes: [10.11](../../../docs/10-network-security/10.11-nftables-reference-rulesets.md)

## Threat model
- SYN floods and connection exhaustion against 80/443;
- QUIC (UDP/443) floods;
- SSH brute force;
- spoofed and bogon sources;
- after a web-application compromise: reverse shells, exfiltration, mining-pool connections, spam. **Input and output are both default-deny.**

## Topology and assumptions
One public interface (`PUBLIC_IF`) running dual-stack, possibly with a DHCP or SLAAC address. Administration comes from a bastion or VPN prefix. Dependencies are reachable at fixed addresses: resolvers, NTP, package mirror or proxy, and a syslog-TLS collector.

## Variables to adapt
`PUBLIC_IF`, `ADMIN4/6`, `RESOLVERS4/6`, `NTP4/6`, `MIRRORS4/6`, `LOGHOST4`, `WEB_PORTS`, `SSH_PORT`. The defaults use documentation prefixes (RFC 5737 and RFC 3849), which **must** be replaced.

## What each section does
- **`pre_raw`** (prerouting/raw): drops bogons on the public interface and the runtime `denylist4/6` sets (for fail2ban or a CrowdSec bouncer: `nft add element inet filter denylist4 '{ 203.0.113.9 timeout 1h }'`), applies strict RPF, and `notrack`s pure SYNs to 80/443.
- **`input`**: SYNPROXY on 80/443, then the `ct state` vmap, bad TCP flags, ICMP, and three jumps:
  - `web_in`: per-source `ct count over 64` plus a new-connection rate of 50/s per source (IPv6 per /64);
  - `quic_in`: a UDP rate limit, since QUIC cannot use SYNPROXY;
  - `ssh_in`: only from `ADMIN*`, and offenders over 4 per minute go into the **penalty box** sets `ssh_penalty4/6` for 15 minutes, with a log entry.
- **`output`**, **policy drop**: established traffic; SYNPROXY's untracked SYN-ACKs (`ct state untracked tcp sport @synproxy_ports`); ND/MLD and ICMP errors; DHCP client; DNS, NTP and mirrors only to the configured addresses; syslog-TLS. Anything else is logged and rejected with `admin-prohibited`, so it fails fast and stays visible.

## Test it in a netns lab
`../functional-test.sh server` checks the following:
- ICMPv4 and ICMPv6 echo are accepted;
- TCP/80 over IPv4 and TCP/443 over IPv6 succeed **through SYNPROXY with `tcp_loose=0`**;
- a listening but unlisted port (8080) is dropped;
- SSH from the admin address is accepted;
- the server cannot open an outbound connection to an arbitrary port;
- a burst of SSH connections puts the client into `ssh_penalty4`, after which SSH is dropped.

## Known limitations
- SYNPROXY's `mss 1460 wscale 7` must match the backend's real values. Check them with `tcpdump` on a direct connection. A mismatch degrades throughput.
- The egress allowlist uses IP addresses. CDN-hosted mirrors change addresses, so point the server at a fixed proxy or a local mirror.
- `ct count` limits per /64 can penalize many users behind one IPv6 /64 or one carrier-grade NAT address. Tune `64` for your audience.
- Outbound HTTP to arbitrary sites (webhooks, OAuth, ACME) is blocked by design. Add explicit destinations, or an egress proxy.

## Functional-test finding

The output chain has a narrow exception, placed before `ct state invalid drop`, for the local socket's SYN-ACK to a SYNPROXY-replayed SYN. conntrack marks that SYN-ACK INVALID at LOCAL_OUT. See [10.11 §4.1](../../../docs/10-network-security/10.11-nftables-reference-rulesets.md#41-two-synproxy-traps-found-by-the-functional-tests-2026-12-14).
