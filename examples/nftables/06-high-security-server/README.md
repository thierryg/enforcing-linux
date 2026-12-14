# 06-high-security-server — bastion / signing / HSM front-end

Ruleset: [`ruleset.nft`](ruleset.nft) · Design notes: [10.11](../../../docs/10-network-security/10.11-nftables-reference-rulesets.md)

## Threat model
- a targeted adversary on the production network;
- an insider with network access;
- post-exploitation C2, exfiltration and DNS tunnelling;
- protocol-level evasion: IPv6 Routing Header type 0, unexpected hop-by-hop options, TCP flag and option abuse, tiny-MSS resource attacks of the CVE-2019-11477 class;
- floods aimed at the log pipeline.

## Topology and assumptions
There are two interfaces. `mgmt0` carries admin jump hosts only. `wan0` is the service network and carries **one** TLS service on 8443. Addressing is static, so RAs are off. Dependencies (resolver, NTP, SIEM, internal mirror) are on the management network.

## Variables to adapt
`MGMT_IF`, `SVC_IF`, `JUMP4/6`, `CLIENTS4/6`, `SVC_PORT`, `SVC_UID` (the service account), `TIMESYNC_UID` (check with `id -u systemd-timesync`), `RESOLVER*`, `NTP*`, `LOG4` and `REPO4`.

## What each section does
- **`pre_raw`** is the cheapest place to drop:
  - RPF;
  - drop of TCP/UDP addressed to broadcast, multicast or anycast;
  - scanner blackhole sets;
  - `rt type 0` (RFC 5095);
  - hop-by-hop headers to non-link-local destinations;
  - seven TCP flag-sanity rules, and SYNs with MSS < 536;
  - `notrack` for SYNPROXY.
- **`input`**:
  - SYNPROXY;
  - the `ct state` vmap, where invalid packets go to `log_drop`;
  - SSH only from the jump hosts on `mgmt0`;
  - the service only from `CLIENTS*`, with per-source `ct count over 16` and 30 new connections per minute;
  - a **tripwire**: any other new TCP/UDP adds the source to `scanners4/6` for one hour. The jump hosts are exempt.
- **`output`**, **policy drop**, keyed on **destination and local UID** (`meta skuid`):
  - DNS only from root and the service account;
  - NTP only from root and timesyncd;
  - syslog-TLS and the package mirror only from root;
  - the service account may originate nothing else, so a compromised service cannot phone home.
- **`log_drop` / `log_reject`**: NFLOG `group 10 snaplen 128`, rate limited to 30 per minute. Receive it with ulogd2 and forward it to the SIEM.

## Test it in a netns lab
`validate.sh` loads the ruleset into a kernel. To exercise it with traffic, run the `functional-test.sh server` pattern with defines rewritten to the lab addresses. Check that new TCP to a closed port puts the source into `scanners4`, that subsequent traffic from it is dropped in raw, and that the service UID cannot `curl` anything. Run the client as that UID with `setpriv --reuid`; it must be a UID mapped inside the user namespace.

## Known limitations
- `meta skuid` matches only locally generated packets that have a socket. Forwarded traffic and kernel-generated replies have no UID.
- Echo is not answered on the service network. This is a deliberate deviation from RFC 4890 §4.4.1, which says echo must not be dropped. Monitoring must use the management interface.
- The tripwire can be abused by an attacker who can spoof a peer's address (on-path or same-subnet), causing a one-hour blackhole. Lower the timeout, or remove the tripwire, if that risk is unacceptable.
- The ruleset complements host-level controls but does not replace them: systemd `IPAddressDeny=`/`IPAddressAllow=`, `RestrictAddressFamilies=`, SELinux or AppArmor network rules (see chapters 05, 06 and 16).

## Functional-test finding

This ruleset has the same output-chain SYN-ACK exception as 02-server (SYNPROXY with output policy drop). See [10.11 §4.1](../../../docs/10-network-security/10.11-nftables-reference-rulesets.md#41-two-synproxy-traps-found-by-the-functional-tests-2026-12-14).
