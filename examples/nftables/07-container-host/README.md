# 07-container-host — Docker / Podman host

Ruleset: [`ruleset.nft`](ruleset.nft) · Design notes: [10.11](../../../docs/10-network-security/10.11-nftables-reference-rulesets.md)

## Threat model
- **Published ports bypass host INPUT rules.** Docker DNATs `-p 8080:80` in its nat table at prerouting, so the packet goes through FORWARD and never reaches INPUT. A typical ufw or firewalld INPUT policy therefore does not apply to it.
- A compromised container scans the LAN, steals cloud credentials from the instance metadata service, or attacks host services.
- An exposed Docker API (TCP 2375/2376) is equivalent to root on the host.

## Coexistence model
| Component | Tables it owns | Notes |
|---|---|---|
| Docker (iptables backend, default) | `ip filter`, `ip nat`, `ip6 filter`, `ip6 nat` through iptables-nft (or legacy xtables) | `DOCKER-USER` chain for user rules; FORWARD policy drop |
| Docker Engine ≥ 29 `"firewall-backend": "nftables"` | native nftables tables `[VERIFY: table names]` | **Experimental.** Docker does not enable IP forwarding itself and creates no default drop policy |
| Podman / netavark nftables driver (≥ 1.10; default on Fedora 41+) | `inet netavark` | `firewall_driver` in `containers.conf` |
| **This ruleset** | `inet host_guard` only | recreated atomically: `table` / `delete table` / `table {…}` |

The key netfilter rule is this: all base chains registered on a hook run in priority order. An **accept** in one chain does not skip the others, and a **drop** anywhere is final. Our forward chain runs at `filter - 10`, which is **before** Docker's FORWARD chain, so it can restrict what Docker would allow. It must also accept what we want, because its policy is drop. `validate.sh` emulates a Docker FORWARD base chain with policy drop and checks that both tables load and survive reloads.

## Variables to adapt
| define | Meaning |
|---|---|
| `WAN_IF` | Uplink |
| `ADMIN4/6` | Admin prefixes, for host SSH and the admin-only published ports |
| `CT_NET4/6` | Container address pools |
| `PUBLIC_PUBLISHED` | Published ports open to everyone, matched on the **pre-DNAT** port with `ct original proto-dst` |
| `ADMIN_PUBLISHED` | Published ports reachable only from the admin prefixes |
| `HOST_SYNPROXY` | Host-local TCP services protected by SYNPROXY. **Never** list a published port: a notracked SYN is never DNATed |

## What each section does
- **`input`**: host services. The Docker API ports are logged and dropped. Containers may send DNS to the bridge gateway (podman/aardvark-dns); everything else from the bridges to the host is rejected.
- **`forward`**, `filter - 10`, policy drop:
  - published ports via `ct status dnat` plus the original destination port: public ports go through `published_in` (`ct count` per source); admin ports need an admin source; any other DNATed traffic is logged and dropped;
  - container egress via `container_egress`: IMDS (`169.254.169.254` and AWS IPv6 IMDS `fd00:ec2::254`), RFC 1918, CGNAT and link-local destinations and SMTP are rejected; traffic within a bridge and out to the WAN is allowed.
- **`output`**: permissive, apart from SYNPROXY handling.

## Test it in a netns lab
`validate.sh` performs the coexistence test. For a full traffic test, use a disposable VM with Docker installed, then run:
- `docker run -p 3000:80 nginx`, then `curl` from an admin address (accepted) and from another address (dropped, logged with `nft:ctr:published:deny`);
- `docker run --rm alpine wget -T2 169.254.169.254`, which is rejected.

## Known limitations
- Docker's `userland-proxy` (on by default) handles connections from loopback and hairpin connections in a user-space process that listens on the host port. Those connections hit **INPUT**, not FORWARD.
- nftables 1.0.2 cannot use wildcards in sets, and cannot compare `iifname` with `oifname`. Cross-bridge isolation is therefore left to Docker's `DOCKER-ISOLATION-STAGE-*` chains.
- Rootless Podman uses pasta or slirp4netns in user space. Its traffic appears as the user's own sockets on the host and is filtered by `input`/`output`, not `forward`.
