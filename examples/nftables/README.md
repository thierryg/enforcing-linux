# examples/nftables — reference nftables rulesets (SPEC §11.1)

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (validated on 6.8.0-149-generic) · **nftables:** ≥ 0.9.3 required (synproxy, inet `fib`, inet NAT), validated with **1.0.2** ·
> **Architectures:** any (no arch-specific expressions) · **Maturity:** reference designs — review and adapt before production ·
> **Verified:** 2026-12-10 against nft(8), the nftables wiki, RFC 4890, kubernetes.io, Cilium and Calico docs, and kernel source (`net/netfilter/nft_fib.c`, `nft_synproxy.c`)

Eight complete, commented, **dual-stack (IPv4 + IPv6)** nftables rulesets, one per reference
architecture. Each one is validated syntactically **and** loaded into a real kernel, inside a throw-away
unprivileged user + network namespace. Three of them are also exercised with real traffic.

The design rationale, the internals (`nft_fib`, SYNPROXY, flowtables, meters) and the RFC 4890 table are in
[`docs/10-network-security/10.11-nftables-reference-rulesets.md`](../../docs/10-network-security/10.11-nftables-reference-rulesets.md).
The nftables language itself is covered in [10.8](../../docs/10-network-security/10.8-nftables.md).

## Contents

| Dir | Architecture | Flush strategy | Highlights |
|---|---|---|---|
| [`01-workstation`](01-workstation/) | Desktop/laptop on untrusted networks | `flush ruleset` | no services, SSH from LAN via SYNPROXY, SMTP/SMB egress block, rogue RA/redirect drop |
| [`02-server`](02-server/) | Internet-facing web server | `flush ruleset` | SYNPROXY on 80/443, per-source `ct count` + rate meters, SSH penalty box, **egress allowlist** |
| [`03-router`](03-router/) | SOHO/branch router (LAN/WAN) | `flush ruleset` | masquerade, **flowtable**, routed IPv6, bogons, transit ICMPv6 (RFC 4890 §4.3), explicit FTP helper |
| [`04-gateway`](04-gateway/) | Multi-zone gateway (LAN/guest/mgmt/WAN) | `flush ruleset` | zone-pair **concatenated vmap**, per-zone egress allowlists, DNS/DoT bypass block, threat-intel sets |
| [`05-dmz`](05-dmz/) | Three-legged perimeter with DMZ | `flush ruleset` | DNAT (v4) + routed v6, **SYNPROXY in FORWARD**, DMZ→LAN deny, per-host DMZ egress |
| [`06-high-security-server`](06-high-security-server/) | Bastion/signing server | `flush ruleset` | deny-all in/fwd/out, **per-UID egress** (`meta skuid`), RH0/HBH/TCP-flag/MSS sanity, scan tripwire, NFLOG |
| [`07-container-host`](07-container-host/) | Docker/Podman host | **own table only** | coexists with Docker/netavark, published-port control via `ct original proto-dst`, IMDS/LAN block |
| [`08-kubernetes-node`](08-kubernetes-node/) | Kubernetes worker (CP notes) | **own table only** | kubelet/NodePort/CNI ports from node CIDR only, loose RPF, coexists with kube-proxy nftables mode |

Files: [`validate.sh`](validate.sh) (syntax + kernel load), [`functional-test.sh`](functional-test.sh)
(traffic tests), and a [`Makefile`](Makefile).

## Requirement × ruleset matrix

✅ implemented · ◐ partial or optional (see the per-directory README) · — not applicable

| Requirement (SPEC §11.1) | 01 | 02 | 03 | 04 | 05 | 06 | 07 | 08 |
|---|---|---|---|---|---|---|---|---|
| IPv4 + IPv6 (`inet` family) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Default deny: input | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Default deny: forward | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Default deny: output | ◐ ¹ | ✅ | — ² | — ² | — ² | ✅ | — | ◐ ³ |
| Stateful (`ct state` vmap, invalid dropped early) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Anti-spoofing `fib saddr . iif oif missing` (strict RPF) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ◐ loose |
| Bogon/martian source sets | — | ✅ | ✅ | ✅ | ✅ | ◐ | ◐ | — |
| Egress anti-spoofing (locally originated) | ✅ | ✅ (allowlist) | ✅ | ✅ | ✅ | ✅ (allowlist) | — | — |
| Rate limiting (`limit`, dynamic-set meters) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Per-source concurrent connection caps (`ct count`) | — | ✅ | — | ✅ | ✅ | ✅ | ✅ | — |
| SYN-flood mitigation via SYNPROXY | ✅ (SSH) | ✅ (80/443) | ✅ (WAN SSH) | ✅ (mgmt) | ✅ (v6 web, FORWARD) | ✅ | ✅ (host SSH) | ✅ (host SSH) |
| ICMP/ICMPv6 per RFC 4890 (§4.4 local) | ✅ | ✅ | ✅ | ✅ | ✅ | ◐ ⁴ | ✅ | ✅ |
| Transit ICMPv6 per RFC 4890 (§4.3) | — | — | ✅ | ✅ | ✅ | — | ✅ | ✅ |
| Explicit conntrack helper assignment | — | — | ✅ FTP | ✅ FTP | — | — | — | — |
| Logging (rate-limited `log` / NFLOG group) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ NFLOG | ✅ | ✅ |
| Segmentation (zones, vmaps) | — | — | ✅ | ✅ | ✅ | ✅ (mgmt/svc) | ✅ (bridges) | ✅ (node/pod/svc) |
| Egress filtering (forwarded) | — | — | ◐ | ✅ | ✅ | — | ✅ | ◐ |
| NAT | — | — | ✅ | ✅ | ✅ | — | (Docker) | (kube-proxy) |
| Flowtable fast path | — | — | ✅ | ✅ | ✅ | — | — | — |

1. The workstation output chain is `policy accept` with targeted denials (direct SMTP, SMB/NetBIOS, forged sources). Allowlisting desktop egress breaks too much to be a sane default.
2. Routers and gateways filter egress in the **forward** chain (per zone). Their own output stays permissive, with only an anti-spoofing check.
3. A Kubernetes node's own egress (registries, cloud APIs) is too dynamic for a host allowlist. The node ruleset blocks high-risk classes and leaves allowlisting to an egress proxy.
4. A deliberate deviation: echo is answered only on the management interface. PMTUD and ND are fully preserved.

## Design principles shared by every ruleset

1. **One `inet` table** carries IPv4 and IPv6 in the same chains. There is no drift between `ip` and `ip6` rules, and family-specific matches (`ip saddr`, `ip6 saddr`) add an implicit `meta nfproto` dependency.
2. **Atomicity.** `nft -f` submits the whole file as **one netlink batch transaction**: either all of it is committed or none of it is. `flush ruleset` (or `delete table` for a single table) is part of the same transaction, so there is never a window with no rules.
3. **Earliest, cheapest drop.** Anti-spoofing, bogons and denylists run in a `prerouting` chain at `priority raw` (−300). That is after defragmentation (−400) and before conntrack (−200), so dropped packets never allocate conntrack entries.
4. **Stateful core** via a verdict map: `ct state vmap { invalid : drop, established : accept, related : accept }`. It is one lookup, and it comes right after the SYNPROXY rule, which must see the INVALID final ACK.
5. **SYNPROXY pattern** (nftables wiki): `notrack` pure SYNs in raw prerouting, then `ct state invalid,untracked synproxy …` in input or forward. It needs `net.netfilter.nf_conntrack_tcp_loose=0`, `net.ipv4.tcp_syncookies=1` and `net.ipv4.tcp_timestamps=1`. **It cannot protect a DNATed service**, because untracked packets are never NATed. The rulesets therefore apply it only to local services, or to routed IPv6 in 05.
6. **ICMPv6 per RFC 4890.** Errors (types 1–4) are always accepted. ND/IND/SEND are accepted with `ip6 hoplimit 255` (RFC 4861 on-link proof), MLD and MRD with a link-local source, echo is rate limited, and redirect (137) and node information (139/140) are dropped. Transit ND/MLD are never forwarded.
7. **Dynamic sets instead of the legacy `meter` keyword.** `update @set { key limit rate … }` and `add @set { key ct count over N }` keep per-source state with timeouts. IPv6 sources are aggregated per **/64** (`ip6 saddr & ffff:ffff:ffff:ffff::`) because a single host trivially owns 2⁶⁴ addresses.
8. **Rate-limited logging**: every `log` sits behind a `limit`, so a flood cannot turn into a log-storage DoS. The high-security server ruleset uses NFLOG `group 10` for ulogd2 and a SIEM.
9. **No reliance on automatic conntrack helpers** (`nf_conntrack_helper=0` has been the default since 4.7). Helpers are assigned explicitly with `ct helper set`, and only where they are needed.
10. **Coexistence where other software owns tables.** The container host and Kubernetes node rulesets never `flush ruleset`. They recreate only their own table, with the `table X` / `delete table X` / `table X { … }` idiom; nftables 1.0.2 has no `destroy`. They also rely on netfilter semantics: *an accept in one base chain does not skip the other base chains on the same hook, and a drop anywhere is final*.

## Validate (no root, host untouched)

```console
$ make check            # = ./validate.sh
nft:     nftables v1.0.2 (Lester Gooch)
kernel:  Linux 6.8.0-149-generic
unshare: /usr/bin/unshare

01-workstation/ruleset.nft               PASS check+load+reload (53 objects)
02-server/ruleset.nft                    PASS check+load+reload (86 objects)
03-router/ruleset.nft                    PASS check+load+reload (73 objects)
04-gateway/ruleset.nft                   PASS check+load+reload (117 objects)
05-dmz/ruleset.nft                       PASS check+load+reload (103 objects)
06-high-security-server/ruleset.nft      PASS check+load+reload (80 objects)
07-container-host/ruleset.nft            PASS check+load+reload (75 objects) +coexist
08-kubernetes-node/ruleset.nft           PASS check+load+reload (72 objects) +coexist

ALL PASS
$ ./functional-test.sh  # real traffic through namespaces (see status/validation-D.md)
```

How it works:

- `unshare -Urn` creates a user namespace in which the caller is uid 0, together with a network namespace owned by it. `CAP_NET_ADMIN` over *that* netns is enough to drive nf_tables over netlink. The host's netns is never touched.
- `nft -c` (check) runs the full evaluation and a kernel dry-run; the batch is aborted. Plain `nft -c` as an unprivileged user fails with rc=1 on nftables 1.0.2, because it cannot open the netlink socket with the needed capability.
- The script then does a **real load**, a **reload** (proving the file is idempotent), and `nft list ruleset`.
- Dummy interfaces `wan0 lan0 dmz0 guest0 mgmt0` are created in the netns, because flowtable `devices` must exist.
- For rulesets without `flush ruleset`, it pre-creates the foreign tables `ip filter` (with a Docker-like `FORWARD` base chain, policy drop), `ip nat`, `ip kube-proxy` and `ip6 kube-proxy`, then checks that they **survive** two loads (`+coexist`).

Prerequisites: `kernel.unprivileged_userns_clone=1` (Debian/Ubuntu) and no LSM restriction on unprivileged user namespaces. Ubuntu 24.04's `kernel.apparmor_restrict_unprivileged_userns=1` blocks this unless `unshare` has an AppArmor profile that allows `userns` `[VERIFY: per-release default]`. The kernel also needs `CONFIG_NF_TABLES`, `NFT_FIB_INET`, `NFT_SYN_PROXY`, `NFT_CT`, `NFT_LIMIT`, `NFT_CONNLIMIT`, `NFT_FLOW_OFFLOAD`, `NFT_NAT`, `NFT_REJECT_INET` and `NFT_LOG` (built in or as modules). Module autoload works from a user namespace for nf_tables expressions, and that is how the validation above ran.

## Install nftables

| Family | Command |
|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install nftables` (service: `nftables.service`, config `/etc/nftables.conf`) |
| RHEL/Fedora/CentOS Stream/Rocky/Alma/Oracle/Amazon | `dnf install nftables` (service: `nftables.service`, config `/etc/sysconfig/nftables.conf` including `/etc/nftables/*.nft`) |
| SUSE/openSUSE | `zypper install nftables` |
| Arch/Manjaro | `pacman -S nftables` (config `/etc/nftables.conf`) |
| Gentoo | `emerge --ask net-firewall/nftables` (OpenRC: `/etc/init.d/nftables save` stores `/var/lib/nftables/rules-save`) |
| Alpine | `apk add nftables` (OpenRC service `nftables`, `/etc/nftables.nft`) |
| Void | `xbps-install nftables` (runit service `nftables`) |
| NixOS | `networking.nftables.enable = true;` and `networking.nftables.ruleset = builtins.readFile ./ruleset.nft;` (with `networking.firewall.enable = false;` to avoid two firewalls) |

Distribution firewall managers (firewalld on RHEL/Fedora/SUSE, ufw on Ubuntu) also program nftables. **Do not run one of these rulesets alongside them**: disable the manager, or translate the policy into its own model ([10.9](../../docs/10-network-security/10.9-firewall-managers-frontends.md)). Rulesets 01–06 begin with `flush ruleset` and would also wipe firewalld's tables.

## Deploy safely `[LAB ONLY]` until reviewed

`[ROOT REQUIRED: loading nf_tables rules into the host network namespace needs CAP_NET_ADMIN there]`

Never apply a new ruleset to a remote host without an automatic rollback:

```bash
# 1. Snapshot the current state (restorable as-is).
nft list ruleset > /root/nft-rollback.nft
# 2. Dry-run against the running kernel.
nft -c -f ruleset.nft
# 3. Arm a rollback in 120 s, apply atomically, test from a NEW session.
#    (For 01-06 the rollback file starts with no flush: prepend one.)
( sed '1i flush ruleset' /root/nft-rollback.nft > /root/nft-rollback.apply )
systemd-run --on-active=120 --unit=nft-rollback nft -f /root/nft-rollback.apply
nft -f ruleset.nft
# 4. If the new SSH session works, cancel the rollback:
systemctl stop nft-rollback.timer
# 5. Persist: copy to the distribution path (table above) and enable nftables.service.
```

Before you persist, set the companion sysctls in `/etc/sysctl.d/`. **The rulesets do not set them**:

```ini
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_timestamps = 1                  # needed by SYNPROXY "timestamp"
net.netfilter.nf_conntrack_tcp_loose = 0      # needed by SYNPROXY (ACK must be INVALID)
net.ipv4.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
# Routers/gateways only:
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
```

`net.netfilter.*` keys exist only after `nf_conntrack` is loaded. Load it at boot (`/etc/modules-load.d/`) or rely on the nftables service ordering.

## Security analysis

**What these rulesets protect against:** unsolicited inbound connections; source spoofing (strict RPF on both families, plus bogons); SYN floods against the protected TCP services (no conntrack or socket backlog is consumed until the handshake completes); per-source connection and rate abuse; SSH brute force; scanner flag combinations; rogue RAs and redirects from untrusted segments; lateral movement between zones; unrestricted egress from servers and DMZ hosts (C2, exfiltration, spam); Docker's published-port bypass of host input rules; and kubelet, etcd or overlay exposure.

**What they do NOT protect against:**

- Volumetric floods that saturate the link or the NIC before netfilter. Use upstream scrubbing, or XDP ([10.12](../../docs/10-network-security/10.12-ebpf-firewalls.md)).
- Attacks inside allowed flows (L7). Use a WAF, TLS policy and application hardening.
- SYN floods against **DNATed** services, because SYNPROXY is not applicable there. Rely on the back-end's own `tcp_syncookies`.
- A sender that is on-path, or on the same subnet as the address it spoofs. RPF validates only the route.
- Egress over *allowed* channels (HTTPS to an allowed mirror, DNS tunnelling through the allowed resolver).
- Anything executed with `CAP_NET_ADMIN` on the host, which can rewrite the rules.
- Traffic handled by eBPF before netfilter (XDP, tc, Cilium kube-proxy replacement).

**Residual risks to manage:** offloaded flows (flowtable) skip the forward chain, so a rule change does not affect them until they expire. Run `conntrack -F` or reload the flowtable after tightening policy. Dynamic sets have a `size` limit; when a set is full, new elements are not added (the `update`/`add` statement does not match) — size them for the expected number of sources `[VERIFY: exact behavior per kernel]`. The tripwire set in 06 can be abused to blackhole a peer by spoofing, which RPF limits. The jump hosts are exempted.

## Cleanup

Validation leaves nothing behind: the namespaces die with the `unshare` process. To remove a deployed ruleset from a lab VM `[LAB ONLY]`: `nft flush ruleset` for 01–06, or `nft delete table inet host_guard` (07) / `nft delete table inet k8s_node_guard` (08).
