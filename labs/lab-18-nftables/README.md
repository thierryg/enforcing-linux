# Lab 18 — nftables host firewall: default deny, stateful, ICMPv6-correct, anti-spoofing, safe apply with automatic rollback

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (works on any kernel ≥ 5.x with nf_tables; `fib` needs ≥ 4.10) · **Distributions:** Debian 13 (nftables 1.1.3), Ubuntu 24.04 LTS (1.0.9), Rocky Linux 9 (1.0.9) / 10, Fedora (current) · **Tools:** nft, systemd-run, iproute2, nc (OpenBSD netcat or Nmap ncat) · **Architectures:** x86_64, ARM64 · **Maturity:** stable · **Verified:** 2026-12-14 against the nftables wiki, nft(8), RFC 4890, RFC 4861, systemd-run(1); `nft -c` with nftables 1.0.2 (host, user+net namespace) and 1.1.3 (Debian 13 container); full ruleset behavior tested in an unprivileged network namespace on a 6.8 kernel

**Lab card:** VM `debian13` (1 GiB RAM, 1 vCPU), repeat on `rocky9` for firewalld coexistence · 45 min · intermediate · SPEC §11, §11.1, §24 (lab 18) · `[LAB ONLY]` `[ROOT REQUIRED: loading a ruleset needs CAP_NET_ADMIN in the initial network namespace]`

## Contents

1. [Objectives](#1-objectives)
2. [Prerequisites](#2-prerequisites)
3. [Required packages](#3-required-packages)
4. [Architecture](#4-architecture)
5. [Source code](#5-source-code)
6. [Configuration](#6-configuration)
7. [Execution commands](#7-execution-commands)
8. [Expected output](#8-expected-output)
9. [Verification](#9-verification)
10. [Troubleshooting](#10-troubleshooting)
11. [Cleanup](#11-cleanup)
12. [Security analysis](#12-security-analysis)
13. [Further exercises](#13-further-exercises)

## 1. Objectives

- Write a single `inet` table that filters IPv4 and IPv6 with one rule set, **default deny** on input and forward.
- Use connection tracking correctly: a verdict map on `ct state` (`established`/`related` accept, `invalid` drop).
- Keep IPv6 working: accept the ICMPv6 messages RFC 4890 says must never be dropped (Packet Too Big, ND with hop limit 255, MLD from link-local).
- Replace `rp_filter` with an nftables **`fib` reverse-path check** that also covers IPv6.
- Rate-limit new SSH connections per source with a **dynamic set (meter)** and a timed blocklist; keep service ports in a **named set**.
- Log drops without flooding the journal (`limit` before `log`).
- Apply a firewall to a remote machine **without locking yourself out**: `nft -c`, save the old ruleset, arm a `systemd-run` timer that restores it, then confirm.
- Test from an isolated network namespace with `nc`, not from your SSH session.

## 2. Prerequisites

- VM: `labs/common/vm/create-vm.sh --distro debian13 --name lab18`, then `labs/common/vm/ssh-vm.sh lab18`. QEMU user networking connects you from `10.0.2.2`, which is inside `@ssh_allow_v4` (10.0.0.0/8). If your VM uses another network, add it to the set **before** applying.
- **Keep a second SSH session open.** The rollback timer is the safety net; the second session is the way to type `confirm`.
- Rocky/Fedora: firewalld is active and owns `table inet firewalld`. Every base chain on a hook sees the packet, and a drop in any of them is final, so two firewalls add up. `run.sh apply` refuses to run next to firewalld unless you pass `--stop-firewalld`.
- Background: [docs/11 network security](../../docs/10-network-security/README.md) and the reference rulesets in [examples/nftables/](../../examples/nftables/).

## 3. Required packages

| Distribution | Command | nftables |
|---|---|---|
| Debian 13 | `apt install nftables iproute2 netcat-openbsd` | 1.1.3 |
| Ubuntu 24.04 | `apt install nftables iproute2 netcat-openbsd` | 1.0.9 |
| Rocky 9 / 10, Fedora | `dnf install nftables iproute nmap-ncat` | 1.0.9 (Rocky 9), 1.1.5 (Rocky 10), 1.1.6 (Fedora 45) |
| openSUSE | `zypper install nftables iproute2 netcat-openbsd` `[VERIFY: netcat package name]` | current |
| Arch | `pacman -S nftables iproute2 openbsd-netcat` | current |
| Alpine | `apk add nftables iproute2 netcat-openbsd` | current |

Versions were read on 2026-12-14 from the package databases of the `debian:trixie`, `ubuntu:24.04`, `rockylinux:9` and `fedora:latest` (fc45) images (`dpkg-query -W`, `apt-cache policy`, `rpm -q`, `dnf info`) and from the Rocky 10 BaseOS listing.

## 4. Architecture

```mermaid
flowchart LR
  P[packet in] --> PR["prerouting (priority filter)<br/>fib saddr . iif oif missing → drop"]
  PR --> RT{routing}
  RT -->|local| IN["input, policy drop"]
  RT -->|forward| FW["forward, policy drop"]
  IN --> LO{iif lo?} -->|yes| ACC[accept]
  LO -->|no| CT{"ct state vmap"}
  CT -->|established, related| ACC
  CT -->|invalid| DROP[drop]
  CT -->|new| BL{"src in @ssh_block_v4/v6?"} -->|yes| DROP
  BL -->|no| ICMP["icmp_in / icmpv6_in<br/>errors, PTB, ND hoplimit 255, MLD, echo limit"]
  BL -->|tcp/22| SSH["ssh_in: @ssh_allow? meter > 6/min → add @ssh_block, log, drop"]
  BL -->|"tcp in @tcp_open"| ACC
  BL -->|other| LOG["limit 10/min → log 'lks-in-drop: '"] --> DROP
```

Safe apply sequence (what `run.sh apply` does):

```mermaid
sequenceDiagram
  participant A as Admin (2 SSH sessions)
  participant R as run.sh
  participant S as systemd (PID 1)
  participant K as nf_tables
  A->>R: sudo ./run.sh apply 120
  R->>K: nft -c -f ruleset.nft (parse + kernel check, no commit)
  R->>K: nft list ruleset > ruleset.before.nft
  R->>S: systemd-run --on-active=120s rollback.sh
  R->>K: nft -f ruleset.nft (one atomic transaction)
  A->>A: open a NEW SSH session
  alt works
    A->>R: sudo ./run.sh confirm (stop timer)
  else locked out
    S->>K: after 120 s: flush ruleset#59; nft -f ruleset.before.nft
  end
```

`nft -f` loads the whole file as **one netlink batch**: either every rule is committed or none is, so there is no half-loaded window. The rollback timer covers the other failure: a ruleset that is valid but wrong.

## 5. Source code

| File | Role |
|---|---|
| [`ruleset.nft`](ruleset.nft) | The firewall: table `inet lks_filter`, 7 sets, 7 chains. Idempotent through the `table …; delete table …; table … { }` idiom, so it never touches other tables (firewalld, Docker, libvirt, Kubernetes). |
| [`run.sh`](run.sh) | `check`, `apply [SECONDS] [--stop-firewalld]`, `confirm`, `rollback`, `test`, `all`. |
| [`verify.sh`](verify.sh) | 12 read-only checks on `nft list table inet lks_filter` and the timer state. |
| [`cleanup.sh`](cleanup.sh) | Deletes the table, the timer, the test namespace; `--restore-saved` re-loads the saved ruleset. |

Key constructs in `ruleset.nft`:

```nft
ct state vmap { established : accept, related : accept, invalid : drop }   # one lookup, three verdicts
fib saddr . iif oif missing counter drop                                     # strict RPF, IPv4 and IPv6
icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } ip6 hoplimit 255 accept
update @ssh_meter_v4 { ip saddr limit rate over 6/minute burst 6 packets } add @ssh_block_v4 { ip saddr } log prefix "lks-ssh-block: " level warn drop
```

- `ip saddr != @ssh_allow_v4` carries an implicit `meta nfproto ipv4` dependency, so it never matches IPv6 packets; the `ip6` rule handles those. This is how one `inet` chain filters both families without explicit family tests.
- Neighbor Discovery and MLD packets are not tracked by conntrack (they come out as `untracked`, not `invalid`), so the `invalid : drop` verdict does not break IPv6 before the ICMPv6 chain sees them.
- The meter set has `flags dynamic, timeout`: each source gets its own token bucket, entries expire after 1 minute idle. When a source goes over the rate, the same rule inserts it into `@ssh_block_v4` (10 minute timeout); from then on the cheaper `ip saddr @ssh_block_v4 drop` near the top of `input` handles it, so the log line appears once per offender.

## 6. Configuration

| Knob | Where | Default in this lab |
|---|---|---|
| Who may reach sshd | `set ssh_allow_v4`, `set ssh_allow_v6` | RFC 1918, ULA `fc00::/7`, link-local |
| Public ports | `set tcp_open` | 80, 443, 8080 (lab listener) |
| SSH rate | `ssh_in` | > 6 new connections/minute (burst 6) → blocked 10 min |
| Rollback delay | `run.sh apply SECONDS` | 120 s |
| Save directory | `LKS_LAB18_DIR` | `/root/lks-lab18` |

Sets can be changed at run time without reloading: `nft add element inet lks_filter tcp_open '{ 8443 }'`, `nft delete element inet lks_filter ssh_block_v4 '{ 10.200.18.2 }'`.

Persistence is deliberately **not** done by the lab (a reboot is the last-resort rollback). When you want it:

| Family | File loaded at boot | Service |
|---|---|---|
| Debian 13, Ubuntu 24.04 | `/etc/nftables.conf` (the shipped file starts with `flush ruleset`) | `systemctl enable --now nftables` |
| Rocky 9/10, Fedora (without firewalld) | `/etc/sysconfig/nftables.conf`, which `include`s files from `/etc/nftables/` | `systemctl disable --now firewalld; systemctl enable --now nftables` |

## 7. Execution commands

```bash
cd ~/enforcing-linux/labs/lab-18-nftables
./run.sh check                     # as a normal user: runs nft -c inside "unshare -rn"
sudo ./run.sh --dry-run all        # print what apply/test would do
sudo ./run.sh apply 120            # Rocky/Fedora: sudo ./run.sh apply 120 --stop-firewalld
# from a SECOND terminal on the host: labs/common/vm/ssh-vm.sh lab18 true   (must succeed)
sudo ./run.sh test
sudo ./run.sh confirm              # keep the ruleset; otherwise it is rolled back after 120 s
sudo ./verify.sh
journalctl -k -g 'lks-' --since -10min
```

To see the safety net work, apply again and do **not** confirm: `sudo ./run.sh apply 30; sleep 35; sudo nft list tables`.

## 8. Expected output

`nft -c` as a normal user, recorded on the authors' Ubuntu 22.04 host (nftables 1.0.2):

```text
$ nft -c -f ruleset.nft; echo rc=$?
rc=1                       # silent failure: the netlink cache cannot be read without CAP_NET_ADMIN
$ unshare -rn nft -c -f ruleset.nft; echo rc=$?
rc=0
```

With nftables 1.0.9 (Rocky 9 container without `CAP_NET_ADMIN`) the same failure is explicit: `netlink: Error: cache initialization failed: Operation not permitted`.

`run.sh test`; the probes below were recorded with the same ruleset and addresses inside an unprivileged user+network namespace on a 6.8 kernel:

```text
[PASS] tcp/8080 over IPv4 (in @tcp_open): open
[PASS] tcp/8080 over IPv6: open
[PASS] tcp/9090 over IPv4 (not listed): filtered
[PASS] tcp/9090 over IPv6: filtered
[PASS] ICMP echo
[PASS] ICMPv6 echo (ND worked)
[lab] 10 new SSH connections in a row from 10.200.18.2 (limit: 6/minute, burst 6)
ok1 ok2 ok3 ok4 ok5 ok6 X7 X8 X9 X10
		elements = { 10.200.18.2 timeout 10m expires 9m55s985ms }
```

Counters afterwards (`nft list table inet lks_filter`, excerpt):

```text
		ip saddr @ssh_block_v4 counter packets 3 bytes 180 drop
		tcp dport @tcp_open ct state new counter packets 2 bytes 140 accept
		counter packets 6 bytes 360 accept
```

`nft list` prints the verdict map as `{ invalid : drop, established : accept, related : accept }` (sorted), and omits `level warn` because `warn` is the default log level. Kernel log line format: `lks-ssh-block: IN=lks18h OUT= MAC=… SRC=10.200.18.2 DST=10.200.18.1 … PROTO=TCP SPT=… DPT=22 … SYN`.

## 9. Verification

```bash
sudo ./verify.sh
```

Twelve checks: the file passes `nft -c`; the table is loaded; input and forward policies are `drop`; the `ct state` verdict map; the `fib` rule; ICMPv6 `packet-too-big`; ND hop limit 255; the blocklist set; the logging rule; 7 sets + 7 chains; no pending rollback timer. Recorded: 12/12 PASS against the ruleset loaded in a user+network namespace on the host (the timer check is meaningful only in the VM).

Manual checks from the host side: `nmap -Pn -p 22,80,8080,9090 <vm>` shows `filtered` (not `closed`) for unlisted ports, because the policy drops instead of rejecting.

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `nft -c` exits 1 with no message, or `cache initialization failed: Operation not permitted` | Not root. `nft -c` still talks to the kernel (it builds a cache and asks the kernel to validate the batch without committing). Use `sudo`, or `unshare -rn nft -c -f ruleset.nft`. |
| `Error: Could not process rule: …` on the `fib` line | Module `nft_fib_inet` missing (custom kernel without `CONFIG_NFT_FIB_INET`); check `modinfo nft_fib_inet`. |
| Locked out after `apply` | Wait for the timer (`systemctl list-timers lks-lab18-rollback.timer` from the console). If the box rebooted, the ruleset was never persisted. |
| Rollback ran but old rules are missing | `ruleset.before.nft` contained iptables-nft rules with `xt` expressions that `nft -f` cannot re-load. The script leaves an empty (accept-all) ruleset; restore with `iptables-restore` from your own backup. |
| IPv6 stops working minutes later | ND or RA dropped: check that `icmpv6_in` is reached, and that no earlier rule drops `ipv6-icmp`. `ip -6 neigh` shows `FAILED`. |
| Large downloads hang over IPv6 or a VPN | PMTUD black hole: `packet-too-big` (v6) or `destination-unreachable` code `frag-needed` (v4) dropped upstream or here. |
| DHCP server replies dropped by `lks-rpf:` | Asymmetric routing or multihoming: use `fib saddr . iif oif missing` only on interfaces where routing is symmetric, or switch to loose mode `fib saddr oif missing`. |
| Rocky: test port 8080 still filtered | firewalld still active, its chain dropped the packet. Use `--stop-firewalld`. |
| Docker containers lose connectivity | Your file used `flush ruleset`. This lab never does; keep per-table replacement. |

## 11. Cleanup

```bash
sudo ./cleanup.sh --dry-run
sudo ./cleanup.sh                  # delete table inet lks_filter, timer, netns; restart firewalld if we stopped it
sudo ./cleanup.sh --restore-saved  # instead: flush and re-load the ruleset saved by the first apply
```

## 12. Security analysis

- **What it enforces:** inbound default deny for IPv4 and IPv6 in one place (no iptables/ip6tables drift), connection state, source restriction for SSH, per-source brute-force throttling, and strict reverse-path filtering at the earliest filter hook.
- **What it does not do:** no egress control (`output` accepts everything, so a compromised process can exfiltrate or call home; see exercise 2); no protection against attacks inside allowed flows (an sshd bug); no defense against a local root, who can `nft flush ruleset`. Rate limiting by source address is weak against distributed sources and IPv6 (an attacker owns a whole /64: meter on `ip6 saddr and ffff:ffff:ffff:ffff::` instead).
- **`drop` vs `reject`:** drop slows scanners and hides the host, but makes legitimate failures slow to diagnose. On internal networks `reject with icmpx admin-prohibited` is often better.
- **fib vs `rp_filter`:** the sysctl applies to IPv4 only and per interface; `fib` covers IPv6 and can be scoped per interface in the rule. Leave `net.ipv4.conf.all.rp_filter` as the distribution sets it; the rule is an additional, auditable control.
- **Log hygiene:** every `log` statement has a `limit` in front or fires once per blocked source; an unlimited log rule is itself a denial-of-service vector on the journal and the disk.
- **Safe-apply pattern:** `nft -c` catches syntax and kernel-support errors, the atomic batch avoids partial states, the timer catches logic errors. firewalld offers a narrower version of the same idea: runtime rules added with `firewall-cmd --timeout=` expire on their own.
- Relation to other layers: nftables sits at the netfilter hooks; XDP drops earlier (see [lab 13](../lab-13-xdp-firewall/README.md)); socket-level and LSM controls (SELinux `name_bind`, AppArmor `network` rules) restrict which processes may use the ports that the firewall opens. Pair with [lab 15](../lab-15-ssh-hardening/README.md) (sshd) and [lab 19](../lab-19-auditd/README.md) (`NETFILTER_CFG` audit records on every ruleset change).

## 13. Further exercises

1. Add a SYN-flood guard: `tcp flags & (fin|syn|rst|ack) == syn limit rate over 200/second burst 400 packets drop`, and compare with `net.ipv4.tcp_syncookies`.
2. Turn `output` into default deny: allow DNS to the resolver from `/etc/resolv.conf`, NTP, the package mirrors (use a named set filled by a script), and log the rest. Find out what breaks.
3. Use a **concatenated set** `type ipv4_addr . inet_service` to open port 5432 only to one client.
4. Replace the meter with `ct count over 3` per source for SSH (`add @ssh_conn { ip saddr ct count over 3 }`) and compare semantics: concurrent connections vs rate.
5. Run `nft monitor` in one terminal while `run.sh apply` runs in another, and correlate with `ausearch -m NETFILTER_CFG` (lab 19).
6. Port the ruleset to firewalld: a zone with `--add-rich-rule` rate limiting, and compare the generated `nft list table inet firewalld`.

## Verification log

- `nft -c -f ruleset.nft`: rc=0 with nftables 1.1.3 (`debian:trixie` container with `CAP_NET_ADMIN` in its own network namespace) and nftables 1.0.2 (host, `unshare -rn`). As a normal user on the host: rc=1, no message. In a `rockylinux:9` container (nftables 1.0.9) without `CAP_NET_ADMIN`: `cache initialization failed: Operation not permitted`.
- Behavior: the ruleset was loaded in an unprivileged user+network namespace on the host (kernel 6.8), with a veth pair to a nested namespace; IPv4/IPv6 open and filtered ports, ICMP/ICMPv6 echo, ND, the SSH meter (6 accepted, then blocked) and set insertion all behaved as shown in section 8. `verify.sh` 12/12 PASS in the same setup.
- `run.sh --dry-run all`, `cleanup.sh --dry-run`: rc=0 on the host; real `run.sh apply` refused (not a VM). `shellcheck -x` clean.
- **Not run:** `run.sh apply`/`confirm`/rollback timer and `run.sh test` (needs root in a VM); Rocky firewalld coexistence.
- Open items: `[VERIFY: openSUSE netcat package name]`.

## References

- nftables wiki, *Simple ruleset for a workstation* / *Quick reference*: https://wiki.nftables.org/wiki-nftables/index.php/Quick_reference-nftables_in_10_minutes
- nftables wiki, *Matching routing information* (`fib`): https://wiki.nftables.org/wiki-nftables/index.php/Matching_routing_information
- nftables wiki, *Meters* and *Sets*: https://wiki.nftables.org/wiki-nftables/index.php/Meters
- nftables wiki, *Atomic rule replacement*: https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement
- nft(8): https://www.netfilter.org/projects/nftables/manpage.html
- RFC 4890, *Recommendations for Filtering ICMPv6 Messages in Firewalls*: https://www.rfc-editor.org/rfc/rfc4890
- RFC 4861, *Neighbor Discovery for IP version 6* (hop limit 255): https://www.rfc-editor.org/rfc/rfc4861
- RFC 3704, *Ingress Filtering for Multihomed Networks* (strict/loose RPF): https://www.rfc-editor.org/rfc/rfc3704
- systemd-run(1) (`--on-active`, transient timers): https://www.freedesktop.org/software/systemd/man/latest/systemd-run.html
- Red Hat, *Getting started with nftables* (RHEL 9): https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/configuring_firewalls_and_packet_filters/getting-started-with-nftables_firewall-packet-filters
