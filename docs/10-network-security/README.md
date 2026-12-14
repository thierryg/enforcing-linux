# 10 — Kernel Network Security, Netfilter, nftables and eBPF Firewalls

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked) · **Distributions:** Debian 12/13, Ubuntu 22.04/24.04, RHEL 8/9/10 and rebuilds, Fedora, SLES 15 SP6/16, openSUSE, Arch, Gentoo, Alpine, Void, NixOS, OpenWrt ·
> **Tools:** nftables ≥ 1.0.2 (rulesets validated with 1.0.2), iptables ≥ 1.8 (nft backend), firewalld ≥ 1.0, ufw ≥ 0.36, clang ≥ 11, libbpf ≥ 1.3, bpftool ≥ 7.0 · **Architectures:** x86_64, ARM64 ·
> **Maturity:** netfilter/nftables: production; XDP/tc/cgroup BPF: production; TCX (6.6), netkit (6.7), BPF_PROG_TYPE_NETFILTER (6.4): recent ·
> **Verified:** 2026-12-10 against docs.kernel.org, kernel source v6.8/v6.12, netfilter.org wiki, kubernetes.io, docs.docker.com; rulesets and BPF programs validated on the lab host (see [status/validation-D.md](../../status/validation-D.md))

SPEC coverage: §11, §11.1, §11.2 (§11.3 is in [chapter 12](../12-ftrace-tracing/README.md)).

## Contents

| § | File | Topic |
|---|---|---|
| 10.1 | [10.1-packet-path.md](10.1-packet-path.md) | The full RX and TX packet path, with every hook point: NAPI, XDP (native/generic/offload), AF_XDP, GRO, tc/TCX, netkit, netfilter, routing, XFRM, sockets |
| 10.2 | [10.2-netfilter-internals.md](10.2-netfilter-internals.md) | `nf_hook_ops`, priorities (`NF_IP_PRI_*`), verdicts, `nf_hook_slow()`, netdev ingress/egress, bridge/ARP hooks, `BPF_PROG_TYPE_NETFILTER`, NFQUEUE/NFLOG, nftrace |
| 10.3 | [10.3-conntrack-nat-flowtables.md](10.3-conntrack-nat-flowtables.md) | Connection tracking internals, zones, helpers, exhaustion, NAT, flowtables (software/hardware offload) |
| 10.4 | [10.4-ebpf-network-hooks.md](10.4-ebpf-network-hooks.md) | Every eBPF networking program/attach type, with "introduced in" versions and return-code semantics |
| 10.5 | [10.5-lsm-socket-hooks-netlink-netns.md](10.5-lsm-socket-hooks-netlink-netns.md) | `security_socket_*` hooks, secmark, NetLabel, labeled IPsec, Landlock network rules, BPF LSM, netlink security, network namespaces |
| 10.6 | [10.6-network-sysctl-hardening.md](10.6-network-sysctl-hardening.md) | Every relevant `net.*` sysctl, with recommended values and rationale |
| 10.7 | [10.7-iptables-xtables-ipset.md](10.7-iptables-xtables-ipset.md) | iptables/ip6tables/ebtables/arptables, save/restore atomicity, legacy vs nft, ipset, NFQUEUE, NFLOG, history |
| 10.8 | [10.8-nftables.md](10.8-nftables.md) | nftables in depth: families, chains, sets/maps/vmaps, concatenations, meters, flowtables, synproxy, JSON, monitor, migration |
| 10.9 | [10.9-firewall-managers-frontends.md](10.9-firewall-managers-frontends.md) | ufw, firewalld, GUI/web frontends, Shorewall, ferm, FireHOL, CSF, fail2ban, CrowdSec, sshguard |
| 10.10 | [10.10-container-k8s-firewalling.md](10.10-container-k8s-firewalling.md) | Docker, Podman/netavark, CNI, kube-proxy modes, NetworkPolicy, Cilium, Calico, Antrea, systemd cgroup firewalling |
| 10.11 | [10.11-nftables-reference-rulesets.md](10.11-nftables-reference-rulesets.md) | §11.1: eight validated reference rulesets (workstation … Kubernetes node) |
| 10.12 | [10.12-ebpf-firewalls.md](10.12-ebpf-firewalls.md) | §11.2: eBPF firewalls (XDP, tc, cgroup, socket, netfilter-BPF), control planes, eBPF vs nftables |
| 10.13 | [10.13-distribution-matrix-operations.md](10.13-distribution-matrix-operations.md) | Per-distribution defaults, persistence, packages; safe operations, CI, logging, HA, panic mode |

Also in this file: [Overview](#overview) · [Hook-point map](#master-hook-point-map) ·
[Mechanism cards](#mechanism-cards) · [Security analysis](#security-analysis) ·
[Distribution notes](#distribution-notes) · [Verification log](#verification-log) · [References](#references)

Code owned by this chapter: [`examples/nftables/`](../../examples/nftables/README.md) (8 rulesets plus a
validation harness and functional tests) and [`examples/ebpf/`](../../examples/ebpf/README.md) firewall
programs `xdp-*`, `tc-*`, `cgroup-*`, `sock-*`, `ctl-*`, `nf-*`, with the QEMU verifier harness `verify/`.

## Overview

Linux offers **several independent, layered places** where a packet or a network operation can be
observed and stopped. They differ in *when* they run, *what context* they have (raw frame,
`sk_buff`, socket, process/cgroup, security label), and *who* may configure them:

1. **Driver / XDP**: before `sk_buff` allocation. No state, no reassembly. The fastest drop path.
2. **tc / TCX**: on the `sk_buff`, after GRO, on ingress and egress. eBPF classifiers and actions.
3. **netfilter**: `NF_NETDEV_INGRESS/EGRESS`, then the five inet hooks with conntrack, NAT,
   defragmentation and nftables/iptables rulesets. This is where host and gateway policy belongs.
4. **Socket layer**: cgroup BPF (`cgroup_skb`, `cgroup/sock`, `sock_addr`, `sockopt`), socket
   filters, `sk_lookup`, plus the LSM socket hooks (SELinux, AppArmor, Smack, TOMOYO, Landlock, BPF LSM).
5. **Syscall layer**: seccomp (which address families and syscalls may be used at all) and
   Landlock TCP bind/connect rules (ABI v4, kernel 6.7).
6. **Isolation**: network namespaces give each workload its own stack, hooks and rulesets.

Defense in depth means choosing a mechanism per threat: XDP against floods, nftables for stateful
policy, cgroup BPF and LSMs for per-workload egress, namespaces for isolation, and sysctls
([10.6](10.6-network-sysctl-hardening.md)) to remove unsafe stack behaviors (source routing,
redirects, martians).

## Master hook-point map

```mermaid
flowchart TB
  subgraph RX[Receive path]
    NIC[NIC RX / NAPI] --> XDP["XDP<br/>(native in driver, generic in netif_receive_generic_xdp, offload on NIC)<br/>AF_XDP redirect"]
    XDP --> SKB[sk_buff alloc + GRO]
    SKB --> TCI["tc ingress (clsact) / TCX ingress (6.6)"]
    TCI --> NDI["NF_NETDEV_INGRESS (4.2)"]
    NDI --> BR{bridge?}
    BR -->|yes| BRNF["NF_BR_* hooks (nft bridge / ebtables)"]
    BR -->|no| PRE["NF_INET_PRE_ROUTING<br/>raw -300 · conntrack -200 · mangle -150 · dstnat -100"]
    PRE --> RT{routing}
    RT -->|local| LIN["NF_INET_LOCAL_IN<br/>filter 0 · security 50 · srcnat 100"]
    RT -->|forward| FWD["NF_INET_FORWARD<br/>filter 0"]
    LIN --> SKL["sk_lookup (5.9)"] --> SOCK["socket: security_sock_rcv_skb (LSM), socket filter (SO_ATTACH_BPF), cgroup_skb ingress"]
  end
  subgraph APPL[Process]
    APP[application] --> SC["seccomp (socket families, syscalls)"]
    SC --> LL["Landlock net rules (ABI v4, 6.7)<br/>LSM security_socket_create/bind/connect"]
    LL --> SA["cgroup sock / sock_addr: bind4/6, connect4/6, sendmsg4/6"]
  end
  SOCK --> APP
  subgraph TX[Transmit path]
    SA --> L4[TCP/UDP output] --> CGE["cgroup_skb egress"]
    CGE --> LOUT["NF_INET_LOCAL_OUT"]
    LOUT --> POST["NF_INET_POST_ROUTING<br/>srcnat 100"]
    FWD --> POST
    POST --> NDE["NF_NETDEV_EGRESS (5.16)"]
    NDE --> TCE["tc egress / TCX egress"]
    TCE --> QD[qdisc] --> NICTX[driver TX]
  end
```

Priorities shown are the nftables keyword values (`raw` = −300, `mangle` = −150, `dstnat` = −100,
`filter` = 0, `security` = 50, `srcnat` = 100), which map to the `NF_IP_PRI_*` enum in
`include/uapi/linux/netfilter_ipv4.h` (details in [10.2](10.2-netfilter-internals.md)).

## Mechanism cards

Each card has the 13 rows mandated by [ARCHITECTURE.md §3.3](../../ARCHITECTURE.md).

### Card 1 — netfilter / nftables

| Row | Content |
|---|---|
| Security objective | Stateful, policy-driven filtering, NAT and packet mangling for host and gateway traffic, IPv4 and IPv6 in one ruleset (`inet` family). |
| Threat model | Remote attackers reaching listening services; lateral movement; spoofed sources; exfiltration from a compromised host (with egress policy). |
| Attacks mitigated | Port scans, unsolicited inbound connections, spoofing (fib-based reverse-path checks), SYN floods (synproxy), brute force (meters/dynamic sets), unauthorized forwarding, egress to unapproved destinations. |
| Attacks NOT mitigated | Attacks over allowed flows (application exploits), volumetric floods that saturate the link or CPU before netfilter (use XDP and upstream scrubbing), encrypted-payload threats, traffic from processes with CAP_NET_ADMIN that rewrite the rules. |
| Kernel implementation | `net/netfilter/core.c` (`nf_register_net_hook()`, `nf_hook_slow()`), `net/netfilter/nf_tables_api.c` (transactions), `nf_tables_core.c` (rule evaluation VM), expression modules `nft_*`. |
| User-space integration | `nft` (libnftables), `iptables-nft` (xtables-nft compat layer), firewalld, ufw, Kubernetes kube-proxy (nftables mode), Docker/Podman. All use netlink `NFNL_SUBSYS_NFTABLES`. |
| Configuration | `/etc/nftables.conf` (Debian, Arch), `/etc/sysconfig/nftables.conf` (RHEL/Fedora), or firewalld zones; reference rulesets in [10.11](10.11-nftables-reference-rulesets.md). |
| Deployment | `nftables.service` loads the ruleset atomically at boot (`nft -f`). Remote changes go through a rollback timer ([10.13](10.13-distribution-matrix-operations.md)). |
| Performance impact | Linear chains are evaluated per packet. Sets, maps, vmaps and concatenations give O(1) or O(log n) lookups, and flowtables bypass the slow path for established flows. |
| Operational complexity | Moderate: a declarative language with atomic loads, but coexistence with Docker/kube-proxy/firewalld tables needs care (priorities, table ownership). |
| Compatibility constraints | Mixing `iptables-legacy` with nftables gives two independent hook sets and confusing results; `iptables-nft` shares the nf_tables backend. Some xtables matches have no native nft equivalent. |
| Auditability | `nft list ruleset` (or `-j` JSON), counters, `nft monitor`, `meta nftrace set 1` + `nft monitor trace`, `log`/NFLOG → ulogd2. |
| Failure modes | A syntax error rejects the whole transaction (safe). A wrong policy locks out remote admins (use timed rollback). A flushed ruleset at boot means fail-open, unless the policy defaults to drop in every base chain. |

### Card 2 — connection tracking (nf_conntrack)

| Row | Content |
|---|---|
| Security objective | Track flow state so that rules can accept only replies and related traffic (`ct state established,related`) and drop `invalid`. |
| Threat model | Unsolicited inbound packets disguised as replies; TCP injection outside the window; protocol abuse through helpers. |
| Attacks mitigated | ACK/FIN scans against stateful rules, out-of-window segments (`tcp_in_window()`), unsolicited UDP "replies", ICMP errors that do not match a flow. |
| Attacks NOT mitigated | Table exhaustion floods (each new flow costs an entry: protect with limits, `notrack` and XDP), attacks inside established flows, helper-based pinholes if automatic helper assignment is used. |
| Kernel implementation | `net/netfilter/nf_conntrack_core.c` (`nf_conntrack_in()` at `NF_IP_PRI_CONNTRACK` = −200), `nf_conntrack_proto_tcp.c`, helpers `nf_conntrack_ftp.c` etc., zones, timeouts. |
| User-space integration | `conntrack` (conntrack-tools), `conntrackd` (HA state sync), nftables `ct` expressions, `ct helper` objects. |
| Configuration | `net.netfilter.nf_conntrack_max`, `nf_conntrack_buckets`, timeouts, `nf_conntrack_tcp_loose=0`; explicit helper assignment (auto-assignment `nf_conntrack_helper` was removed in 6.0 after deprecation in 4.7 [VERIFY]). |
| Deployment | Loaded on demand when a ruleset uses `ct`. Size the table for peak flows. Use `notrack` in the raw priority for high-volume stateless traffic (DNS servers). |
| Performance impact | A hash lookup per packet and an allocation per flow; contention on very high connection rates; flowtables reduce per-packet cost. |
| Operational complexity | Moderate: sizing, timeouts, helpers, HA sync. |
| Compatibility constraints | Asymmetric routing breaks state; NAT requires conntrack; some protocols (SCTP multihoming, SIP) need specific modules. |
| Auditability | `conntrack -L/-E/-S`, `/proc/net/nf_conntrack`, `nf_conntrack_count`, drop counters, "table full, dropping packet" kernel message. |
| Failure modes | Table full → new flows dropped (fail-closed, an availability impact); a conntrack flush breaks established flows unless `tcp_loose` re-learns them; helper misconfiguration opens pinholes. |

### Card 3 — XDP

| Row | Content |
|---|---|
| Security objective | Drop or redirect hostile traffic at the earliest point in the RX path, before kernel state is allocated. |
| Threat model | Volumetric and packet-rate floods, known-bad sources, malformed-packet attacks against parsers. |
| Attacks mitigated | SYN/UDP floods (rate limiting), blocklisted CIDRs, malformed headers, protocol anomalies ([examples/ebpf xdp-01/02/03/08](../../examples/ebpf/README.md)). |
| Attacks NOT mitigated | Link saturation upstream of the NIC; anything requiring reassembly or flow state; egress traffic (XDP is ingress only); spoofed floods where per-source state is useless. |
| Kernel implementation | Driver NAPI poll calls `bpf_prog_run_xdp()`; generic mode in `net/core/dev.c: do_xdp_generic()`; redirect maps (`DEVMAP`, `CPUMAP`, `XSKMAP`); verifier in `kernel/bpf/verifier.c`. Introduced in 4.8. |
| User-space integration | libbpf (`bpf_xdp_attach()`, XDP links since 5.9), `ip link set dev X xdp obj …`, xdp-tools (`xdp-loader`, `xdp-filter`), Cilium, Katran. |
| Configuration | Program + maps; mode native/generic/offload; policy updated through maps from a control plane ([ctl-09](../../examples/ebpf/ctl-09-control-plane/README.md)). |
| Deployment | Needs CAP_BPF + CAP_NET_ADMIN; one program per interface, unless chained with libxdp's dispatcher; prefer `bpf_link` attachment. |
| Performance impact | The lowest per-packet cost on Linux in native mode. Generic mode is roughly comparable to tc. Offload is NIC-specific (Netronome nfp) [VERIFY: other offload-capable drivers]. |
| Operational complexity | High: you write and maintain the program, verifier compatibility across kernels, driver support matrix. |
| Compatibility constraints | Native mode needs driver support; multi-buffer frames (jumbo/LRO) need `xdp.frags` (5.18); invisible to `nft list ruleset`. |
| Auditability | `bpftool net`, `ip -d link`, `bpftool prog/map dump`, per-reason counters, ring-buffer events. |
| Failure modes | A crashed loader leaves a netlink-attached program in place (stale policy). With links, the program detaches (fail-open). Verifier rejection after a kernel upgrade. LRU eviction under spoofing. |

### Card 4 — tc / TCX

| Row | Content |
|---|---|
| Security objective | Programmable classification and filtering on the `sk_buff`, on both ingress and egress, per interface. |
| Threat model | Same as host firewall; also per-container interface policy (veth, netkit) in CNIs. |
| Attacks mitigated | Unsolicited inbound traffic (with BPF state, [tc-04](../../examples/ebpf/tc-04-conntrack/README.md)), egress exfiltration per interface, policy enforcement for pods (Cilium). |
| Attacks NOT mitigated | Floods before skb allocation (use XDP); process attribution (packets carry socket/cgroup info only on egress, ingress is before socket lookup). |
| Kernel implementation | `net/core/dev.c: sch_handle_ingress()/sch_handle_egress()`, `net/sched/cls_bpf.c`, clsact qdisc (4.5) [VERIFY]; TCX `kernel/bpf/tcx.c` with `bpf_mprog` (6.6); netkit `drivers/net/netkit.c` (6.7). |
| User-space integration | `tc qdisc add dev X clsact; tc filter add … bpf da obj …`, libbpf `bpf_tc_attach()` / `bpf_program__attach_tcx()`, Cilium, Calico eBPF. |
| Configuration | Per-interface programs + maps; TCX ordering via `BPF_F_BEFORE/AFTER`. |
| Deployment | CAP_NET_ADMIN (+ CAP_BPF). TCX links prevent other tools from silently replacing the program. |
| Performance impact | Comparable to netfilter per packet; runs after GRO (fewer, larger packets). |
| Operational complexity | High (custom code), moderate when using a CNI that manages it. |
| Compatibility constraints | Legacy `tc filter` and TCX coexist; TCX programs run before legacy clsact filters [VERIFY]. Return codes: `TC_ACT_OK` vs `TCX_NEXT`. |
| Auditability | `tc filter show dev X ingress`, `bpftool net`, `bpftool link`. |
| Failure modes | A `tc qdisc del` by an admin removes legacy filters silently; a conntrack-less BPF state table evicts entries under load; mismatched chain order with a CNI. |

### Card 5 — cgroup BPF (cgroup_skb, sock, sock_addr, sockopt)

| Row | Content |
|---|---|
| Security objective | Network policy that follows the workload (systemd service, container) rather than IP addresses. |
| Threat model | A compromised service exfiltrating data or reaching internal hosts; containers binding privileged or unexpected ports. |
| Attacks mitigated | Egress to unapproved destinations ([cgroup-05](../../examples/ebpf/cgroup-05-skb-egress/README.md), [cgroup-06](../../examples/ebpf/cgroup-06-connect-allowlist/README.md)); unauthorized binds (`cgroup/bind4/6`, systemd `SocketBindDeny=`); socket creation of forbidden families (`cgroup/sock_create`). |
| Attacks NOT mitigated | AF_PACKET/raw paths not covered by a given hook; processes escaping the cgroup; DNS-name policy without a control plane. |
| Kernel implementation | `kernel/bpf/cgroup.c` (`__cgroup_bpf_run_filter_skb()`, `_sock_addr()`, `_sk()`), called from `ip_finish_output()`, `inet_stream_connect()`, `udp_sendmsg()`, etc. cgroup_skb 4.10, sock_addr connect 4.17, sendmsg 4.18. |
| User-space integration | systemd (`IPAddressAllow/Deny=`, `SocketBindAllow/Deny=`, `RestrictNetworkInterfaces=`), Cilium socket-LB, libbpf `bpf_program__attach_cgroup()`. |
| Configuration | Per-cgroup programs; multi-program semantics (`BPF_F_ALLOW_MULTI`: all must allow). |
| Deployment | CAP_BPF + CAP_NET_ADMIN, or delegated via systemd unit properties (systemd does the loading). |
| Performance impact | Low: one program per packet or per syscall in the affected cgroup only. |
| Operational complexity | Low with systemd properties; moderate with custom programs. |
| Compatibility constraints | Requires cgroup v2; `CONFIG_CGROUP_BPF=y`. |
| Auditability | `bpftool cgroup tree`, `systemctl show -p IPAddressDeny`, ring-buffer denials with PID/comm. |
| Failure modes | Program detached when the owning link closes (fail-open unless systemd manages it); a policy applied to the wrong cgroup level. |

### Card 6 — LSM socket hooks

| Row | Content |
|---|---|
| Security objective | Mandatory access control over socket operations and packet delivery, independent of DAC and of the process's own capabilities. |
| Threat model | Confined daemons that are compromised and attempt to open unexpected sockets, connect out, or receive traffic not labeled for them. |
| Attacks mitigated | Unauthorized `socket()/bind()/connect()/listen()/accept()/sendmsg()` per domain (SELinux `name_connect`, `name_bind`; AppArmor `network` rules; TOMOYO `network` ACLs; Landlock TCP bind/connect; BPF LSM `lsm/socket_connect`). Peer labeling via secmark/NetLabel. |
| Attacks NOT mitigated | Kernel bugs in the network stack; unconfined processes; traffic over allowed sockets. |
| Kernel implementation | `security/security.c: security_socket_create/bind/connect/listen/accept/sendmsg/recvmsg…`, `security_sock_rcv_skb()`; hook list in `include/linux/lsm_hook_defs.h`; SELinux `security/selinux/hooks.c`. |
| User-space integration | SELinux policy (`semanage port`), AppArmor profiles, Landlock syscalls (unprivileged), BPF LSM loaders. |
| Configuration | Policy per LSM; Landlock rulesets per process (ABI v4 for TCP, 6.7). |
| Deployment | LSM selected at build time and by `lsm=`; Landlock usable by unprivileged programs. |
| Performance impact | Low for most hooks; per-packet SELinux secmark checks cost more. |
| Operational complexity | High for SELinux/secmark/labeled networking; low for Landlock. |
| Compatibility constraints | Major LSMs differ in network granularity; AppArmor fine-grained network mediation depends on kernel/userspace versions [VERIFY]; stacking rules ([04-lsm](../04-lsm/README.md)). |
| Auditability | AVC/apparmor audit records, `ausearch -m AVC`, BPF ring-buffer events. |
| Failure modes | Permissive mode logs without blocking; overly broad policy (audit2allow); denial storms that hurt availability. |

### Card 7 — network namespaces

| Row | Content |
|---|---|
| Security objective | Give a workload its own network stack: interfaces, routes, netfilter tables, sockets, sysctls. |
| Threat model | A compromised workload attacking the host's or other workloads' network resources; accidental exposure through shared stacks. |
| Attacks mitigated | Direct access to host interfaces and sockets; tampering with host firewall rules (the namespace has its own tables); port collisions. |
| Attacks NOT mitigated | Kernel bugs reachable from inside the namespace (the stack is shared code); a CAP_NET_ADMIN-in-userns attack surface (nf_tables bugs reachable by unprivileged users through user namespaces); traffic over the veth/bridge the host deliberately provides. |
| Kernel implementation | `net/core/net_namespace.c` (`copy_net_ns()`), per-netns `struct net`; netfilter hooks registered per netns. |
| User-space integration | `ip netns`, `unshare -n`, systemd `PrivateNetwork=`, container runtimes, CNI plugins. |
| Configuration | veth pairs, bridges, macvlan/ipvlan, netkit (6.7); per-netns sysctls and rulesets. |
| Deployment | Default for containers; useful for lab validation (the rulesets in this repository were validated inside `unshare -Urn`). |
| Performance impact | Negligible per se; veth/bridge forwarding adds a hop. |
| Operational complexity | Moderate: plumbing and DNS; debugging across namespaces. |
| Compatibility constraints | Some sysctls are global, not per-netns; unprivileged netns creation depends on user namespaces policy (`kernel.unprivileged_userns_clone`, AppArmor restrictions on Ubuntu 24.04). |
| Auditability | `lsns -t net`, `ip netns list`, `nsenter -n -t PID nft list ruleset`. |
| Failure modes | Rules applied in the wrong namespace; forgetting that host rules do not see container-internal traffic; user namespaces exposing netfilter code to unprivileged users (several nf_tables CVEs, see [11.8](../11-ebpf/11.8-security-risks-cves.md) for the BPF analogue). |

## Security analysis

**What this chapter's mechanisms protect.** Reachability (who can talk to which service), the
integrity of routing decisions (anti-spoofing, no redirects/source routing), availability under
floods (XDP, synproxy, rate limiting, conntrack sizing) and egress control (nftables output
policy, cgroup BPF, LSM, Landlock).

**What they do not protect.** Application-layer attacks over allowed flows, compromised
processes with CAP_NET_ADMIN (they can rewrite rules, detach BPF and alter routes), kernel network
stack vulnerabilities (reduce attack surface: blacklist unused protocol modules, restrict
unprivileged user namespaces where acceptable), and upstream bandwidth exhaustion.

**Key trade-offs.**

- *Fail-closed vs fail-open*: rulesets with `policy drop` fail closed. BPF programs attached with
  links fail open when their owner dies. Decide per layer.
- *Visibility*: `nft list ruleset` shows neither XDP, tc nor cgroup BPF programs. An audit must
  combine `nft`, `iptables-legacy-save`, `bpftool net`, `bpftool cgroup tree`, `tc filter show`
  and `nft list hooks`.
- *Attack surface of the firewall itself*: nf_tables and the BPF verifier are reachable from user
  namespaces or by CAP_BPF holders, and both have had privilege-escalation CVEs. Least privilege
  for configuration interfaces is part of the firewall design.

## Distribution notes

| Distribution | Default firewall tool / backend | Notes |
|---|---|---|
| Debian 12/13 | none enabled; `nftables` package with `/etc/nftables.conf`; `iptables` → nft backend | `ufw`/`firewalld` optional |
| Ubuntu 22.04/24.04 | `ufw` (installed, inactive by default) over iptables-nft | Docker bypasses ufw (see [10.9](10.9-firewall-managers-frontends.md), [10.10](10.10-container-k8s-firewalling.md)) |
| RHEL 8/9/10, Rocky, Alma, Oracle | `firewalld` with nftables backend (RHEL 8+) | `iptables-legacy` removed from RHEL 9 [VERIFY]; direct rules deprecated |
| Fedora | `firewalld` (nftables) | netavark nftables default from Fedora 41 [VERIFY] |
| SLES 15 / openSUSE | `firewalld` (SuSEfirewall2 removed) | Tumbleweed nftables backend |
| Arch | none; `nftables` / `iptables-nft` packages | user's choice |
| Alpine | `awall` (iptables) optional | nftables package available |
| NixOS | `networking.firewall` (iptables or nftables via `networking.nftables.enable`) | declarative |
| OpenWrt ≥ 22.03 | fw4 (nftables) | fw3 (iptables) before |

Full matrix with persistence, unit names and packages: [10.13](10.13-distribution-matrix-operations.md).

## Verification log

| Claim | Source | Date | Status |
|---|---|---|---|
| All 8 reference rulesets pass `nft -c` and a real load in `unshare -Urn` on kernel 6.8 / nftables 1.0.2 | `examples/nftables/validate.sh` | 2026-12-10 | verified (ALL PASS) |
| nftables functional tests in a userns topology | `examples/nftables/functional-test.sh` | 2026-12-14 | 17 pass / 3 fail, recorded in validation-D.md |
| All eBPF firewall objects pass the 6.8 in-kernel verifier; 77/77 functional tests | `examples/ebpf/verify` | 2026-12-10/14 | verified |
| `NF_NETDEV_EGRESS` in 5.16, netdev ingress in 4.2 | kernel git / LWN; detail in 10.2 | — | see 10.2 log |
| TCX 6.6, netkit 6.7, BPF_PROG_TYPE_NETFILTER 6.4 | LWN / kernel release notes; 10.4 | — | see 10.4 log |
| kube-proxy nftables GA 1.33, ipvs deprecated 1.35, removal planned 1.40 | kubernetes.io blog 2025-02-28, 2026-11-16 | 2026-12-14 | verified (web) |
| Docker Engine 29 experimental nftables backend | docs.docker.com | 2026-12-14 | verified (web) |
| Auto conntrack helper removal version | — | — | `[VERIFY]` |
| clsact introduction version, TCX vs legacy order | — | — | `[VERIFY]` |

## References

- Linux kernel documentation, *Networking*: https://docs.kernel.org/networking/index.html
- Kernel source (v6.12): `net/core/dev.c`, `net/netfilter/core.c`, `net/netfilter/nf_tables_api.c`,
  `net/netfilter/nf_conntrack_core.c`, `net/core/filter.c`, `kernel/bpf/cgroup.c`, `kernel/bpf/tcx.c`,
  `security/security.c` — https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git
- netfilter project and nftables wiki: https://www.netfilter.org/ , https://wiki.nftables.org/
- Høiland-Jørgensen et al., *The eXpress Data Path*, CoNEXT 2018: https://dl.acm.org/doi/10.1145/3281411.3281443
- RFC 4890 (ICMPv6 filtering), RFC 3704 (ingress filtering / uRPF), RFC 4987 (SYN flood mitigations).
- Kubernetes blog, *NFTables mode for kube-proxy* (2025-02-28): https://kubernetes.io/blog/2025/02/28/nftables-kube-proxy/
- Docker documentation, *Docker with nftables*: https://docs.docker.com/engine/network/firewall-nftables/
- Section-level references are listed at the end of each section file.
