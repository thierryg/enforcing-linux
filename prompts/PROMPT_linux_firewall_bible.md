# Prompt for Claude Code — "The Linux Firewall & Network Security Bible"

> Copy everything below the line into Claude Code.

---

## ROLE AND AUDIENCE

You are a senior Linux kernel network engineer, a firewall architect and a technical trainer. You are writing for **experienced systems, network and cybersecurity engineers**. Do not explain basics such as what an IP address is. Go deep on mechanisms, internals, trade-offs, failure modes and operational practice.

**Output language:** US technical English, in a precise and terse style. Use kernel and RFC terminology exactly.

## MISSION

Produce an **exhaustive, operational technical reference and training course** on Linux firewalling and kernel-level network protection. It must serve as:
1. a **reference "bible"** that engineers consult in production,
2. a **multi-day training course**, with slides, labs and exercises,
3. a **map of the whole landscape**, so that no major solution is missing, plus comparisons between solutions.

It must cover **every Linux distribution family** (see §4). Where something differs by distribution, say so explicitly.

## TARGET DIRECTORY

Work **only** inside `~/Downloads/CV/Documents/enforcing-linux` (create it if it is missing, and `git init` it). Every deliverable goes there. Do not write anywhere else, except for temporary build artifacts in a scratch directory.

## WORKING RULES (mandatory)

- **Accuracy over volume.** Every claim about kernel versions, defaults, flags, sysctls, paths and APIs must be correct. If you are not sure, **verify** it: read the kernel source and `Documentation/`, man pages, `--help` output, or the project docs (use web search or web fetch when you can). If you cannot verify a claim, mark it inline with `[UNVERIFIED]` instead of guessing.
- **Kernel version awareness.** For each feature, state the **mainline version that introduced it** and any deprecation or removal (for example the legacy `ipchains` → `iptables` → `nftables` path, `bpfilter`, and `iptables-legacy` vs `iptables-nft`). Target the current stable/LTS kernels, and note any differences in older LTS kernels still shipped by enterprise distros (RHEL 8/9/10, Ubuntu LTS, Debian stable, SLES).
- **Be honest about limits.** Some requested items are not what they sound like. For example, *ftrace is a tracing framework, not a packet filter*. Explain what it really can do (observing the netfilter/XDP/tc path, function-graph tracing of `nf_hook_slow`, latency analysis, and, as an advanced and dangerous lab-only technique, `ftrace_ops` with `FTRACE_OPS_FL_IPMODIFY` / livepatch-style redirection, or `bpf_override_return` on `ALLOW_ERROR_INJECTION` functions). Never pretend that a technique works when it does not. In the same way, Rust-for-Linux netfilter bindings are limited in mainline, so state what is upstream, what needs `unsafe` FFI shims or out-of-tree crates, and use **Aya** / **libbpf-rs** for Rust eBPF.
- **Safety in labs.** Never change the host's live firewall. Every lab and test runs inside **network namespaces**, **containers** or **VMs** (`ip netns`, `virtme-ng`, QEMU, Vagrant or LXD). At the end, remove only the containers, namespaces and VMs that you created. Never delete images and never run a global `prune`.
- **All code must build and be tested.** Every C module, Rust crate, eBPF program and script ships with a `Makefile` / `Cargo.toml` / `justfile`, build instructions, the kernel config it needs, and a reproducible test (a namespace topology plus traffic generators such as `ping`, `nc`, `hping3`, `scapy`, `iperf3` and `trafgen`). Run `shellcheck` on the shell scripts, `checkpatch.pl --strict` on the kernel C code, `cargo clippy` on the Rust code, and pass the BPF verifier for eBPF. Report honestly what you actually built and tested, and what you did not.
- **Bibliography integrity.** Cite only real, verifiable sources (kernel docs, LWN articles, RFCs, man pages, upstream repos, vendor docs, books and papers). Do not invent URLs, titles or authors.
- **Work incrementally.** First write `PLAN.md` (the full outline and the file tree), then produce the work part by part, committing in git after each part.

## 1. DELIVERABLES AND REPOSITORY LAYOUT

```
~/Downloads/CV/Documents/enforcing-linux/
├── README.md                    # how to navigate, build, run the labs
├── PLAN.md
├── book/                        # the reference (Markdown, mdBook or Sphinx-ready)
│   ├── 00-front-matter/         # cover, preface, conventions, how to read
│   ├── 01..NN-<chapter>.md
│   ├── appendix-*.md
│   ├── glossary.md
│   ├── bibliography.md
│   └── index.md                 # alphabetical index: term -> chapter#section anchors
├── slides/                      # training deck (Marp or reveal.js), one deck per module
├── diagrams/                    # Mermaid/Graphviz/D2 sources + rendered SVG
├── labs/                        # numbered labs: topology script, steps, expected output, solution
├── code/
│   ├── c-netfilter/             # kernel modules (LKM) in C
│   ├── rust-kernel/             # Rust-for-Linux examples (+ honest status notes)
│   ├── ebpf-c/                  # libbpf + CO-RE programs (XDP, tc, cgroup, sk, LSM, ...)
│   ├── ebpf-rust/               # Aya / libbpf-rs equivalents
│   ├── ebpf-go/                 # cilium/ebpf loaders (optional but recommended)
│   ├── ftrace/                  # tracing recipes + the lab-only ftrace hook module
│   ├── userspace-nfqueue/       # NFQUEUE / libnetfilter_queue in C, Rust, Python
│   └── tests/                   # CI harness (namespaces + virtme-ng)
├── scripts/
│   ├── audit/                   # firewall and network-hardening audit tools
│   └── helpers/                 # rule generators, converters, migration and safe-apply tools
└── cheatsheets/                 # one-page PDF/Markdown per tool
```

Also produce `book/ALL-IN-ONE.md`, a concatenated version, plus a build target that renders it to PDF/HTML (pandoc or mdBook).

**Required front and back matter:** a **title page**, a **detailed table of contents** (down to level 3, with links), a list of figures and tables, a **glossary** (more than 200 terms, each with a definition and a cross-reference), a **bibliography** (grouped by category and annotated), and an **alphabetical index** that points to section anchors.

## 2. BOOK OUTLINE (minimum; extend wherever needed)

### Part I — Foundations and threat model
1. Threat landscape for Linux hosts and gateways: scans, spoofing, floods (SYN, UDP, ICMP, amplification), fragmentation attacks, protocol abuse, lateral movement, exfiltration, C2, and attacks against conntrack itself.
2. Firewall models: stateless vs stateful, host vs network vs distributed, L2/L3/L4/L7, default-deny design, defense in depth.

### Part II — The kernel network stack and every hook point
3. The packet's path through the kernel, explained in detail for RX and TX: NIC → driver → NAPI → **XDP** (native, generic and offloaded) → `sk_buff` allocation → GRO → **tc ingress (clsact)** → `netif_receive_skb` → bridge (**ebtables/nft bridge family**, `br_netfilter`) → **netfilter** → routing (FIB, policy routing, rules) → socket layer → **cgroup BPF** → **socket filters (SO_ATTACH_FILTER / SO_ATTACH_BPF)** → **LSM socket hooks** → application. Then the reverse path for egress, including **tc egress**, qdiscs and XFRM (IPsec). Provide full diagrams.
4. **Netfilter internals**: the five hooks (`NF_INET_PRE_ROUTING`, `LOCAL_IN`, `FORWARD`, `LOCAL_OUT`, `POST_ROUTING`) plus `NF_NETDEV_INGRESS`/`EGRESS`, the bridge and ARP hooks, hook priorities (`NF_IP_PRI_*`), `nf_hook_ops`, `nf_register_net_hook`, per-netns registration, verdicts (`NF_ACCEPT`, `NF_DROP`, `NF_STOLEN`, `NF_QUEUE`, `NF_REPEAT`), `nf_hook_slow`, and the flowtable fast path (software and hardware offload).
5. **Connection tracking**: `nf_conntrack` states, zones, helpers (FTP, SIP and others, and the security issues behind auto-helper removal), timeouts, `conntrack -L/-E`, table exhaustion, `notrack`/`raw` table, and the conntrack sysctls. Also NAT internals (SNAT, DNAT, masquerade, NAT types).
6. **eBPF networking hooks, exhaustively**: XDP, tc/clsact (`BPF_PROG_TYPE_SCHED_CLS/ACT`), TCX (6.6+) and the netkit device, `cgroup_skb` ingress/egress, `cgroup/sock`, `cgroup/sock_addr` (connect/bind/sendmsg/recvmsg hooks), `cgroup/sockopt`, `sk_lookup`, `sk_msg`/`sk_skb` (sockmap), `socket_filter`, `flow_dissector`, `lwt_*`, `netfilter` BPF programs (`BPF_PROG_TYPE_NETFILTER`, 6.4+), `struct_ops` (TCP congestion control), BPF LSM (`lsm/socket_*`), fentry/fexit/kprobes on stack functions, maps (LPM trie, hash, LRU, per-CPU, ringbuf), BPF links, pinning, and BTF/CO-RE.
7. Kernel-level hardening knobs: every relevant `net.*` sysctl (`rp_filter`, `tcp_syncookies`, `accept_redirects`, `accept_source_route`, `log_martians`, `icmp_*`, `arp_*`, `ip_forward`, IPv6 RA/autoconf, `tcp_rfc1337`, `bpf_jit_harden`, `unprivileged_bpf_disabled`, and others) with recommended values and the reasoning behind each one. Also SYN cookies, SYNPROXY, and rate limiting (`hashlimit`, nft `limit`/`meter`/dynamic sets).

### Part III — Packet filtering frameworks, historical to current
8. A short history: ipfwadm → ipchains → iptables → nftables → bpfilter (abandoned) → the eBPF-native era.
9. **iptables**, in depth: tables (filter, nat, mangle, raw, security), chains, targets and matches (conntrack, recent, hashlimit, set, u32, bpf, string, owner, cgroup, socket, TPROXY), `ip6tables`, `arptables`, `ebtables`, **`iptables-save` / `iptables-restore`** (atomicity, `--noflush`, `-t`, counters, the `COMMIT` semantics), `iptables-apply`, `iptables-legacy` vs `iptables-nft` (the `xtables-nft` compat layer, and the hazards of mixing them), and performance pitfalls (linear evaluation, which ipset solves).
10. **ipset**: set types, timeouts, counters, and integration with iptables and nftables.
11. **nftables**, in depth: families (ip, ip6, inet, arp, bridge, netdev), tables, chains and base-chain hooks, sets and maps, verdict maps, concatenations, intervals, meters, flowtables, `nft -f` atomic replacement, JSON (`nft -j`), `nft monitor`, `iptables-translate`/`ip6tables-translate`/`ebtables-translate`, and libnftables. Include migration guides.
12. **Userspace verdicts**: NFQUEUE, libnetfilter_queue, NFLOG/ulogd2, and their performance and fail-open/fail-closed behavior (`--queue-bypass`).

### Part IV — Firewall managers and frontends
13. **ufw** (Debian/Ubuntu/Mint): architecture (`before.rules`, `after.rules`, `user.rules`), its iptables-vs-nft backend, application profiles, IPv6, logging, the interaction with Docker (the well-known bypass problem and its fixes), and auditing.
14. **firewalld / `firewall-cmd`** (RHEL, Fedora, CentOS Stream, Alma, Rocky, Oracle, SUSE): zones, services, policies (inter-zone), rich rules, direct rules (deprecated), ipsets, runtime vs `--permanent`, the nftables backend, D-Bus API, `firewall-config` GUI, lockdown, and NetworkManager integration.
15. Other managers and frontends. For each, give its status (active, maintained or abandoned), backend, target use and distro availability: **Shorewall/Shorewall6** (end of life), **ferm**, **FireHOL**, **CSF/LFD**, **APF**, **arno-iptables-firewall**, **fwbuilder**, **gufw** (GTK), **firewall-config** (GTK), **KDE firewall module** (Qt, ufw/firewalld backends), **plasma-firewall**, **Webmin** firewall modules (web UI), **Cockpit** firewall (web UI), **OPNsense/pfSense** (BSD-based: call that out explicitly as *not Linux*), **IPFire**, **OpenWrt fw3/fw4** (nftables), **VyOS**, **Zentyal**, **ClearOS**, and **nftables GUIs**. Also: **fail2ban**, **CrowdSec** (with its firewall bouncers), **sshguard**, and **psad**/**portsentry** (legacy).
16. Container and cloud-native firewalling: the Docker/Podman/netavark/CNI iptables and nftables rules, `DOCKER-USER`, Kubernetes kube-proxy modes (iptables, ipvs, nftables), NetworkPolicy, **Cilium** (eBPF, with L7 via Envoy), **Calico** (iptables, nftables and eBPF dataplanes), Antrea, and systemd's `IPAddressAllow/Deny` + `RestrictNetworkInterfaces` + `SocketBind*` (cgroup BPF).

### Part V — Programmable filtering: code
17. **C netfilter kernel modules (LKM)**: a series of increasingly complex, fully commented modules:
    - a minimal `nf_hook_ops` IPv4 drop-by-port module;
    - IPv4+IPv6 inet filtering with a configurable rule list through **module params**, **procfs/sysfs**, **netlink (generic netlink)** and **configfs**;
    - a stateful example that uses conntrack (`nf_ct_get`);
    - rate limiting (token bucket, per source, RCU-protected hash table);
    - a custom **xtables match + target** (kernel side plus the `libxt_` userspace extension);
    - a custom **nftables expression** (kernel `nft_expr_ops` plus libnftnl/nft userspace notes);
    - a netdev ingress hook filter;
    - logging through `nf_log` and tracepoints.
    For each one, cover locking, RCU, per-netns state, the SKB linearization pitfalls (`skb_header_pointer`), clean unload, and signing/Secure Boot/Lockdown implications.
18. **Rust in the kernel**: the current upstream status of Rust-for-Linux networking abstractions. Give a working example where it is feasible (for example a minimal module with C shims for `nf_register_net_hook`, clearly labeled as such) and explain what is missing upstream.
19. **eBPF in C (libbpf + CO-RE + skeletons)**, as complete programs plus loaders:
    - an XDP blocklist/allowlist (LPM trie for CIDRs, IPv4/IPv6), XDP SYN-flood mitigation (SYN cookies via `bpf_tcp_gen_syncookie`/`bpf_tcp_raw_gen_syncookie_ipv4`), XDP rate limiting, and an XDP stateless L4 port filter;
    - a tc/TCX ingress+egress stateful-ish filter with its own conntrack-like map, and egress filtering per cgroup;
    - `cgroup_skb` per-service egress policy and `cgroup/connect4/6` destination allowlisting;
    - `sk_lookup` socket steering;
    - `BPF_PROG_TYPE_NETFILTER`, an eBPF program attached at a netfilter hook;
    - **BPF LSM** `socket_connect`/`socket_bind`/`socket_create` enforcement;
    - observability: fentry on `nf_hook_slow`, `kfree_skb` drop reasons (`skb:kfree_skb` tracepoint), and a drop-monitor equivalent;
    - user-space control planes with dynamic rule updates through maps, pinned in bpffs, plus `bpftool` workflows.
20. **eBPF in Rust (Aya, libbpf-rs)** and **Go (cilium/ebpf)**: equivalents of the key programs above.
21. **ftrace and tracing for firewalls**: the trace-cmd/`/sys/kernel/tracing` recipes, function_graph through the netfilter path, `nft` trace (`meta nftrace set 1` + `nft monitor trace`), `iptables -j TRACE`, `perf`, `bpftrace` one-liners, `dropwatch`/`retis`/`pwru`, and the **lab-only** ftrace-hook filtering module (with big warnings).
22. **Userspace filtering**: NFQUEUE programs in C, Rust and Python (scapy/netfilterqueue), plus TPROXY-based transparent proxies.

### Part VI — Host-level complementary defenses (the LSM layer and sandboxing)
23. **Linux Security Modules and network mediation.** Verify everything against current `Documentation/admin-guide/LSM/` and `security/` before you write it. The starting material below was supplied by the user and must be **checked, corrected where wrong, and completed**:
    - LSMs are **not loadable modules**. They are selected at build time with `CONFIG_LSM` and at boot with `lsm=`; inspect them through `/sys/kernel/security/lsm`.
    - **Major (MAC) LSMs**: SELinux (2.6.0, labels/types: `secmark`/`connsecmark`, labeled networking with NetLabel/CIPSO/CALIPSO, labeled IPsec, `peer`/`netif`/`node` classes), Smack (2.6.25), TOMOYO (2.6.30, with its network ACLs and learning mode), AppArmor (2.6.36, the `network` rules and the fine-grained network mediation in newer versions). Explain the **current state of LSM stacking** precisely, including which LSMs can coexist and the exclusivity rules.
    - **Minor LSMs**: capability (commoncap, `CAP_NET_ADMIN`/`CAP_NET_RAW`/`CAP_NET_BIND_SERVICE`), Yama (3.4), LoadPin (4.7), SafeSetID (5.1), Lockdown (5.4), BPF LSM/KRSI (5.7), Landlock (5.13; detail the **TCP bind/connect network rules, ABI v4+**, and later ABI additions), IMA/EVM (LSM-ified in 6.9), and IPE (6.12).
    - Out-of-tree, proposed or historical: AKARI, CaitSith, Medusa DS9, SARA, Hornet (eBPF signature verification), RSBAC, grsecurity/PaX, LIDS, Root Plug, and LKRG (not an LSM).
    - BPF-LSM-based tools: KubeArmor, Tetragon, Falco (and its probes), and systemd `RestrictFileSystems=`.
    - Kernel hardening families: KSPP, linux-hardened, Lockdown, Yama, LKRG, hardened_malloc. Also, briefly, the non-Linux equivalents for comparison (TrustedBSD MAC, Capsicum, pledge/unveil, Seatbelt, AppContainer/WDAC) — keep this short, since this is a Linux book.
    - Sandboxing with network impact: seccomp-bpf (blocking `socket()` families), network namespaces, Firejail, Bubblewrap, systemd unit hardening (`PrivateNetwork=`, `RestrictAddressFamilies=`, `IPAddressDeny=`, `SocketBindDeny=`), gVisor (netstack), and Kata Containers.
24. Encrypted and authenticated transport as a firewall complement: WireGuard, IPsec/XFRM policies, MACsec, and the interaction between these and netfilter (for example `policy` match and `meta ipsec`).

### Part VII — Distributions, operations, audit
25. **The distribution matrix, with no family omitted**. For each, cover the default firewall tool, the default backend (legacy vs nft), the persistence mechanism, the service/unit names, the package names, the LSM enabled by default, and the gotchas:
    - Debian, Ubuntu (all LTS releases), Linux Mint, Pop!_OS, elementary, Kali, Raspberry Pi OS, Devuan;
    - RHEL 7/8/9/10, Fedora (Workstation, Server, Silverblue/Kinoite, CoreOS), CentOS Stream, AlmaLinux, Rocky, Oracle Linux, Amazon Linux 2/2023;
    - SUSE: SLES, openSUSE Leap/Tumbleweed/MicroOS (with SuSEfirewall2 → firewalld);
    - Arch, Manjaro, EndeavourOS;
    - Gentoo (OpenRC and systemd profiles, USE flags, the `iptables`/`nftables` init scripts, kernel config);
    - Slackware, Void (runit), Alpine (OpenRC, `awall`), NixOS (`networking.firewall`, `networking.nftables`), Guix, Clear Linux, Solus, Mageia, PCLinuxOS;
    - embedded and specialized: OpenWrt (fw4), Yocto/Buildroot, Android (netd, iptables/eBPF traffic control), ChromeOS, Talos, Flatcar, Bottlerocket, Proxmox VE firewall, TrueNAS SCALE, Qubes OS (sys-firewall);
    - init-system persistence: systemd, OpenRC, runit, s6, SysV (`netfilter-persistent`, `iptables-services`, `nftables.service`, `/etc/sysconfig/*`, `/etc/nftables.conf`, `/etc/iptables/rules.v4`, and so on).
26. Operational practice: safe remote rule changes (`iptables-apply`, `nft` atomic load + a `at`/systemd-timer rollback, firewalld `--timeout`), rule versioning in git, CI linting, testing (namespace-based test harnesses), logging (rate-limited, structured, ulogd2 → SIEM), monitoring (counters, conntrack metrics, Prometheus exporters), performance tuning (rule ordering, sets, flowtables, XDP offload, RSS/RPS), high availability (conntrackd, keepalived, VRRP), and incident response (emergency block lists, panic mode).
27. Reference policies, as ready-to-use rulesets for each tool (iptables-restore, nft, ufw, firewalld) for: a hardened workstation, a bastion/SSH host, a web server, a database server, a NAT gateway/router, a container host, a Kubernetes node, and an IPv6 dual-stack setup (with ICMPv6 essentials per RFC 4890).

## 3. SCRIPTS (in `scripts/`)

These must be POSIX-sh or bash, distro-agnostic, read-only by default, with `--json` output, and must pass `shellcheck`:
- `fw-detect.sh`: detects the distro, init system, the active firewall stack(s) (iptables-legacy, iptables-nft, nft, ufw, firewalld, Docker/Podman/k8s chains, attached eBPF programs via `bpftool net`/`bpftool cgroup tree`/`tc filter show`/`ip link` xdp), and the LSMs.
- `fw-audit.sh`: a full audit with PASS/WARN/FAIL scoring. It checks the default policies, IPv4/IPv6 parity, open listening sockets vs rules (`ss -tulpnH`), any-any rules, unused or shadowed rules, missing ICMPv6 essentials, legacy+nft mixing, Docker bypass, persistence consistency (runtime vs saved), the sysctl hardening baseline, conntrack usage and limits, logging configuration, and kernel config (`CONFIG_NF_*`, `CONFIG_BPF_*`, `CONFIG_LSM`). Output in Markdown, JSON or HTML. Map the findings to the CIS Benchmarks / ANSSI recommendations where applicable (cite them).
- `fw-dump.sh`: a full forensic snapshot (rules, sets, conntrack, BPF programs and maps, routes, policy rules, sysctls) in a timestamped tarball.
- `fw-diff.sh`: diffs two snapshots or runtime vs persisted config.
- `fw-safe-apply.sh`: atomic apply with automatic rollback unless the operator confirms within N seconds (iptables-restore, nft and firewalld variants).
- `fw-convert.sh`: wraps the `*-translate` tools and handles iptables-save → nft and ufw/firewalld → nft export.
- `fw-portscan-selftest.sh`: a self-test from a namespace (nmap/hping3) to verify the effective exposure.
- `ebpf-inventory.sh`: lists all BPF programs, links, maps and pinned objects, with their attach points and owners.
- `conntrack-health.sh` and `drop-reasons.sh` (kfree_skb drop-reason histogram via bpftrace/perf).
- Optionally, a Python package (`fwaudit/`) with the same checks, unit-tested.

## 4. COMPARISONS (several tables and decision aids)

- A **master comparison matrix** of every solution in Parts III–V, with these columns: layer/hook point, stateful?, IPv6, performance class, atomic updates, dynamic sets, L7 capability, container awareness, learning curve, persistence, GUI/web UI, distro defaults, maintenance status, and best use case.
- iptables vs nftables vs eBPF (XDP/tc/cgroup) vs NFQUEUE: performance (packets per second per core, with honest sourcing or your own measured lab numbers clearly labeled), expressiveness, operability and debuggability.
- ufw vs firewalld vs raw nft vs ferm/FireHOL/Shorewall.
- The GUI and web frontends compared.
- The LSMs compared (model, network mediation granularity, distro default, complexity).
- Container dataplanes compared (kube-proxy iptables/ipvs/nftables vs Cilium vs Calico eBPF).
- A **decision tree** (as a Mermaid flowchart) answering "which tool for which scenario".
- A **hook-point map**: one master diagram placing every mechanism (XDP, tc, netfilter hooks, cgroup BPF, socket filters, LSM hooks, seccomp, Landlock) on the packet path.

## 5. TRAINING MATERIAL

- Split the course into modules (for example 5 days). Each module has its learning objectives, a slide deck, a lab, a quiz (with answers in an appendix) and a "production checklist".
- Labs are reproducible with a single command (`make lab-NN`). They build the namespace topology, run the exercise, verify the expected result automatically, and tear everything down.
- Include a capstone exercise: harden a multi-tier topology (client, gateway, DMZ web, DB) and defend it against a scripted attack set (scan, SYN flood, spoofing, exfiltration attempt), then audit it with the scripts.

## 6. QUALITY BAR AND DEFINITION OF DONE

- Every chapter has: the concepts, the internals (with kernel source file/function references, such as `net/netfilter/core.c`, `net/core/dev.c`, `net/core/filter.c`, `include/linux/netfilter.h`), commands, examples, pitfalls, security notes, distro notes, and further reading.
- Every code sample compiles and runs in the lab harness. The `make test` target at the root runs everything in virtme-ng/namespaces and prints a summary.
- The glossary, index, TOC and bibliography are complete and cross-linked, with no dead internal links (add a link checker in CI).
- Finish with a `REPORT.md` that lists what was built, what was tested (with output), what is `[UNVERIFIED]`, the known gaps, and the kernel/distro versions that were tested.

Start now with `PLAN.md`, then proceed part by part without stopping for confirmation. Pause only if a decision truly needs my input.
