# 23 — Security Architecture Reference Designs

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (7.x notes marked) · **Distributions:** Debian 13, Ubuntu 24.04/26.04 LTS, RHEL 10 and clones, Fedora 43, SLES 16 / openSUSE Leap 16, SLES 15 SP6+, Arch, Alpine; image-based: Fedora CoreOS, Flatcar, Talos, Bottlerocket, RHEL CoreOS; embedded: Yocto 5.0/6.0, Buildroot 2025.02+ · **Tools:** nftables, auditd, systemd, the major LSMs, cryptsetup/veritysetup, TPM 2.0 tooling, Kubernetes, Podman/Docker, sigstore, attestation clients (per design) · **Architectures:** x86_64, ARM64 · **Maturity:** production designs; experimental items marked inside each file · **Verified:** 2026-12-10 against the ten design files of this chapter, their companion files in `configs/reference/`, and the sources listed in each design's Verification log

This chapter answers SPEC §22: ten reference designs, each a complete, opinionated answer to
"how would I harden *this kind* of Linux system, and why". The earlier chapters explain mechanisms
one at a time. Here they are combined, choices are made and justified, and the leftover risk is
stated. Every design comes with installable files in
[`configs/reference/<LETTER>/`](../../configs/reference/).

## Contents

- [1. The ten designs](#1-the-ten-designs)
- [2. How the designs were derived](#2-how-the-designs-were-derived)
- [3. Cross-architecture summary](#3-cross-architecture-summary)
- [4. Choosing mechanisms: decision diagram](#4-choosing-mechanisms-decision-diagram)
- [5. Using the companion files in configs/reference](#5-using-the-companion-files-in-configsreference)
- [6. Relationships between designs](#6-relationships-between-designs)
- [7. Shared baseline and deliberate differences](#7-shared-baseline-and-deliberate-differences)
- [8. Reading paths](#8-reading-paths)
- [Verification log](#verification-log)
- [References](#references)

## 1. The ten designs

| Letter | Design | One-line scope | Companion files |
|---|---|---|---|
| A | [Hardened workstation](23.A-hardened-workstation.md) | Developer or administrator laptop: browser, USB, theft, evil maid | [`configs/reference/A/`](../../configs/reference/A/) |
| B | [Hardened Linux server](23.B-hardened-server.md) | Internal, non-container server: the baseline the others extend | [`configs/reference/B/`](../../configs/reference/B/) |
| C | [Internet-facing production server](23.C-internet-facing-server.md) | Public web/API tier: mass exploitation, DDoS, web shells | [`configs/reference/C/`](../../configs/reference/C/) |
| D | [High-security infrastructure server](23.D-high-security-server.md) | CA, IdP, vault, HSM front end: insider and kernel 0-day in scope | [`configs/reference/D/`](../../configs/reference/D/) |
| E | [Network firewall and gateway](23.E-firewall-gateway.md) | Routed zone firewall with NAT, HA, management plane | [`configs/reference/E/`](../../configs/reference/E/) |
| F | [Container host](23.F-container-host.md) | Podman or Docker host: escapes, malicious images | [`configs/reference/F/`](../../configs/reference/F/) |
| G | [Kubernetes worker](23.G-kubernetes-worker.md) | Immutable node in a multi-tenant cluster | [`configs/reference/G/`](../../configs/reference/G/) |
| H | [Embedded Linux / IoT](23.H-embedded-iot.md) | Fleet device with physical exposure and OTA updates | [`configs/reference/H/`](../../configs/reference/H/) |
| I | [Secure build server](23.I-secure-build-server.md) | Build and signing infrastructure: SLSA, reproducibility, HSM | [`configs/reference/I/`](../../configs/reference/I/) |
| J | [Confidential computing](23.J-confidential-computing.md) | SEV-SNP / TDX / CCA guest with attestation-gated secrets | [`configs/reference/J/`](../../configs/reference/J/) |

Every design file has the same structure: **14 numbered sections** (threat model, security
objectives, kernel configuration, LSM selection, firewall, user-space restrictions,
authentication, logging, monitoring, audit, patch management, backup and recovery, deployment
automation, operational procedures), then *Mechanism justification* (selected or rejected,
why, residual risk), *Distribution notes*, an *Architecture diagram* in Mermaid, a
*Verification log* and *References*.

## 2. How the designs were derived

1. **Threat model first.** Each design starts from assets, adversaries and entry points, then a
   STRIDE table. Mechanisms that do not answer a listed threat are not added "just in case"; this is
   why D uses `lockdown=confidentiality` and C does not.
2. **Objectives are testable.** Section 2 of each design lists numbered objectives (O1, O2, …)
   that the *Mechanism justification* table refers back to, so every control can be traced to a
   reason and every reason to a control.
3. **Upstream mechanisms first.** Controls are in-tree kernel features (LSMs, lockdown, seccomp,
   nftables, IMA, dm-verity, IPE, Landlock) or standard distribution packages. Vendor or
   out-of-tree items are marked `[OUT-OF-TREE]` and never required.
4. **Baseline plus deltas.** B is the generic server baseline. C, D, F, G, I and J are written as
   B plus or minus specific changes; A, E and H differ more because their exposure differs
   (users and peripherals, routing, physical access).
5. **Cost and operability count.** A mechanism whose operational cost causes it to be disabled in
   practice (for example `kernel.modules_disabled=1` on a general server, or `-f 2` audit panic on
   a workstation) is placed only where the threat justifies it.
6. **Everything is checked.** sysctl names against `/proc/sys`, Kconfig symbols and kernel
   parameters against the 6.12 and 7.4-rc6 trees, nftables files with `nft -c`, package names on the
   distribution package sites. What could not be checked is marked `[VERIFY]`.

## 3. Cross-architecture summary

Values are those of the design files and their companion files; "SELinux / AppArmor" means the
major LSM follows the distribution family.

| Architecture | Primary threats | LSM stack (`lsm=`) | Kernel posture | Firewall | Update cadence |
|---|---|---|---|---|---|
| **A** Workstation | Browser and document exploits, malicious dependencies, hostile Wi-Fi, evil maid and USB/DMA, theft | `landlock,lockdown,yama,apparmor,bpf` (SELinux on Fedora/RHEL) | `lockdown=integrity`, signed modules, Secure Boot + TPM-bound full-disk encryption, USBGuard | `inet` table: input and forward deny, output allow-list that rejects | Userland daily automatic; kernel each security release, reboot within 7 days (forced after 14); firmware via fwupd monthly |
| **B** Hardened server | Lateral movement from another internal host, service RCE to root, insider with sudo, supply chain | `landlock,lockdown,yama,apparmor,bpf` or `…,selinux,bpf` | `lockdown=integrity`, `module.sig_enforce=1`, memory-init and slab hardening, `oops=panic` | Default deny in input, forward and output; per-site `define` block | Security errata daily (staged rings for clusters); kernel weekly window; live patching only as a bridge |
| **C** Internet-facing | Mass exploitation within hours, targeted app RCE/SSRF, DDoS, web shells, kernel LPE after foothold | `landlock,lockdown,yama,apparmor,bpf` (SELinux on RHEL/SLES 16) | `lockdown=integrity` (keeps eBPF detection), `init_on_free=1`, no user namespaces, SYN-flood sysctls | Public 80/443, SSH from management only, dynamic blocklist, per-UID egress | KEV/actively exploited ≤ 72 h; weekly automatic security channel; kernel at least monthly, rolling reboot within 7 days |
| **D** High-security | Insider with root, kernel 0-day reading key material, stolen admin session, poisoned mirror | `landlock,lockdown,yama,selinux` | `lockdown=confidentiality`, `kernel.modules_disabled=1` late in boot, audit `-f 2` (fail closed), Keylime/IMA attestation | Default drop in all chains; every flow named by destination and port | Monthly through a signed internal mirror and a lab twin, critical within 72 h; no live patching by design |
| **E** Firewall/gateway | Spoofed and flooding Internet traffic, pivot from DMZ, C2 from LAN, silent ruleset change, packet-parser kernel bugs | `landlock,lockdown,yama,apparmor` or `…,selinux` | `lockdown=confidentiality`, `oops=panic`, forwarding and anti-spoofing sysctls, conntrack sizing | Zone firewall (WAN/LAN/DMZ/MGMT), NAT, routed IPv6, netdev ingress bogon filter | Kernel each security release, network-stack CVEs within 72 h, rolling with HA; ruleset via Git → CI (`nft -c`) |
| **F** Container host | Compromised app in a container, malicious image, developer escalating through the engine, noisy co-tenant | `landlock,lockdown,yama,selinux,bpf` (AppArmor on Debian/Ubuntu) | `lockdown=integrity`, `unprivileged_bpf_disabled=2`, user-namespace remap, seccomp default profiles | Own `inet lks_host` table, **never** `flush ruleset` (engines own NAT) | Kernel within 7 days for High/Critical; runtime escape CVEs within 72 h; base images weekly |
| **G** Kubernetes worker | Pod compromise and escape, tenant with `create pod`, cluster-network attacker, malicious chart, lateral move to control plane | `landlock,lockdown,yama,selinux,bpf` or `…,apparmor,bpf` | `lockdown=integrity`, kubelet `protectKernelDefaults`, immutable node image | Own `inet lks_node` table; CNI owns pod forwarding | Node image monthly, escape CVEs within 7 days; Kubernetes minor every 4 months; never patch in place |
| **H** Embedded/IoT | Physical access (UART, JTAG, flash), cloned devices, compromised update server, fleet-wide bugs | `landlock,lockdown,yama,loadpin,ipe` (+ Smack or SELinux optional) | Custom kernel: no modules/kexec/BPF/user namespaces, `CMDLINE_FORCE`, dm-verity root, `lockdown=confidentiality` | Client only: input drop, output to backend 443, DNS, NTP | Monthly LTS rebase, A/B signed bundles, out of band for exploitable CVEs |
| **I** Build server | Malicious dependency at build time, contributor abusing CI, key theft, host compromise | `landlock,lockdown,yama,selinux,bpf` + fapolicyd (IPE on image-based signing appliances) | `lockdown=integrity`, `mitigations=auto,nosmt` (hostile builder VMs), ephemeral VM per job, keys only in HSM | Builders on isolated bridge, reach only the dependency proxy; host egress allow-list | Builder image weekly; KVM/QEMU escape CVEs within 72 h |
| **J** Confidential computing | Malicious hypervisor or cloud operator, host-controlled I/O, replayed or forged boot, guest root compromise | `landlock,lockdown,yama,selinux,bpf` (AppArmor on Ubuntu CVM images) | `lockdown=confidentiality`, measured UKI command line, attestation-gated LUKS root, minimal device set | Input from LB and bastion; egress to key broker, NTS time, log host | Guest image monthly; verifier TCB minimums raised with each vendor bulletin |

**Patterns visible across the table**

- **Lockdown**: `integrity` wherever eBPF-based detection or tracing is needed (A, B, C, F, G, I);
  `confidentiality` where kernel memory holds the crown jewels or no tracing is needed (D, E, H, J).
- **Firewall ownership**: hosts that run container engines or a CNI (F, G) must never flush the
  ruleset; single-owner systems (B, C, D, E, H, J) may.
- **Audit failure mode**: `-f 2` (panic) only in D and E, where unaudited operation is worse than
  downtime; `-f 1` elsewhere.
- **Code-loading control** gets stricter with exposure: signed modules everywhere,
  `modules_disabled` in D, no module support at all in H, IPE or fapolicyd in H and I.

## 4. Choosing mechanisms: decision diagram

The diagram summarizes the decisions that recur across the designs. It is a starting point; the
design files explain the exceptions.

```mermaid
flowchart TD
  S[New system] --> P{Attacker can touch<br/>the hardware?}
  P -->|yes, device in the field| H1[Verified boot chain + dm-verity root<br/>+ IPE/LoadPin + no modules: see H]
  P -->|yes, laptop| A1[Secure Boot + TPM-bound FDE<br/>+ USBGuard: see A]
  P -->|no| HV{Is the host itself<br/>the adversary?}
  HV -->|yes| J1[Confidential VM + attestation-gated<br/>secrets + measured UKI: see J]
  HV -->|no| W{Runs third-party or<br/>tenant code?}
  W -->|containers| K{Orchestrated?}
  K -->|Kubernetes| G1[Immutable node, Pod Security,<br/>seccomp RuntimeDefault: see G]
  K -->|no| F1[Rootless/userns, SELinux labels,<br/>own nft table: see F]
  W -->|build jobs| I1[Ephemeral VM per job,<br/>keys in HSM, SLSA L3: see I]
  W -->|no| R{Routes traffic<br/>for others?}
  R -->|yes| E1[Zone firewall, forwarding hardening,<br/>lockdown=confidentiality: see E]
  R -->|no| X{Exposed to the Internet?}
  X -->|yes| C1[Server baseline + per-UID egress,<br/>DDoS sysctls, fast patching: see C]
  X -->|no| V{Holds keys whose theft<br/>is catastrophic?}
  V -->|yes| D1[lockdown=confidentiality, modules_disabled,<br/>audit -f 2, attestation: see D]
  V -->|no| B1[Server baseline: see B]
```

## 5. Using the companion files in configs/reference

Each directory [`configs/reference/<LETTER>/`](../../configs/reference/) has a `README.md`
describing every file, its install path, the target distributions, how to validate it without
root and how to install it on a lab VM. The common set is:

| File | Install path | Content |
|---|---|---|
| `99-lks-ref-<letter>.conf` | `/etc/sysctl.d/` | sysctl settings; one-way keys (`kexec_load_disabled`, `unprivileged_bpf_disabled=1`, `ptrace_scope=3`) marked |
| `lks-ref-<letter>.rules` | `/etc/audit/rules.d/` | auditd rules for `augenrules`; ends with `-e 2` (immutable until reboot) |
| `kernel-cmdline.txt` | bootloader configuration, `/etc/kernel/cmdline` (UKI) or `CONFIG_CMDLINE` (H) | Commented kernel command line |
| `nftables.nft` | `/etc/nftables.conf` or `/etc/sysconfig/nftables.conf` | Ruleset with a `define` block for site addresses |
| extras | per README | systemd drop-ins, sshd, sudoers, AppArmor profile, engine and kubelet configuration, a Kconfig fragment (H) |

**Validate without root** (changes nothing on the host):

```console
$ cd configs/reference/C
$ unshare -rn nft -c -f nftables.nft && echo nft-ok
$ for k in $(grep -oE '^[a-z0-9_.]+' 99-lks-ref-c.conf); do test -e "/proc/sys/${k//.//}" || echo "absent: $k"; done
```

**Install only on a lab VM first** `[LAB ONLY]`: take a snapshot, keep console access (several
rulesets allow SSH only from management addresses), install sysctl, audit, nftables, then the
extras, and check with [`scripts/audit/lks-audit`](../../scripts/audit/) and the labs of
[24 — Laboratories](../24-laboratories/README.md). Several settings are one-way until reboot
(audit `-e 2`, `kernel.modules_disabled`, `kexec_load_disabled`); rollback means removing the files
and rebooting. Edit the `define` blocks, UIDs and placeholders (`REPLACE_WITH_*`) before use.

## 6. Relationships between designs

- **B is the parent** of C, D, F, G, I and J: their sysctl and command-line files repeat B's
  baseline keys so that each directory is self-contained.
- **I feeds everyone**: it builds and signs the kernels, images and bundles that A–H and J verify
  (Secure Boot, admission control, RAUC keyrings, expected attestation measurements).
- **F is the base of G**: G adds the kubelet, CNI coexistence and admission policy.
- **H and J share the measured/verified boot idea** (signed root hash or measured UKI, secrets
  released only to verified code), in very different trust settings.
- Compliance mappings of these controls (CIS, STIG, ANSSI) are in
  [22 — Compliance](../22-compliance/README.md); side-by-side mechanism trade-offs are in
  [26 — Comparisons](../26-comparisons/README.md).

## 7. Shared baseline and deliberate differences

Extracted from the companion files (`grep` over `configs/reference/*/`); "—" means the key is
absent on purpose (H removes the kernel features the key controls).

| Setting | A | B | C | D | E | F | G | H | I | J |
|---|---|---|---|---|---|---|---|---|---|---|
| `kernel.kptr_restrict` | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| `kernel.dmesg_restrict` | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |
| `kernel.yama.ptrace_scope` | 1 | 2 | 2 | 3 | 3 | 2 | 2 | 3 | 2 | 2 |
| `kernel.unprivileged_bpf_disabled` | 1 | 1 | 1 | 1 | 1 | 2 | 2 | — | 1 | 1 |
| `kernel.kexec_load_disabled` | 1 | 1 | 1 | 1 | 1 | 1 | 1 | — | 1 | 1 |
| `fs.suid_dumpable` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `kernel.panic_on_oops` | — | 1 | 1 | 1 | 1 | — | 1 | 1 | 1 | 1 |
| `init_on_alloc=1`, `slab_nomerge`, `module.sig_enforce=1` (cmdline) | yes | yes | yes | yes | yes | yes | yes | Kconfig | yes | yes |
| `oops=panic` (cmdline) | — | yes | yes | yes | yes | — | — | Kconfig | yes | yes |

Why the differences: A keeps `ptrace_scope=1` (descendants only) so that developers can still
run `gdb ./prog`. D, E and H use `ptrace_scope=3` (no ptrace at all) because nobody debugs
production processes on them. F and G use `unprivileged_bpf_disabled=2`, the value that
`CONFIG_BPF_UNPRIV_DEFAULT_OFF` sets at boot and that root can still change; the others use the
one-way value 1. G relies on the `kernel.panic_on_oops=1` sysctl that the kubelet's
`protectKernelDefaults` mandates instead of `oops=panic`. H has no module support at all and sets
memory initialization and panic behavior in its Kconfig fragment, because its command line is
compiled in.

## 8. Reading paths

| Reader | Start with | Then |
|---|---|---|
| Server administrator | B | C or D depending on exposure; [21 — Audit](../21-audit/README.md) |
| Platform / SRE team | F, G | I for the image supply chain; [19 — Containers](../19-containers/README.md) |
| Network engineer | E | [10 — Network security](../10-network-security/README.md), [26.04](../26-comparisons/26.04-nftables-vs-ebpf-xdp.md) |
| Embedded developer | H | I for signing; [17 — Secure Boot](../17-secure-boot/README.md) |
| Security architect | this page, then D and J | [26 — Comparisons](../26-comparisons/README.md) for mechanism trade-offs |

## Verification log

- The summary table was filled from sections 1, 3, 4, 5 and 11 of each design file A–J and from
  `kernel-cmdline.txt` / `lks-ref-*.rules` in `configs/reference/A`–`J` (`lsm=`, `lockdown=`, `-f`
  values extracted with `grep`).
- Directory listing of `configs/reference/A`–`J` checked: every directory has the common set; E
  adds `nftables-netdev-ingress.nft`, H adds `kernel-hardening.cfg`.
- No new technical claim is introduced here; open `[VERIFY]` items are listed in each design's own
  Verification log.

## References

- SPEC §22 (reference designs): [`prompts/MASTER_PROMPT_linux_kernel_security.md`](../../prompts/MASTER_PROMPT_linux_kernel_security.md)
- Microsoft, *The STRIDE threat model*: https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats
- Kernel Self Protection Project, recommended settings: https://kspp.github.io/Recommended_Settings
- Linux man-pages, *kernel_lockdown(7)*: https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html
- Linux kernel documentation, *The kernel's command-line parameters*: https://docs.kernel.org/admin-guide/kernel-parameters.html
- Linux kernel documentation, *sysctl*: https://docs.kernel.org/admin-guide/sysctl/index.html
- nftables wiki: https://wiki.nftables.org/
- Linux Audit documentation (audit.rules(7)): https://man7.org/linux/man-pages/man7/audit.rules.7.html
- NIST SP 800-190, *Application Container Security Guide*: https://csrc.nist.gov/pubs/sp/800/190/final
- SLSA specification: https://slsa.dev/spec/v1.2/
