# 26 — Comparative Studies

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (7.x notes marked) · **Distributions:** Debian 13, Ubuntu 24.04 LTS, RHEL 10 / Rocky / Alma 10, Fedora 43, SLES 16 / openSUSE Tumbleweed, Arch Linux, Gentoo, Alpine, Void, NixOS · **Tools:** see each study · **Architectures:** x86_64, ARM64 · **Maturity:** mixed (each subject carries its own marker) · **Verified:** 2026-12-10 against docs.kernel.org, kernel sources v6.12.121, v6.18 and mainline v7.4-rc6, kernelnewbies.org release notes, LWN.net, distribution package indexes and Repology

This chapter holds the fourteen comparative studies that SPEC §23 asks for. Each study takes
mechanisms that the earlier chapters describe one at a time and puts them side by side against the
same eleven criteria. These studies are meant to support a decision. They do not pick a winner, and they do not
replace the reference chapters: every study links back to the chapter that documents the
mechanism in depth.

## Contents

- [1. The fourteen studies](#1-the-fourteen-studies)
- [2. How to read a study](#2-how-to-read-a-study)
- [3. The eleven criteria](#3-the-eleven-criteria)
- [4. Rating scale](#4-rating-scale)
- [5. Methodology](#5-methodology)
  - [5.1 Assumptions](#51-assumptions)
  - [5.2 How ratings were derived](#52-how-ratings-were-derived)
  - [5.3 Why there are no winner or loser verdicts](#53-why-there-are-no-winner-or-loser-verdicts)
  - [5.4 Sources and evidence levels](#54-sources-and-evidence-levels)
  - [5.5 Known limits of this chapter](#55-known-limits-of-this-chapter)
- [6. Common template of a study](#6-common-template-of-a-study)
- [7. Cross-study map](#7-cross-study-map)
- [Verification log](#verification-log)
- [References](#references)

## 1. The fourteen studies

| # | Study | Subjects | Primary reference chapters |
|---|---|---|---|
| 1 | [SELinux vs AppArmor vs TOMOYO](26.01-selinux-apparmor-tomoyo.md) | Three upstream MAC LSMs | [04](../04-lsm/README.md), [05](../05-selinux/README.md), [06](../06-apparmor/README.md), [07](../07-tomoyo/README.md) |
| 2 | [grsecurity vs PaX vs upstream KSPP](26.02-grsecurity-pax-kspp.md) | Commercial patchset, historical patchset, upstream project (+ linux-hardened) | [03](../03-kernel-hardening/README.md), [09](../09-memory-security/README.md) |
| 3 | [RBAC vs MAC vs DAC vs ABAC](26.03-rbac-mac-dac-abac.md) | Access-control models and their Linux realizations | [08](../08-rbac-mac-capabilities/README.md) |
| 4 | [nftables vs eBPF/XDP firewall](26.04-nftables-vs-ebpf-xdp.md) | Netfilter/nftables, XDP, tc BPF, cgroup BPF | [10](../10-network-security/README.md), [11](../11-ebpf/README.md) |
| 5 | [ftrace vs tracepoints vs kprobes vs eBPF](26.05-ftrace-tracepoints-kprobes-ebpf.md) | Kernel observability mechanisms | [12](../12-ftrace-tracing/README.md), [11](../11-ebpf/README.md) |
| 6 | [C vs Rust kernel drivers](26.06-c-vs-rust-drivers.md) | Driver implementation languages | [14](../14-drivers-c/README.md), [15](../15-drivers-rust/README.md) |
| 7 | [seccomp vs LSM vs capabilities](26.07-seccomp-lsm-capabilities.md) | Three privilege-restriction layers | [13](../13-seccomp/README.md), [04](../04-lsm/README.md), [08](../08-rbac-mac-capabilities/README.md) |
| 8 | [namespaces vs cgroups vs VMs](26.08-namespaces-cgroups-vms.md) | Isolation primitives | [19](../19-containers/README.md), [20](../20-virtualization/README.md) |
| 9 | [IMA/EVM vs dm-verity vs fs-verity](26.09-ima-evm-dm-verity-fs-verity.md) | Integrity mechanisms | [17](../17-secure-boot/README.md), [18](../18-filesystem-security/README.md) |
| 10 | [Secure Boot vs Measured Boot](26.10-secure-boot-vs-measured-boot.md) | Boot-chain verification vs measurement | [17](../17-secure-boot/README.md) |
| 11 | [Docker vs Podman vs LXC vs Firecracker](26.11-docker-podman-lxc-firecracker.md) | Container and microVM runtimes | [19](../19-containers/README.md), [20](../20-virtualization/README.md) |
| 12 | [Lynis vs OpenSCAP vs auditd vs osquery](26.12-lynis-openscap-auditd-osquery.md) | Audit and compliance tooling | [21](../21-audit/README.md), [22](../22-compliance/README.md) |
| 13 | [Kernel live patching solutions](26.13-kernel-live-patching.md) | livepatch, kpatch, kGraft (historical), Ksplice, KernelCare | [21](../21-audit/README.md) |
| 14 | [Distribution-specific hardening approaches](26.14-distribution-hardening-approaches.md) | Distribution defaults and philosophies | [25](../25-distribution-matrix/README.md) |

Studies 1 to 7 and studies 8 to 14 were written in parallel by two sub-authors who used the
same template and the same criteria definitions (this file).

## 2. How to read a study

1. Read **§1 Scope and assumptions** first. A rating is only meaningful for the kernel
   version, workload and threat model that the study states.
2. Use **§4 Criteria matrix** for orientation. Every cell holds a concrete statement, not
   only a score.
3. Before you act on a cell, read the matching subsection of **§5 Criterion-by-criterion
   discussion**. That subsection carries the evidence and its sources.
4. Read **§6 Combinations** next. Most subjects compared here are layers that work together, not
   alternatives.
5. Use **§7 "Choose X when…"** as a decision aid for a stated context, never as a ranking.

## 3. The eleven criteria

The criteria are the ones SPEC §23 lists. They are defined here precisely so that the fourteen
studies use them the same way.

| # | Criterion | Question it answers | What is in scope | What is out of scope |
|---|---|---|---|---|
| C1 | **Security coverage** | *Which objects, operations and attack classes does the mechanism actually cover?* | Kernel objects mediated (files, sockets, IPC, capabilities, syscalls, packets, memory regions), and the bug or attack classes addressed. | Coverage that exists only in a vendor fork, unless the study labels it `[OUT-OF-TREE]`. |
| C2 | **Threat model** | *Which adversary does it assume, where is the trust boundary, and what does it explicitly not defend against?* | Attacker position (remote, local unprivileged, local root, compromised service, malicious module), assets protected, assumptions on the TCB. | The threat model of the whole system. |
| C3 | **Enforcement capabilities** | *Can it block, or does it only observe? At what granularity, and with what failure semantics?* | Deny or allow decisions, the default action, granularity (per syscall, per path, per label, per packet), fail-open or fail-closed behavior, learning or permissive modes. | Detection that relies on a separate engine (noted under C11). |
| C4 | **Kernel integration** | *Where in the kernel does it sit, and how much of it is upstream?* | Hooks used (LSM hooks, syscall entry, netfilter hooks, XDP, ftrace), mainline status, `CONFIG_*` dependencies, interaction with lockdown, stacking. | User-space tooling quality (that goes under C6 and C8). |
| C5 | **Performance** | *What does it cost at run time, and how does that cost scale?* | Published measurements with their source, the shape of the cost (per syscall, per packet, per hook invocation, per probe hit), caching (AVC, seccomp action cache). | Unsourced numbers. When no measurement is published, the study says so and describes the cost qualitatively. |
| C6 | **Complexity** | *How hard is it to understand, write policy or code for, and debug correctly?* | Policy language, number of concepts, tooling for analysis, the skills a team needs. | Organizational change cost (that goes under C10). |
| C7 | **Maturity** | *How long has it been upstream or in production, and how stable are its interfaces?* | Introduced-in version, ABI stability, the deployment base, status markers (`[EXPERIMENTAL]`, `[HISTORICAL]`, …). | Popularity as a proxy for quality. |
| C8 | **Maintenance** | *Who maintains it, how actively, and what ongoing work does it demand of the operator?* | Upstream maintainers (from `MAINTAINERS`), release cadence, the operator's policy upkeep across upgrades. | Commercial support contracts, except where they are the only channel (for example grsecurity). |
| C9 | **Distribution support** | *Which distributions ship it enabled, built but disabled, or not at all?* | Default enablement per named release, packaged tooling (package names verified against official indexes or Repology). | Third-party repositories, unless the study marks them. |
| C10 | **Deployment cost** | *What does it take to roll out at scale?* | Kernel rebuilds, policy authoring and testing time, training, fleet tooling, licensing. | Hardware purchases, except where the mechanism requires specific hardware (for example a TPM or CET). |
| C11 | **Operational risks** | *What can go wrong in production because of it?* | Outages from false denials, silent bypass, unsafe defaults, debugging blind spots, upgrade breakage, new attack surface added by the mechanism itself. | Risks of the absence of the mechanism (that goes under C1 and C2). |

## 4. Rating scale

Each cell of a criteria matrix starts with a **coarse qualifier** and then gives a **concrete
justification**. The qualifier alone is never the answer.

| Qualifier | Meaning for "more is better" criteria (C1, C3, C4, C7, C9) | Meaning for "more is worse" criteria (C5 cost, C6, C10, C11) |
|---|---|---|
| **High** | Broad, upstream, long-proven or widely enabled | Large overhead, steep learning curve, expensive, or risky |
| **Medium** | Partial, or good in a specific niche | Noticeable but manageable |
| **Low** | Narrow, recent, out-of-tree or rarely enabled | Small, cheap, or low-risk |
| **n/a** | The criterion does not apply to this subject (explained in the cell) | idem |
| **Context** | Depends mainly on the deployment (the cell says on what) | idem |

C2 (threat model) and C8 (maintenance) are **descriptive**. Their cells name the adversary or
the maintainer and the cadence, and they carry no qualifier.

Rules applied to every qualifier:

- It is relative to the other subjects of **the same study**. "High complexity" in study 1 is not
  comparable with "High complexity" in study 6.
- It applies to the stated baseline (6.12 / 6.18 LTS) unless the cell names another version.
- A qualifier is never averaged or summed across criteria. A total score would hide exactly
  the trade-offs that these studies exist to show.

## 5. Methodology

### 5.1 Assumptions

- **Kernel**: mainline 6.12 LTS and 6.18 LTS, as defined in
  [ARCHITECTURE.md §1](../../ARCHITECTURE.md#1-version-baselines). Vendor kernels are covered
  only where the study names them, because backports mean that a version number does not prove
  a feature is present (for example, Ubuntu's 6.8 kernel carries `CONFIG_PROC_MEM_NO_FORCE`,
  which mainline introduced in 6.12).
- **Architectures**: x86_64 and ARM64. Architecture-specific behavior is marked `[ARCH: x]`.
- **Workload**: each study states its reference workload (for example "a general-purpose
  server running network daemons" or "an out-of-tree PCIe driver"). Where several workloads
  matter, the study discusses them separately.
- **Operator**: a competent team with Linux administration skills, but not necessarily
  specialists in the mechanism under study. Complexity and deployment-cost ratings assume this.
- **Threat baseline**: a local unprivileged attacker or a compromised network-facing service,
  unless the study states otherwise. Attacks on firmware and hardware are out of scope, except
  in studies 9 and 10.

### 5.2 How ratings were derived

1. **Inventory facts** from primary sources: kernel `Documentation/`, the kernel source
   (v6.12.121, v6.18 and mainline v7.4-rc6 trees were inspected for file, function and
   `Kconfig` symbol references), `MAINTAINERS`, release notes (kernelnewbies.org), and
   distribution package indexes.
2. **Place each fact under one criterion**, using the scope columns of §3.
3. **Assign the qualifier** relative to the other subjects of the study. When two authors'
   readings differed, the more conservative qualifier was kept and the disagreement was noted in
   the study's Verification log.
4. **Attach numbers only when published**: every number in a §5 discussion carries a source.
   Where nobody has published a measurement under comparable conditions, the cell says
   "no comparable published measurement" and describes the shape of the cost instead.
5. **Mark uncertainty**: `[VERIFY: …]` for points to re-check and `[UNVERIFIED]` for claims
   that no authoritative source could confirm. Historical material is marked `[HISTORICAL]` and
   never presented as a current upstream feature.

### 5.3 Why there are no winner or loser verdicts

SPEC §23 forbids simplistic winner or loser conclusions. There are three technical reasons as well:

- **Different layers.** seccomp, LSMs and capabilities intercept different events (syscall
  entry, object access, privileged operations). Ranking them is like ranking a lock against a
  wall. Most studies conclude that the subjects **combine**.
- **Different threat models.** A path-based MAC and a label-based MAC protect different
  properties when files are renamed or hard-linked. Which one is "better" depends on whether
  that property matters for the asset.
- **Different costs for different organizations.** A policy language that a dedicated
  security team finds expressive can be an outage risk for a team that does not have the skills
  to maintain it.

What each study offers instead is a **"Choose X when…"** section. It states the conditions
under which each subject is the reasonable default, and the conditions under which it is not.

### 5.4 Sources and evidence levels

| Level | Source type | Typical use |
|---|---|---|
| A | Kernel source and `Documentation/` at a stated version | Internals, hook names, introduced-in versions |
| B | Kernel release notes (kernelnewbies.org), LWN.net, maintainer pull requests | History, rationale, version dating |
| C | Distribution documentation and package indexes | Defaults, package names |
| D | Peer-reviewed papers and vendor engineering reports | Performance numbers, deployment experience |
| E | Project home pages of out-of-tree or commercial products | Only for statements about the product itself; marked as vendor claims |

### 5.5 Known limits of this chapter

- Performance figures are rare and are tied to the hardware and kernel of their source. They
  illustrate an order of magnitude. They do not predict the cost on your system.
- Distribution defaults change between releases. Every study names the release it describes.
- Commercial products (grsecurity, KernelCare, Ksplice) cannot be inspected in source form for
  current versions. Statements about them are restricted to what their vendors publish.

## 6. Common template of a study

Every study file follows the same structure, so they can be read and compared quickly:

1. Scope and assumptions: versions, kernel baseline, reference workload.
2. Subjects at a glance: what each subject is, its upstream status, its introduced-in version and its maturity marker.
3. How they work: internals with source file and function references, and a Mermaid diagram.
4. Criteria matrix: all eleven criteria as rows and the subjects as columns.
5. Criterion-by-criterion discussion.
6. Combinations and interactions.
7. "Choose X when…": a decision flowchart and conditions, with no verdict.
8. Common misconceptions.
9. Hands-on: inspection commands (multi-distribution) and links to labs.
10. Sources.

Each study then ends with its Verification log and its References.

## 7. Cross-study map

```mermaid
flowchart TB
  subgraph Access_control["Access control"]
    S3[26.03 DAC/MAC/RBAC/ABAC] --> S1[26.01 SELinux/AppArmor/TOMOYO]
    S3 --> S7[26.07 seccomp/LSM/caps]
  end
  subgraph Kernel_self_protection["Kernel self-protection"]
    S2[26.02 grsecurity/PaX/KSPP] --> S6[26.06 C vs Rust drivers]
    S2 --> S13[26.13 Live patching]
  end
  subgraph Isolation
    S8[26.08 ns/cgroups/VMs] --> S11[26.11 Docker/Podman/LXC/Firecracker]
  end
  subgraph Integrity
    S10[26.10 Secure vs Measured Boot] --> S9[26.09 IMA/EVM/verity]
  end
  subgraph Network_and_observability["Network and observability"]
    S4[26.04 nftables vs XDP] --- S5[26.05 ftrace/kprobes/eBPF]
  end
  S7 --> S8
  S5 --> S12[26.12 Lynis/OpenSCAP/auditd/osquery]
  S14[26.14 Distribution approaches] -.-> S1 & S2 & S9 & S12
```

## Verification log

| Claim | Source | Result |
|---|---|---|
| SPEC §23 lists fourteen studies and eleven criteria | `prompts/MASTER_PROMPT_linux_kernel_security.md` §23 | Confirmed; the criteria are reproduced verbatim in §3 |
| Baselines 6.12 / 6.18 LTS | `ARCHITECTURE.md` §1 | Confirmed |
| `CONFIG_PROC_MEM_NO_FORCE` is upstream in 6.12 and present in Ubuntu 6.8.0-149 | Workstream A verified facts (kernel trees); host `/boot/config-6.8.0-149-generic` | Confirmed (an example of a vendor backport) |
| Kernel trees inspected | v6.12.121 tarball, v6.18 sparse clone (`rust/`, `samples/`, `Documentation/rust`), mainline v7.4-rc6 sparse clone (commit `07aa4b02beee`) | Used by studies 1 to 7 |

Open items: none for this landing page. See each study for its own open `[VERIFY]` items.

## References

- Linux kernel documentation. https://docs.kernel.org/
- Linux kernel source, git.kernel.org. https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/
- Kernel release notes. kernelnewbies.org. https://kernelnewbies.org/LinuxVersions
- LWN.net kernel index. https://lwn.net/Kernel/Index/
- Repology package index. https://repology.org/
- Kernel Self Protection Project. https://kspp.github.io/
