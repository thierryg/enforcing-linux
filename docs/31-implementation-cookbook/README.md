# 31 — Implementation cookbook: a custom LSM, a BPF LSM policy engine, security kernel modules

> **Kernel baseline:** 6.12 LTS (the in-tree LSM is pinned to v6.12.121; BPF and module examples compiled against the lab host's 6.8.0-149 and, for the modules, also linked against 6.12.121) · **Distributions:** any; distribution-specific constraints (`CONFIG_LSM`, module signing, lockdown) are named where they apply · **Tools:** GCC 11.4, Clang 14, bpftool 7.4 / libbpf 1.4, rustc 1.75 (insufficient for Aya 0.16, see 31.2) · **Architectures:** x86_64 built; ARM64 not built · **Maturity:** teaching examples; all `[LAB ONLY]` at run time · **Verified:** 2026-12-10 against linux-6.12.121 and the host's 6.8 headers and BTF

*Owner addition to the SPEC; maps to SPEC §5 (LSM), §11 (netfilter), §12 (eBPF) and §13 (kernel code).*

## Contents

| Section | Example code | What you learn |
|---|---|---|
| [31.1 — A custom in-tree LSM, line by line](31.1-in-tree-lsm-enforcer.md) | [`examples/c/lsm-demo-intree/`](../../examples/c/lsm-demo-intree/) | `DEFINE_LSM`, `lsm_id` and `LSM_ID_*`, `lsm_count.h`, cred and task blobs, ten hooks with their 6.12 prototypes, RCU policy, securityfs, `common_lsm_audit()`, boot parameters, a 3-patch series |
| [31.2 — A BPF LSM policy engine](31.2-bpf-lsm-policy-engine.md) | [`examples/ebpf/cookbook-lsm-policy-engine/`](../../examples/ebpf/cookbook-lsm-policy-engine/), [`examples/rust/aya-lsm-policy/`](../../examples/rust/aya-lsm-policy/) | libbpf + CO-RE + skeleton, hash and LPM-trie rule maps, ring-buffer audit, bpffs pinning, a C control plane, an Aya port and a bpftrace prototype |
| [31.3 — Kernel modules for security](31.3-kernel-modules-for-security.md) | [`examples/c/kmod-netfilter-hook/`](../../examples/c/kmod-netfilter-hook/), [`kmod-kprobe-monitor/`](../../examples/c/kmod-kprobe-monitor/), [`kmod-keyring/`](../../examples/c/kmod-keyring/), [`kmod-tracepoint-consumer/`](../../examples/c/kmod-tracepoint-consumer/) | Per-netns netfilter hooks, probes as **monitoring only**, restricted keyrings and PKCS#7 verification, tracepoint consumers |
| [31.4 — Choosing an implementation vehicle](31.4-comparison.md) | — | In-tree LSM vs BPF LSM vs kprobe module vs Landlock vs seccomp |

## Overview

The owner asked for implementation code, not only theory. This chapter is a hands-on companion to [04 — LSM](../04-lsm/README.md) (framework theory, workstream B), [11 — eBPF](../11-ebpf/README.md), [10 — Network security](../10-network-security/README.md) and [14 — C drivers](../14-drivers-c/README.md). To avoid duplication, it does not repeat:

- the Landlock sandbox and the small BPF LSM programs: see `examples/c/landlock-sandbox` and `examples/ebpf/lsm-*` (workstream B);
- XDP, tc, cgroup and tracing BPF programs and the eBPF firewalls: see `examples/ebpf/{xdp,tc,cgroup,trace}-*` (workstream D);
- character drivers: see `examples/c/drivers/` (workstream E).

Every section walks through its code line by line and covers the design decisions, the locking, RCU and lifetime reasoning, the hook semantics (return values, `-EACCES` versus `-EPERM`, ordering with other LSMs) and the security pitfalls.

```mermaid
flowchart LR
  P[Custom policy idea] --> Q{Self-sandbox possible?}
  Q -->|yes| LL[Landlock + seccomp]
  Q -->|no, system-wide| R{Stock distro kernel, runtime updates?}
  R -->|yes| BPF[31.2 BPF LSM engine]
  R -->|no / early boot / product kernel| LSM[31.1 in-tree LSM]
  P --> O{Only need visibility?}
  O -->|yes| MON[31.3 kprobe / tracepoint monitor]
  P --> N{Packet-level filter?}
  N -->|yes| NF[31.3 netfilter module, or nftables / XDP in ch. 10]
```

## Lab safety

Everything in this chapter that changes kernel state (booting the patched kernel, writing an LSM policy, loading BPF programs, `insmod`) is `[LAB ONLY]` and must run in a disposable VM. The authors compiled everything and **ran nothing that changes kernel state**. Build commands need no privileges. Run-time steps carry `[ROOT REQUIRED: reason]` with the specific capability.

## Build status summary

| Example | Built against | Result | Run? |
|---|---|---|---|
| `lsm-demo-intree` patches | linux-6.12.121, x86_64 defconfig | `W=1` clean with GCC 11.4 and Clang 14; `vmlinux` and `bzImage` built; `checkpatch --strict` 0/0/0 on all 3 patches | No (compile-only) |
| `enforcerctl` | host glibc | `-Werror` clean; host-safe tests pass, including under ASan+UBSan | Tests only (no kernel) |
| `cookbook-lsm-policy-engine` | host 6.8 BTF, libbpf 1.4, clang 14 | 0 warnings; skeleton generated; CO-RE relocations resolve against host BTF | Not loaded |
| `aya-lsm-policy` | — | Not compiled: aya 0.16 needs a newer rustc than 1.75, plus nightly and bpf-linker | No |
| 4 × `kmod-*` | 6.8.0-149 headers and linux-6.12.121 | `W=1` clean, `.ko` linked on both; `checkpatch --strict` 0/0/0 | Not loaded |

Details: [`status/validation-I.md`](../../status/validation-I.md).

## Security analysis

The examples demonstrate enforcement points and their limits. The recurring lessons:

- **Deny-lists are not least privilege.** `enforcer` and the BPF engine block named objects; copies, alternative syscalls and interpreters remain.
- **Probes observe, hooks decide.**
- **Whoever can change the policy owns the system.** That means `CAP_MAC_ADMIN` plus a write-once lock for the in-tree LSM, and `CAP_BPF`/`CAP_SYS_ADMIN` plus bpffs permissions for BPF.
- **Hook context matters.** Atomic hooks (`task_kill`, `ptrace_access_check`) must not sleep.

See each section's analysis, and 31.4 for the trade-offs.

## Distribution notes

- An in-tree LSM requires a custom kernel on every distribution. Enterprise vendors (RHEL, SLES, Ubuntu) do not support rebuilt kernels.
- BPF LSM: `CONFIG_BPF_LSM=y` is common, but `bpf` must also be in `CONFIG_LSM` or `lsm=`. The lab host (Ubuntu 22.04 HWE 6.8) has `CONFIG_BPF_LSM=y` and the active list `lockdown,capability,landlock,yama,apparmor`, without `bpf` `[VERIFY: per-distribution defaults]`.
- Modules: with Secure Boot, many distributions enable lockdown and require signed modules `[VERIFY: per distribution]`. See [17 — Secure Boot](../17-secure-boot/README.md) for signing with MOK.

## Verification log

The per-section verification logs are in 31.1–31.4. Open items, collected:

- 31.1: the 2.6.24 static-LSM commit, the Smack `task_kill` errno, AppArmor flags at 6.12, the location of the "new LSM" guidelines, and runtime behavior (not booted).
- 31.2: verifier acceptance on a real 6.8/6.12 VM, the fs-verity kfunc version, aya-tool installation, bpftrace syntax.
- 31.3: the fprobe handler signature change version, `.blacklist` keyring use for non-system keyrings, PKCS#7 errno paths, `exit_rtnl` origin, the `nf_register_hook()` removal version, Secure Boot implying lockdown per distribution.
- 31.4: Landlock ABI numbers and audit version, the `BPF_LSM_CGROUP` version, the seccomp bitmap version.

## References

Chapter-wide bibliography: [`docs/28-bibliography/fragments/31.md`](../28-bibliography/fragments/31.md). Glossary: [`docs/27-glossary/fragments/31.md`](../27-glossary/fragments/31.md).
