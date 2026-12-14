# 11 — eBPF Security Architecture

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked) · **Distributions:** Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10 and rebuilds, Fedora, SLES 15 SP6/16, openSUSE, Arch, Gentoo, Alpine, NixOS ·
> **Tools:** clang/LLVM ≥ 11 (14 on the lab host), libbpf ≥ 1.0 (1.4 on the lab host), bpftool ≥ 7.0 (7.4.0 on the lab host), pahole ≥ 1.16, bpftrace ≥ 0.16 · **Architectures:** x86_64, ARM64 (other JITs noted) · **Maturity:** production (core), experimental/in-flux (signing, tokens in containers, arena) ·
> **Verified:** 2026-12-10 against docs.kernel.org/bpf, kernel/bpf/*.c (6.8 headers on the lab host, 6.12/6.18 tree), LWN, NVD

eBPF is a privileged, in-kernel, verified virtual machine. Programs are checked by a static analyzer (the
*verifier*), translated to native code by a JIT, and attached to hooks in networking, tracing, security
(BPF LSM), scheduling (sched_ext) and more. eBPF is therefore **both** a security mechanism (it powers
XDP firewalls, cgroup policies, BPF LSM, seccomp's sibling technologies, runtime detection such as
Tetragon and Falco) **and** one of the largest kernel attack surfaces (the verifier is a ~25k-line static
analyzer whose bugs have produced a long series of local privilege escalations). This chapter treats both
sides.

## Contents

- [Overview](#overview)
- [Architecture at a glance](#architecture-at-a-glance)
- Section files
  - [11.1 Architecture, program types, attach types, maps, links, helpers and kfuncs](11.1-architecture-program-types.md)
  - [11.2 The verifier](11.2-verifier.md)
  - [11.3 JIT, constant blinding and Spectre](11.3-jit-hardening-spectre.md)
  - [11.4 BTF, CO-RE, libbpf, bpftool and pahole](11.4-btf-core-libbpf-bpftool.md)
  - [11.5 Trampolines, iterators, BPF LSM and struct_ops](11.5-trampolines-iterators-lsm-structops.md)
  - [11.6 Privileges, unprivileged BPF, BPF token and bpffs](11.6-privileges-token-bpffs.md)
  - [11.7 Program signing and integrity](11.7-signing-integrity.md)
  - [11.8 Security risks and CVE history](11.8-security-risks-cves.md)
  - [11.9 Secure eBPF deployment architecture](11.9-secure-deployment-architecture.md)
  - [11.10 Language bindings: C, Python, Rust (Aya, libbpf-rs), Go](11.10-language-bindings.md)
- [Mechanism cards](#mechanism-cards)
  - [Verifier](#card-the-verifier) · [JIT hardening](#card-jit-hardening) · [Unprivileged BPF restrictions](#card-unprivileged-bpf-restrictions) · [BPF token](#card-bpf-token) · [BPF LSM](#card-bpf-lsm) · [BPF signing](#card-bpf-program-signing)
- [Security analysis](#security-analysis)
- [Distribution notes](#distribution-notes)
- [Examples in this repository](#examples-in-this-repository)
- [Verification log](#verification-log)
- [References](#references)

## Overview

| Aspect | Summary |
|---|---|
| First appeared | Classic BPF (cBPF): 2.1.75 (socket filters, 1997). eBPF and the `bpf(2)` syscall: **3.18** (Dec 2014). |
| Core source | `kernel/bpf/syscall.c` (syscall dispatch, object lifetime), `kernel/bpf/verifier.c` (static analysis), `kernel/bpf/core.c` (interpreter, JIT glue, constant blinding), `kernel/bpf/btf.c` (BTF), `kernel/bpf/trampoline.c`, `kernel/bpf/token.c` (6.9), `kernel/bpf/inode.c` (bpffs), `kernel/bpf/bpf_lsm.c`, `arch/*/net/bpf_jit_comp*.c` (JITs) |
| Privilege model | `CAP_BPF` (5.8) + `CAP_PERFMON` (tracing, pointer leaks) + `CAP_NET_ADMIN` (network attach) or `CAP_SYS_ADMIN` (everything, legacy). Unprivileged loading is restricted by `kernel.unprivileged_bpf_disabled`, which is `2` by default since 5.16 (`CONFIG_BPF_UNPRIV_DEFAULT_OFF=y`). Delegation into user namespaces via the **BPF token** (6.9). |
| Safety argument | Every program is proven by the verifier to terminate, to access only memory it is entitled to, and to respect type and reference-counting rules, *before* it runs. Safety ≠ security: a verified program can still exfiltrate data or deny service within the bounds of its privileges. |
| Integrity | Signed BPF programs (loader-based, `signature`/`keyring_id` in `BPF_PROG_LOAD`, exclusive frozen maps) merged in **6.18** `[VERIFY: exact 6.18 contents vs later 7.x refinements]`. Hornet LSM is a competing proposal `[OUT-OF-TREE]`. |
| Lab host | Ubuntu 22.04.5 HWE kernel 6.8.0-149-generic, `kernel.unprivileged_bpf_disabled = 2`, clang 14, bpftool 7.4.0 / libbpf 1.4. |

## Architecture at a glance

```mermaid
flowchart LR
  subgraph US[User space]
    SRC[C / Rust / bpftrace source] -->|clang -target bpf -g| OBJ[ELF .bpf.o + BTF + CO-RE relos]
    OBJ --> LIB[libbpf / Aya / cilium-ebpf loader]
    LIB -->|BPF_BTF_LOAD| BTFK
    LIB -->|BPF_MAP_CREATE| MAPS
    LIB -->|BPF_PROG_LOAD insns + fd_array + log| SYS
    LIB -->|BPF_LINK_CREATE| LINK
    CP[Control plane] <-->|BPF_MAP_*_ELEM, mmap, ringbuf| MAPS
  end
  subgraph K[Kernel]
    SYS[bpf syscall: kernel/bpf/syscall.c] --> CAP{capable CAP_BPF / token / LSM security_bpf_prog_load}
    CAP -->|deny| ERR[-EPERM]
    CAP --> SIG{signature? 6.18}
    SIG --> VER[verifier: bpf_check in kernel/bpf/verifier.c]
    VER -->|reject + log| ERR2[-EINVAL / -EACCES]
    VER --> FIX[fixups: ctx rewrite, helper inlining, Spectre masking]
    FIX --> JIT[JIT: bpf_int_jit_compile + constant blinding]
    JIT --> PROG[struct bpf_prog, RO+X image]
    BTFK[BTF objects]
    MAPS[(maps: hash, array, LPM, ringbuf, ...)]
    PROG <--> MAPS
    LINK[bpf_link] --> HOOK[hook: XDP, tc/TCX, cgroup, LSM, fentry, tracepoint, struct_ops...]
    PROG --- LINK
    BPFFS[(bpffs /sys/fs/bpf pins)] -.-> PROG & MAPS & LINK
  end
```

Lifetime rule: every BPF object (program, map, link, BTF) is reference-counted. It survives while an
fd, a pin in bpffs, an attachment (link or legacy attach) or another object holds a reference
(`kernel/bpf/syscall.c: bpf_prog_put()`, `bpf_map_put()`, `bpf_link_put()`).

## Mechanism cards

### Card: the verifier

| Row | Content |
|---|---|
| Security objective | Guarantee before execution that a program terminates, never accesses memory outside objects it holds a valid typed pointer to, never leaks kernel pointers to unprivileged users, and balances every acquired reference. |
| Threat model | Untrusted or semi-trusted bytecode supplied through `bpf(BPF_PROG_LOAD)` by a process holding the load privilege (historically any user, now `CAP_BPF` or a token holder). |
| Attacks mitigated | Arbitrary kernel read/write through crafted programs, infinite loops/livelock in softirq, use of uninitialized stack, unbalanced socket/ringbuf references, pointer leaks to unprivileged maps, Spectre v1/v4 gadgets for unprivileged programs (masking and barriers). |
| Attacks NOT mitigated | Bugs in the verifier itself (see [11.8](11.8-security-risks-cves.md)); misuse of legitimately granted power (a tracing program reading secrets with `CAP_PERFMON`); helper/kfunc implementation bugs; logic errors in policy programs; resource exhaustion within limits. |
| Kernel implementation | `kernel/bpf/verifier.c`: `bpf_check()` → `check_cfg()` → `do_check_main()`/`do_check_subprogs()` → `do_check()`, state pruning in `is_state_visited()`, precision backtracking in `mark_chain_precision()`, then `convert_ctx_accesses()`, `do_misc_fixups()`, `fixup_call_args()`. See [11.2](11.2-verifier.md). |
| User-space integration | Verifier log returned through `log_buf`/`log_size`/`log_level` in `union bpf_attr`; libbpf prints it on failure (`LIBBPF_LOG_LEVEL`), `bpftool prog load ... -d`, `veristat` for complexity statistics. |
| Configuration | None at runtime besides privileges; behavior differs between privileged (`CAP_BPF`+`CAP_PERFMON`: bounded loops, pointer comparisons, speculative bypass) and unprivileged loaders. Kernel config `CONFIG_BPF_SYSCALL`. |
| Deployment | Always on. Plan for verifier differences across kernels: a program accepted on 6.12 may be rejected on 5.15 (and occasionally vice versa). Test against every target kernel (CI with `vmtest`/QEMU, as in `examples/ebpf/verify/`). |
| Performance impact | Load-time only: O(instructions × explored states). Up to 1M processed instructions per program (since 5.2). Runtime cost: inserted bounds masks and `nospec` barriers for unprivileged programs. |
| Operational complexity | High for authors: “verifier fights” (bounds proofs, pruning, complexity limit) are the main development cost. Low for operators. |
| Compatibility constraints | Verifier strictness and capabilities change every release; CO-RE solves layout drift, not verifier drift. |
| Auditability | Load attempts are visible to LSM hooks (`security_bpf_prog_load`), audit (`type=BPF prog-id=N op=LOAD`, commit 91e6015b082b, 5.6 `[VERIFY]`), and `bpftool prog show` (load time, uid, `xlated`/`jited` dumps). |
| Failure modes | Fail-closed on rejection (program not loaded). Fail-open in the security sense when a verifier bug accepts an unsafe program — this is the dominant historical failure. |

### Card: JIT hardening

| Row | Content |
|---|---|
| Security objective | Prevent the JIT from becoming an attacker-controlled code generator (JIT spraying) and remove the interpreter as a speculative-execution gadget. |
| Threat model | A loader who can choose immediate values that become executable bytes in kernel memory; attacker using the interpreter as a Spectre v2 gadget. |
| Attacks mitigated | JIT spraying through attacker-chosen 32/64-bit immediates (constant blinding), interpreter-based Spectre v2 gadgets (`CONFIG_BPF_JIT_ALWAYS_ON`), JIT image address disclosure (`bpf_jit_kallsyms` only for root, `kptr_restrict`). |
| Attacks NOT mitigated | JIT miscompilation bugs (e.g., CVE-2021-29154 branch displacement), verifier bugs, ROP using non-BPF kernel code. |
| Kernel implementation | `kernel/bpf/core.c: bpf_jit_blind_constants()`, `bpf_jit_blind_insn()`, `bpf_jit_harden` check in `bpf_jit_blinding_enabled()`; arch JITs `arch/x86/net/bpf_jit_comp.c: bpf_int_jit_compile()`; images allocated from `bpf_prog_pack` (5.18) with RO+X permissions. See [11.3](11.3-jit-hardening-spectre.md). |
| User-space integration | sysctls `net.core.bpf_jit_enable`, `net.core.bpf_jit_harden`, `net.core.bpf_jit_kallsyms`, `net.core.bpf_jit_limit`. |
| Configuration | `CONFIG_BPF_JIT=y`, `CONFIG_BPF_JIT_ALWAYS_ON=y` (forces `bpf_jit_enable=1`, removes interpreter), `net.core.bpf_jit_harden=2`. |
| Deployment | Set `bpf_jit_harden=2` on hosts where only a fixed set of trusted loaders exist and you prefer defense in depth; `1` (unprivileged only) is the minimum when unprivileged BPF is re-enabled. |
| Performance impact | Constant blinding: each instruction with an immediate becomes 2–3 instructions; measurable but usually single-digit percent on network fast paths; benchmark XDP before enabling `2`. |
| Operational complexity | Low. |
| Compatibility constraints | Blinded programs cannot be dumped meaningfully as `jited` for debugging; some tracing tools rely on `bpf_jit_kallsyms`. Architectures without a JIT cannot use `JIT_ALWAYS_ON`. |
| Auditability | `sysctl net.core.bpf_jit_harden`; `bpftool prog dump jited id N` shows blinded sequences (`mov r10, imm^rnd; xor r10, rnd`). |
| Failure modes | With `JIT_ALWAYS_ON`, a JIT failure means the load fails (fail-closed). Without it, the kernel falls back to the interpreter (fail-open with respect to Spectre v2). |

### Card: unprivileged BPF restrictions

| Row | Content |
|---|---|
| Security objective | Remove the verifier and JIT from the unprivileged attack surface. |
| Threat model | Local unprivileged user or compromised container process exploiting verifier bugs or Spectre via BPF. |
| Attacks mitigated | All unprivileged-reachable verifier LPEs (most 2020–2022 CVEs), unprivileged Spectre BPF gadgets. |
| Attacks NOT mitigated | Attackers who already hold `CAP_BPF`/`CAP_SYS_ADMIN` (including root in a privileged container), classic BPF socket filters (still allowed: cBPF is converted to eBPF in-kernel by `bpf_prepare_filter()` without the eBPF verifier, using `bpf_check_classic()`), seccomp cBPF. |
| Kernel implementation | `kernel/bpf/syscall.c: sysctl_unprivileged_bpf_disabled`, `bpf_unpriv_handler()`, checked in `__sys_bpf()`/`bpf_capable()`; `CONFIG_BPF_UNPRIV_DEFAULT_OFF` (knob added in 5.13, default `y` since **5.16**, commit 8a03e56b253e). |
| User-space integration | `sysctl kernel.unprivileged_bpf_disabled`. |
| Configuration | `0` = allowed, `1` = disabled and **locked** until reboot, `2` = disabled but an admin may change it back to 0 or 1. |
| Deployment | Use `1` on production systems that never need unprivileged BPF (STIG/CIS recommend 1); `2` is the kernel default. |
| Performance impact | None. |
| Operational complexity | Low; breaks only tools that relied on unprivileged socket-filter eBPF (rare). |
| Compatibility constraints | Rootless container runtimes that want BPF must use BPF tokens (6.9+) instead. |
| Auditability | `sysctl`, the audit toolkit (`scripts/audit`), `bpftool feature probe` reports it. |
| Failure modes | Value `2` can be flipped back to `0` by root, so an attacker who already has root can re-enable unprivileged BPF for persistence; use `1` to make it sticky. |

### Card: BPF token

| Row | Content |
|---|---|
| Security objective | Delegate a *subset* of BPF functionality to a process in a non-initial user namespace without granting host-wide `CAP_BPF`. |
| Threat model | Container workloads (systemd services, LXD/Incus containers) that legitimately need BPF; the host administrator defines the delegated subset. |
| Attacks mitigated | Overbroad grants of `CAP_SYS_ADMIN`/`CAP_BPF` in the init user namespace to containers. |
| Attacks NOT mitigated | Verifier bugs reachable through delegated commands (a token *exposes* the verifier to the container), abuse of delegated program types. |
| Kernel implementation | `kernel/bpf/token.c` (6.9): `bpf_token_create()`, `bpf_token_capable()`, `bpf_token_allow_cmd()`, `bpf_token_allow_map_type()`, `bpf_token_allow_prog_type()`; bpffs mount options in `kernel/bpf/inode.c`; LSM hooks `security_bpf_token_create()`, `security_bpf_token_cmd()`, `security_bpf_token_capable()`. |
| User-space integration | Host creates a bpffs with `delegate_cmds`, `delegate_maps`, `delegate_progs`, `delegate_attachs` via the new mount API inside the container's userns; container calls `BPF_TOKEN_CREATE`, passes `token_fd` to later commands. libbpf ≥ 1.4 uses `LIBBPF_BPF_TOKEN_PATH`/`bpf_token_path`. LXD/Incus expose it. |
| Configuration | Mount options (bitmasks or names, `any`); the userns of the bpffs must match the token creator's userns. |
| Deployment | Only with a host-side policy (LSM) that further restricts token use; see [11.6](11.6-privileges-token-bpffs.md). |
| Performance impact | None at runtime. |
| Operational complexity | Medium: new mount API (`fsopen`/`fsconfig`/`fsmount`) must be done by a privileged helper. |
| Compatibility constraints | Kernel ≥ 6.9 (merged for 6.8-rc, reverted, re-merged in 6.9); loader library support required. |
| Auditability | LSM hooks; `bpftool` does not yet list tokens `[VERIFY]`; mount options visible in `/proc/self/mountinfo`. |
| Failure modes | Overly broad delegation (`any`) recreates the unprivileged BPF risk inside the container. |

### Card: BPF LSM

| Row | Content |
|---|---|
| Security objective | Programmable MAC: attach verified BPF programs to LSM hooks to deny or audit operations. |
| Threat model | Runtime enforcement of custom policy (e.g., deny `socket_connect` to some destinations, deny `bpf()` except from a loader, deny `kernel_module_request`). |
| Attacks mitigated | Whatever the policy encodes; operates at the same mediation points as SELinux/AppArmor. |
| Attacks NOT mitigated | Attackers with `CAP_BPF`+`CAP_SYS_ADMIN` who can detach or replace the program (unless pinned behind a protecting policy); TOCTOU on user memory (hooks see kernel objects, which avoids that); hooks not covered. |
| Kernel implementation | `kernel/bpf/bpf_lsm.c`, `security/bpf/hooks.c` (LSM `bpf`), `BPF_PROG_TYPE_LSM` + `BPF_LSM_MAC` (5.7), `BPF_LSM_CGROUP` (6.0), sleepable LSM programs (5.11 `[VERIFY]`); requires `bpf` in the `lsm=` list. |
| User-space integration | libbpf `SEC("lsm/<hook>")`, `SEC("lsm.s/<hook>")`, `SEC("lsm_cgroup/<hook>")`; tools: Tetragon, KubeArmor, bpfman. |
| Configuration | `CONFIG_BPF_LSM=y`, `CONFIG_LSM="...,bpf"` or `lsm=...,bpf` on the command line. |
| Deployment | Pin links; protect the loader; combine with a static LSM for baseline policy. See [11.5](11.5-trampolines-iterators-lsm-structops.md) and [04 LSM](../04-lsm/README.md). |
| Performance impact | One indirect trampoline call per hook when attached; zero when not attached (static keys since 6.9/6.10 `[VERIFY]`). |
| Operational complexity | Medium–high (policy is code). |
| Compatibility constraints | Hook signatures change between kernels (CO-RE + `vmlinux.h` helps); return-value range checks enforced by the verifier (`bpf_lsm_get_retval_range()`, present in 6.12). |
| Auditability | `bpftool prog show`, `bpftool link show`; programs can emit ringbuf events. No native audit records for denials (unlike SELinux AVC). |
| Failure modes | Program detached → enforcement silently disappears; buggy policy can lock out the system (e.g., deny `exec`). |

### Card: BPF program signing

| Row | Content |
|---|---|
| Security objective | Prove origin and integrity of BPF programs at load time so that policy can require signed programs. |
| Threat model | An attacker with load privilege (or a compromised loader) injecting malicious programs; supply-chain tampering of `.bpf.o`. |
| Attacks mitigated | Loading of programs not signed by a trusted key, *if* an LSM policy enforces it. |
| Attacks NOT mitigated | Signed-but-malicious or signed-but-vulnerable programs; verifier bugs; attacks via unsigned programs where no policy requires signatures (unsigned loads are still accepted by default). |
| Kernel implementation | `BPF_PROG_LOAD` attrs `signature`, `signature_size`, `keyring_id`; exclusive maps (`excl_prog_hash` on `BPF_MAP_CREATE`), frozen metadata map, verdict in `prog->aux` (`BPF_SIG_UNSIGNED`/`BPF_SIG_VERIFIED`), `.bpf` keyring. Merged in 6.18; LSM-visible verdicts and IPE properties are later work `[VERIFY: mainline 7.x]`. See [11.7](11.7-signing-integrity.md). |
| User-space integration | `bpftool gen skeleton -L -S -k key.pem -i cert.der obj.bpf.o` (light skeleton + signature). |
| Configuration | Keyrings: builtin, secondary, platform, `.bpf` (sealed by default), or caller-supplied (staging only). |
| Deployment | Combine with a BPF LSM or IPE policy that rejects `BPF_SIG_UNSIGNED` loads from user space. |
| Performance impact | Load time only (PKCS#7 verification). |
| Operational complexity | High: key management, light-skeleton build pipeline. |
| Compatibility constraints | Only light skeletons / instruction-stable programs; ≥ 6.18 kernels; bpftool/libbpf support. |
| Auditability | Verdict exposed to LSMs; policy can log. |
| Failure modes | Without an enforcing policy the feature is advisory (fail-open). The trust argument depends on the libbpf-generated loader, which is disputed (see Hornet discussion). |

## Security analysis

**What eBPF protects (when used as a security mechanism):** high-performance packet filtering before
the stack (XDP), cgroup-scoped network and device policy, programmable MAC (BPF LSM), runtime
detection with kernel-object visibility (fentry/LSM hooks see resolved paths and credentials, unlike
syscall-argument tracing), and safe kernel extension without loadable modules.

**What eBPF exposes:** the verifier, JIT, helpers, kfuncs and map implementations are reachable by
anyone who can call `bpf(BPF_PROG_LOAD)`; tracing programs with `CAP_PERFMON` can read arbitrary
kernel memory (`bpf_probe_read_kernel`) and user memory; `bpf_probe_write_user` and
`bpf_override_return` can modify behavior; maps are a shared-state channel that any holder of an fd
(or a bpffs path with suitable permissions) can tamper with.

**Key judgments:**

1. Treat `CAP_BPF` + `CAP_PERFMON` as **equivalent to root** for confidentiality and `CAP_BPF` +
   `CAP_NET_ADMIN`/`CAP_SYS_ADMIN` as equivalent to root for integrity. The 5.8 split is a
   least-privilege tool for trusted daemons, not a sandbox boundary.
2. Keep unprivileged BPF disabled (`kernel.unprivileged_bpf_disabled=1`), keep `bpf_jit_harden ≥ 1`,
   keep `CONFIG_BPF_JIT_ALWAYS_ON=y`.
3. Restrict who can call `bpf()` with a static LSM (SELinux `bpf` class, AppArmor `bpf` rule) or BPF
   LSM, seccomp (`bpf` blocked in container default profiles: Docker's default profile allows `bpf`
   only with `CAP_SYS_ADMIN`/`CAP_BPF` `[VERIFY]`), and lockdown confidentiality mode on hosts that do
   not need tracing.
4. Inventory continuously: `bpftool prog`, `bpftool link`, `bpftool net`, `bpftool cgroup tree`,
   bpffs pins. An unknown program is an incident.
5. Signing (6.18) improves provenance but is only meaningful with an enforcing policy.

See [11.8](11.8-security-risks-cves.md) for the threat catalogue and [11.9](11.9-secure-deployment-architecture.md)
for the deployment architecture.

## Distribution notes

`kernel.unprivileged_bpf_disabled` defaults. The kernel default since 5.16 is `2` because
`CONFIG_BPF_UNPRIV_DEFAULT_OFF` defaults to `y` (Kconfig knob introduced in 5.13, default flipped in
5.16 by commit 8a03e56b253e “bpf: Disallow unprivileged bpf by default”). Distributions shipping
older kernels often set it via sysctl or a backported Kconfig.

| Distribution | Default value | Mechanism | Status |
|---|---|---|---|
| Ubuntu 22.04 LTS (5.15 GA, 6.8 HWE), 24.04 LTS | `2` | `CONFIG_BPF_UNPRIV_DEFAULT_OFF=y` (Ubuntu set the default to 2 from 21.10 `[VERIFY]`) | Measured `2` on the lab host (6.8.0-149-generic) |
| Debian 12 “bookworm” (6.1), 13 “trixie” (6.12) | `2` | upstream Kconfig default | `[VERIFY: check /boot/config-* on target]` |
| RHEL 8 | `1` | RHEL-specific sysctl default; re-enable requires boot parameter `[VERIFY]` | `[VERIFY]` |
| RHEL 9 / 10 and rebuilds (Alma, Rocky, Oracle) | `2` | Kconfig; Red Hat bug 2081728 documents `2` as default. DISA STIG RHEL 9 (V-257810) requires `1` | partially verified |
| Fedora (current) | `2` | Kconfig (kernel-ark) | `[VERIFY]` |
| SLES 15 SP3+ / openSUSE Leap / Tumbleweed | `2` (SLE backported the 5.16 patch to SLE12-SP5 and later) | Kconfig backport | `[VERIFY]` |
| Arch Linux (linux, linux-lts, linux-hardened) | `2` (`linux-hardened` may differ) | upstream Kconfig | `[VERIFY]` |

Check on any host:

```sh
sysctl kernel.unprivileged_bpf_disabled net.core.bpf_jit_enable net.core.bpf_jit_harden 2>/dev/null
grep -E 'CONFIG_BPF_(SYSCALL|JIT|JIT_ALWAYS_ON|UNPRIV_DEFAULT_OFF|LSM)=|CONFIG_DEBUG_INFO_BTF=' /boot/config-"$(uname -r)"
cat /sys/kernel/security/lsm; echo
```

Package names for the BPF toolchain:

| Family | bpftool | libbpf headers | clang/LLVM | bpftrace |
|---|---|---|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install bpftool` (Debian 12+, Ubuntu 24.04+); `linux-tools-common linux-tools-$(uname -r)` on Ubuntu 22.04 | `apt install libbpf-dev` | `apt install clang llvm` | `apt install bpftrace` |
| RHEL/Fedora/CentOS Stream/Rocky/Alma/Oracle/Amazon | `dnf install bpftool` | `dnf install libbpf-devel` | `dnf install clang llvm` | `dnf install bpftrace` |
| SUSE/openSUSE | `zypper install bpftool` | `zypper install libbpf-devel` | `zypper install clang llvm` | `zypper install bpftrace` |
| Arch/Manjaro | `pacman -S bpf` (package name is `bpf`) | `pacman -S libbpf` | `pacman -S clang llvm` | `pacman -S bpftrace` |
| Gentoo | `emerge --ask dev-util/bpftool` | `emerge --ask dev-libs/libbpf` | `emerge --ask llvm-core/clang` (older trees: `sys-devel/clang`) | `emerge --ask dev-debug/bpftrace` |
| Alpine | `apk add bpftool` | `apk add libbpf-dev` | `apk add clang llvm` | `apk add bpftrace` |
| Void | `xbps-install bpftool` | `xbps-install libbpf-devel` | `xbps-install clang llvm` | `xbps-install bpftrace` |
| NixOS | `pkgs.bpftools` | `pkgs.libbpf` | `pkgs.clang pkgs.llvm` | `pkgs.bpftrace` |

`[VERIFY]` Package names for Gentoo categories moved in 2024 (`sys-devel/clang` → `llvm-core/clang`);
check the current tree. On Ubuntu 22.04 the `/usr/sbin/bpftool` binary is a wrapper that execs
`/usr/lib/linux-tools/$(uname -r)/bpftool` (observed on the lab host).

## Examples in this repository

| Directory | Demonstrates |
|---|---|
| [`examples/ebpf/xdp-01-blocklist`](../../examples/ebpf/xdp-01-blocklist/) | LPM-trie CIDR blocklist (IPv4/IPv6) in XDP |
| [`examples/ebpf/xdp-02-port-filter`](../../examples/ebpf/xdp-02-port-filter/) | Stateless L4 port filter |
| [`examples/ebpf/xdp-03-ratelimit-synguard`](../../examples/ebpf/xdp-03-ratelimit-synguard/) | Per-source rate limiting and SYN-flood guard |
| [`examples/ebpf/tc-04-conntrack`](../../examples/ebpf/tc-04-conntrack/) | tc/TCX ingress+egress filter with an LRU connection map |
| [`examples/ebpf/cgroup-05-skb-egress`](../../examples/ebpf/cgroup-05-skb-egress/) | `cgroup_skb/egress` per-service policy |
| [`examples/ebpf/cgroup-06-connect-allowlist`](../../examples/ebpf/cgroup-06-connect-allowlist/) | `cgroup/connect4` destination allowlist |
| [`examples/ebpf/sock-07-socket-filter`](../../examples/ebpf/sock-07-socket-filter/) | `SO_ATTACH_BPF` socket filter |
| [`examples/ebpf/xdp-08-proto-validate`](../../examples/ebpf/xdp-08-proto-validate/) | Header/protocol validation |
| [`examples/ebpf/ctl-09-control-plane`](../../examples/ebpf/ctl-09-control-plane/) | libbpf skeleton control plane, ring buffer + perf buffer events |
| [`examples/ebpf/nf-10-netfilter-bpf`](../../examples/ebpf/nf-10-netfilter-bpf/) | `BPF_PROG_TYPE_NETFILTER` (6.4) |
| `examples/ebpf/trace-*` | Tracing programs (see [12](../12-ftrace-tracing/README.md)) |
| [`examples/ebpf/verify`](../../examples/ebpf/verify/) | QEMU harness: loads every object through the real 6.8 verifier in a disposable VM and runs `BPF_PROG_TEST_RUN` |
| [`examples/python/bpf-01-pinned-map-ctl`](../../examples/python/bpf-01-pinned-map-ctl/), [`bpf-02-bcc-xdp-blocklist`](../../examples/python/bpf-02-bcc-xdp-blocklist/) | Python control plane (ctypes on `bpf(2)`), bcc variant |
| [`examples/rust/aya-xdp-blocklist`](../../examples/rust/aya-xdp-blocklist/), [`examples/rust/libbpf-rs-xdp-blocklist`](../../examples/rust/libbpf-rs-xdp-blocklist/) | Rust loaders |

## Verification log

| Claim | Source | Date | Result |
|---|---|---|---|
| `CONFIG_BPF_UNPRIV_DEFAULT_OFF` added 5.13 (08389d888287), default `y` since 5.16-rc1 (8a03e56b253e) | lore/patchwork, SUSE patch header “Patch-mainline: v5.16-rc1” | 2026-12-10 | confirmed |
| Signed BPF programs (KP Singh) accepted in 6.18; LSM hook change by Boscaccy rejected | LWN 1042625 (2025-10-27) | 2026-12-10 | confirmed (secondary); exact UAPI per docs.kernel.org/bpf/signing.html (7.4-rc6 docs) `[VERIFY: 6.18 vs 7.x differences]` |
| Follow-up “Signed BPF + IPE Policies” series (May 2026) not merged | LWN 1074083 | 2026-12-10 | proposal only |
| Hornet LSM: PKCS#7 over instructions + map hashes; NACKed by BPF maintainers; docs present in linux-next | LWN 1016583, docs.kernel.org/next/admin-guide/LSM/Hornet.html, LWN 1074083 | 2026-12-10 | `[OUT-OF-TREE]` `[VERIFY: mainline 7.x]` |
| BPF token merged in 6.9 with delegate_cmds/maps/progs/attachs | LWN 947173, kernel/bpf/token.c (Debian sources 6.12), docs.ebpf.io | 2026-12-10 | confirmed |
| `unprivileged_bpf_disabled=2` on Ubuntu 6.8 HWE | `cat /proc/sys/kernel/unprivileged_bpf_disabled` on lab host | 2026-12-10 | measured |
| RHEL 9 default 2; STIG requires 1 | Red Hat bugzilla 2081728, STIG V-257810 | 2026-12-10 | confirmed (secondary) |
| CVE descriptions in 11.8 | NVD API 2.0 | 2026-12-10 | confirmed per CVE |

Open items: distribution defaults marked `[VERIFY]`; exact 6.18 signing UAPI vs the 7.x documentation;
BPF LSM static-key optimization version; `security_bpf()` `kernel` argument version.

Source-checked on 2026-12-10 against the 6.12.121 tree: capability gating in `bpf_prog_load()`/`map_create()`,
`bpf_token_create()` rules, `bpf_jit_blinding_enabled()`, `bpf_jit_kallsyms_enabled()`, `bpf_jit_kallsyms` default,
`BPF_MAX_TRAMP_LINKS`, `MAX_TAIL_CALL_CNT`, complexity limits, `bpf_lsm_get_retval_range()`, `bpf_probe_write_user` gating.

## References

- Linux kernel documentation, *BPF Documentation*, https://docs.kernel.org/bpf/index.html
- *eBPF verifier*, https://docs.kernel.org/bpf/verifier.html
- *BPF signing*, https://docs.kernel.org/bpf/signing.html
- *BPF Kernel Functions (kfuncs)*, https://docs.kernel.org/bpf/kfuncs.html
- *BPF Type Format (BTF)*, https://docs.kernel.org/bpf/btf.html
- *LSM BPF Programs*, https://docs.kernel.org/bpf/prog_lsm.html
- *Documentation for /proc/sys/kernel/* (unprivileged_bpf_disabled), https://docs.kernel.org/admin-guide/sysctl/kernel.html
- *Documentation for /proc/sys/net/* (bpf_jit_*), https://docs.kernel.org/admin-guide/sysctl/net.html
- LWN, *BPF signing LSM hook change rejected* (2025-10-27), https://lwn.net/Articles/1042625/
- LWN, *BPF token* coverage, https://lwn.net/Articles/947173/
- ebpf.io and docs.ebpf.io, https://ebpf.io/, https://docs.ebpf.io/
- libbpf, https://github.com/libbpf/libbpf ; bpftool, https://github.com/libbpf/bpftool
- NVD, https://nvd.nist.gov/ (CVE details in [11.8](11.8-security-risks-cves.md))
