# 06 — AppArmor

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (source read from 7.3.8; 7.x notes marked) · **Distributions:** Ubuntu 22.04/24.04/26.04 LTS, Debian 12/13, openSUSE Leap 15, SLES 15 (AppArmor default); SLES 16 and new openSUSE Tumbleweed installs (SELinux default); Arch, Gentoo, Alpine, Void, NixOS (optional) ·
> **Tools:** apparmor_parser ≥ 3.0 (lab: 3.0.4; container: 4.1.0), apparmor-utils, systemd ≥ 247, Docker/containerd/Podman, Kubernetes ≥ 1.30 · **Architectures:** x86_64, ARM64 (architecture-independent policy) · **Maturity:** production (mainline since 2.6.36) ·
> **Verified:** 2026-12-10 against the Linux 7.3.8 source (`security/apparmor/`, `security/lsm_init.c`), docs.kernel.org (7.4-rc6), apparmor.d(5) from AppArmor 4.1.0, systemd.exec(5) (systemd 249), and the lab host

AppArmor is the path-based mandatory access control LSM used by default on Ubuntu, Debian and the SUSE 15 family. This chapter explains how it works in the kernel, how its policy language behaves, and how to write, validate, deploy and audit profiles for real services and containers.

## Contents

| § | File | Topic |
|---|---|---|
| — | this page | overview, mechanism card, security analysis, distribution summary, verification log, references |
| 06.1 | [Kernel architecture](06.1-kernel-architecture.md) | LSM flags, `security/apparmor/` source map, labels, namespaces, blobs, hooks, path mediation, DFA/HFA engine, exec transitions, policy loading, apparmorfs, feature ABI, parameters and sysctls, timeline |
| 06.2 | [Policy language](06.2-policy-language.md) | `/etc/apparmor.d` layout, profile anatomy, modes and flags, includes/abstractions/tunables, AARE globbing, file permission letters, `allow`/`deny`/`audit`/`owner`/`priority`, link rules, `all`, evaluation semantics, common mistakes |
| 06.3 | [Mediation rules](06.3-mediation-rules.md) | capabilities, network (coarse and 4.x fine-grained), UNIX sockets, mount/pivot_root, signals, ptrace, D-Bus, user namespaces, io_uring, mqueue, rlimits, change_profile, what is not mediated |
| 06.4 | [Transitions, hats, stacking](06.4-transitions-hats-stacking.md) | `ix/px/cx/ux` family, child profiles, `change_hat` and its token, `change_profile`/onexec, stacking, policy namespaces, `no_new_privs` |
| 06.5 | [Tooling, learning mode, audit](06.5-tooling-learning-audit.md) | packages per family, `aa-status`, `apparmor_parser` options, aa-* tools, aa-genprof/aa-logprof workflow, audit record fields, troubleshooting |
| 06.6 | [Containers and systemd](06.6-containers-systemd.md) | runtimes and onexec, docker-default, Podman/containerd/CRI-O, Kubernetes `appArmorProfile`, LXD/Incus namespaces, snapd, systemd `AppArmorProfile=` |
| 06.7 | [Profile cookbook](06.7-profile-cookbook.md) | design of the seven example profiles and a review checklist |
| 06.8 | [AppArmor vs SELinux](06.8-apparmor-vs-selinux.md) | names vs labels, a 20-criterion comparison, concept mapping, coexistence |
| 06.9 | [Distribution matrix](06.9-distribution-matrix.md) | default status and versions per distribution, enabling AppArmor, verification commands |

Code: [`examples/apparmor/`](../../examples/apparmor/README.md) contains complete profiles for **sshd, nginx, Apache httpd (with hats), PostgreSQL, a custom application, a Docker workload and a systemd service**, plus AppArmor 4.x variants. Each has a `Makefile` that validates it with `apparmor_parser -Q -K`, which runs unprivileged and does not load anything.

## Overview

- **What it is:** an LSM (`security/apparmor/`, `DEFINE_LSM(apparmor)`, `LSM_ID_APPARMOR = 104`) that confines programs according to **profiles**. A profile lists the files (by path glob), capabilities, socket families, mounts, signals, ptrace peers, D-Bus messages, user namespaces and io_uring operations that the program may use.
- **Where it operates:** in the LSM hooks (81 hooks in 7.3.8). File decisions are made on the **pathname** computed at access time (`d_namespace_path()`), matched against a compiled DFA. Objects carry no labels.
- **When it applies:** a task is confined from the moment it execs a binary that matches a profile's attachment, or when a runtime (runc, systemd, LXD) selects a profile by name with onexec. Everything else is **unconfined**.
- **History:** started as *SubDomain* at Immunix (late 1990s), became AppArmor at Novell (2005–2006), and was merged into mainline in **2.6.36** (2010). Canonical (John Johansen) has maintained it since. The userspace releases line up as follows: 3.0 (2020, feature ABI), 4.0 (2024-04, userns/io_uring/mqueue/fine-grained network, `all` rule), 4.1 (2025, long-term branch, `priority=`), 5.0 (2025–2026, not fully backward compatible) `[VERIFY: 5.0 date and feature list]`.
- **LSM stacking:** AppArmor is `LSM_FLAG_LEGACY_MAJOR | LSM_FLAG_EXCLUSIVE` (verified in 7.3.8), so in mainline it stacks with TOMOYO and all minor LSMs (Landlock, Yama, LoadPin, SafeSetID, Lockdown, IPE, BPF, IMA/EVM) but not with SELinux or Smack.

```mermaid
flowchart LR
  A[profile text<br/>/etc/apparmor.d] -->|apparmor_parser<br/>compile to DFA/HFA| B[binary policy]
  B -->|.replace via securityfs<br/>CAP_MAC_ADMIN| C[kernel: profiles + labels]
  D[execve / onexec] --> C
  C --> E{LSM hook:<br/>file_open, capable,<br/>socket_*, sb_mount,<br/>task_kill, userns_create ...}
  E -->|allow| F[operation proceeds]
  E -->|deny| G["-EACCES / -EPERM<br/>type=AVC apparmor=DENIED"]
  E -->|complain| H["allowed, apparmor=ALLOWED<br/>-> aa-logprof"]
```

## Mechanism card

| Row | AppArmor |
|---|---|
| **Security objective** | Limit what a specific program can do (files, capabilities, sockets, mounts, IPC, namespaces) to what it needs, regardless of the UID it runs as, so that compromising the program yields only its profile's privileges. |
| **Threat model** | A network-facing or untrusted-input-processing program is compromised (memory corruption, injection, logic bug, malicious plugin). The attacker runs code with the program's UID and capabilities and tries to read secrets, persist, pivot or escalate through kernel interfaces. The kernel and the policy loader (root with `CAP_MAC_ADMIN`) are trusted. |
| **Attacks mitigated** | Arbitrary file read/write outside the profile (credential theft, defacement, persistence in `/etc`), exec of shells or dropped payloads, use of capabilities not in the profile, raw/packet sockets, mounts, writes to `/proc/sys`/`/sys`, ptrace of other processes, signals to unrelated processes, creating user namespaces (4.x + kernel ≥ 6.7), privileged io_uring operations, container access to host kernel interfaces (docker-default). |
| **Attacks NOT mitigated** | Kernel exploits reachable through allowed syscalls (AppArmor does not reduce the syscall surface; use seccomp). Abuse of whatever the profile allows (data the service legitimately reads). Unconfined processes (no profile = no MAC). Root with `CAP_MAC_ADMIN` unloading policy (use `apparmor.lock_policy`, Lockdown). Path aliasing that the profile did not anticipate. Address-level network control on kernels without fine-grained inet mediation. Same-process hat escapes (token in memory). SysV IPC, keyrings and BPF operations (not mediated). |
| **Kernel implementation** | `security/apparmor/`: `lsm.c` (hooks, `DEFINE_LSM`), `domain.c` (exec transitions, hats, change_profile), `file.c`/`path.c` (path mediation), `match.c` (DFA), `policy_unpack.c` (loader/verifier), `label.c` (labels, stacks), `apparmorfs.c` (securityfs), `net.c`/`af_unix.c` (sockets), `mount.c`, `ipc.c`, `task.c`, `resource.c`, `audit.c`. Blobs: cred (label pointer), file, task, sock. No inode blob. |
| **User-space integration** | `apparmor_parser` (compiler/loader), `libapparmor` (`aa_change_hat`, `aa_change_profile`, `aa_change_onexec`, `aa_stack_profile`, query API), apparmor-utils (`aa-status`, `aa-genprof`, `aa-logprof`, `aa-complain`, `aa-enforce`, `aa-exec`, `aa-notify`), `apparmor.service`, systemd `AppArmorProfile=`, OCI runtimes (`process.apparmorProfile`), Kubernetes `securityContext.appArmorProfile`, LXD/Incus, snapd, `mod_apparmor`, `pam_apparmor`, AppArmor-aware dbus-daemon. |
| **Configuration** | Kernel: `CONFIG_SECURITY_APPARMOR=y`, `apparmor` in `CONFIG_LSM` or `lsm=`. Policy: `/etc/apparmor.d/` (profiles, `abstractions/`, `tunables/`, `local/`, `abi/`), `/etc/apparmor/parser.conf`. Boot/module parameters `apparmor.*`. Sysctls `kernel.apparmor_*` (Ubuntu adds the userns/io_uring restrictions). |
| **Deployment** | Write or obtain a profile, validate it (`apparmor_parser -Q -K --warn=all` against the target kernel's features), load it in complain mode on staging, exercise the workload, refine with `aa-logprof`, enforce, then monitor `apparmor="DENIED"`. Ship profiles with the application package or configuration management. Container profiles must be loaded on every node. |
| **Performance impact** | Path generation plus a DFA walk (linear in path length) at open/exec/socket operations. Open-file permissions are cached in `aa_file_ctx` and revalidated cheaply on read/write. Since 6.12, LSM hook dispatch uses static calls. Typically low single-digit percent on syscall-heavy microbenchmarks and negligible for most services `[UNVERIFIED: no benchmark run in this lab]`. Policy compile time grows with profile size (cached). |
| **Operational complexity** | Low to medium. Profiles are readable text. The learning tools are interactive. Complexity grows with exec-heavy applications, interpreters, plugins and containers with many entrypoint tools. Per-profile complain mode allows gradual rollout. |
| **Compatibility constraints** | Exclusive with SELinux and Smack in mainline. Policy features depend on the **intersection** of the policy ABI (`abi <abi/x.y>`), the parser version and the kernel feature set: 4.x rules (`userns`, `ip=`, `priority=`) do not parse on 3.x, and are not enforced on kernels lacking the feature. Ubuntu kernels include out-of-tree features that mainline lacks. Not available on RHEL/Fedora kernels. |
| **Auditability** | `type=AVC` records with `apparmor="DENIED|ALLOWED|AUDIT|KILLED|STATUS"`, `operation`, `class`, `profile`, `name`, `requested_mask`, `denied_mask`, `fsuid`/`ouid`, `peer`, `info`. `audit` rule qualifier for allowed-but-logged accesses. `aa-status --json`, `/proc/<pid>/attr/apparmor/current`, `ps -Z`, policy `revision` counter and per-profile SHA-256 (`CONFIG_SECURITY_APPARMOR_HASH`). |
| **Failure modes** | A profile that is too tight breaks the service, typically on rare paths (rotation, upgrades). A profile that is too wide (blind `aa-logprof` acceptance, `ux`, `file,`) gives a false sense of security. A profile loaded after the process started does not confine it until restart. An attachment mismatch (symlink, merged `/usr`) leaves the process unconfined silently. A missing profile for `AppArmorProfile=` or a container fails closed (start error), and `-` prefixes fail open. A new kernel with an unpinned policy ABI changes semantics. Audit rate limiting loses records during learning. |

## Security analysis

**What AppArmor protects well**

- Confinement of **specific network-facing daemons** (web servers, DNS, mail, databases) against post-exploitation file access, exec and capability use. It is a strong second layer behind privilege separation and seccomp.
- **Container hardening on AppArmor hosts**: docker-default closes host kernel interfaces that namespaces do not virtualize, and workload profiles narrow the container further.
- **Attack-surface reduction for kernel exploits on 6.7+ kernels**: denying `userns` creation and privileged io_uring removes preconditions of many local privilege-escalation chains (Ubuntu 24.04 enables this policy for all unconfined unprivileged processes).

**What it does not protect**

- Anything **unconfined**. AppArmor has no "everything is labeled" mode, so coverage is exactly the set of profiles you deploy.
- **The kernel itself** against bugs in allowed code paths. Pair it with seccomp, Lockdown, KSPP options and prompt patching (Chapters 03, 09, 13).
- **Data inside the allowed scope.** A profile that may read `/var/www/**` leaks all of it on compromise.
- **Policy administrators.** Root with `CAP_MAC_ADMIN` can unload profiles. Use `apparmor.lock_policy=1` on appliances (irreversible until reboot), Lockdown, and remote audit of policy changes.

**Theoretical vs actual enforcement.** A rule that parses is not necessarily enforced. The effective policy is the intersection of the policy ABI, the parser and the kernel feature set (06.1 §11). In this lab, parser 4.1.0 compiled fine-grained `ip=`/`port=` rules to byte-identical output whether or not the kernel feature file advertised inet mediation, and mainline 7.3.8 advertises no such feature (06.3 §3). Test enforcement on the target kernel with a negative test before you rely on it.

## Distribution notes

AppArmor is the default MAC on Ubuntu (since 7.10; 22.04 ships 3.0.4, 24.04 ships 4.0.1 with userns restrictions, 26.04 ships 5.0.x), Debian (since 10; Debian 13 ships 4.1.0), and openSUSE Leap 15 / SLES 15. **SLES 16** and **openSUSE Tumbleweed new installations (since snapshot 20250211)** default to SELinux. It is not available on RHEL-family kernels. Full matrix and enable procedure: [06.9](06.9-distribution-matrix.md).

## Verification log

| # | Claim | Status | Source |
|---|---|---|---|
| 1 | AppArmor is `LSM_FLAG_LEGACY_MAJOR \| LSM_FLAG_EXCLUSIVE` and cannot run with SELinux/Smack in mainline | **confirmed** (7.3.8) | `security/apparmor/lsm.c` `DEFINE_LSM(apparmor)`, `security/lsm_init.c: lsm_order_append()` |
| 2 | TOMOYO can stack with AppArmor | **confirmed** | `security/tomoyo/tomoyo.c` has no `LSM_FLAG_EXCLUSIVE` |
| 3 | AppArmor registers 81 hooks and has no inode blob | **confirmed** (7.3.8) | `lsm.c` `LSM_HOOK_INIT` count, `apparmor_blob_sizes` |
| 4 | Kernel modes enforce/complain/kill/unconfined/user | **confirmed** | `include/policy.h` `enum profile_mode`, `policy.c` `aa_profile_mode_names[]` |
| 5 | `prompt` mode needs out-of-tree kernel support | **partly confirmed**: parser 4.1 grammar has `prompt`, mainline enum has no prompt mode, and the lab Ubuntu kernel lists `prompt` in `permstable32` | apparmor.d(5) 4.1.0; 7.3.8 source; lab host |
| 6 | userns and io_uring mediation merged in 6.7 | **confirmed** | "[GIT PULL] AppArmor updates for 6.7" (J. Johansen, 2023-11-03); commit fa9b63ad; `features/namespaces/mask`, `features/io_uring/mask` |
| 7 | Sysctl name `kernel.apparmor_restrict_unprivileged_userns` | **corrected**: it exists on Ubuntu kernels only (SAUCE). Mainline 7.3.8 has `unprivileged_userns_apparmor_policy`, `apparmor_display_secid_mode`, `apparmor_restrict_unprivileged_unconfined` | `lsm.c` `apparmor_sysctl_table[]`; lab host `/proc/sys/kernel/` listing |
| 8 | Ubuntu 23.10+/24.04 restrict unprivileged userns by default | **confirmed** (spec) | Ubuntu Discourse SE045; Ubuntu noble apparmor changelog (bwrap-userns-restrict, unshare-userns-restrict profiles) |
| 9 | Fine-grained inet syntax `network ... ip= port= peer=(...)` | **confirmed** syntax (parser 4.1.0, apparmor.d(5)); **enforcement unverified**, because mainline 7.3.8 exposes only `network_v8` and `network_v9/af_unix` | apparmor.d(5); `net.c`; parse tests |
| 10 | Local accesses cannot be combined with `peer=` | **confirmed** (parser error reproduced) | apparmor_parser 4.1.0 |
| 11 | `priority=` qualifier | **confirmed** in the 4.1.0 grammar (range −1000…1000); introduction in 4.1 `[VERIFY: release notes]` | apparmor.d(5) 4.1.0; parse test |
| 12 | `aa_change_hat` wrong token kills the task | **confirmed** | `domain.c: aa_change_hat()` "failed token match" → `perms.kill`; `task.c: aa_set_current_hat()` |
| 13 | Kubernetes AppArmor GA in 1.30 with `securityContext.appArmorProfile` | **confirmed** (KEP-24, kubernetes.io tutorial) | kubernetes.dev KEP-24; kubernetes.io/docs/tutorials/security/apparmor |
| 14 | SLES 16 defaults to SELinux | **confirmed** | SUSE documentation "Using SELinux with SAP Workloads" (SLES 16.0, 16.1) |
| 15 | openSUSE Tumbleweed SELinux default for new installs | **confirmed** (snapshot 20250211) | news.opensuse.org 2025-02-13; openSUSE factory list announcement |
| 16 | Ubuntu 26.04 ships AppArmor 5.0.x | **confirmed** (5.0.0~beta1 at release, 5.0.2 in updates) | packages.ubuntu.com resolute-updates; ubuntuupdates.org |
| 17 | Debian 13 ships AppArmor 4.1.0 | **confirmed** | `dpkg -l apparmor` in debian:trixie container |
| 18 | systemd `AppArmorProfile=` fails if the profile is not loaded; `-` ignores errors | **confirmed** | systemd.exec(5), systemd 249 |
| 19 | AppArmor audit records are `type=AVC` (1400) with an `apparmor=` field | **confirmed** | `audit.c: aa_audit_msg()` → `common_lsm_audit()`; `include/uapi/linux/audit.h` |
| 20 | Exec transition conflict rules | **confirmed by test** (exact path over glob accepted; overlapping globs rejected) | apparmor_parser 3.0.4 |
| 21 | Mainline dates for labels/stacking (4.13), mount/signal/ptrace (4.14), network (4.17) | `[VERIFY]` | authors' knowledge, not re-checked |
| 22 | docker-default exact rule list | `[VERIFY]` against moby `profiles/apparmor/template.go` of the deployed version | — |
| 23 | Performance figures | `[UNVERIFIED]` | no benchmark run |

Open items: rows 11, 21, 22, 23, and the `[VERIFY]` markers in 06.6 (Podman/containerd/CRI-O default profile names), 06.9 (Alpine/Void/Fedora/Yocto/Buildroot details) and 06.3 (mqueue enforcement, Ubuntu inet enforcement).

## References

- Linux kernel source 7.3.8: `security/apparmor/`, `security/lsm_init.c`, `include/linux/lsm_hooks.h`, `include/uapi/linux/lsm.h`. https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git
- Kernel documentation: *AppArmor*. https://docs.kernel.org/admin-guide/LSM/apparmor.html. *Linux Security Module Usage*. https://docs.kernel.org/admin-guide/LSM/index.html
- AppArmor project: https://gitlab.com/apparmor/apparmor (source, wiki, release notes). https://apparmor.net/ (news, releases)
- `apparmor.d(5)`, `apparmor_parser(8)`, `aa-status(8)`, `aa_change_hat(2)`, `aa_change_profile(2)`, `mod_apparmor(5)` (AppArmor 4.1.0 man pages; Ubuntu noble copies at https://manpages.ubuntu.com/manpages/noble/man5/apparmor.d.5.html)
- Ubuntu: *Spec SE045 — Unprivileged user namespace restrictions via AppArmor in Ubuntu 23.10*. https://discourse.ubuntu.com/t/spec-unprivileged-user-namespace-restrictions-via-apparmor-in-ubuntu-23-10/37626. *Understanding AppArmor User Namespace Restriction*. https://discourse.ubuntu.com/t/understanding-apparmor-user-namespace-restriction/58007
- J. Johansen, "[GIT PULL] AppArmor updates for 6.7", 2023-11-03. https://kernsec.org/pipermail/linux-security-module-archive/2023-November/040631.html
- Kubernetes: *Restrict a Container's Access to Resources with AppArmor*. https://kubernetes.io/docs/tutorials/security/apparmor/. KEP-24. https://www.kubernetes.dev/resources/keps/24/
- systemd: `systemd.exec(5)`. https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html
- openSUSE News, "Tumbleweed Adopts SELinux as Default", 2025-02-13. https://news.opensuse.org/2025/02/13/tw-plans-to-adopt-selinux-as-default/
- SUSE: *Using SELinux with SAP Workloads* (SLES 16.1). https://documentation.suse.com/sles/16.1/html/SLES-SELinux-sap/index.html
- Ubuntu packages: apparmor in resolute (26.04). https://packages.ubuntu.com/source/resolute-updates/apparmor
- Arch Wiki: *AppArmor*. https://wiki.archlinux.org/title/AppArmor
