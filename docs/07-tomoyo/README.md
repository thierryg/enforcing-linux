# 07 — TOMOYO Linux

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (source-checked against 7.3.8; notes for 7.x marked) · **Distributions:** Ubuntu 22.04/24.04 LTS, Debian 12/13, Fedora 41+, openSUSE Tumbleweed (TOMOYO built in, inactive by default); RHEL 9/10 (not built) ·
> **Tools:** tomoyo-tools ≥ 2.6.1 (2.6.1-20250707 upstream; 2.6.1-20210910 in Ubuntu 22.04) · **Architectures:** x86_64, ARM64 (architecture-independent LSM) · **Maturity:** upstream, production-capable, niche adoption ·
> **Verified:** 2026-12-10 against the Linux 7.3.8 source tree (`security/tomoyo/`, `security/lsm_init.c`), docs.kernel.org (7.4-rc6), tomoyo-tools 2.6.1 manual pages and `init_policy` output, sourceforge.net/projects/tomoyo file listings, and LKML/kernsec.org archives

## Contents

| § | File | Topic |
|---|---|---|
| — | this page | Overview, mechanism card, security analysis, distribution notes, verification log, references |
| 07.1 | [07.1-history-and-variants.md](07.1-history-and-variants.md) | NTT DATA origins, TOMOYO 1.x (ccs-patch) vs 2.x (mainline), AKARI, CaitSith, version map, the reverted LKM attempt |
| 07.2 | [07.2-kernel-architecture.md](07.2-kernel-architecture.md) | `security/tomoyo/` source map, hook table, task blob, policy loader, securityfs interface, SRCU/GC, LSM stacking, call flows |
| 07.3 | [07.3-domains-and-transitions.md](07.3-domains-and-transitions.md) | Domain naming, the transition algorithm, `initialize_domain`/`keep_domain`/`reset_domain` precedence, aggregators, namespaces, transition preferences |
| 07.4 | [07.4-policy-language.md](07.4-policy-language.md) | Profiles, domain and exception policy grammar, file/network/misc/task ACLs, groups, pathname patterns, conditions, manager and stat |
| 07.5 | [07.5-operations.md](07.5-operations.md) | Enabling TOMOYO per distribution, tomoyo-tools, learning → permissive → enforcing, interactive enforcement (`tomoyo-queryd`), audit analysis, troubleshooting |
| 07.6 | [07.6-policy-design-and-examples.md](07.6-policy-design-and-examples.md) | Worked policy for sshd and a custom daemon, design patterns, comparison with SELinux and AppArmor |
| code | [`examples/tomoyo/`](../../examples/tomoyo/README.md) | Validated policy set and the offline `tomoyo-lint.sh` checker |

## Overview

TOMOYO Linux is a **pathname-based, domain-oriented Mandatory Access Control** LSM. It was developed at NTT DATA
Corporation, and its main author and maintainer is Tetsuo Handa. It was merged into mainline in **Linux 2.6.30**
(June 2009). Three ideas distinguish it from the other MAC LSMs:

1. **A domain is the process's execution history**, not a label. A process that `/sbin/init` started and that then
   executed `/usr/sbin/sshd` runs in the domain `<kernel> /sbin/init /usr/sbin/sshd`, unless an exception-policy rule
   shortens the chain (`initialize_domain`, `keep_domain`, `reset_domain`). SELinux types are attached to objects and
   subjects by policy. AppArmor profiles are attached to executables. TOMOYO domains are derived from the **call chain**.
2. **Objects are identified by pathname** at access time (`tomoyo_realpath_from_path()`). No extended attributes or
   relabeling are needed, which makes TOMOYO filesystem-agnostic. It also means TOMOYO shares the classic weaknesses of
   name-based MAC (§ Security analysis).
3. **Policy is learned per domain.** In *learning* mode (profile mode 1) every access the domain makes is appended to
   that domain's ACL, up to `max_learning_entry`. Administrators then review, generalize (patterns, groups), and switch
   the domain through *permissive* (2) to *enforcing* (3). TOMOYO's own description of itself is a "system analysis
   and protection" tool: much of its value is the human-readable record of what a system actually does.

In mainline, TOMOYO is flagged `LSM_FLAG_LEGACY_MAJOR` but **not** `LSM_FLAG_EXCLUSIVE`
(`security/tomoyo/tomoyo.c: DEFINE_LSM(tomoyo)`). It therefore **stacks with SELinux, AppArmor or Smack** when it is
listed in `lsm=`/`CONFIG_LSM`. Only one of those three exclusive LSMs can be active. This changed with Kees Cook's LSM
stacking series, commit a5e2fe7ede12 "TOMOYO: Update LSM flags to no longer be exclusive", which targeted Linux 5.1
`[VERIFY: release tag of a5e2fe7ede12]`. Selecting TOMOYO with the legacy `security=tomoyo` parameter still disables
every other legacy-major LSM.

```mermaid
flowchart LR
  subgraph US[User space]
    A[sshd] -->|execve| B[sshd-session]
    T[tomoyo-tools<br/>editpolicy / loadpolicy / queryd / auditd]
  end
  subgraph K[Kernel]
    H[LSM hooks<br/>bprm_check_security, file_open,<br/>path_*, socket_*, sb_*] --> C{TOMOYO<br/>tomoyo_*_perm}
    C -->|current domain| D[(Domain policy<br/>ACLs per domain)]
    C -->|transition rules, groups| E[(Exception policy)]
    C -->|mode per category| P[(Profiles 0-255)]
    C --> L[audit ring<br/>/sys/kernel/security/tomoyo/audit]
    C --> Q[query queue<br/>/sys/kernel/security/tomoyo/query]
  end
  A & B -. syscalls .-> H
  T <-->|securityfs| D & E & P & L & Q
```

## Mechanism card

| Row | TOMOYO Linux (mainline 2.x) |
|---|---|
| **Security objective** | Confine each program, in the context of how it was invoked (its domain), to the pathnames, socket addresses/ports, environment variables and mount operations it needs. Also give administrators an exact, readable model of system behavior. |
| **Threat model** | A network-facing or otherwise exposed process is compromised (RCE, logic bug, malicious plugin). The attacker gets code execution with the process's DAC credentials, possibly root, and tries to read secrets, persist, pivot or execute tools. The kernel itself is trusted. |
| **Attacks mitigated** | Arbitrary file read/write/creation/unlink/rename outside the learned set; executing unexpected programs (`file execute` + domain transition); binding/listening/connecting to unexpected addresses and ports (`network inet`/`network unix`); smuggling `LD_PRELOAD`-style variables (`misc env`); unexpected `mount`/`umount`/`pivot_root`/`chroot`; device ioctls by command number; tampering with policy by non-manager programs, including root (`manager.conf`). |
| **Attacks NOT mitigated** | Kernel exploits and kernel-memory corruption; abuse of accesses the policy allows; **inode aliasing** (TOMOYO judges names, so a hard link created before confinement or by an unconfined process is a different name); information flow between domains through allowed shared files (no type enforcement or MLS); capabilities (TOMOYO 2.x has no capability ACL; 1.8/AKARI do); ptrace, signals and IPC are not mediated (only Landlock-style scoping or other LSMs cover them); side channels; any domain in profile 0. |
| **Kernel implementation** | `security/tomoyo/` (≈ 15 files): `tomoyo.c` (hook table, `DEFINE_LSM`), `domain.c` (`tomoyo_find_next_domain()`), `file.c`, `network.c`, `mount.c`, `environ.c`, `condition.c`, `realpath.c`, `common.c` (policy I/O, profiles), `audit.c`, `securityfs_if.c`, `load_policy.c`, `gc.c`, `memory.c`, `group.c`, `util.c`. A task security blob (`struct tomoyo_task`: `domain_info`, `old_domain_info`) is managed by the LSM framework (`lbs_task`). Policy lists are RCU/SRCU-protected (`tomoyo_ss`) and freed by a garbage-collector kthread. |
| **User-space integration** | securityfs at `/sys/kernel/security/tomoyo/` (`domain_policy`, `exception_policy`, `profile`, `manager`, `stat`, `audit`, `query`, `.process_status`, `version`, `self_domain`). tomoyo-tools 2.6: `tomoyo-init` (boot loader), `tomoyo-editpolicy`, `-loadpolicy`, `-savepolicy`, `-setprofile`, `-setlevel`, `-queryd`, `-auditd`, `-notifyd`, `-pstree`, `-checkpolicy`, `-diffpolicy`, `-sortpolicy`, `-selectpolicy`, `-patternize`, `-findtemp`, `-domainmatch`. Audit records go to TOMOYO's own ring, **not** to the Linux audit subsystem. |
| **Configuration** | Build: `CONFIG_SECURITY_TOMOYO=y` (+ `_MAX_ACCEPT_ENTRY`, `_MAX_AUDIT_LOG`, `_POLICY_LOADER`, `_ACTIVATION_TRIGGER`, `_OMIT_USERSPACE_LOADER`; `_INSECURE_BUILTIN_SETTING` is for fuzzing only). Boot: add `tomoyo` to `lsm=` (or `CONFIG_LSM`); `TOMOYO_loader=`, `TOMOYO_trigger=`. Policy: `/etc/tomoyo/{profile,exception_policy,domain_policy,manager,stat}.conf`, loaded by `/sbin/tomoyo-init` at the first `execve()` of the trigger. |
| **Deployment** | 1) enable at boot; 2) `init_policy`; 3) assign profile 1 (learning) to target domains; 4) exercise the workload, including rare paths (log rotation, upgrades, failure handling); 5) generalize with `tomoyo-patternize`/groups, review; 6) profile 2 (permissive), run `tomoyo-auditd`; 7) profile 3 (enforcing); 8) keep `tomoyo-queryd` for supervised exceptions during upgrades. |
| **Performance impact** | One pathname resolution (`d_absolute_path()`-based, page-sized buffer) plus a linear ACL scan per mediated operation in a non-disabled domain. Execve is the most expensive hook (realpath, aggregator scan, transition lookup, optional `argv`/`envp` dump for conditions). Domains in profile 0 cost roughly a hook call and a profile lookup. No published, reproducible benchmark for current kernels was found `[UNVERIFIED]`; measure with your workload. |
| **Operational complexity** | Low to start (learning mode, readable policy). Medium to maintain: domain names embed full invocation chains, so package path changes, init-system changes (`/sbin/init` → systemd units) and wrapper scripts change domain names. Groups, `initialize_domain` and `acl_group` keep this manageable. Tooling is maintained by essentially one developer, and distribution packaging is thin. |
| **Compatibility constraints** | Mainline TOMOYO 2.x cannot be loaded as a module (`CONFIG_SECURITY_TOMOYO_LKM` was reverted in 6.12-rc). It stacks with SELinux/AppArmor/Smack and the minor LSMs. Policy syntax changed between 2.2 → 2.3 → 2.4 → 2.5 → 2.6, so use tomoyo-tools matching the kernel (2.6.x for ≥ 5.1). Not built into RHEL 9/10 kernels. Containers share the host's domains; there is no per-container policy namespace for unprivileged use (`<namespace>` policy namespaces exist but are host-administered). |
| **Auditability** | Excellent per-domain visibility: `grant_log`/`reject_log` per profile and per ACL (`grant_log=yes` condition), `/sys/kernel/security/tomoyo/audit` (3-line records with full task credentials and object attributes), `stat` counters (policy updates and violations per mode, memory usage), `tomoyo-pstree`, `.process_status`. Gap: no native `auditd` (`AUDIT_AVC`-style) integration, so SIEM pipelines need `tomoyo-auditd` files. |
| **Failure modes** | **Silent policy-line rejection**: `tomoyo_write_control()` drops malformed lines without an error (only `-EPERM` is returned), so always validate with `tomoyo-checkpolicy`. Missing `/sbin/tomoyo-init` → "Not activating Mandatory Access Control" (TOMOYO stays inert). A wrong `TOMOYO_trigger` (for example `init=/lib/systemd/systemd` without `TOMOYO_trigger=`) → policy never loads. Learning quota hit → `quota_exceeded` flag, later accesses unrecorded. Transition failure (invalid or over-long domain name, undefined target profile, denied namespace jump) → `execve()` fails with `-ENOMEM` in enforcing mode or when the ACL carries a transition preference; otherwise the task stays put and the domain is flagged `transition_failed`. An allowed `execve()` of an unforeseen program from an enforcing domain creates an *empty* enforcing child domain (the profile is inherited), so the program fails on its first access. Enforcing a login service before learning rare paths → lock-out (keep console access and a profile-0 escape). |

## Security analysis

**What TOMOYO enforces.** For each domain whose profile is not `disabled`, the kernel checks:
`execve` (with domain transition), `open` for read/write/append, create/unlink/mkdir/rmdir/mkfifo/mksock/mkblock/mkchar,
symlink, link, rename, truncate, chmod/chown/chgrp, getattr, ioctl, chroot, mount/umount/pivot_root, TCP/UDP/raw
bind/listen/connect/send (IPv4 and IPv6, by address range and port), UNIX-domain bind/listen/connect/send (by socket
pathname, including abstract names), and environment variable names at `execve`. The exact hook list is in
[07.2](07.2-kernel-architecture.md#hook-table).

**Theoretical vs actual enforcement.** Only *enforcing* mode (3) denies. *Learning* (1) silently **grants and records**
and is, from a security standpoint, equivalent to no MAC for that domain. *Permissive* (2) grants and logs. A system
with TOMOYO "enabled" but every domain in profile 0 or 1 enforces nothing.

**Strengths.**

* The domain-as-history model distinguishes `/bin/bash` started by `sshd` from `/bin/bash` started by `cron`, and
  gives each different rights, without wrapper labels.
* Policy is readable and diffable (`tomoyo-diffpolicy`). Learning mode produces least-privilege candidates quickly.
* Conditions (`task.uid`, `path1.uid=task.uid`, `exec.argv[0]`, `exec.envp["X"]`, `path1.perm`, ...) give ABAC-like
  precision that pathname-only systems usually lack.
* Policy managers restrict **which programs** may change policy, even for uid 0 (`tomoyo_manager()` in
  `security/tomoyo/common.c`).
* It stacks with an exclusive LSM, so on Ubuntu it can be used **next to** AppArmor (for example in learning mode as
  a behavior recorder) without displacing it.

**Weaknesses.**

* **Name-based object identity.** See the AppArmor discussion in [06](../06-apparmor/README.md) and SELinux's
  label-based alternative in [05](../05-selinux/README.md). Bind mounts, hard links, mount-namespace tricks and
  `/proc/self/fd` aliasing must be considered. TOMOYO mitigates some of these (it mediates `link`, `rename`, `mount`,
  `pivot_root`; it resolves `/proc/self/fd/N` execs to their real path, see `tomoyo_find_next_domain()`), but it
  cannot know that two names reach one inode.
* **Domain-name fragility** (above) and **domain explosion** without `keep_domain`/`initialize_domain`.
* **No ptrace, signal, capability or SysV IPC mediation** in 2.x. Pair it with Yama (`ptrace_scope`), capability
  bounding sets, seccomp, or another LSM.
* **Small ecosystem.** No distribution ships reference policy, and one primary maintainer.

**Production classification:** *specialized/production-capable*. The code is mainline-maintained, fuzzed (syzbot
regularly reports and Tetsuo Handa fixes TOMOYO and VFS bugs), and stable. Its operational ecosystem is thin. It is
best used for appliances, embedded systems and single-purpose servers where the administrator owns the whole policy,
and as a non-intrusive **system-behavior analysis** tool on systems whose primary MAC is SELinux or AppArmor.

## Distribution notes

| Distribution | Kernel `CONFIG_SECURITY_TOMOYO` | Active by default | tomoyo-tools | Notes |
|---|---|---|---|---|
| Ubuntu 22.04 LTS (6.8 HWE, lab host) | `=y` (verified in `/boot/config-6.8.0-149-generic`) | No. `CONFIG_LSM="landlock,lockdown,yama,integrity,apparmor"` | universe `2.6.1-20210910-1` (verified) | Add `tomoyo` to `lsm=`. `CONFIG_SECURITY_TOMOYO_POLICY_LOADER="/sbin/tomoyo-init"`, `..._ACTIVATION_TRIGGER="/sbin/init"`. |
| Ubuntu 24.04 LTS | `=y` `[VERIFY: /boot/config-6.8.0-*]` | No | `[VERIFY: noble universe]` | Same procedure. |
| Debian 12 "bookworm" / 13 "trixie" | `=y` `[VERIFY: linux-image config]` | No (AppArmor is the default major LSM since Debian 10) | **Not available** in trixie (verified with `apt-cache`, 2026-12-10); bookworm `[VERIFY]` | Build tomoyo-tools from source. |
| Fedora 41+ | `=y` since kernel 6.12.4-200.fc41 (Red Hat Bugzilla #2303689, closed CURRENTRELEASE 2024-12-17) | No. The maintainers kept `CONFIG_LSM` unchanged, so `lsm=` is needed `[VERIFY: final CONFIG_LSM]` | **Not packaged** `[VERIFY]` | Requested by Tetsuo Handa. |
| RHEL 9 / 10, CentOS Stream, Rocky, Alma, Oracle | Not set `[VERIFY: /boot/config-* on RHEL 9/10]`. The Fedora change moved the option to a RHEL-specific config. | — | — | Use SELinux (the supported MAC). |
| openSUSE Tumbleweed | `=y` `[VERIFY]` | No (the default major LSM is covered in [05](../05-selinux/README.md) and [06](../06-apparmor/README.md)) | Official `2.6.1.20210910` | Leap: tools only via the OBS `security` project. |
| SLES 15/16 | `[VERIFY]` | — | Not packaged `[UNVERIFIED]` | — |
| Arch Linux | `=y` `[VERIFY: core/linux config]` | No | AUR (orphaned) | — |
| Gentoo / Hardened Gentoo | User choice (`sys-kernel/*-sources`) | User choice | `sys-apps/tomoyo-tools` (outdated 2.5.0_p20130214) | Build 2.6.1 for Linux ≥ 5.1. |
| Alpine, Void, NixOS | `[VERIFY]` per kernel flavor | No | Not packaged `[UNVERIFIED]` | Custom kernel or `lsm=`. |
| Android, ChromeOS | Not used (SELinux on Android; SELinux and LoadPin-style hardening on ChromeOS) | — | — | — |
| Embedded (Yocto, Buildroot) | Configurable | Configurable | Build from source | `CONFIG_SECURITY_TOMOYO_OMIT_USERSPACE_LOADER` + built-in policy (`security/tomoyo/policy/*.conf` compiled in) suits read-only appliances. |

## Verification log

| Claim | Status | Source |
|---|---|---|
| TOMOYO merged in 2.6.30 | Confirmed | LKML 2009-04 (merged for 2.6.30 in 2.6.29-git1); @IT article (2009-06-10); docs.kernel.org admin-guide/LSM/tomoyo |
| TOMOYO is `LSM_FLAG_LEGACY_MAJOR` but not `LSM_FLAG_EXCLUSIVE` in current mainline | Confirmed | `security/tomoyo/tomoyo.c` (7.3.8), `DEFINE_LSM(tomoyo)`: `.flags = LSM_FLAG_LEGACY_MAJOR` |
| Exclusivity dropped by commit a5e2fe7ede12 (Kees Cook stacking series) | Confirmed (commit). Release 5.1 is inferred | kernsec.org LSM archive 2018-11, `[PATCH v5 38/38]`; googlesource mirror of commit a5e2fe7ede12 |
| Profile modes 0 disabled / 1 learning / 2 permissive / 3 enforcing | Confirmed | `common.c: tomoyo_mode[]` |
| `PROFILE_VERSION=20150505` is the only defined version | Confirmed | `common.h` comment, `common.c: tomoyo_assign_namespace()` |
| Up to 256 profiles and 256 ACL groups | Confirmed | `common.h: TOMOYO_MAX_PROFILES`, `TOMOYO_MAX_ACL_GROUPS` |
| Transition keywords and precedence `no_reset > reset > no_initialize > initialize > no_keep > keep` | Confirmed | `common.h: enum tomoyo_transition_type`, `domain.c: tomoyo_transition_type()` |
| Kconfig symbols `SECURITY_TOMOYO{,_MAX_ACCEPT_ENTRY,_MAX_AUDIT_LOG,_OMIT_USERSPACE_LOADER,_POLICY_LOADER,_ACTIVATION_TRIGGER,_INSECURE_BUILTIN_SETTING}` | Confirmed | `security/tomoyo/Kconfig` (7.3.8) |
| Boot parameters `TOMOYO_loader=`, `TOMOYO_trigger=` | Confirmed | `load_policy.c` `__setup()` |
| securityfs entries (query, domain_policy, exception_policy, audit, .process_status, stat, profile, manager, version, self_domain) | Confirmed | `securityfs_if.c: tomoyo_interface_init()` |
| `CONFIG_SECURITY_TOMOYO_LKM` added and reverted in the 6.12 cycle | Confirmed | Paul Moore, commit c5e3cdbf2afe, lsm-pr-20241004; kernsec.org 2024-10 |
| tomoyo-tools commands (17 binaries + helpers) | Confirmed | Contents of `tomoyo-tools_2.6.1-20210910-1_amd64.deb` (Ubuntu 22.04) |
| tomoyo-tools version ranges: 2.2.x = 2.6.30–2.6.35, 2.3.x = 2.6.36–3.0, 2.4.x = 3.1, 2.5.x = 3.2–5.0, 2.6.x = ≥ 5.1 | Confirmed (project changelog via search snippets; the site refuses automated fetches) | tomoyo.sourceforge.net/changelogs.html.en, 2.4 chapter-3 |
| AKARI latest 1.0.55 (2026-09-28); CaitSith patch 0.2 snapshots (latest 2026-09-28); ccs-patch 1.8.15 (2026-09-28); tomoyo-tools 2.6.1-20250707 | Confirmed | sourceforge.net/projects/tomoyo/files listings (fetched 2026-12-10). The task brief's "AKARI 1.0.54 2026-02-05 / CaitSith 0.2 2019" is outdated. |
| Fedora enabled TOMOYO in 6.12.4-200.fc41 | Confirmed | Red Hat Bugzilla #2303689 |
| RHEL 9/10 kernels do not build TOMOYO | Plausible, not confirmed | `[VERIFY]` |
| Kernel silently ignores malformed policy lines | Confirmed (source reading) | `common.c: tomoyo_write_control()` returns `buffer_len` unless `-EPERM` |
| Example policy set parses cleanly | Confirmed | `tomoyo-checkpolicy` 2.6.1: 0 errors (domain: 110 lines, exception: 60 lines) |

Open items: the Debian, openSUSE and Arch kernel config values; RHEL 9/10 config; the 5.1 release tag of a5e2fe7ede12;
the Ubuntu 24.04 tomoyo-tools version; runtime behavior of the example on a TOMOYO-enabled VM (not executed:
`[ROOT REQUIRED: boot parameter change]`).

## References

* Linux kernel source, `security/tomoyo/` and `security/lsm_init.c`, v7.3.8 (kernel.org tarball).
* docs.kernel.org, *TOMOYO* (`Documentation/admin-guide/LSM/tomoyo.rst`), https://docs.kernel.org/admin-guide/LSM/tomoyo.html
* TOMOYO Linux project, *TOMOYO Linux 2.6.x documentation* and *policy specification*, https://tomoyo.sourceforge.net/2.6/ and https://tomoyo.sourceforge.net/2.6/policy-specification/index.html
* TOMOYO project files (AKARI, CaitSith, ccs-patch, tomoyo-tools), https://sourceforge.net/projects/tomoyo/files/
* T. Harada, T. Horie, K. Tanaka, *Task Oriented Management Obviates Your Onus on Linux*, Linux Conference 2004 (Japan) `[UNVERIFIED: exact citation]`.
* Toshiharu Harada, Kentaro Takeda, Tetsuo Handa, *TOMOYO Linux Overview*, linux.conf.au 2009, https://sourceforge.net/projects/tomoyo/files/docs/lca2009-takeda.pdf
* Tetsuo Handa, *Deep inside TOMOYO Linux*, linux.conf.au 2009, https://sourceforge.net/projects/tomoyo/files/docs/lca2009-kumaneko.pdf
* Paul Moore, *tomoyo: revert CONFIG_SECURITY_TOMOYO_LKM support*, linux-security-module, October 2024, https://kernsec.org/pipermail/linux-security-module-archive/2024-October/046690.html
* Kees Cook / Casey Schaufler, *[PATCH v5 38/38] TOMOYO: Update LSM flags to no longer be exclusive*, 2018, https://lkml.iu.edu/hypermail/linux/kernel/1812.1/04467.html
* Red Hat Bugzilla 2303689, *Please enable TOMOYO Linux security module*, https://bugzilla.redhat.com/show_bug.cgi?id=2303689
* tomoyo-tools 2.6 manual pages (`tomoyo-init(8)`, `tomoyo-loadpolicy(8)`, `tomoyo-savepolicy(8)`, `tomoyo-setprofile(8)`, `tomoyo-queryd(8)`, `tomoyo-auditd(8)`, `tomoyo-checkpolicy(8)`, `init_policy(8)`).
