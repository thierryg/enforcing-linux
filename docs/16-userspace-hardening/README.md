# 16 — User-space hardening

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked; lab host 6.8) · **Distributions:** Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10 and rebuilds, Fedora 41+, SLES 15 SP6/16, openSUSE, Arch, Gentoo, Alpine, NixOS ·
> **Tools:** Linux-PAM ≥ 1.4, OpenSSH ≥ 8.9 (≥ 9.9 for the PQ drop-in), systemd ≥ 247 (≥ 250 for some directives), GCC ≥ 11 / Clang ≥ 14 / rustc ≥ 1.75 · **Architectures:** x86_64, ARM64 · **Maturity:** stable (per-feature notes inside) ·
> **Verified:** 2026-12-14 against man pages (systemd.exec(5), systemd.resource-control(5), sshd_config(5), pam_faillock(8), pam_pwquality(8), pam_access(8), limits.conf(5), ld.so(8)), upstream release notes, and by building and running every example (see [`status/validation-F.md`](../../status/validation-F.md))

## Contents

| § | File | SPEC | Topics |
|---|---|---|---|
| 16.1 | [PAM](16.1-pam.md) | 15.1 | stacks and control flags, pam-auth-update / authselect / pam-config, faillock, pwquality, pwhistory, access, limits, wheel, TOTP/FIDO2 MFA |
| 16.2 | [OpenSSH](16.2-openssh.md) | 15.2 | privilege separation, root login, keys, certificates and KRLs, restrictive `authorized_keys`, FIDO2 `sk-*` keys, MFA, agent forwarding vs ProxyJump, Match blocks, SFTP chroot, penalties, PQ crypto |
| 16.3 | [systemd security](16.3-systemd-security.md) | 15.3 | every sandboxing directive with its kernel mechanism and version, `systemd-analyze security`, six hardened units with measured scores, pitfalls |
| 16.4 | [Executable and library security](16.4-executable-library-security.md) | 15.4 | PIE, RELRO, canaries, FORTIFY, NX, ASLR, CFI, CET/BTI/PAC/GCS, ELF inspection, ld.so hardening, RPATH/RUNPATH, LD_PRELOAD, secure-execution mode, gcc/clang/Rust |
| 16.5 | [User-space security tools](16.5-userspace-security-tools.md) | 15.5 | Lynis, OpenSCAP, AIDE, Tripwire, auditd, rkhunter, chkrootkit, osquery, Wazuh, Falco, CrowdSec, ClamAV, YARA: scope and limits |

Also in this chapter: [Overview](#overview) · [Layered model](#layered-model) · [Companion files](#companion-files) · [Security analysis](#security-analysis) · [Distribution notes](#distribution-notes) · [Verification log](#verification-log) · [References](#references)

## Overview

The kernel mechanisms of the previous chapters (capabilities, namespaces, seccomp, LSMs) become useful only when user space configures them. This chapter covers the four places where a Linux host's user space decides most of its exposure:

1. **Who can log in and how** — PAM and OpenSSH. Key-only, certificate-based, attributable logins with a second factor for administrators; lockout and password policy where passwords remain; origin- and group-based access.
2. **What each service may do** — systemd's per-unit sandbox, which composes namespaces, seccomp, capabilities, `no_new_privs` and cgroup BPF from declarative directives. Typical vendor units score 9.6 "UNSAFE" in `systemd-analyze security`; our hardened units score 0.9–1.6 and pass functional tests.
3. **How exploitable each binary is** — compiler and linker hardening, the dynamic loader, and secure-execution mode.
4. **What we can see** — the user-space audit, integrity and detection tools, with an honest statement of what each cannot do.

## Layered model

```mermaid
flowchart TB
  subgraph Access["Access (16.1, 16.2)"]
    SSH[sshd: keys / certs / FIDO2<br/>Match blocks, no forwarding] --> PAM[PAM: access, faillock,<br/>MFA, limits, loginuid]
  end
  subgraph Service["Service confinement (16.3)"]
    U[systemd unit] --> NS[mount/user/IPC/UTS ns<br/>ProtectSystem, PrivateTmp...]
    U --> SC[seccomp: SystemCallFilter,<br/>RestrictAddressFamilies, MDWE]
    U --> CAP[capabilities: bounding/ambient,<br/>NoNewPrivileges]
    U --> CG[cgroup BPF: IPAddressDeny,<br/>SocketBindDeny, DeviceAllow]
  end
  subgraph Binary["Binary hardening (16.4)"]
    B[PIE + ASLR, NX, RELRO/BIND_NOW,<br/>canary, FORTIFY, CET/BTI, CFI]
  end
  subgraph Observe["Observation (16.5)"]
    O[auditd, AIDE, OpenSCAP, Falco,<br/>osquery, Wazuh, CrowdSec]
  end
  Access --> Service --> Binary
  Observe -.watches.-> Access & Service & Binary
  K[(Kernel: LSM, seccomp, namespaces,<br/>cgroups, audit)] --- Service
  K --- Access
```

Each layer assumes the one before it may fail: an attacker who passes authentication lands in a session limited by PAM and the MAC policy; one who exploits a daemon lands in its systemd sandbox; exploiting a hardened binary requires information leaks and more than one bug; and every step leaves records that should already be off the host.

## Companion files

| Path | Content | Validated |
|---|---|---|
| [`examples/systemd/`](../../examples/systemd/README.md) | nginx, unbound (full units), PostgreSQL and sshd (drop-ins), custom daemon, backup oneshot + timer | `systemd-analyze verify` (249 and 257), `security --offline` and live scores, functional tests in a disposable systemd 257 container |
| [`configs/ssh/`](../../configs/ssh/README.md) | `sshd_config` (+ 9.9+ drop-in), `ssh_config`, CA script, `authorized_keys` examples, principals, SFTP chroot script | `sshd -t` on 8.9p1 and 10.0p2, `sshd -T -C` for every Match block, live logins (certificate, revocation, SFTP chroot, DenyUsers) |
| [`configs/pam/`](../../configs/pam/README.md) | faillock, pwquality, pwhistory, access, limits, su/wheel; Debian pam-auth-update profiles; RHEL authselect script; SUSE notes; TOTP and U2F snippets | pamtester on Debian 13 (lockout, access, TOTP), pwscore, limits; authselect dry-run only |
| [`examples/c/elf-hardening/`](../../examples/c/elf-hardening/README.md) | one C program built 5 ways (GCC/Clang, CFI, RUNPATH) + Rust ×2, `elf-check.sh`, `run-demo.sh` | built and run on the lab host; shellcheck clean |

## Security analysis

**What this chapter's controls protect.** Remote authentication against guessing, theft and replay of credentials (keys in hardware, short-lived certificates, revocation, MFA); lateral movement through SSH forwarding; persistence and privilege escalation from a compromised service (read-only OS, no capabilities, no SUID, no new namespaces, restricted syscalls and sockets); reliable exploitation of memory-safety bugs; and accountability for every login.

**What they do not protect.** Insiders acting within their rights; compromised administrator workstations; kernel vulnerabilities reachable from allowed system calls; data a service is entitled to; and any host where an attacker already has root, who can rewrite PAM stacks, unit files and agent configurations. That residual risk is addressed by MAC policies ([05](../05-selinux/README.md)–[07](../07-tomoyo/README.md)), kernel hardening ([03](../03-kernel-hardening/README.md), [09](../09-memory-security/README.md)), integrity enforcement and attestation ([17](../17-secure-boot/README.md)), and off-host logging ([21](../21-audit/README.md)).

**Theoretical vs enforced.** A `systemd-analyze security` score, a Lynis hardening index or an OpenSCAP pass rate measures configuration, not attack resistance. A directive unknown to the running systemd is ignored (fail-open). A CET note in an ELF file is only a marking unless CPU, kernel and glibc enable shadow stacks. Several such gaps were found during testing and are recorded in the sections' pitfalls.

## Distribution notes

| Topic | Debian / Ubuntu | RHEL family / Fedora | SUSE | Arch | Gentoo | Alpine | NixOS |
|---|---|---|---|---|---|---|---|
| PAM management | `pam-auth-update` | `authselect` | `pam-config` | hand-edited `system-*` | hand-edited, `pambase` USE | hand-edited (`linux-pam`) | `security.pam.*` |
| Lockout default | off | off (`with-faillock` feature) | off | faillock on `[VERIFY]` | off | off | off |
| sshd unit | `ssh.service` (Ubuntu ≥ 22.10 socket-activated) | `sshd.service` | `sshd.service` | `sshd.service` | `sshd` | OpenRC `sshd` | `services.openssh` |
| Crypto policy | sshd_config | crypto-policies | sshd_config | sshd_config | sshd_config | sshd_config | module options |
| systemd | 252/257 (Debian 12/13), 249/255 (Ubuntu 22.04/24.04) | 252 / 257 `[VERIFY]` | 254 / 257 `[VERIFY]` | latest | optional | none (OpenRC) | latest |
| Default build hardening | dpkg-buildflags | redhat-rpm-config + annobin | rpm macros | makepkg.conf | hardened profile | musl + fortify-headers | cc-wrapper `hardening*` |
| MAC confining sshd/services | AppArmor (Ubuntu, Debian ≥ 10) | SELinux targeted | AppArmor (Leap/SLES 15), SELinux (Tumbleweed, SLES 16) `[VERIFY]` | none by default | either | none by default | AppArmor optional |

Distributions without systemd (Alpine, Void, Devuan, Slackware, Gentoo/OpenRC, Guix) need other tools for service confinement: bubblewrap/nsjail/firejail wrappers ([19.6](../19-containers/19.6-isolation-tools.md)), `setpriv` for capabilities, and a MAC profile.

## Verification log

Verified on 2026-12-14. Full commands and trimmed outputs are in [`status/validation-F.md`](../../status/validation-F.md).

| Area | What was checked | How | Result |
|---|---|---|---|
| systemd directives and versions | "Added in version" for each directive | systemd.exec(5), systemd.resource-control(5) (freedesktop.org latest) | confirmed; four directives without printed version → `[VERIFY]` |
| Hardened units | syntax, scores, behavior | `systemd-analyze verify` (249 host, 257 container), `security --offline=true`, live start, curl/dig/psql | all start and work; scores 0.9–1.6 (sshd drop-in 9.3 by design) |
| OpenSSH | config parse on two versions; Match evaluation; logins | `sshd -t`, `sshd -T -C`, live sshd on port 2222 in a container | as designed; PerSourcePenalties side effect observed |
| OpenSSH release facts 9.0–10.1 | dates and features | openssh.org release notes | confirmed; older rows `[VERIFY]` |
| PAM | generated stacks; lockout; access; limits; TOTP | pam-auth-update, pamtester, pwscore, oathtool on Debian 13 | as designed after fixing one profile bug |
| ELF hardening | 7 builds, properties, runtime behavior | make, elf-check.sh, run-demo.sh on the lab host | as documented |
| Not tested | FIDO2 keys and pam_u2f (no authenticator); authselect on RHEL (no image, no pulls); IP firewall directives (cgroup-skb attach fails in Docker); setuid secure-execution; CET enforcement (glibc 2.35); arm64 | — | open |

Open `[VERIFY]` items in this chapter are listed inline; the main ones: introduction versions for `PrivateTmp=`, `PrivateNetwork=`, `CapabilityBoundingSet=`, `LoadCredential=`; the `PrivateUsers=`+`ProtectProc=` failure outside Docker; pre-9.0 OpenSSH version facts; per-distribution package versions (PAM, OpenSSH, systemd on RHEL 10/SLES 16); Linux-PAM version for `pwhistory.conf`; Rust stabilization of `-Z cf-protection`/`stack-protector`; several packaging details in 16.5.

## References

Section-specific references are at the end of each file. Primary sources:

- systemd man pages: <https://www.freedesktop.org/software/systemd/man/latest/>
- OpenSSH manual pages and release notes: <https://www.openssh.org/manual.html>, <https://www.openssh.org/releasenotes.html>
- Linux-PAM: <https://github.com/linux-pam/linux-pam>
- glibc ld.so(8): <https://man7.org/linux/man-pages/man8/ld.so.8.html>
- OpenSSF Compiler Options Hardening Guide: <https://best.openssf.org/Compiler-Hardening-Guides/Compiler-Options-Hardening-Guide-for-C-and-C++.html>
- ANSSI, *Recommandations de sécurité relatives à un système GNU/Linux* (BP-028): <https://cyber.gouv.fr/publications/recommandations-de-securite-relatives-un-systeme-gnulinux> `[VERIFY: URL]`
