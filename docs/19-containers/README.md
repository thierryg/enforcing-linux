# 19 — Namespaces, cgroups, Process Isolation and Container Security

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked) · lab host 6.8.0-149-generic ·
> **Distributions:** Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10 and rebuilds, Fedora 41+,
> SLES 15 SP6/16, openSUSE, Arch, Alpine, Gentoo, NixOS ·
> **Tools:** util-linux ≥ 2.37 (`unshare`, `nsenter`, `setpriv`, `lsns`), systemd ≥ 249 (lab) / ≥ 252,
> bubblewrap ≥ 0.6, firejail ≥ 0.9.72, nsjail ≥ 3.x, Docker Engine ≥ 25 (lab: 25.0.3), Podman ≥ 4.4
> (Quadlet) / 5.x, containerd ≥ 1.7 / 2.x, CRI-O ≥ 1.25, runc ≥ 1.2 (lab: 1.1.12), crun ≥ 1.9,
> LXC ≥ 5, Incus ≥ 6, Kubernetes ≥ 1.30 ·
> **Architectures:** x86_64, ARM64 (namespaces and cgroups are architecture-independent; seccomp
> profiles are per-architecture) · **Maturity:** production (namespaces, cgroup v2, rootless
> containers); stable in K8s 1.36 (pod user namespaces) `[VERIFY]` ·
> **Verified:** 2026-12-10 against namespaces(7), user_namespaces(7), cgroups(7), clone(2),
> pivot_root(2), docs.kernel.org `admin-guide/cgroup-v2.rst`, kubernetes.io, docs.docker.com,
> docs.podman.io, linuxcontainers.org, the MITRE CVE records, and runs on the lab host.

## Contents

| § | File | Topic | SPEC |
|---|---|---|---|
| 19.0 | this page | Overview, architecture, reading map | §9, §18 |
| 19.1 | [19.1-namespaces.md](19.1-namespaces.md) | The eight namespaces, the user namespace capability model, the namespace API, the attack surface | §9 |
| 19.2 | [19.2-cgroups.md](19.2-cgroups.md) | cgroup v1 vs v2, controllers (cpu, memory, io, pids, devices via BPF), PSI, delegation, systemd integration | §9 |
| 19.3 | [19.3-defense-layers.md](19.3-defense-layers.md) | How namespaces, cgroups, capabilities, seccomp, LSMs and Landlock complement each other; device isolation; host kernel vs container security | §9, §18 |
| 19.4 | [19.4-rootless.md](19.4-rootless.md) | Rootless containers: subordinate IDs, `newuidmap`, idmapped mounts, rootless networking | §18 |
| 19.5 | [19.5-runtimes.md](19.5-runtimes.md) | The OCI stack: runc, crun, youki, containerd, CRI-O, shims, and the trust boundaries between them | §18 |
| 19.6 | [19.6-isolation-tools.md](19.6-isolation-tools.md) | `unshare`, `nsenter`, `systemd-run`, `setpriv`, chroot vs pivot_root, bubblewrap, firejail, nsjail | §9 |
| 19.7 | [19.7-docker-podman.md](19.7-docker-podman.md) | Docker Engine and Podman hardening | §18 |
| 19.8 | [19.8-kubernetes.md](19.8-kubernetes.md) | Kubernetes: Pod Security Standards, seccomp `RuntimeDefault`, AppArmor/SELinux, user namespaces, NetworkPolicy | §18 |
| 19.9 | [19.9-container-escapes.md](19.9-container-escapes.md) | Container escapes with real CVEs and the mitigations that would have stopped them | §18 |
| 19.10 | [19.10-lxc-incus.md](19.10-lxc-incus.md) | LXC, LXD and Incus system containers | §18 |
| 19.11 | [19.11-isolation-comparison.md](19.11-isolation-comparison.md) | Comparison of isolation technologies; security analysis; distribution notes; verification log; references | §9, §18 |

Code that belongs to this chapter:

| Path | What it shows | Status on the lab host |
|---|---|---|
| [`examples/c/ns-01-userns-unshare/`](../../examples/c/ns-01-userns-unshare/README.md) | `unshare(CLONE_NEWUSER\|CLONE_NEWNS\|CLONE_NEWPID)`, ID maps, PID 1, scoped capabilities | built and run unprivileged ✅ |
| [`examples/c/ns-02-clone3-pivot-root/`](../../examples/c/ns-02-clone3-pivot-root/README.md) | `clone3()` with five namespaces, tmpfs root, RO binds, `pivot_root`, detach old root | built and run unprivileged ✅ |
| [`configs/containers/`](../../configs/containers/README.md) | Docker `daemon.json`, Compose, Podman Quadlet, Kubernetes manifests, LXC/Incus | validated; Compose hardening run under Docker ✅ |

## Overview

A Linux "container" is not a kernel object. No `struct container` exists in the kernel. A
container is an **ordinary process tree** that a runtime has set up with a combination of
independent kernel mechanisms:

| Mechanism | Question it answers | Kernel location | Chapter |
|---|---|---|---|
| Namespaces | *What can the process see?* | `kernel/nsproxy.c`, `kernel/user_namespace.c`, `kernel/pid_namespace.c`, `fs/namespace.c`, `net/core/net_namespace.c`, `kernel/utsname.c`, `ipc/namespace.c`, `kernel/cgroup/namespace.c`, `kernel/time/namespace.c` | [19.1](19.1-namespaces.md) |
| cgroups | *How much may it use, and which devices may it open?* | `kernel/cgroup/`, `mm/memcontrol.c`, `block/blk-cgroup.c`, `kernel/bpf/cgroup.c` | [19.2](19.2-cgroups.md) |
| Capabilities | *Which privileged operations may it attempt?* | `kernel/capability.c`, `security/commoncap.c` | [08](../08-rbac-mac-capabilities/README.md) |
| seccomp | *Which system calls and arguments may it use?* | `kernel/seccomp.c` | [13](../13-seccomp/README.md) |
| LSM (AppArmor, SELinux, Landlock, ...) | *Which objects may it access, by policy?* | `security/` | [04](../04-lsm/README.md)–[07](../07-tomoyo/README.md) |
| `no_new_privs` | *Can execve() raise its privileges?* | `fs/exec.c`, `include/linux/sched.h` | [13](../13-seccomp/README.md) |
| Filesystem layering | *What is its root filesystem?* | `fs/overlayfs/`, `fs/namespace.c` (`pivot_root`) | [18](../18-filesystem-security/README.md) |

The central fact of container security, and the reason this chapter sits between seccomp and
virtualization in the reading order:

> **All containers on a host share one kernel.** Any kernel bug reachable from inside the container
> (through a system call, an ioctl, a filesystem, a network protocol or an eBPF program) is a
> potential escape. Namespaces do not reduce kernel attack surface. They *add* to it, because user
> namespaces expose formerly root-only code paths to unprivileged users. Seccomp, capability
> dropping and LSM confinement are what actually shrink the reachable surface. Hardware
> virtualization ([20](../20-virtualization/README.md)) is what changes the boundary.

### Architecture of a containerized process

```mermaid
flowchart TB
  subgraph US[User space]
    CLI[docker / podman / kubectl / incus] --> ENG[Engine or kubelet+CRI<br/>dockerd, containerd, CRI-O, podman, incusd]
    ENG --> SHIM[shim / conmon<br/>keeps stdio, reaps exit code]
    SHIM --> RT[OCI runtime<br/>runc / crun / youki]
    RT -->|clone3 + setns + unshare| P[Container PID 1]
  end
  subgraph K[Kernel - shared by every container]
    NS[Namespaces<br/>mnt pid net ipc uts user cgroup time]
    CG[cgroup v2<br/>cpu memory io pids + BPF devices]
    CAP[Capability sets<br/>+ bounding set]
    SEC[seccomp-BPF filter<br/>+ no_new_privs]
    LSM[LSM stack<br/>AppArmor or SELinux, Landlock, Yama, lockdown]
    SYS[Syscall entry, VFS, net stack, drivers]
  end
  P --> SYS
  SYS --> SEC --> CAP --> LSM
  NS -. scope .-> SYS
  CG -. limits .-> SYS
```

The OCI runtime is the component that turns a JSON `config.json` into this kernel state. It runs
with the engine's privileges (root for rootful Docker), and it briefly shares a process with the
untrusted container. This explains why most real container escapes are **runtime** bugs (runc
CVE-2019-5736, CVE-2024-21626, the 2025 mount-race trio) or **kernel** bugs, and almost never
"namespace" bugs as such. See [19.9](19.9-container-escapes.md).

### Order of operations in an OCI runtime (simplified runc `libcontainer` flow)

```mermaid
sequenceDiagram
  autonumber
  participant E as Engine (containerd/CRI-O/podman)
  participant R as runc (parent)
  participant I as runc init (child, nsexec)
  participant K as Kernel
  E->>R: runc create --bundle B (config.json)
  R->>K: create cgroup, write limits (memory.max, pids.max, devices BPF)
  R->>K: clone3(CLONE_NEWUSER? NEWNS NEWPID NEWNET NEWIPC NEWUTS NEWCGROUP)
  K-->>I: child in new namespaces
  R->>K: write /proc/<child>/uid_map, gid_map (rootless / userns)
  I->>K: mount rootfs (rbind), make rslave/rprivate, mount /proc /dev /sys
  I->>K: pivot_root(rootfs, rootfs), umount2(old, MNT_DETACH)
  I->>K: mask paths (/proc/kcore ...), read-only paths (/proc/sys ...)
  I->>K: set hostname, sysctls (namespaced only)
  I->>K: drop capabilities (bounding, permitted, effective, inheritable, ambient)
  I->>K: write LSM exec label (AppArmor profile / SELinux type)
  I->>K: prctl(PR_SET_NO_NEW_PRIVS) + seccomp(SECCOMP_SET_MODE_FILTER)
  I->>K: wait on exec FIFO until "runc start"
  E->>R: runc start
  I->>K: execve(process.args) - now confined
```

The seccomp filter is installed **last**, just before `execve`, so the runtime can still make the
system calls it needs. Everything the runtime does before that point happens **inside** the
container's namespaces with the runtime's privileges and file descriptors. That window is the
attack surface exploited by CVE-2019-5736 (`/proc/self/exe`) and CVE-2024-21626 (leaked fd).

## How to read this chapter

- Kernel and platform engineers: start with [19.1](19.1-namespaces.md) and [19.2](19.2-cgroups.md),
  then [19.3](19.3-defense-layers.md).
- Platform/DevSecOps teams running Docker or Kubernetes: read [19.3](19.3-defense-layers.md),
  then [19.7](19.7-docker-podman.md), [19.8](19.8-kubernetes.md) and [19.9](19.9-container-escapes.md),
  and apply [`configs/containers/`](../../configs/containers/README.md).
- Architects comparing containers with VMs: read [19.11](19.11-isolation-comparison.md) and then
  [20 — Virtualization](../20-virtualization/README.md) and the reference designs F (container host)
  and G (Kubernetes worker) in [23](../23-reference-architectures/README.md).

Related chapters: [08 — Capabilities](../08-rbac-mac-capabilities/README.md),
[13 — seccomp](../13-seccomp/README.md), [06 — AppArmor](../06-apparmor/README.md) (Docker workload
profiles), [05 — SELinux](../05-selinux/README.md) (`container_t`, MCS),
[16 — systemd sandboxing](../16-userspace-hardening/README.md), [18 — OverlayFS and mounts](../18-filesystem-security/README.md),
[10 — network namespaces and nftables](../10-network-security/README.md).

## Security analysis

The detailed analysis, including the "frequently overestimated" list, is in
[19.11](19.11-isolation-comparison.md#security-analysis). Chapter-wide summary:

| Layer | Protects against | Does **not** protect against | Section |
|---|---|---|---|
| Namespaces | Visibility of host processes, mounts, network stack, IPC, hostname; with user namespaces, mapping container root to an unprivileged host UID | Kernel bugs (they **add** reachable surface: user namespaces expose namespaced `CAP_SYS_ADMIN`/`CAP_NET_ADMIN` code paths to unprivileged users); non-namespaced interfaces (`/proc/meminfo`, `/sys`, kernel keyrings in part, time sources) | [19.1](19.1-namespaces.md) |
| cgroup v2 | Resource exhaustion (`pids.max`, `memory.max`, `cpu.max`, `io.max`); device access via cgroup BPF | Information leaks; exhaustion of non-cgroup resources (conntrack, inotify, kernel keyrings); escapes (cgroup v1 `release_agent`, CVE-2022-0492, was an escape **through** cgroups) | [19.2](19.2-cgroups.md) |
| Capabilities, `no_new_privs`, seccomp | Most privilege escalations; most of the kernel attack surface (seccomp blocks `mount`, `unshare`, `bpf`, `keyctl`, `perf_event_open`, module loading ...) | Bugs in allowed syscalls (Dirty Pipe used `splice`, which no default profile blocks) | [19.3](19.3-defense-layers.md) |
| LSMs (AppArmor, SELinux, Landlock) | File and `/proc`/`/sys` access by policy; cross-container access (SELinux MCS) | Bypasses through the runtime's own procfs writes (CVE-2019-16884, CVE-2023-27561, CVE-2025-52881); kernel bugs | [19.3](19.3-defense-layers.md#lsms-in-containers) |
| Rootless engines, user namespaces | Host-root impact of runtime escapes (CVE-2019-5736, CVE-2024-21626, CVE-2025-31133 classes) | Kernel exploits from a user namespace, which are often **easier** because more code is reachable | [19.4](19.4-rootless.md) |
| OCI runtime | Correct setup order (seccomp last, masked paths, pivot_root) | Its own setup-time bugs: four high-impact runc escapes from 2019 to 2025 | [19.5](19.5-runtimes.md), [19.9](19.9-container-escapes.md) |
| Engine and orchestrator policy (Docker, Podman, PSA `restricted`) | Trivial escapes: `--privileged`, host namespaces, `hostPath`, added capabilities | Kernel bugs; a compromised engine socket or kubelet credentials (equivalent to host root) | [19.7](19.7-docker-podman.md), [19.8](19.8-kubernetes.md) |

Key conclusions:

1. **A container is a shared-kernel sandbox.** The boundary is only as strong as the kernel code
   it can reach, so patch cadence and kernel hardening ([03](../03-kernel-hardening/README.md)) are
   container controls. For mutually hostile tenants, add a VM boundary or a sandboxed runtime
   (gVisor, Kata) ([19.11](19.11-isolation-comparison.md), [20](../20-virtualization/README.md)).
2. **User namespaces cut both ways.** They remove host root from the picture for runtime escapes,
   but they expose namespaced-capability kernel code to unprivileged users. That is why Ubuntu
   24.04 restricts them through AppArmor and why seccomp profiles should keep blocking nested
   `unshare(CLONE_NEWUSER)` inside containers.
3. **Setup-time code is the weak point.** Escapes cluster in the window before seccomp is
   installed, where the runtime acts with host privileges inside the container's namespaces.
   Keep runc/crun current (runc ≥ 1.2.8 / 1.3.3 for the 2025 issues; the lab host's 1.1.12 is
   vulnerable to them).
4. **Misconfiguration beats exploitation.** Exposed engine sockets, `--privileged`, `hostPath` and
   broad RBAC defeat every kernel control above. Enforce them with policy (PSA, admission
   controllers, `configs/containers/kubernetes/check-restricted.py`), not with documentation.

## Distribution notes

Per-component tables: engines [19.7](19.7-docker-podman.md#installation-per-distribution),
cgroups [19.2](19.2-cgroups.md#per-distribution-status), user namespaces
[19.1](19.1-namespaces.md#restricting-namespace-creation), rootless setup
[19.4](19.4-rootless.md#setup-per-distribution), isolation tools
[19.6](19.6-isolation-tools.md#installation-per-distribution), LXC/Incus
[19.10](19.10-lxc-incus.md#installation-per-distribution), and the overview in
[19.11](19.11-isolation-comparison.md#distribution-notes).

| Distribution | Engine packaging and defaults | cgroup v2 by default | Unprivileged user namespaces | Default LSM for containers |
|---|---|---|---|---|
| Debian 12/13 | `docker.io` (Debian) or `docker-ce` (Docker repo); `podman` (4.3 in 12, 5.x in 13) | yes, since Debian 11 | allowed; Debian patch adds `kernel.unprivileged_userns_clone` (default `1`) | AppArmor (`docker-default`, `containers-default`) |
| Ubuntu 22.04 LTS | `docker.io` or `docker-ce` (lab host: Docker 25.0.3, Compose v2.24.6, runc 1.1.12 from `containerd.io`); `podman` 3.4 `[VERIFY]` | yes, since 21.10 (lab host: `cgroup2fs`) | allowed; lab host: `unprivileged_userns_clone=1`, `apparmor_restrict_unprivileged_userns=0` | AppArmor |
| Ubuntu 24.04 LTS | `docker.io`, `podman` 4.9; LXD via snap, Incus in universe | yes | creation allowed, but `kernel.apparmor_restrict_unprivileged_userns=1`: unconfined unprivileged processes get no capabilities inside a new user namespace unless an AppArmor profile grants `userns,` (introduced in 23.10, enabled by default in 24.04) | AppArmor |
| RHEL 9/10, Rocky, AlmaLinux, Oracle Linux | Podman, Buildah, Skopeo, crun; no Docker in the base repositories (Docker's own repo exists) | yes (RHEL 8 defaulted to v1) | allowed; `user.max_user_namespaces` sized from `threads-max` | SELinux enforcing, `container-selinux` (`container_t`, MCS) |
| Fedora 41+ | Podman 5 (pasta networking), `moby-engine` | yes, since Fedora 31 | allowed | SELinux |
| SLES 15 SP6 / 16, openSUSE | `docker` and `podman` packaged (SLES: Containers Module) | Tumbleweed and SLES 16 yes; older SLES 15 SPs hybrid `[VERIFY]` | allowed | AppArmor on SLES 15; SELinux default for SLES 16 and new Tumbleweed installs `[VERIFY]` |
| Arch Linux | `docker`, `podman` | yes | allowed in `linux`; disabled in `linux-hardened` | none enabled by default |
| Gentoo | `app-containers/docker`, `app-containers/podman`; ebuilds check kernel options | OpenRC `rc_cgroup_mode` or systemd | depends on `CONFIG_USER_NS` | your choice |
| Alpine | `docker`, `podman` (community); OpenRC | set `rc_cgroup_mode="unified"` `[VERIFY: default per release]` | allowed in `linux-lts` `[VERIFY]` | none by default |
| NixOS | `virtualisation.docker`, `virtualisation.podman`, `virtualisation.oci-containers` | yes | allowed; `security.unprivilegedUsernsClone` `[VERIFY]` | AppArmor optional |

Notes:

- systemd 258 removed cgroup v1 support (deprecated in 256), so cgroup v1 hosts cannot run current
  systemd. Kernels gate the legacy v1 memory and cpuset controllers behind `CONFIG_MEMCG_V1` and
  `CONFIG_CPUSETS_V1` (6.11/6.12 `[VERIFY]`).
- Ubuntu 24.04's userns restriction has known bypasses (Qualys, 2025, through binaries whose
  profiles allow `userns,`, such as `busybox`, or through `aa-exec`). Treat it as attack-surface
  reduction, not a boundary. The companion sysctl
  `kernel.apparmor_restrict_unprivileged_unconfined` closes the `aa-exec` path.

## Verification log

**Date:** 2026-12-14. Lab host: Ubuntu 22.04.5, kernel 6.8.0-149, systemd 249, Docker 25.0.3,
Compose v2.24.6, runc 1.1.12, gcc 11.4.0. Earlier checks (2026-12-10) are in
[19.11](19.11-isolation-comparison.md#verification-log).

| Claim | Source / method | Result |
|---|---|---|
| All 23 CVE ids in [19.9](19.9-container-escapes.md) (plus CVE-2019-19921, cited there) exist and match the text | MITRE CVE Services API (`cveawg.mitre.org/api/cve/<id>`), fetched 2026-12-14 | confirmed: CVE-2016-5195, 2019-5736, 2019-14271, 2019-16884, 2019-19921, 2020-15257, 2021-22555, 2021-30465, 2022-0185, 2022-0492, 2022-0847, 2022-25636, 2023-0386, 2023-27561, 2023-3776, 2024-1086, 2024-21626, 2024-23651, 2024-23652, 2024-23653, 2025-31133, 2025-52565, 2025-52881 |
| runc 2025 CVEs published 2025-11-06, fixed in 1.2.8 / 1.3.3 / 1.4.0-rc.3 | CVE records (`datePublished`, affected ranges) | confirmed. The CVE-2025-31133 record's structured range says `<= 1.4.0-rc.3` while its description says rc.1–rc.2; the text follows the description |
| LXC was also affected by the CVE-2019-5736 technique | lxc commit 6400238 "rexec callers as memfd", lxc-devel 2019-02 | confirmed; no separate CVE. 19.9 updated, `[VERIFY]` removed |
| Ubuntu 24.04 enables `kernel.apparmor_restrict_unprivileged_userns` by default (introduced 23.10) | Launchpad bug 2046477, Ubuntu spec SE045, Qualys advisory | confirmed |
| Lab host userns and cgroup state | `sysctl`, `stat -fc %T /sys/fs/cgroup` | `unprivileged_userns_clone=1`, `apparmor_restrict_unprivileged_userns=0`, `max_user_namespaces=157345`, `cgroup2fs` |
| ns-01 / ns-02 demos rebuilt and run unprivileged; `configs/containers` validated | commands and output recorded in the workstream F validation fragment `val-17-19.md` (to be merged into `status/validation-F.md`) | see that log |

Open `[VERIFY]`/`[UNVERIFIED]` items, found with
`grep -oE '\[VERIFY|\[UNVERIFIED' docs/19-containers/*.md`: **100 in section files** (99
`[VERIFY]`, 1 `[UNVERIFIED]`), plus the header item on this page and 7 in the Distribution notes above, **108 in total**.

| File | Open | Topics |
|---|---|---|
| [19.1](19.1-namespaces.md) | 13 | audit container ID not merged; `NS_GET_PID_FROM_PIDNS` version; `listns(2)` 6.18/6.19; bpffs delegation 6.9; idmapped mounts on overlayfs 5.19; systemd `PrivatePIDs=` 257; whiteout `mknod` 5.11; runc ≥ 1.2 for idmapped mounts; CISA KEV date for CVE-2024-1086; Debian `unprivileged_userns_clone` default; Alpine, NixOS, ChromeOS userns defaults |
| [19.2](19.2-cgroups.md) | 16 | `CONFIG_MEMCG_V1`/`CONFIG_CPUSETS_V1` releases; `memory.kmem.limit_in_bytes` removal; systemd versions (delegation, `MemoryZSwapMax=`); nftables cgroupv2 match; conntrack limits; PSI trigger granularity and kubelet PSI; SLES, Alpine, Void, Android cgroup defaults |
| [19.3](19.3-defense-layers.md) | 8 | default capability lists; `ping_group_range` in Docker 20.10; SELinux mount features 1.32+; Landlock ABI 7 audit in 6.15; moby seccomp `landlock_*`; runtime-spec Landlock; CDI GA in containerd 2.0 / CRI-O; Docker CDI experimental in 25 |
| [19.4](19.4-rootless.md) | 4 | Podman on Amazon Linux 2023; `docker-rootless-extras` on SUSE and Alpine |
| [19.5](19.5-runtimes.md) | 5 | CDI governance; youki maturity; containerd 2.0 CDI default; CRI-O default capabilities and sysctls |
| [19.6](19.6-isolation-tools.md) | 15 | bubblewrap/firejail/nsjail packaging per distribution; `systemd-run` user-mode sandboxing; `setpriv` options in util-linux 2.40; `bwrap --disable-userns` version; `bwrap-userns-restrict`; firejail Landlock; nsjail option names; systemd-nspawn security statement |
| [19.7](19.7-docker-podman.md) | 5 | Podman default capability count; Podman on Amazon Linux 2023; Docker nftables backend (28); firewalld zone (20.10); Docker Content Trust deprecation |
| [19.8](19.8-kubernetes.md) | 9 | AppArmor field GA 1.30 defaults; `supplementalGroupsPolicy`; seccomp annotation removal 1.27; `SELinuxMount` beta 1.33 and `seLinuxChangePolicy`; user namespace beta milestones; KEP-127 CVE list; NetworkPolicy tenancy; MutatingAdmissionPolicy versions |
| [19.9](19.9-container-escapes.md) | 5 | runc `/proc/self/exe` protection redesign version; vendor statements on AppArmor and CVE-2025-31133; CVE-2022-0492 mainline tag 5.17-rc3; CVE-2022-0185 first affected version; Dirty COW vDSO reference |
| [19.10](19.10-lxc-incus.md) | 11 | Incus packaging per distribution; LXC security statement wording; `idmap=container` rootfs option; `incus-user` daemon; LXC on RHEL (EPEL) |
| [19.11](19.11-isolation-comparison.md) | 9 | gVisor host syscall count and startup time; misconfiguration statistics `[UNVERIFIED]`; SLES 16 / Tumbleweed SELinux default; CVE-2022-0492 tag; CVE-2022-0185 first affected version; PSS restricted list; `CONFIG_MEMCG_V1` release; selection list |

## References

The full annotated list is in [19.11 References](19.11-isolation-comparison.md#references). Main sources:

Kernel and man pages:

- namespaces(7). https://man7.org/linux/man-pages/man7/namespaces.7.html
- user_namespaces(7). https://man7.org/linux/man-pages/man7/user_namespaces.7.html
- cgroups(7). https://man7.org/linux/man-pages/man7/cgroups.7.html
- *Control Group v2*. https://docs.kernel.org/admin-guide/cgroup-v2.html
- systemd.resource-control(5). https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html · *Control Group APIs and Delegation*: https://systemd.io/CGROUP_DELEGATION/

Projects:

- OCI Runtime Specification. https://github.com/opencontainers/runtime-spec
- runc security advisories. https://github.com/opencontainers/runc/security/advisories
- Docker Engine security. https://docs.docker.com/engine/security/ · rootless mode: https://docs.docker.com/engine/security/rootless/ · userns-remap: https://docs.docker.com/engine/security/userns-remap/
- podman-systemd.unit(5). https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html
- Kubernetes Pod Security Standards. https://kubernetes.io/docs/concepts/security/pod-security-standards/ · User namespaces: https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/
- Incus documentation. https://linuxcontainers.org/incus/docs/main/ · LXC security: https://linuxcontainers.org/lxc/security/

Distribution and advisories:

- Ubuntu, *Unprivileged user namespace restrictions via AppArmor in Ubuntu 23.10* (spec SE045). https://discourse.ubuntu.com/t/spec-unprivileged-user-namespace-restrictions-via-apparmor-in-ubuntu-23-10/37626
- Launchpad bug 2046477, *Enable unprivileged user namespace restrictions by default*. https://bugs.launchpad.net/bugs/2046477
- Qualys, *Three bypasses of Ubuntu's unprivileged user namespace restrictions*, 2025. https://www.qualys.com/2025/three-bypasses-of-Ubuntu-unprivileged-user-namespace-restrictions.txt
- oss-security, runc CVE-2025-31133/52565/52881, 2025-11-05. https://www.openwall.com/lists/oss-security/2025/11/05/3
- LXC commit 6400238, *CVE-2019-5736 (runC): rexec callers as memfd*. https://github.com/lxc/lxc/commit/6400238d08cdf1ca20d49bafb85f4e224348bf9d
- MITRE CVE records. https://www.cve.org/
- NIST SP 800-190, *Application Container Security Guide*. https://csrc.nist.gov/pubs/sp/800/190/final
