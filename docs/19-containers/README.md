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
