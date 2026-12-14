# ns-01 — Unprivileged user + mount + PID namespace with `unshare(2)`

Chapter: [19 — Namespaces, cgroups and containers](../../../docs/19-containers/README.md), section
[19.1 Namespaces](../../../docs/19-containers/19.1-namespaces.md).

## Purpose and security property

The program shows the three facts you must understand before you trust any "rootless" container:

1. An ordinary user can create a **user namespace** and become UID 0 in it. The full capability set
   (`CapEff: 000001ffffffffff` on kernel 6.8, 41 capabilities) appears in `/proc/self/status`.
2. Those capabilities are **effective only over resources owned by that user namespace**. The
   process still cannot `sethostname()`, because the UTS namespace it lives in is owned by the
   initial user namespace. It also cannot read `/etc/shadow`, because the DAC check runs against
   the *mapped* host UID (1000).
3. `CLONE_NEWPID` does not move the caller. Only the **next child** becomes PID 1 of the new PID
   namespace. A fresh `procfs` mounted by that child shows only the new namespace.

## Prerequisites

| Item | Requirement |
|---|---|
| Kernel | ≥ 3.8 for unprivileged user namespaces; ≥ 5.x recommended. Tested on 6.8.0-149-generic. |
| Kconfig | `CONFIG_USER_NS=y`, `CONFIG_PID_NS=y` |
| sysctls | `user.max_user_namespaces > 0`. Debian/Ubuntu kernels: `kernel.unprivileged_userns_clone=1` (Debian-specific patch `[OUT-OF-TREE]`). Ubuntu ≥ 23.10: `kernel.apparmor_restrict_unprivileged_userns=0` or an AppArmor profile granting `userns,` |
| Privilege | none |

| Family | Build dependencies |
|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install build-essential` |
| RHEL/Fedora/CentOS Stream/Rocky/Alma/Oracle/Amazon | `dnf install gcc make glibc-devel` |
| SUSE/openSUSE | `zypper install gcc make glibc-devel` |
| Arch/Manjaro | `pacman -S base-devel` |
| Gentoo | toolchain is part of `@system` |
| Alpine | `apk add build-base linux-headers` (musl: `setvbuf`/`unshare` available) |
| Void | `xbps-install base-devel` |
| NixOS | `nix-shell -p gcc gnumake` |

## Build and run

```console
$ make
$ ./ns_unshare
```

## Expected output (lab host, Ubuntu 22.04, kernel 6.8, uid 1000)

```text
[parent] uid=1000 gid=1000 pid=178439
[parent] Uid:	1000	1000	1000	1000
[parent] NSpid:	178439
[parent] CapEff:	0000000000000000
[parent] after unshare: uid=0 (mapped), still pid=178439 (CLONE_NEWPID applies to children only)
[child] getpid()=1 getppid()=0 (PID 1 of the new PID ns)
[child] Uid:	0	0	0	0
[child] NSpid:	178441	1
[child] CapEff:	000001ffffffffff
[child] processes visible in new /proc: 1
[child] sethostname() -> Operation not permitted (expected: UTS ns not owned by us)
[child] access(/etc/shadow, R_OK) -> Permission denied (expected)
[parent] child (host-visible pid 178441) exited with 0
```

`NSpid: 178441 1` shows the same task under both PID namespaces. `getppid()` returns 0 because the
parent is outside the child's PID namespace.

If `unshare` fails with `EPERM`, the cause is one of: `kernel.unprivileged_userns_clone=0`
(Debian/Ubuntu), an AppArmor userns restriction (Ubuntu 23.10 and later), `user.max_user_namespaces=0`
(a common hardening setting, and the RHEL 7 default), or a seccomp filter that blocks `unshare`
(Docker's default profile does unless the container has `CAP_SYS_ADMIN`).

## Cleanup

`make clean`. The namespaces disappear when the last process in them exits. Nothing is left on the host.

## Security analysis

- **What this enables:** unprivileged sandboxing (bubblewrap, rootless Podman, Chrome/Firefox
  sandboxes), with no setuid helper.
- **What it exposes:** a namespaced `CAP_SYS_ADMIN`, `CAP_NET_ADMIN` and so on. They reach kernel
  code that used to be root-only: `FS_USERNS_MOUNT` filesystems, netfilter in a new network
  namespace, and more. Many local privilege escalations needed exactly this: CVE-2022-0185
  (`legacy_parse_param` heap overflow), CVE-2021-22555 (netfilter `x_tables`), CVE-2024-1086
  (nf_tables UAF). That is why hardened distributions restrict unprivileged user namespaces. See
  [19.1](../../../docs/19-containers/19.1-namespaces.md#user-namespace-attack-surface).
- The program writes `deny` to `setgroups` before `gid_map`. This is mandatory since Linux 3.19
  (CVE-2014-8989): otherwise an unprivileged user could drop supplementary groups and get around
  "negative" group permissions such as `rwx---rwx`.
