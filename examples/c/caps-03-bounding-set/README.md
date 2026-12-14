# caps-03 — The capability bounding set

Part of [Chapter 08 — RBAC, MAC, DAC and capabilities](../../../docs/08-rbac-mac-capabilities/README.md)
(see §08.5).

## Purpose

1. Enumerate the bounding set with `PR_CAPBSET_READ` from 0 to `/proc/sys/kernel/cap_last_cap`, and probe
   one past the end (`EINVAL`), which is how libcap discovers the running kernel's capability count.
2. Show that an unprivileged process cannot drop from its bounding set (`CAP_SETPCAP` required).
3. In a user namespace: drop everything except `CAP_SETUID`, `CAP_SETGID`, `CAP_NET_BIND_SERVICE`, observe
   that permitted/effective are **unchanged** by the drop, that `capset()` refuses to put a non-bounded
   capability into inheritable, and that after `execve(2)` *root* only regains
   `P(inheritable) | P(bounding)`.

## Security property demonstrated

The bounding set is the ceiling for what `execve` can grant from file capabilities or from root
semantics; it is inherited across `fork` and `execve`, and can never grow
(`security/commoncap.c: cap_prctl_drop()`). It does not limit the inheritable path
(`P(inh) & F(inh)`), which is why hardened launchers clear inheritable too.

## Prerequisites

| Item | Requirement |
|---|---|
| Kernel | Linux >= 4.3 (ambient set, `PR_CAP_AMBIENT`); >= 3.8 for unprivileged user namespaces; >= 4.14 for v3 file capabilities. Tested on 6.8.0-149-generic x86_64. |
| Kernel config | `CONFIG_USER_NS=y` (file capabilities are always built in since 2.6.33). |
| Sysctls (read only) | Unprivileged user namespaces must be allowed: `kernel.unprivileged_userns_clone=1` on Debian/Ubuntu kernels, `user.max_user_namespaces>0` everywhere, and on Ubuntu 23.10+ `kernel.apparmor_restrict_unprivileged_userns=0` or an AppArmor profile granting `userns` `[VERIFY: Ubuntu 24.04 default policy for unconfined binaries]`. The demo does **not** change these. |
| Compiler | GCC >= 8 or Clang >= 10, kernel UAPI headers. No libcap. |
| Privilege | None. Capabilities are obtained in a private user namespace and are valid only for resources that namespace owns. |

Header packages:

| Family | Command |
|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install build-essential linux-libc-dev` |
| RHEL/Fedora/CentOS Stream/Rocky/Alma/Oracle/Amazon | `dnf install gcc make kernel-headers` |
| SUSE/openSUSE | `zypper install gcc make linux-glibc-devel` |
| Arch/Manjaro | `pacman -S base-devel linux-api-headers` |
| Gentoo | `emerge --ask sys-kernel/linux-headers` |
| Alpine | `apk add build-base linux-headers` |
| Void | `xbps-install base-devel kernel-libc-headers` |
| NixOS | `nix-shell -p gcc gnumake linuxHeaders` |


## Build and run

```sh
make
./bounding            # read-only enumeration, plus the expected EPERM on drop
./bounding --demo     # creates its own user namespace
unshare -Ur ./bounding --demo   # equivalent
```

The same restriction with standard tools (inside a user namespace, since dropping needs `CAP_SETPCAP`):

```sh
unshare -Ur setpriv --bounding-set=-all,+net_bind_service ./bounding
unshare -Ur capsh --drop=cap_sys_admin -- -c 'grep CapBnd /proc/self/status'
```

Note: util-linux 2.37 `setpriv --dump` prints capabilities 38–40 as `cap_38,cap_39,cap_40` because it
predates `CAP_PERFMON`, `CAP_BPF` and `CAP_CHECKPOINT_RESTORE` names; numeric bits are still correct.

## Expected output (captured on the lab host, 6.8.0-149-generic)

```text
$ ./bounding
[initial] cap_last_cap=40
  41 of 41 capabilities in the bounding set
  PR_CAPBSET_READ(41): Invalid argument (expected)
  unprivileged PR_CAPBSET_DROP(sys_admin): Operation not permitted (needs CAP_SETPCAP)
$ ./bounding --demo
[userns root, bounding set reduced] uid=0 euid=0
  Eff  0x000001ffffffffff (all 41)
  Prm  0x000001ffffffffff (all 41)
  Inh  0x0000000000000000 (none)
  Bnd  0x00000000000004c0 setgid,setuid,net_bind_service
  Amb  0x0000000000000000 (none)
  securebits=0x00 no_new_privs=0
  (permitted/effective are NOT reduced by PR_CAPBSET_DROP)
  capset(inh=sys_admin): Operation not permitted (expected)
[after execve as userns uid 0] uid=0 euid=0
  Eff  0x00000000000004c0 setgid,setuid,net_bind_service
  Prm  0x00000000000004c0 setgid,setuid,net_bind_service
  Inh  0x0000000000000000 (none)
  Bnd  0x00000000000004c0 setgid,setuid,net_bind_service
  Amb  0x0000000000000000 (none)
  securebits=0x00 no_new_privs=0
  root regained only P(inh)|P(bnd)
```

## Cleanup

`make clean`.

## Security analysis

- Use the bounding set as the outermost cap ceiling of a service tree (systemd `CapabilityBoundingSet=`,
  Docker/Podman `--cap-drop`, OCI `process.capabilities.bounding`). It defends against later gain via
  set-user-ID-root or file-capability binaries reachable from the confined tree.
- It does **not** remove capabilities already in permitted/effective: always pair it with `capset()` (or
  a uid change) and, ideally, `no_new_privs`.
- In a container, a capability missing from the bounding set cannot be regained even by uid 0 in the
  container, which is why `--cap-drop ALL --cap-add <one>` is the recommended pattern (§08.9).
