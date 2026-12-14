# caps-02 — Ambient capabilities (`PR_CAP_AMBIENT`, Linux 4.3+)

Part of [Chapter 08 — RBAC, MAC, DAC and capabilities](../../../docs/08-rbac-mac-capabilities/README.md)
(see §08.5).

## Purpose

Show how a capability-aware launcher hands exactly one capability to an *unmodified, non-root* program
through `execve(2)`, which is what systemd's `AmbientCapabilities=` and `setpriv --ambient-caps` do.

The program:

1. enters a new user namespace **and** a new network namespace owned by it (so
   `CAP_NET_BIND_SERVICE` in our namespace really authorizes `bind()` to port 80 there);
2. sets `SECBIT_NOROOT | SECBIT_NOROOT_LOCKED` so that being uid 0 in the namespace confers nothing at
   `execve`, i.e. the child behaves like any unprivileged service;
3. runs four scenarios, each time `fork()` + `execve()` of itself in `--child` mode, which prints its
   capability sets and tries `bind(0.0.0.0:80)` and `chroot("/")`.

## Security property demonstrated

```
P'(ambient)   = (file is privileged) ? 0 : P(ambient)
P'(permitted) = (P(inheritable) & F(inheritable)) | (F(permitted) & P(bounding)) | P'(ambient)
P'(effective) = F(effective) ? P'(permitted) : P'(ambient)
```

- A capability can be raised into the ambient set only if it is in **both** permitted and inheritable
  (`cap_task_prctl()` returns `EPERM` otherwise) and `SECBIT_NO_CAP_AMBIENT_RAISE` is clear.
- Removing it from inheritable (or permitted) silently removes it from ambient
  (`cap_capset()` intersects the ambient set with `permitted ∩ inheritable`; the invariant is asserted by
  `cap_ambient_invariant_ok()` in `include/linux/cred.h`).
- Exactly the ambient capability, and nothing else, reaches the child's effective set.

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


## Build

```sh
make
```

## Run

```sh
./ambient
```

(The program always creates its own user+network namespace pair; running it under `unshare -Ur` also
works.) The equivalent with standard tools, inside a user namespace:

```sh
unshare -Urn setpriv --securebits +noroot --inh-caps +net_bind_service \
        --ambient-caps +net_bind_service -- grep Cap /proc/self/status
```

## Expected output (captured on the lab host, 6.8.0-149-generic)

```text
$ ./ambient
[parent (userns root, SECBIT_NOROOT)] uid=0 euid=0
  Eff  0x000001ffffffffff (all 41)
  Prm  0x000001ffffffffff (all 41)
  Inh  0x0000000000000000 (none)
  Bnd  0x000001ffffffffff (all 41)
  Amb  0x0000000000000000 (none)
  securebits=0x03 no_new_privs=0
[child 1: no ambient] uid=0 euid=0
  Eff  0x0000000000000000 (none)
  Prm  0x0000000000000000 (none)
  Inh  0x0000000000000000 (none)
  Bnd  0x000001ffffffffff (all 41)
  Amb  0x0000000000000000 (none)
  securebits=0x03 no_new_privs=0
  bind(0.0.0.0:80): Permission denied
  chroot("/"): Operation not permitted
raise net_bind_service without inheritable: Operation not permitted (expected)
raised net_bind_service into the ambient set (IS_SET=1)
[child 2: ambient={net_bind_service}] uid=0 euid=0
  Eff  0x0000000000000400 net_bind_service
  Prm  0x0000000000000400 net_bind_service
  Inh  0x0000000000000400 net_bind_service
  Bnd  0x000001ffffffffff (all 41)
  Amb  0x0000000000000400 net_bind_service
  securebits=0x03 no_new_privs=0
  bind(0.0.0.0:80): OK
  chroot("/"): Operation not permitted
after removing net_bind_service from inheritable: ambient IS_SET=0
[child 3: after CLEAR_ALL] uid=0 euid=0
  Eff  0x0000000000000000 (none)
  Prm  0x0000000000000000 (none)
  Inh  0x0000000000000400 net_bind_service
  Bnd  0x000001ffffffffff (all 41)
  Amb  0x0000000000000000 (none)
  securebits=0x03 no_new_privs=0
  bind(0.0.0.0:80): Permission denied
  chroot("/"): Operation not permitted
```

## Cleanup

`make clean`. Namespaces disappear with the process.

## Security analysis

- Ambient capabilities are the safe replacement for "start as root, `setuid`, hope `SECBIT_KEEP_CAPS` is
  handled": no file capability is needed, no set-user-ID bit, and the capability does **not** survive the
  execution of a privileged (set-user-ID or file-capability) binary, whose `P'(ambient)` is forced to 0.
- They are inherited by every descendant that is not privileged. A service holding `CAP_NET_BIND_SERVICE`
  ambiently passes it to every shell it spawns. Combine with `NoNewPrivileges=yes`, a seccomp filter
  forbidding `execve` where possible, and `SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED` in children.
- `CAP_NET_BIND_SERVICE` is low risk; ambient `CAP_SYS_ADMIN`, `CAP_DAC_OVERRIDE` or `CAP_SYS_PTRACE` is
  effectively root for every descendant. See the risk table in §08.6.
- Alternative for ports below 1024 that needs no capability at all: the per-netns sysctl
  `net.ipv4.ip_unprivileged_port_start` (4.11+), or socket activation.
