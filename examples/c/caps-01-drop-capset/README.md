# caps-01 — Dropping capabilities with raw `capset(2)` and `prctl(2)`

Part of [Chapter 08 — RBAC, MAC, DAC and capabilities](../../../docs/08-rbac-mac-capabilities/README.md)
(see §08.5 and §08.6).

## Purpose

Show, without libcap, the complete "drop privileges for good" sequence a daemon performs after its
privileged initialization:

1. `PR_SET_KEEPCAPS` / `SECBIT_KEEP_CAPS` (keep the permitted set across a later `setuid()`);
2. `PR_SET_SECUREBITS` with `SECBIT_NOROOT | SECBIT_NOROOT_LOCKED | SECBIT_NO_CAP_AMBIENT_RAISE | SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED`;
3. `PR_CAPBSET_DROP` of every capability except `CAP_NET_BIND_SERVICE`;
4. `capset(2)` so that permitted = effective = `{CAP_NET_BIND_SERVICE}`, inheritable = ∅;
5. verification: `chroot(2)` fails, `capset(2)` cannot re-add a dropped capability, raising an ambient
   capability is refused, and `execve(2)` as uid 0 does not regain anything.

## Security property demonstrated

*Capability sets only shrink.* `security/commoncap.c: cap_capset()` refuses any new permitted set that is
not a subset of the old one, and any inheritable bit outside `permitted ∪ (old inheritable ∩ bounding)`.
`PR_CAPBSET_DROP` is one-way. The locked securebits make "root is not special at `execve`" permanent for
the process tree (`cap_bprm_creds_from_file()` → `handle_privileged_root()` returns early when
`SECURE_NOROOT` is set).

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
make            # gcc, -Wall -Wextra -Werror, FORTIFY=2 (GCC 11 has no level 3)
make CC=clang   # also builds cleanly with clang 14
make FORTIFY=3  # on GCC >= 12 / recent clang
```

## Run

Either let the program create its own user namespace (it does so when it lacks `CAP_SETPCAP`):

```sh
./drop_caps
```

or create the namespace from the shell with util-linux `unshare`:

```sh
unshare -Ur ./drop_caps     # -U new user namespace, -r map current uid/gid to 0
```

## Expected output (captured on the lab host, 6.8.0-149-generic)

```text
$ ./drop_caps
no CAP_SETPCAP: entering a new user namespace
[start] uid=0 euid=0
  Eff  0x000001ffffffffff (all 41)
  Prm  0x000001ffffffffff (all 41)
  Inh  0x0000000000000000 (none)
  Bnd  0x000001ffffffffff (all 41)
  Amb  0x0000000000000000 (none)
  securebits=0x00 no_new_privs=0
  chroot("/") before drop: OK
securebits set to 0xd3 (NOROOT|NOROOT_LOCKED|NO_CAP_AMBIENT_RAISE|..._LOCKED|KEEP_CAPS)
  clearing locked securebits: Operation not permitted (expected)
bounding set reduced to {net_bind_service}
[after drop] uid=0 euid=0
  Eff  0x0000000000000400 net_bind_service
  Prm  0x0000000000000400 net_bind_service
  Inh  0x0000000000000000 (none)
  Bnd  0x0000000000000400 net_bind_service
  Amb  0x0000000000000000 (none)
  securebits=0xd3 no_new_privs=0
  chroot("/") after drop: Operation not permitted
  capset(re-add sys_chroot): Operation not permitted (expected)
  PR_CAP_AMBIENT_RAISE: Operation not permitted (expected)
[after execve] uid=0 euid=0
  Eff  0x0000000000000000 (none)
  Prm  0x0000000000000000 (none)
  Inh  0x0000000000000000 (none)
  Bnd  0x0000000000000400 net_bind_service
  Amb  0x0000000000000000 (none)
  securebits=0xc3 no_new_privs=0
  chroot("/") after execve: Operation not permitted
```

Things to notice:

- `securebits=0xd3` before and `0xc3` after `execve`: `SECBIT_KEEP_CAPS` (0x10) is cleared by every
  `execve(2)` as documented in `prctl(2)`, while the locked bits stay.
- After `execve` the process is still uid 0 *in the namespace*, but because of `SECBIT_NOROOT` it receives
  `P'(permitted) = (P(inh) & F(inh)) | (F(prm) & P(bnd)) | P'(amb) = ∅`.
- The bounding set `{net_bind_service}` is inherited unchanged.

## Cleanup

`make clean`. The program changes nothing outside its own process and namespace.

## Security analysis

- **What it shows**: the correct ordering (securebits and bounding set while `CAP_SETPCAP` is still held,
  then `capset`), and the fact that dropping effective alone is not enough: anything left in *permitted*
  can be re-raised with `capset()`.
- **What it does not show**: a uid change. A real daemon would also `setresgid()`/`setgroups()`/`setresuid()`
  to an unprivileged account (with `SECBIT_KEEP_CAPS` if it wants to keep `CAP_NET_BIND_SERVICE`). In a
  single-uid user namespace there is no second uid to switch to (that needs `newuidmap` and
  `/etc/subuid`).
- **Namespace caveat**: inside the user namespace all 41 capabilities are present, yet they grant nothing on
  host-owned objects (e.g. `CAP_SYS_MODULE` still cannot load a module, `CAP_DAC_OVERRIDE` cannot read
  `/etc/shadow`). See §08.7 of the chapter.
- **Pitfall**: `PR_SET_KEEPCAPS` left set in a long-running process is harmless across `execve` (it is
  cleared) but matters for later `setuid()` calls inside the same image.
