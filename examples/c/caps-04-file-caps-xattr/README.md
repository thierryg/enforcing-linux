# caps-04 — Decoding `security.capability` (file capabilities v1/v2/v3)

Part of [Chapter 08 — RBAC, MAC, DAC and capabilities](../../../docs/08-rbac-mac-capabilities/README.md)
(see §08.5.6 and §08.7).

## Purpose

- `./filecaps FILE...` is **read-only**: it calls `getxattr(2)` for `security.capability` and decodes the
  revision, the effective flag, the 64-bit permitted and inheritable masks and, for revision 3, the
  `rootid` (the host uid that is uid 0 of the user namespace that owns the capability).
- `./filecaps --set-userns FILE` is an **opt-in write test on a file you own**: it enters a user
  namespace and writes a *v2* blob; the kernel (`security/commoncap.c: cap_convert_nscap()`) stores it as
  *v3* with `rootid` = your host uid.
- `./demo.sh` runs the whole story: write in a namespace, read on the host, and show that the
  capability is conferred only when executed in a user namespace whose uid 0 maps to `rootid`.

## On-disk format (`include/uapi/linux/capability.h`)

| Revision | Since | Size | Layout (little endian `__le32`) |
|---|---|---|---|
| `VFS_CAP_REVISION_1` `0x01000000` | 2.6.24 | 12 B | `magic_etc, permitted, inheritable` (caps 0–31) |
| `VFS_CAP_REVISION_2` `0x02000000` | 2.6.25 | 20 B | `magic_etc, {permitted, inheritable}[2]` |
| `VFS_CAP_REVISION_3` `0x03000000` | 4.14 | 24 B | v2 + `rootid` (`struct vfs_ns_cap_data`) |

`magic_etc = revision | VFS_CAP_FLAGS_EFFECTIVE (0x000001)`. The kernel parses it in
`security/commoncap.c: get_vfs_caps_from_disk()`; a v3 attribute whose `rootid` does not map into the
caller's namespace chain is treated as absent (`-ENODATA`).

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


The filesystem must support `security.*` xattrs (ext4, XFS, Btrfs; tmpfs needs `CONFIG_TMPFS_XATTR=y`).
Tested on ext4 (`/tmp` is on the ext4 root filesystem on the lab host).

## Build and run

```sh
make
make run                 # ./filecaps /usr/bin/ping /bin/ls
./filecaps /usr/bin/dumpcap
make demo                # ./demo.sh (needs util-linux unshare and setpriv)
```

Compare with the libcap tools (`getcap`, package table in §08.5.10) and attr tools:

```sh
getcap /usr/bin/ping
getfattr -n security.capability -e hex /usr/bin/ping
```

## Expected output (captured on the lab host, 6.8.0-149-generic, Ubuntu 22.04)

```text
$ ./filecaps /usr/bin/ping /usr/bin/dumpcap /bin/ls
/usr/bin/ping:
    revision     2 (20 bytes)
    effective    yes (capability-dumb binary)
    permitted    0x0000000000002000 net_raw
    inheritable  0x0000000000000000 (none)
/usr/bin/dumpcap:
    revision     2 (20 bytes)
    effective    yes (capability-dumb binary)
    permitted    0x0000000000003000 net_admin,net_raw
    inheritable  0x0000000000003000 net_admin,net_raw
/bin/ls:
    no file capabilities
$ ./demo.sh
host uid 1000 writes a v2 cap_net_raw+ep xattr from inside a new user namespace
inside the namespace the kernel presents:
/tmp/tmp.XXXXXXXXXX/grep_caps:
    revision     2 (20 bytes)
    effective    yes (capability-dumb binary)
    permitted    0x0000000000002000 net_raw
    inheritable  0x0000000000000000 (none)
--- host view of the same xattr:
/tmp/tmp.XXXXXXXXXX/grep_caps:
    revision     3 (24 bytes)
    effective    yes (capability-dumb binary)
    permitted    0x0000000000002000 net_raw
    inheritable  0x0000000000000000 (none)
    rootid       1000 (host uid that is root of the owning user namespace)
--- executed on the host (init user namespace):
  grep_caps : CapPrm:	0000000000000000 CapEff:	0000000000000000 
--- executed in a new userns (0 -> 1000) with SECBIT_NOROOT:
  grep_caps : CapPrm:	0000000000002000 CapEff:	0000000000002000 
  grep_plain: CapPrm:	0000000000000000 CapEff:	0000000000000000 
```

The raw xattr written by the namespace (as seen from the host) is
`0x0100000300200000000000000000000000000000e8030000`: `magic_etc=0x03000001` (v3, effective),
`permitted[0]=0x2000` (`CAP_NET_RAW`), `rootid=0x3e8` (1000).

Notice that **inside** the namespace the kernel presents the attribute as revision 2: `cap_inode_getsecurity()`
converts a v3 attribute back to v2 for readers in the namespace whose root matches `rootid`, so that
unmodified tools inside a container see a normal capability.

## Cleanup

`make clean`. `demo.sh` deletes its temporary directory on exit (`trap ... EXIT`).

## Security analysis

- File capabilities replace set-user-ID-root for single-privilege binaries (`ping` needs only
  `CAP_NET_RAW`; on modern distributions even that is replaced by `net.ipv4.ping_group_range`).
- `effective=yes` marks a *capability-dumb* binary: the kernel raises the whole permitted set into
  effective at `execve`, and `execve` fails with `EPERM` if the bounding set masked any of it.
- v3 attributes let an unprivileged container root create capability binaries that are inert on the host
  and in unrelated namespaces, as `demo.sh` proves. They are not a privilege escalation vector by
  themselves, but any process that can write `security.capability` with `CAP_SETFCAP` in the **initial**
  namespace can create host-effective capability binaries: treat `CAP_SETFCAP` as root-equivalent.
- Mount untrusted filesystems `nosuid`: `nosuid` also disables file capabilities
  (`security/commoncap.c: get_file_caps()` returns early when `!mnt_may_suid(file->f_path.mnt)`, just as
  `fs/exec.c: bprm_fill_uid()` ignores the set-user-ID bit).
- Audit: `getcap -r / 2>/dev/null` lists every capability-bearing file; any v3 entry with an unexpected
  `rootid` deserves attention.
