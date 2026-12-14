# 18 — Filesystem and Storage Security

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked) · **Distributions:** Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10 and rebuilds, Fedora 41+, SLES 15 SP6/16, openSUSE, Arch, Gentoo, Alpine, NixOS, embedded (Yocto/Buildroot) ·
> **Tools:** util-linux ≥ 2.39 (`mount`, `X-mount.idmap`), acl ≥ 2.3, attr ≥ 2.5, libcap ≥ 2.48, e2fsprogs ≥ 1.47, xfsprogs ≥ 6.x, btrfs-progs ≥ 6.x, cryptsetup ≥ 2.4 (lab host: 2.4.3), fsverity-utils ≥ 1.5, systemd ≥ 252 (`systemd-cryptenroll` ≥ 248), clevis ≥ 19 · **Architectures:** x86_64, ARM64 ·
> **Maturity:** stable (DAC, ACLs, xattrs, mount flags, dm-crypt/LUKS2, dm-verity, fs-verity, OverlayFS, tmpfs); evolving (idmapped mounts per-filesystem, IPE + fs-verity, TPM2 signed PCR policies) ·
> **Verified:** 2026-12-10 against docs.kernel.org (`filesystems/proc`, `filesystems/fsverity`, `filesystems/idmappings`, `admin-guide/device-mapper/verity`), man7.org (`mount_setattr(2)`, `proc(5)`, `tmpfs(5)`, `mount(8)`, `capabilities(7)`, `xattr(7)`), and on the lab host (Ubuntu 22.04.5, kernel 6.8.0-149-generic)

## Contents

| § | File | Topic |
|---|---|---|
| 18.0 | this page | Overview, layered model, chapter-wide security analysis |
| 18.1 | [18.1-permissions-acl-xattr-caps.md](18.1-permissions-acl-xattr-caps.md) | DAC, special bits, umask, POSIX ACLs, xattr namespaces, file capabilities, `fs.protected_*` sysctls |
| 18.2 | [18.2-mount-options.md](18.2-mount-options.md) | `nosuid`, `nodev`, `noexec`, `nosymfollow`, `ro`, propagation, new mount API, idmapped mounts, `/proc` `hidepid=`/`subset=pid`, `/tmp`, `/dev/shm`, `/var/tmp` |
| 18.3 | [18.3-integrity-verity.md](18.3-integrity-verity.md) | fs-verity, dm-verity, IMA/EVM (summary; full treatment in chapter 17), IPE |
| 18.4 | [18.4-encryption.md](18.4-encryption.md) | dm-crypt, LUKS2, fscrypt, TPM-bound unlocking (`systemd-cryptenroll`, clevis), ZFS native encryption |
| 18.5 | [18.5-overlay-tmpfs-immutable.md](18.5-overlay-tmpfs-immutable.md) | OverlayFS, tmpfs, `chattr +i/+a`, read-only root, image-based and A/B systems |
| 18.6 | [18.6-filesystem-specifics.md](18.6-filesystem-specifics.md) | ext4, XFS, Btrfs, OpenZFS, F2FS, SquashFS, EROFS: security-relevant differences |
| 18.7 | [18.7-hardened-mount-configuration.md](18.7-hardened-mount-configuration.md) | Walk-through of [`configs/fstab/`](../../configs/fstab/README.md), unprivileged demonstrations, audit commands |
| 18.8 | [18.8-kernel-config-fuse-removable-media.md](18.8-kernel-config-fuse-removable-media.md) | Filesystem-related `CONFIG_*`, blocking filesystem modules, FUSE, NFS/SMB, removable media |

Related chapters: [08 RBAC/MAC/capabilities](../08-rbac-mac-capabilities/README.md) (capability semantics), [16 User space](../16-userspace-hardening/README.md) (systemd `ProtectSystem=`, `ProtectProc=`, `PrivateTmp=`), [17 Secure Boot](../17-secure-boot/README.md) (IMA/EVM, measured boot, TPM), [19 Containers](../19-containers/README.md) (mount namespaces, rootless storage), [21 Audit](../21-audit/README.md) (mount-option and SUID audit scripts).

## Overview

Every access to persistent data crosses the VFS. Filesystem security on Linux is therefore not one mechanism but a stack of independent checks that are evaluated, in order, on each path walk and each `open(2)`, `execve(2)` or `mmap(2)`:

1. **Mount-level policy**: the per-mount flags (`MNT_NOSUID`, `MNT_NODEV`, `MNT_NOEXEC`, `MNT_NOSYMFOLLOW`, `MNT_READONLY`) and the mount's idmapping, held in `struct vfsmount` and checked in `fs/namei.c` and `fs/exec.c`.
2. **Discretionary checks**: the mode bits and POSIX ACLs (`fs/namei.c: generic_permission()` → `acl_permission_check()` → `check_acl()`), plus capability overrides (`CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_FOWNER`).
3. **The `fs.protected_*` link and file restrictions**: `may_follow_link()`, `may_linkat()` and `may_create_in_sticky()` in `fs/namei.c`.
4. **LSM hooks**: `security_inode_permission()`, `security_file_open()`, `security_bprm_check()`, `security_mmap_file()` and so on, where SELinux, AppArmor, Landlock, IPE and IMA (as an LSM since 6.9) decide.
5. **Integrity**: IMA appraisal (file hash/signature in `security.ima`), EVM (HMAC or signature over the security xattrs in `security.evm`), fs-verity (per-file Merkle tree, checked on each page read), dm-verity (block-device Merkle tree, checked on each block read).
6. **Confidentiality at rest**: dm-crypt/LUKS2 below the filesystem, fscrypt inside ext4/F2FS/UBIFS/CephFS, ZFS native encryption in OpenZFS. These protect data **only while it is not mounted/unlocked**. They do nothing against an attacker who already runs code on the live system.

```mermaid
flowchart TB
  subgraph US[User space]
    P[process: open/execve/mmap]
  end
  subgraph VFS[VFS: fs/namei.c, fs/open.c, fs/exec.c]
    M[mount flags: nosuid nodev noexec nosymfollow ro<br/>idmapped mount: mnt_idmap]
    D[DAC: mode bits + POSIX ACL<br/>generic_permission / check_acl]
    PR[fs.protected_symlinks / hardlinks / fifos / regular]
    L[LSM hooks: inode_permission, file_open,<br/>bprm_check, mmap_file]
  end
  subgraph INT[Integrity]
    IMA[IMA measure/appraise<br/>security.ima]
    EVM[EVM security.evm]
    FV[fs-verity per-file Merkle tree]
  end
  subgraph FS[Filesystem: ext4 / XFS / Btrfs / F2FS / EROFS ...]
    FSC[fscrypt per-directory keys]
  end
  subgraph BLK[Block layer / device-mapper]
    DV[dm-verity: read-only, hash tree]
    DC[dm-crypt / LUKS2: confidentiality]
    DI[dm-integrity: authenticated writes]
  end
  P --> M --> D --> PR --> L --> IMA --> EVM --> FS
  FV -.page read verification.-> FS
  FS --> FSC
  FS --> DV & DC
  DC -.optional AEAD.-> DI
```

### What this chapter delivers

- Mechanism cards (SPEC §2, 13 rows) for: DAC + ACLs, xattrs, file capabilities, `fs.protected_*`, `nosuid`/`nodev`/`noexec`/`nosymfollow`, idmapped mounts, `/proc` `hidepid=`, fs-verity, dm-verity, dm-crypt/LUKS2, fscrypt, TPM-bound unlocking, OverlayFS, tmpfs, immutable attributes, read-only root.
- Hardened mount configurations in [`configs/fstab/`](../../configs/fstab/README.md): an annotated `fstab`, the systemd units `tmp.mount` and `var-tmp.mount`, and a per-service `ProtectProc=` drop-in, each checked with `systemd-analyze verify`. A `dev-shm.mount` unit was tried and is refused by systemd (`/dev/shm` is an API file system), so `/dev/shm` and `/proc` are configured through `fstab`.
- Unprivileged demonstrations that were actually run on the lab host (recorded in [18.7](18.7-hardened-mount-configuration.md) and in `status/validation-F.md`): `noexec`/`nodev` refusal inside a user namespace, `nosymfollow` with `ELOOP`, a private `/proc` with `hidepid=invisible,subset=pid`, ACL and xattr round trips, dm-verity tamper detection on file images, and LUKS2 header creation on a file image.

## Security analysis (chapter-wide)

| Layer | Protects against | Does **not** protect against |
|---|---|---|
| Mode bits / ACL | Unauthorized access by other UIDs | root, `CAP_DAC_OVERRIDE` holders, kernel exploits, offline access to the disk |
| `nosuid` | Privilege gain through SUID/SGID/file capabilities on untrusted media | Privilege gained by other means. Does not stop execution itself |
| `nodev` | Device nodes on user-writable media giving raw access to disks or memory | Device nodes on other mounts. Does not replace device cgroups |
| `noexec` | Direct `execve(2)` and `PROT_EXEC` `mmap(2)` from that mount | Interpreters (`python3 /tmp/x.py`, `sh /tmp/x`), `memfd_create(2)` + `execveat(2)`, copying to an exec mount, JIT runtimes |
| `nosymfollow` | Symlink-based redirection (`ELOOP`) on that mount | Hard links, bind mounts, `..` races outside the mount |
| `fs.protected_*` | `/tmp` symlink, hard-link and FIFO races (CWE-59, CWE-367) in world-writable sticky directories | Races in non-sticky directories, or races that use `rename(2)` cleverly |
| fs-verity / dm-verity | Offline or online modification of read-only content (detected at read time) | Malicious content that was signed. A compromised kernel. Runtime memory attacks |
| IMA appraisal + EVM | Execution or reading of files whose hash/signature does not match the policy | Files outside the policy. Interpreted code passed via stdin. Compromise of the signing key |
| dm-crypt / LUKS2 / fscrypt | Offline disclosure (stolen disk, decommissioned media) | An attacker with code execution on the running system. Evil-maid attacks on an unmeasured boot chain. Cold-boot attacks on unlocked keys |
| TPM-bound unlock | Unattended unlock **only** on an unmodified, measured boot chain | Attacks on the running OS after unlock. TPM bus sniffing on discrete TPMs without parameter encryption. A weak PCR selection |
| Read-only root / overlay | Persistence of malware across reboots. Configuration drift | Runtime compromise between reboots. Writable `/etc` overlays that are not reset |

The core rule is that **mount options and DAC are policy for honest-but-buggy code; they are not a sandbox for a determined attacker who already has root**. A process with `CAP_SYS_ADMIN` in the initial user namespace can remount and undo every option in this chapter. Integrity mechanisms (dm-verity with a root hash in a signed UKI, IMA appraisal with signed policy, or IPE) are the only items here that keep holding after a root compromise, and only together with Secure Boot and lockdown ([chapter 17](../17-secure-boot/README.md)).

## Distribution notes

| Distribution | `/tmp` default | `/dev/shm` default | Root filesystem default | Disk encryption tooling | fs-verity/dm-verity usage |
|---|---|---|---|---|---|
| Debian 13 "trixie" | **tmpfs** (systemd `tmp.mount` enabled since trixie; up to 50 % RAM) `[VERIFY: trixie release notes §5]` | tmpfs `nosuid,nodev` | ext4 | cryptsetup, `cryptsetup-initramfs`; `systemd-cryptenroll` available | Not used by default |
| Debian 12 "bookworm" | on-disk directory | tmpfs `nosuid,nodev` | ext4 | cryptsetup | — |
| Ubuntu 22.04/24.04 LTS | on-disk directory (cleaned by `systemd-tmpfiles`) | tmpfs `nosuid,nodev` (lab host: no `noexec`) | ext4 (ZFS optional in 22.04 installer) | cryptsetup; Ubuntu 23.10+ experimental TPM-backed FDE through snapd `[VERIFY]` | snaps are SquashFS images mounted `ro,nodev` (lab host) |
| RHEL 9 / 10, Rocky, Alma | on-disk directory (`tmp.mount` is shipped but disabled) | tmpfs `nosuid,nodev` | XFS on LVM | cryptsetup, clevis (`clevis-luks`, `clevis-dracut`), NBDE with tang | fs-verity used by RPM signing plugin (`rpm-plugin-fsverity`) in Fedora/RHEL 10 `[VERIFY]` |
| Fedora 41+ | **tmpfs** (since Fedora 18) | tmpfs | Btrfs (Workstation, since 33) | cryptsetup, clevis, `systemd-cryptenroll` | Composefs (EROFS + fs-verity + OverlayFS) for Fedora Atomic/CoreOS bootc images `[VERIFY]` |
| SLES 16 / openSUSE Tumbleweed | Tumbleweed: tmpfs since 2024 `[VERIFY]` | tmpfs | Btrfs with snapper, read-only root in MicroOS/SLE Micro | cryptsetup, `sdbootutil`/`systemd-cryptenroll` for TPM2 FDE | — |
| Arch | tmpfs (`tmp.mount` from systemd) | tmpfs | user choice | cryptsetup, `systemd-cryptenroll`, `mkinitcpio` `sd-encrypt` hook | — |
| Gentoo | user choice | user choice | user choice | `sys-fs/cryptsetup`, `app-crypt/clevis` | kernel config choice |
| Alpine | on-disk (OpenRC) | tmpfs | ext4 | `cryptsetup`, `mkinitfs` `cryptsetup` feature | — |
| NixOS | `boot.tmp.useTmpfs` (opt-in) | tmpfs | user choice; `/nix/store` remounted read-only | `boot.initrd.luks.devices`, `systemd-cryptenroll` with systemd initrd | — |
| Android | — | — | dm-verity (Android Verified Boot 2.0) for system partitions; ext4/F2FS userdata with fscrypt (FBE) and metadata encryption | Keymaster/KeyMint-bound | fs-verity for APK/app data integrity |
| ChromeOS | — | — | dm-verity root, `noexec` on stateful partitions | eCryptfs historically, now ext4 fscrypt `[VERIFY]` | dm-verity rootfs |

## Verification log

| Claim | Source | Date | Result |
|---|---|---|---|
| `hidepid=` numeric values 0/1/2 since 3.3; `gid=` since 3.3 | `proc(5)` (lab host man page) | 2026-12-10 | confirmed |
| String values `off/noaccess/invisible/ptraceable` and `subset=pid`, per-instance procfs | docs.kernel.org `filesystems/proc.html`; Gladkov series "proc: modernize proc to support multiple private instances" (lore, v10, 2020) | 2026-12-10 | confirmed; landed in the 5.8 merge window per commit history `[VERIFY: exact release 5.8]` |
| `mount_setattr(2)` introduced in 5.12; idmapped-mount filesystem list (xfs/ext4/FAT 5.12, btrfs 5.15, ntfs3 5.15, f2fs 5.18, erofs 5.19, overlayfs 5.19, squashfs 6.2, tmpfs 6.3, cephfs 6.7, hugetlbfs 6.9) | man7.org `mount_setattr(2)` | 2026-12-10 | confirmed |
| fs-verity: ext4 and f2fs since 5.4, btrfs since 5.15; `CONFIG_FS_VERITY_BUILTIN_SIGNATURES`, `fs.verity.require_signatures`; IPE integration | docs.kernel.org `filesystems/fsverity.html` | 2026-12-10 | confirmed |
| `nosymfollow` → `ELOOP` on traversal, `readlink` still works | executed on lab host in a user namespace | 2026-12-10 | confirmed |
| `noexec` → `EACCES` (exit 126) and `mknod` refused in userns | executed on lab host | 2026-12-10 | confirmed |
| dm-verity tamper detection (`veritysetup verify` exit 2 after a 1-byte change) | executed on lab host, cryptsetup 2.4.3 | 2026-12-10 | confirmed |
| `cryptsetup luksFormat --type luks2` on a regular file works unprivileged (no dm mapping) | executed on lab host | 2026-12-10 | confirmed; opening needs `CAP_SYS_ADMIN` (not done) |
| `chattr +i` needs `CAP_LINUX_IMMUTABLE` | executed: `Operation not permitted` | 2026-12-10 | confirmed |

Open items: `[VERIFY]` markers above (Debian 13 and openSUSE `/tmp` defaults, Fedora composefs status, RHEL 10 fs-verity RPM plugin, ChromeOS encryption).

## References

See the local lists in each section file. Chapter-wide primary sources:

- docs.kernel.org, *The /proc Filesystem*: <https://docs.kernel.org/filesystems/proc.html>
- docs.kernel.org, *fs-verity: read-only file-based authenticity protection*: <https://docs.kernel.org/filesystems/fsverity.html>
- docs.kernel.org, *Idmappings*: <https://docs.kernel.org/filesystems/idmappings.html>
- docs.kernel.org, *dm-verity*: <https://docs.kernel.org/admin-guide/device-mapper/verity.html>
- docs.kernel.org, *Filesystem-level encryption (fscrypt)*: <https://docs.kernel.org/filesystems/fscrypt.html>
- man7.org, `mount_setattr(2)`: <https://man7.org/linux/man-pages/man2/mount_setattr.2.html>
- cryptsetup project: <https://gitlab.com/cryptsetup/cryptsetup>
