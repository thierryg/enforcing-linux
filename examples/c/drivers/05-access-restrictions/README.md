# 05 — Driver with device access restrictions

**Purpose.** This example layers access control on a device node, from the device node itself down to driver-enforced policy at `open()` time.

```mermaid
flowchart TD
  A["devtmpfs: /dev/lks/restricted<br/>mode 0660 root:root<br/>(miscdevice.mode, .nodename)"] --> B["udev rule: GROUP=lksusers MODE=0660"]
  B --> C["VFS: DAC check (inode_permission) + LSM file_open hook"]
  C --> D["lks_open(): user namespace, group, write-enable, single-open"]
  D --> E["stream_open(): no shared f_pos"]
```

**Security properties.**

| Layer | Mechanism | Notes |
|---|---|---|
| Node name and mode | `.nodename = "lks/restricted"`, `.mode = 0660` | These apply when devtmpfs creates the node. udev can change them later |
| udev | [`99-lks-restricted.rules`](99-lks-restricted.rules) | `KERNEL==` matches the kernel device name (`lks_restricted`), not the `/dev` path |
| User namespace | `current_user_ns() != &init_user_ns` → `-EPERM` | Even if a container bind-mounts the node, its "root" cannot open it |
| Group membership | `in_group_p(make_kgid(&init_user_ns, allowed_gid))` → `-EACCES` | Checks the fsgid and supplementary groups. The GID is fixed at load time (parameter mode 0444) |
| Write access | `FMODE_WRITE` without `write_enable=1` → `-EROFS` | Write policy is decided once, at open |
| Exclusivity | `test_and_set_bit()` → `-EBUSY` | Policy checks run first, so a rejected opener cannot hold the slot |
| File position | `stream_open()` | No `f_pos` and no `f_pos_lock` contention. `lseek` gives `-ESPIPE` |

Module parameters (`/sys/module/lks_restricted/parameters/`, mode 0444, so they are read-only after load):

| Parameter | Default | Meaning |
|---|---|---|
| `allowed_gid` | `-1` | GID in the initial user namespace required to open. `-1` disables the check |
| `write_enable` | `N` | Allow `O_WRONLY`/`O_RDWR` |

**Prerequisites.** The APIs used are available in all current LTS kernels. The test needs a group, for example `sudo groupadd -r lksusers` `[LAB ONLY]`.

## Build

```sh
make W=1
```

## Install and test `[LAB ONLY]` `[ROOT REQUIRED: CAP_SYS_MODULE, plus creating a group and a udev rule]`

```sh
sudo groupadd -r lksusers
sudo cp 99-lks-restricted.rules /etc/udev/rules.d/
sudo udevadm control --reload
sudo insmod ./lks_restricted.ko allowed_gid=$(getent group lksusers | cut -d: -f3)
ls -l /dev/lks/restricted                  # crw-rw---- root lksusers
./test_restricted                          # as a non-member: Permission denied (DAC)
sudo usermod -aG lksusers "$USER"; newgrp lksusers
./test_restricted                          # member: read-only open works, RDWR -> EROFS, second open -> EBUSY
sudo unshare -U -r ./test_restricted       # new user namespace: EPERM, or EACCES from DAC first
```

## Expected output

This output is expected from the code. It was not captured (the module was not loaded on the lab host). Shown for a member of `lksusers`:

```
uid=1000 gid=<lksusers gid>
open O_RDONLY                -> ok
open O_RDWR                  -> Read-only file system
second concurrent open       -> Device or resource busy
read: opened by uid 1000 gid <gid>
lseek on stream              -> Illegal seek
```

Reloading with `write_enable=1` turns `open O_RDWR` into `ok`.

## Cleanup

```sh
sudo rmmod lks_restricted
sudo rm /etc/udev/rules.d/99-lks-restricted.rules && sudo udevadm control --reload
sudo groupdel lksusers
make clean
```

## Security analysis

- **Protects against:** unprivileged access (DAC plus the driver group check), access from user namespaces (containers), writes when the driver is deployed read-only, and concurrent users of a device that cannot be shared.
- **Does not protect against:** root in the initial namespace (who can unload the module or `chmod` the node), and descriptor passing. Once a member opens the device, the descriptor can be sent to anyone over `SCM_RIGHTS`, and the checks are not repeated. That is the intended UNIX semantics; [06](../06-capabilities/) explains why per-operation checks must then use the opener's credentials.
- **Pitfall:** `miscdevice.mode` is **not** checked by `VERIFY_OCTAL_PERMISSIONS()`, so a 0666 node compiles silently. `scripts/kernel/driver-audit.sh` flags it (DA008).
- **systemd-logind** "uaccess" ACLs (`TAG+="uaccess"`) grant the active seat user access through POSIX ACLs that are invisible in `ls -l` mode bits. Check with `getfacl /dev/...`.
- **Forward compatibility:** the first draft used `.llseek = no_llseek`. That symbol was removed in v6.12 (checked in `include/linux/fs.h`), so the code relies on `stream_open()` instead.

**Validation (6.8.0-149-generic):** `make W=1` gives 0 diagnostics. `checkpatch --strict` gives 0/0/0 on both files.
