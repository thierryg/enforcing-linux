# configs/fstab — Hardened Mount Configurations

Reference mount configurations for [chapter 18](../../docs/18-filesystem-security/README.md), §18.2 and §18.7.

> **[LAB ONLY]** These files change how the host mounts its filesystems. Install them only on a disposable VM first, replace the placeholder UUIDs, and keep console access. Installing them requires root ([ROOT REQUIRED: changing host mounts and systemd units]). Nothing in this directory was installed on the lab host. The files were only validated (see below).

| File | Purpose | Install path |
|---|---|---|
| [`fstab.hardened`](fstab.hardened) | Annotated reference `/etc/fstab`: `/boot`, ESP, `/home`, `/var`, `/var/log`, `/var/log/audit`, `/var/tmp` (bind), `/tmp` (tmpfs), `/dev/shm`, `/proc` with `hidepid`, encrypted swap | merge into `/etc/fstab` |
| [`tmp.mount`](tmp.mount) | `/tmp` on a tmpfs with `nosuid,nodev,noexec`, `size=2G`, `nr_inodes=1m` | `/etc/systemd/system/tmp.mount` (or a drop-in that overrides `Options=` of the distribution's unit) |
| [`var-tmp.mount`](var-tmp.mount) | `/var/tmp` as a bind mount of `/var/lib/vartmp` with `nosuid,nodev,noexec` | `/etc/systemd/system/var-tmp.mount` |
| [`proc-hidepid.conf`](proc-hidepid.conf) | Per-service private procfs (`ProtectProc=invisible`, `ProcSubset=pid`), the recommended alternative to a global `hidepid=` | `/etc/systemd/system/<unit>.service.d/` |

## Why there is no `dev-shm.mount`

`/dev/shm` is an *API file system* that systemd PID 1 mounts itself before it reads any unit. A unit named `dev-shm.mount` is rejected. On the lab host (systemd 249), `systemd-analyze verify` reported:

```text
dev-shm.mount: Cannot create mount unit for API file system /dev/shm. Refusing.
Unit dev-shm.mount has a bad unit file setting.
```

The supported method is an `/etc/fstab` line (included in `fstab.hardened`). `systemd-remount-fs.service` then remounts the existing mount with the listed options. The same applies to `/proc`, which is why its `hidepid=` options are also in `fstab.hardened`.

## Choosing fstab or units

- Do not configure the same mount point in both `/etc/fstab` and a `.mount` file. `systemd-fstab-generator` turns fstab lines into units in `/run/systemd/generator/`, and those units take precedence over units in `/etc/systemd/system`.
- `tmp.mount` already exists upstream in systemd, and Debian 13, Fedora and Arch enable it (tmpfs `/tmp`). Ubuntu 22.04/24.04 and RHEL 9 ship it disabled or masked `[VERIFY: per-release state]`. To change only the options, prefer a drop-in:

  ```ini
  # /etc/systemd/system/tmp.mount.d/50-hardening.conf
  [Mount]
  Options=mode=1777,strictatime,nosuid,nodev,noexec,size=2G,nr_inodes=1m,inode64
  ```

## Validation (run on the lab host, unprivileged, 2026-12-10)

| Check | Command | Result |
|---|---|---|
| Unit syntax | `systemd-analyze verify --man=no ./tmp.mount ./var-tmp.mount` (copies in a scratch directory; systemd 249) | exit 0 for both. Unrelated host warnings about `snapd.service` and `netplan-ovs-cleanup.service` were ignored |
| `dev-shm.mount` | same | **refused** (see above). The file was removed |
| Drop-in | `proc-hidepid.conf` applied to a scratch `x.service` with `SYSTEMD_UNIT_PATH`, then `systemd-analyze verify` | exit 0 |
| fstab syntax | `findmnt --verify --tab-file fstab.hardened` (util-linux 2.42) | `0 parse errors`. The 8 errors and 2 warnings are expected: the placeholder UUIDs, `/var/log/audit` and `/dev/mapper/cryptswap` do not exist on the lab host |
| Option semantics | `unshare -Urm` + `mount -t tmpfs -o nosuid,nodev,noexec` | exec → `Permission denied` (exit 126), `mknod` → `Operation not permitted` |

## Verifying after installation (on the target VM)

```bash
findmnt -no TARGET,OPTIONS /tmp /var/tmp /dev/shm /proc /home /boot /var/log
systemctl status tmp.mount var-tmp.mount systemd-remount-fs.service
# Expected: each target shows nodev,nosuid,noexec as configured; /proc shows hidepid=invisible,gid=<gid>
```

## Distribution notes

| Family | Notes |
|---|---|
| Debian 13 / Ubuntu | `tmp.mount` from systemd. On Ubuntu, `/tmp` is on disk by default; `systemctl enable tmp.mount` after copying the unit or the drop-in |
| RHEL 9/10, Rocky, Alma | `systemctl unmask tmp.mount` if masked, then enable. SELinux: tmpfs `/tmp` gets the `tmp_t` label via `genfscon`/`context=`. No relabel needed |
| Fedora | `/tmp` is tmpfs by default since Fedora 18. Only adjust options with a drop-in |
| SUSE | As Fedora for Tumbleweed `[VERIFY]`; SLES 15: on disk |
| Arch | `tmp.mount` is enabled by default via systemd |
| Alpine (OpenRC) | Units do not apply. Use `fstab.hardened` lines only |
| NixOS | Use `boot.tmp.useTmpfs = true; boot.tmp.tmpfsSize = "2G";` and `fileSystems."/var/tmp" = { device = "/var/lib/vartmp"; options = [ "bind" "nosuid" "nodev" "noexec" ]; };` |
