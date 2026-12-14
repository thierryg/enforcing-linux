# Hardened systemd units

Companion files for [16.3 systemd service sandboxing](../../docs/16-userspace-hardening/16.3-systemd-security.md).

| Path | Install as | Measured `systemd-analyze security` (systemd 257) | Functional test |
|---|---|---|---|
| `nginx/nginx.service` | `/etc/systemd/system/nginx.service` (replaces the vendor unit) | 1.5 OK (vendor: 9.6 UNSAFE) | HTTP 200, reload OK, extra listener on :8081 refused with EPERM |
| `unbound/unbound.service` | `/etc/systemd/system/unbound.service` | 1.6 OK (vendor: 9.6) | resolution OK, DNSSEC validation OK, `unbound-control status` OK |
| `postgresql/hardening.conf` | drop-in: `postgresql@.service.d/` (Debian/Ubuntu) or `postgresql.service.d/` (RHEL/SUSE/Arch) | 1.2 OK (vendor: 9.6) | `psql` query OK |
| `sshd/hardening.conf` | drop-in: `ssh.service.d/` (Debian/Ubuntu) or `sshd.service.d/` | 9.3 (vendor: 9.6), by design | key and certificate logins OK |
| `example-daemon/example-daemon.service` | `/etc/systemd/system/` | 1.1 OK | HTTP 200 on 127.0.0.1:8080 |
| `backup-job/backup-etc.service` + `.timer` | `/etc/systemd/system/` | 0.9 SAFE | archive created, includes files readable only through `CAP_DAC_READ_SEARCH` |

Each file's header explains the required application settings (for example `pid /run/nginx/nginx.pid;` for nginx, `username: ""`/`chroot: ""` for unbound) and the per-distribution user names.

## Prerequisites

systemd ≥ 247 for the full set (`ProtectProc=`, `ProcSubset=`); `SocketBindAllow=` ≥ 249; `RestrictFileSystems=` ≥ 250 plus a kernel with BPF LSM enabled in `lsm=`. Older systemd ignores unknown directives with a warning: run `systemd-analyze verify` on each target release.

## Validate

```console
$ systemd-analyze verify nginx/nginx.service                    # unprivileged; reports missing binaries/unknown keys
$ systemd-analyze security --offline=true nginx/nginx.service   # systemd >= 250, unprivileged
# systemctl daemon-reload && systemctl restart nginx            [ROOT REQUIRED] [LAB ONLY until tested]
# systemd-analyze security nginx.service
```

Expected on the Ubuntu 22.04 lab host (systemd 249): `verify` reports `Command /usr/sbin/nginx is not executable` (nginx is not installed) and `Unknown key name 'RestrictFileSystems'` for the example daemon. Both are expected.

## How the units were tested

In a disposable Debian 13 container running systemd 257 as PID 1 (`--cap-add SYS_ADMIN`, private cgroup namespace, cgroupfs remounted read-write, removed afterwards; no host configuration changed). Limits of that environment: cgroup-skb BPF (`IPAddressDeny=`) could not be attached (`EINVAL`), so IP filtering was not verified; `SocketBindDeny=` did work. See `status/validation-F.md`.

## Cleanup

`systemctl disable --now <unit>`, remove the file or drop-in directory, `systemctl daemon-reload`. `DynamicUser=` state is under `/var/lib/private/<name>`.
