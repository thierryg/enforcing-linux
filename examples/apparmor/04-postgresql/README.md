# 04 — AppArmor profile for PostgreSQL

**Purpose:** confine the PostgreSQL postmaster and its backends (Debian/Ubuntu PGDG layout, PostgreSQL 14–17).

**Security property:** the only writable tree is the cluster's data directory, plus logs, the socket directory and POSIX shared memory. Superuser-level SQL features that reach the OS (`COPY ... TO PROGRAM`, `archive_command`, untrusted PL languages that spawn processes) can only exec what the `archive` child profile allows. Nothing in the data directory can be executed or mapped executable.

## Files

| File | Content |
|---|---|
| `usr.lib.postgresql.bin.postgres` | profile `postgresql` attached to `/usr/lib/postgresql/[0-9]*/bin/postgres`, child profile `archive` |

## Prerequisites

- Debian/Ubuntu `postgresql-NN` packages. On RHEL-family the binary is `/usr/bin/postgres` (or `/usr/pgsql-NN/bin/postgres` for PGDG), data is in `/var/lib/pgsql`, and SELinux confines it as `postgresql_t`. Adjust the paths if you use AppArmor there.
- AppArmor ≥ 3.0.

## Validate

```sh
make check   # PARSE OK: usr.lib.postgresql.bin.postgres
```

## Install and test `[LAB ONLY]` `[ROOT REQUIRED]`

```sh
sudo cp usr.lib.postgresql.bin.postgres /etc/apparmor.d/
sudo apparmor_parser -r /etc/apparmor.d/usr.lib.postgresql.bin.postgres
sudo systemctl restart postgresql
ps -eZ | grep postgres                           # postgresql (enforce)
sudo -u postgres psql -c "COPY (SELECT 1) TO PROGRAM 'id'"
# expected: ERROR ... "sh": Permission denied  -> apparmor="DENIED" ... profile="postgresql//archive" name="/usr/bin/id"
```

## Cleanup

`sudo apparmor_parser -R /etc/apparmor.d/usr.lib.postgresql.bin.postgres && sudo rm /etc/apparmor.d/usr.lib.postgresql.bin.postgres && sudo systemctl restart postgresql`

## Security analysis

- **Protects:** the host from a database superuser or SQL-injection-to-superuser chain. OS command execution is restricted to the archive tooling, and a compromised backend cannot read `/etc/shadow`, SSH keys or other services' data.
- **Does not protect:** the data in the cluster itself (every backend can read and write every relation), or replication credentials stored in the data directory. SysV IPC is not mediated by AppArmor `[VERIFY: mqueue rules in 4.x cover POSIX and SysV message queues, not SysV shm]`. Use database roles, `pg_hba.conf` and TLS for those.
- **Extensions:** an extension that loads a `.so` from outside `/usr/lib/postgresql/NN/lib` needs an explicit `mr` rule. This is intentional, because it prevents `LOAD '/tmp/evil.so'`.
