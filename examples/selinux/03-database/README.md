# 03-database — PostgreSQL: relocated cluster and confined backup job

> Chapter: [05 SELinux](../../../docs/05-selinux/README.md) · walkthrough in [05.10](../../../docs/05-selinux/05.10-practical-policies.md) · validated in a Debian 13 container (refpolicy 2.20250213, policycoreutils 3.8.1); not loaded into any kernel.

## Purpose and security property

- Relocates the cluster to `/srv/pgsql/{data,wal,log}` with the distribution types (`postgresql_db_t`, `postgresql_log_t`), so `postgresql_t` is unchanged.
- Confines the nightly logical backup (`pg-nightly-dump`, run by `pg-nightly-dump.service` as user `postgres`) in `pgbackup_t`. It may connect to the server through the UNIX socket (`postgresql_stream_connect()`) and write `/srv/backup/pgsql` (`pgbackup_data_t`), but has no network access and **no access to the raw cluster files** (`neverallow` documents it).
- `pgsql-selinux-tuning.sh` (dry run) labels tcp/5433 as `postgresql_port_t` and turns off user-domain DB-connect booleans.

Portability: `` ifdef(`auth_read_passwd', ...) `` (Fedora-only interface). The unit uses `NoNewPrivileges=yes`, so the module grants `init_t` `process2 nnp_transition` to `pgbackup_t`.

## Prerequisites

- A kernel with SELinux active (`selinux` in `/sys/kernel/security/lsm`) to *install*. Building needs only the policy development files and works unprivileged.
- Packages:

| Family | Build dependencies |
|---|---|
| Debian/Ubuntu | `apt install selinux-policy-dev make` (+ `policycoreutils-python-utils` for semanage) |
| RHEL/Fedora/CentOS Stream/Rocky/Alma/Oracle/Amazon | `dnf install selinux-policy-devel make policycoreutils-python-utils` |
| SUSE/openSUSE (SLE 16/Leap 16/Tumbleweed) | `zypper install selinux-policy-devel make` `[VERIFY: package name]` |
| Gentoo | `emerge --ask sec-policy/selinux-base` (devel headers under `/usr/share/selinux/<type>/include`) `[VERIFY]` |
| Arch, Alpine, Void, NixOS | not packaged (see [05.11](../../../docs/05-selinux/05.11-distributions.md)) |

## Build (unprivileged)

```bash
make            # wraps: make -f /usr/share/selinux/devel/Makefile local_pgsql.pp
```

Expected output (Debian 13 lab; Fedora prints `targeted` instead of `default`):

```
Compiling default local_pgsql module
Creating default local_pgsql.pp policy package
```

## Install `[LAB ONLY]` `[ROOT REQUIRED: semodule writes the policy store and reloads the kernel policy]`

```bash
make install CONFIRM=yes        # semodule -X 400 -i local_pgsql.pp
install -m 0755 pg-nightly-dump /usr/local/sbin/pg-nightly-dump
install -m 0644 pg-nightly-dump.service /etc/systemd/system/
install -d -o postgres -g postgres -m 0700 /srv/backup/pgsql
./pgsql-selinux-tuning.sh           # then --apply (runs restorecon)
systemctl daemon-reload && systemctl start pg-nightly-dump.service

# Verify
ps -eZ | grep pgbackup_t            # while the job runs
sesearch -A -s pgbackup_t -t postgresql_db_t /sys/fs/selinux/policy   # (no output expected)
```

## Cleanup

```bash
make uninstall CONFIRM=yes      # semodule -X 400 -r local_pgsql
rm -f /etc/systemd/system/pg-nightly-dump.service /usr/local/sbin/pg-nightly-dump; systemctl daemon-reload
semanage port -d -t postgresql_port_t -p tcp 5433
make clean
```

## Security analysis

- **Protects:** a compromised backup script (or `pg_dump` exploit through a malicious dump format) cannot exfiltrate over the network, read data files directly, or write outside the backup directory.
- **Does not protect:** the content of logical dumps, which hold all data. Encrypt them or restrict who can read `pgbackup_data_t` (`pgbackup_read_dumps()` is the only exported read interface). Database-level privileges are still enforced by PostgreSQL roles; use `pg_read_all_data`, not superuser, for the dump role.
