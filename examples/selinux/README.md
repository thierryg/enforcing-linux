# examples/selinux — SELinux policy examples (chapter 05)

> Chapter: [05 SELinux](../../docs/05-selinux/README.md) · design rationale: [05.10 Practical policies](../../docs/05-selinux/05.10-practical-policies.md)

| Dir | Service | Approach | Modules |
|---|---|---|---|
| [01-sshd](01-sshd/README.md) | OpenSSH server | extend `sshd_t`: confined AuthorizedKeysCommand helper, port + boolean tuning | `local_sshd_akc` |
| [02-webserver](02-webserver/README.md) | Apache httpd / nginx | per-site types (`apache_content_template`), one dedicated backend port type | `local_websrv` |
| [03-database](03-database/README.md) | PostgreSQL | relocated cluster with distribution types, confined backup job `pgbackup_t` | `local_pgsql` |
| [04-dns](04-dns/README.md) | BIND | read-only primary zones, writable dynamic zones, isolated TSIG keys | `local_named` |
| [05-container](05-container/README.md) | Podman/OCI container | dedicated container type (refpolicy) + udica-style CIL (Fedora/RHEL) | `local_webctr`, `webctr.cil` |
| [06-custom-app](06-custom-app/README.md) | interactive tool | full new user-application domain | `myapp` |
| [07-custom-daemon](07-custom-daemon/README.md) | in-house daemon | full new daemon domain + CIL equivalent | `acmed`, `acmed_cil.cil` |

Shared build logic: [`common/module.mk`](common/module.mk). `make` builds unprivileged with `/usr/share/selinux/devel/Makefile`. `make install CONFIRM=yes` runs `semodule -X 400 -i` and is `[LAB ONLY]` `[ROOT REQUIRED]`. Without `CONFIRM=yes` it refuses to run.

Principle: services the distribution already confines (`sshd_t`, `httpd_t`, `postgresql_t`, `named_t`) are **extended** with labels, ports, booleans and small helper domains. They are never rewritten. Full new domains are written only for software the distribution does not know (06, 07).

## Validation summary

The lab host (Ubuntu 22.04, kernel 6.8.0-149) has no SELinux user space and does not run SELinux. All checks ran in a disposable Debian 13 container: `checkpolicy`/`secilc`/`policycoreutils` 3.8.1, `setools` 4.5.1, `selinux-policy-dev`/`-default` 2:2.20250213 (refpolicy, policy.34, MCS). **Nothing was loaded into a kernel.** `semodule -n` links into the container's private store without reloading.

| Check | Result |
|---|---|
| `make` in all seven directories | 7 `.pp` built (after three fixes, documented in the modules) |
| `semodule -n -X 400 -i 0*/*.pp 07-custom-daemon/acmed_cil.cil` against the full distribution policy | **rc=0**, all 8 modules linked |
| `matchpathcon` on representative paths | expected types (e.g. `/srv/pgsql/data/base` → `postgresql_db_t`, `~/.myapp/state` → `myapp_home_t`) |
| `sesearch` transition/allow checks | as designed (listed in each README) |
| `neverallow` with `expand-check=1` | an audit2allow-style `allow sshd_akc_t shadow_t:file read` module is **rejected**; with the shipped `expand-check=0` it is **accepted** |
| `webctr.cil` + udica templates | **not validated**: needs `container-selinux` (`svirt_sandbox_domain` missing in Debian refpolicy) |
| `shellcheck` on all scripts | clean |
| Runtime behavior (AVCs, transitions) on an SELinux kernel; build against Fedora headers | **not tested**: needs an SELinux-enabled Fedora/RHEL lab VM |

The full command log is in `status/validation-B.md` (chapter 05 section).
