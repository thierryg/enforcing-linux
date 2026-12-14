# 04-dns — BIND (named): read-only primary zones, writable dynamic zones, isolated TSIG keys

> Chapter: [05 SELinux](../../../docs/05-selinux/README.md) · walkthrough in [05.10](../../../docs/05-selinux/05.10-practical-policies.md) · validated in a Debian 13 container (refpolicy 2.20250213, policycoreutils 3.8.1); not loaded into any kernel.

## Purpose and security property

- `/srv/named/zones` is labeled `named_zone_t` (read-only for `named_t`). `/srv/named/dynamic` is labeled `named_cache_t` (writable, for DDNS and DNSSEC inline signing).
- TSIG keys live in a dedicated type `named_tsig_key_t` (`/etc/bind/tsig` on Debian/Ubuntu, `/etc/named/tsig` on Fedora/RHEL), readable by `named_t` only.
- `named-selinux-tuning.sh` keeps `named_write_master_zones` and `named_tcp_bind_http_port` off and relabels.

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
make            # wraps: make -f /usr/share/selinux/devel/Makefile local_named.pp
```

Expected output (Debian 13 lab; Fedora prints `targeted` instead of `default`):

```
Compiling default local_named module
Creating default local_named.pp policy package
```

## Install `[LAB ONLY]` `[ROOT REQUIRED: semodule writes the policy store and reloads the kernel policy]`

```bash
make install CONFIRM=yes        # semodule -X 400 -i local_named.pp
install -d -m 0750 -o root -g bind /etc/bind/tsig      # group "named" on Fedora/RHEL
install -d /srv/named/{zones,dynamic}
./named-selinux-tuning.sh           # then --apply
# named.conf: zone files under /srv/named/zones, dynamic zones under /srv/named/dynamic,
# include "/etc/bind/tsig/ddns.key";

# Verify
ls -Z /etc/bind/tsig                # ...:named_tsig_key_t:s0
named-checkconf && rndc reload
```

## Cleanup

```bash
make uninstall CONFIRM=yes      # semodule -X 400 -r local_named
restorecon -RFv /etc/bind /srv/named   # after module removal labels fall back to defaults
make clean
```

## Security analysis

- **Protects:** a compromised `named` cannot rewrite authoritative primary zones (zone-poisoning persistence). TSIG secrets are not readable by other domains that may read `named_conf_t`.
- **Does not protect:** dynamic zones (writable by design; protect them with TSIG update policies), or answers served from memory.
- DNS over TLS (tcp/853) is already `dns_port_t` in current policies (verified in Debian 13).
