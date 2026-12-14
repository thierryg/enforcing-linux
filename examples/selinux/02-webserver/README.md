# 02-webserver — Web server (Apache httpd / nginx): per-site types and a single backend port

> Chapter: [05 SELinux](../../../docs/05-selinux/README.md) · walkthrough in [05.10](../../../docs/05-selinux/05.10-practical-policies.md) · validated in a Debian 13 container (refpolicy 2.20250213, policycoreutils 3.8.1); not loaded into any kernel.

## Purpose and security property

Serve `/srv/www/shop` with `httpd_t`. Both httpd and nginx run in `httpd_t` on Fedora and Debian policies. The web server may reverse-proxy to **one** backend port.

- `apache_content_template(shop)` creates `httpd_shop_content_t` (read-only), `httpd_shop_rw_content_t` (uploads), `httpd_shop_ra_content_t` (append-only), `httpd_shop_htaccess_t` and a site-specific CGI domain `httpd_shop_script_t`.
- `websrv_backend_port_t` + `allow httpd_t websrv_backend_port_t:tcp_socket name_connect;` replaces the `httpd_can_network_connect` boolean, which allows connecting to every `port_type`.
- `websrv-selinux-tuning.sh` (dry run by default) labels `BACKEND_PORT` (default 8085; note that 8081 is `transproxy_port_t` in Debian's policy), keeps the broad httpd booleans off, and relabels the site.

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
make            # wraps: make -f /usr/share/selinux/devel/Makefile local_websrv.pp
```

Expected output (Debian 13 lab; Fedora prints `targeted` instead of `default`):

```
Compiling default local_websrv module
Creating default local_websrv.pp policy package
```

## Install `[LAB ONLY]` `[ROOT REQUIRED: semodule writes the policy store and reloads the kernel policy]`

```bash
make install CONFIRM=yes        # semodule -X 400 -i local_websrv.pp
install -d /srv/www/shop/{uploads,audit,cgi-bin}
restorecon -RFv /srv/www/shop
./websrv-selinux-tuning.sh          # then --apply

# Verify
ls -dZ /srv/www/shop/uploads        # ...:httpd_shop_rw_content_t:s0
semanage port -l | grep websrv_backend_port_t   # tcp 8085
sesearch -A -s httpd_t -t websrv_backend_port_t /sys/fs/selinux/policy
# allow httpd_t websrv_backend_port_t:tcp_socket name_connect;
```

## Cleanup

```bash
make uninstall CONFIRM=yes      # semodule -X 400 -r local_websrv
semanage port -d -t websrv_backend_port_t -p tcp 8085   # before removing the module (type must exist)
make clean
```

## Security analysis

- **Protects:** an RCE in the web server cannot connect to arbitrary internal services, write read-only content, or touch other sites' upload directories.
- **Does not protect:** whatever the backend on 8085 exposes; content that `httpd_t` may legitimately read; the uploads directory (writable by design, so serve it with `noexec` and no script handler).
- Remove the port label **before** the module: `semanage` refuses to delete a mapping to a type that no longer exists only in some versions `[VERIFY]`, and leftover local entries break later rebuilds.
