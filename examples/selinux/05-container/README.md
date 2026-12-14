# 05-container — Container: dedicated SELinux process type for a web server container

> Chapter: [05 SELinux](../../../docs/05-selinux/README.md) · walkthrough in [05.10](../../../docs/05-selinux/05.10-practical-policies.md) · validated in a Debian 13 container (refpolicy 2.20250213, policycoreutils 3.8.1); not loaded into any kernel.

## Purpose and security property

Two artifacts, because container policy differs by family:

| File | Target | Run with |
|---|---|---|
| `local_webctr.te` (+ `.fc`, `.if`) | Reference Policy `container` module: Debian 13, Gentoo, Arch | `podman run --security-opt label=type:webctr_t ...` |
| `webctr.cil` | Fedora/RHEL/CentOS Stream with `container-selinux` + udica templates | `podman run --security-opt label=type:webctr.process ...` |

Both confine an nginx container: bind `http_port_t` only, **read-only** access to host content, no other host files. `container_domain_template()` keeps MCS constraints, so each instance still gets a unique category pair.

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
make            # wraps: make -f /usr/share/selinux/devel/Makefile local_webctr.pp
```

Expected output (Debian 13 lab; Fedora prints `targeted` instead of `default`):

```
Compiling default local_webctr module
Creating default local_webctr.pp policy package
```

## Install `[LAB ONLY]` `[ROOT REQUIRED: semodule writes the policy store and reloads the kernel policy]`

```bash
make install CONFIRM=yes        # semodule -X 400 -i local_webctr.pp
semanage fcontext -a -t container_ro_file_t '/srv/www/shop(/.*)?'; restorecon -RFv /srv/www/shop
podman run -d --name web --security-opt label=type:webctr_t -p 8080:8080 \
  -v /srv/www/shop:/usr/share/nginx/html:ro docker.io/nginxinc/nginx-unprivileged

# Verify
ps -eZ | grep webctr_t              # system_u:system_r:webctr_t:s0:cX,cY

# Fedora/RHEL (udica CIL; not built by make):
semodule -i webctr.cil /usr/share/udica/templates/{base_container.cil,net_container.cil}
podman run -d --security-opt label=type:webctr.process -p 8080:8080 \
  -v /srv/www/shop:/usr/share/nginx/html:ro docker.io/nginxinc/nginx-unprivileged
```

## Cleanup

```bash
make uninstall CONFIRM=yes      # semodule -X 400 -r local_webctr
podman rm -f web
semanage fcontext -d '/srv/www/shop(/.*)?'
semodule -r webctr   # Fedora CIL variant
make clean
```

## Security analysis

- **Protects:** a compromised container process cannot write host content, bind non-HTTP ports, or read other containers' files (MCS).
- **Does not protect:** kernel exploits from inside the container (shared kernel; see [chapter 19](../../../docs/19-containers/README.md)), or anything `--privileged`/`label=disable` (`spc_t`) turns off.
- **Validation status:** `local_webctr` compiled and linked against Debian 13 refpolicy. `webctr.cil` **failed** against Debian with `Failed to resolve typeattributeset` because udica's `base_container.cil` needs `svirt_sandbox_domain`, which exists only in `container-selinux`. That is expected; it was not tested on Fedora/RHEL `[VERIFY]`.
