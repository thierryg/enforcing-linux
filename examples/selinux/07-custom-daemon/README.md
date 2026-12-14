# 07-custom-daemon — Custom system daemon: complete domain (acmed_t) in refpolicy style and in CIL

> Chapter: [05 SELinux](../../../docs/05-selinux/README.md) · walkthrough in [05.10](../../../docs/05-selinux/05.10-practical-policies.md) · validated in a Debian 13 container (refpolicy 2.20250213, policycoreutils 3.8.1); not loaded into any kernel.

## Purpose and security property

A template for in-house services. `acmed` reads `/etc/acmed`, keeps state in `/var/lib/acmed`, appends to `/var/log/acmed`, uses `/run/acmed`, listens on tcp/9443 (`acmed_port_t`), and makes outbound HTTPS only when the tunable `acmed_can_network_connect` is on. It holds no capabilities. `acmed.if` exports `acmed_domtrans`, `acmed_read_config`, `acmed_stream_connect` and `acmed_admin`.

`acmed_cil.cil` writes the core of the same domain directly in CIL, under the name `acmec_*` to avoid clashes. `acmed.service` shows the matching systemd hardening.

Portability: `ifdef()` selects `files_runtime_*` (refpolicy) or `files_pid_*` (Fedora).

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
make            # wraps: make -f /usr/share/selinux/devel/Makefile acmed.pp
```

Expected output (Debian 13 lab; Fedora prints `targeted` instead of `default`):

```
Compiling default acmed module
Creating default acmed.pp policy package
```

## Install `[LAB ONLY]` `[ROOT REQUIRED: semodule writes the policy store and reloads the kernel policy]`

```bash
make install CONFIRM=yes        # semodule -X 400 -i acmed.pp
install -m 0644 acmed.service /usr/lib/systemd/system/acmed.service
semanage port -a -t acmed_port_t -p tcp 9443
restorecon -RFv /usr/sbin/acmed /etc/acmed /var/lib/acmed /var/log/acmed /usr/lib/systemd/system/acmed.service
systemctl daemon-reload && systemctl start acmed
ps -eZ | grep acmed_t
setsebool -P acmed_can_network_connect on     # only if outbound HTTPS is needed

# CIL variant instead of acmed.pp:
semodule -X 400 -i acmed_cil.cil
```

## Cleanup

```bash
make uninstall CONFIRM=yes      # semodule -X 400 -r acmed
systemctl disable --now acmed; semanage port -d -t acmed_port_t -p tcp 9443
semodule -X 400 -r acmed_cil 2>/dev/null || true
make clean
```

## Security analysis

- **Protects:** the rest of the system from a compromised acmed: it cannot read other services' data, write its own config or executable, open arbitrary ports, or connect out without the tunable.
- **Does not protect:** its own state and logs (writable by design); local DoS.
- Lessons from the lab build: `sysnet_dns_name_resolve()` cannot live inside `tunable_policy` (it expands to `optional_policy`); CIL file types need `(roletype object_r ...)`; the explicit `nnp_transition` rule is redundant on refpolicy (already granted through `init_domain_type` and removed by `optimize-policy`).
