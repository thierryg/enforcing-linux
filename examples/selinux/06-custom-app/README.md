# 06-custom-app — Custom interactive application: full new domain (myapp_t)

> Chapter: [05 SELinux](../../../docs/05-selinux/README.md) · walkthrough in [05.10](../../../docs/05-selinux/05.10-practical-policies.md) · validated in a Debian 13 container (refpolicy 2.20250213, policycoreutils 3.8.1); not loaded into any kernel.

## Purpose and security property

A complete user-application domain for `/usr/bin/myapp`:

- `userdom_user_application_domain(myapp_t, myapp_exec_t)`;
- `~/.myapp` is created as `myapp_home_t` through a **named type transition**; other home content is read-only; temp files go to `myapp_tmp_t`;
- terminal I/O; **no network** (no `corenet_*` rules);
- `myapp_run(domain, role)` (in `myapp.if`) is applied to `unconfined_t`, `user_t` and `staff_t`. Without the `unconfined_t` transition the policy would never apply on Fedora/RHEL targeted, where logins run unconfined.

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
make            # wraps: make -f /usr/share/selinux/devel/Makefile myapp.pp
```

Expected output (Debian 13 lab; Fedora prints `targeted` instead of `default`):

```
Compiling default myapp module
Creating default myapp.pp policy package
```

## Install `[LAB ONLY]` `[ROOT REQUIRED: semodule writes the policy store and reloads the kernel policy]`

```bash
make install CONFIRM=yes        # semodule -X 400 -i myapp.pp
install -m 0755 /path/to/myapp /usr/bin/myapp && restorecon -v /usr/bin/myapp
semanage permissive -a myapp_t     # development phase: observe, do not block
myapp & ps -eZ | grep myapp_t      # unconfined_u:unconfined_r:myapp_t:s0-s0:c0.c1023
ausearch -m AVC -se myapp_t -ts recent
semanage permissive -d myapp_t     # enforce
```

## Cleanup

```bash
make uninstall CONFIRM=yes      # semodule -X 400 -r myapp
semanage permissive -d myapp_t 2>/dev/null || true
make clean
```

## Security analysis

- **Protects:** user data outside `~/.myapp` from modification by a compromised myapp (for example through a malicious input document); blocks exfiltration over the network; blocks execution of downloaded payloads (no `execute` on `myapp_tmp_t`/home types).
- **Does not protect:** documents myapp may read (it can read the home directory), or terminal injection into the parent shell.
- Lab check: `type_transition myapp_t user_home_dir_t:dir myapp_home_t .myapp;` and `type_transition unconfined_t myapp_exec_t:process myapp_t;`.
