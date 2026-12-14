# 01-sshd — OpenSSH server: confined AuthorizedKeysCommand helper + SELinux tuning

> Chapter: [05 SELinux](../../../docs/05-selinux/README.md) · walkthrough in [05.10](../../../docs/05-selinux/05.10-practical-policies.md) · validated in a Debian 13 container (refpolicy 2.20250213, policycoreutils 3.8.1); not loaded into any kernel.

## Purpose and security property

Hardening of the distribution's `sshd_t` without rewriting it:

- `sshd-selinux-tuning.sh` labels an extra port (`SSH_PORT`, default 2222) as `ssh_port_t` and turns off SSH-related booleans that a hardened server does not need. It only touches booleans that exist on the host. It is a dry run by default and executes only with `--apply`.
- `local_sshd_akc` puts an `AuthorizedKeysCommand` helper (`ssh-akc`, a POSIX shell script) in its own domain `sshd_akc_t`. Without it the helper runs as `sshd_t`, one of the most privileged confined domains (it reads `shadow_t` and transitions to every login domain).

**Security property:** a compromised or buggy key helper can read only the key cache `/var/lib/ssh-akc` (`sshd_akc_cache_t`). `neverallow sshd_akc_t shadow_t:file *;` asserts it never reads password hashes.

Files: `local_sshd_akc.{te,fc,if}`, `ssh-akc` (install as `/usr/local/libexec/ssh-akc`, root:root 0755), `sshd_config.d-50-akc.conf`, `sshd-selinux-tuning.sh`.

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
make            # wraps: make -f /usr/share/selinux/devel/Makefile local_sshd_akc.pp
```

Expected output (Debian 13 lab; Fedora prints `targeted` instead of `default`):

```
Compiling default local_sshd_akc module
Creating default local_sshd_akc.pp policy package
```

## Install `[LAB ONLY]` `[ROOT REQUIRED: semodule writes the policy store and reloads the kernel policy]`

```bash
make install CONFIRM=yes        # semodule -X 400 -i local_sshd_akc.pp
install -m 0755 ssh-akc /usr/local/libexec/ssh-akc
install -d -m 0755 /var/lib/ssh-akc
install -m 0644 sshd_config.d-50-akc.conf /etc/ssh/sshd_config.d/50-akc.conf
restorecon -RFv /usr/local/libexec/ssh-akc /var/lib/ssh-akc
./sshd-selinux-tuning.sh            # review the dry run, then: ./sshd-selinux-tuning.sh --apply
sshd -t && systemctl reload sshd    # (ssh on Debian/Ubuntu)

# Verify
ls -Z /usr/local/libexec/ssh-akc    # ...:sshd_akc_exec_t:s0
sesearch -T -s sshd_t -t sshd_akc_exec_t /sys/fs/selinux/policy
# type_transition sshd_t sshd_akc_exec_t:process sshd_akc_t;
ps -eZ | grep sshd_akc_t            # during a login
```

## Cleanup

```bash
make uninstall CONFIRM=yes      # semodule -X 400 -r local_sshd_akc
rm -f /etc/ssh/sshd_config.d/50-akc.conf /usr/local/libexec/ssh-akc; systemctl reload sshd
semanage port -d -t ssh_port_t -p tcp 2222   # if added
make clean
```

## Security analysis

- **Protects:** secrets reachable from `sshd_t` (shadow, host keys) against a compromised helper; lateral transitions (`sshd_akc_t` has no transition rules).
- **Does not protect:** the integrity of the keys the helper returns. Whoever can write `/var/lib/ssh-akc` can log in as anyone, so give that write access (`sshd_akc_manage_cache()`) only to the sync job's domain. Also not protected: sshd itself, which stays `sshd_t`.
- The `neverallow` is enforced only if `expand-check=1` in `/etc/selinux/semanage.conf` (lab demonstration in [05.5 §10](../../../docs/05-selinux/05.5-modules-and-compilation.md#10-neverallow-and-expand-check)).
- `sshd_port_forwarding=off` (refpolicy) blocks forwarding at the MAC level; also set `AllowTcpForwarding no` in sshd_config.
