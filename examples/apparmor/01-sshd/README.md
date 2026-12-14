# 01 — AppArmor profile for OpenSSH `sshd`

**Purpose:** confine the network-facing OpenSSH daemon and its privileged monitor. The unprivileged pre-authentication parser of OpenSSH 10 gets its own almost-empty child profile.

**Security property:** a memory-corruption bug in the listener or the pre-auth code can no longer read arbitrary files, write `/etc/shadow` or `/etc/sudoers`, load modules or exec arbitrary binaries. The only exit from confinement is the deliberate `Ux` transition into a user's login shell, which happens *after* authentication.

## Files

| File | Content |
|---|---|
| `usr.sbin.sshd` | profile `sshd` attached to `/usr/sbin/sshd`, child profiles `sshd_auth` and `sftp` |
| `Makefile` | `make check` runs `apparmor_parser -Q -K` |

## Prerequisites

- Kernel with `CONFIG_SECURITY_APPARMOR=y` and `apparmor` in the active LSM list (`cat /sys/kernel/security/lsm`).
- AppArmor userspace ≥ 3.0 (Ubuntu 22.04: 3.0.4; Debian 12: 3.0.8; Debian 13: 4.1.0).
- OpenSSH 8.9–10.x. The `sshd-session` binary exists since OpenSSH 9.8 and `sshd-auth` since 10.0 `[VERIFY: upstream release notes]`. The rules for binaries that are absent are harmless.

## Build / validate

```sh
make check
# PARSE OK: usr.sbin.sshd
```

## Install and test `[LAB ONLY]` `[ROOT REQUIRED: policy load]`

```sh
sudo cp usr.sbin.sshd /etc/apparmor.d/
sudo apparmor_parser -r /etc/apparmor.d/usr.sbin.sshd
sudo aa-complain sshd                    # first pass in complain mode
sudo systemctl restart ssh               # the profile attaches at exec
ps -eZ | grep sshd                       # expect: sshd (complain)
ssh -p 22 user@localhost true
sudo journalctl -k | grep 'apparmor="ALLOWED"' | grep 'profile="sshd'
sudo aa-logprof                          # fold the legitimate accesses into local/usr.sbin.sshd
sudo aa-enforce sshd
```

Expected output after enforcement: `ps -eZ` shows `sshd (enforce)` for the listener and `unconfined` for the user's shell. Logging in works. `cat /etc/shadow` from an `sftp` session is refused (`apparmor="DENIED" operation="open" profile="sshd//sftp"`).

**Keep a second root console open** when you enforce an sshd profile on a remote machine.

## Cleanup

```sh
sudo apparmor_parser -R /etc/apparmor.d/usr.sbin.sshd
sudo rm /etc/apparmor.d/usr.sbin.sshd
sudo systemctl restart ssh
```

## Security analysis

- **What it protects:** the pre-auth attack surface (for example CVE-2024-6387 "regreSSHion"-class bugs in the listener) is constrained to the file, capability and exec rules above. `sshd_auth` cannot open sockets, read private host keys or exec anything.
- **What it does not protect:** after authentication the user's shell is `Ux` (unconfined, environment scrubbed). This is a policy choice: confining interactive users belongs in a per-user profile or a `pam_apparmor` hat, not in the daemon profile. `dac_override` is still granted so that the monitor can read host keys. The `deny` rules on `/etc/shadow` and `/etc/sudoers` cap that capability. Pre-auth DoS is not addressed.
- **Variants:** for an SFTP-only host, replace the `Ux` shell rules with `/usr/lib/openssh/sftp-server Cx -> sftp,` and use `ForceCommand internal-sftp` plus `ChrootDirectory`.
