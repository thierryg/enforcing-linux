# PAM configuration

Companion files for [16.1 PAM](../../docs/16-userspace-hardening/16.1-pam.md). Always keep a root shell open while changing PAM, and test with `pamtester` on a dedicated service file first.

| Path | Install as | Notes |
|---|---|---|
| `common/faillock.conf` | `/etc/security/faillock.conf` | Linux-PAM ≥ 1.4.0 |
| `common/pwquality.conf` | `/etc/security/pwquality.conf.d/50-hardening.conf` (or append to `pwquality.conf`) | NIST 800-63B style: length + dictionary |
| `common/pwhistory.conf` | `/etc/security/pwhistory.conf` | Linux-PAM ≥ 1.5 `[VERIFY]`; otherwise pass options on the module line |
| `common/access.conf` | `/etc/security/access.conf` | needs `account required pam_access.so` in the service stack |
| `common/limits-90-hardening.conf` | `/etc/security/limits.d/90-hardening.conf` | PAM sessions only, not systemd services |
| `common/su-wheel.pam` | line for `/etc/pam.d/su` | restrict `su` to a group |
| `debian/pam-configs/{faillock,faillock_notify,pwhistory}` | `/usr/share/pam-configs/` then `pam-auth-update --enable faillock faillock_notify pwhistory` | Debian, Ubuntu, Mint, Kali |
| `rhel/authselect-hardening.sh` | run (dry-run default, `--apply` as root) | RHEL 8/9/10, Fedora, Rocky, Alma, Oracle |
| `suse/pam-config-hardening.md` | reference | SLES/openSUSE `pam-config` commands |
| `mfa/sshd-totp.pam` | lines for `/etc/pam.d/sshd` | with `AuthenticationMethods publickey,keyboard-interactive:pam` |
| `mfa/sudo-u2f.pam` | lines for `/etc/pam.d/sudo` | FIDO2/U2F via pam_u2f |

Arch/Gentoo/Alpine: no generator; add the module lines to `/etc/pam.d/system-auth`/`system-login` (Arch, Gentoo) or the service files (Alpine) by hand, in the same order as the generated Debian stack shown in 16.1. NixOS: use `security.pam.services.<name>` and `security.pam.loginLimits`.

## Validation performed (Debian 13 container, Linux-PAM 1.7)

- `pam-auth-update` produced the stacks shown in 16.1. A first version of the `faillock` profile put the account line in the Primary block, where `pam_unix [success=N]` jumped over it; it is now `Additional`.
- Lockout after 5 failures, refusal of the correct password while locked, `faillock --reset`, tally reset after a successful login: verified with pamtester.
- `pam_access` decisions for six user/origin pairs, `pam_limits` values, `pwscore` rejections, TOTP accept/reject/replay: verified.
- Not tested: authselect on a RHEL-family system, pam-config on SUSE, pam_u2f (no authenticator).
