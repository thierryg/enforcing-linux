# OpenSSH configuration

Companion files for [16.2 OpenSSH](../../docs/16-userspace-hardening/16.2-openssh.md).

| File | Install as | Purpose |
|---|---|---|
| `sshd_config` | `/etc/ssh/sshd_config` | Hardened server configuration for OpenSSH ≥ 8.9 with Match blocks (sftp-only, admins + TOTP, breakglass, backup) |
| `sshd_config.d/10-openssh-9.9plus.conf` | `/etc/ssh/sshd_config.d/` | ML-KEM hybrid KEX, `RequiredRSASize`, `ChannelTimeout`, `UnusedConnectionTimeout`, `PerSourcePenalties`. Only for OpenSSH ≥ 9.9 |
| `ssh_config` | `/etc/ssh/ssh_config.d/10-hardening.conf` or `~/.ssh/config` | Client: no agent forwarding, ProxyJump, host certificates |
| `ca/ssh-ca-setup.sh` | run anywhere | Minimal user/host CA: init, sign-user, sign-host, revoke (KRL), show. Works only in its own directory |
| `authorized_keys.example` | reference | `restrict`, `from=`, `expiry-time=`, `command=`, `permitopen=`, `verify-required`, `cert-authority` patterns |
| `auth_principals/alice` | `/etc/ssh/auth_principals/<user>` | Certificate principals per account |
| `sftp-chroot-setup.sh` | run as root with `--apply` | Creates an SFTP-only jailed account; dry-run by default |

## Deploy safely

```console
# install -m 0600 sshd_config /etc/ssh/sshd_config            [ROOT REQUIRED]
# touch /etc/ssh/revoked_keys; install -m 0644 user_ca.pub /etc/ssh/user_ca.pub
# sshd -t && sshd -T -C user=alice,host=x,addr=192.0.2.10 | less
# systemctl reload ssh      # sshd on RHEL/SUSE/Arch; keep the current session open, test from a second one
```

Create the groups referenced by `AllowGroups` (`ssh-users`, `sftp-only`, `admins`) and put users in them **before** reloading, or nobody can log in. Replace the example networks (192.0.2.0/24, 2001:db8:100::/48, 198.51.100.0/24: documentation ranges).

On RHEL-family systems the algorithm lines are overridden by crypto-policies (see the header of `sshd_config`).

## Validation performed

- `sshd -t -f` with throwaway host keys: OpenSSH 8.9p1 (main file) rc=0; with the 9.9+ drop-in it fails as expected (`Unsupported KEX algorithm "mlkem768x25519-sha256"`); OpenSSH 10.0p2 (Debian 13): main + drop-in rc=0.
- `sshd -T -C` for each Match block with real users and groups.
- Live logins on a test sshd (port 2222, container): certificate login, refusal after KRL revocation, SFTP chroot upload, shell refused for sftp-only, breakglass denied outside the management network.
- `shellcheck` clean for both scripts; the CA script was exercised end-to-end.
- Not tested: FIDO2 keys (no authenticator).
