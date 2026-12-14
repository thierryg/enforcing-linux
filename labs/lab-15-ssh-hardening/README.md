# Lab 15 — Harden OpenSSH: keys and certificates only, a user CA, SFTP chroot, FIDO2, modern crypto

> **Kernel baseline:** kernel-independent (user-space lab; tested on Debian 13 userland) · **Distributions:** Debian 13 (OpenSSH 10.0p2, recommended), Ubuntu 24.04 LTS (OpenSSH 9.6p1), Fedora (OpenSSH 10.x `[VERIFY]`), Rocky Linux 9 (OpenSSH 8.7p1) / 10 · **Tools:** OpenSSH server and client, ssh-keygen, ssh-audit 3.3, libfido2 (optional) · **Architectures:** x86_64, ARM64 · **Maturity:** stable · **Verified:** 2026-12-10 against sshd_config(5), ssh-keygen(1) and the OpenSSH release notes (openssh.com), Fedora/RHEL crypto-policies documentation, and a full run in a Debian 13 container (OpenSSH 10.0p2 Debian-7+deb13u4, ssh-audit 3.3.0-2)

**Lab card:** VM `debian13` (2 GiB RAM, 2 vCPUs); repeat on `ubuntu2404` and `rocky9` for the differences · 60 min · intermediate · SPEC §15.2, §24 (lab 15) · `[LAB ONLY]` `[ROOT REQUIRED: sshd configuration and accounts]`

## Contents

1. [Objectives](#1-objectives)
2. [Prerequisites](#2-prerequisites)
3. [Required packages](#3-required-packages)
4. [Architecture](#4-architecture)
5. [Source code](#5-source-code)
6. [Configuration](#6-configuration)
7. [Execution commands](#7-execution-commands)
8. [Expected output](#8-expected-output)
9. [Verification](#9-verification)
10. [Troubleshooting](#10-troubleshooting)
11. [Cleanup](#11-cleanup)
12. [Security analysis](#12-security-analysis)
13. [Further exercises](#13-further-exercises)

## 1. Objectives

- Restrict authentication to public keys and **certificates**: no passwords, no keyboard-interactive, no root login, few attempts, short grace time.
- Run a small **SSH user CA**: sign a key with `ssh-keygen -s`, limit validity and principals, and strip the default extensions with `-O clear`.
- Build an **SFTP-only chrooted** account with a `Match Group` block, `ChrootDirectory` and `ForceCommand internal-sftp`.
- Require **FIDO2** user presence and verification for `sk-` keys (`ed25519-sk`, `PubkeyAuthOptions touch-required verify-required`).
- Select modern algorithms, with **post-quantum hybrid key exchange** first (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`), and check the result with `sshd -t`, `sshd -T` and `ssh-audit`.
- Handle the distribution differences: drop-in ordering, Ubuntu's socket activation, and Fedora/RHEL **crypto-policies**.

## 2. Prerequisites

- VM: `labs/common/vm/create-vm.sh --distro debian13 --name lab15`, then `labs/common/vm/ssh-vm.sh lab15`. The VM's `lab` user logs in with a key, which this lab keeps working: `run.sh` adds the invoking `SUDO_USER` to the `lks-ssh` group.
- **Keep a second session open** while you change sshd, and test a **new** login before you close it. A VM console (`virsh console` or the QEMU monitor) is the fallback.
- `/etc/ssh/sshd_config` must contain `Include /etc/ssh/sshd_config.d/*.conf` near the top. Debian 12+, Ubuntu 22.04+, Fedora and RHEL/Rocky 9+ ship it.
- Background: [docs/16-userspace-hardening](../../docs/16-userspace-hardening/README.md) (OpenSSH section), [../../configs/ssh/](../../configs/ssh/).

## 3. Required packages

| Distribution | Command | OpenSSH |
|---|---|---|
| Debian 13 | `apt install openssh-server openssh-client ssh-audit libfido2-1` | 10.0p2 |
| Ubuntu 24.04 | `apt install openssh-server openssh-client ssh-audit libfido2-1` (`ssh-audit` is in universe) | 9.6p1 |
| Fedora | `dnf install openssh-server openssh-clients ssh-audit libfido2` | 10.x `[VERIFY]` |
| Rocky 9 | `dnf install openssh-server openssh-clients libfido2`; ssh-audit from EPEL (`dnf install epel-release && dnf install ssh-audit`) `[VERIFY: EPEL package]` | 8.7p1 |
| Rocky 10 | as Rocky 9 | 9.9p1 `[VERIFY]` |
| openSUSE Tumbleweed | `zypper install openssh-server openssh-clients ssh-audit libfido2-1` `[VERIFY: ssh-audit package]` | current |
| Arch | `pacman -S openssh ssh-audit libfido2` | current |
| Any | `pipx install ssh-audit` (upstream: https://github.com/jtesta/ssh-audit) | — |

Feature availability by OpenSSH version, from the release notes:

| Feature | Since | Debian 13 | Ubuntu 24.04 | Rocky 9 |
|---|---|---|---|---|
| `sk-ssh-ed25519@openssh.com` (FIDO2 keys) | 8.2 | yes | yes | yes |
| `PubkeyAuthOptions verify-required` | 8.4 | yes | yes | yes |
| `sntrup761x25519-sha512@openssh.com` | 8.5 (default 9.0) | yes | yes | yes |
| `RequiredRSASize` | 9.1 | yes | yes | **no** (line omitted by `run.sh`) |
| `PerSourcePenalties` | 9.8 | yes | no | no |
| `mlkem768x25519-sha256`, `sntrup761x25519-sha512` alias | 9.9 (ML-KEM default in 10.0) | yes | no | no |

## 4. Architecture

```mermaid
flowchart TB
  subgraph CAH[Root-only: /root/lks-lab15 0700]
    CA[user_ca ed25519<br/>private key 0600]
  end
  subgraph CLIENT[Clients]
    AK[alice_ed25519 + alice_ed25519-cert.pub<br/>principal lks-alice, 1 day, permit-pty only]
    BK[bob_ed25519<br/>authorized_keys: restrict]
    MK[mallory_ed25519<br/>neither certified nor authorized]
    FK[ed25519-sk key on a FIDO2 token<br/>member of lks-fido]
  end
  CA -->|ssh-keygen -s ... -O clear -O permit-pty| AK
  subgraph SSHD[sshd]
    MAIN[sshd_config<br/>Include sshd_config.d/*.conf FIRST]
    D10[10-lks-hardening.conf<br/>first value wins]
    D50[50-cloud-init.conf / 50-redhat.conf<br/>crypto-policies include]
    MAIN --> D10 --> D50
    TU[TrustedUserCAKeys lks_user_ca.pub<br/>AuthorizedPrincipalsFile auth_principals/%u]
    M1[Match Group lks-sftp<br/>ChrootDirectory /srv/sftp/%u<br/>ForceCommand internal-sftp]
    M2[Match Group lks-fido<br/>PubkeyAuthOptions touch-required verify-required]
  end
  AK -->|cert verified against CA,<br/>principal listed for user| TU
  BK --> M1
  FK --> M2
  MK -.->|Permission denied publickey| SSHD
```

**Ordering rule.** For most keywords, sshd uses the **first** value it reads. The distribution `sshd_config` includes `sshd_config.d/*.conf` at the top, and the drop-ins are read in lexical order. So `10-lks-hardening.conf` wins over Ubuntu cloud images' `50-cloud-init.conf` (which may set `PasswordAuthentication yes`) and over Fedora/RHEL's `50-redhat.conf`, which includes the crypto-policies back end. `Match` blocks must come last in a file, because everything after a `Match` line is conditional until the next `Match`.

## 5. Source code

| File | Role |
|---|---|
| [`src/10-lks-hardening.conf.in`](src/10-lks-hardening.conf.in) | The drop-in template: authentication, `AllowGroups lks-ssh lks-sftp`, CA trust, algorithms, forwarding off (`DisableForwarding yes`), logging (`LogLevel VERBOSE` records key fingerprints), and the two `Match Group` blocks. `@KEX@` and `@OPTIONAL@` are placeholders resolved by `run.sh`. |
| [`run.sh`](run.sh) | `prepare`: accounts and groups, CA, keys, certificate, chroot, rendering, `sshd -t`, install, reload. `test`: four login attempts and an SFTP session over 127.0.0.1. `audit`: `sshd -T` and `ssh-audit`. `render()` keeps only the KEX algorithms that `ssh -Q kex` lists, and drops `RequiredRSASize` if `sshd -T` does not know it. |
| [`verify.sh`](verify.sh) | 18 read-only checks on `sshd -T` output, the sftp `Match` evaluation (`sshd -T -C user=lks-bob,host=localhost,addr=127.0.0.1`), file modes and certificate extensions. |
| [`cleanup.sh`](cleanup.sh) | Removes everything `prepare` created. It deletes the CA only with `--delete-keys`. |

The CA steps, by hand:

```bash
sudo install -d -m 0700 /root/lks-lab15 && cd /root/lks-lab15
sudo ssh-keygen -t ed25519 -N '' -C 'LKS lab 15 user CA' -f user_ca          # the CA
sudo install -m 0644 user_ca.pub /etc/ssh/lks_user_ca.pub                     # TrustedUserCAKeys
echo lks-alice | sudo tee /etc/ssh/auth_principals/lks-alice                  # principals for %u
ssh-keygen -t ed25519 -f alice_ed25519                                        # done by the user
sudo ssh-keygen -s user_ca -I alice@lks-lab15 -n lks-alice -V -5m:+1d \
     -O clear -O permit-pty alice_ed25519.pub                                 # -> alice_ed25519-cert.pub
ssh-keygen -L -f alice_ed25519-cert.pub
```

Without `-O clear`, a user certificate carries `permit-X11-forwarding`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-pty` and `permit-user-rc` by default. `-V -5m:+1d` tolerates five minutes of clock skew and expires after one day. Short-lived certificates replace revocation for most purposes.

FIDO2 keys (needs a physical token passed through to the VM, or run the client on your workstation):

```bash
ssh-keygen -t ed25519-sk -O resident -O verify-required -O application=ssh:lks-lab15 -f ~/.ssh/id_lks_sk
sudo usermod -aG lks-fido lks-alice        # the Match Group lks-fido block now applies
# authorized_keys alternative, per key:  verify-required sk-ssh-ed25519@openssh.com AAAA...
ssh-keygen -K                              # recover resident keys from the token on a new machine
```

## 6. Configuration

Key decisions in `10-lks-hardening.conf.in` and their rationale:

| Directive | Value | Why |
|---|---|---|
| `PermitRootLogin` | `no` | Log in as a named user, then `sudo`: accountability through `loginuid`/audit. |
| `AuthenticationMethods` | `publickey` | Certificates count as publickey. For two factors, use `publickey,keyboard-interactive` with PAM (lab 15 does not). |
| `PasswordAuthentication`, `KbdInteractiveAuthentication` | `no` | No password guessing. `KbdInteractiveAuthentication` replaced `ChallengeResponseAuthentication` in 8.7. |
| `MaxAuthTries` / `LoginGraceTime` / `MaxStartups` | `3` / `30` / `10:30:60` | Limits pre-auth resource use. Since 9.8, `PerSourcePenalties` adds per-source back-off by default. |
| `AllowGroups` | `lks-ssh lks-sftp` | Explicit allowlist of who may log in at all. |
| `TrustedUserCAKeys` + `AuthorizedPrincipalsFile` | `/etc/ssh/lks_user_ca.pub`, `/etc/ssh/auth_principals/%u` | The CA is trusted only for the principals listed per account, so a certificate for `lks-alice` does not open `root`. |
| `KexAlgorithms` | `mlkem768x25519-sha256,sntrup761x25519-sha512,…,curve25519-sha256` | Hybrid post-quantum first ("store now, decrypt later"), X25519 as fallback. No NIST ECDH, no `diffie-hellman-group*-sha1`. |
| `Ciphers` / `MACs` | AEAD ciphers only; `*-etm` MACs | No CBC, no `hmac-sha1`. The MACs are unused with AEAD ciphers and kept for clients that negotiate otherwise. |
| `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `CASignatureAlgorithms` | ed25519, ed25519-sk, rsa-sha2-* | No `ssh-rsa` (SHA-1 signatures) and no DSA (removed from OpenSSH in 10.0). |
| `RequiredRSASize` | `3072` | Refuses user and host RSA keys shorter than 3072 bits (9.1+). |
| `DisableForwarding` + the individual `Allow*Forwarding no` | — | `DisableForwarding` (7.4+) covers X11, agent, TCP, streamlocal. The individual lines make `sshd -T` audits explicit. |
| `PermitUserEnvironment`, `PermitUserRC` | `no` | Users cannot inject `LD_PRELOAD` and similar through `~/.ssh/environment` or run `~/.ssh/rc`. |
| `LogLevel` | `VERBOSE` | Logs the fingerprint of the key or certificate used. Needed for incident response. |
| `Match Group lks-sftp` | `ChrootDirectory /srv/sftp/%u`, `ForceCommand internal-sftp -l INFO -u 0027`, `PermitTTY no` | The chroot path and every parent must be root-owned and not group/world-writable. `internal-sftp` needs no binaries or `/dev` inside the chroot. |

**Fedora and RHEL/Rocky: crypto-policies.** `/etc/ssh/sshd_config.d/50-redhat.conf` includes `/etc/crypto-policies/back-ends/opensshserver.config`, generated from the system-wide policy. Because `10-lks-hardening.conf` is read first, its `Ciphers`/`MACs`/`KexAlgorithms` **override** the policy for sshd. On a managed fleet, prefer changing the policy instead of overriding it:

```bash
update-crypto-policies --show                    # DEFAULT
sudo update-crypto-policies --set FUTURE         # or DEFAULT:NO-SHA1, or a custom subpolicy in /etc/crypto-policies/policies/modules/
```

Then delete the three algorithm lines from the drop-in. In **FIPS mode** (`fips-mode-setup --check`), ChaCha20-Poly1305 and Curve25519 are not FIPS-approved, and sshd rejects or ignores them `[VERIFY: behaviour on RHEL 9/10 FIPS]`. Keep the policy-generated lists there.

**Ubuntu 24.04: socket activation.** `ssh.socket` listens and starts `ssh.service` on demand. `run.sh` uses `systemctl try-reload-or-restart ssh.service`: if the service is not running, the next connection starts sshd with the new configuration anyway. `Port`/`ListenAddress` changes require editing `ssh.socket` (or `systemctl disable --now ssh.socket; systemctl enable --now ssh.service`). This lab changes neither.

## 7. Execution commands

```bash
cd labs/lab-15-ssh-hardening
sudo ./run.sh prepare        # then open a NEW ssh session to the VM to prove you are not locked out
sudo ./run.sh test
sudo ./run.sh audit
sudo ./verify.sh
sudo ./cleanup.sh            # add --delete-keys to remove the CA too
```

`sudo ./run.sh all` runs `prepare`, `test` and `audit`. Useful manual checks:

```bash
sudo sshd -t && echo OK                                    # syntax and semantic check of the whole config
sudo sshd -T | grep -E '^(kexalgorithms|ciphers|permitrootlogin) '
sudo sshd -T -C user=lks-bob,host=localhost,addr=127.0.0.1 | grep -E '^(chrootdirectory|forcecommand) '
ssh -Q kex                                                 # what this build supports
ssh -vv -i /root/lks-lab15/alice_ed25519 lks-alice@127.0.0.1 true 2>&1 | grep -E 'kex: algorithm|Server accepts key'
sudo journalctl -u ssh -n 20        # "Accepted publickey for lks-alice ... ED25519-CERT SHA256:... ID alice@lks-lab15 (serial 0) CA ED25519 ..."
```

## 8. Expected output

Recorded in a Debian 13 container (OpenSSH 10.0p2 Debian-7+deb13u4) with `run.sh --i-am-in-a-lab-vm all`. A `systemctl` shim sent `SIGHUP` to sshd, because the container has no systemd. Fingerprints and dates are trimmed.

```text
[lab] 5/6 render the drop-in and validate the WHOLE configuration with sshd -t
sshd -t: OK
[lab] expected: OK, REFUSED, REFUSED, REFUSED (sftp-only message), then sftp works
  alice + certificate                OK: uid=1000(lks-alice) gid=1000(lks-alice) groups=1000(lks-alice),997(lks-ssh)
  alice + uncertified key            REFUSED: lks-alice@127.0.0.1: Permission denied (publickey).
  root (PermitRootLogin no)          REFUSED: root@127.0.0.1: Permission denied (publickey).
  bob shell (sftp only)              REFUSED: This service allows sftp connections only.
sftp> pwd
Remote working directory: /
sftp> put /etc/hostname upload/h
sftp> ls -l upload
-rw-r-----    ? 1001     1001           13 Dec 14 17:09 upload/h
sftp> cd /etc
stat remote: No such file or directory
        Type: ssh-ed25519-cert-v01@openssh.com user certificate
        Key ID: "alice@lks-lab15"
        Principals:
                lks-alice
        Critical Options: (none)
        Extensions:
                permit-pty
[lab] effective server values (sshd -T), global and for the sftp account
maxauthtries 3
requiredrsasize 3072
permitrootlogin no
passwordauthentication no
kbdinteractiveauthentication no
disableforwarding yes
ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
authenticationmethods publickey
  -- Match Group lks-sftp (user lks-bob):
permittty no
forcecommand internal-sftp -l INFO -u 0027
chrootdirectory /srv/sftp/%u
[lab] ssh-audit (no colors), warnings and failures only
(gen) software: OpenSSH 10.0p2
(kex) mlkem768x25519-sha256               -- [info] available since OpenSSH 9.9
...
  no (fail) or (warn) findings
```

Notes:

- `upload/h` is `-rw-r-----` because of `internal-sftp -u 0027`. The `cd /etc` fails because `/etc` does not exist inside the chroot.
- ssh-audit reports only `[info]` lines. One of them is the Terrapin (CVE-2023-48795) reminder that `chacha20-poly1305` is safe only when both peers implement strict KEX (`kex-strict-s-v00@openssh.com` is offered). It also notes `compression: enabled (zlib@openssh.com)` (see exercise 5).
- **Ubuntu 24.04 (9.6p1):** `render()` produces `KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org`, and `requiredrsasize 3072` is present.
- **Rocky 9 (8.7p1):** the KEX list is the same as Ubuntu's, `RequiredRSASize` is omitted, and `sshd -T` has no `requiredrsasize` line. `[VERIFY: run on Rocky 9 and record; RHEL builds may not compile sntrup761 in]`.

## 9. Verification

```bash
sudo ./verify.sh
```

Recorded in the Debian 13 container: 18 `[PASS]` lines, `All checks passed.` The checks cover `sshd -t`; `permitrootlogin no`; password and keyboard-interactive authentication off; `authenticationmethods publickey`; `disableforwarding yes`; `x11forwarding no`; `permituserenvironment no`; `maxauthtries 3`; the CA key path; a post-quantum hybrid KEX first; no CBC ciphers; no SHA-1/MD5 MACs; the chroot and `forcecommand` for `lks-bob`; the chroot directory `root 755`; the CA private key `0600`; and the certificate carrying `permit-pty` only.

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `sshd -t`: `unsupported PubkeyAuthOptions option touch-required,verify-required` | The options are **space**-separated: `PubkeyAuthOptions touch-required verify-required`. This was a real error found while testing this lab. |
| `Not allowed at this time` / `Connection closed by 127.0.0.1` right after failed logins or an ssh-audit scan | `PerSourcePenalties` (9.8+, on by default): the source address is penalised for `authfail`, `noauth` and similar events. Wait, or reload sshd (the penalty table is in memory). `run.sh audit` reloads before running ssh-audit for this reason. For a lab-only scanner host, see `PerSourcePenaltyExemptList`. |
| `fatal: bad ownership or modes for chroot directory "/srv/sftp/lks-bob"` | Every component of the chroot path must be owned by root and not writable by group or others. Give the user a writable **subdirectory** (`upload/`). |
| Certificate refused, log says `Certificate invalid: name is not a listed principal` | The `-n` principal is not listed in `/etc/ssh/auth_principals/<user>`. |
| `Certificate invalid: expired` / `not yet valid` | Clock skew or expired `-V`. Check `ssh-keygen -L -f ...-cert.pub` and the VM clock. |
| Locked out | Use the console: `rm /etc/ssh/sshd_config.d/10-lks-hardening.conf && systemctl reload ssh`. Typical causes: the admin is not in `lks-ssh`, or used a password. |
| Ubuntu: changes not applied | `ssh.service` was already running from an earlier connection and was not reloaded: `systemctl reload ssh.service`. |
| Fedora/RHEL: `sshd -T` shows the policy's ciphers, not yours | The drop-in sorts **after** `50-redhat.conf` (wrong prefix), or crypto-policies changed. Keep the `10-` prefix. |
| FIDO2: `Key enrollment failed: invalid format` / `device not found` | No token visible (USB passthrough to the VM), `libfido2` missing, or the token lacks FIDO2 (U2F-only tokens support only `ecdsa-sk` without `verify-required`). |

## 11. Cleanup

```bash
sudo ./cleanup.sh --dry-run
sudo ./cleanup.sh               # keep /root/lks-lab15 (CA + client keys)
sudo ./cleanup.sh --delete-keys # remove it too
```

`cleanup.sh` removes the drop-in **only if it carries the lab's header**, then `/etc/ssh/lks_user_ca.pub`, the principals file, users `lks-alice` and `lks-bob` (with their homes), the three groups and `/srv/sftp/lks-bob`. It reloads sshd only if `sshd -t` passes. In the container run, after cleanup, `sshd -T` showed the Debian defaults again (`permitrootlogin without-password`, and `kexalgorithms` including the `ecdh-sha2-nistp*` entries).

## 12. Security analysis

- **What this stops:** password spraying and credential stuffing, direct root login, reuse of a stolen authorized key on accounts it was not meant for (principals), long-lived credentials (one-day certificates), lateral movement through agent and port forwarding, environment injection, and downgrade to SHA-1 or CBC.
- **What it does not stop:** a compromised client that holds a valid key or certificate, malicious use of an allowed account, or an sshd vulnerability before authentication. For the last one, keep OpenSSH patched. OpenSSH's privilege separation (unprivileged pre-auth child, seccomp sandbox on Linux) limits the impact of pre-auth bugs. Since 9.8 the `sshd-session` binary also separates the network-facing code.
- **CA key = root of trust.** Whoever holds `user_ca` can mint access to every account whose principals file it can name. Keep it offline or in an HSM/token (`ssh-keygen -s` with `-D pkcs11.so`, or a FIDO-backed CA key), log every signature, and use a revocation list (`RevokedKeys` with a KRL from `ssh-keygen -k`) for incidents.
- **SFTP chroot:** `ChrootDirectory` relies on root-owned paths. A writable chroot root would let a user plant files such as `etc/passwd` for a later `ForceCommand` regression. `internal-sftp` avoids shipping binaries into the chroot. `PermitTTY no` and `DisableForwarding yes` inside the Match block prevent tunnelling through the SFTP account.
- **FIDO2:** `verify-required` adds a PIN or biometric check to the touch, so a stolen unlocked token is not enough. Non-resident `sk` keys need the key handle file, which acts as a second factor. Resident keys can be recovered with `ssh-keygen -K` from the token alone.
- **Post-quantum KEX:** ML-KEM-768 + X25519 protects session keys against future quantum decryption of recorded traffic. Authentication (signatures) is still classical in OpenSSH 10.0.
- Pair this lab with PAM (`pam_faillock`, `pam_access`), auditd (`USER_LOGIN`, `CRYPTO_KEY_USER` records) and nftables rate limiting. See [lab 18](../lab-18-nftables/README.md) and [lab 19](../lab-19-auditd/README.md).

## 13. Further exercises

1. Add **host certificates**: sign `/etc/ssh/ssh_host_ed25519_key.pub` with a host CA (`ssh-keygen -s host_ca -h -I lab15 -n lab15,lab15.lan`), set `HostCertificate`, and trust it on clients with `@cert-authority *.lan ssh-ed25519 AAAA...` in `known_hosts`. Then remove the TOFU prompt.
2. Revoke alice's certificate with a KRL (`ssh-keygen -k -f /etc/ssh/revoked_keys -s user_ca.pub alice_ed25519-cert.pub`, `RevokedKeys /etc/ssh/revoked_keys`) and confirm the login fails before expiry.
3. Add `source-address="10.0.2.0/24"` as a critical option (`-O source-address=...`) and `force-command` to a certificate, and test from another address.
4. Confine the SFTP account further: `ForceCommand internal-sftp -R` (read-only) for a download-only group, and `-P`/`-p` request allow/deny lists.
5. Add `Compression no` and re-run ssh-audit. Discuss why compression before encryption can be a side channel (CRIME-style), and why the risk is low for SSH.
6. Compare the result with the CIS Benchmark SSH section and the ANSSI OpenSSH recommendations. Produce a `configs/ssh/` baseline for Debian, Ubuntu and RHEL that uses crypto-policies where available.

## Verification log

- Debian 13 container (`debian:trixie`, OpenSSH 10.0p2 Debian-7+deb13u4, ssh-audit 3.3.0-2, OpenSSL 3.5): `run.sh --i-am-in-a-lab-vm all`, `verify.sh` (18/18 PASS) and `cleanup.sh --delete-keys` ran end to end. sshd was started by hand, and a `systemctl` shim (`pkill -HUP sshd`) replaced systemd. The container was removed afterwards.
- Issues found and fixed during testing: (1) `PubkeyAuthOptions` takes space-separated values; (2) `sshd -T | grep -q` under `pipefail` gave a false negative (SIGPIPE), which silently dropped `RequiredRSASize`; (3) `PerSourcePenalties` blocked ssh-audit after the refused-login tests, so the `audit` step now reloads sshd first and `wait_sshd` checks the listening socket instead of connecting; (4) the drop-in backup logic could restore the lab's own file, so it now refuses to overwrite foreign files and cleanup removes only files with the lab header.
- Host: `shellcheck -x` clean, `run.sh --dry-run all` and `cleanup.sh --dry-run` rc=0, and a real `run.sh prepare` refused to run (not a VM).
- **Not run:** Ubuntu 24.04, Fedora and Rocky (the versions come from the brief and the distribution package pages), FIDO2 enrollment (no token), and systemd reload semantics.
- Open items: `[VERIFY: Fedora OpenSSH version]`, `[VERIFY: Rocky 10 OpenSSH version]`, `[VERIFY: ssh-audit in EPEL 9/10 and openSUSE]`, `[VERIFY: sntrup761 availability in RHEL 9 builds]`, `[VERIFY: FIPS-mode behaviour]`.

## References

- sshd_config(5): https://man.openbsd.org/sshd_config
- ssh-keygen(1), *CERTIFICATES* and *KEY REVOCATION LISTS*: https://man.openbsd.org/ssh-keygen
- OpenSSH release notes (8.2 FIDO, 8.5 sntrup761, 9.1 RequiredRSASize, 9.8 PerSourcePenalties, 9.9 ML-KEM, 10.0): https://www.openssh.com/releasenotes.html
- OpenSSH `PROTOCOL.certkeys`: https://cvsweb.openbsd.org/src/usr.bin/ssh/PROTOCOL.certkeys?rev=HEAD
- ssh-audit: https://github.com/jtesta/ssh-audit
- Red Hat, *Using system-wide cryptographic policies* (RHEL 9): https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/using-the-system-wide-cryptographic-policies_security-hardening
- Ubuntu, *OpenSSH server* (socket activation in 22.10+): https://documentation.ubuntu.com/server/how-to/security/openssh-server/
- Bäumer, Brinkmann, Schwenk, *Terrapin Attack* (CVE-2023-48795): https://terrapin-attack.com/
- ANSSI, *Recommandations pour un usage sécurisé d'(Open)SSH*: https://cyber.gouv.fr/publications/openssh-secure-use-recommendations
