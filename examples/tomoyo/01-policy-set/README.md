# 01 — TOMOYO policy set: OpenSSH + a custom daemon

> **Kernel:** mainline TOMOYO 2.6 interface (Linux ≥ 5.1; checked against 7.3.8 sources) · **Tools:** tomoyo-tools 2.6.1 ·
> **Architectures:** x86_64 paths shown (adjust library paths for ARM64, see below) · **Maturity:** example, review before use

## Purpose

This is a complete, syntax-checked TOMOYO policy set. It demonstrates every policy file the kernel exposes under
`/sys/kernel/security/tomoyo/` and the main policy constructs:

| Construct | Where in this set |
|---|---|
| Profiles with mixed per-category modes (`CONFIG::file`, `CONFIG::file::getattr`) and `grant_log` | `profile.conf` profiles 4 and 5 |
| `path_group`, `number_group`, `address_group` | `exception_policy.conf` |
| Shared ACLs through `acl_group 0` + `use_group 0` | `exception_policy.conf`, every domain |
| `initialize_domain`, `no_initialize_domain`, `keep_domain`, `aggregator` | `exception_policy.conf` |
| Transition preferences on `file execute` (`child`) | `domain_policy.conf` (sshd, acme-agent) |
| Conditions (`path1.uid=task.uid`, `path1.uid=0`) | `domain_policy.conf` |
| Network ACLs (`network inet stream bind/listen`, `connect`, `dgram send`, `network unix ...`) | `domain_policy.conf` |
| Environment variable ACLs (`misc env`) | `domain_policy.conf` |
| Mode ranges for `create`/`mkdir`/`chmod` (`0-0777`) | sftp-server domain |
| Policy managers | `manager.conf` |
| Memory quotas | `stat.conf` |
| Audit log sorting | `tools/auditd.conf` (for `tomoyo-auditd`) |

## Security property demonstrated

* **The custom daemon `acme-agent` is enforced (profile 3).** It can read only its root-owned configuration, write only
  its state directory and log file, connect only to TCP 443 in `192.0.2.0/24` and `2001:db8::/112`, bind only
  `127.0.0.1:9100` / `[::1]:9100` and its UNIX control socket, and execute only its rotate helper. Because the execute
  ACL uses the `child` transition preference, the `execve()` **fails** if the helper's domain is missing from the policy.
  Without the preference it would continue in a newly created, undefined domain (see
  `tomoyo_find_next_domain()` in `security/tomoyo/domain.c`).
* **`sftp-server` is enforced and can modify only files owned by the logged-in user** (`path1.uid=task.uid`), whatever
  the DAC permissions say.
* **`sshd` and `sshd-session` run in permissive mode (profile 2).** Violations are logged and not denied. This is the
  recommended rollout stage for a login service. Switch them to profile 3 only after a clean audit period.
* **Interactive login shells are deliberately not confined by TOMOYO.** The domain
  `<kernel> /usr/sbin/sshd /usr/lib/openssh/sshd-session /usr/bin/bash` uses profile 0. `keep_domain any from ...`
  stops every command an administrator runs from creating a new domain (domain explosion), and `no_initialize_domain`
  stops an administrator who restarts sshd by hand from yanking the new daemon back into the `<kernel> /usr/sbin/sshd`
  domain from inside a shell. Confining administrators is a separate design decision. See
  [07.6 Policy design](../../../docs/07-tomoyo/07.6-policy-design-and-examples.md).

## Prerequisites

| Requirement | Detail |
|---|---|
| Kernel | `CONFIG_SECURITY_TOMOYO=y` and TOMOYO active at boot. Check with `grep -o tomoyo /sys/kernel/security/lsm`. Active list on the lab host: `lockdown,capability,landlock,yama,apparmor`, so TOMOYO is built in but **inactive**. |
| Tools | tomoyo-tools 2.6.x (see the packaging table in [`../README.md`](../README.md)). |
| OpenSSH layout | OpenSSH ≥ 9.8 splits the per-connection code into `sshd-session` (Debian/Ubuntu: `/usr/lib/openssh/sshd-session`; Fedora/RHEL: `/usr/libexec/openssh/sshd-session`). Older releases (for example 8.9 in Ubuntu 22.04 LTS) re-execute `/usr/sbin/sshd` instead, so the session domain is then `<kernel> /usr/sbin/sshd` itself. Run learning mode once on the target system and diff it against this file. |
| Library paths | The `SYSTEM_LIBS` and `PAM_MODULES` groups list Debian multiarch (`/usr/lib/x86_64-linux-gnu/`) and Fedora (`/usr/lib64/`) paths. On ARM64 Debian use `/usr/lib/aarch64-linux-gnu/`. |

## Offline validation (no privilege)

```console
$ cd examples/tomoyo
$ make check
Total: 0 error(s), 0 warning(s)
$ tomoyo-checkpolicy d < 01-policy-set/domain_policy.conf
Total:   110 Lines   0 Error   0 Warning
$ tomoyo-checkpolicy e < 01-policy-set/exception_policy.conf
Total:   60 Lines   0 Error   0 Warning
```

## Installation on a disposable VM — `[LAB ONLY]`

All steps below change the MAC state of the machine. Run them only in a disposable VM with console access.

1. **Activate TOMOYO at boot** `[ROOT REQUIRED: editing the boot loader configuration]`. On a Debian/Ubuntu kernel,
   which has `CONFIG_SECURITY_TOMOYO=y`, append TOMOYO to the existing LSM list instead of replacing the major LSM.
   TOMOYO is not `LSM_FLAG_EXCLUSIVE` and can be stacked with AppArmor:

   ```console
   # cat /sys/kernel/security/lsm            # note the current list
   lockdown,capability,landlock,yama,apparmor
   # vi /etc/default/grub                     # GRUB_CMDLINE_LINUX="... lsm=lockdown,capability,landlock,yama,apparmor,tomoyo"
   # update-grub                              # Fedora/RHEL: grub2-mkconfig -o /boot/grub2/grub.cfg, or grubby --update-kernel=ALL --args=lsm=...
   ```

   `security=tomoyo` is the legacy form. It disables every other "legacy major" LSM, including AppArmor, and is ignored
   when `lsm=` is also given (see `security/lsm_init.c: security_init()`).

2. **Install the policy** `[ROOT REQUIRED: /etc/tomoyo is root-only]`:

   ```console
   # /usr/lib/tomoyo/init_policy             # creates /etc/tomoyo/{policy/current,...} and symlinks once
   # install -m 0600 01-policy-set/*.conf /etc/tomoyo/policy/current/
   # install -m 0644 01-policy-set/stat.conf /etc/tomoyo/stat.conf
   # install -m 0600 01-policy-set/tools/auditd.conf /etc/tomoyo/tools/auditd.conf
   # mkdir -p /var/log/tomoyo
   ```

3. **Reboot.** At the first `execve()` of the activation trigger (`/sbin/init`, or `TOMOYO_trigger=`), the kernel runs
   `/sbin/tomoyo-init` (or `TOMOYO_loader=`) through `call_usermodehelper()`. That program copies the five files into
   `/sys/kernel/security/tomoyo/`.

4. **Verify** `[ROOT REQUIRED: the policy interfaces are mode 0600 root]`:

   ```console
   # dmesg | grep -i tomoyo
   TOMOYO Linux initialized
   Calling /sbin/tomoyo-init to load policy. Please wait.
   # cat /sys/kernel/security/tomoyo/version
   2.6.0
   # tomoyo-pstree | grep -E 'sshd|acme'
   # tomoyo-savepolicy -d | grep -A2 '^<kernel> /usr/local/sbin/acme-agent$'
   <kernel> /usr/local/sbin/acme-agent
   use_profile 3
   use_group 0
   # cat /sys/kernel/security/tomoyo/stat
   ```

   The `version` value and the exact dmesg strings come from `security/tomoyo/` (`tomoyo_init()`, `tomoyo_load_policy()`,
   `tomoyo_read_version()`) `[VERIFY: run on a TOMOYO-enabled VM; not executed on the lab host]`.

5. **Exercise and observe.** Start `acme-agent` and try an access the policy does not allow, for example
   `cat /etc/shadow` from a wrapper running in its domain. Expected result: `EPERM` or `EACCES` and a three-line record
   in `/sys/kernel/security/tomoyo/audit`, which `tomoyo-auditd` copies to `/var/log/tomoyo/reject_003_acme-agent.log`:

   ```
   #2026/12/10 10:00:00# profile=3 mode=enforcing granted=no (global-pid=1234) task={ pid=1234 ppid=1 uid=998 gid=998 euid=998 egid=998 suid=998 sgid=998 fsuid=998 fsgid=998 } path1={ uid=0 gid=42 ino=1234 major=8 minor=1 perm=0640 type=file }
   <kernel> /usr/local/sbin/acme-agent
   file read /etc/shadow
   ```

   The header format is the `snprintf()` in `security/tomoyo/audit.c: tomoyo_print_header()`. The sample values are
   illustrative.

## Cleanup / rollback — `[LAB ONLY]`

* Immediate, without a reboot: `tomoyo-setprofile -r 0 '<kernel>'` puts every domain in profile 0 (disabled).
* Permanent: remove `tomoyo` from `lsm=` and run `update-grub` (or `grubby`), then reboot. Optionally remove `/etc/tomoyo`.
* There is no way to unload TOMOYO from a running kernel. LSMs are not loadable modules
  (the `CONFIG_SECURITY_TOMOYO_LKM` attempt was reverted during the 6.12 cycle).

## Security analysis

| Protects against | Does not protect against |
|---|---|
| A compromised `acme-agent` reading credentials, writing outside its state, pivoting over the network, or executing arbitrary binaries | Kernel exploits. TOMOYO runs inside the kernel it protects. |
| A compromised `sftp-server` touching files that are not owned by the user, even world-writable ones | Data the confined program may legitimately read (for example its own config, which may contain secrets) |
| Silent policy drift. `grant_log`/`reject_log` and `tomoyo-auditd` give a per-domain audit trail | Pathname aliasing through hard links created **before** confinement. TOMOYO checks names, not inode labels; `file link` is mediated, but a pre-existing link to `/etc/shadow` is a different name. |
| An `execve()` into an unexpected program from an enforcing domain | Anything in profile 0 domains (administrator shells here) |

**Pitfalls specific to this set:**

* The kernel silently ignores malformed policy lines. `tomoyo_write_control()` only propagates `-EPERM`. Always run
  `tomoyo-checkpolicy` (or `tomoyo-lint.sh` at least) before loading.
* `read`, `write` and `append` are all controlled by the single profile switch `CONFIG::file::open`
  (`tomoyo_p2mac[]` in `security/tomoyo/file.c`).
* `/dev/pts/N` is reported as `devpts:/N`, because TOMOYO uses filesystem-local names for filesystems that have no
  `rename` operation and no backing device (`tomoyo_realpath_from_path()` in `security/tomoyo/realpath.c`). Likewise
  `/proc/...` is reported as `proc:/...`.
* Profile 0 means no learning **and** no enforcement. A domain can only be learned in profile 1.
