# TOMOYO Linux examples

Companion code for [Chapter 07: TOMOYO Linux](../../docs/07-tomoyo/README.md).

| Path | What it is |
|---|---|
| [`01-policy-set/`](01-policy-set/README.md) | A complete TOMOYO 2.x policy set (`profile.conf`, `exception_policy.conf`, `domain_policy.conf`, `manager.conf`, `stat.conf`, `tools/auditd.conf`) that confines OpenSSH (`sshd`, `sshd-session`, `sftp-server`) and a custom daemon (`/usr/local/sbin/acme-agent` with a helper). |
| [`tomoyo-lint.sh`](tomoyo-lint.sh) | Offline, unprivileged keyword and structure checker for all five policy file types. Its keyword tables are copied from `security/tomoyo/` in Linux 7.3.8, and `--check-tables` compares them with any kernel tree. |
| [`Makefile`](Makefile) | `make check`, `make checkpolicy`, `make tables KSRC=...`, `make shellcheck`. |

Nothing in this directory loads policy or writes to `/sys/kernel/security/tomoyo`.

## Quick start (no privilege)

```console
$ cd examples/tomoyo
$ make check
./tomoyo-lint.sh 01-policy-set/domain_policy.conf 01-policy-set/exception_policy.conf 01-policy-set/profile.conf 01-policy-set/manager.conf 01-policy-set/stat.conf
Total: 0 error(s), 0 warning(s)
$ make tables KSRC=/usr/src/linux        # any kernel source tree
All embedded keyword tables match /usr/src/linux
$ make checkpolicy                       # full parse, needs tomoyo-tools
Total:   110 Lines   0 Error   0 Warning
Total:   60 Lines   0 Error   0 Warning
```

`make checkpolicy` needs `tomoyo-checkpolicy(8)`, which ships in tomoyo-tools:

| Family | Command |
|---|---|
| Debian/Ubuntu/Mint/Kali | Ubuntu 22.04 LTS: `apt install tomoyo-tools` (universe, 2.6.1-20210910). **Not packaged** in Debian 13 "trixie" (checked 2026-12-10: `apt-cache` finds no candidate). Build from source there. |
| RHEL/Fedora/CentOS Stream/Rocky/Alma/Oracle/Amazon | **Not packaged** `[VERIFY: Fedora package database]`. Build from source (tarballs at sourceforge.net/projects/tomoyo/files/tomoyo-tools/2.6/). |
| SUSE/openSUSE | openSUSE Tumbleweed: `zypper install tomoyo-tools` (2.6.1.20210910, official). Leap 15.6/16.0: only from the OBS `security` devel project. SLES: **not packaged** `[UNVERIFIED]`. |
| Arch/Manjaro | AUR `tomoyo-tools` (2.6.1.20210910-1, orphaned): build it with makepkg. |
| Gentoo | `emerge --ask sys-apps/tomoyo-tools`. The tree carries the outdated 2.5.0_p20130214 (TOMOYO 2.5 interface, Linux 3.2–5.0); build 2.6.1 from source for Linux ≥ 5.1. |
| Alpine | **Not packaged** `[UNVERIFIED]`. Build from source. |
| Void | **Not packaged** `[UNVERIFIED]`. Build from source. |
| NixOS | **Not packaged** `[UNVERIFIED]`. Build from source. |

Building from source: `make && make install` in the extracted tomoyo-tools 2.6.1 tarball (verify the `.asc` signature first). It needs a C compiler and ncurses development headers for `tomoyo-editpolicy`.

## How this was validated

See `status/validation-B.md` (TOMOYO section). In summary: `shellcheck` 0.11.0 reports nothing; `tomoyo-lint.sh` reports 0 errors on the policy set and flags 6 out of 6 seeded mistakes in a negative test file; `tomoyo-checkpolicy` from the Ubuntu 22.04 `tomoyo-tools` 2.6.1-20210910 package reports `0 Error 0 Warning` on both the domain and exception policies. That check ran inside a disposable `debian:trixie` container; the binaries were extracted from the `.deb` and not installed on the host. Loading the policy into a running TOMOYO kernel was **not** done, because it needs root and a TOMOYO-enabled boot, and the lab host boots with `lsm=...,apparmor`.
