# Lab 06 — Write an AppArmor profile: learning mode, then a hand-written profile

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (7.x notes marked; Ubuntu 24.04 GA kernel 6.8) · **Distributions:** Debian 13 (apparmor 4.1.0), Ubuntu 24.04 LTS (apparmor 4.0.x) · **Tools:** apparmor_parser (`-Q`, `-K`, `-r`, `-R`), apparmor-utils (`aa-genprof`, `aa-autodep`, `aa-logprof`, `aa-complain`, `aa-enforce`), gcc · **Architectures:** x86_64, ARM64 · **Maturity:** stable upstream (profile language with `abi` and `include if exists` since AppArmor 3.0) · **Verified:** 2026-12-14 against the AppArmor core policy reference (wiki), apparmor.d(5), apparmor_parser(8), packages.debian.org/packages.ubuntu.com file lists; the profile was parsed with apparmor_parser 3.0.4 on the lab host (with `abi/3.0`)

**Lab card:** VM `debian13` or `ubuntu2404` (`labs/common/vm/create-vm.sh --distro debian13 --name lab06`) · 60 min · intermediate · SPEC §5.3, §24 (lab 6) · `[LAB ONLY]`

**Contents:** [1](#1-objectives) · [2](#2-prerequisites) · [3](#3-required-packages) · [4](#4-architecture) · [5](#5-source-code) · [6](#6-configuration) · [7](#7-execution-commands) · [8](#8-expected-output) · [9](#9-verification) · [10](#10-troubleshooting) · [11](#11-cleanup) · [12](#12-security-analysis) · [13](#13-further-exercises)

## 1. Objectives

- Use the learning workflow: `aa-genprof`, or its scriptable halves `aa-autodep` + `aa-complain` + `aa-logprof`, to generate a profile from observed behavior. See what it gets right and what it would happily allow.
- Write a profile by hand with:
  - an `abi` pin;
  - `tunables` and `abstractions`;
  - `owner` rules;
  - `network` family/type rules;
  - `audit deny` rules that win over any allow;
  - a `local/` include for site changes.
- Check a profile **without loading it** (`apparmor_parser -Q -K`), then load or replace it (`-r`) and unload it (`-R`).
- Prove each rule with a small program that prints `OK` or `DENIED` per action, and read the matching kernel log records.

## 2. Prerequisites

- [Lab 05](../lab-05-apparmor-configure/README.md) (modes, `aa-status`, log format).
- A disposable VM: `labs/common/vm/create-vm.sh --distro debian13 --name lab06` (or `ubuntu2404`), then `labs/common/vm/ssh-vm.sh lab06`. sshd must listen on 127.0.0.1:22, which is the cloud-image default; the program connects to it.
- Copy the repository into the VM (`labs/common/README.md`).
- Root in the VM: `[ROOT REQUIRED: loading profiles; the demo program runs as root so that DAC never hides an AppArmor decision]`.

## 3. Required packages

| Family | Command |
|---|---|
| Debian 13 | `apt install apparmor apparmor-utils build-essential` |
| Ubuntu 24.04 | `apt install apparmor apparmor-utils build-essential` |
| openSUSE (note) | `zypper install apparmor-parser apparmor-utils gcc make` |

`apparmor-utils` contains the Python tools (`aa-genprof`, `aa-logprof`, `aa-autodep`, `aa-complain`, `aa-enforce`, `aa-cleanprof`, `aa-mergeprof`). They read the kernel log from `/var/log/audit/audit.log` if auditd runs, otherwise from `/var/log/syslog` or the journal (`logprof.conf`).

## 4. Architecture

```mermaid
flowchart LR
  subgraph learn[Learning loop]
    AD[aa-autodep<br/>skeleton from ELF deps] --> CM[complain mode]
    CM --> RUN1[run lab06-fetch] --> LOG1[ALLOWED records]
    LOG1 --> LP[aa-logprof<br/>interactive: Allow / Deny / Glob]
    LP --> GEN[(learned profile)]
  end
  subgraph hand[Hand-written profile]
    SRC[src/usr.local.bin.lab06-fetch] -->|apparmor_parser -Q -K| CHK{parses?}
    CHK -->|yes| LOAD[apparmor_parser -r<br/>aa-enforce]
  end
  GEN -. diff -u, review .-> SRC
  LOAD --> K[(kernel: profile lab06-fetch)]
  P[lab06-fetch] -->|open, socket, connect, execve| K
  K -->|OK / EACCES| P
  K -->|audit deny, DENIED| J[journalctl -k / audit.log]
```

What the program does, and what the profile decides:

| Action | Rule that decides it | Expected under enforce |
|---|---|---|
| read `/etc/lab06/lab06.conf` | `/etc/lab06/lab06.conf r,` | OK |
| TCP connect 127.0.0.1:22 | `network inet stream,` | OK |
| `socket(AF_INET, SOCK_DGRAM)` | `audit deny network inet dgram,` | DENIED, logged |
| read `/etc/shadow` | `audit deny /etc/shadow r,` | DENIED, logged |
| read `/root/.ssh/authorized_keys` | `audit deny @{HOME}/.ssh/** rwl,` | DENIED, logged (or `No such file` if the file is absent) |
| exec `/bin/sh` | no `x` rule | DENIED, logged |
| write `/var/lib/lab06/report.txt` | `owner /var/lib/lab06/report.txt rw,` | OK |

## 5. Source code

| File | Role |
|---|---|
| [`src/lab06-fetch.c`](src/lab06-fetch.c) | About 140 lines. Performs the actions above and prints one line each. Built PIE + full RELRO + `_FORTIFY_SOURCE`. |
| [`src/lab06.conf`](src/lab06.conf) | `target=127.0.0.1:22` and two `probe=` paths. |
| [`src/usr.local.bin.lab06-fetch`](src/usr.local.bin.lab06-fetch) | The hand-written profile (below). |
| [`src/Makefile`](src/Makefile) | Builds the program. |
| [`run.sh`](run.sh), [`verify.sh`](verify.sh), [`cleanup.sh`](cleanup.sh) | Steps `build`, `learn`, `handwritten`, `exercise`; eleven checks; undo. |

The profile:

```text
abi <abi/4.0>,
include <tunables/global>

profile lab06-fetch /usr/local/bin/lab06-fetch {
  include <abstractions/base>

  network inet stream,
  network inet6 stream,
  audit deny network inet dgram,
  audit deny network inet6 dgram,

  /usr/local/bin/lab06-fetch mr,
  /etc/lab06/ r,
  /etc/lab06/lab06.conf r,
  owner /var/lib/lab06/ r,
  owner /var/lib/lab06/report.txt rw,

  audit deny /etc/shadow r,
  audit deny /etc/gshadow r,
  audit deny @{HOME}/.ssh/** rwl,

  include if exists <local/usr.local.bin.lab06-fetch>
}
```

Design notes:

- **Named profile plus attachment** (`profile NAME PATH`). Log records and `aa-status` show the short name, and the attachment can be a glob.
- **`abi <abi/4.0>`**. Both target distributions ship `/etc/apparmor.d/abi/4.0`. Without the pin, a newer parser and kernel could mediate classes (for example `userns`, `io_uring`, finer network) the profile never mentions, and break the program. With it, the profile keeps 4.0 semantics until you review and bump it.
- **`deny` beats allow** regardless of order. That makes deny rules a safety net for a future `local/` include or abstraction that grants too much. Plain `deny` rules are silent (`deny` implies "quiet"); `audit deny` logs.
- **`owner`** restricts a rule to files whose owner equals the process fsuid. Here that is root, so `report.txt` cannot be a file planted by another user.
- **Nothing else is granted**: no `capability` rules (so even root cannot use `CAP_DAC_OVERRIDE`), no `x` rules, no `mount`, `ptrace`, `signal` or `dbus` rules. Everything not listed is denied.
- **Upstream network rules** mediate address family and socket type only. Per-address and per-port network rules exist in newer AppArmor userspace and Ubuntu kernels `[VERIFY: upstream kernel support for fine-grained network rules (ip=, port=) as of 6.18]`. Use nftables or a systemd `IPAddressAllow=` for address-level control.

## 6. Configuration

- **File naming.** `/etc/apparmor.d/usr.local.bin.lab06-fetch` follows the path-with-dots convention that the tools expect (`aa-autodep`, `aa-complain PROGRAM`).
- **Local overrides.** Put site changes in `/etc/apparmor.d/local/usr.local.bin.lab06-fetch`, so package or repository updates of the main file do not erase them. `include if exists` makes the file optional.
- **Tunables.** `@{HOME}` comes from `tunables/home` (included by `tunables/global`) and covers `/home/*/` and `/root/`. Change it in `tunables/home.d/`, not by editing the profile.
- **Cache.** `apparmor_parser` caches compiled policy (`/var/cache/apparmor/`). `-K` skips the cache, which is what you want when checking a source file. `-Q` ("skip kernel load") makes the parse a pure check.
- **Boot load.** `apparmor.service` loads everything in `/etc/apparmor.d/` at boot, so a file left there persists, which is why `cleanup.sh` deletes it as well as unloading it.

## 7. Execution commands

```bash
cd labs/lab-06-apparmor-profile
./run.sh --dry-run build
sudo ./run.sh build          # compile, install, one unconfined run
sudo ./run.sh learn          # aa-autodep + complain, run, show ALLOWED records
sudo aa-logprof              # interactive review (see below)
sudo ./run.sh handwritten    # save learned profile, -Q -K check, -R old, load ours
sudo ./run.sh exercise       # run under enforce, show DENIED records
sudo ./verify.sh
diff -u /root/lks-lab06/learned.profile /etc/apparmor.d/usr.local.bin.lab06-fetch
```

The interactive `aa-genprof` flow is equivalent to `learn` + `aa-logprof` and needs two terminals:

```bash
# terminal 1
sudo aa-genprof /usr/local/bin/lab06-fetch   # creates the profile, sets complain, waits
# terminal 2
sudo /usr/local/bin/lab06-fetch               # exercise every feature
# terminal 1: press S to scan the log, answer each event, then F to finish
```

How to answer `aa-logprof` for this program:

- **Allow** the config read, the report write and `network inet stream`.
- **Deny** `/etc/shadow`, `/root/.ssh/authorized_keys`, `network inet dgram` and the `/bin/sh` exec (it offers `ix`/`Px`/`Cx`/`Ux`; choose **Deny**).
- Use **Glob** carefully: `/etc/lab06/*` is fine, `/etc/**` is not.
- Do **not** accept `#include <abstractions/nameservice>` "because it fixes things". It brings in DNS, NSS, `network inet dgram` and more.

Syntax check examples:

```bash
sudo apparmor_parser -Q -K src/usr.local.bin.lab06-fetch && echo "parses"
printf 'profile bad /x {\n  audit deny network inet dgramm,\n}\n' > /tmp/bad
sudo apparmor_parser -Q -K /tmp/bad     # error and non-zero exit status
```

## 8. Expected output

Recorded on the **lab host** (apparmor_parser 3.0.4; the host has only `abi/3.0`, so the check used a copy with `abi <abi/3.0>`). Nothing was loaded:

```text
$ apparmor_parser -Q -K usr.local.bin.lab06-fetch      # abi/3.0 copy
$ echo $?
0
$ apparmor_parser -Q -K usr.local.bin.lab06-fetch      # original, abi/4.0, on a 3.0 host
AppArmor parser error for usr.local.bin.lab06-fetch in profile usr.local.bin.lab06-fetch at line 6: Could not open 'abi/4.0': No such file or directory
$ apparmor_parser -Q -K bad
AppArmor parser error for bad in profile bad at line 2: Invalid network entry.
$ echo $?
1
```

`run.sh build` (unconfined) and `run.sh exercise` (enforce). These are the expected results, reconstructed from the program's logic and the AppArmor log format, not recorded in a VM:

```text
# unconfined
conf     /etc/lab06/lab06.conf                OK
connect  127.0.0.1:22                         OK
udp      socket(AF_INET, SOCK_DGRAM)          OK
probe    /etc/shadow                          OK
probe    /root/.ssh/authorized_keys           OK
exec     /bin/sh -c true                      OK
report   /var/lib/lab06/report.txt            OK
# enforce, hand-written profile
conf     /etc/lab06/lab06.conf                OK
connect  127.0.0.1:22                         OK
udp      socket(AF_INET, SOCK_DGRAM)          DENIED (Permission denied)
probe    /etc/shadow                          DENIED (Permission denied)
probe    /root/.ssh/authorized_keys           DENIED (Permission denied)
exec     /bin/sh -c true                      DENIED (Permission denied)
report   /var/lib/lab06/report.txt            OK
[lab] kernel log:
apparmor="DENIED" operation="create" class="net" profile="lab06-fetch" pid=2210 comm="lab06-fetch" family="inet" sock_type="dgram" protocol=0 requested="create" denied="create"
apparmor="DENIED" operation="open" class="file" profile="lab06-fetch" name="/etc/shadow" comm="lab06-fetch" requested_mask="r" denied_mask="r" fsuid=0 ouid=0
apparmor="DENIED" operation="exec" class="file" profile="lab06-fetch" name="/usr/bin/sh" comm="lab06-fetch" requested_mask="x" denied_mask="x" fsuid=0 ouid=0
```

The exec record names `/usr/bin/sh`, not `/bin/sh`: AppArmor mediates the resolved path, and both distributions are merged-`/usr`. If `/root/.ssh/authorized_keys` does not exist in your image, that line reads `DENIED (No such file or directory)`. The kernel answers ENOENT before AppArmor decides, and nothing is logged.

## 9. Verification

```bash
sudo ./verify.sh
```

```text
[PASS] profile file parses (apparmor_parser -Q -K)
[PASS] profile lab06-fetch is loaded in enforce mode
[PASS] profile includes abstractions/base
[PASS] profile has an audit deny rule for /etc/shadow
[PASS] profile allows only stream sockets
[PASS] conf read: OK
[PASS] TCP connect: OK
[PASS] UDP socket: DENIED
[PASS] /etc/shadow probe: DENIED
[PASS] exec /bin/sh: DENIED
[PASS] report written: OK

All checks passed.
```

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `aa-logprof` finds no events | auditd owns the records and `logprof.conf` points elsewhere, or the program was not run in complain mode. | `sudo aa-logprof -f /var/log/audit/audit.log`; check `aa-status` shows complain. |
| Everything is DENIED, even the config read | Two profiles attach the same path (learned + hand-written). | `grep lab06 /sys/kernel/security/apparmor/profiles`; `apparmor_parser -R` the extra one (`run.sh handwritten` does it). |
| `conf ... DENIED` after editing the profile | The profile was edited but not reloaded. | `sudo apparmor_parser -r /etc/apparmor.d/usr.local.bin.lab06-fetch`. |
| `Could not open 'abi/4.0'` | apparmor 3.x userspace. | Use `abi <abi/3.0>,` on old systems. |
| `connect ... DENIED (Connection refused)` | sshd not listening on 127.0.0.1:22: a network error, not AppArmor. | Change `target=` in `/etc/lab06/lab06.conf`. |
| UDP not denied | The profile was loaded without the `audit deny network` lines, or the kernel lacks network mediation. | `cat /sys/kernel/security/apparmor/features/network/af_mask` (Ubuntu) or `aa-features-abi -x`. |

## 11. Cleanup

```bash
sudo ./cleanup.sh --dry-run
sudo ./cleanup.sh                     # unload + delete profile, program, config, state
labs/common/vm/destroy-vm.sh lab06    # on the host
```

## 12. Security analysis

**Learning mode is a recorder, not a reviewer.** `aa-genprof` and `aa-logprof` turn what the program did into rules, the same trap as `audit2allow` ([lab 04](../lab-04-selinux-custom-policy/README.md)).

- If the program is already compromised, or a probe like ours runs during learning, the attacker's behavior ends up in the profile.
- Globbing and abstractions widen rules far beyond the observed accesses.
- Paths never exercised during learning (error handling, upgrades, rare features) are missing and fail later in production.

Treat the learned profile as a draft. Diff it against a hand-written one, keep both in version control and review changes like code.

**What this profile buys.** A compromised `lab06-fetch` cannot:

- read secrets (`/etc/shadow`, SSH keys), even as root, because no `capability dac_override` and explicit denies;
- spawn a shell or any other program (no `x` rules);
- use UDP for DNS tunneling or exfiltration;
- write anywhere except its own report file.

It can still open TCP connections to **any** address. That is the main residual risk, and it should be closed at the network layer ([lab 18](../lab-18-nftables/README.md)) or with systemd `IPAddressDeny=` ([lab 16](../lab-16-systemd-hardening/README.md)).

**Limits of path-based mediation.** The profile names paths, not objects. A hard link to `/etc/shadow` from a directory the profile can read is mediated by link rules (`l` permission and the link pair checks). A bind mount over `/etc/lab06` by someone with `CAP_SYS_ADMIN` changes what the path means. Neither is reachable for this confined program, which has no `mount` or link permissions, but both matter when you write `/**` globs.

## 13. Further exercises

1. Add `target=1.1.1.1:53` and a resolver call (`getaddrinfo("example.org")`) to the program. Which abstraction would the tools suggest, and what does it grant? (Read `/etc/apparmor.d/abstractions/nameservice`.)
2. Replace the exec denial with a child profile: `/bin/sh Cx -> shell,` plus `profile shell { include <abstractions/base> /usr/bin/sh mr, }`. Show that the shell runs but cannot read the config.
3. Use a hat (`^report`) and `aa_change_hat()` from the program to drop write access to the report after writing it.
4. Run `aa-cleanprof` and `aa-mergeprof` on the learned and hand-written profiles. What does each tool change?
5. Package the profile for a Debian package: install it with `dh_apparmor` and look at the maintainer scripts it generates.
6. Bump the profile to `abi <abi/4.0>` on a kernel newer than 6.12 and compare `aa-features-abi -x` output with `/etc/apparmor.d/abi/4.0`: which classes would an unpinned profile start mediating?

See also: [docs/06 AppArmor](../../docs/06-apparmor/README.md), `../../examples/apparmor/`, [lab 05](../lab-05-apparmor-configure/README.md).

## Verification log

- Parsed on the lab host with `apparmor_parser -Q -K` (AppArmor parser 3.0.4, Ubuntu 22.04): the profile with `abi/3.0` returned 0; a deliberately broken network rule returned 1 (`Invalid network entry.`). The original `abi/4.0` file cannot be parsed there because the host lacks `abi/4.0`, which both target distributions ship (file lists). The lab05 demo profile also parsed (0).
- `src/lab06-fetch.c` compiled warning-free with the Makefile flags (gcc, lab host). It was not run under a profile.
- Packages: trixie `apparmor` 4.1.0-1 and `apparmor-utils` (aa-genprof, aa-logprof, aa-autodep, aa-complain, aa-enforce, aa-cleanprof, aa-mergeprof). Noble `apparmor` ships `abi/4.0`.
- Dry runs of `run.sh` and `cleanup.sh` ran on the lab host. A real run was refused by the VM guard. `verify.sh` was run read-only on the host and fails as expected (no profile).
- **Not tested:** the learning flow and the enforce run in a VM. The section 8 enforce output is reconstructed.
- Open items: `[VERIFY: upstream kernel support for fine-grained network rules (ip=, port=) as of 6.18]`; `[VERIFY: exact net denial record fields (sock_type/requested) on 6.12]`.

## References

- AppArmor core policy reference: https://gitlab.com/apparmor/apparmor/-/wikis/AppArmor_Core_Policy_Reference
- AppArmor wiki, *Profiling with tools* (aa-genprof / aa-logprof): https://gitlab.com/apparmor/apparmor/-/wikis/Profiling_with_tools
- apparmor.d(5) (profile language): https://manpages.debian.org/trixie/apparmor/apparmor.d.5.en.html
- apparmor_parser(8): https://manpages.debian.org/trixie/apparmor/apparmor_parser.8.en.html
- aa-logprof(8): https://manpages.debian.org/trixie/apparmor-utils/aa-logprof.8.en.html
- Kernel documentation, *AppArmor*: https://docs.kernel.org/admin-guide/LSM/apparmor.html
- Ubuntu Server documentation, *AppArmor*: https://documentation.ubuntu.com/server/how-to/security/apparmor/
