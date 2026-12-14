# Lab 04 — Write a custom SELinux policy module for a daemon

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (7.x notes marked) · **Distributions:** Fedora 43, Rocky Linux 9/10 · **Tools:** selinux-policy-devel (`/usr/share/selinux/devel/Makefile`, reference-policy macros), checkmodule / semodule_package (via that Makefile), semodule, semanage, audit2allow / audit2why / sepolgen-ifgen, sesearch, gcc · **Architectures:** x86_64, ARM64 · **Maturity:** stable (reference-policy loadable module format) · **Verified:** 2026-12-14 against the SELinux Notebook (modules, type transitions), Fedora/RHEL *Using SELinux* ("Writing a custom SELinux policy"), audit2allow(1), semodule(8)

**Lab card:** VM `fedora` / `rocky9` / `rocky10` (`labs/common/vm/create-vm.sh --distro fedora --name lab04`) · 60–75 min · intermediate to advanced · SPEC §5.2, §24 (lab 4) · `[LAB ONLY]`

**Contents:** [1](#1-objectives) · [2](#2-prerequisites) · [3](#3-required-packages) · [4](#4-architecture) · [5](#5-source-code) · [6](#6-configuration) · [7](#7-execution-commands) · [8](#8-expected-output) · [9](#9-verification) · [10](#10-troubleshooting) · [11](#11-cleanup) · [12](#12-security-analysis) · [13](#13-further-exercises)

## 1. Objectives

- Confine a new daemon in its own domain, `lab04d_t`, using a reference-policy module made of three files: `.te` (rules), `.fc` (file contexts) and `.if` (interfaces for other modules).
- Make systemd (`init_t`) transition into the domain with `init_daemon_domain()`, and prove the transition with `ps -eZ` and `sesearch -T`.
- Give each resource a private type: configuration, state, log, port and unit file. Then grant least privilege through reference-policy pattern macros instead of raw `allow` lines.
- Provoke two kinds of denials: a **legitimate missing rule** (the log file) and a **malicious access** (an `/etc/shadow` probe). Read both with `ausearch`, `audit2allow -w` and `audit2allow -R`.
- Understand why piping the audit log into `audit2allow -M` and loading the result is dangerous, and fix only what the review justifies.

## 2. Prerequisites

- [Lab 03](../lab-03-selinux-configure/README.md), or an equivalent ability to read AVC records.
- A disposable VM: `labs/common/vm/create-vm.sh --distro fedora --name lab04` and `labs/common/vm/ssh-vm.sh lab04`. SELinux must be enforcing with the `targeted` policy, which is the cloud-image default.
- Copy the repository into the VM (see `labs/common/README.md`); `run.sh` builds from `src/`.
- Root in the VM: `[ROOT REQUIRED: semodule and semanage modify the loaded policy; installing a systemd unit]`.

## 3. Required packages

| Family | Command |
|---|---|
| Fedora 43 | `dnf install gcc make selinux-policy-devel policycoreutils-devel policycoreutils-python-utils setools-console setroubleshoot-server audit` |
| Rocky 9 / 10 | same command (BaseOS/AppStream; `selinux-policy-devel` is in AppStream) |
| Debian 13 (not the target) | `apt install selinux-policy-dev policycoreutils checkpolicy semodule-utils` provides `/usr/share/selinux/devel/Makefile` `[VERIFY: Debian path of the devel Makefile]`, but Debian runs AppArmor by default. |

`selinux-policy-devel` installs `/usr/share/selinux/devel/Makefile`, `include/` (the interface files of the installed policy) and the m4 support macros. `policycoreutils-devel` provides `sepolgen-ifgen`, which `audit2allow -R` needs in order to map raw rules onto interfaces `[VERIFY: sepolgen-ifgen packaged in policycoreutils-devel on Fedora 43 / Rocky 10]`. `sepolicy generate` (in `policycoreutils-devel`) can produce a skeleton like ours; this lab writes the module by hand so that each line is understood.

## 4. Architecture

```mermaid
flowchart TB
  subgraph build[Build: make -f /usr/share/selinux/devel/Makefile]
    TE[lab04d.te] & FC[lab04d.fc] & IF[lab04d.if] --> M4[m4 + refpolicy macros] --> CM[checkmodule] --> PP[lab04d.pp]
  end
  PP -->|semodule -i| STORE[(policy store<br/>/var/lib/selinux/targeted)] -->|load_policy| KPOL[kernel policy]
  SEM[semanage port -a -t lab04d_port_t -p tcp 9404] --> STORE
  SD[systemd<br/>init_t] -->|execve lab04d_exec_t| TR{type_transition<br/>init_t lab04d_exec_t:process lab04d_t}
  TR --> D[lab04d<br/>lab04d_t]
  D -->|read| CONF[/etc/lab04d<br/>lab04d_conf_t/]
  D -->|create/write| ST[/var/lib/lab04d<br/>lab04d_var_lib_t/]
  D -->|append, after fix| LOG[/var/log/lab04d<br/>lab04d_log_t/]
  D -->|name_bind| P[tcp 9404<br/>lab04d_port_t]
  D -. read: always denied .-> SH[/etc/shadow<br/>shadow_t/]
```

`init_daemon_domain(lab04d_t, lab04d_exec_t)` expands to the three rules a domain transition needs, plus the attributes systemd relies on:

1. `allow init_t lab04d_exec_t:file { execute ... }`: init may execute the file.
2. `allow init_t lab04d_t:process transition`: init may move into the new domain.
3. `allow lab04d_t lab04d_exec_t:file entrypoint`: the file is a legal way into `lab04d_t`.
4. `type_transition init_t lab04d_exec_t:process lab04d_t`: the automatic transition rule.

It also marks `lab04d_t` as a `domain` and `daemon`, and `lab04d_exec_t` as an executable file type. Without the transition rule, the daemon would run as `unconfined_service_t` on Fedora: binaries in `bin_t` started by systemd get that domain, which is essentially unconfined.

## 5. Source code

| File | Role |
|---|---|
| [`src/lab04d.c`](src/lab04d.c) | About 120 lines. Reads its config, binds 127.0.0.1:9404, answers `ok`, writes a heartbeat, appends a log. With `probe_shadow=1` it tries `fopen("/etc/shadow")`. Built PIE + full RELRO + `_FORTIFY_SOURCE`. |
| [`src/lab04d.te`](src/lab04d.te) | Type declarations and rules. The three log rules start commented out (`#LAB04-STEP2`). |
| [`src/lab04d.fc`](src/lab04d.fc) | Path regexes mapped to the new types; `restorecon` applies them. |
| [`src/lab04d.if`](src/lab04d.if) | `lab04d_domtrans`, `lab04d_read_log` and `lab04d_tcp_connect`, for other modules (for example a log shipper) to call. |
| [`src/lab04d.service`](src/lab04d.service), [`src/lab04d.conf`](src/lab04d.conf) | Unit file (no systemd hardening, on purpose) and configuration. |
| [`src/Makefile`](src/Makefile) | Builds the binary, and `lab04d.pp` through `make -f /usr/share/selinux/devel/Makefile lab04d.pp`. |

The heart of `lab04d.te`:

```text
policy_module(lab04d, 1.0.0)
type lab04d_t;
type lab04d_exec_t;
init_daemon_domain(lab04d_t, lab04d_exec_t)
type lab04d_conf_t;     files_config_file(lab04d_conf_t)
type lab04d_var_lib_t;  files_type(lab04d_var_lib_t)
type lab04d_log_t;      logging_log_file(lab04d_log_t)
type lab04d_port_t;     corenet_port(lab04d_port_t)

allow lab04d_t self:tcp_socket create_stream_socket_perms;
corenet_tcp_bind_generic_node(lab04d_t)
allow lab04d_t lab04d_port_t:tcp_socket name_bind;
read_files_pattern(lab04d_t, lab04d_conf_t, lab04d_conf_t)
manage_files_pattern(lab04d_t, lab04d_var_lib_t, lab04d_var_lib_t)
#LAB04-STEP2 logging_search_logs(lab04d_t)
#LAB04-STEP2 append_files_pattern(lab04d_t, lab04d_log_t, lab04d_log_t)
#LAB04-STEP2 create_files_pattern(lab04d_t, lab04d_log_t, lab04d_log_t)
```

Note what is absent: no `capability` rules (the port is above 1024 and the daemon never needs root powers), no `files_read_etc_files` (which would expose every `etc_t` file), and no `dontaudit` on `shadow_t`, so the probe stays visible. A policy module cannot carry a `portcon` statement in this format, which is why the port number is bound with `semanage port`.

## 6. Configuration

- **Module priority.** `semodule -X 400 -i` installs at priority 400, the default for local modules. Distribution modules live at 100. A module with the same name at a higher priority overrides one at a lower priority, so `semodule -lfull` shows both.
- **Versioning.** Bump `policy_module(lab04d, x.y.z)` on every change. `semodule -lfull` then shows which version is loaded.
- **File contexts.** `lab04d.fc` entries end up in the policy's `file_contexts`. Check them with `matchpathcon /usr/local/sbin/lab04d` before installing files. Files created by the daemon inherit the directory's type because the parent directories are labeled; no `filetrans` rule is needed.
- **Unit file type.** `systemd_unit_file(lab04d_unit_file_t)` lets you write `lab04d_systemctl()`-style interfaces later and keeps the unit out of the generic `systemd_unit_file_t`.
- **Permissive domain while developing.** `semanage permissive -a lab04d_t` makes only this domain permissive and logs everything it would need. It is useful for a first pass, but must be removed (`-d`) before production. `verify.sh` checks that.

## 7. Execution commands

```bash
cd labs/lab-04-selinux-custom-policy
./run.sh --dry-run build
sudo ./run.sh build      # packages + make (binary and lab04d.pp)
sudo ./run.sh install    # semodule -i, semanage port, install, restorecon, start
sudo ./run.sh test       # transition, labels, a TCP request
sudo ./run.sh denials    # probe_shadow=1, ausearch, audit2allow review
sudo ./run.sh fix        # grant only the log rules, version 1.0.1
sudo ./verify.sh
```

The manual build and load, for reference:

```bash
cd src
make -f /usr/share/selinux/devel/Makefile lab04d.pp     # -> tmp/ and lab04d.pp
sudo semodule -i lab04d.pp
sudo semanage port -a -t lab04d_port_t -p tcp 9404
sudo restorecon -Rv /usr/local/sbin/lab04d /etc/lab04d /var/lib/lab04d /var/log/lab04d
sudo seinfo -t lab04d_t ; sudo sesearch -A -s lab04d_t
```

The review commands that `denials` runs, which should become a habit:

```bash
sudo ausearch -m AVC -ts recent -c lab04d --raw > avc.raw
audit2allow -w -i avc.raw      # explain: missing rule, boolean, or constraint
audit2allow    -i avc.raw      # raw rules: READ them, do not load them
audit2allow -R -i avc.raw      # same, rewritten as refpolicy interfaces
# what NOT to do:
#   ausearch -m AVC | audit2allow -M fixall && semodule -i fixall.pp
```

## 8. Expected output

These listings are reconstructed from the module and the AVC format. They were **not** recorded in a Fedora VM (see the verification log). Version strings and inode numbers will differ.

`run.sh test`:

```text
$ sh -c semodule -lfull | grep lab04d
400 lab04d            pp
$ ls -Z /usr/local/sbin/lab04d /etc/lab04d/lab04d.conf
system_u:object_r:lab04d_exec_t:s0 /usr/local/sbin/lab04d
system_u:object_r:lab04d_conf_t:s0 /etc/lab04d/lab04d.conf
$ sh -c ps -eZ | grep lab04d | grep -v grep
system_u:system_r:lab04d_t:s0      5120 ?        00:00:00 lab04d
$ sesearch -T -s init_t -t lab04d_exec_t -c process
type_transition init_t lab04d_exec_t:process lab04d_t;
$ talk to 127.0.0.1:9404
ok
```

`run.sh denials`, before the fix:

```text
lab04d: starting
lab04d: probe_shadow: /etc/shadow refused: Permission denied
lab04d: listening on 127.0.0.1:9404
type=AVC ... avc:  denied  { search } for  comm=lab04d name=log
  scontext=system_u:system_r:lab04d_t:s0 tcontext=system_u:object_r:var_log_t:s0 tclass=dir permissive=0
type=AVC ... avc:  denied  { read } for  comm=lab04d name=shadow
  scontext=system_u:system_r:lab04d_t:s0 tcontext=system_u:object_r:shadow_t:s0 tclass=file permissive=0
[lab] audit2allow -w : WHY each access was denied
	Was caused by:
		Missing type enforcement (TE) allow rule.
		You can use audit2allow to generate a loadable module to allow this access.
[lab] audit2allow    : raw allow rules it would add (REVIEW, do not load)
#============= lab04d_t ==============
allow lab04d_t shadow_t:file read;
allow lab04d_t var_log_t:dir search;
[lab] audit2allow -R : the same, as reference-policy interfaces
require {
	type lab04d_t;
}
#============= lab04d_t ==============
auth_read_shadow(lab04d_t)
logging_search_logs(lab04d_t)
```

The exact interface that `-R` picks for `shadow_t` depends on the installed policy (`auth_read_shadow` or similar) `[VERIFY: interface chosen by audit2allow -R on Fedora 43]`. Read it in `/usr/share/selinux/devel/include/system/authlogin.if`: it grants more than the single `read` that was denied.

After `run.sh fix`:

```text
$ tail -n 4 /var/log/lab04d/lab04d.log
1797240001 starting
1797240001 probe_shadow: /etc/shadow refused: Permission denied
1797240001 listening on 127.0.0.1:9404
$ sh -c semodule -lfull | grep lab04d
400 lab04d            pp
$ sesearch -A -s lab04d_t -t shadow_t
(no output: nothing is allowed)
```

## 9. Verification

```bash
sudo ./verify.sh
```

```text
[PASS] SELinux is enforcing
[PASS] module lab04d is loaded (semodule -l)
[PASS] lab04d_t is not a permissive domain
[PASS] /usr/local/sbin/lab04d is lab04d_exec_t
[PASS] tcp/9404 is lab04d_port_t
[PASS] daemon runs in lab04d_t (init_daemon_domain transition)
[PASS] daemon answers on 127.0.0.1:9404
[PASS] log file written (STEP2 rules loaded)
[PASS] policy grants lab04d_t nothing on shadow_t
[PASS] daemon never managed to open /etc/shadow

All checks passed.
```

To test the boundary yourself, try `sudo runcon -t lab04d_t /usr/local/sbin/lab04d` from a root shell. Whether `unconfined_t` may enter `lab04d_t` by hand is a policy question you can answer before trying: `sesearch -A -s unconfined_t -t lab04d_t -c process -p transition`. Only the systemd path is meant to be the way in.

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `make: /usr/share/selinux/devel/Makefile: No such file` | `selinux-policy-devel` not installed. | `dnf install selinux-policy-devel`. |
| `ERROR 'unknown interface corenet_port'` (or another macro) at build time | The interface does not exist in this policy version. | `grep -r 'interface(.corenet_port' /usr/share/selinux/devel/include` and pick the equivalent. |
| Daemon runs as `unconfined_service_t` | The binary is labeled `bin_t` (restorecon not run, or `.fc` regex wrong). | `matchpathcon /usr/local/sbin/lab04d`, then `restorecon -v`. |
| `semanage: Type lab04d_port_t is invalid` | Port mapping attempted before the module was loaded. | Run `semodule -i` first. |
| Service fails with `bind/listen ...: Permission denied` | Port not mapped, or mapped to another type. | `semanage port -l | grep 9404`. |
| No AVC although something fails | A `dontaudit` rule in the base policy hides it. | `semodule -DB`, reproduce, read, then `semodule -B`. |
| `audit2allow -R` prints `could not open interface info` | The sepolgen interface database is missing. | `sudo sepolgen-ifgen` (`run.sh` does it). |
| Denials on `syslogd_t` / journald sockets | The base policy does not cover the stdio stream for this domain. | Review them, then add the matching `logging_*` interface; do not use a raw `allow` `[VERIFY: whether Fedora's init_daemon_domain already covers journald stdio]`. |

## 11. Cleanup

```bash
sudo ./cleanup.sh --dry-run
sudo ./cleanup.sh         # service, files, port mapping, module; .te back to 1.0.0
labs/common/vm/destroy-vm.sh lab04    # on the host
```

The port mapping must be removed **before** the module: `lab04d_port_t` is defined by the module, and the policy store refuses to drop a type that a local customization still uses.

## 12. Security analysis

**Why blind `audit2allow` is dangerous.** `audit2allow` turns "what happened" into "what is allowed". It cannot tell a legitimate need from an attack:

- In this lab the `shadow_t` denial *is* the attack. Loading `audit2allow -M` output would have given a compromised daemon the password hashes, and the next run would have been silent.
- Rules are generated per **type**, not per path. "Read this one file" becomes "read every file of that type", for example every `etc_t` file.
- `-R` interfaces are often broader than the denial. Interfaces bundle related permissions, and some include `dontaudit` rules that hide future problems.
- Denials caused by **mislabeled files** produce rules that legitimize the wrong label. The correct fix is `restorecon` or a `.fc` entry (lab 03).
- Denials that a **boolean** already covers get duplicated as permanent local rules. `audit2allow -w` reports "boolean ... was set incorrectly" for exactly this case.
- Collected in permissive mode, the log contains the **whole chain** of accesses after the first denial, including everything an exploit did. Generate rules from that and you have written the attacker's policy.

The safe loop is: reproduce one behavior, read `audit2allow -w`, decide per line, encode it with the narrowest interface or a private type, bump the version and review the diff. Treat a policy module like code: in version control and peer-reviewed.

**What the module gives.** If `lab04d` is compromised, the attacker is confined to `lab04d_t`. It can read its config, write its state and log, accept on 9404, and nothing else. It cannot bind other ports, connect out, read home directories, execute shells (no `corecmd_exec_shell`) or touch other daemons' files. That is a much smaller blast radius than root with DAC alone.

**Limits.**

- Kernel exploits bypass SELinux.
- Anything granted is fully usable, for example log injection into its own log.
- `unconfined_t` administrators can still do anything; confining users needs `staff_u`/`sysadm_u` mappings (see [docs/05](../../docs/05-selinux/README.md)).
- A permissive domain left in place, or `semodule -DB` left on, silently weakens or blinds the system. `verify.sh` checks the former.

## 13. Further exercises

1. Generate a skeleton with `sepolicy generate --init /usr/local/sbin/lab04d` and diff it against `src/lab04d.te`. Which rules does the generator add that you would remove?
2. Add a `lab04d_admin` interface that lets a confined admin role (`sysadm_t`) manage the service and its files. Use `systemd_unit_file` and `admin_pattern`.
3. Replace the `/etc/shadow` probe with an outbound connection to 1.1.1.1:53. Which denial appears (`name_connect` on `dns_port_t`)? Would `corenet_tcp_connect_dns_port` be acceptable?
4. Write a CIL version of the module (`(type lab04d_t)` ...) and load it with `semodule -i lab04d.cil`. Compare the result with `semodule -c -E lab04d` output.
5. Add a tunable boolean `lab04d_can_probe` with `tunable_policy()` that would grant the shadow read, set it off, and confirm the rule is present but inactive with `sesearch -A -b lab04d_can_probe`.
6. Add systemd hardening from [lab 16](../lab-16-systemd-hardening/README.md) and check that SELinux and systemd sandboxing produce different, complementary denials.

See also: [docs/05 SELinux](../../docs/05-selinux/README.md), `../../examples/selinux/`, [lab 03](../lab-03-selinux-configure/README.md).

## Verification log

- `src/lab04d.c` compiled warning-free on the lab host (gcc, `-Wall -Wextra -Wformat=2 -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now`). It was not run.
- The `.te`/`.fc`/`.if` files follow the reference-policy conventions used by Fedora's `selinux-policy`. The module was **not compiled**: container runs were not permitted in this session, and the host has no `selinux-policy-devel`. First thing to check in the VM: `make -C src lab04d.pp`.
- `run.sh --dry-run <step>` and `cleanup.sh --dry-run` ran on the host. A real run was refused by the VM guard. The `fix` → `cleanup` sed round trip on `lab04d.te` was tested on a copy (identical result).
- Open items: `[VERIFY: module builds against Fedora 43 / Rocky 10 selinux-policy-devel (corenet_port, systemd_unit_file interfaces)]`; `[VERIFY: interface chosen by audit2allow -R on Fedora 43]`; `[VERIFY: sepolgen-ifgen packaged in policycoreutils-devel on Fedora 43 / Rocky 10]`; `[VERIFY: whether Fedora's init_daemon_domain already covers journald stdio]`; `[VERIFY: Debian path of the devel Makefile]`.

## References

- SELinux Notebook (modules, type enforcement, domain transitions, CIL): https://github.com/SELinuxProject/selinux-notebook
- Reference Policy (interfaces, `init_daemon_domain`): https://github.com/SELinuxProject/refpolicy
- Fedora `selinux-policy` sources: https://github.com/fedora-selinux/selinux-policy
- Red Hat, *Using SELinux* (RHEL 9), "Writing a custom SELinux policy": https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/writing-a-custom-selinux-policy_using-selinux
- audit2allow(1) source: https://github.com/SELinuxProject/selinux/blob/main/python/audit2allow/audit2allow.1
- semodule(8) source: https://github.com/SELinuxProject/selinux/blob/main/policycoreutils/semodule/semodule.8
