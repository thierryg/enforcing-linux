# Lab 16 — Harden a systemd service and measure it with `systemd-analyze security`

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (`ProtectProc=` needs ≥ 5.8, `IPAddressDeny=` needs cgroup v2 + BPF) · **Distributions:** Debian 13 (systemd 257, recommended), Ubuntu 24.04 LTS (255), Fedora (current), Rocky Linux 9 (252) / 10 · **Tools:** systemd, systemd-analyze, python3, curl, util-linux `nsenter` · **Architectures:** x86_64, ARM64 · **Maturity:** stable · **Verified:** 2026-12-10 against systemd.exec(5), systemd.resource-control(5), systemd-analyze(1), and runs of `systemd-analyze security --offline=true` with systemd 257 (Debian 13 container) and systemd 249 (lab host)

**Lab card:** VM `debian13` (2 GiB RAM, 2 vCPUs) · 45 min · beginner–intermediate · SPEC §15.3, §8, §24 (lab 16) · `[LAB ONLY]` `[ROOT REQUIRED: installing units in /etc/systemd/system]`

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

- Start from a typical **unhardened** service (root, all capabilities, the whole filesystem) and measure its exposure with `systemd-analyze security`.
- Harden it **without editing the vendor unit**, through a drop-in in `/etc/systemd/system/<unit>.d/`. The drop-in uses every directive listed in SPEC §15.3: `NoNewPrivileges`, `PrivateTmp`, `PrivateDevices`, `ProtectSystem`, `ProtectHome`, `ProtectKernel{Tunables,Modules,Logs}`, `ProtectControlGroups`, `RestrictAddressFamilies`, `RestrictNamespaces`, `RestrictSUIDSGID`, `SystemCallFilter`, `SystemCallArchitectures`, `CapabilityBoundingSet`, `AmbientCapabilities`, `ReadOnlyPaths`/`InaccessiblePaths`, `MemoryDenyWriteExecute`, `RestrictRealtime` and `LockPersonality`, plus `DynamicUser`, `PrivateUsers`, `ProtectProc` and IP/device/resource limits.
- Prove from **outside** the service that the settings are enforced: `/proc/PID/status`, namespaces, and its private mount view.
- Use `systemd-analyze security --offline=true --threshold=N` as an unprivileged **CI gate** on unit files.

## 2. Prerequisites

- VM: `labs/common/vm/create-vm.sh --distro debian13 --name lab16`, then `labs/common/vm/ssh-vm.sh lab16`. Repeat on `rocky9` to see an older systemd (252).
- cgroup v2 (the default on all lab distributions) for `IPAddressDeny=`, `DevicePolicy=`, `MemoryMax=` and `TasksMax=`.
- Background: [docs/16-userspace-hardening](../../docs/16-userspace-hardening/README.md) (systemd section), [docs/08-rbac-mac-capabilities](../../docs/08-rbac-mac-capabilities/README.md), [../../examples/systemd/](../../examples/systemd/), and [lab 14](../lab-14-seccomp-filter/README.md) for the seccomp behind `SystemCallFilter=`.

## 3. Required packages

| Distribution | Command | systemd |
|---|---|---|
| Debian 13 | `apt install systemd python3 curl util-linux` | 257 |
| Ubuntu 24.04 | `apt install systemd python3 curl util-linux` | 255 |
| Fedora | `dnf install systemd python3 curl util-linux` | current |
| Rocky 9 | `dnf install systemd python3 curl util-linux` | 252 |
| Rocky 10 | as Rocky 9 | 257 `[VERIFY]` |
| openSUSE Tumbleweed | `zypper install systemd python3 curl util-linux` | current |
| Arch | `pacman -S systemd python curl util-linux` | current |

All of these are installed by default on the cloud images, except possibly `curl` on minimal images. The offline analysis (`--offline`, `--root`, `--threshold`, `--security-policy`) needs **systemd ≥ 250**. Ubuntu 22.04 (249) does not have it.

## 4. Architecture

```mermaid
flowchart LR
  subgraph FILES["/etc/systemd/system/"]
    U[lks-demo.service<br/>baseline: root, no sandbox]
    D[lks-demo.service.d/<br/>50-lks-hardening.conf]
  end
  U & D -->|daemon-reload: merged unit| PID1[systemd PID 1]
  PID1 -->|fork, set up sandbox, exec| SVC
  subgraph SVC[python3 -m http.server 127.0.0.1:8016]
    ID[DynamicUser: transient UID<br/>PrivateUsers: own userns]
    MNT[own mount ns: ProtectSystem=strict<br/>ProtectHome, PrivateTmp, PrivateDevices<br/>InaccessiblePaths /etc/ssh /root]
    SEC[NoNewPrivs=1, CapBnd=0<br/>seccomp: @system-service minus @privileged @resources<br/>native ABI only, MDWE, personality locked]
    CG[cgroup: TasksMax=32, MemoryMax=128M<br/>IPAddressAllow=localhost, DevicePolicy=closed]
  end
  SA[systemd-analyze security] -->|reads unit properties| PID1
  OFF[systemd-analyze security --offline=true --root=STAGING] -->|reads files only, no root| FILES
```

`systemd-analyze security` does not test the running process. It scores the unit's **configuration**: each setting has a weight, and the overall exposure ranges from 0.0 (fully locked down) to 10.0 (nothing set). The result tells you what is configured, not that the service still works. Always check both (sections 8 and 9).

## 5. Source code

| File | Role |
|---|---|
| [`src/lks-demo.service`](src/lks-demo.service) | The baseline unit: `ExecStart=/usr/bin/python3 -m http.server --bind 127.0.0.1 --directory /srv/lks-demo 8016`, with no sandboxing at all. |
| [`src/50-lks-hardening.conf`](src/50-lks-hardening.conf) | The hardening drop-in, grouped as identity, privileges, filesystem view, kernel interfaces, process and namespace restrictions, network, system calls, devices and resource limits. Each directive is documented in systemd.exec(5) or systemd.resource-control(5). |
| [`run.sh`](run.sh) | Steps `baseline`, `harden`, `probe`, `all`, and the unprivileged `offline`, which needs no VM and changes nothing. |
| [`verify.sh`](verify.sh) | 13 read-only checks on the running service. |
| [`cleanup.sh`](cleanup.sh) | Stops the service and removes the unit, the drop-in, `/srv/lks-demo` and the score file. |

## 6. Configuration

The directives that matter most, and why each one is safe for this service:

| Group | Directive(s) | Effect | Why it does not break the demo |
|---|---|---|---|
| Identity | `DynamicUser=yes` | Transient UID/GID allocated at start, released at stop. Implies `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=yes`, `RemoveIPC=yes`, `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes`. | The service writes nothing and only reads world-readable files. |
| Privileges | `CapabilityBoundingSet=` (empty), `AmbientCapabilities=`, `NoNewPrivileges=yes` | No capability can ever be gained, not even through setuid binaries or file capabilities. | Port 8016 > 1023: no `CAP_NET_BIND_SERVICE` needed. |
| Filesystem | `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ReadOnlyPaths=/srv/lks-demo`, `InaccessiblePaths=-/etc/ssh -/root`, `UMask=0077` | Whole tree read-only, home directories and SSH keys hidden, private `/tmp` and minimal `/dev`. The `-` prefix ignores missing paths. | The document root is readable. |
| Kernel | `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible`, `ProcSubset=pid` | `/proc/sys` and `/sys` read-only, no module loading, no `/dev/kmsg`, other users' processes invisible, `/proc` limited to process directories. | Python's HTTP server uses none of these. |
| Processes | `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `PrivateUsers=yes`, `KeyringMode=private` | No new namespaces, no realtime scheduling, no `personality()` changes (for example `READ_IMPLIES_EXEC`), no W+X memory, own user namespace. | CPython does not JIT-compile code. `MemoryDenyWriteExecute` would break JIT runtimes (Node.js, Java, LuaJIT, PCRE JIT). |
| Network | `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `IPAddressDeny=any`, `IPAddressAllow=localhost` | No raw, netlink or packet sockets. A cgroup BPF filter drops all traffic except to and from loopback. | It listens on 127.0.0.1 only. |
| Syscalls | `SystemCallArchitectures=native`, `SystemCallFilter=@system-service`, `SystemCallFilter=~@privileged @resources`, `SystemCallErrorNumber=EPERM` | The allowlist group systemd maintains for typical services, minus privileged and resource-control ones. Denied calls return `EPERM` instead of killing. | Verified in the VM, not on the host `[VERIFY]`. |
| Devices and limits | `DevicePolicy=closed`, `TasksMax=32`, `MemoryMax=128M` | Only pseudo-devices (`/dev/null`, `/dev/zero`, `/dev/urandom`…), and fork-bomb and memory-exhaustion containment. | — |

Minimum systemd versions for the lab distributions: `ProtectClock`, `ProtectKernelLogs` (245), `ProtectProc`, `ProcSubset` (247), and `ProtectHostname` (242). All of them are available on Rocky 9 (252). Unknown directives are only warned about (`Unknown key name ... ignoring`), so check `journalctl -b -u lks-demo` on older systems.

## 7. Execution commands

### 7.1 In the VM (root)

```bash
cd labs/lab-16-systemd-hardening
sudo ./run.sh baseline       # install, start, score
sudo ./run.sh harden         # add the drop-in, restart, score
sudo ./run.sh probe          # look at the sandbox from outside
sudo ./verify.sh             # default threshold 3.0; e.g. ./verify.sh 1.5
sudo ./cleanup.sh
```

Useful manual commands:

```bash
systemd-analyze security                         # every loaded service, sorted table
systemd-analyze security lks-demo.service        # per-setting table, ✗/✓ and exposure contribution
systemctl show lks-demo -p ProtectSystem -p NoNewPrivileges -p CapabilityBoundingSet -p DropInPaths
systemd-analyze syscall-filter @system-service @privileged
systemd-run --wait --pipe -p ProtectSystem=strict -p DynamicUser=yes touch /usr/x   # try a setting in seconds
systemd-analyze verify /etc/systemd/system/lks-demo.service
```

### 7.2 Offline, as a normal user (any host with systemd ≥ 250)

```bash
./run.sh offline
# manual equivalent:
R=$(mktemp -d); mkdir -p $R/etc/systemd/system/lks-demo.service.d
cp src/lks-demo.service $R/etc/systemd/system/
systemd-analyze security --offline=true --root=$R lks-demo.service | tail -n1
cp src/50-lks-hardening.conf $R/etc/systemd/system/lks-demo.service.d/
systemd-analyze security --offline=true --root=$R --threshold=20 lks-demo.service; echo "exit=$?"
rm -rf "$R"
```

`--threshold=N` compares N with the overall exposure × 10, and exits non-zero when the exposure is higher. Use it in CI to reject units that regress. Use `--root=` (or `--image=`) to stage files: an offline run on a bare unit path **also merges drop-ins** from the host's `/etc/systemd/system/<name>.d/`, which can silently skew results (observed while testing this lab).

## 8. Expected output

Offline scores, **recorded** with systemd 257 (Debian 13 container) as user `nobody`:

```text
$ ./run.sh offline
== baseline (unit file only)
→ Overall exposure level for lks-demo.service: 9.4 UNSAFE :-{
== hardened (unit + drop-in)
→ Overall exposure level for lks-demo.service: 0.9 SAFE :-}
== remaining exposure items
✗ RootDirectory=/RootImage=
✗ RestrictAddressFamilies=~AF_UNIX
✗ RestrictAddressFamilies=~AF_(INET|INET6)
✗ PrivateNetwork=
✗ DeviceAllow=
✗ IPAddressDeny=
== CI gate --threshold=20: PASS
```

The remaining items are inherent to a network service. It needs `AF_INET`, cannot use `PrivateNetwork=` (that would remove the loopback it serves on, unless it is socket-activated), and runs from the host root. `IPAddressDeny=` is flagged because an allow list (localhost) exists.

On the lab host (systemd 249):

```text
$ ./run.sh offline
[lab] ERROR: systemd 249: --offline/--root/--threshold need systemd >= 250
$ systemd-analyze security --offline=true lks-demo.service
systemd-analyze: unrecognized option '--offline=true'
```

Online run in the VM (expected; the online scores can differ slightly from the offline ones, because PID 1 applies implied settings, for example those implied by `DynamicUser=`):

```text
$ sudo ./run.sh all
lab 16 OK
→ Overall exposure level for lks-demo.service: 9.6 UNSAFE :-{      [VERIFY: exact online baseline]
lab 16 OK
→ Overall exposure level for lks-demo.service: 0.9 SAFE :-}        [VERIFY: exact online value]
== identity:   lks-demo 61234 61234
== /proc/2345/status:
NoNewPrivs:     1
Seccomp:        2
Seccomp_filters: 3
CapInh: 0000000000000000
CapPrm: 0000000000000000
CapEff: 0000000000000000
CapBnd: 0000000000000000
CapAmb: 0000000000000000
== namespaces differing from PID 1:
   mnt
   user
   uts
== inside its mount namespace (as root, so only mounts can stop us):
   ls -A /root      ->
   ls /etc/ssh      ->
   touch /usr/x     -> touch: cannot touch '/usr/lks-x': Read-only file system
   ls /dev | wc -l  -> 13
   mounts of /tmp   -> /dev/vda1[/tmp/systemd-private-...-lks-demo.service-.../tmp] ext4
```

`ls /root` and `ls /etc/ssh` print nothing: `InaccessiblePaths=` over-mounts them with an empty, mode-0000 node. Root in the host namespace can traverse that, but there is nothing to see. The dynamic UID is from the 61184–65519 range. `mnt` comes from the filesystem settings, `user` from `PrivateUsers=` and `uts` from `ProtectHostname=` `[VERIFY: exact namespace list and Seccomp_filters count on systemd 257]`.

## 9. Verification

```bash
sudo ./verify.sh          # threshold 3.0
```

Checks: the unit is active and the drop-in is loaded (`DropInPaths`); the service answers `lab 16 OK`; the exposure is ≤ the threshold; the main process is not UID 0; `NoNewPrivs: 1`; `Seccomp: 2`; `CapEff` and `CapBnd` are all zeros; it has a private mount and user namespace; and `ProtectSystem=strict`, `MemoryDenyWriteExecute=yes` and `SystemCallArchitectures=native` appear in `systemctl show`.

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `harden` fails, `status=31/SYS` in `systemctl status` | A filtered syscall killed the process. That can happen only if `SystemCallErrorNumber=` was removed. Find the call with `journalctl -k --grep type=1326` or temporarily `SystemCallLog=~@system-service`, then adjust the filter. |
| `status=226/NAMESPACE` | A mount-namespace setting could not be applied. A path in `ReadOnlyPaths=`/`InaccessiblePaths=` does not exist (prefix it with `-`), or the kernel lacks a feature. |
| `status=217/USER` | `DynamicUser=` could not allocate a UID (nss-systemd missing from `/etc/nsswitch.conf` on very old systems). |
| curl times out after `harden` | The `IPAddressAllow=` rules. The client must use 127.0.0.1 or ::1. Check that cgroup v2 and BPF are available (`systemctl show -p IPAccounting`). |
| Python fails with `PermissionError` on start | `ProtectHome=yes` or `ProtectSystem=strict` hides or freezes a path it needs. Move content to `/srv`, or add `ReadWritePaths=`/`StateDirectory=`. |
| `Unknown key name 'ProtectProc'` | systemd < 247. The setting is ignored: upgrade, or accept the reduced protection. |
| Score unchanged after editing | Missing `systemctl daemon-reload`, or the drop-in is not named `*.conf`. |
| `--offline` unsupported | systemd < 250 (Ubuntu 22.04: 249). Run it in the VM or in a newer container. |

## 11. Cleanup

```bash
sudo ./cleanup.sh --dry-run
sudo ./cleanup.sh            # disable --now, rm unit + drop-in, daemon-reload, reset-failed, rm /srv/lks-demo /root/lks-lab16
```

`DynamicUser=` leaves no account and no files behind. The private `/tmp` is removed when the service stops.

## 12. Security analysis

- **Configuration, not proof.** The exposure score is a weighted checklist. A 0.9 does not mean "secure": the service's own bugs still run with whatever access remains (here, read access to `/srv/lks-demo` and loopback networking). A low score with a broken service is worse than useless. Test the function (`verify.sh`) together with the score.
- **Layering.** The drop-in combines four independent kernel mechanisms: credentials and capabilities, namespaces (mount, user, IPC, UTS), seccomp-bpf and cgroup BPF. A bypass of one (for example a seccomp gap) does not lift the others. Add an LSM profile (SELinux type or AppArmor profile) for MAC on top. See [lab 05](../lab-05-apparmor-configure/README.md) and [lab 03](../lab-03-selinux-configure/README.md).
- **What PID 1 cannot protect.** The settings apply at exec time to the service and its children. They do not protect against a compromised PID 1, a root user outside the service (who can `nsenter` the service, as `probe` shows), or kernel vulnerabilities reachable through the allowed syscalls.
- **Drop-ins as policy.** Hardening in `/etc/systemd/system/<unit>.d/` survives package upgrades and can be deployed fleet-wide by configuration management. The `--offline --threshold` gate stops regressions in CI.
- **Pitfalls:** `MemoryDenyWriteExecute=yes` breaks JITs. `PrivateDevices=yes` breaks services that need hardware. `PrivateUsers=yes` conflicts with services that must own files as a real UID. `RestrictAddressFamilies=` without `AF_NETLINK` breaks services that query interfaces. Harden iteratively, one group at a time.
- **Least privilege:** the `CapabilityBoundingSet=` empty plus `DynamicUser=yes` pattern is the default to aim for. Grant a capability only with a written reason, for example `CAP_NET_BIND_SERVICE` for port 80, or better, use socket activation.

## 13. Further exercises

1. Convert the service to **socket activation** (`lks-demo.socket` with `ListenStream=127.0.0.1:8016`), then add `PrivateNetwork=yes`. The service receives the socket from PID 1 and has no network of its own. Compare the scores.
2. Write a custom `--security-policy=policy.json` that weights `PrivateNetwork` lower for network daemons, and gate it with `--threshold`.
3. Apply the same approach to a real daemon in the VM (for example `nginx` or `chronyd`): start with `systemd-analyze security <unit>`, add one group of directives at a time, and keep a log of what broke.
4. Replace `SystemCallFilter=@system-service` with an allowlist generated from observed syscalls (`SystemCallLog=` or `strace -fc`), and compare the result with the seccomp policy of [lab 14](../lab-14-seccomp-filter/README.md).
5. Add `RootDirectory=` or `RootImage=` with a minimal tree, or a portable service, to remove the `RootDirectory=/RootImage=` finding.
6. Compare `systemd-run -p ...` sandboxing with bubblewrap and firejail for the same command (SPEC §9).

## Verification log

- Debian 13 container (`debian:trixie`, systemd 257.13-1~deb13u1): `run.sh offline`, run as `nobody`, produced the scores in section 8 (baseline 9.4 UNSAFE, hardened 0.9 SAFE, `--threshold=20` passed for hardened and failed with exit 1 for baseline). Observed: an offline analysis of a unit **path** merges drop-ins from the host's `/etc/systemd/system/<name>.d/`, hence the `--root=` staging directory in `run.sh`. The container was removed afterwards.
- Lab host (Ubuntu 22.04, systemd 249): `systemd-analyze security --offline=true` → `unrecognized option '--offline=true'`. `run.sh offline` stops with a clear message.
- `run.sh --dry-run all` and `cleanup.sh --dry-run` ran on the host (rc=0). A real `run.sh baseline` refused to run (not a VM). `shellcheck -x` is clean.
- **Not run:** the online steps (`baseline`, `harden`, `probe`, `verify.sh`) need systemd as PID 1 in a VM. The values in section 8 marked `[VERIFY]` are expectations.
- Open items: `[VERIFY: online exposure values on Debian 13]`, `[VERIFY: python3 http.server runs under SystemCallFilter=~@resources on all lab distributions]`, `[VERIFY: namespace list printed by probe]`, `[VERIFY: Rocky 10 systemd version]`.

## References

- systemd.exec(5): https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html
- systemd.resource-control(5): https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html
- systemd-analyze(1), `security`, `--offline`, `--threshold`, `--security-policy`: https://www.freedesktop.org/software/systemd/man/latest/systemd-analyze.html
- systemd, *Dynamic Users with systemd* (Lennart Poettering): https://0pointer.net/blog/dynamic-users-with-systemd.html
- systemd NEWS (version history of each directive): https://github.com/systemd/systemd/blob/main/NEWS
- Kernel documentation, *proc* (`hidepid=`, `subset=pid` behind `ProtectProc=`/`ProcSubset=`): https://docs.kernel.org/filesystems/proc.html
- ANSSI, *Recommandations de configuration d'un système GNU/Linux* (service hardening): https://cyber.gouv.fr/publications/recommandations-de-securite-relatives-un-systeme-gnulinux
