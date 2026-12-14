# Lab 14 — A restrictive seccomp filter: raw BPF and libseccomp, ERRNO vs KILL_PROCESS, audit, systemd

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (`SECCOMP_RET_KILL_PROCESS` and `SECCOMP_FILTER_FLAG_LOG` since 4.14) · **Distributions:** Debian 13 (recommended), Ubuntu 24.04 LTS, Fedora, Rocky Linux 9/10 · **Tools:** gcc, libseccomp ≥ 2.4 (2.6.0 on Debian 13), auditd (optional), systemd ≥ 247 · **Architectures:** x86_64, ARM64 · **Maturity:** stable · **Verified:** 2026-12-10 against docs.kernel.org (userspace-api/seccomp_filter), seccomp(2), seccomp_init(3), systemd.exec(5), runs on the lab host and in a Debian 13 container

**Lab card:** VM `debian13` (2 GiB RAM, 2 vCPUs) · 45 min · intermediate · SPEC §10, §15.3, §24 (lab 14) · `[LAB ONLY]` (the filter itself needs **no** privilege; root is used only for `runuser`, the audit log and `systemd-run`)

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

- Write a seccomp **allowlist** twice: as raw classic BPF (`struct sock_filter`), and with libseccomp. Both versions implement the same policy.
- Implement the **architecture check** correctly, including the x86_64 **x32** trap (same `AUDIT_ARCH_X86_64`, syscall numbers with bit 30 set).
- Filter on a syscall **argument**: allow `write()` only to file descriptors 1 and 2, using a full 64-bit comparison.
- Compare the default actions `SECCOMP_RET_ERRNO(EPERM)` and `SECCOMP_RET_KILL_PROCESS`, and see why "fail closed" versus "fail soft" is a design decision.
- Read the **SECCOMP audit records** (type 1326), and understand which actions are logged.
- Express the same idea with systemd's `SystemCallFilter=`, `SystemCallErrorNumber=`, `SystemCallArchitectures=` and `SystemCallLog=`.

## 2. Prerequisites

- VM: `labs/common/vm/create-vm.sh --distro debian13 --name lab14`, then `labs/common/vm/ssh-vm.sh lab14`.
- Packages: `sudo labs/common/install-toolchain.sh --group security-tools` installs `libseccomp-dev`/`libseccomp-devel`, `auditd`/`audit` and `strace`. Add a C compiler (section 3).
- Kernel: `CONFIG_SECCOMP=y`, `CONFIG_SECCOMP_FILTER=y`, and `CONFIG_AUDIT=y` for the records. All stock lab kernels qualify.
- The repository must be readable by the unprivileged demo user (`nobody` by default): `run.sh demo` runs the binaries as that user. If the checkout is in a 0700 home directory, copy the lab to `/tmp` or set `LKS_LAB14_USER=lab`.
- Background: [docs/13-seccomp](../../docs/13-seccomp/README.md), [../../examples/seccomp/](../../examples/seccomp/).

## 3. Required packages

| Distribution | Command |
|---|---|
| Debian 13 | `apt install gcc make libc6-dev libseccomp-dev pkg-config auditd` |
| Ubuntu 24.04 | `apt install gcc make libc6-dev libseccomp-dev pkg-config auditd` |
| Fedora | `dnf install gcc make glibc-devel libseccomp-devel pkgconf-pkg-config audit` |
| Rocky 9 / 10 | `dnf config-manager --set-enabled crb && dnf install gcc make glibc-devel libseccomp-devel pkgconf-pkg-config audit` (`libseccomp-devel` is in CRB `[VERIFY]`) |
| openSUSE Tumbleweed | `zypper install gcc make glibc-devel libseccomp-devel pkg-config audit` |
| Arch | `pacman -S gcc make libseccomp pkgconf audit` |

The raw variant needs only the kernel UAPI headers (`linux/seccomp.h`, `linux/filter.h`, `linux/audit.h`), which `libc6-dev`/`glibc-devel` pull in (`linux-libc-dev`/`kernel-headers`). `scmp_sys_resolver` (from the `seccomp` package on Debian/Ubuntu, `libseccomp-devel` on Fedora `[VERIFY]`) maps syscall names and numbers.

## 4. Architecture

```mermaid
flowchart TB
  P[child process<br/>after fork] -->|prctl PR_SET_NO_NEW_PRIVS| NNP[no_new_privs = 1]
  NNP -->|seccomp SECCOMP_SET_MODE_FILTER| F
  subgraph F[filter: classic BPF on struct seccomp_data]
    A{arch ==<br/>AUDIT_ARCH_X86_64?} -- no --> K1[KILL_PROCESS]
    A -- yes --> X{nr >= 0x40000000<br/>x32 ABI?} -- yes --> K1
    X -- no --> L{nr in allowlist?<br/>read close fstat newfstatat<br/>getpid rt_sigreturn exit exit_group} -- yes --> OK[ALLOW]
    L -- no --> W{nr == write<br/>and args0 in 1,2?} -- yes --> OK
    W -- no --> DEF[default action:<br/>ERRNO EPERM or KILL_PROCESS]
  end
  DEF -->|FLAG_LOG + actions_logged| AUD[audit type=1326<br/>auditd or kernel log]
  K1 --> AUD
```

Every syscall the task makes runs the filter on a `struct seccomp_data` (`nr`, `arch`, `instruction_pointer`, `args[6]`). The return value with the **highest precedence** across all stacked filters wins: `KILL_PROCESS > KILL_THREAD > TRAP > ERRNO > USER_NOTIF > TRACE > LOG > ALLOW`. Filters are inherited across `fork()` and `execve()` and can never be removed.

## 5. Source code

| File | Role |
|---|---|
| [`src/demo_common.h`](src/demo_common.h) | The test harness. Each scenario forks a child, installs the filter **in the child**, and calls `write(1)` (allowed), `write(5)` (not allowed: argument filter), `openat("/etc/hostname")` (not in the allowlist), and, for the x32 scenario, `syscall(0x40000000 | SYS_getpid)`. The parent inspects `waitpid()` status: `SIGSYS` means killed. Output uses only `write(2)` through `vsnprintf`, so the harness itself survives the filter. |
| [`src/seccomp_raw.c`](src/seccomp_raw.c) | Raw classic BPF: `BPF_LD|BPF_W|BPF_ABS` on `offsetof(struct seccomp_data, arch)`, a `BPF_JGE 0x40000000` x32 check, an `ALLOW(nr)` macro, and a 64-bit argument comparison done as two 32-bit loads (`ARG_HI`/`ARG_LO`, endian-aware). The default action is patched in at run time. `--log` sets `SECCOMP_FILTER_FLAG_LOG`. |
| [`src/seccomp_libseccomp.c`](src/seccomp_libseccomp.c) | `seccomp_init(SCMP_ACT_ERRNO(EPERM) or SCMP_ACT_KILL_PROCESS)`, `SCMP_FLTATR_ACT_BADARCH = KILL_PROCESS`, `seccomp_rule_add(... SCMP_A0(SCMP_CMP_EQ, 1))`. libseccomp generates the arch and x32 checks itself and sets `no_new_privs` (`SCMP_FLTATR_CTL_NNP`, default on). `--pfc` prints the generated pseudo filter code, and `--log` sets `SCMP_FLTATR_CTL_LOG`. |
| [`src/Makefile`](src/Makefile) | `make raw`, `make libseccomp`. Flags: `-Wall -Wextra -Werror -Wformat=2 -Wshadow -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now,-z,noexecstack`. |
| [`run.sh`](run.sh) | Steps `build`, `demo` (as `nobody`), `pfc`, `audit`, `systemd`, `all`. |

Why `PR_SET_NO_NEW_PRIVS` first: without it, only a task with `CAP_SYS_ADMIN` in its user namespace may install a filter. Otherwise an unprivileged user could install a filter, then exec a setuid binary and make its security-critical syscalls (for example `setuid()`) fail silently. With `no_new_privs`, `execve()` can no longer grant privileges (setuid bits and file capabilities are ignored), so the attack is impossible.

## 6. Configuration

Read-only kernel interfaces used by the lab:

| Path | Lab host value | Meaning |
|---|---|---|
| `/proc/sys/kernel/seccomp/actions_avail` | `kill_process kill_thread trap errno user_notif trace log allow` | Actions this kernel supports. |
| `/proc/sys/kernel/seccomp/actions_logged` | `kill_process kill_thread trap errno user_notif trace log` | Actions that **may** be logged. `allow` can never be logged. |
| `/proc/<pid>/status` → `Seccomp:` | `0` none, `1` strict, `2` filter | `Seccomp_filters:` counts stacked filters (5.9+). |

Logging rules (`kernel/seccomp.c`, `seccomp_log()`): `KILL_*` actions are logged whenever they are listed in `actions_logged`. `ERRNO`, `TRAP`, `TRACE` and `USER_NOTIF` are logged only if the filter was installed with `SECCOMP_FILTER_FLAG_LOG` **and** the action is listed. `SECCOMP_RET_LOG` is always logged if listed. With auditd running, records go to `/var/log/audit/audit.log`. Without it, they appear in the kernel log as `audit: type=1326`.

## 7. Execution commands

### 7.1 Scripted run

```bash
cd labs/lab-14-seccomp-filter
sudo ./run.sh all            # build, demo as nobody, pfc, audit records, systemd variants
./verify.sh                  # no root needed
sudo ./cleanup.sh
```

### 7.2 By hand, as an unprivileged user

```bash
make -C src
src/seccomp_raw
src/seccomp_libseccomp --log
src/seccomp_libseccomp --pfc | less
strace -f -e trace=write,openat src/seccomp_raw 2>&1 | grep -E 'EPERM|SIGSYS'
```

### 7.3 Audit records (root)

```bash
sudo ausearch -m SECCOMP -ts recent -i
sudo journalctl -k --grep 'type=1326' --since -10min     # without auditd
```

### 7.4 systemd equivalent (transient units, nothing written to /etc)

```bash
systemd-analyze syscall-filter @system-service | head
sudo systemd-run --quiet --wait --pipe -p DynamicUser=yes \
     -p SystemCallFilter=~uname -p SystemCallErrorNumber=EPERM /usr/bin/uname -r
sudo systemd-run --quiet --wait --pipe -p DynamicUser=yes -p SystemCallLog=uname \
     -p SystemCallFilter=~uname /usr/bin/uname -r          # killed: no ErrorNumber
```

In a unit file, the hardened equivalent of this lab's policy is:

```ini
[Service]
NoNewPrivileges=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
```

`SystemCallArchitectures=native` is systemd's arch check: it blocks the x32 and i386 ABIs on x86_64. Without `SystemCallErrorNumber=`, a denied call kills the process with `SIGSYS`. See [lab 16](../lab-16-systemd-hardening/README.md).

## 8. Expected output

Recorded on the lab host (Ubuntu 22.04, 6.8, x86_64), as an unprivileged user:

```text
$ src/seccomp_raw
seccomp_raw: classic BPF allowlist (no log flag)

[ERRNO(EPERM) default]
  child 2135273: write(1) allowed
  write(5, ...)       -> -1 (Operation not permitted)
  openat(/etc/hostname) -> -1 (Operation not permitted)
  child exited with status 0
  => PASS

[KILL_PROCESS default]
  child 2135274: write(1) allowed
  child terminated by signal 31 (Bad system call)
  => PASS

[x32 ABI under ERRNO default]
  child 2135275: write(1) allowed
  write(5, ...)       -> -1 (Operation not permitted)
  openat(/etc/hostname) -> -1 (Operation not permitted)
  child terminated by signal 31 (Bad system call)
  => PASS

3/3 scenarios passed
```

The libseccomp variant (Debian 13 container, libseccomp 2.6.0) also passes 3/3. Its pseudo filter code, trimmed:

```text
$ src/seccomp_libseccomp --pfc
# filter for arch x86_64 (3221225534)
if ($arch == 3221225534)
  # filter for syscall "newfstatat" (262) [priority: 65535]
  if ($syscall == 262)
    action ALLOW;
  ...
  # filter for syscall "write" (1) [priority: 65532]
  if ($syscall == 1)
    if ($a0.hi32 == 0)
      if ($a0.lo32 == 2)
        action ALLOW;
      if ($a0.lo32 == 1)
        action ALLOW;
  # default action
  action ERRNO(1);
# invalid architecture action
action KILL_PROCESS;
```

`3221225534` is `0xC000003E` = `AUDIT_ARCH_X86_64`. The audit record for the KILL scenario has this shape (fields from `audit_seccomp()`; values vary):

```text
type=SECCOMP msg=audit(...): auid=1000 uid=65534 gid=65534 ses=3 subj=... pid=4242 comm="seccomp_raw"
  exe="/tmp/lab-14-seccomp-filter/src/seccomp_raw" sig=31 arch=c000003e syscall=257 compat=0 ip=0x... code=0x80000000
```

`code=0x80000000` is `SECCOMP_RET_KILL_PROCESS`. With `--log`, ERRNO verdicts appear with `code=0x50001` (`SECCOMP_RET_ERRNO | EPERM`) and `sig=0`. The systemd step prints `uname: cannot get system name: Operation not permitted` for case 1 `[VERIFY: exact coreutils message in the VM]`. Case 2 ends with no output, because the unit's main process was killed by `SIGSYS`.

## 9. Verification

```bash
./verify.sh
```

It checks `CONFIG_SECCOMP_FILTER=y`, that `kill_process` and `user_notif` are available and that `kill_process` is logged, that the verify shell itself is **not** filtered (`Seccomp: 0`), that `seccomp_raw` is PIE with `BIND_NOW`, and that both self-tests pass. Inside a Docker container, the "not itself filtered" check fails as expected: Docker's default seccomp profile is already applied (`Seccomp: 2`). That is a useful illustration of filter stacking.

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `install_filter failed: Permission denied` (EACCES) | `no_new_privs` was not set and the caller lacks `CAP_SYS_ADMIN`. |
| `install_filter failed: Invalid argument` | Bad BPF (jump out of range, unknown flag), or a kernel without `SECCOMP_FILTER_FLAG_LOG` (< 4.14). |
| The x32 scenario does not die | The arch check is missing, or `CONFIG_X86_X32_ABI` is off. With x32 disabled, the syscall still reaches the filter, which is why the explicit check matters on every kernel. |
| Child killed in the ERRNO scenario | A syscall the harness needs is missing from the allowlist (glibc version differences, for example `fstat` vs `newfstatat`). Use `strace -f` or the audit record's `syscall=` field, and `scmp_sys_resolver <nr>`. |
| `runuser: failed to execute .../seccomp_raw: Permission denied` | `nobody` cannot traverse the checkout directory (section 2). |
| No `type=1326` records | auditd is down and the kernel log was rotated, `audit=0` is on the kernel command line, or ERRNO verdicts were installed without the log flag. |

## 11. Cleanup

```bash
./cleanup.sh --dry-run
sudo ./cleanup.sh            # make clean; there is no other state
```

Filters die with the processes that carry them. The systemd step used transient units, which disappear when they exit.

## 12. Security analysis

- **Allowlist, fail closed.** A denylist misses new syscalls (for example `io_uring_*`, `openat2`, `clone3`) and alternative ABIs. An allowlist with a `KILL_PROCESS` default fails closed. `ERRNO` is friendlier for programs that probe optional features (`clone3` → `ENOSYS` lets glibc fall back to `clone`), which is why systemd and container runtimes often return `ENOSYS` or `EPERM` instead of killing.
- **Arch and ABI checks are mandatory.** Without them, the same syscall number means a different syscall on another ABI (i386 via `int 0x80`, x32). libseccomp and `SystemCallArchitectures=native` handle this. Hand-written BPF must do it explicitly.
- **Argument filtering is shallow.** seccomp compares register values only. It cannot dereference pointers (paths, `struct` contents) without a TOCTOU race, so it cannot express "open only /etc/hostname". Use Landlock, LSMs or `SECCOMP_RET_USER_NOTIF` with a careful supervisor for that. See [docs/13-seccomp](../../docs/13-seccomp/README.md).
- **Thread coverage.** A filter applies to the calling thread and its future children. Use `SECCOMP_FILTER_FLAG_TSYNC` (libseccomp: `SCMP_FLTATR_CTL_TSYNC`) to apply it to all existing threads of a multithreaded process.
- **Not a sandbox alone.** seccomp reduces kernel attack surface, but the allowed syscalls still run with the process's full DAC/MAC rights. Combine it with namespaces, capabilities dropping, an LSM profile and systemd sandboxing.
- **Privilege.** None is needed. This is one of the few kernel security mechanisms an unprivileged application can apply to itself.

## 13. Further exercises

1. Add `SECCOMP_RET_USER_NOTIF` for `openat` and write a supervisor that allows only `/etc/hostname` (`seccomp_notify_receive()`/`seccomp_notify_respond()`). Explain why `SECCOMP_USER_NOTIF_FLAG_CONTINUE` must never be used as a security decision.
2. Use `SCMP_ACT_LOG` as the default action for a week in a staging environment, then build the allowlist from the audit records (`ausearch -m SECCOMP | aureport --syscall`-style counting).
3. Make the libseccomp filter multi-arch: `seccomp_arch_add(ctx, SCMP_ARCH_X86)` with its own rules, and check the `--pfc` output.
4. Write an OCI seccomp profile (JSON) with the same policy and run a container with it (`podman run --security-opt seccomp=profile.json`). See [lab 17](../lab-17-rootless-container/README.md).
5. Benchmark a tight `getpid()` loop with no filter, with a 10-rule filter and with a 300-rule filter, and compare with libseccomp's binary-tree optimization (`SCMP_FLTATR_CTL_OPTIMIZE=2`).

## Verification log

- Lab host (Ubuntu 22.04, kernel 6.8, gcc 11): `make -C src raw` built without warnings. `src/seccomp_raw` and `src/seccomp_raw --log` passed 3/3 as an unprivileged user (output in section 8). `actions_avail`/`actions_logged` were read on the host. Artifacts removed with `make clean`.
- Debian 13 container (`debian:trixie`, libseccomp-dev 2.6.0-2): both variants built, `seccomp_libseccomp` passed 3/3, and `--pfc` output was recorded. `verify.sh` passed every check except `CONFIG_SECCOMP_FILTER` (no `/boot/config` in a container) and "not itself filtered" (Docker's own seccomp profile), both expected. The container was removed afterwards.
- `run.sh --dry-run all` and `cleanup.sh --dry-run` ran on the host (rc=0). A real `run.sh build` refused to run (not a VM). `shellcheck -x` is clean.
- **Not run:** the `audit` and `systemd` steps (they need root and systemd as PID 1).
- Open items: `[VERIFY: libseccomp-devel repository on Rocky 9/10 (CRB)]`, `[VERIFY: coreutils uname error text]`, `[VERIFY: exact type=1326 field order on 6.12]`.

## References

- Kernel documentation, *Seccomp BPF (SECure COMPuting with filters)*: https://docs.kernel.org/userspace-api/seccomp_filter.html
- seccomp(2): https://man7.org/linux/man-pages/man2/seccomp.2.html
- prctl(2), `PR_SET_NO_NEW_PRIVS`: https://man7.org/linux/man-pages/man2/prctl.2.html
- Kernel documentation, *No New Privileges Flag*: https://docs.kernel.org/userspace-api/no_new_privs.html
- libseccomp: https://github.com/seccomp/libseccomp and seccomp_init(3): https://man7.org/linux/man-pages/man3/seccomp_init.3.html
- systemd.exec(5), *System Call Filtering*: https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#System%20Call%20Filtering
- Kernel source, `kernel/seccomp.c` (v6.12): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/seccomp.c?h=v6.12
- Linux Audit, record types (`AUDIT_SECCOMP` = 1326): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/uapi/linux/audit.h?h=v6.12
