# Restrictive seccomp profiles: OCI JSON and systemd

| Service | OCI profile (runc/crun: Docker, Podman, containerd, CRI-O, Kubernetes) | systemd equivalent | Runtime-tested on lab host |
|---|---|---|---|
| Custom daemon (reference `echod`) | [`oci/custom-daemon.json`](oci/custom-daemon.json) | [`systemd/custom-daemon.service`](systemd/custom-daemon.service) | **yes**: Docker 25.0.3/runc (with and without `no-new-privileges`), systemd 249 user manager, native loader |
| Container baseline | [`oci/container-baseline.json`](oci/container-baseline.json) | [`systemd/container-workload.service`](systemd/container-workload.service) | **yes**: Docker with `debian:trixie` (`sh`, `ls`, `perl`, `apt-get --version` work; `unshare -U` denied); systemd group set via `systemd-run --user` |
| nginx | [`oci/nginx.json`](oci/nginx.json) | [`systemd/nginx.service.d/50-seccomp.conf`](systemd/nginx.service.d/50-seccomp.conf) | no (static validation, libseccomp compile, `systemd-analyze verify`) |
| PostgreSQL | [`oci/postgresql.json`](oci/postgresql.json) | [`systemd/postgresql.service.d/50-seccomp.conf`](systemd/postgresql.service.d/50-seccomp.conf) | no (same) |
| DNS: Unbound (BIND notes) | [`oci/unbound.json`](oci/unbound.json) | [`systemd/unbound.service.d/50-seccomp.conf`](systemd/unbound.service.d/50-seccomp.conf) | no (same) |
| OpenSSH sshd | [`oci/sshd.json`](oci/sshd.json) | [`systemd/ssh.service.d/50-seccomp.conf`](systemd/ssh.service.d/50-seccomp.conf) | no (same) |

> **Status of the untested profiles.** The nginx, PostgreSQL, Unbound and sshd profiles are engineered allowlists built from the services' known syscall usage. They are **not** runtime-verified against the daemons, which were not installed on the lab host. Treat them as a reviewed starting point. Before enforcing, run each one with `"defaultAction": "SCMP_ACT_LOG"` under real load and fold the logged syscalls in (see *Workflow* below). `[UNVERIFIED: runtime completeness of nginx/postgresql/unbound/sshd profiles]`

## Files

- `gen_oci_profiles.py` is the single source of truth for the OCI profiles. It defines audited building blocks (`RUNTIME_BASE`, `EVENTS`, `NET_SERVER`, `FS_WRITE`, `PROCESS`, `CREDS`, `SYSV_IPC`, `RUNC_INIT`) and the argument-filtered rules (`socket` domains, `clone` without namespace flags, `clone3`→`ENOSYS`, `personality`, W^X `mprotect`, `ioctl` allowlists).
- `validate_profiles.py` runs static checks (structure, syscall names against `asm/unistd_64.h`, duplicates, libseccomp pitfalls) and dynamic checks (it compiles every rule with the system's `libseccomp.so.2` through ctypes; no -dev package needed). With `--run PROFILE -- cmd` it loads a profile into the current process like runc does and execs `cmd`.
- `custom-daemon/echod.c` is a small epoll echo server whose syscall footprint is documented, so the custom-daemon profiles can be tested end to end.

```console
$ make -C custom-daemon
$ python3 gen_oci_profiles.py
$ python3 validate_profiles.py --unistd /usr/src/linux-headers-$(uname -r)/arch/x86/include/generated/uapi/asm/unistd_64.h
container-baseline.json      ok
    compiled to 555 cBPF instructions for 2 arch(es)
    rule 0: 'futex_waitv' unknown on all listed arches (skipped, as runc does)
    rule 0: 'set_mempolicy_home_node' unknown on all listed arches (skipped, as runc does)
custom-daemon.json           ok
    compiled to 281 cBPF instructions for 2 arch(es)
...
```

The `futex_waitv` warning is real. libseccomp 2.5.3 (Ubuntu 22.04) predates it, so runc on that host cannot allow it either. A program calling it gets the default action (`EPERM`). That is harmless for programs that fall back, but it shows that **the libseccomp version caps what a profile can express**.

## Applying the profiles

| Runtime | How |
|---|---|
| Docker | `docker run --security-opt seccomp=/path/nginx.json --security-opt no-new-privileges --cap-drop ALL …` |
| Podman | `podman run --security-opt seccomp=/path/nginx.json …` (default profile: `/usr/share/containers/seccomp.json`) |
| Kubernetes (≥ 1.19 GA field; `RuntimeDefault` by default only with `--seccomp-default`, GA in 1.27) | copy the JSON to `/var/lib/kubelet/seccomp/profiles/` on every node, then `securityContext: { seccompProfile: { type: Localhost, localhostProfile: profiles/nginx.json } }` |
| containerd / CRI-O directly | same Kubernetes field; `ctr run --seccomp-profile` for containerd |
| systemd | copy the drop-in to `/etc/systemd/system/<unit>.service.d/`, then `systemctl daemon-reload && systemctl restart <unit>` |

`[VERIFY: Kubernetes versions — seccompProfile field GA 1.19; SeccompDefault GA 1.27]`

## Finding: what runc itself needs (lab-host measurement)

runc loads the filter in `runc:[2:INIT]`. Without `no-new-privileges`, loading a filter is a privileged operation, so runc has to do it **before** it finishes setting up the process. The calls it makes afterwards then run under the profile. With a `SCMP_ACT_LOG` copy of `custom-daemon.json` (Docker 25.0.3), `journalctl -k` showed `capget` (125), `prctl` (157) and `chdir` (80) from `runc:[2:INIT]`. An enforcing run with `--user 65534:65534` then failed with `unable to setup user: setgroups: operation not permitted`. With `--security-opt no-new-privileges` runc loads the filter just before `execve(2)` and needed **none** of them. The generator therefore adds a separate rule:

```json
{ "names": ["capget","capset","chdir","prctl","setgid","setgroups","setresgid","setresuid","setuid"],
  "action": "SCMP_ACT_ALLOW", "comment": "runc init (only needed without no-new-privileges)" }
```

Prefer running with `no-new-privileges` (Kubernetes: `allowPrivilegeEscalation: false`). You can then delete that rule from daemon profiles that do not change credentials themselves. Observed under Docker: the container's `/proc/1/status` shows `NoNewPrivs: 0` and `Seccomp: 2` unless `no-new-privileges` is requested.

## OCI to systemd mapping

| Concern | OCI JSON rule | systemd directive (implemented with seccomp unless noted) |
|---|---|---|
| Syscall allowlist | `defaultAction: SCMP_ACT_ERRNO` + `names` | `SystemCallFilter=@group name …` (allowlist; `@default` is implicit) |
| Subtract from a group | — (list explicitly) | `SystemCallFilter=~@mount …` |
| Deny errno | `defaultErrnoRet` / `errnoRet` | `SystemCallErrorNumber=EPERM` |
| Architecture check, no 32-bit ABIs | `architectures: [SCMP_ARCH_X86_64, SCMP_ARCH_AARCH64]` | `SystemCallArchitectures=native` |
| Socket families | `socket` with `args[0] == AF_*` | `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` |
| No namespaces | `clone` with `MASKED_EQ 0x7E020000 == 0`, no `unshare`/`setns`, `clone3`→`ENOSYS` | `RestrictNamespaces=yes` |
| W^X | `mprotect` with `MASKED_EQ PROT_EXEC == 0` (and no `PROT_EXEC` `mmap` of anonymous memory, which OCI cannot express cleanly) | `MemoryDenyWriteExecute=yes` |
| personality | `personality` with allowed values | `LockPersonality=yes` |
| Realtime scheduling | omit `sched_setscheduler`/`sched_setattr` | `RestrictRealtime=yes` |
| setuid/setgid bits | — | `RestrictSUIDSGID=yes` |
| Logging during roll-out | `defaultAction: SCMP_ACT_LOG` | `SystemCallLog=` (systemd ≥ 247) |
| Capabilities | (runtime option `--cap-drop`, not seccomp) | `CapabilityBoundingSet=`, `AmbientCapabilities=` |
| no_new_privs | (runtime option) | `NoNewPrivileges=yes` (implied by `SystemCallFilter=` for user services and for services without `CAP_SYS_ADMIN`) |

systemd installs **one filter per feature**. On the lab host the `custom-daemon` settings produced `Seccomp_filters: 17` in `/proc/<pid>/status`, whereas runc compiles a single filter (`Seccomp_filters: 1`).

`@system-service` in systemd 249 still contains `userfaultfd`, `kcmp`, `name_to_handle_at`, `@keyring` and, through `@aio`, `io_uring_setup/enter/register`. Every drop-in here subtracts them explicitly.

## Per-service notes

**Custom daemon.** This is the model for in-house services. Measure the real footprint (`strace -f -c -o trace ./daemon`), then remember that the **dynamic loader runs under the filter**: runc and systemd install it just before `execve`, so `openat`, `newfstatat`, `mmap`, `mprotect`, `pread64` and `arch_prctl` are required even when the daemon never opens a file. The profile allows no `clone`/`fork`/`execve` beyond the initial exec. Under it, `/bin/sh` cannot even create a pipe ("Pipe call failed" under systemd, "Cannot fork" under the OCI profile, both observed). Code execution inside the daemon therefore cannot spawn tools.

**nginx.** The master forks workers (`clone` without namespace flags) and switches their UID/GID (`setuid`/`setgid`/`setgroups`, so it keeps `CREDS`). It uses `epoll`, `sendfile`, `accept4`, `ioctl(FIONBIO)` and optionally Linux native AIO (`io_setup`/`io_submit`; *not* io_uring). `pcre_jit on`, njs and Lua(JIT) modules need executable memory and break under the W^X rule or `MemoryDenyWriteExecute=yes`.

**PostgreSQL.** It uses one process per connection (`clone`), SysV shared memory for the small control segment (`shmget`/`shmat`) besides `mmap` shared memory, `fsync`/`fdatasync`/`sync_file_range`, `fallocate` and `posix_fadvise`. LLVM JIT (`jit = on` by default since PostgreSQL 12, when built with LLVM) maps executable memory. That is why the profile leaves `mprotect` unrestricted and the drop-in sets `MemoryDenyWriteExecute=no`. Set `jit = off` to tighten both.

**Unbound / BIND 9.** Unbound binds port 53 as root, then calls `chroot` and drops privileges (`CREDS`, `chroot`). It runs worker threads (`clone` with `CLONE_THREAD`, no namespace flags). BIND 9 (`named`) is similar but also raises `RLIMIT_NOFILE` (`setrlimit`/`prlimit64`, which systemd has in `@resources`) and uses `libuv` (epoll, eventfd). For named, keep `@resources` in the systemd drop-in.

**sshd.** The filter is inherited by every session. A general-purpose login host cannot be confined this way without breaking users' tools, and `NoNewPrivileges` breaks `sudo` inside sessions. The profile targets SFTP-only and jump-host containers. On ordinary hosts, rely on OpenSSH's **built-in** pre-authentication seccomp sandbox (`sandbox-seccomp-filter.c`, enabled on Linux builds), which confines the network-facing unprivileged child, plus an LSM profile for the daemon.

**Container baseline.** It is stricter than `moby/profiles/seccomp/default.json`:

- no 32-bit ABIs
- no io_uring
- no `ptrace`/`process_vm_*`, `keyctl`/`add_key`, `bpf`/`perf_event_open` or `userfaultfd`
- no mount API
- no namespace creation **even when the container has `CAP_SYS_ADMIN`** (Docker's default enables these conditionally on capabilities)

`ioctl` stays unconditional. OCI comparisons are 64-bit while the kernel truncates `cmd` to 32 bits, so a JSON "deny TIOCSTI" rule would be bypassable (CVE-2019-10063 pattern) and would also be swallowed by the unconditional allow. Rely on `dev.tty.legacy_tiocsti=0` (Linux 6.2, `CONFIG_LEGACY_TIOCSTI=n`) and on not passing host TTYs.

## Workflow for building a profile

1. Trace: `strace -f -qq -c -o /tmp/sc.txt <daemon>` under a realistic test load, or `oci-seccomp-bpf-hook` (containers project) for containers. `[VERIFY: oci-seccomp-bpf-hook maintenance status]`
2. Generate an allowlist with the dynamic loader set, `RUNC_INIT` (containers without NNP) and the service set.
3. Deploy with `SCMP_ACT_LOG` (OCI) or `SystemCallLog=` (systemd ≥ 247) for days, then collect `type=SECCOMP` records (`ausearch -m SECCOMP -ts recent` or `journalctl -k | grep 'type=1326'`).
4. Switch to `SCMP_ACT_ERRNO` with `EPERM`, or `KILL_PROCESS` for crash-only designs. Keep the profile under version control and re-validate on every distribution and libseccomp upgrade.

## Cleanup

Nothing is installed. Docker test containers were named `wsC-seccomp-*` and removed after the tests. No images were pulled or removed.
