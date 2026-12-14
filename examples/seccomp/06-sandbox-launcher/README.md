# 06 — A minimal unprivileged sandbox launcher

```text
sandbox [-n] [-k|-l] [-v] -- command [args...]
  -n  new user + network namespace (loopback only, down)
  -k  deny = SECCOMP_RET_KILL_PROCESS      -l  deny = SECCOMP_RET_LOG (profiling)
  -v  verbose
```

**Purpose.** This example combines the primitives of chapter 13 (and parts of chapters 08 and 19) in the order that makes each step safe, and then `execvp()`s an arbitrary command. The command and all its descendants inherit the restrictions.

| Step | Call | Why this position |
|---|---|---|
| 1 | `close_range(3, ~0U, 0)` (5.9; loop fallback) | do not leak the caller's fds into the sandbox |
| 2 | optional `unshare(CLONE_NEWUSER\|CLONE_NEWNET)`, `setgroups=deny`, uid/gid maps | must happen **before** the filter, which denies `unshare` |
| 3 | `PR_CAPBSET_DROP` for 0..`cap_last_cap`, `PR_CAP_AMBIENT_CLEAR_ALL`, `capset(0,0,0)` | inside a new userns the process holds a full set; drop it before running untrusted code |
| 4 | `RLIMIT_CORE = 0` | no core dumps of sandboxed memory |
| 5 | `prctl(PR_SET_NO_NEW_PRIVS, 1)` | setuid/setgid/file caps are ignored by later `execve`, and seccomp may be installed without `CAP_SYS_ADMIN` |
| 6 | seccomp filter: arch check, x32 rejection, 49-syscall denylist, `clone` namespace flags, `clone3`→`ENOSYS`, `ioctl` TIOCSTI/TIOCLINUX, `personality` allowlist | last, so that steps 1–5 are not themselves filtered |
| 7 | `execvp()` | filter, NNP and dropped capabilities survive `execve` and cannot be undone |

Denied syscall families: kexec, module loading, `bpf`, `perf_event_open`, `userfaultfd`, `ptrace`/`process_vm_*`, keyrings, **io_uring**, the classic and the new mount API, `unshare`/`setns`, `open_by_handle_at`/`name_to_handle_at`, reboot/swap/acct, clock setting, `iopl`/`ioperm`, `quotactl`, `syslog`, `vhangup`, `uselib`, `fanotify_init`, `kcmp`, `pidfd_getfd`.

This is a **denylist with default ALLOW**, the same model as Docker's default profile. It is a generic kernel-attack-surface baseline for running unknown programs. When the workload is known, an allowlist ([`../profiles/`](../profiles/README.md)) is stronger.

## Build, run (real output, lab host)

```console
$ make
$ ./sandbox -v -- grep -E "^(NoNewPrivs|Seccomp|Seccomp_filters|CapEff|CapBnd|CapAmb)" /proc/self/status
sandbox: filter has 127 instructions (49 denied syscalls)
sandbox: exec grep
CapEff:	0000000000000000
CapBnd:	000001ffffffffff
CapAmb:	0000000000000000
NoNewPrivs:	1
Seccomp:	2
Seccomp_filters:	1

$ ./sandbox -- unshare -U true
unshare: unshare failed: Operation not permitted

$ ./sandbox -- strace -o /dev/null true
strace: test_ptrace_get_syscall_info: PTRACE_TRACEME: Operation not permitted
...

$ ./sandbox -- setarch -R true          # personality(ADDR_NO_RANDOMIZE) blocked
setarch: failed to set personality to (null): Operation not permitted

$ ./sandbox -n -v -- sh -c 'tail -n +3 /proc/net/dev; grep -E "^Cap(Eff|Bnd)" /proc/self/status; id -u'
sandbox: filter has 127 instructions (49 denied syscalls)
sandbox: exec sh
    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0
CapEff:	0000000000000000
CapBnd:	0000000000000000
1000

$ ./sandbox -k -- unshare -U true; echo $?
159                                     # 128 + SIGSYS(31)

$ ./sandbox -- sh -c 'ls /etc >/dev/null && echo ok-ls; python3 -c "import threading; ..."'
ok-ls
py-thread-ok
```

Two details to notice:

- Without `-n`, `CapBnd` stays full. An unprivileged process lacks `CAP_SETPCAP` and cannot shrink its bounding set. That is harmless because its permitted set is empty, and NNP prevents file capabilities and setuid binaries from adding to it. With `-n`, the process is root in its own user namespace, holds `CAP_SETPCAP` there, and the bounding set drops to 0.
- `-l` (`SECCOMP_RET_LOG`) writes `type=SECCOMP` audit records (`journalctl -k` or `ausearch -m SECCOMP`) and **allows** the call. Use it to learn what a program needs before switching to `ERRNO`/`KILL`. Logging of `ERRNO`/`TRAP`/`KILL` actions is controlled by `/proc/sys/kernel/seccomp/actions_logged`.

## Prerequisites

Linux ≥ 3.5. For `-n`, unprivileged user namespaces must be allowed: `kernel.unprivileged_userns_clone=1` on Debian/Ubuntu kernels, and on Ubuntu ≥ 23.10 `kernel.apparmor_restrict_unprivileged_userns=0` or an AppArmor profile granting `userns` to the binary. On RHEL, `user.max_user_namespaces` must be > 0. The lab host (Ubuntu 22.04, 6.8) allows it.

## Security analysis

- **Protects.** It removes a large slice of kernel attack surface (eBPF, perf, io_uring, keyrings, namespaces, mount API, userfaultfd), prevents privilege gain through setuid binaries, prevents tracing of other processes, and with `-n` cuts all network access.
- **Does not protect.** It gives no filesystem confinement. The command can read everything the user can read. Add Landlock (5.13), a mount namespace with a minimal root (bubblewrap, nsjail), or an LSM profile for that. It sets no resource limits apart from core size, so add cgroups or `RLIMIT_*`. Side channels and bugs in the many syscalls that remain allowed are not covered.
- **Failure mode.** A program that needs a denied syscall fails with `EPERM`, or with `ENOSYS` for `clone3`. Use `-l` and `strace -f` to diagnose.

Cleanup: `make clean`.
