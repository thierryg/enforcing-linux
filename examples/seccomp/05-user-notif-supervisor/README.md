# 05 — User-space notification supervisor (SECCOMP_RET_USER_NOTIF)

**Purpose.** A filter can return `SECCOMP_RET_USER_NOTIF` (Linux 5.0). The target thread is then suspended, and a supervisor holding the **listener fd** receives the system call, decides on it, and either answers it or emulates it. This is how container managers implement `mknod`, `mount` or `bpf` for unprivileged containers (LXD/Incus, sysbox), and how gVisor-like or "virtual file" tricks are built.

## Feature map (all used by `supervisor.c`)

| Feature | Since | Used for |
|---|---|---|
| `SECCOMP_FILTER_FLAG_NEW_LISTENER`, `SECCOMP_RET_USER_NOTIF`, `SECCOMP_IOCTL_NOTIF_RECV`/`SEND`/`ID_VALID` | 5.0 | the base protocol |
| `SECCOMP_GET_NOTIF_SIZES` | 5.0 | allocate buffers by the **kernel's** struct sizes, not the header's |
| `SECCOMP_USER_NOTIF_FLAG_CONTINUE` | 5.5 | "let the kernel run it" (not a security decision!) |
| `SECCOMP_IOCTL_NOTIF_ADDFD` | 5.9 | install an fd of the supervisor into the target |
| `SECCOMP_ADDFD_FLAG_SEND` | 5.14 | install the fd **and** complete the syscall with that fd number atomically |
| `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` | 5.19 | after RECV, only fatal signals interrupt the target's wait (avoids restarted, double-executed emulated syscalls) |
| `SECCOMP_IOCTL_NOTIF_SET_FLAGS` + `SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP` | 6.6 | synchronous wake-up hint; the flags are passed **by value**, despite the `_IOW(…, __u64)` encoding |

Version sources: seccomp_unotify(2) and seccomp(2) (man-pages 6.x), kernel `include/uapi/linux/seccomp.h`. `[VERIFY: SET_FLAGS / SYNC_WAKE_UP introduced in 6.6 — taken from the commit series "seccomp: add the synchronous mode for seccomp_unotify"]`

## Sequence

```mermaid
sequenceDiagram
    participant T as target (child)
    participant K as kernel (kernel/seccomp.c)
    participant S as supervisor (parent)
    T->>K: prctl(NO_NEW_PRIVS)#59; seccomp(SET_MODE_FILTER, NEW_LISTENER)
    K-->>T: listener fd
    T->>S: sendmsg(SCM_RIGHTS, listener fd)#59; close(listener)
    T->>K: openat("/virtual/hello")
    K->>K: filter -> USER_NOTIF#59; seccomp_do_user_notification() sleeps
    S->>K: poll()#59; ioctl(NOTIF_RECV)
    K-->>S: seccomp_notif{id, pid, data}
    S->>S: pread(/proc/pid/mem, args[1]) -> path
    S->>K: ioctl(NOTIF_ID_VALID, id)
    S->>K: ioctl(NOTIF_ADDFD, {srcfd=memfd, flags=SEND})
    K-->>T: openat returns new fd (3)
    T->>K: mkdir("/tmp/.../allowed")
    S->>S: mkdir() itself with ITS copy of the path
    S->>K: ioctl(NOTIF_SEND, {error=0})
    K-->>T: mkdir returns 0
    T->>K: exit
    K-->>S: POLLHUP (no users of the filter)
```

## Build, run

```console
$ make
$ ./supervisor
[super]  BASE=/tmp/seccomp-notif-9BtCPz
[super]  kernel sizes: seccomp_notif=80 resp=24 data=64
[super]  SECCOMP_IOCTL_NOTIF_SET_FLAGS(SYNC_WAKE_UP) ok
[super]  notif id=15624853651193459022 pid=435107 nr=257 path="/virtual/hello"
[super]  ADDFD|SEND injected memfd as target fd 3 (syscall completed)
[target] open(/virtual/hello) = fd 3, read: hello from the supervisor (injected with SECCOMP_IOCTL_NOTIF_ADDFD)
[super]  notif id=15624853651193459023 pid=435107 nr=257 path="/etc/hostname"
[super]  -> CONTINUE (kernel performs it; NOT a security decision)
[target] open(/etc/hostname) = 3
[super]  notif id=15624853651193459024 pid=435107 nr=83 path="/tmp/seccomp-notif-9BtCPz/allowed"
[super]  -> emulated mkdir: done
[target] mkdir(/tmp/seccomp-notif-9BtCPz/allowed) = 0
[super]  notif id=15624853651193459025 pid=435107 nr=83 path="/tmp/seccomp-notif-denied"
[super]  -> deny EPERM (outside /tmp/seccomp-notif-9BtCPz)
[target] mkdir(/tmp/seccomp-notif-denied) failed: Operation not permitted (expected EPERM)
[super]  POLLHUP: no task uses the filter any more
[super]  handled 4 notification(s); target exit status 0
RESULT: OK
```

## Security analysis: the rules this example follows

1. **Never treat `CONTINUE` as "allow after inspection".** When the kernel continues, it re-reads the target's memory. Another thread of the target can swap the path between the supervisor's read and the kernel's read. The man page states that `CONTINUE` must not be used to implement a security policy. Use it only for "not interested" cases.
2. **Emulate with your own copy.** For allowed operations the supervisor performs the operation itself (here `mkdir()`) using the bytes **it** copied. It then answers with `error`/`val`. The target's later memory changes are irrelevant.
3. **Check `NOTIF_ID_VALID` after reading `/proc/<pid>/mem`.** The target could have died and its PID been reused between RECV and the read. If the ID is still valid, the PID still refers to the same blocked task.
4. **Zero the `seccomp_notif` buffer before RECV.** The kernel returns `EINVAL` otherwise. Size buffers with `SECCOMP_GET_NOTIF_SIZES`.
5. **Resolve paths relative to the target, not to yourself.** This example accepts only absolute paths and `AT_FDCWD`. A real supervisor must handle `dirfd`, the target's cwd (`/proc/<pid>/cwd`) and its root (`/proc/<pid>/root`), and must open with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` or an equivalent.
6. **The supervisor is now TCB.** It runs with more privilege than the target and parses attacker-controlled data. Keep it small, and filter and confine it too.
7. **Liveness.** If every copy of the listener fd is closed, pending and future notifications fail with `ENOSYS` in the target. A crashed supervisor therefore fails closed for those syscalls.

Reading `/proc/<pid>/mem` requires `PTRACE_MODE_ATTACH_FSCREDS`. As the target's parent, the supervisor passes Yama `ptrace_scope=1`. With `ptrace_scope=2` it would need `CAP_SYS_PTRACE`. An alternative is `process_vm_readv(2)`, which is subject to the same check.

Cleanup: automatic (the program removes its temp directory). `make clean` removes the binary.
