# 03 — Argument filtering (scalars only) and the pointer-argument limitation

**Purpose.** This example filters on system-call **arguments**, not only numbers:

| Rule | Why |
|---|---|
| `socket(domain)` ∈ {AF_UNIX, AF_INET, AF_INET6}, and the high 32 bits of `domain` must be 0 | removes AF_NETLINK, AF_PACKET, AF_VSOCK, AF_ALG… (large kernel attack surface) |
| `unshare(flags & CLONE_NEWUSER)` → `EPERM` | blocks unprivileged user namespaces, which are the entry point of many kernel LPEs |
| `clone(flags & CLONE_NEW*)` → `EPERM` | same for `clone(2)`; on x86_64 and arm64 the flags are in argument 0 |
| `clone3()` → `ENOSYS` | flags live inside `struct clone_args` (user memory) and **cannot** be inspected; `ENOSYS` makes glibc ≥ 2.34 fall back to `clone(2)`. This is the approach of Docker's default profile. |
| `ioctl(fd, TIOCSTI)` → `EPERM` | terminal input injection; `cmd` is an `unsigned int`, so only the low word is compared |
| `mprotect`/`pkey_mprotect(prot & PROT_EXEC)` → `EACCES` | W^X, as systemd's `MemoryDenyWriteExecute=` does |

**Kernel.** `struct seccomp_data { int nr; __u32 arch; __u64 instruction_pointer; __u64 args[6]; }` is filled by `populate_seccomp_data()` in `kernel/seccomp.c`. cBPF has a 32-bit accumulator, so every 64-bit argument needs two loads. `SB_ARG_LO()` and `SB_ARG_HI()` handle endianness.

## Build, run

```console
$ make
$ ./argfilter
== without filter ==
  socket(AF_UNIX)                                -> 3    errno=0                                ok
  socket(AF_INET6)                               -> 3    errno=0                                ok
  socket(AF_NETLINK)                             -> 3    errno=0                                ok
  socket(0x1_00000001 /* AF_UNIX + high bits */) -> 3    errno=0                                ok
  clone(CLONE_NEWUSER)                           -> 435090 errno=0                                ok
  unshare(CLONE_NEWUSER)                         -> 0    errno=0                                ok
  clone3(NULL, 0)                                -> -1   errno=22  (Invalid argument)  info
  fork() (clone without namespace flags)         -> 435092 errno=0                                ok
  ioctl(pty, TIOCSTI)                            -> -1   errno=5   (Input/output error)  info: kernel's own answer
  mprotect(PROT_READ)                            -> 0    errno=0                                ok
  mprotect(PROT_READ|PROT_EXEC)                  -> 0    errno=0                                ok
== with argument filter (NoNewPrivs=1) ==
  socket(AF_UNIX)                                -> 3    errno=0                                ok
  socket(AF_INET6)                               -> 3    errno=0                                ok
  socket(AF_NETLINK)                             -> -1   errno=97  Address family not supported by protocol ok
  socket(0x1_00000001 /* AF_UNIX + high bits */) -> -1   errno=97  Address family not supported by protocol ok
  clone(CLONE_NEWUSER)                           -> -1   errno=1   Operation not permitted      ok
  unshare(CLONE_NEWUSER)                         -> -1   errno=1   Operation not permitted      ok
  clone3(NULL, 0)                                -> -1   errno=38  Function not implemented     ok
  fork() (clone without namespace flags)         -> 435094 errno=0                                ok
  ioctl(pty, TIOCSTI)                            -> -1   errno=1   Operation not permitted      ok
  mprotect(PROT_READ)                            -> 0    errno=0                                ok
  mprotect(PROT_READ|PROT_EXEC)                  -> -1   errno=13  Permission denied            ok
RESULT: OK (0 unexpected)
```

Observations:

- `socket(0x1_00000001, …)` is accepted by the kernel as AF_UNIX, because `domain` is an `int` and is truncated. A filter that compared only the low word in an *allow* rule would be fine here. A filter that **denied** by comparing all 64 bits could be bypassed by setting high bits. That is the shape of CVE-2019-10063 (Flatpak's TIOCSTI filter) `[VERIFY: CVE-2019-10063 description, flatpak 1.2.4 / 1.0.8]`. Rule of thumb: compare the width the **kernel** uses for that parameter, and fail closed.
- The kernel's own answer to `TIOCSTI` on this 6.8 host is `EIO`, because `dev.tty.legacy_tiocsti = 0` (`CONFIG_LEGACY_TIOCSTI`, Linux 6.2). Under the filter it becomes `EPERM`, which proves that the filter, not the kernel, refused it.

## Pointer arguments: why `openat(path)` is not filterable

`args[1]` of `openat` is a **user-space address**. A cBPF program cannot dereference it. Even if it could (or if a supervisor reads it, see example 05), a second thread or a `MAP_SHARED` mapping can change the bytes **after** the check and **before** the kernel copies them (`getname()` in `fs/namei.c`). That is a TOCTOU race. Path-based policy belongs in an LSM (Landlock, AppArmor, SELinux, TOMOYO), which checks the resolved kernel object. See docs/13 §13.3.

## Security analysis

- Argument checks on flags (`JSET`) and on enumerations (`JEQ`) are reliable when you compare the right width and keep the default action restrictive.
- `clone3` and every syscall with a struct-pointer argument (`openat2`'s `open_how`, `sendmsg`'s `msghdr`, `bpf`'s `attr`) can only be allowed or denied as a whole.
- Errno choice matters. `ENOSYS` is what libc fallbacks expect. `EPERM` is what most programs report cleanly.

Cleanup: `make clean`.
