# 01 — SECCOMP_MODE_STRICT

**Purpose.** This example shows the original 2005 seccomp mode. After `prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT)` the thread may only call `read(2)`, `write(2)`, `_exit(2)` (**not** `exit_group(2)`) and `sigreturn(2)`. Any other system call delivers `SIGKILL`.

**Security property.** The thread keeps a fixed, minimal kernel interface, with no policy to get wrong. This is the model of the original "CPU-share" use case: compute on untrusted input and talk only over pre-opened file descriptors.

**Kernel.** Strict mode appeared in 2.6.12. Implementation: `kernel/seccomp.c: mode1_syscalls[]` and `__secure_computing_strict()`. On a compat (32-bit) task, `mode1_syscalls_32[]` is used. Strict mode does **not** require `no_new_privs` or `CAP_SYS_ADMIN`. Both `prctl(PR_SET_SECCOMP, 1)` and `seccomp(SECCOMP_SET_MODE_STRICT, 0, NULL)` work.

## Build, run

```console
$ make
$ ./strict
SECCOMP_MODE_STRICT demo (pid 435075)
  [A] in strict mode: write() to a pre-opened fd works
child A: exited with status 0  (expected)
  [B] in strict mode: calling getpid() ...
child B: killed by signal 9 (Killed)  (expected)
  [C] in strict mode: calling exit(0) -> exit_group(2) ...
child C: killed by signal 9 (Killed)  (expected)
RESULT: OK
```

## What the three children show

| Child | Action after entering strict mode | Result |
|---|---|---|
| A | `write()` to an fd duplicated **before** the transition, then raw `syscall(SYS_exit, 0)` | exits 0 |
| B | `getpid()` | `SIGKILL` |
| C | `return`/`exit(0)`; glibc calls `exit_group(2)` | `SIGKILL`, because `exit_group` is not in the strict set. Strict-mode code must leave with the raw `exit` syscall. |

The demo avoids stdio after the transition. The first `printf` may call `fstat`/`newfstatat` and `brk`/`mmap` to set up the buffer.

## Security analysis

- **Protects.** It removes almost the whole syscall surface. Only the read/write paths of already-open fds remain reachable, which is why fds must be chosen carefully: a pre-opened socket or a `/proc/self/mem` fd still gives full power.
- **Does not protect.** Memory corruption inside the process is not prevented. The process can still `read`/`write` every fd it holds and receive signals. The kill is `SIGKILL`, with no audit trail beyond the exit status (filter mode can log).
- **Practical use.** Strict mode is rare today. The pattern lives on as "allowlist of read/write/exit" filters in mode 2, for example Chromium's and OpenSSH's preauth sandboxes, and as the inspiration for `SECCOMP_RET_KILL_PROCESS`.

Cleanup: `make clean`.
