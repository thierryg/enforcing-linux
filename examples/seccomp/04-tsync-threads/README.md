# 04 — Filters are per thread; SECCOMP_FILTER_FLAG_TSYNC

**Purpose.** A seccomp filter attaches to the **calling thread** (`current->seccomp.filter`). Threads that already exist keep their own filter pointer. Only threads created **afterwards** inherit the new one, because `copy_process()` copies the pointer. `SECCOMP_FILTER_FLAG_TSYNC` (Linux 3.17) makes the kernel apply the caller's filter tree to every thread in the thread group atomically, or to none.

**Security property.** A library that sandboxes "the process" from one thread is incomplete without TSYNC. Any helper thread started earlier (logging, gRPC, JIT, glib worker) stays unfiltered.

**Kernel.** `kernel/seccomp.c: seccomp_can_sync_threads()` checks every sibling: its filter must be an **ancestor** (`is_ancestor()`) of the caller's, so that syncing only adds restrictions. Its mode must be disabled or filter. `seccomp_sync_threads()` then installs the filter, sets `no_new_privs` on each thread when the caller has it, and sets `TIF_SECCOMP`. On failure `seccomp()` returns the **TID** of the first offending thread, which is a positive value. With `SECCOMP_FILTER_FLAG_TSYNC_ESRCH` (5.7) it returns `-1/ESRCH` instead. That makes TSYNC combinable with `SECCOMP_FILTER_FLAG_NEW_LISTENER`, whose positive return value is the listener fd.

## Build, run

```console
$ make
$ ./tsync
[1] no TSYNC
    main  tid 435096: seccomp(SET_MODE_FILTER, flags=0x0) = 0
    worker tid 435097: uname() = 0
    main  tid 435096: uname() = -1 (filtered)
  -> expected

[2] TSYNC
    main  tid 435098: seccomp(SET_MODE_FILTER, flags=0x1) = 0
    worker tid 435099: uname() = -1 errno=Operation not permitted
    main  tid 435098: uname() = -1 (filtered)
  -> expected

[3] TSYNC, worker has a divergent filter
    main  tid 435100: seccomp(SET_MODE_FILTER, flags=0x1) = 435101
    -> TSYNC failed: returned the TID of the thread that could not be synced
    worker tid 435101: uname() = 0
    main  tid 435100: uname() = 0
  -> expected

[4] TSYNC|TSYNC_ESRCH, divergent filter
    main  tid 435102: seccomp(SET_MODE_FILTER, flags=0x11) = -1 errno=No such process
    worker tid 435103: uname() = 0
    main  tid 435102: uname() = 0
  -> expected

RESULT: OK
```

Case 3 also shows that a failed TSYNC is atomic. Even the **calling** thread did not get the filter (`main uname() = 0`).

## Security analysis

- Install filters before creating threads, or always pass `TSYNC`. libseccomp exposes it as `SCMP_FLTATR_CTL_TSYNC`.
- Handle a positive return value as an error. Code written as `if (seccomp(...) != 0)` is correct. Code written as `if (seccomp(...) < 0)` silently runs unfiltered when TSYNC fails.
- TSYNC cannot reach other **processes**. Children forked earlier keep their old state.

Cleanup: `make clean`.
