# lsm-01-syscalls: the LSM syscalls (Linux 6.8+)

Chapter: [04.5 User-space interfaces](../../../docs/04-lsm/04.5-userspace-interfaces.md)

## Purpose

`lsm_info` calls **`lsm_list_modules(2)`** (active LSM IDs, in call order) and **`lsm_get_self_attr(2)`** with
`LSM_ATTR_CURRENT` (the caller's context for each LSM that provides one), using the two-call `-E2BIG` sizing
protocol. It prints the legacy text interfaces next to them for comparison. The security property shown: on a
stacked system, the syscalls give **unambiguous, per-LSM** context information, whereas
`/proc/self/attr/current` answers for one "display" LSM only.

## Prerequisites

Linux ≥ 6.8 (older kernels return `ENOSYS`, which is reported). Packages: as for
[`landlock-sandbox`](../landlock-sandbox/README.md#prerequisites). glibc has no wrappers, so the program uses
`syscall(2)` with fallback numbers 459/460/461.

## Build and run

```bash
make && ./lsm_info        # unprivileged, read-only
```

## Expected output (lab host, unconfined shell)

```text
/sys/kernel/security/lsm:          lockdown,capability,landlock,yama,apparmor
/proc/self/attr/current:           unconfined
/proc/self/attr/apparmor/current:  unconfined
lsm_list_modules(2):               5 modules: lockdown(108) capability(100) landlock(110) yama(105) apparmor(104)
lsm_get_self_attr(CURRENT)[0]:     apparmor: "unconfined"
```

On an SELinux system, the context looks like `selinux: "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023"`.

## Cleanup

`make clean`.

## Security analysis

Read-only introspection. It parses kernel-provided records defensively, checking `len` against the buffer before
use. The program never calls `lsm_set_self_attr`. Changing one's own context needs LSM permission
(`setcurrent`/`dyntransition` in SELinux) and is out of scope.
