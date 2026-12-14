# 07 — libseccomp variants

The same policies as examples 02, 03 and 05, written with libseccomp. libseccomp generates the arch check, x32 handling, the 64-bit argument splitting and an optimized (binary-tree) jump layout.

| File | Mirrors | libseccomp API used |
|---|---|---|
| `allowlist_ls.c` | 02 (errno) + 03 (arguments) | `seccomp_init`, `seccomp_attr_set(SCMP_FLTATR_ACT_BADARCH / CTL_NNP)`, `seccomp_rule_add` with `SCMP_A0`, `SCMP_A1_32` (≥ 2.5), `SCMP_CMP_MASKED_EQ`, `seccomp_export_pfc`, `seccomp_load` |
| `notify_ls.c` | 05 (reduced) | `SCMP_ACT_NOTIFY`, `seccomp_notify_fd`, `seccomp_notify_alloc/receive/id_valid/respond/free`, `seccomp_api_get() >= 5` |

## Build

libseccomp-dev was **not installed** on the lab host and root was not available. The headers were extracted from the distribution package without installing it, and the programs were linked against the runtime library `libseccomp.so.2` (2.5.3), which is present on every Ubuntu system:

```console
$ apt-get download libseccomp-dev && dpkg-deb -x libseccomp-dev_*.deb ./ls
$ make LIBSECCOMP_INC=./ls/usr/include LDLIBS=-l:libseccomp.so.2
```

With the package installed (see the table in [`../README.md`](../README.md)) a plain `make` is enough.

## Run (real output, lab host, libseccomp 2.5.3)

```console
$ ./allowlist_ls
libseccomp runtime 2.5.3, API level 6
socket(AF_UNIX)    = 3 ok
socket(AF_NETLINK) = -1 (Address family not supported by protocol)
socket(AF_PACKET)  = -1 (Operation not permitted)
openat()           = -1 (Operation not permitted)
mprotect(R)=0 mprotect(RX)=-1 (Permission denied)
unshare(NEWUSER)   = -1 (Operation not permitted)
RESULT: OK
$ ./notify_ls
[super]  pid 252649 syscall 83 -> deny EACCES
[target] mkdir -> Permission denied
RESULT: OK
$ ./allowlist_ls pfc | head
# pseudo filter code start
# filter for arch x86_64 (3221225534)
if ($arch == 3221225534)
  # filter for syscall "clone3" (435) [priority: 65535]
  if ($syscall == 435)
    action ERRNO(38);
  ...
```

## libseccomp behaviors worth knowing (observed with 2.5.3 on the lab host)

- **An unconditional rule overrides conditional rules for the same syscall.** Adding "ALLOW ioctl" and then "ERRNO ioctl if arg1 == TIOCSTI" produces a filter that allows every ioctl. The second call returns success or `-EACCES`, depending on the case. Never mix the two forms for one syscall.
- **A rule whose action equals the default action is rejected** with `-EACCES`.
- **Two comparisons on the same argument in one rule are rejected** with `-EINVAL`. Express ranges as separate rules (logical OR).
- **The syscall table is compiled into libseccomp.** 2.5.3 does not know `futex_waitv` (5.16) or `set_mempolicy_home_node` (5.17). Rules naming them are skipped, and the program gets the default action for them. Newer kernels need a newer libseccomp, and runc and crun inherit this limit.
- `SCMP_CMP_*` compare all 64 bits. Use `SCMP_A<n>_32()` (libseccomp ≥ 2.5) for parameters the kernel treats as 32-bit (`int`, `unsigned int` such as the `ioctl` cmd).

Cleanup: `make clean`.
