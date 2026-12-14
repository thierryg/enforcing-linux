# examples/seccomp — seccomp in C, raw classic BPF, libseccomp, OCI and systemd

Companion code for [docs/13 — seccomp and system call filtering](../../docs/13-seccomp/README.md).

The C examples use only kernel UAPI headers. They contain **no libseccomp**. They show exactly which cBPF instructions the kernel runs. Directory `07-libseccomp-variants/` contains the libseccomp equivalents. `profiles/` contains production-oriented OCI JSON profiles, systemd unit settings, a generator and a validator.

| Dir | Demonstrates | Kernel | Tested on lab host |
|---|---|---|---|
| [`01-strict-mode/`](01-strict-mode/README.md) | `SECCOMP_MODE_STRICT`: only `read`, `write`, `_exit`, `sigreturn` | 2.6.12 | yes |
| [`02-allowlist-arch/`](02-allowlist-arch/README.md) | allowlist with an arch check; `ERRNO`/`KILL_PROCESS`/`TRAP` actions; the i386 (`int $0x80`) and x32 bypass of a filter **without** an arch check | 3.5 (filter), 4.14 (`KILL_PROCESS`) | yes |
| [`03-arg-filter/`](03-arg-filter/README.md) | scalar argument filtering (64-bit halves, `JSET` masks): `socket` domain, `clone`/`unshare` namespace flags, `clone3`→`ENOSYS`, `TIOCSTI`, W^X `mprotect` | 3.5 | yes |
| [`04-tsync-threads/`](04-tsync-threads/README.md) | per-thread filters, `SECCOMP_FILTER_FLAG_TSYNC`, the TSYNC failure TID and `TSYNC_ESRCH` | 3.17, 5.7 | yes |
| [`05-user-notif-supervisor/`](05-user-notif-supervisor/README.md) | `SECCOMP_RET_USER_NOTIF`: `NOTIF_RECV`/`SEND`/`ID_VALID`, `ADDFD` + `ADDFD_FLAG_SEND`, `USER_NOTIF_FLAG_CONTINUE`, `WAIT_KILLABLE_RECV`, `NOTIF_SET_FLAGS` | 5.0, 5.5, 5.9, 5.14, 5.19, 6.6 | yes |
| [`06-sandbox-launcher/`](06-sandbox-launcher/README.md) | unprivileged launcher: close fds, optional user+net namespace, drop capabilities, NNP, denylist filter, exec | 3.5+ (5.9 for `close_range`) | yes |
| [`07-libseccomp-variants/`](07-libseccomp-variants/README.md) | the same policies with libseccomp ≥ 2.5 (`SCMP_A1_32`, `MASKED_EQ`, notify API, PFC export) | — | yes, built against `libseccomp-dev` 2.5.3 headers extracted without root |
| [`profiles/`](profiles/README.md) | OCI profiles for sshd, nginx, PostgreSQL, Unbound/BIND, a custom daemon, a container baseline; systemd equivalents; generator plus validator; reference daemon `echod` | — | custom-daemon profile tested under Docker 25 / runc, under systemd 249 (user manager), and natively; container baseline tested under Docker; the others validated statically and compiled with libseccomp |

## Prerequisites

- Linux ≥ 3.5 with `CONFIG_SECCOMP=y` and `CONFIG_SECCOMP_FILTER=y`. Example 05 needs ≥ 5.0. Its optional features degrade gracefully down to 5.0.
- A C compiler (GCC ≥ 8 or Clang ≥ 10) and `make`. The kernel UAPI headers come from `linux-libc-dev` / `kernel-headers`.
- Optional: libseccomp development files (for `07-`), Python 3 (for `profiles/`), Docker or Podman, and `strace`.

| Family | Build tools + headers | libseccomp headers (optional) |
|---|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install build-essential linux-libc-dev` | `apt install libseccomp-dev` |
| RHEL/Fedora/CentOS Stream/Rocky/Alma/Oracle/Amazon | `dnf install gcc make kernel-headers` | `dnf install libseccomp-devel` |
| SUSE/openSUSE | `zypper install gcc make linux-glibc-devel` | `zypper install libseccomp-devel` |
| Arch/Manjaro | `pacman -S base-devel linux-api-headers` | `pacman -S libseccomp` (headers included) |
| Gentoo | `emerge --ask sys-devel/gcc sys-kernel/linux-headers` | `emerge --ask sys-libs/libseccomp` |
| Alpine | `apk add build-base linux-headers` | `apk add libseccomp-dev` |
| Void | `xbps-install base-devel kernel-libc-headers` | `xbps-install libseccomp-devel` |
| NixOS | `environment.systemPackages = [ pkgs.gcc pkgs.gnumake ];` (headers via `pkgs.linuxHeaders`) | `pkgs.libseccomp` (use `nix-shell -p libseccomp.dev`) |

`[VERIFY: package names for Void (kernel-libc-headers, libseccomp-devel) and SUSE linux-glibc-devel were taken from the distributions' package indexes as remembered by the author, not queried on a live system]`

## Build and test

```console
$ make            # 01..06 + profiles/custom-daemon/echod, strict flags, -Werror
$ make test       # runs ./run-tests.sh
kernel 6.8.0-149-generic, x86_64; uid 1000
  01 strict mode               PASS
  02 allowlist + arch          PASS
  03 argument filter           PASS
  04 tsync                     PASS
  05 user notification         PASS
  06 sandbox: filter active    PASS
  06 sandbox: unshare -U       PASS (blocked)
  06 sandbox: ptrace           PASS (blocked)
  06 sandbox: setarch -R       PASS (blocked)
passed: 9  failed: 0
$ make clean && make CC=clang && ./run-tests.sh     # same result with Clang 14
```

Compile flags (`common/flags.mk`): `-Wall -Wextra -Werror -Wshadow -Wconversion -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack`. The Makefile switches automatically to `-D_FORTIFY_SOURCE=2` when the compiler reports a major version below 12 (GCC 11.4 on the lab host).

`common/seccomp_bpf.h` provides `BPF_STMT`/`BPF_JUMP` helper macros (`SB_VALIDATE_ARCH`, `SB_REJECT_X32`, `SB_ALLOW`, `SB_ARG_LO/HI`). It also provides fallback definitions for UAPI constants newer than the distribution's libc headers. For example, Ubuntu 22.04's `linux-libc-dev` lacks `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` and `SECCOMP_IOCTL_NOTIF_SET_FLAGS` even though the running 6.8 kernel supports them.

## Cleanup

`make clean`. The examples create no persistent state. Example 05 creates and removes a `mkdtemp()` directory under `/tmp`. Children in example 02 disable core dumps (`PR_SET_DUMPABLE 0`) so that `SIGSYS` kills leave no core files.

## Security notes

- A filter is irrevocable for the life of the task and is inherited by every child and across `execve`. Test filters in a forked child, as these examples do.
- All filters check `seccomp_data.arch` first and reject x32 numbers. Example 02 shows what happens without that check.
- Pointer arguments (paths, `struct clone_args`, `sockaddr`) cannot be filtered safely with seccomp. See `03-arg-filter/README.md` and docs/13 §13.3.
- io_uring operations are not individually visible to seccomp. Every profile here denies `io_uring_*`.
