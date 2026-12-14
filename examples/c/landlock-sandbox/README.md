# landlock-sandbox: an unprivileged Landlock sandboxer with ABI probing

Chapter: [04.10 Landlock](../../../docs/04-lsm/04.10-landlock.md)

## Purpose and security property

This tool runs a command inside a Landlock domain built from command-line rules. Everything outside the allowed
filesystem hierarchies and TCP ports is denied, and the process cannot undo the domain. That holds through
`execve`, because `no_new_privs` is set. It demonstrates **least privilege applied by the process itself**, without
root or system policy.

```text
landlock-sandbox [--ro PATH]... [--rw PATH]... [--bind-tcp PORT]... [--connect-tcp PORT]...
                 [--no-net] [--scope] [--strict] [-v] -- COMMAND [ARG]...
landlock-sandbox --abi
```

- It handles every access right known up to **ABI 11 (Linux 7.3)**, then masks them to the running kernel's ABI
  (`switch (abi)` fall-through, as in `Documentation/userspace-api/landlock.rst`).
- It passes only the `struct landlock_ruleset_attr` prefix the kernel knows (8/16/24 bytes).
- **Graceful degradation:** unsupported features print a warning and are not enforced, and if Landlock is absent
  the command runs unsandboxed with a warning. `--strict` turns both into hard failures.
- ABI ≥ 11 sets `no_new_privs` atomically (`LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS`). Older ABIs use `prctl()` first.

## Prerequisites

- Linux ≥ 5.13 with `CONFIG_SECURITY_LANDLOCK=y` and `landlock` in the active LSM list
  (`cat /sys/kernel/security/lsm`). TCP rules need ABI 4 (6.7), scopes ABI 6 (6.12).
- A C compiler and kernel UAPI headers. Fallback constants are built in, so 5.x headers work.

| Family | Packages |
|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install build-essential linux-libc-dev` |
| RHEL/Fedora/CentOS Stream/Rocky/Alma/Oracle/Amazon | `dnf install gcc make kernel-headers` |
| SUSE/openSUSE | `zypper install gcc make linux-glibc-devel` |
| Arch/Manjaro | `pacman -S base-devel linux-api-headers` |
| Gentoo | `emerge --ask sys-devel/gcc sys-kernel/linux-headers` |
| Alpine | `apk add build-base linux-headers` |
| Void | `xbps-install base-devel kernel-libc-headers` |
| NixOS | `environment.systemPackages = [ pkgs.gcc pkgs.gnumake ];` (headers via `pkgs.linuxHeaders`) |

`python3` (optional) is used by two bind tests.

## Build, run, test

```bash
make                      # gcc, -Werror, PIE, RELRO/now, FORTIFY_SOURCE=2 (use FORTIFY_LEVEL=3 with GCC >= 12)
make CC=clang             # also builds cleanly with clang 14
./landlock-sandbox --abi
./landlock-sandbox --ro /usr --ro /lib --ro /lib64 --ro /etc --rw "$HOME/scratch" \
    --connect-tcp 443 -- curl -sI https://example.org     # DNS also needs: --ro /run/systemd/resolve, UDP (ABI 10)
make test                 # ./test.sh: 12 functional checks; temporary dirs only
```

## Expected output (lab host: Ubuntu 22.04, 6.8.0-149, ABI 4)

```text
landlock: ABI 4
landlock: errata 0xd
PASS  read /etc/hostname (allowed by --ro /etc)                  (rc=0)
PASS  read secret outside the ruleset                            (rc=1)
...
INFO  --scope on ABI 4 degrades: warning: IPC scoping needs Landlock ABI 6, kernel has 4: NOT enforced
PASS  --scope --strict refuses on ABI < 6                        (rc=1)
summary: 12 passed, 0 failed
```

## Cleanup

`make clean`. The test script removes its temporary directories (trap on EXIT). Nothing persists: the domain dies
with the sandboxed process tree.

## Security analysis

- **Protects:** confidentiality of files outside the rules, integrity of read-only hierarchies, TCP port usage
  (ABI 4+), abstract-UNIX/signal IPC with the outside (ABI 6+, `--scope`).
- **Does not protect:** against kernel exploits (combine with seccomp, see [chapter 13](../../../docs/13-seccomp/README.md)).
  `--rw` hierarchies are fully writable. UDP before ABI 10, truncation before ABI 3 and device ioctls before ABI 5
  are not restricted. Inherited file descriptors stay usable. `mmap(PROT_EXEC)` of readable files is not mediated.
- **Best effort vs strict:** best effort maximizes compatibility but can silently weaken the sandbox on old
  kernels. Use `--strict` in production wrappers where a minimum ABI is required.
- Least privilege: no step needs root.
