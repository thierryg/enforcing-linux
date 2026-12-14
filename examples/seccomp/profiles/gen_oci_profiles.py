#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generate the OCI (runc/crun/Docker/Podman) seccomp profiles in ./oci/.

The syscall sets are defined once here so that every profile shares the same
audited "runtime base" and differs only by what the service really needs.
The generated JSON files are committed; re-run after editing:

    python3 gen_oci_profiles.py            # writes oci/*.json
    python3 validate_profiles.py           # checks names, structure, duplicates

Syscall names are x86_64 names. runc and crun resolve names per architecture
through libseccomp and skip names that do not exist on an architecture
(for example open/stat/poll do not exist on arm64, which only has *at forms).

Format reference: opencontainers/runtime-spec config-linux.md#seccomp and
moby/profiles/seccomp/default.json.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
OUT = HERE / "oci"

ARCHES = ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"]
# Docker's archMap would also add SCMP_ARCH_X86/SCMP_ARCH_X32 (x86_64) and
# SCMP_ARCH_ARM (aarch64). They are deliberately left out: a service image
# never needs the 32-bit ABIs, and omitting them makes runc emit the
# arch check that kills int $0x80 / x32 calls (SCMP_ACT_KILL on bad arch).

# Linux clone flags: CLONE_NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET
CLONE_NS_MASK = 0x7E020000  # = 2114060288, identical to Docker's default.json
AF_UNIX, AF_INET, AF_INET6, AF_NETLINK = 1, 2, 10, 16
NETLINK_ROUTE = 0
PROT_EXEC = 0x4

# --------------------------------------------------------------------------
# Building blocks
# --------------------------------------------------------------------------
# Everything a dynamically linked glibc/musl program touches between execve
# and main(), plus time, memory and signal basics.
RUNTIME_BASE = """
access arch_prctl brk clock_getres clock_gettime clock_nanosleep close
close_range dup dup2 dup3 execve exit exit_group faccessat faccessat2 fcntl
fstat fstatfs futex futex_waitv getcwd getdents64 getegid geteuid getgid getgroups
getpgrp getpid getppid getrandom getresgid getresuid getrlimit get_robust_list
gettid gettimeofday getuid lseek lstat madvise membarrier mmap munmap
mremap nanosleep newfstatat open openat pipe pipe2 poll ppoll pread64 preadv
prlimit64 pwrite64 pwritev read readlink readlinkat readv restart_syscall
rseq rt_sigaction rt_sigpending rt_sigprocmask rt_sigreturn rt_sigsuspend
rt_sigtimedwait sched_getaffinity sched_yield set_robust_list set_tid_address
sigaltstack stat statfs statx sysinfo time umask uname write writev
""".split()

# Event loops
EVENTS = """
epoll_create epoll_create1 epoll_ctl epoll_pwait epoll_pwait2 epoll_wait
eventfd eventfd2 select pselect6 signalfd signalfd4 timerfd_create
timerfd_gettime timerfd_settime
""".split()

# Server-side sockets (socket(2) itself is added with argument filters)
NET_SERVER = """
accept accept4 bind getpeername getsockname getsockopt listen recvfrom
recvmmsg recvmsg sendmmsg sendmsg sendto setsockopt shutdown socketpair
""".split()
NET_CLIENT = ["connect"]

FS_WRITE = """
chmod fchmod fchmodat chown fchown fchownat lchown fallocate fdatasync
flock fsync ftruncate link linkat mkdir mkdirat rename renameat renameat2
rmdir symlink symlinkat sync_file_range truncate unlink unlinkat utimensat
""".split()

# clone is NOT here: it is only allowed through CLONE_NO_NS (argument check).
# libseccomp rule: an unconditional rule for a syscall silently overrides
# every conditional rule for the same syscall, so a name must never appear
# in both forms (validate_profiles.py enforces this).
PROCESS = """
fork vfork wait4 waitid kill tgkill tkill setsid setpgid getpgid getsid
prctl getpriority setpriority sched_setaffinity getrusage times
setitimer getitimer alarm timer_create timer_delete timer_settime timer_gettime
timer_getoverrun
""".split()

CREDS = """
setuid setgid setgroups setresuid setresgid setreuid setregid setfsuid setfsgid
capget capset
""".split()

SYSV_IPC = "shmget shmat shmdt shmctl semget semop semtimedop semctl".split()

# --------------------------------------------------------------------------
# Rules with argument filters
# --------------------------------------------------------------------------
def rule(names: list[str], action: str = "SCMP_ACT_ALLOW", args: list[dict[str, Any]] | None = None,
         errno: int | None = None, comment: str | None = None) -> dict[str, Any]:
    r: dict[str, Any] = {"names": sorted(set(names)), "action": action}
    if args:
        r["args"] = args
    if errno is not None:
        r["errnoRet"] = errno
    if comment:
        r["comment"] = comment
    return r


def arg(index: int, value: int, op: str = "SCMP_CMP_EQ", value_two: int = 0) -> dict[str, Any]:
    return {"index": index, "value": value, "valueTwo": value_two, "op": op}


def socket_rules(families: list[int]) -> list[dict[str, Any]]:
    rules = [rule(["socket"], args=[arg(0, f)], comment=f"socket domain {f}")
             for f in families if f != AF_NETLINK]
    if AF_NETLINK in families:
        # Only NETLINK_ROUTE (glibc getaddrinfo AI_ADDRCONFIG, if_nameindex)
        rules.append(rule(["socket"], args=[arg(0, AF_NETLINK), arg(2, NETLINK_ROUTE)],
                          comment="AF_NETLINK / NETLINK_ROUTE only"))
    return rules


CLONE_NO_NS = rule(["clone"], args=[arg(0, CLONE_NS_MASK, "SCMP_CMP_MASKED_EQ", 0)],
                   comment="clone without CLONE_NEW* namespace flags")
CLONE3_ENOSYS = rule(["clone3"], "SCMP_ACT_ERRNO", errno=38,
                     comment="clone_args is a pointer: force glibc to fall back to clone(2)")
PERSONALITY = [rule(["personality"], args=[arg(0, v)], comment=f"personality {v:#x}")
               for v in (0x0, 0x8, 0x20000, 0x20008, 0xFFFFFFFF)]
MPROTECT_NOEXEC = [
    rule(["mprotect", "pkey_mprotect"], args=[arg(2, PROT_EXEC, "SCMP_CMP_MASKED_EQ", 0)],
         comment="W^X: mprotect without PROT_EXEC (like MemoryDenyWriteExecute=)"),
]
MPROTECT_ANY = [rule(["mprotect"], comment="unrestricted: JIT (e.g. PostgreSQL LLVM JIT) needs PROT_EXEC")]


def ioctl_rules(cmds: dict[str, int]) -> list[dict[str, Any]]:
    return [rule(["ioctl"], args=[arg(1, v)], comment=f"ioctl {name}") for name, v in cmds.items()]


IOCTL_BASIC = {"FIONBIO": 0x5421, "FIOCLEX": 0x5451, "FIONCLEX": 0x5450,
               "FIONREAD": 0x541B, "TCGETS": 0x5401, "TIOCGWINSZ": 0x5413}
IOCTL_PTY = {"TCSETS": 0x5402, "TCSETSW": 0x5403, "TCSETSF": 0x5404, "TIOCSWINSZ": 0x5414,
             "TIOCSCTTY": 0x540E, "TIOCNOTTY": 0x5422, "TIOCGPGRP": 0x540F,
             "TIOCSPGRP": 0x5410, "TIOCGPTN": 0x80045430, "TIOCSPTLCK": 0x40045431,
             "TCFLSH": 0x540B}


# runc loads the filter in runc:[2:INIT]. Without no-new-privileges it must do
# so while still privileged, i.e. BEFORE its last capget/prctl/chdir calls,
# which then run under the profile. Observed on the lab host (Docker 25.0.3,
# runc, journalctl -k with a SCMP_ACT_LOG copy of custom-daemon.json):
#   syscall=125 capget, 157 prctl, 80 chdir; enforcing runs then failed on
#   setgroups ("unable to setup user") when --user is given. With --security-opt
#   no-new-privileges the filter is loaded just before execve and none of
#   these are needed. They are kept so that profiles work in both modes.
RUNC_INIT = ["capget", "capset", "chdir", "prctl", "setgroups", "setgid", "setuid",
             "setresgid", "setresuid"]


def profile(desc: str, allow: list[str], extra: list[dict[str, Any]],
            default_errno: int = 1) -> dict[str, Any]:
    runc = sorted(set(RUNC_INIT) - set(allow))
    rules = [rule(allow)]
    if runc:
        rules.append(rule(runc, comment="runc init (only needed without no-new-privileges)"))
    return {
        "comment": desc,
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": default_errno,
        "architectures": ARCHES,
        "syscalls": rules + extra,
    }


PROFILES: dict[str, dict[str, Any]] = {}

PROFILES["custom-daemon"] = profile(
    "Single-process epoll TCP daemon (examples/seccomp/profiles/custom-daemon/echod.c). "
    "No fork, no exec after start, no file writes, no credential changes.",
    RUNTIME_BASE + EVENTS + NET_SERVER,
    socket_rules([AF_UNIX, AF_INET, AF_INET6]) + MPROTECT_NOEXEC + ioctl_rules(IOCTL_BASIC)
    + PERSONALITY,
)

PROFILES["nginx"] = profile(
    "nginx (master + workers, epoll, sendfile). Assumes no PCRE JIT (pcre_jit off), "
    "no njs/Lua JIT, no 'aio threads'. Validate with SCMP_ACT_LOG before enforcing.",
    RUNTIME_BASE + EVENTS + NET_SERVER + NET_CLIENT + FS_WRITE + PROCESS + CREDS
    + ["sendfile", "io_setup", "io_destroy", "io_getevents", "io_submit", "fadvise64",
       "getdents"],
    socket_rules([AF_UNIX, AF_INET, AF_INET6, AF_NETLINK]) + [CLONE_NO_NS, CLONE3_ENOSYS]
    + MPROTECT_NOEXEC + ioctl_rules(IOCTL_BASIC | {"FIOASYNC": 0x5452}) + PERSONALITY,
)

PROFILES["postgresql"] = profile(
    "PostgreSQL 14-17 server (postmaster, backends, WAL writer, checkpointer, "
    "autovacuum). mprotect PROT_EXEC is allowed for LLVM JIT (jit=on default since 12).",
    RUNTIME_BASE + EVENTS + NET_SERVER + NET_CLIENT + FS_WRITE + PROCESS + SYSV_IPC
    + ["fadvise64", "memfd_create", "mlock", "munlock", "msync", "readahead", "mincore",
       "copy_file_range", "sync", "syncfs", "getdents", "sched_setaffinity"],
    socket_rules([AF_UNIX, AF_INET, AF_INET6, AF_NETLINK]) + [CLONE_NO_NS, CLONE3_ENOSYS]
    + MPROTECT_ANY + ioctl_rules(IOCTL_BASIC) + PERSONALITY,
)

PROFILES["unbound"] = profile(
    "Unbound recursive resolver (threads, UDP/TCP 53 and DoT 853, chroot + privilege drop).",
    RUNTIME_BASE + EVENTS + NET_SERVER + NET_CLIENT + PROCESS + CREDS
    + ["chroot", "chdir", "unlink", "rename", "fsync", "ftruncate", "flock", "fchown"],
    socket_rules([AF_UNIX, AF_INET, AF_INET6, AF_NETLINK]) + [CLONE_NO_NS, CLONE3_ENOSYS]
    + MPROTECT_NOEXEC + ioctl_rules(IOCTL_BASIC) + PERSONALITY,
)

PROFILES["sshd"] = profile(
    "OpenSSH sshd for an SFTP-only / jump-host container (ForceCommand internal-sftp "
    "or restricted shells). WARNING: the filter is inherited by every session; a "
    "general-purpose login host needs a much broader profile (see README).",
    RUNTIME_BASE + EVENTS + NET_SERVER + NET_CLIENT + FS_WRITE + PROCESS + CREDS
    + ["chroot", "chdir", "fchdir", "getdents", "sendfile", "setrlimit"],
    socket_rules([AF_UNIX, AF_INET, AF_INET6, AF_NETLINK]) + [CLONE_NO_NS, CLONE3_ENOSYS]
    + MPROTECT_NOEXEC + ioctl_rules(IOCTL_BASIC | IOCTL_PTY) + PERSONALITY,
)
# Note: sshd running as root calls vhangup(2) on the session pty
# (sshpty.c: pty_make_controlling_tty). It is in @system-service on systemd
# but intentionally absent here; add it if root logins with a pty are needed.

# A general container baseline: stricter than Docker's default (no 32-bit ABIs,
# no io_uring, no ptrace/process_vm_*, no keyrings, no namespace creation even
# with CAP_SYS_ADMIN, no mount API, no bpf/perf, no userfaultfd).
PROFILES["container-baseline"] = profile(
    "Hardened general-purpose container baseline (allowlist). Stricter than "
    "moby/profiles/seccomp/default.json: no io_uring, ptrace, process_vm_*, keyrings, "
    "namespaces, mount API, bpf, perf_event_open, userfaultfd, 32-bit ABIs.",
    RUNTIME_BASE + EVENTS + NET_SERVER + NET_CLIENT + FS_WRITE + PROCESS + CREDS + SYSV_IPC
    + """chdir fchdir chroot getdents fadvise64 memfd_create mlock mlock2 munlock mlockall
    munlockall msync mincore readahead copy_file_range splice tee vmsplice sendfile
    sync syncfs inotify_init inotify_init1 inotify_add_watch inotify_rm_watch
    getxattr lgetxattr fgetxattr listxattr llistxattr flistxattr setxattr lsetxattr
    fsetxattr removexattr lremovexattr fremovexattr mknod mknodat sched_getparam
    sched_setparam sched_getscheduler sched_setscheduler sched_get_priority_max
    sched_get_priority_min sched_rr_get_interval sched_getattr sched_setattr
    getcpu setrlimit execveat ioprio_get ioprio_set mq_open mq_unlink mq_timedsend
    mq_timedreceive mq_notify mq_getsetattr msgget msgsnd msgrcv msgctl pidfd_open
    pidfd_send_signal process_mrelease rt_tgsigqueueinfo rt_sigqueueinfo
    landlock_create_ruleset landlock_add_rule landlock_restrict_self
    pkey_alloc pkey_free mbind get_mempolicy set_mempolicy set_mempolicy_home_node
    utime utimes futimesat creat""".split(),
    socket_rules([AF_UNIX, AF_INET, AF_INET6, AF_NETLINK])
    + [CLONE_NO_NS, CLONE3_ENOSYS]
    + [rule(["mprotect", "pkey_mprotect"], comment="JIT runtimes (JVM, V8, .NET) need PROT_EXEC")]
    # ioctl is allowed unconditionally. A JSON rule "ERRNO if arg1 == TIOCSTI"
    # would (a) be ignored next to an unconditional allow and (b) be bypassable
    # with high bits set, because OCI comparisons are 64-bit while the kernel
    # truncates cmd to unsigned int (CVE-2019-10063 pattern). Rely on
    # dev.tty.legacy_tiocsti=0 (6.2+) and on not passing a host tty instead.
    + [rule(["ioctl"], comment="all ioctls: see README for TIOCSTI")]
    + PERSONALITY,
)


def main() -> None:
    OUT.mkdir(exist_ok=True)
    for name, prof in PROFILES.items():
        path = OUT / f"{name}.json"
        path.write_text(json.dumps(prof, indent=2) + "\n", encoding="utf-8")
        n = len(prof["syscalls"][0]["names"])
        print(f"wrote {path.relative_to(HERE)}: {n} unconditional + "
              f"{len(prof['syscalls']) - 1} conditional rules")


if __name__ == "__main__":
    main()
