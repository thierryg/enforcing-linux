# ns-02 — A minimal rootless container with `clone3(2)` and `pivot_root(2)`

Chapter: [19 — Namespaces, cgroups and containers](../../../docs/19-containers/README.md), sections
[19.1](../../../docs/19-containers/19.1-namespaces.md) and
[19.6 chroot vs pivot_root](../../../docs/19-containers/19.6-isolation-tools.md#chroot-vs-pivot_root).

## Purpose and security property

This builds what an OCI runtime (runc, crun) does at its core, with no privileges:

| Step | Who | Call |
|---|---|---|
| 1 | parent | `clone3({.flags = CLONE_NEWUSER\|CLONE_NEWNS\|CLONE_NEWPID\|CLONE_NEWUTS\|CLONE_NEWIPC, .exit_signal = SIGCHLD})` |
| 2 | parent | writes `/proc/<child>/setgroups` = `deny`, `uid_map` = `0 <uid> 1`, `gid_map` = `0 <gid> 1` |
| 3 | child | `sethostname("ns-demo")`: works, because the child owns this UTS namespace |
| 4 | child | `mount(NULL, "/", NULL, MS_REC\|MS_PRIVATE)`: stops propagation back to the host |
| 5 | child | `mount("tmpfs", newroot, "tmpfs", MS_NOSUID\|MS_NODEV, "size=16m")`: the new root must be a mount point |
| 6 | child | read-only bind mounts of `/usr` (and the `/bin`, `/lib*` symlinks on merged-`/usr` systems) |
| 7 | child | `mount("proc", newroot/proc, ...)`: **before** `pivot_root` (see below) |
| 8 | child | `pivot_root(newroot, newroot/.oldroot)`, `chdir("/")`, `umount2("/.oldroot", MNT_DETACH)` |
| 9 | child | shows that `/home` is gone and that `/usr` is read-only |

**Why `pivot_root` and not `chroot`:** `chroot(2)` changes only the process's root directory. The
old root stays mounted in the mount namespace and can be reached again: with an fd opened before
the chroot, by a second `chroot` + `chdir("..")` with `CAP_SYS_CHROOT`, or through
`/proc/<pid>/root`. `pivot_root` swaps the root **mount** of the whole mount namespace. Once the
old root is detached, no path leads to the host tree. runc refuses to use `chroot` unless you
force it (`--no-pivot`) and documents that this is insecure.

**Why procfs is mounted before `pivot_root`:** an unprivileged `proc` (or `sysfs`) mount is allowed
only if a *fully visible* instance of the same filesystem is already mounted in the mount namespace
(`fs/namespace.c: mount_too_revealing()`, earlier named `fs_fully_visible()`; the check dates from the Linux 3.x series `[VERIFY: exact version]`). After the
old root is detached there is no such instance, and the mount fails with `EPERM`. That is what the
first version of this demo did. This is also why container runtimes mount `/proc` while the host
tree is still attached, and why masking `/proc` paths with bind mounts (`/proc/kcore`,
`/proc/sys`, ...) is done afterwards.

## Prerequisites

Same as [ns-01](../ns-01-userns-unshare/README.md#prerequisites), plus `clone3`, which needs Linux ≥ 5.3.
glibc 2.35 has no `clone3()` wrapper, so the code calls `syscall(SYS_clone3, ...)`.

## Build and run

```console
$ make
$ ./ns_pivot
```

## Expected output (lab host, kernel 6.8)

```text
[parent] clone3 -> child pid 181563 in host PID ns
[child] pid=1 uid=0 (inside new namespaces)
[child] hostname=ns-demo
[child] ls /: tmp proc lib64 lib bin usr
[child] ls /proc/self/ns: net uts ipc pid pid_for_children user mnt cgroup time time_for_children
[child] /home exists? no
[child] create in /usr -> Read-only file system (expected: RO bind)
[child] umount /usr -> ok (only affects our mount ns)
[parent] child exited with 0; removed /tmp/ns-pivot-mwvfBz
```

## Cleanup

The tmpfs and the bind mounts exist only in the child's mount namespace and disappear with it. The
parent removes the empty `/tmp/ns-pivot-XXXXXX` directory. Run `make clean` to remove the binary.

## Security analysis and what is missing compared to a real runtime

This demo isolates the **view** of the system, but it is not a security boundary yet. A production
runtime also:

- creates a **network namespace** as well (`CLONE_NEWNET`, plus usually `CLONE_NEWCGROUP`). This
  demo omits it, so the child still shares the host network stack;
- drops capabilities in the bounding set, sets `PR_SET_NO_NEW_PRIVS`, and installs a **seccomp**
  filter (see [13 — seccomp](../../../docs/13-seccomp/README.md));
- applies an LSM label: an AppArmor profile or an SELinux `container_t` type;
- puts the process in a **cgroup** with `memory.max` and `pids.max`
  (see [19.2](../../../docs/19-containers/19.2-cgroups.md));
- masks `/proc` and `/sys` paths and makes `/proc/sys`, `/proc/sysrq-trigger` and so on read-only;
- opens every path with `openat2(RESOLVE_IN_ROOT|RESOLVE_NO_SYMLINKS)`-style safe resolution. Its
  absence caused CVE-2021-30465 and the 2025 runc mount races CVE-2025-31133/52565/52881
  (see [19.9](../../../docs/19-containers/19.9-container-escapes.md)).
