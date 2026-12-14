# 06 — Driver with capability checks

**Purpose.** This example shows which capability check to use where. The module evaluates three `CAP_SYS_ADMIN` checks and reports them, and it gates two "privileged operations": one correctly, one with an anti-pattern.

| Check | Credentials examined | Namespace | Use it for |
|---|---|---|---|
| `capable(cap)` | current task (`current_cred()`) | initial user ns | Global operations in syscall context that are not tied to an open file (`kernel/capability.c`) |
| `ns_capable(ns, cap)` | current task | `ns` | Resources **owned by** `ns`. With `ns = current_user_ns()` it is satisfied by any user namespace root, and unprivileged users can create those with `unshare -Ur` (when allowed by `user.max_user_namespaces`, the Debian/Ubuntu `kernel.unprivileged_userns_clone` patch, or AppArmor policy) |
| `file_ns_capable(file, ns, cap)` | `file->f_cred`, the **opener** | `ns` | Checks inside `read()`/`write()`/`ioctl()`/`mmap()` handlers |

**Why open-time credentials matter.** A file descriptor is a capability. It can be inherited across `fork()`/`execve()` (including into a setuid binary, which then writes to an inherited stdout/stderr), passed with `SCM_RIGHTS`, or kept after a privileged process drops its privileges. If a handler checks `capable()`, it authorizes whoever issues the call, so a privileged program tricked into writing to an attacker-supplied descriptor becomes a **confused deputy**. That is the pattern behind CVE-2012-0056 (`/proc/<pid>/mem`, "Mempodipper"), whose fix moved the access decision to `open()`. Using `file_ns_capable()` makes the authority come from the opener, and that matches the UNIX contract that permission is checked once, at open.

**Security properties demonstrated.**

- `LKS_CAPS_PRIV_OP` uses `file_ns_capable(file, &init_user_ns, CAP_SYS_ADMIN)`, the correct check.
- `LKS_CAPS_PRIV_OP_CURRENT` uses `capable(CAP_SYS_ADMIN)`, the anti-pattern kept for contrast.
- The node is 0666 **for the lab only**, so that unprivileged users and user namespaces can run the report.

Side effects to know about: `capable()` and `ns_capable()` set `PF_SUPERPRIV` on success, and they call the LSM `capable` hook, which may generate audit records (an SELinux AVC, an AppArmor `capability` denial). Use `ns_capable_noaudit()` / `has_capability_noaudit()` for probing that must stay silent.

**Prerequisites.** All the APIs exist in every supported kernel (`file_ns_capable()` since 3.9, commit 935d8aabd433 "Add file_ns_capable() helper function for open-time capability checking" `[VERIFY: tag]`). Unprivileged user namespaces must be allowed for the `unshare -Ur` test. Ubuntu 24.04 restricts them through AppArmor (`kernel.apparmor_restrict_unprivileged_userns=1`) `[VERIFY: per distribution]`.

## Build

```sh
make W=1
```

## Install and test `[LAB ONLY]` `[ROOT REQUIRED: CAP_SYS_MODULE; the --drop test starts as root to demonstrate privilege dropping]`

```sh
sudo insmod ./lks_caps.ko
./test_caps                 # unprivileged
sudo ./test_caps --drop     # root opens, drops to 65534, reuses the fd
unshare -Ur ./test_caps     # "root" in a new user namespace
```

## Expected output

This output is expected from the code. It was not captured (the module was not loaded on the lab host).

```
$ sudo ./test_caps --drop
== after open
  opener euid=0 caller euid=0 init_userns=1
  capable(CAP_SYS_ADMIN)                     = 1
  ns_capable(current_user_ns, CAP_SYS_ADMIN) = 1
  file_ns_capable(f, init_user_ns, ...)      = 1
  PRIV_OP (file_ns_capable)  -> ok
  PRIV_OP_CURRENT (capable)  -> ok
== same fd after dropping to uid 65534
  opener euid=0 caller euid=65534 init_userns=1
  capable(CAP_SYS_ADMIN)                     = 0
  ns_capable(current_user_ns, CAP_SYS_ADMIN) = 0
  file_ns_capable(f, init_user_ns, ...)      = 1
  PRIV_OP (file_ns_capable)  -> ok
  PRIV_OP_CURRENT (capable)  -> Operation not permitted

$ unshare -Ur ./test_caps
== after open
  opener euid=1000 caller euid=1000 init_userns=0
  capable(CAP_SYS_ADMIN)                     = 0
  ns_capable(current_user_ns, CAP_SYS_ADMIN) = 1     <- satisfied by userns "root"
  file_ns_capable(f, init_user_ns, ...)      = 0
  PRIV_OP (file_ns_capable)  -> Operation not permitted
  PRIV_OP_CURRENT (capable)  -> Operation not permitted
```

The `euid` values are reported as seen from the initial user namespace (`from_kuid_munged(&init_user_ns, ...)`), so the user namespace "root" shows up as uid 1000.

## Cleanup

```sh
sudo rmmod lks_caps
make clean
```

## Security analysis

- **Lesson 1:** the second run shows that `capable()` and `file_ns_capable()` disagree as soon as the caller is not the opener. Choose deliberately. For handlers on an open file, the opener's credentials are the norm (the network stack, for example, uses `sk_net_capable()`/`file_ns_capable()` for exactly this reason).
- **Lesson 2:** the third run shows that `ns_capable(current_user_ns(), ...)` is true for an unprivileged user. Hardware, global kernel state and anything shared across namespaces must be checked against `&init_user_ns`.
- **Not covered:** an LSM can still deny a check that DAC/capabilities would allow (`security_capable()`), and capability bounding sets/`no_new_privs` affect what a process can ever regain. See chapter [08](../../../../docs/08-rbac-mac-capabilities/README.md).

**Validation (6.8.0-149-generic):** `make W=1` gives 0 diagnostics. `checkpatch --strict` gives 0/0/0 on all three files. `driver-audit.sh` reports the intended DA008 (0666) and DA009 (`ns_capable(current_user_ns())`).
