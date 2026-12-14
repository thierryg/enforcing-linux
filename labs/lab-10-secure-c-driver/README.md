# Lab 10 — A secure misc character driver in C

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (also builds on 6.8) · **Distributions:** Debian 13, Ubuntu 24.04 LTS, Fedora 43, Rocky Linux 9/10 · **Tools:** GCC ≥ 11 or Clang ≥ 14, GNU make, kernel headers matching the running kernel, util-linux `setpriv` · **Architectures:** x86_64, ARM64 · **Maturity:** stable upstream APIs (`misc_register()`, `file_ns_capable()`, `memdup_user()`, `simple_read_from_buffer()`) · **Verified:** 2026-12-10 against kernel 6.8.0-149 headers (module built with `W=1`, `checkpatch.pl --strict`), docs.kernel.org (driver-api/misc_devices, userspace-api/ioctl), the kernel sources listed in the References section

**Lab card:** VM `debian13` (or `ubuntu2404`, `fedora`, `rocky9`, `rocky10`), **no** Secure Boot (see lab 09 for signed modules) · 45–60 min · intermediate · SPEC §13, §13.1, §24 (lab 10) · `[LAB ONLY]`

## Contents

1. [Objectives](#1-objectives)
2. [Prerequisites](#2-prerequisites)
3. [Required packages](#3-required-packages)
4. [Architecture](#4-architecture)
5. [Source code](#5-source-code)
6. [Configuration](#6-configuration)
7. [Execution commands](#7-execution-commands)
8. [Expected output](#8-expected-output)
9. [Verification](#9-verification)
10. [Troubleshooting](#10-troubleshooting)
11. [Cleanup](#11-cleanup)
12. [Security analysis](#12-security-analysis)
13. [Further exercises](#13-further-exercises)

## 1. Objectives

In this lab you build and load a small misc character driver, `lab10_drv`, that defends every boundary between user space and the kernel. Then you watch each defense work from a user-space test program built with strict flags.

When you finish you can:

- give a device node a restrictive mode **at creation time** with `struct miscdevice.mode = 0600`, so you need no udev rule to close the race window;
- check a capability against the **opener's** credentials with `file_ns_capable(filp, &init_user_ns, CAP_SYS_ADMIN)`, and explain why `capable()` (which checks `current`) is weaker for an fd-based API;
- bound every `copy_from_user()`/`copy_to_user()` with a length you validated earlier, copy into private buffers **outside** the mutex, and say why a user page fault must never happen while you hold a device lock;
- design an ioctl ABI with `_IOR`/`_IOW`/`_IO`, fixed-width types, no padding and reserved fields that must be zero;
- rely on `fops.owner = THIS_MODULE` and the per-open allocation in `open()`/`release()` for safe module lifetime;
- prove that the capability check is independent of DAC by running the same test as root **without** `CAP_SYS_ADMIN` in the bounding set.

## 2. Prerequisites

- A disposable VM: `labs/common/vm/create-vm.sh --distro debian13 --name lab10` and then `labs/common/vm/ssh-vm.sh lab10`. To copy the repository into the VM, see `labs/common/README.md`.
- Do **not** enable `--secure-boot` for this lab. With Secure Boot on, Debian, Ubuntu and Fedora kernels enable lockdown in integrity mode, which refuses the unsigned `lab10_drv.ko`. Lab 09 shows you how to sign it.
- You should be comfortable reading kernel C and the `file_operations` model (see [../../docs/14-drivers-c/README.md](../../docs/14-drivers-c/README.md)).
- Toolchain: `sudo labs/common/install-toolchain.sh --group kernel-build`.
- Root inside the VM. `insmod` needs `CAP_SYS_MODULE`: `[ROOT REQUIRED: init_module(2)]`.

## 3. Required packages

| Family | Command |
|---|---|
| Debian 13 / Ubuntu 24.04 | `apt install build-essential linux-headers-$(uname -r) util-linux kmod` |
| Fedora 43 / Rocky 9 / Rocky 10 | `dnf install gcc make kernel-devel-$(uname -r) util-linux kmod` |
| openSUSE Tumbleweed | `zypper install gcc make kernel-default-devel util-linux kmod` |
| Arch | `pacman -S base-devel linux-headers util-linux kmod` |
| Alpine | `apk add build-base linux-lts-dev util-linux-misc kmod` |
| Gentoo | `emerge --ask sys-kernel/gentoo-sources sys-apps/util-linux` (headers come from the configured source tree) |

Notes:

- On Debian 13, `linux-headers-$(uname -r)` pulls in `linux-kbuild-6.12.N+deb13`. That package contains `scripts/sign-file`, but no trixie package contains `checkpatch.pl` (packages.debian.org contents search). Ubuntu's headers package does contain `checkpatch.pl` (verified on Ubuntu 22.04 HWE 6.8.0-149). Fedora and Rocky `kernel-devel` copy the whole `scripts/` tree, so `checkpatch.pl` should be there too `[VERIFY: inferred from kernel.spec, not from a file list]`. Anywhere else, take `checkpatch.pl` from a full kernel source tree.
- On Debian, Ubuntu and Fedora, `setpriv` is part of the `util-linux` package (on Debian 13 and Ubuntu 22.04, `dpkg -S /usr/bin/setpriv` → `util-linux`). Alpine ships it in `util-linux-misc` `[VERIFY: Alpine subpackage name]`.

## 4. Architecture

```mermaid
flowchart LR
  subgraph US[User space]
    T[test_lab10<br/>PIE, RELRO, FORTIFY]
    T2[setpriv --bounding-set=-sys_admin<br/>test_lab10 --no-admin]
  end
  subgraph K[Kernel]
    VFS[VFS open/read/write/ioctl]
    MISC[misc core<br/>misc_open → fops_get]
    subgraph D[lab10_drv]
      O[open: kzalloc per-file state]
      R[read: snapshot under mutex<br/>copy_to_user outside]
      W[write: memdup_user outside<br/>memcpy under mutex]
      I[ioctl: full cmd match<br/>GET_INFO _IOR / SET_CFG _IOW / CLEAR _IO]
      C{file_ns_capable<br/>f_cred, init_user_ns,<br/>CAP_SYS_ADMIN}
      S[(device state<br/>4 KiB buffer + mutex)]
    end
  end
  DEVT[devtmpfs<br/>/dev/lks_lab10 crw------- root root]
  T --> DEVT --> VFS --> MISC --> O
  T2 --> DEVT
  VFS --> R & W & I
  I -- SET_CFG/CLEAR --> C -- allowed --> S
  C -- denied --> EPERM[-EPERM + ratelimited log]
  R & W --> S
```

Access control has three layers, and each one is independent of the others:

1. **DAC on the node.** devtmpfs creates `/dev/lks_lab10` with mode 0600 (`miscdevice.mode`), so only uid 0 can `open()` it.
2. **Capability on privileged operations.** `SET_CFG` and `CLEAR` also require `CAP_SYS_ADMIN` in the initial user namespace, checked against `filp->f_cred`.
3. **Input validation.** This happens on every path, privileged or not.

## 5. Source code

All files are in [`src/`](src/).

| File | Role |
|---|---|
| [`src/lab10_uapi.h`](src/lab10_uapi.h) | The ABI shared by the module and the test: ioctl numbers, `struct lab10_info` (24 bytes) and `struct lab10_cfg` (16 bytes), with no implicit padding. |
| [`src/lab10_drv.c`](src/lab10_drv.c) | The module (about 300 lines). |
| [`src/test_lab10.c`](src/test_lab10.c) | The user-space test. It checks each errno it expects and exits non-zero on the first mismatch it counts. |
| [`src/Makefile`](src/Makefile) | `make module` builds with Kbuild against `/lib/modules/$(uname -r)/build`. `make test` builds the test with the flags from CONTRIBUTING.md. `make check` runs checkpatch. `make clean` removes the build output. |
| [`run.sh`](run.sh), [`verify.sh`](verify.sh), [`cleanup.sh`](cleanup.sh) | The lab automation scripts. They follow the `labs/common/lib.sh` contract. |

Key excerpts from `lab10_drv.c`:

```c
static struct miscdevice lab10_misc = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= LAB10_DEVNAME,
	.fops	= &lab10_fops,
	.mode	= 0600,			/* devtmpfs node: crw------- root root */
};

static bool lab10_admin(const struct file *filp)
{
	if (file_ns_capable(filp, &init_user_ns, CAP_SYS_ADMIN))
		return true;
	pr_notice_ratelimited("denied privileged ioctl (pid %d, comm %s)\n",
			      task_pid_nr(current), current->comm);
	return false;
}
```

```c
	/* memdup_user(): bounded kmalloc + copy_from_user, outside the lock. */
	tmp = memdup_user(ubuf, count);          /* count <= LAB10_BUF_SIZE checked first */
	...
	ret = mutex_lock_interruptible(&lab10.lock);
	...
		memcpy(lab10.data, tmp, count);
		memset(lab10.data + count, 0, LAB10_BUF_SIZE - count);
```

### Why `CAP_SYS_ADMIN` and not a narrower capability

capabilities(7) asks driver authors to avoid `CAP_SYS_ADMIN` when a more specific capability fits. None fits here. "Reconfigure this device" is not `CAP_NET_ADMIN` (network configuration), not `CAP_SYS_RAWIO` (raw I/O ports and memory) and not `CAP_SYS_RESOURCE` (resource limits). Borrowing one of those would oblige administrators to grant unrelated powers to the one service that needs this device. Because the node is already 0600 root:root, the capability check is **defense in depth**. It still denies a root process that has dropped `CAP_SYS_ADMIN`, for example a systemd service with `CapabilityBoundingSet=`, a process run under `setpriv`, or most container runtimes. If a real driver had only a single privileged operation, a cleaner design would be to create a second node with its own group and no capability check, or to use an LSM hook.

### Why `file_ns_capable()` and `&init_user_ns`

- `capable(CAP_X)` tests `current`. A privileged process might open the node and hand the fd to an unprivileged helper (via `SCM_RIGHTS` or inheritance). A check against `current` then judges the helper, and the opener's privilege becomes irrelevant. That is acceptable but surprising. The more serious issue is the reverse: a setuid-root helper tricked into calling `ioctl()` on an fd the attacker opened. `file_ns_capable()` tests `filp->f_cred`, the credentials captured at `open()`, so the privilege is bound to whoever obtained the fd. This is the confused-deputy rule from `Documentation/security/credentials.rst` ("open file credentials").
- `ns_capable(current_user_ns(), …)` would accept a `CAP_SYS_ADMIN` that an unprivileged user gets for free inside a user namespace (`unshare -r`). Device state is global, so the lab checks against `init_user_ns`.

## 6. Configuration

The module needs no kernel configuration beyond `CONFIG_MODULES=y` and module unloading (`CONFIG_MODULE_UNLOAD=y`, which `cleanup.sh` needs). Check that they are set:

```bash
grep -E '^CONFIG_MODULES=|^CONFIG_MODULE_UNLOAD=|^CONFIG_DEVTMPFS=' /boot/config-$(uname -r)
cat /sys/kernel/security/lockdown 2>/dev/null   # expect [none] for an unsigned module
```

Compile-time knobs:

| Knob | Where | Effect |
|---|---|---|
| `W=1` | `make module W=1` | Enables extra kernel warnings (`-Wmissing-prototypes`, `-Wunused-but-set-variable`, etc.). `ccflags-y := -Werror` in the Makefile turns every warning into a build failure. |
| `KDIR=` | `make KDIR=/path/to/tree` | Builds against a source tree other than the running kernel's. |
| `LLVM=1` | `make module LLVM=1` | Uses Clang. You must use it when the kernel itself was built with Clang (the kernel's `.config` then has `CONFIG_CC_IS_CLANG=y`). |

## 7. Execution commands

Run everything **inside the lab VM**:

```bash
cd labs/lab-10-secure-c-driver
./run.sh --dry-run          # show what will be done
sudo ./run.sh               # build (W=1), insmod, run both tests
./verify.sh                 # read-only checks
```

Equivalent manual steps:

```bash
make -C src module W=1
make -C src test
make -C src check           # checkpatch.pl --strict --no-tree, if present in KDIR
sudo insmod src/lab10_drv.ko
ls -l /dev/lks_lab10
sudo src/test_lab10
sudo setpriv --bounding-set=-sys_admin -- src/test_lab10 --no-admin
sudo dmesg | grep lab10_drv
```

Try it as an unprivileged user too: `src/test_lab10` should fail at `open()` with `EACCES`. DAC stops you before any driver code runs.

## 8. Expected output

Build output (recorded on the lab host, Ubuntu 22.04 HWE, headers 6.8.0-149-generic, GCC 12.3):

```text
$ make -C src module W=1
  CC [M]  .../src/lab10_drv.o
  MODPOST .../src/Module.symvers
  CC [M]  .../src/lab10_drv.mod.o
  LD [M]  .../src/lab10_drv.ko
$ checkpatch.pl --strict --no-tree -f lab10_drv.c lab10_uapi.h
total: 0 errors, 0 warnings, 0 checks, 305 lines checked            (lab10_drv.c)
CHECK: Prefer using the BIT macro                                     (lab10_uapi.h)
total: 0 errors, 0 warnings, 1 checks, 54 lines checked
```

The single `CHECK` is a known false positive for UAPI headers, because `BIT()` lives in the kernel-internal `<linux/bits.h>`. The header documents this in a comment.

Device node and test (expected in the VM; host loading was **not** performed):

```text
crw------- 1 root root 10, 122 Dec 10 15:02 /dev/lks_lab10
[PASS] write 21 bytes -> OK (expected OK)
[PASS] write returned full length
[PASS] read back -> OK (expected OK)
[PASS] read content matches
[PASS] second read returns EOF (0)
[PASS] write BUF_SIZE+1 bytes -> File too large (expected File too large)
[PASS] write from NULL pointer -> Bad address (expected Bad address)
[PASS] ioctl GET_INFO -> OK (expected OK)
[PASS] ABI version is 1
       info: buf_size=4096 data_len=21 max_len=4096 flags=0 open_count=1
[PASS] ioctl unknown cmd -> Inappropriate ioctl for device (expected ...)
[PASS] ioctl GET_INFO with wrong size -> Inappropriate ioctl for device (expected ...)
[PASS] SET_CFG reserved!=0 -> Invalid argument (expected Invalid argument)
...
OK: 0 failure(s)
```

With `--no-admin`, `SET_CFG` and `CLEAR` report `Operation not permitted (expected Operation not permitted)`, and the kernel log shows:

```text
lab10_drv: registered /dev/lks_lab10 (minor 122)
lab10_drv: denied privileged ioctl (pid 2412, comm test_lab10)
```

The minor number is dynamic, so yours may differ.

## 9. Verification

`./verify.sh` is read-only. It checks that the module is loaded, that the node is a character device with mode `0600` owned by `root:root`, that the node cannot be read by a non-root caller, and that the module license is `GPL`. It prints `[PASS]`/`[FAIL]` for each check and exits 0 only if every check passes.

Further manual checks:

```bash
sudo cat /sys/module/lab10_drv/refcnt        # 0 when no fd is open
sudo sh -c 'exec 3<>/dev/lks_lab10; cat /sys/module/lab10_drv/refcnt; rmmod lab10_drv; exec 3>&-'
#   -> 1, then "rmmod: ERROR: Module lab10_drv is in use": fops.owner pins the module
cat /proc/sys/kernel/tainted                  # bit 12 (4096, "O") set: out-of-tree module
```

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `make: *** /lib/modules/…/build: No such file or directory` | Headers for the running kernel are not installed, or the kernel was upgraded without a reboot. | Install `linux-headers-$(uname -r)` / `kernel-devel-$(uname -r)`, or reboot into the newest kernel. |
| `insmod: ERROR: could not insert module …: Key was rejected by service` | Module signature enforcement or lockdown is active (Secure Boot VM). | Recreate the VM without `--secure-boot`, or sign the module (lab 09). |
| `insmod: … Invalid module format`, with `version magic` in dmesg | Built against different headers or with a different compiler configuration. | Rebuild in the VM with the matching `KDIR`. |
| `warning: the compiler differs from the one used to build the kernel` | Same GCC version but a different binary name. | Harmless when the versions match. Otherwise install the kernel's compiler. |
| Test reports `open(/dev/lks_lab10): Permission denied` | The test ran as a non-root user. | This is the expected DAC behavior. Run it with `sudo`. |
| `setpriv: unknown capability "sys_admin"` | Very old util-linux. | Use `capsh --drop=cap_sys_admin -- -c …` (libcap). |
| `ERROR: modpost: "file_ns_capable" undefined` | Not expected: `file_ns_capable` is `EXPORT_SYMBOL` in `kernel/capability.c`. | Check that `KDIR` points at a complete build tree (`Module.symvers` present). |

## 11. Cleanup

```bash
sudo ./cleanup.sh            # rmmod lab10_drv; make -C src clean
./cleanup.sh --dry-run       # preview
labs/common/vm/destroy-vm.sh lab10   # on the host, when done with the VM
```

`rmmod` fails while any process holds the device open. Close it first (`sudo fuser -v /dev/lks_lab10`).

## 12. Security analysis

| Vulnerability class (SPEC §13.1) | How this driver avoids it | Residual risk / limit |
|---|---|---|
| Buffer overflow | `count > LAB10_BUF_SIZE` is rejected **before** allocation. `memdup_user()` allocates exactly `count`. Every `memcpy` stays within `LAB10_BUF_SIZE`. | None known in this code. |
| Integer overflow | All lengths are `size_t`/`u32` and compared against a constant. No arithmetic on user-supplied sizes. | — |
| Uninitialized memory / info leak | `struct lab10_info info = { }` has no padding by design. The buffer tail is zeroed on each write. Temporaries are freed with `kfree_sensitive()`. | `kfree_sensitive()` does not protect against a concurrent reader of freed slab memory, which needs `init_on_free=1`. |
| Double fetch / TOCTOU | Every user structure is copied once (`copy_from_user(&cfg …)`) and only the kernel copy is validated and used. | — |
| Race conditions | The device mutex protects `data`, `data_len`, `max_len` and `flags`. `open_count` is atomic. | Between `GET_INFO` and the next `write()`, another opener may change the configuration. This is inherent to a shared device. |
| Lock held across user faults | No `copy_*_user` runs under the mutex. A `userfaultfd`- or FUSE-backed page therefore cannot stall other openers. This is a classic exploitation primitive, used to widen race windows. | `mutex_lock_interruptible()` lets signals abort waiters. |
| Use-after-free / refcount | `fops.owner` pins the module while a file is open. The per-open state is freed only in `release()`, which the VFS calls once after the last `fput()`. | The global state is static. A driver with dynamically allocated devices (hot-unplug) needs `kref` plus a "dead" flag. |
| Unsafe ioctl | The full command word is matched, which validates type, number, direction and size together. Unknown commands get `-ENOTTY`. Unknown flags and non-zero reserved fields get `-EINVAL`. `compat_ptr_ioctl` is correct because the structs are 32/64-bit neutral. | The magic is unregistered (lab only). |
| Privilege escalation | DAC 0600 plus `CAP_SYS_ADMIN` checked on `f_cred` in `init_user_ns`. | Root in the init namespace with `CAP_SYS_ADMIN` controls the device fully, which is by design. |
| DMA attacks | Not applicable: no hardware. See [../../docs/14-drivers-c/README.md](../../docs/14-drivers-c/README.md) for the IOMMU discussion. | — |

What this lab does **not** demonstrate: auditing of privileged operations (see `../../examples/c/drivers/10-audit-integration/`), sysfs attributes (`../../examples/c/drivers/04-sysfs/`) and fuzzing. Run syzkaller with a description of the ioctls. The kernel's `CONFIG_HARDENED_USERCOPY` adds a run-time check that `copy_to_user()` source objects lie within a single slab object or the stack. This driver is correct without it, but keep it enabled in production kernels.

## 13. Further exercises

1. Replace the explicit `mutex_lock_interruptible()`/`mutex_unlock()` pairs with `scoped_cond_guard(mutex_intr, …)` from `<linux/cleanup.h>` (6.5+), and compare the error paths.
2. Add `LAB10_IOC_GET_INFO2` with a size-versioned struct: read `_IOC_SIZE(cmd)`, accept any size ≥ v1, and zero-fill the rest, following the extensible-struct pattern of `clone3()` and `openat2()`.
3. Make the driver support several minors, with `kref`-managed per-device state and a hot-unplug path. Prove with KASAN (`CONFIG_KASAN=y`) that a `read()` racing `misc_deregister()` cannot touch freed memory.
4. Deliberately move `copy_to_user()` inside the mutex. Use a `userfaultfd` program to block it, and observe a second opener hang in `mutex_lock_interruptible()`.
5. Write a minimal syzkaller description (`sys/linux/dev_lks_lab10.txt`) for the three ioctls and fuzz the module in a QEMU VM.
6. Compare with the Rust version of a misc device in lab 11 (`samples/rust/rust_misc_device.rs`, 6.14+).

See also: [../../examples/c/drivers/](../../examples/c/drivers/) (drivers 01–10), [../../docs/14-drivers-c/README.md](../../docs/14-drivers-c/README.md), [lab 09](../lab-09-module-signing/README.md) (signing this module), [lab 11](../lab-11-rust-for-linux/README.md).

## Verification log

- The module was built on the lab host against `/lib/modules/6.8.0-149-generic/build` with `make module W=1`, with no warnings. `checkpatch.pl --strict --no-tree -f` (from the Ubuntu headers package) reported 0 errors and 0 warnings for the driver, and 1 CHECK (BIT macro) for the UAPI header, which is justified. The test program was built with `-Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now`. `readelf -d` shows `BIND_NOW` and `FLAGS_1 NOW PIE`. All artifacts were removed with `make clean`.
- **Not run on the host:** `insmod` and the test against the device. They are expected to run in the VM. The expected output in section 8 comes from the code paths, not from a recorded run.
- `run.sh --dry-run` and `cleanup.sh --dry-run` ran on the host. `run.sh` without `--dry-run` refused to run ("systemd-detect-virt --vm reports 'none'").
- `file_ns_capable()` is declared in `include/linux/capability.h` (6.8 headers) and exported from `kernel/capability.c`. `miscdevice.mode` is present in `include/linux/miscdevice.h`.
- Open items: `[VERIFY: Alpine subpackage name]` for `setpriv`.

## References

- Kernel documentation, *Miscellaneous Devices* (driver-api): https://docs.kernel.org/driver-api/misc_devices.html
- Kernel documentation, *ioctl based interfaces*: https://docs.kernel.org/driver-api/ioctl.html
- Kernel documentation, *Credentials in Linux* (open file credentials): https://docs.kernel.org/security/credentials.html
- Kernel documentation, *Unreliable Guide To Hacking The Linux Kernel* (copy_*_user, locking): https://docs.kernel.org/kernel-hacking/hacking.html
- Kernel documentation, *Building External Modules*: https://docs.kernel.org/kbuild/modules.html
- Kernel documentation, *checkpatch*: https://docs.kernel.org/dev-tools/checkpatch.html
- capabilities(7): https://man7.org/linux/man-pages/man7/capabilities.7.html
- Kernel source, `kernel/capability.c` (`file_ns_capable`): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/capability.c?h=v6.12
