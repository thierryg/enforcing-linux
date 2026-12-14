# Kernel driver examples in C (SPEC §13.1)

Ten complete out-of-tree kernel modules. Each one demonstrates a single driver security property and comes with a user-space test program. They accompany [chapter 14, Kernel driver security in C](../../../docs/14-drivers-c/README.md).

> **Kernel baseline:** compiled against 6.8.0-149-generic (Ubuntu 22.04 HWE). The APIs were also checked against the v6.12 and v6.18 headers (see the [validation log](../../../status/validation-E.md)). Minimum kernel: 6.4 (single-argument `class_create()` in 01). All other APIs predate 6.4. · **Architectures:** x86_64 (built), ARM64 (no architecture-specific code) · **Maturity:** lab examples, not production drivers.

| Dir | Module | Device | Property demonstrated |
|---|---|---|---|
| [01-minimal-chardev](01-minimal-chardev/) | `lks_minimal` | `/dev/lks_minimal` | The classic `alloc_chrdev_region`/`cdev_add`/`class_create`/`device_create` sequence and its exact unwind |
| [02-secure-chardev](02-secure-chardev/) | `lks_secure` | `/dev/lks_secure` (0600) | Bounded `*ppos`, zeroed buffer, mutex, `-ENOSPC`, `kfree_sensitive`. **Module signing** |
| [03-ioctl](03-ioctl/) | `lks_ioctl` | `/dev/lks_ioctl` (0600) | `_IOC` encoding, full-command match, input validation, `-ENOTTY`, `FMODE_WRITE`, `compat_ptr_ioctl`, `copy_struct_from_user` |
| [04-sysfs](04-sysfs/) | `lks_sysfs` | `/sys/class/misc/lks_sysfs/*` | `ATTRIBUTE_GROUPS` via `miscdevice.groups`, `DEVICE_ATTR_{RW,RO,WO,ADMIN_RO}`, `sysfs_emit`, `kstrto*` |
| [05-access-restrictions](05-access-restrictions/) | `lks_restricted` | `/dev/lks/restricted` (0660) | devnode mode and name, a udev rule, open-time policy (user namespace, group, write enable), single-open, `stream_open` |
| [06-capabilities](06-capabilities/) | `lks_caps` | `/dev/lks_caps` (0666, lab) | `capable()` vs `ns_capable()` vs `file_ns_capable()`, and why open-time credentials matter |
| [07-safe-memory](07-safe-memory/) | `lks_mem` | `/dev/lks_mem` (0600) | `check_*_overflow`, `array_size`, `struct_size`, `kvzalloc`/`kvfree`, `__counted_by`, `GFP_KERNEL_ACCOUNT` |
| [08-concurrency](08-concurrency/) | `lks_conc` | `/dev/lks_conc` (0600) | mutex, spinlock, RCU, `refcount_t`, and the lifetime of the device object vs open files (hot-unplug) |
| [09-safe-usercopy](09-safe-usercopy/) | `lks_ucopy` | `/dev/lks_ucopy` (0600) | `copy_{from,to}_user`, `memdup_user`, `strncpy_from_user`, the hardened-usercopy whitelist `kmem_cache_create_usercopy` |
| [10-audit-integration](10-audit-integration/) | `lks_audit` | `/dev/lks_audit` (0666, lab) | `audit_log_start`/`audit_log_format`/`audit_log_end`, `pr_*_ratelimited`, a module tracepoint |

Conventions: every symbol is prefixed `lks_`. The ioctl magic is `0xBE`, which is not registered in `Documentation/userspace-api/ioctl/ioctl-number.rst` (checked at v6.18). That is acceptable for a lab module only. A real driver must register its range. The UAPI headers (`lks_*.h`) are shared by the module and the test program.

## Prerequisites

A compiler, `make` and the headers/build tree of the **running** kernel (`/lib/modules/$(uname -r)/build`):

| Family | Command |
|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install build-essential linux-headers-$(uname -r)` |
| RHEL/Fedora/CentOS Stream/Rocky/Alma/Oracle/Amazon | `dnf install gcc make elfutils-libelf-devel kernel-devel-$(uname -r)` |
| SUSE/openSUSE | `zypper install gcc make kernel-default-devel` (match the running flavor, for example `kernel-default`) |
| Arch/Manjaro | `pacman -S base-devel linux-headers` (`linux-lts-headers` for `linux-lts`) |
| Gentoo | the configured and prepared source tree of the running kernel, for example `emerge --ask sys-kernel/gentoo-sources`, then `make modules_prepare` in `/usr/src/linux` and `make KDIR=/usr/src/linux` |
| Alpine | `apk add build-base linux-lts-dev` (`linux-virt-dev` for the `virt` kernel) |
| Void | `xbps-install base-devel linux-headers` |
| NixOS | build against `config.boot.kernelPackages.kernel.dev` and pass `KDIR=<that path>/lib/modules/<version>/build` |

The kernel must be built with the same compiler major version as the one used for modules. Ubuntu's 6.8 HWE kernel was built with `x86_64-linux-gnu-gcc-12`. Kbuild picks `gcc-12` itself and prints a harmless "compiler differs" note (`gcc-12` vs `x86_64-linux-gnu-gcc-12`, same 12.3.0). The user-space tests are built with the default `gcc` (11.4 on the lab host).

## Build (unprivileged, any host)

```sh
cd examples/c/drivers/03-ioctl
make W=1        # module (make -C /lib/modules/$(uname -r)/build M=$PWD modules) + test program
make FORTIFY=3 UCC=gcc-12 test_ioctl   # optional: _FORTIFY_SOURCE=3 needs GCC >= 12, glibc >= 2.34
make clean
```

Build all ten: `for d in */; do make -C "$d" W=1 || break; done`.

## Install and test: generic VM procedure `[LAB ONLY]`

`[ROOT REQUIRED: insmod/rmmod need CAP_SYS_MODULE, and signature/lockdown policy applies]`. Use a disposable VM (QEMU/KVM, libvirt, or a cloud instance you can destroy). **Never load these modules on a production host.** Several of them deliberately expose world-accessible nodes or a crash demonstration.

```sh
# in the VM, after copying the directory and building it there
sudo insmod ./lks_ioctl.ko            # never use --force; sign the module instead (see 02)
dmesg | tail -n 3
./test_ioctl
sudo rmmod lks_ioctl
```

If Secure Boot is enabled, or `module.sig_enforce=1`, or lockdown is active, an unsigned module is refused (`insmod: ERROR: could not insert module: Key was rejected by service`). Sign it as described in [02-secure-chardev/README.md](02-secure-chardev/README.md#module-signing). On Ubuntu and on kernels with `CONFIG_MODULE_SIG` but without enforcement, loading an unsigned out-of-tree module taints the kernel with `O` and `E` (`cat /proc/sys/kernel/tainted`, `cat /sys/module/<name>/taint`).

## Static audit

[`scripts/kernel/driver-audit.sh`](../../../scripts/kernel/driver-audit.sh) `--src examples/c/drivers` reports the patterns these examples use on purpose: the 0666 nodes in 06 and 10, the `ns_capable(current_user_ns())` contrast in 06, and two bounded `copy_from_user(..., count)` calls in 08 and 10. See chapter [14.8](../../../docs/14-drivers-c/14.8-driver-audit.md).

## Validation summary (lab host, 2026-12-10)

All ten modules compile with `W=1` against `/lib/modules/6.8.0-149-generic/build` with **zero** compiler diagnostics. `checkpatch.pl --strict --no-tree -f` reports **0 errors and 0 warnings** on every file. Five `CHECK`s remain, and each is justified: `BIT()` is not available in UAPI headers (2, in `03-ioctl/lks_ioctl.h`), and the canonical `TRACE_EVENT()` layout trips the alignment heuristics (3, in `10-audit-integration/lks_audit_trace.h`). **No module was loaded on the lab host.** The "expected output" sections describe what the code does. They are not captured logs. Full details are in [`status/validation-E.md`](../../../status/validation-E.md).
