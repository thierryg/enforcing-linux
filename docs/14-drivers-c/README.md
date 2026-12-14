# 14 — Kernel driver security in C

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked) · **Distributions:** Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10, Fedora, SLES 15 SP6/16, openSUSE, Arch, Gentoo, Alpine, Void, NixOS ·
> **Tools:** GCC ≥ 12 (kernel), GCC 11.4 (user-space tests), checkpatch.pl (6.8), shellcheck 0.11, bash ≥ 4.4 · **Architectures:** x86_64, ARM64 · **Maturity:** mainline, stable APIs (examples are lab code) ·
> **Verified:** 2026-12-10/14 against the 6.8.0-149-generic headers and `Module.symvers`, the v6.12/v6.18 trees on github.com/torvalds/linux, docs.kernel.org, and the NVD API for every cited CVE

Drivers are most of the kernel's code and most of its vulnerabilities. They run with full kernel privilege, they parse input from two untrusted directions (user space through device nodes, sysfs, ioctl and mmap, and **hardware** through descriptors, DMA rings, firmware and interrupts), and many of them are reachable on demand through hot-plug autoloading. This chapter covers the driver model and every major driver interface from a security point of view, catalogs the vulnerability classes with real CVEs, and ends with an audit checklist and a read-only audit script. Ten compiled lab modules demonstrate the fixes.

## Contents

| § | Section | Covers |
|---|---|---|
| — | [Overview and threat model](#overview-and-threat-model) | Who attacks a driver, from where |
| 14.1 | [Driver model](14.1-driver-model.md) | bus/device/driver, kobject/kref, probe/remove, devres, uevents, bind/unbind, `driver_override`, MODALIAS |
| 14.2 | [Character devices](14.2-character-devices.md) | `dev_t`, `cdev`, misc, `file_operations` contract, cdev vs open-file lifetime, devtmpfs |
| 14.3 | [Block and network drivers](14.3-block-and-network.md) | blk-mq, malicious media, loop, `net_device`/NAPI, skb parsing, `CAP_NET_ADMIN` in user namespaces |
| 14.4 | [USB, PCIe, platform, Device Tree, ACPI](14.4-buses-usb-pci-platform.md) | Descriptors as untrusted input, BadUSB, USB authorization, BARs/config space, DT and ACPI as inputs |
| 14.5 | [DMA API and IOMMU](14.5-dma-iommu.md) | Streaming/coherent DMA, swiotlb and bounce buffers, `iommu.strict`, Thunderbolt DMA attacks, IOMMU mechanism card |
| 14.6 | [Interrupts, workqueues, kthreads](14.6-execution-contexts.md) | Execution contexts, locking per context, teardown ordering |
| 14.7 | [ioctl, mmap, sysfs, udev](14.7-user-interfaces.md) | `_IOC` encoding, size checks, `compat_ioctl`, `remap_pfn_range`/`vm_flags`, sysfs permission rules, `ATTRIBUTE_GROUPS`, udev |
| 14.8 | [Driver security audit](14.8-driver-audit.md) | The checklist (SPEC §13.3), `driver-audit.sh`, static and dynamic tools |
| 14.9 | [Vulnerability classes](14.9-vulnerability-classes.md) | Overflow, integer overflow, UAF, races, TOCTOU, refcounts, privilege escalation, uninitialized memory, unsafe ioctl, DMA (vulnerable + fixed snippets, verified CVEs) |
| — | [Lab modules](#lab-modules) | `examples/c/drivers/01..10` |
| — | [Mechanism card: kernel module signing and loading policy](#mechanism-card-kernel-module-signing-and-loading-policy) | |
| — | [Security analysis](#security-analysis) · [Distribution notes](#distribution-notes) · [Verification log](#verification-log) · [References](#references) | |

Rust drivers are covered in chapter [15](../15-drivers-rust/README.md).

## Overview and threat model

```mermaid
flowchart LR
  subgraph US["User space (untrusted)"]
    P["unprivileged process"]
    C["container / user-namespace root"]
    R["root (trusted unless lockdown)"]
  end
  subgraph K["Kernel"]
    V["VFS + LSM<br/>(DAC, file_open, file_ioctl)"]
    D["driver<br/>fops, ioctl, mmap, sysfs, netlink"]
    IRQ["IRQ / workqueue / kthread"]
    DMA["DMA API + IOMMU"]
  end
  subgraph HW["Hardware (untrusted for external buses)"]
    X["USB / Thunderbolt / PCIe device,<br/>firmware, DT/ACPI tables"]
  end
  P & C --> V --> D
  R -.->|"insmod, /dev/mem, sysfs"| D
  X -->|"descriptors, MMIO, interrupts"| IRQ --> D
  X -->|"DMA reads/writes"| DMA --> D
```

| Attacker | Entry points | Goal | Main defenses |
|---|---|---|---|
| Local unprivileged user | Device nodes they can open, sysfs, ioctl, mmap, sockets | Privilege escalation (kernel memory corruption), information leaks | Restrictive nodes, input validation, sanitizers, hardening configs |
| Container / user-namespace root | The same, plus anything gated by `ns_capable()` | Escape to the host | `&init_user_ns` checks, device cgroup, not exposing nodes |
| Malicious device (USB, Thunderbolt, PCIe card, compromised firmware) | Descriptors, MMIO values, DMA, interrupt storms; autoloading of any matching driver | Memory corruption, DMA access to RAM, data theft | Treat device data as input, IOMMU in strict mode, USB/Thunderbolt authorization, blacklisting |
| Root (when the platform must be protected from root: Secure Boot, lockdown) | Module loading, `/dev/mem`, debugfs, raw I/O | Persistence, kernel tampering | Module signing, lockdown, `modules_disabled`, LoadPin |
| Supply chain | Out-of-tree/vendor modules, DKMS builds | Backdoored or vulnerable code with kernel privilege | Signing, review, taint monitoring (`driver-audit.sh --runtime`) |

What drivers cannot defend against on their own: a malicious root without lockdown, a compromised kernel elsewhere, and DMA from devices when no IOMMU is present.

## Lab modules

All ten build with `W=1` and zero diagnostics against the 6.8.0-149-generic headers. They pass `checkpatch.pl --strict` with 0 errors and 0 warnings, and 5 justified CHECKs. They were **not loaded** on the lab host; the READMEs give the VM procedure and the expected output. See [`examples/c/drivers/README.md`](../../examples/c/drivers/README.md).

| # | Module | SPEC §13.1 item | Key APIs |
|---|---|---|---|
| [01](../../examples/c/drivers/01-minimal-chardev/) | `lks_minimal` | 1. Minimal character driver | `alloc_chrdev_region`, `cdev_add`, `class_create`, `device_create`, `simple_read_from_buffer` |
| [02](../../examples/c/drivers/02-secure-chardev/) | `lks_secure` | 2. Secure character driver (+ module signing) | `miscdevice.mode`, `simple_write_to_buffer`, `fixed_size_llseek`, `kfree_sensitive`, `sign-file` |
| [03](../../examples/c/drivers/03-ioctl/) | `lks_ioctl` | 3. Driver with ioctl | `_IOR/_IOW/_IOWR`, `copy_struct_from_user`, `compat_ptr_ioctl`, `FMODE_WRITE` |
| [04](../../examples/c/drivers/04-sysfs/) | `lks_sysfs` | 4. Driver with sysfs interface | `ATTRIBUTE_GROUPS`, `DEVICE_ATTR_{RW,RO,WO,ADMIN_RO}`, `sysfs_emit`, `kstrtouint` |
| [05](../../examples/c/drivers/05-access-restrictions/) | `lks_restricted` | 5. Device access restrictions | `.nodename`, `.mode`, udev rule, `in_group_p`, `current_user_ns`, `test_and_set_bit`, `stream_open` |
| [06](../../examples/c/drivers/06-capabilities/) | `lks_caps` | 6. Capabilities checks | `capable`, `ns_capable`, `file_ns_capable` |
| [07](../../examples/c/drivers/07-safe-memory/) | `lks_mem` | 7. Safe memory handling | `check_*_overflow`, `struct_size`, `array_size`, `kvzalloc`, `__counted_by`, `GFP_KERNEL_ACCOUNT` |
| [08](../../examples/c/drivers/08-concurrency/) | `lks_conc` | 8. Concurrency protection | mutex, spinlock, RCU (`rcu_replace_pointer`, `kfree_rcu`), `refcount_t` |
| [09](../../examples/c/drivers/09-safe-usercopy/) | `lks_ucopy` | 9. Secure `copy_from_user`/`copy_to_user` | `memdup_user`, `strncpy_from_user`, `kmem_cache_create_usercopy` |
| [10](../../examples/c/drivers/10-audit-integration/) | `lks_audit` | 10. Audit integration | `audit_log_start/format/end`, `audit_log_task_info`, `pr_notice_ratelimited`, `TRACE_EVENT` |

## Mechanism card: kernel module signing and loading policy

| Row | Content |
|---|---|
| **Security objective** | Only code approved by the platform owner runs in kernel mode as a loadable module. |
| **Threat model** | Root or a compromised service loads a malicious or vulnerable module; a module file is modified on disk; a device triggers autoloading of an unwanted driver. |
| **Attacks mitigated** | Loading of unsigned or tampered `.ko` files (with enforcement); rootkits installed as modules; with `modules_disabled=1`, any loading after boot. |
| **Attacks NOT mitigated** | Bugs in signed modules (a signature proves origin, not correctness); autoloading of signed but vulnerable in-tree drivers; attacks that do not need module loading (kernel exploits, `/dev/mem` without lockdown, eBPF where allowed); a leaked signing key. |
| **Kernel implementation** | `kernel/module/signing.c: module_sig_check()` verifies the appended PKCS#7 signature ("~Module signature appended~") against the `.builtin_trusted_keys`/`.secondary_trusted_keys` keyrings (and `.machine`, 6.0+, for MOK); `kernel/module/main.c` sets taint `E` for unsigned and `O` for out-of-tree modules; `security/lockdown/` makes enforcement mandatory in integrity mode; LoadPin (`security/loadpin/`) pins module origin to one filesystem; `kernel.modules_disabled` is a one-way switch. |
| **User-space integration** | `scripts/sign-file`, `make modules_install` with `CONFIG_MODULE_SIG_ALL`, DKMS signing, `mokutil` for shim/MOK, `modinfo -F signer`, `/sys/module/*/taint`. |
| **Configuration** | `CONFIG_MODULE_SIG`, `CONFIG_MODULE_SIG_FORCE` or `module.sig_enforce=1`, `CONFIG_MODULE_SIG_HASH` (sha512 on the lab kernel), `CONFIG_SECURITY_LOCKDOWN_LSM` + `lockdown=integrity`, `CONFIG_SECURITY_LOADPIN`, `sysctl kernel.modules_disabled=1`, modprobe.d `blacklist`/`install /bin/false`. |
| **Deployment** | Distribution kernels: signed in-tree modules with a key destroyed after the build; Secure Boot turns on enforcement on most distributions. Out-of-tree modules need a MOK or custom-kernel key. See [02](../../examples/c/drivers/02-secure-chardev/README.md#module-signing) and chapter [17](../17-secure-boot/README.md). |
| **Performance impact** | One signature verification per load (milliseconds); none at runtime. |
| **Operational complexity** | Key management (generation, protection, enrollment, rotation), DKMS integration, re-signing after every rebuild; `modules_disabled` requires all needed modules to be loaded first. |
| **Compatibility constraints** | Proprietary/out-of-tree drivers (GPU, VPN, virtualization) must be signed with an enrolled key; stripping after signing breaks the signature; hash algorithms must be supported by the kernel (`CONFIG_MODULE_SIG_SHA1` exists up to v6.12 and is gone at v6.13, checked in `kernel/module/Kconfig`). |
| **Auditability** | `/proc/sys/kernel/tainted`, `/sys/module/*/taint`, `modinfo -F signer`, `dmesg` ("module verification failed: signature and/or required key missing - tainting kernel"), the audit `KERN_MODULE` event (`-a always,exit -F arch=b64 -S finit_module`), `driver-audit.sh --runtime`. |
| **Failure modes** | Without enforcement, unsigned modules load with only a taint (fail-open); a leaked MOK key signs anything; a forgotten enforcement option on non-Secure-Boot hosts; `modules_disabled=1` set too early breaks hardware support until reboot. |

## Security analysis

**What careful driver engineering protects:** the memory safety and authorization of each interface the driver exposes. The chapter's practices (single fetch, bounded sizes, overflow helpers, zeroed outputs, opener-based authorization, refcounted lifetime, correct teardown) remove the root causes behind the CVEs in [14.9](14.9-vulnerability-classes.md).

**What it does not protect:** other drivers (a single bug anywhere in ring 0 compromises the whole kernel), hostile DMA without a strict IOMMU, root without lockdown, and logic errors that are memory-safe. Kernel-wide hardening (chapters [03](../03-kernel-hardening/README.md) and [09](../09-memory-security/README.md)), attack-surface reduction (do not load what you do not need) and isolation (VFIO passthrough to a VM, or user-space drivers through UIO/VFIO, in chapter [20](../20-virtualization/README.md)) carry the rest. Rust ([15](../15-drivers-rust/README.md)) removes several of these classes by construction, but not logic, authorization or DMA bugs.

**Enforcement vs. theory.** Several mechanisms named here detect rather than prevent: KASAN and KCSAN are debug-only, `refcount_t` saturates and warns (the object leaks instead of being freed early), hardened usercopy aborts the operation (a DoS rather than a compromise), and an unsigned module without enforcement is only tainted.

## Distribution notes

| Distribution | Module build prerequisites | Signing and enforcement |
|---|---|---|
| Debian 12/13 | `linux-headers-$(uname -r)` | Secure Boot through shim; enforcement and lockdown with Secure Boot; DKMS signs with an enrolled MOK |
| Ubuntu 22.04/24.04 LTS | `linux-headers-$(uname -r)` | Lockdown (integrity) and enforcement under Secure Boot (observed on the lab host: `sig_enforce=Y`, `[integrity]`); DKMS MOK at `/var/lib/shim-signed/mok/` `[VERIFY: path per release]` |
| RHEL 9/10, Fedora, Alma, Rocky | `kernel-devel-$(uname -r)` | Enforcement under Secure Boot; MOK via `mokutil`; RHEL documents `kmodtool`/akmods signing |
| SLES 15 SP6/16, openSUSE | `kernel-default-devel` | Enforcement under Secure Boot; `mokutil`; SUSE's `kernel-module-signing` docs `[VERIFY]` |
| Arch | `linux-headers` | Secure Boot is user-configured (sbctl); module signing optional (`CONFIG_MODULE_SIG` set, not forced) `[VERIFY]` |
| Gentoo | Configured kernel sources | Fully user-controlled: `CONFIG_MODULE_SIG_FORCE`, `USE=secureboot`/`modules-sign` for dist-kernels `[VERIFY]` |
| Alpine | `linux-lts-dev` | No module signing enforcement by default `[VERIFY]` |
| NixOS | `kernelPackages.kernel.dev` | Declarative kernel config; Secure Boot via lanzaboote (out-of-tree project) |

## Verification log

| Claim | Source | Result |
|---|---|---|
| All 10 modules compile with `W=1`, 0 diagnostics | Build on 6.8.0-149-generic | Done, see [`status/validation-E.md`](../../status/validation-E.md) |
| `audit_log_untrustedstring()` is not exported to modules | `modpost` error on 6.8; `kernel/audit.c` at v6.18 `EXPORT_SYMBOL` list | Confirmed; example 10 encodes strings itself |
| `no_llseek` removed in 6.12 | `include/linux/fs.h` at v6.12/v6.18 | Confirmed; example 05 changed |
| `class_create(name)` single argument | `include/linux/device/class.h` 6.8/6.12/6.18 | Confirmed (6.4+) |
| `kmem_cache_create_usercopy()` still available | `include/linux/slab.h` v6.12/v6.18 ("legacy wrapper", new `struct kmem_cache_args` API) | Confirmed |
| API introduction versions (`copy_struct_from_user` 5.4, `compat_ptr_ioctl` 5.5, `sysfs_emit` 5.10, `kfree_sensitive` 5.9, overflow helpers 4.18, `size_add` 5.18, `refcount_t` 4.11, `vm_flags_set` 6.3, `RANDOM_KMALLOC_CACHES` 6.6, `__assign_str` 1-arg 6.10, `security_file_ioctl_compat` 6.8, Landlock `IOCTL_DEV` 6.10, `sysfs_file_change_owner` 5.7, hardened usercopy 4.8 / whitelists 4.16 / fallback removed 5.16) | Header files fetched at the bracketing tags | Confirmed |
| `_FORTIFY_SOURCE=3` builds need `-U_FORTIFY_SOURCE` with Ubuntu GCC | Build failure, then success with gcc-12 / glibc 2.35 | Confirmed |
| CVE-2009-1185, 2012-0056, 2013-2596, 2014-1739, 2016-0728, 2016-2384, 2016-3951, 2016-4482, 2016-6480, 2019-14814, 2019-18683, 2019-19523, 2020-14386, 2021-28660, 2022-1419, 2022-41218, 2023-2002, 2023-35823, 2023-35824, 2023-35828 | NVD API 2.0, 2026-12-10/14 | All exist; descriptions match the use in the text |
| Taint letters (bits 0–19) | Documentation/admin-guide/tainted-kernels.rst at v6.18 | Used in `driver-audit.sh` |
| Module signing procedure | `sign-file` run on the lab host with a throwaway key | Confirmed (`sig_hashalgo: sha512`, PKCS#7) |

Open `[VERIFY]` items: per-distribution signing paths and policies (table above); padding coverage of `-ftrivial-auto-var-init=zero` per compiler; x32 availability per distribution; items flagged in 14.1–14.6.

## References

- Corbet, Rubini, Kroah-Hartman. *Linux Device Drivers*, 3rd ed. O'Reilly, 2005. <https://lwn.net/Kernel/LDD3/> (historical: pre-dates most APIs used here)
- Documentation/driver-api/ (driver model, DMA API, ioctl). <https://docs.kernel.org/driver-api/index.html>
- Documentation/core-api/dma-api.rst, dma-api-howto.rst. <https://docs.kernel.org/core-api/dma-api.html>
- Documentation/admin-guide/module-signing.rst. <https://docs.kernel.org/admin-guide/module-signing.html>
- Documentation/process/deprecated.rst. <https://docs.kernel.org/process/deprecated.html>
- Documentation/security/self-protection.rst (KSPP goals). <https://docs.kernel.org/security/self-protection.html>
- Linux source v6.12 / v6.18: `drivers/base/`, `fs/char_dev.c`, `fs/ioctl.c`, `mm/usercopy.c`, `kernel/module/signing.c`, `kernel/audit.c`. <https://github.com/torvalds/linux>
- Section-specific references are listed at the end of each section file and merged into [the bibliography](../28-bibliography/README.md).
