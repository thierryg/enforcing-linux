# Bibliography fragment: chapter 02 — Linux security architecture (workstream A)

<!-- Merged by `make bibliography`. Format: - **[KEY]** Author. *Title*. Version, date. URL. — annotation. (status: …) -->

### Kernel source and core documentation

- **[LINUX-7.4-RC6]** Linux kernel community. *Linux kernel source tree* (mainline). v7.4-rc6 (commit 07aa4b02beee), 2026-12-09. https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git — every function and file name cited in chapter 02 was checked against this tree (some against v7.3). (status: current)
- **[KDOC-CREDS]** Linux kernel community. *Credentials in Linux*. v7.4-rc6, 2026. https://docs.kernel.org/security/credentials.html — `struct cred`, subjective and objective credentials (02.2). (status: current)
- **[KDOC-LSM-DEV]** Linux kernel community. *Linux Security Module Development*. v7.4-rc6, 2026. https://docs.kernel.org/security/lsm.html — hook model (02.5). (status: current)
- **[KDOC-LSM]** Linux kernel community. *Linux Security Module Usage*. v7.4-rc6, 2026. https://docs.kernel.org/admin-guide/LSM/index.html — LSM selection and stacking. (status: current)
- **[KDOC-LOADPIN]** Linux kernel community. *LoadPin*. v7.4-rc6, 2026. https://docs.kernel.org/admin-guide/LSM/LoadPin.html — pinning kernel file reads (modules, firmware) to one filesystem (02.21). (status: current)
- **[KDOC-SECCOMP]** Linux kernel community. *Seccomp BPF (SECure COMPuting with filters)*. v7.4-rc6, 2026. https://docs.kernel.org/userspace-api/seccomp_filter.html — filter semantics and return actions (02.6, 02.17). (status: current)
- **[KDOC-CGROUP2]** Linux kernel community. *Control Group v2*. v7.4-rc6, 2026. https://docs.kernel.org/admin-guide/cgroup-v2.html — cgroup v2 and the BPF device controller (02.15). (status: current)
- **[KDOC-KEYS]** Linux kernel community. *Kernel Key Retention Service*. v7.4-rc6, 2026. https://docs.kernel.org/security/keys/core.html — keyrings (02.9). (status: current)
- **[KDOC-MODSIG]** Linux kernel community. *Kernel module signing facility*. v7.4-rc6, 2026. https://docs.kernel.org/admin-guide/module-signing.html — module signature checks (02.10, 02.19). (status: current)
- **[KDOC-PATHLOOKUP]** Linux kernel community. *Pathname lookup*. v7.4-rc6, 2026. https://docs.kernel.org/filesystems/path-lookup.html — RCU-walk and ref-walk, permission checks during lookup (02.11). (status: current)
- **[KDOC-SYSCTL-KERNEL]** Linux kernel community. *Documentation for /proc/sys/kernel/*. v7.4-rc6, 2026. https://docs.kernel.org/admin-guide/sysctl/kernel.html — `kptr_restrict`, `dmesg_restrict`, `modules_disabled`, `io_uring_disabled`, `unprivileged_bpf_disabled` (02.16–02.19). (status: current)
- **[KDOC-TAINT]** Linux kernel community. *Tainted kernels*. v7.4-rc6, 2026. https://docs.kernel.org/admin-guide/tainted-kernels.html — meaning of taint bits read by the inventory script (02.19). (status: current)
- **[KDOC-IOCTL-NUM]** Linux kernel community. *Ioctl Numbers*. v7.4-rc6, 2026. https://docs.kernel.org/userspace-api/ioctl/ioctl-number.html — the ioctl command space (02.17). (status: current)
- **[KDOC-HWVULN]** Linux kernel community. *Hardware vulnerabilities*. v7.4-rc6, 2026. https://docs.kernel.org/admin-guide/hw-vuln/index.html — side-channel mitigations relevant to entry code and BPF (02.1, 02.19). (status: current)
- **[KDOC-BPF]** Linux kernel community. *BPF Documentation*. v7.4-rc6, 2026. https://docs.kernel.org/bpf/index.html — verifier, program types, tokens (02.19). (status: current)

### Devices, DMA and firmware

- **[KDOC-USB-AUTH]** Linux kernel community. *Authorizing (or not) your USB devices to connect to the system*. v7.4-rc6, 2026. https://docs.kernel.org/usb/authorization.html — `authorized_default` and per-device authorization (02.21). (status: current)
- **[KDOC-THUNDERBOLT]** Linux kernel community. *USB4 and Thunderbolt*. v7.4-rc6, 2026. https://docs.kernel.org/admin-guide/thunderbolt.html — security levels and IOMMU DMA protection (02.14, 02.21). (status: current)
- **[KDOC-FIRMWARE]** Linux kernel community. *Linux Firmware API*. v7.4-rc6, 2026. https://docs.kernel.org/driver-api/firmware/index.html — `request_firmware()` search path and fallback mechanisms (02.21). (status: current)
- **[USBGUARD]** USBGuard project. *USBGuard*. Accessed 2026-12-14. https://usbguard.github.io/ — user-space USB device authorization policy (02.21). (status: current)

### Manual pages

- **[MAN7]** M. Kerrisk et al. *Linux man-pages* (capabilities(7), user_namespaces(7), namespaces(7), cgroups(7), seccomp(2), keyrings(7), kernel_lockdown(7)). 2026. https://man7.org/linux/man-pages/ — user-space view of every mechanism in chapter 02. (status: current)
- **[MAN-USERNS]** M. Kerrisk et al. *user_namespaces(7)*. 2026. https://man7.org/linux/man-pages/man7/user_namespaces.7.html — capabilities inside user namespaces, the main attack-surface multiplier (02.16). (status: current)
