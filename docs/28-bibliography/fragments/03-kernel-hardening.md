# Bibliography fragment: chapter 03 — Kernel hardening options (workstream A)

<!-- Merged by `make bibliography`. Format: - **[KEY]** Author. *Title*. Version, date. URL. — annotation. (status: …) -->

### Kernel source, Kconfig and documentation

- **[LINUX-7.4-RC6]** Linux kernel community. *Linux kernel source tree* (mainline). v7.4-rc6 (commit 07aa4b02beee), 2026-12-09; also v6.12 and v6.18 LTS tags. https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git — every CONFIG_* symbol, dependency and rename in chapter 03 and `configs/kernel/` was checked against these trees. (status: current)
- **[KDOC-KCONFIG]** Linux kernel community. *Kconfig Language*. v7.4-rc6, 2026. https://docs.kernel.org/kbuild/kconfig-language.html — `depends on`, `select`, `imply`, `transitional` (03.1). (status: current)
- **[KDOC-SELFPROT]** Linux kernel community. *Kernel Self-Protection*. v7.4-rc6, 2026. https://docs.kernel.org/security/self-protection.html — rationale for the self-protection options. (status: current)
- **[KDOC-PARAMS]** Linux kernel community. *The kernel's command-line parameters*. v7.4-rc6, 2026. https://docs.kernel.org/admin-guide/kernel-parameters.html — run-time counterparts of the Kconfig options. (status: current)
- **[KDOC-SYSCTL-KERNEL]** Linux kernel community. *Documentation for /proc/sys/kernel/*. v7.4-rc6, 2026. https://docs.kernel.org/admin-guide/sysctl/kernel.html — sysctls paired with options in 03.8. (status: current)
- **[KDOC-MODSIG]** Linux kernel community. *Kernel module signing facility*. v7.4-rc6, 2026. https://docs.kernel.org/admin-guide/module-signing.html — `MODULE_SIG*` options (03.3). (status: current)
- **[KDOC-LSM]** Linux kernel community. *Linux Security Module Usage*. v7.4-rc6, 2026. https://docs.kernel.org/admin-guide/LSM/index.html — `CONFIG_LSM` ordering and LSM options (03.2). (status: current)
- **[KDOC-BPF-LSM]** Linux kernel community. *LSM BPF Programs*. v7.4-rc6, 2026. https://docs.kernel.org/bpf/prog_lsm.html — `BPF_LSM` (03.2). (status: current)
- **[KDOC-LANDLOCK]** Linux kernel community. *Landlock: unprivileged access control*. v7.4-rc6, 2026. https://docs.kernel.org/userspace-api/landlock.html — `SECURITY_LANDLOCK` (03.2). (status: current)
- **[KDOC-PTI]** Linux kernel community. *Page Table Isolation (PTI)*. v7.4-rc6, 2026. https://docs.kernel.org/arch/x86/pti.html — `MITIGATION_PAGE_TABLE_ISOLATION` (03.4). (status: current)
- **[KDOC-KASAN]** Linux kernel community. *Kernel Address Sanitizer (KASAN)*. v7.4-rc6, 2026. https://docs.kernel.org/dev-tools/kasan.html — 03.7. (status: current)
- **[KDOC-KCSAN]** Linux kernel community. *Kernel Concurrency Sanitizer (KCSAN)*. v7.4-rc6, 2026. https://docs.kernel.org/dev-tools/kcsan.html — 03.7. (status: current)
- **[KDOC-KFENCE]** Linux kernel community. *Kernel Electric-Fence (KFENCE)*. v7.4-rc6, 2026. https://docs.kernel.org/dev-tools/kfence.html — production-safe sampling detector (03.5, 03.7). (status: current)
- **[KDOC-KMSAN]** Linux kernel community. *Kernel Memory Sanitizer (KMSAN)*. v7.4-rc6, 2026. https://docs.kernel.org/dev-tools/kmsan.html — 03.7. (status: current)
- **[KDOC-UBSAN]** Linux kernel community. *The Undefined Behavior Sanitizer — UBSAN*. v7.4-rc6, 2026. https://docs.kernel.org/dev-tools/ubsan.html — 03.7. (status: current)
- **[MAN-LOCKDOWN]** Linux man-pages project. *kernel_lockdown(7)*. 2026. https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html — lockdown modes (03.2). (status: current)

### Compiler features

- **[CLANG-CFI]** LLVM project. *Control Flow Integrity*. Clang documentation, 2026. https://clang.llvm.org/docs/ControlFlowIntegrity.html — background for `CFI` (formerly `CFI_CLANG`) (03.6). (status: current)
- **[CLANG-SCS]** LLVM project. *ShadowCallStack*. Clang documentation, 2026. https://clang.llvm.org/docs/ShadowCallStack.html — `SHADOW_CALL_STACK` on arm64 (03.6). (status: current)
- **[AOSP-KCFI]** Android Open Source Project. *Kernel control flow integrity*. 2026. https://source.android.com/docs/security/test/kcfi — kCFI deployment on Android (03.6). (status: current)

### Recommendations, checkers and distribution configurations

- **[KSPP-SETTINGS]** Kernel Self Protection Project. *Recommended Settings*. Accessed 2026-12-10. https://kspp.github.io/Recommended_Settings — baseline for the fragments and `check-kconfig.sh` rules. (status: current)
- **[KHC]** A. Popov. *kernel-hardening-checker*. GitHub, 2026. https://github.com/a13xp0p0v/kernel-hardening-checker — independent Kconfig/cmdline/sysctl checker used for comparison. (status: current)
- **[SYZKALLER]** Google. *syzkaller — kernel fuzzer*. GitHub, 2026. https://github.com/google/syzkaller — consumer of the debug/sanitizer fragments (03.7). (status: current)
- **[HULDUFOLK]** T. Andersen. *huldufolk*. GitHub. https://github.com/tych0/huldufolk — example of a static usermode helper (03.8). (status: historical)
- **[FEDORA-KERNEL]** Fedora Project. *kernel package sources*. 2026. https://src.fedoraproject.org/rpms/kernel — Fedora configuration used in the distribution comparison (03.1, 03.9). (status: current)
- **[ARCH-LINUX-PKG]** Arch Linux. *linux package*. 2026. https://gitlab.archlinux.org/archlinux/packaging/packages/linux — Arch configuration (7.3.8) used in the comparison. (status: current)
- **[DEBIAN-KERNEL]** Debian kernel team. *linux*. Salsa, 2026. https://salsa.debian.org/kernel-team/linux — Debian configuration fragments used in the comparison. (status: current)
