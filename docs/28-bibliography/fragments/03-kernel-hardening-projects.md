# Bibliography fragment: chapter 03 — Kernel hardening projects (workstream A)

<!-- Merged by `make bibliography`. Format: - **[KEY]** Author. *Title*. Version, date. URL. — annotation. (status: …) -->

### Upstream: KSPP

- **[KSPP]** Kernel Self Protection Project. *Kernel Self Protection Project*. Accessed 2026-12-10. https://kspp.github.io/ — upstream hardening effort (03.11). (status: current)
- **[KSPP-SETTINGS]** Kernel Self Protection Project. *Recommended Settings*. Accessed 2026-12-10. https://kspp.github.io/Recommended_Settings — Kconfig, cmdline and sysctl recommendations (03.11). (status: current)
- **[KHC]** A. Popov. *kernel-hardening-checker*. GitHub, 2026. https://github.com/a13xp0p0v/kernel-hardening-checker — checker built on KSPP and other recommendations (03.11). (status: current)

### PaX and grsecurity

- **[PAX-DOCS]** PaX Team. *PaX documentation* (pax.txt, pageexec.txt, segmexec.txt, aslr.txt, kernexec.txt and others). 2000s. https://pax.grsecurity.net/docs/ — original design documents for non-executable pages, ASLR and KERNEXEC (03.12). (status: historical)
- **[GRSEC]** Open Source Security Inc. *grsecurity*. Accessed 2026-12-10. https://grsecurity.net/ — commercial patch set (03.13). (status: current)
- **[GRSEC-BATON]** Open Source Security Inc. *Passing the Baton*. 2017-04-26. https://grsecurity.net/passing_the_baton — end of public test patches (03.10, 03.12, 03.13). (status: historical)
- **[GRSEC-BATON-FAQ]** Open Source Security Inc. *Passing the Baton FAQ*. 2017. https://grsecurity.net/passing_the_baton_faq — details of the access change (03.13). (status: historical)
- **[GRSEC-FAQ]** Open Source Security Inc. *Frequently Asked Questions*. Accessed 2026-12-10. https://grsecurity.net/faq — access model and support (03.13). (status: current)
- **[GRSEC-DOWNLOAD]** Open Source Security Inc. *Download*. Accessed 2026-12-10. https://grsecurity.net/download — supported kernel branches (03.10, 03.13). (status: current)
- **[GRSEC-MEMCORR]** Open Source Security Inc. *Memory Corruption Defenses* (feature set). Accessed 2026-12-10. https://grsecurity.net/featureset/memory_corruption — feature list (03.12, 03.13). (status: current)
- **[GRSEC-GCCPLUGINS]** Open Source Security Inc. *GCC Plugins* (feature set). Accessed 2026-12-10. https://grsecurity.net/featureset/gcc_plugins — RAP, size_overflow and other plugins (03.12, 03.13). (status: current)

### Distribution and community patch sets

- **[LINUX-HARDENED]** D. Micay, L. Rudolph (anthraxx) et al. *linux-hardened*. GitHub, 2026. https://github.com/anthraxx/linux-hardened — minimal hardening patch set over stable kernels (03.14). (status: current)
- **[LINUX-HARDENED-ARCHIVE]** GrapheneOS. *linux-hardened* (archived). GitHub. https://github.com/GrapheneOS-Archive/linux-hardened — earlier home of the patch set (03.14). (status: historical)
- **[ARCH-LINUX-HARDENED]** Arch Linux. *linux-hardened package*. 2026. https://archlinux.org/packages/extra/x86_64/linux-hardened/ — packaged build (7.3.5 used in 03.9). (status: current)
- **[GENTOO-HARDENED]** Gentoo. *Project:Hardened*. Accessed 2026-12-10. https://wiki.gentoo.org/wiki/Project:Hardened — Hardened Gentoo (03.15). (status: current)
- **[GENTOO-TOOLCHAIN]** Gentoo. *Hardened/Toolchain*. Accessed 2026-12-10. https://wiki.gentoo.org/wiki/Hardened/Toolchain — hardened compiler defaults (03.15). (status: current)
- **[GENTOO-HS-REMOVAL]** Gentoo. *sys-kernel/hardened-sources removal*. 2017-08-19. https://www.gentoo.org/support/news-items/2017-08-19-hardened-sources-removal.html — end of the grsecurity-based kernel package (03.10, 03.13, 03.15). (status: historical)
- **[GENTOO-KERNEL]** Gentoo. *sys-kernel/gentoo-kernel*. 2026. https://packages.gentoo.org/packages/sys-kernel/gentoo-kernel — distribution kernel with optional hardening config (03.15). (status: current)
- **[GENTOO-KERNEL-CONFIG]** Gentoo. *gentoo-kernel-config*. GitHub, 2026. https://github.com/gentoo/gentoo-kernel-config — hardening config fragments (03.15). (status: current)
- **[KICKSECURE-KERNEL]** Kicksecure. *hardened-kernel*. GitHub. https://github.com/Kicksecure/hardened-kernel — Kicksecure/Whonix kernel configuration (03.17). (status: current)
- **[DAPPER]** Dapper Linux. *Dapper Secure Kernel Patchset Stable*. GitHub. https://github.com/dapperlinux/dapper-secure-kernel-patchset-stable — forward port of the last public grsecurity patches (03.17). (status: historical)
- **[HARDENEDLINUX]** HardenedLinux community. *HardenedLinux*. Accessed 2026-12-10. https://hardenedlinux.org/ — community hardening research (03.17). (status: current)

### Runtime integrity and other projects

- **[LKRG]** Openwall. *LKRG — Linux Kernel Runtime Guard*. Accessed 2026-12-10. https://lkrg.org/ — out-of-tree runtime integrity module (03.16). (status: current)
- **[LKRG-SRC]** LKRG project. *lkrg* (README, CONCEPTS, PERFORMANCE, LOGGING). GitHub, 2026. https://github.com/lkrg-org/lkrg — source and design notes (03.16). (status: current)
- **[REG-LKRG]** The Register. *OpenWall unveils kernel protection project*. 2018-02-05. https://www.theregister.co.uk/2018/02/05/openwall_kernel_protection/ — announcement coverage (03.16). (status: historical)
- **[OPENWALL-PATCH]** Openwall. *Linux kernel patch from the Openwall Project*. https://www.openwall.com/linux/ — non-executable stack patch for 2.x kernels (03.10, 03.17). (status: historical)
- **[LWN-EXECSHIELD]** LWN.net. *"Exec Shield", new Linux security feature*. 2003-05-02. https://lwn.net/Articles/31032/ — Red Hat's exec-shield announcement (03.17). (status: historical)
- **[RSBAC]** RSBAC project. *Rule Set Based Access Control*. https://www.rsbac.org/ — out-of-tree access-control framework (03.10, 03.17). (status: historical)
- **[CLIPOS]** ANSSI. *CLIP OS*. https://clip-os.org/en/ — hardened OS project, archived (03.10, 03.17). (status: historical)
- **[AOSP-GKI]** Android Open Source Project. *Generic Kernel Image (GKI) project*. 2026. https://source.android.com/docs/core/architecture/kernel/generic-kernel-image — Android kernel hardening baseline (03.17). (status: current)
- **[AOSP-KCFI]** Android Open Source Project. *Kernel control flow integrity*. 2026. https://source.android.com/docs/security/test/kcfi — kCFI on Android (03.17). (status: current)
- **[GRAPHENEOS]** GrapheneOS. *Features overview*. Accessed 2026-12-10. https://grapheneos.org/features — kernel hardening in a mobile OS (03.17). (status: current)
- **[KDOC-HORNET]** Linux kernel community. *Hornet* (linux-next documentation). 2026. https://docs.kernel.org/next/admin-guide/LSM/Hornet.html — proposed BPF program signature LSM (03.17). (status: current) [EXPERIMENTAL]
