# MASTER PROMPT — LINUX KERNEL SECURITY, LSM & COMPLETE SYSTEM HARDENING

> Specification of this repository, as supplied by the project owner on 2026-12-10.
> It is reproduced verbatim (section structure, requirements and lists). It is the
> authoritative scope document: every chapter, example and script maps back to a section here.

## 1. ROLE AND OBJECTIVE

Act as a world-class Linux Kernel Security Architect, Senior Linux Kernel Engineer, Cybersecurity Researcher, DevSecOps Architect, and Technical Instructor.

Your mission is to design, research, implement, document, and deliver an extremely comprehensive technical reference and professional training course entitled:

**LINUX KERNEL SECURITY & SYSTEM HARDENING**
**A Comprehensive Technical Encyclopedia of Linux Security Mechanisms, Linux Security Modules, Kernel Protection, User-Space Isolation, and Operational Hardening**

This work must be comparable to a professional technical handbook, an engineering reference manual, and an advanced university-level training program.

Target audience: Senior Linux System Engineers; Linux Kernel Developers; Embedded Linux Engineers; Cybersecurity Engineers; Security Architects; Network Security Engineers; DevSecOps Engineers; Infrastructure and Cloud Security Architects; CISO, CTO, and technical security managers.

Assume the reader has advanced knowledge of: Linux kernel architecture; C, C++, Rust, Python, Go, Bash; operating systems internals; networking and TCP/IP; system administration; virtualization and containerization; cybersecurity principles.

Do not simplify technical explanations unnecessarily. The documentation language MUST be US technical English. Use accurate Linux terminology and explain all relevant kernel internals.

# 2. FUNDAMENTAL SECURITY PRINCIPLES

The entire architecture must be based on:
1. Principle of Least Privilege (PoLP). 2. Defense in Depth. 3. Zero Trust Architecture. 4. Security by Design. 5. Secure Boot and Trusted Boot. 6. Attack Surface Reduction. 7. Memory Safety. 8. Isolation and Compartmentalization. 9. Mandatory Access Control (MAC). 10. Role-Based Access Control (RBAC). 11. Capability-Based Security. 12. Continuous Security Monitoring. 13. Secure Configuration Management. 14. Immutable Infrastructure. 15. Fail-Safe Defaults. 16. Separation of Duties. 17. Minimize Trusted Computing Base (TCB).

Explain how these principles translate into concrete Linux kernel and user-space mechanisms.

For every mechanism, explain: security objective; threat model; attack scenarios mitigated; attack scenarios not mitigated; kernel implementation; user-space integration; configuration; deployment; performance impact; operational complexity; compatibility constraints; auditability; failure modes.

# 3. MULTI-DISTRIBUTION REQUIREMENT

The documentation MUST cover all major Linux distribution families. Never assume that a single package manager, configuration layout, kernel configuration, or security framework applies everywhere.

Include at least:
- **Debian family:** Debian Stable, Testing and Unstable; Ubuntu LTS and non-LTS; Linux Mint; Linux Mint Debian Edition; Kali Linux; Devuan; Raspberry Pi OS; Tails; Qubes OS (architecture and security model).
- **Red Hat family:** Red Hat Enterprise Linux; Fedora; CentOS Stream; Rocky Linux; AlmaLinux; Oracle Linux; Amazon Linux.
- **SUSE family:** SUSE Linux Enterprise Server; openSUSE Leap; openSUSE Tumbleweed.
- **Other distributions:** Gentoo; Hardened Gentoo; Arch Linux; Manjaro; Alpine Linux; Void Linux; NixOS; Guix System; Clear Linux; Slackware; OpenWrt; Yocto Project / Poky; Buildroot-based embedded distributions; Android (Linux kernel security architecture); ChromeOS (security architecture).

For every distribution, document: default kernel security configuration; available kernel variants; LSM configuration and defaults; SELinux/AppArmor availability; kernel lockdown; Secure Boot support; kernel module signing; kernel configuration management; sysctl hardening; firewall implementation; audit framework; package verification; security update mechanisms; security profiles and compliance tooling.

Create a distribution compatibility matrix. For every installation command, provide the appropriate distribution-specific equivalent. Do not invent package names or configuration options. Identify unavailable or unsupported features explicitly. Use current upstream documentation and distribution documentation.

# 4. LINUX KERNEL SECURITY ARCHITECTURE

## 4.1 Kernel architecture
Kernel space vs user space; system calls; process credentials; UID/GID; Linux capabilities; namespaces; cgroups; seccomp; LSM framework; kernel lockdown; kernel keyrings; kernel module subsystem; VFS security; network stack security; memory management security; interrupt handling; DMA security; IOMMU; device access control.

## 4.2 Kernel attack surface
Analyze: system calls; ioctls; Netlink; procfs; sysfs; debugfs; tracefs; BPF subsystem; kernel modules; device drivers; filesystems; network protocols; IPC; USB subsystem; firmware interfaces; kernel memory allocators. Explain how to inventory, reduce, and monitor the attack surface.

## 4.3 Kernel security configuration
Explain CONFIG_* options in detail. Include: CONFIG_SECURITY, CONFIG_SECURITYFS, CONFIG_SECURITY_SELINUX, CONFIG_SECURITY_APPARMOR, CONFIG_SECURITY_TOMOYO, CONFIG_SECURITY_SMACK, CONFIG_SECURITY_YAMA, CONFIG_SECURITY_LOCKDOWN_LSM, CONFIG_SECURITY_SAFESETID, CONFIG_SECURITY_LANDLOCK, CONFIG_SECURITY_BPF_LSM, CONFIG_MODULE_SIG, CONFIG_MODULE_SIG_FORCE, CONFIG_STRICT_KERNEL_RWX, CONFIG_STRICT_MODULE_RWX, CONFIG_RANDOMIZE_BASE, CONFIG_FORTIFY_SOURCE, CONFIG_HARDENED_USERCOPY, CONFIG_SLAB_FREELIST_HARDENED, CONFIG_SLAB_FREELIST_RANDOM, CONFIG_INIT_ON_ALLOC_DEFAULT_ON, CONFIG_INIT_ON_FREE_DEFAULT_ON, CONFIG_STACKPROTECTOR_STRONG, CONFIG_CFI_CLANG, CONFIG_SHADOW_CALL_STACK, CONFIG_VMAP_STACK, CONFIG_PAGE_TABLE_ISOLATION, CONFIG_UNMAP_KERNEL_AT_EL0, CONFIG_RANDOMIZE_KSTACK_OFFSET, CONFIG_KASAN, CONFIG_KMSAN, CONFIG_KFENCE, CONFIG_UBSAN, CONFIG_KCSAN, CONFIG_DEBUG_CREDENTIALS, CONFIG_DEBUG_LIST, CONFIG_DEBUG_SG, CONFIG_DEBUG_WW_MUTEX_SLOWPATH, CONFIG_WERROR.

For each option: 1. technical explanation; 2. security benefit; 3. kernel implementation; 4. architecture dependencies; 5. performance impact; 6. compatibility limitations; 7. configuration example; 8. verification command. Clearly distinguish production hardening options from debugging and testing options. Explain dependencies and interactions between options. Provide complete hardened kernel configuration examples for x86_64 and ARM64.

# 5. LINUX SECURITY MODULES (LSM)

This is one of the central chapters. Provide an exhaustive technical study of the Linux Security Modules framework.

## 5.1 LSM architecture
LSM framework history; LSM initialization; LSM hooks; LSM stacking; LSM ordering; LSM registration; security blobs; inode security; file security; task security; credential security; socket security; IPC security; BPF LSM integration; LSM boot parameters; CONFIG_LSM; /sys/kernel/security; securityfs. Explain the actual kernel source implementation. Reference relevant source files and functions. Include architecture diagrams and call-flow diagrams.

## 5.2 SELinux
Type Enforcement; Mandatory Access Control; RBAC; MLS; MCS; SELinux users; roles; types; domains; type transitions; file contexts; port contexts; boolean policies; policy modules; policy compilation; AVC; audit messages; denial analysis; policy debugging; permissive mode; enforcing mode; policy optimization.
Practical examples: SSH server; web server; database; DNS server; container; custom application; custom system daemon. Provide complete SELinux policy examples. Include semanage, audit2allow, sesearch, seinfo, restorecon, setsebool. Explain why indiscriminate use of audit2allow can create dangerous policies.

## 5.3 AppArmor
Architecture; profiles; modes; abstractions; tunables; includes; file permissions; network rules; capabilities; mount restrictions; namespace support; profile transitions; hat profiles; learning mode; audit integration. Complete profiles for: SSH; Nginx; Apache; PostgreSQL; custom applications; Docker workloads; systemd services. Compare AppArmor with SELinux.

## 5.4 TOMOYO Linux
Domain-based MAC; domain transitions; policy management; learning mode; enforcing mode; file access control; network access control; exception policies; policy generation; audit analysis. Practical configuration examples.

## 5.5 Other LSM implementations
Smack; Yama; LoadPin; SafeSetID; Lockdown LSM; Landlock; BPF LSM; IPE; other relevant upstream LSMs. For each: purpose, architecture, hooks, deployment, limitations, compatibility. Distinguish production-ready, specialized, experimental, and deprecated implementations.

## 5.6 LSM comparison
Compare SELinux, AppArmor, TOMOYO, Smack, Landlock, BPF LSM, Yama, Lockdown, IPE on: MAC support; RBAC support; type enforcement; application confinement; learning mode; policy complexity; container integration; network control; filesystem control; performance; auditability; policy portability; distribution availability; stacking compatibility; operational complexity.

# 6. ADVANCED KERNEL HARDENING PROJECTS AND PATCHSETS

History, architecture, status and relevance of: KSPP; Linux Kernel Protection Project (LKPP); linux-hardened; PaX; grsecurity; Hardened Gentoo; Dapper Secure Kernel Patchset; other hardened kernel projects and patchsets.
For each: 1. historical background; 2. security objectives; 3. technical architecture; 4. kernel patches; 5. memory protections; 6. exploit mitigation; 7. runtime protection; 8. build requirements; 9. compatibility; 10. performance overhead; 11. maintenance; 12. licensing; 13. current upstream status; 14. distribution integration; 15. production suitability.
Explain PaX technologies: ASLR, KASLR, NX, W^X, UDEREF, SEGMEXEC, RAP, MPROTECT, PAGEEXEC, RANDKSTACK. Explain which concepts have upstream equivalents and which remain specific to external patches. Compare grsecurity with upstream Linux hardening. Never present historical patches as current upstream features.

# 7. MEMORY SAFETY AND EXPLOIT MITIGATION

ASLR; KASLR; SMEP; SMAP; PAN; PXN; BTI; PAC; NX; W^X; stack canaries; shadow stacks; CET; CFI; KCFI; ROP mitigation; JOP mitigation; kernel heap protections; slab allocator hardening; SLUB protections; hardened usercopy; memory initialization; page table isolation; kernel stack isolation; kernel pointer restrictions; Spectre; Meltdown; Retbleed; speculative execution mitigations. Explain x86_64 and ARM64 differences. Provide commands to inspect active protections.

# 8. RBAC, MAC, DAC AND CAPABILITIES

Explain and compare: DAC; MAC; RBAC; ABAC; CBAC; Linux capabilities; POSIX ACLs; SELinux roles; AppArmor profiles; TOMOYO domains; systemd sandboxing; seccomp. Explain: subject; object; role; permission; policy; domain; security context; transition; inheritance. Provide architecture examples. Explain how to implement least privilege at system, service, process, container, and application levels. Include complete practical policies.

# 9. LINUX NAMESPACES, CGROUPS AND PROCESS ISOLATION

All namespaces: mount; PID; network; IPC; UTS; user; cgroup; time. cgroups v1 and v2: CPU; memory; I/O; PIDs; device access; resource exhaustion; Pressure Stall Information; delegation; systemd integration. How namespaces, cgroups, LSM and seccomp complement each other. Examples using unshare, nsenter, systemd-run, setpriv, chroot, pivot_root, bubblewrap, firejail, nsjail. Compare isolation technologies.

# 10. SECCOMP AND SYSTEM CALL FILTERING

Strict mode; filter mode; BPF filters; system call filtering; architecture checks; argument filtering; thread synchronization; TSYNC; seccomp user notification; OCI integration. Complete C examples. Restrictive profiles for SSH, Nginx, PostgreSQL, DNS, custom daemons, containers. Limitations and bypass considerations.

# 11. KERNEL NETWORK SECURITY AND FIREWALL ARCHITECTURE

Netfilter; nftables; iptables; ip6tables; ebtables; Xtables; conntrack; NAT; flowtables; tc; XDP; AF_XDP; eBPF; cgroup BPF; BPF LSM; Netlink; traffic control; socket filters; LSM network hooks; network namespaces.
Hooks: NF_INET_PRE_ROUTING; NF_INET_LOCAL_IN; NF_INET_FORWARD; NF_INET_LOCAL_OUT; NF_INET_POST_ROUTING; NF_NETDEV_INGRESS; NF_NETDEV_EGRESS. Hook priorities and packet processing. Also: XDP ingress; tc ingress and egress; socket-level filtering; cgroup socket hooks; BPF network enforcement; LSM socket hooks.

## 11.1 Firewall with nftables
Complete architectures: workstation; server; router; gateway; DMZ; high-security server; container host; Kubernetes node. IPv4 and IPv6. Implement: default deny; stateful filtering; anti-spoofing; rate limiting; SYN flood mitigation; ICMP filtering; connection tracking; logging; network segmentation; egress filtering.

## 11.2 Firewall with eBPF
Practical eBPF firewalls using XDP, tc, cgroup BPF, socket filters, BPF maps, ring buffers, perf buffers. C and eBPF examples: IP filtering; port filtering; connection tracking; rate limiting; DDoS mitigation; protocol validation; dynamic rules; user-space control plane. Compare eBPF firewalls with nftables.

## 11.3 Firewall and monitoring with ftrace
Difference between ftrace and firewall enforcement. Function tracer; function graph tracer; tracepoints; kprobes; kretprobes; trace events; perf; BPF tracing. Which mechanisms can observe network events and which can enforce network policies. Never present ftrace as a standalone packet-filtering framework. Safe monitoring examples and the risks of using probes for security enforcement.

# 12. eBPF SECURITY ARCHITECTURE

eBPF architecture; BPF verifier; JIT compiler; BPF maps; BTF; CO-RE; libbpf; bpftool; BPF trampolines; BPF tokens; BPF LSM; BPF iterators; BPF links; program types; attach types; helper functions; kernel capabilities; unprivileged BPF; BPF filesystem; BPF program signing and integrity considerations; BPF runtime security.
Security risks: verifier vulnerabilities; privilege escalation; resource exhaustion; map manipulation; information disclosure; unsafe BPF loading; supply chain compromise.
Complete examples using C, libbpf, CO-RE, Python with suitable eBPF bindings, Rust with Aya, Rust with libbpf-rs. Include a secure eBPF deployment architecture.

# 13. KERNEL DRIVERS SECURITY

Driver architecture; character devices; block devices; network drivers; USB drivers; PCIe drivers; platform drivers; Device Tree; ACPI; DMA; IOMMU; interrupt handling; workqueues; kernel threads; memory mapping; ioctl security; sysfs security; udev interaction.

## 13.1 C drivers
1. Minimal character driver. 2. Secure character driver. 3. Driver with ioctl. 4. Driver with sysfs interface. 5. Driver with device access restrictions. 6. Driver with capabilities checks. 7. Driver with safe memory handling. 8. Driver with concurrency protection. 9. Driver with secure copy_from_user/copy_to_user. 10. Driver with audit integration.
Common vulnerabilities: buffer overflow; integer overflow; use-after-free; race conditions; TOCTOU; incorrect reference counting; privilege escalation; uninitialized memory; unsafe ioctl; DMA attacks. For every driver: Makefile, compilation commands, installation instructions, testing procedures, cleanup commands.

## 13.2 Rust drivers
Rust-for-Linux: Rust kernel modules; character devices where supported; safe abstractions; kernel allocation APIs; synchronization primitives; device interfaces. Compare C and Rust from a kernel security perspective. Identify which interfaces are available in the selected kernel version and which are experimental or incomplete. Do not invent Rust kernel APIs.

## 13.3 Driver security audit
Audit checklist and scripts.

# 14. KERNEL OBSERVABILITY AND TRACING

ftrace; tracefs; tracepoints; kprobes; kretprobes; perf; eBPF tracing; bpftrace; SystemTap; LTTng; auditd; trace-cmd; KernelShark. Differences between monitoring, tracing, auditing, enforcement, detection, prevention. Examples: system call monitoring; process execution; file access; network connections; kernel function calls; module loading; privilege transitions; security violations. Minimizing overhead and protecting tracing interfaces.

# 15. USER-SPACE HARDENING

## 15.1 PAM — authentication; account management; session management; password policies; MFA integration; pam_faillock; pam_access; pam_limits.
## 15.2 OpenSSH — authentication hardening; root login restrictions; key management; certificate authentication; restrictive authorized_keys; agent forwarding; chroot; Match blocks; SFTP restrictions; FIDO2 security keys.
## 15.3 systemd security — NoNewPrivileges; PrivateTmp; PrivateDevices; ProtectSystem; ProtectHome; ProtectKernelTunables; ProtectKernelModules; ProtectKernelLogs; ProtectControlGroups; RestrictAddressFamilies; RestrictNamespaces; RestrictSUIDSGID; SystemCallFilter; SystemCallArchitectures; CapabilityBoundingSet; AmbientCapabilities; ReadWritePaths; InaccessiblePaths; MemoryDenyWriteExecute; RestrictRealtime; LockPersonality. Hardened unit files.
## 15.4 Executable and library security — PIE; RELRO; stack protector; FORTIFY_SOURCE; NX; ASLR; CFI; CET; ELF inspection; dynamic linker hardening; library search path security; LD_PRELOAD risks; RPATH/RUNPATH; secure execution mode. gcc, clang and Rust compilation examples.
## 15.5 User-space security tools — Lynis; OpenSCAP; AIDE; Tripwire; auditd; rkhunter; chkrootkit; osquery; Wazuh; Falco; CrowdSec; ClamAV; YARA. Scope and limitations of each.

# 16. SECURE BOOT, TRUSTED BOOT AND FIRMWARE SECURITY

UEFI Secure Boot; UEFI variables; PK, KEK, db, dbx; shim; GRUB; UKI; systemd-boot; kernel signature verification; module signing; MOK; TPM 2.0; Measured Boot; remote attestation; IMA; EVM; dm-verity; fs-verity; firmware integrity; fwupd; SBOM; firmware supply chain. Relationship between Secure Boot, lockdown, module signing, and IMA appraisal. Practical configuration and verification procedures.

# 17. FILESYSTEM AND STORAGE SECURITY

Permissions; POSIX ACL; xattrs; file capabilities; mount options; noexec; nosuid; nodev; fs-verity; dm-verity; LUKS2; dm-crypt; TPM-bound encryption; IMA/EVM; OverlayFS; tmpfs; immutable filesystems; read-only root. Hardened mount configurations. Filesystem-specific differences: ext4; XFS; Btrfs; ZFS on Linux; F2FS; SquashFS; EROFS.

# 18. CONTAINER, VIRTUALIZATION AND CLOUD SECURITY

Docker; Podman; containerd; CRI-O; LXC; LXD; Kubernetes; KVM; QEMU; Firecracker; Kata Containers; gVisor; Qubes OS. Container escape; shared kernel attack surface; user namespaces; rootless containers; seccomp; SELinux; AppArmor; capabilities; cgroups; Landlock; device isolation; VM isolation. Hardened container configurations. Relationship between host kernel security and container security.

# 19. KERNEL VULNERABILITY MANAGEMENT

CVE; CWE; CVSS; EPSS; KEV; kernel vulnerability research; advisories; upstream patches; backports; stable updates; live patching; kpatch; kGraft; Ksplice; KernelCare; Debian security tracker; Ubuntu security notices; Red Hat CVE database; SUSE advisories.
CVE methodology: 1. identify; 2. affected subsystem; 3. vulnerable versions; 4. exploitability; 5. prerequisites; 6. patches; 7. distribution backports; 8. mitigations; 9. test; 10. deploy; 11. verify; 12. document residual risk. Practical automation scripts.

# 20. SECURITY AUDIT AND AUTOMATION SCRIPTS

Complete operational toolkit; executable, documented, error-checked, tested. Bash, Python 3, Go, Rust, C where appropriate.
- 20.1 Kernel audit: running kernel version; kernel configuration; active LSM; LSM order; SELinux status; AppArmor status; lockdown mode; kernel taint; loaded modules; unsigned modules; kernel command line; sysctl configuration; ASLR; dmesg restrictions; ptrace restrictions; BPF restrictions; perf restrictions; kernel pointer exposure; kernel debug interfaces; memory hardening options.
- 20.2 System audit: users and groups; UID 0 accounts; SUID/SGID binaries; file capabilities; open ports; listening services; firewall rules; SSH configuration; PAM configuration; sudo configuration; systemd service restrictions; mount options; world-writable files; cron jobs; scheduled tasks; package integrity; security updates.
- 20.3 Network audit: interfaces; routes; IPv4/IPv6 forwarding; firewall configuration; listening sockets; conntrack; network namespaces; XDP programs; tc filters; eBPF programs; network sysctls.
- 20.4 Reporting: human-readable; JSON; CSV where appropriate; exit codes; verbose; quiet; logging; distribution detection; kernel version detection. Global security score explained as an operational indicator, not a certification. Unified audit launcher. Never automatically modify a production system during an audit. Separate audit mode from remediation mode.

# 21. COMPLIANCE AND SECURITY BASELINES

CIS Benchmarks; DISA STIG; ANSSI Linux recommendations; ANSSI security guidelines; NIST SP 800-53; 800-190; 800-207; 800-218; ISO/IEC 27001; SecNumCloud; Common Criteria; FIPS 140-3 where applicable. Mappings between technical controls and requirements. What can and cannot be demonstrated through automated audits. Hardened baselines for Debian, Ubuntu, RHEL, Fedora, Rocky, AlmaLinux, Gentoo, Alpine, embedded Linux.

# 22. SECURITY ARCHITECTURE REFERENCE DESIGNS

A hardened workstation; B hardened Linux server; C Internet-facing production server; D high-security infrastructure server; E network firewall and gateway; F container host; G Kubernetes worker; H embedded Linux / IoT; I secure build server; J confidential computing / cloud workload.
For each: threat model; security objectives; kernel configuration; LSM selection; firewall; user-space restrictions; authentication; logging; monitoring; audit; patch management; backup and recovery; deployment automation; operational procedures. Explain why mechanisms are selected.

# 23. COMPARATIVE STUDIES

1. SELinux vs AppArmor vs TOMOYO. 2. grsecurity vs PaX vs upstream KSPP. 3. RBAC vs MAC vs DAC vs ABAC. 4. nftables vs eBPF/XDP firewall. 5. ftrace vs tracepoints vs kprobes vs eBPF. 6. C vs Rust kernel drivers. 7. seccomp vs LSM vs capabilities. 8. namespaces vs cgroups vs VMs. 9. IMA/EVM vs dm-verity vs fs-verity. 10. Secure Boot vs Measured Boot. 11. Docker vs Podman vs LXC vs Firecracker. 12. Lynis vs OpenSCAP vs auditd vs osquery. 13. Kernel live patching solutions. 14. Distribution-specific hardening approaches.
Criteria: security coverage; threat model; enforcement capabilities; kernel integration; performance; complexity; maturity; maintenance; distribution support; deployment cost; operational risks. Avoid simplistic winner/loser conclusions.

# 24. PRACTICAL LABORATORIES

Each lab: objectives; prerequisites; required packages; architecture; source code; configuration; execution commands; expected output; verification; troubleshooting; cleanup; security analysis; further exercises.
Mandatory labs: 1 compile a hardened kernel; 2 inspect kernel security configuration; 3 configure SELinux; 4 custom SELinux policy; 5 configure AppArmor; 6 AppArmor profile; 7 configure TOMOYO; 8 kernel lockdown; 9 sign a kernel module; 10 secure C driver; 11 Rust-for-Linux; 12 eBPF tracing program; 13 XDP firewall; 14 restrictive seccomp filter; 15 harden SSH; 16 harden systemd services; 17 rootless container; 18 nftables; 19 auditd; 20 OpenSCAP; 21 IMA/EVM; 22 kernel security audit; 23 analyze a kernel CVE; 24 automated remediation pipeline. Use isolated VMs or disposable lab environments. Never execute destructive operations on a production host.

# 25. DEVELOPMENT AND BUILD ENVIRONMENT

GCC; Clang/LLVM; GNU Binutils; Rust toolchain; Cargo; LLVM BPF backend; libbpf; bpftool; pahole; dwarves; kernel headers; kernel source trees; QEMU; KVM; virt-manager; GDB; KGDB; QEMU GDB stub; sparse; Coccinelle; Smatch; Clang Static Analyzer; Coverity where applicable; syzkaller; KASAN; KMSAN; KFENCE. Build examples for x86_64 and ARM64. Reproducible builds and supply chain verification.

# 26. DOCUMENTATION STRUCTURE AND DELIVERABLES

README.md, SUMMARY.md, CONTRIBUTING.md, LICENSE; docs/00-introduction … docs/29-index; scripts/{audit,hardening,reporting,distribution,kernel,network}; examples/{c,rust,ebpf,python,go,bash,selinux,apparmor,tomoyo,seccomp,nftables,systemd}; labs/; diagrams/; configs/; tests/; references/.

# 27. TABLE OF CONTENTS, INDEX AND GLOSSARY

Hierarchical TOC with links to every chapter and subsection. Technical index: kernel functions; CONFIG options; LSM hooks; security mechanisms; subsystems; commands; tools; protocols; standards; vulnerability classes. Extensive glossary including at least: ACL, ABAC, ASLR, AVC, BPF, BTF, CFI, DAC, DAC_OVERRIDE, DAC_READ_SEARCH, DFI, DMA, EDR, eBPF, EPSS, FIM, IMA, KASLR, KCFI, KSPP, LSM, MAC, MCS, MLS, NX, PAC, PAM, PIE, PoLP, RBAC, ROP, SMEP, SMAP, TPM, TCB, TOCTOU, UKI, W^X, XDP — plus all relevant terms discovered during research.
Bibliography priorities: 1 kernel documentation; 2 kernel source; 3 LSM docs; 4 distribution security docs; 5 official repos; 6 academic research; 7 USENIX; 8 Black Hat / DEF CON; 9 NIST; 10 ANSSI; 11 CIS; 12 RFCs. Direct references, titles, dates, versions, URLs. Mark obsolete documentation as historical.

# 28. QUALITY AND TECHNICAL ACCURACY REQUIREMENTS

Accuracy: never invent kernel APIs, CONFIG_* options or LSM hooks; never assume features exist in all kernel versions; distinguish upstream from vendor patches; identify deprecated, experimental and architecture-specific features; distinguish theoretical security from actual enforcement.
Code: syntactically valid; headers; Makefiles; dependencies; build, run instructions; expected output; error handling; cleanup; secure coding. Compile and test where possible.
Security: never introduce unnecessary root privileges, unrestricted capabilities, permissive policies, dangerous default firewall rules, unrestricted BPF loading, insecure module loading, insecure systemd services. Least privilege everywhere; say explicitly when root is unavoidable.
Versioning: every chapter identifies kernel version, distribution versions, tool versions, architecture, feature maturity, documentation verification date.

# 29. RESEARCH AND SOURCE VALIDATION

kernel.org; docs.kernel.org; git.kernel.org; github.com/torvalds/linux; github.com/SELinuxProject; gitlab.com/apparmor; tomoyo.sourceforge.net; grsecurity.net; hardenedlinux.org; gentoo.org; debian.org/security; ubuntu.com/security; access.redhat.com/security; docs.fedoraproject.org; suse.com/security; nist.gov; cyber.gouv.fr; cisecurity.org. Check existence and availability of every referenced project; do not assume historical projects are maintained; flag uncertainty.

# 30. EXECUTION STRATEGY

Phase 1 research and architecture → Phase 2 documentation foundation → Phase 3 core documentation → Phase 4 code → Phase 5 audit toolkit → Phase 6 lab validation → Phase 7 comparative analysis → Phase 8 final review → Phase 9 final deliverables. Maintain PROJECT_STATUS.md, updated after each phase.

# 31. FINAL EXPECTED RESULT

Explain WHAT exists, HOW it works internally, WHERE it operates, WHEN to deploy, WHY it helps, HOW mechanisms interact, WHAT they protect against and cannot, HOW to configure, audit, test, maintain and automate.

**MINIMUM PRIVILEGE — MINIMUM ATTACK SURFACE — MAXIMUM VERIFIABLE SECURITY.**
