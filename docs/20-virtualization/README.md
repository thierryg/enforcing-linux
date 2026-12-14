# 20 — Virtualization Security: KVM, QEMU, MicroVMs, Sandboxed Runtimes, Qubes OS and Confidential Computing

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked) · **Distributions:** Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10 and rebuilds, Fedora 41+, SLES 15 SP6/16, Arch, Gentoo, Alpine, NixOS, Qubes OS 4.2 ·
> **Tools:** QEMU ≥ 8.2 (lab host 6.2.0), libvirt ≥ 9.0 (lab host 8.0.0), Firecracker ≥ 1.7, Cloud Hypervisor ≥ 38, Kata Containers ≥ 3.2, gVisor (`runsc`) release 2024+, Xen ≥ 4.17 (Qubes) · **Architectures:** x86_64 (Intel VT-x, AMD-V), ARM64 (VHE, nVHE/pKVM, CCA) ·
> **Maturity:** stable (KVM, QEMU, libvirt sVirt, Firecracker, gVisor, Kata); evolving (SEV-SNP host 6.11, TDX host `[VERIFY: 6.16]`, Arm CCA guest 6.13 / host not merged in 6.18 `[VERIFY]`) ·
> **Verified:** 2026-12-10 against docs.kernel.org (`virt/kvm/`, `arch/x86/amd-memory-encryption`, `arch/x86/tdx`, `arch/arm64/arm-cca`), qemu.org manual (`-sandbox`, `-run-with`), Firecracker `docs/jailer.md`, gvisor.dev, and the lab host (Ubuntu 22.04.5, kernel 6.8, QEMU 6.2)

## Contents

| § | File | Topic |
|---|---|---|
| 20.0 | this page | Overview, trust boundaries, chapter-wide security analysis |
| 20.1 | [20.1-kvm.md](20.1-kvm.md) | KVM architecture, `/dev/kvm` ioctl surface, attack surface, VM-escape history, host hardening |
| 20.2 | [20.2-qemu-libvirt.md](20.2-qemu-libvirt.md) | QEMU attack surface, `-sandbox`, non-root QEMU, `-run-with`, libvirt sVirt (SELinux/AppArmor), cgroups, vhost, VFIO/IOMMU |
| 20.3 | [20.3-microvms-sandboxed-runtimes.md](20.3-microvms-sandboxed-runtimes.md) | Firecracker + jailer, Cloud Hypervisor, Kata Containers, gVisor |
| 20.4 | [20.4-qubes-os.md](20.4-qubes-os.md) | Qubes OS: security by compartmentalization on Xen |
| 20.5 | [20.5-confidential-computing.md](20.5-confidential-computing.md) | AMD SEV/SEV-ES/SEV-SNP, Intel TDX, Arm CCA, attestation, what CC does and does not protect |
| 20.6 | [20.6-isolation-comparison.md](20.6-isolation-comparison.md) | Containers vs sandboxed runtimes vs microVMs vs full VMs vs CVMs; selection guide for reference architecture J |
| 20.7 | [20.7-hardened-host-configuration.md](20.7-hardened-host-configuration.md) | Per-distribution installation, host parameters, `qemu.conf`, domain XML, systemd-wrapped QEMU, audit commands, lab host results |

Related chapters: [13 seccomp](../13-seccomp/README.md), [19 Containers](../19-containers/README.md) (namespaces, cgroups, container runtimes), [17 Secure Boot](../17-secure-boot/README.md) (TPM, measured boot, vTPM), [23 Reference architectures](../23-reference-architectures/README.md) (F container host, G Kubernetes worker, J confidential computing), [26 Comparisons](../26-comparisons/README.md) (studies 8 and 11).

## Overview

A virtual machine moves the isolation boundary from the **system-call interface** of a shared kernel (roughly 450 syscalls on x86_64, plus ioctls, netlink, filesystems, and so on) to the **virtual hardware interface**: VM exits handled by KVM, and device emulation handled by the VMM (QEMU, Firecracker, Cloud Hypervisor, crosvm). The security gain depends on how small and how well hardened those two layers are, and on whether the CPU itself leaks data between guests (speculative execution, see [chapter 9](../09-memory-security/README.md)).

```mermaid
flowchart TB
  subgraph G[Guest VM]
    GA[guest apps] --> GK[guest kernel]
  end
  GK -- "VM exit: MMIO, PIO, CPUID, MSR, hypercall" --> KVM
  subgraph H[Host]
    subgraph US[User space: VMM process, unprivileged, seccomp, MAC-confined]
      VMM[QEMU / Firecracker / Cloud Hypervisor<br/>device models: virtio, NVMe, USB ...]
    end
    KVM[KVM: kvm.ko + kvm-intel/kvm-amd<br/>in-kernel: LAPIC, IOAPIC, vhost, irqfd]
    HK[host kernel]
    VMM -- "ioctl /dev/kvm, KVM_RUN" --> KVM
    VMM --> HK
    KVM --> HK
  end
  HW[CPU: VT-x/AMD-V, EPT/NPT, IOMMU<br/>SEV-SNP / TDX / CCA for confidential VMs]
  HK --> HW
  KVM --> HW
```

The four trust boundaries, from the guest outward:

1. **Guest kernel ↔ KVM** (VM exits, emulated instructions, nested virtualization, paravirtual interfaces, in-kernel device models). Bugs here mean host kernel compromise: the most severe class.
2. **Guest ↔ VMM device models** (virtio rings, emulated legacy devices). Bugs here give code execution in the VMM process. The VMM must therefore run unprivileged, under seccomp, MAC-confined, in its own namespaces and cgroups. That is the "defense in depth after the VM escape" this chapter emphasizes.
3. **VMM ↔ host kernel** (the VMM's syscalls, `/dev/kvm`, `/dev/vhost-*`, `/dev/net/tun`, VFIO). The sandbox of the VMM is what bounds a VMM compromise.
4. **Host (and its operators) ↔ guest**: normally the host is fully trusted. Confidential computing (SEV-SNP, TDX, CCA) removes the host and the hypervisor from the guest's TCB for **confidentiality and integrity of guest memory and CPU state**, but not for availability ([20.5](20.5-confidential-computing.md)).

## Security analysis (chapter-wide)

| Mechanism | Protects against | Does **not** protect against |
|---|---|---|
| Hardware virtualization (EPT/NPT, VMCS/VMCB) | Guest access to host memory and other guests' memory through normal execution | KVM bugs (emulator, nested virtualization), side channels (L1TF, MDS, Retbleed, Zenbleed, Inception), VMM bugs |
| VMM sandboxing (non-root, seccomp, sVirt, namespaces) | Escalation from a VMM compromise to the host or to other VMs | KVM (in-kernel) bugs reached directly from the guest; kernel bugs reachable through the syscalls allowed by the filter |
| IOMMU (VT-d, AMD-Vi, SMMU) with VFIO | DMA from assigned devices outside the guest's memory | Device firmware compromise affecting the device itself; peer-to-peer DMA within an IOMMU group; interrupt injection without interrupt remapping |
| gVisor | Direct exposure of the host kernel syscall surface (Sentry re-implements the Linux ABI in Go, and uses ~70 host syscalls under seccomp) | Bugs in the Sentry (memory-safe, but logic bugs); host kernel bugs in the remaining syscalls; performance-sensitive workloads |
| Firecracker + jailer | Large device-model surface (only virtio-net, virtio-block, virtio-vsock, serial, i8042 reset, balloon, RNG `[VERIFY: entropy device]`) | KVM bugs; side channels (must use the host hardening in its production guide) |
| Kata Containers | Shared-kernel container escapes (a container escape lands in a guest kernel) | VMM/KVM escapes; misconfigured host mounts shared via virtio-fs |
| Confidential VMs | A malicious or compromised hypervisor/host operator reading or modifying guest memory and registers | Denial of service by the host; side channels (CacheWarp, BadRAM, and others); bugs in the guest; insecure attestation verification; I/O that is not protected end-to-end |

The rule from [chapter 19](../19-containers/README.md) still applies: **isolation is only as strong as the weakest component in the path from the attacker to the asset.** A Kata VM with virtio-fs sharing `/` from the host is weaker than a plain container with a tight seccomp and SELinux policy.

## Distribution notes

| Distribution | KVM/QEMU packages | VMM confinement default | Notes |
|---|---|---|---|
| Debian 12/13 | `qemu-system-x86`, `libvirt-daemon-system` | AppArmor sVirt (`virt-aa-helper` generates per-VM profiles) | `/dev/kvm` group `kvm` |
| Ubuntu 22.04/24.04 | `qemu-system-x86`, `libvirt-daemon-system` | AppArmor sVirt (lab host: `/etc/apparmor.d/usr.sbin.libvirtd`, `usr.lib.libvirt.virt-aa-helper`) | lab host: user in `kvm` and `libvirt` groups |
| RHEL 9/10, Rocky, Alma | `qemu-kvm`, `libvirt` (modular daemons `virtqemud` since RHEL 9) | SELinux sVirt (`svirt_t` with MCS categories per VM) | RHEL supports only a subset of QEMU devices (`qemu-kvm` is a reduced build) |
| Fedora | `qemu-kvm`, `libvirt` | SELinux sVirt | first to ship SEV-SNP/TDX host enablement `[VERIFY]` |
| SLES/openSUSE | `qemu-kvm`/`qemu-x86`, `libvirt` | AppArmor sVirt (SLES 15) / SELinux (SLES 16, openSUSE Tumbleweed since 2025 `[VERIFY]`) | |
| Arch | `qemu-full`/`qemu-base`, `libvirt` | none by default | |
| Gentoo | `app-emulation/qemu`, `app-emulation/libvirt` (USE `apparmor`/`selinux`) | per profile | |
| Alpine | `qemu-system-x86_64`, `libvirt-daemon` | none | |
| NixOS | `virtualisation.libvirtd.enable = true;` | none by default | |
| Qubes OS | Xen-based; not KVM | Qubes architecture ([20.4](20.4-qubes-os.md)) | |

## Verification log

| Claim | Source | Date | Result |
|---|---|---|---|
| QEMU `-sandbox on,obsolete=,elevateprivileges=,spawn=,resourcecontrol=` semantics; `-run-with user=,chroot=,async-teardown=,exit-with-parent=` | qemu.org manual (master) | 2026-12-10 | confirmed |
| QEMU 6.2 sandbox installs seccomp filter mode 2 and sets `no_new_privs` | lab host: `/proc/<pid>/status` → `Seccomp: 2`, `NoNewPrivs: 1`, `CapEff: 0` | 2026-12-10 | confirmed |
| Unprivileged KVM VM creation (user in `kvm` group, `/dev/kvm` mode `crw-rw----+`) | lab host: paused q35 VM with `accel=kvm`, fds `kvm-vm`, `kvm-vcpu:0` | 2026-12-10 | confirmed |
| Firecracker jailer steps (chroot + pivot_root, cgroups v1/v2, rlimits, netns, `--new-pid-ns`, uid/gid drop) | firecracker `docs/jailer.md` (main) | 2026-12-10 | confirmed; jailer.md does not cover seccomp; Firecracker installs its own per-thread filters (`docs/seccomp.md`) |
| gVisor platforms: systrap (default since mid-2023), KVM, ptrace (unsupported) | gvisor.dev platforms guide | 2026-12-10 | confirmed |
| SEV-SNP KVM host support merged in 6.11 (x86 host groundwork in 6.9) | Phoronix "Linux 6.11 KVM"; Fedora change ConfidentialVirtHostAMDSEVSNP | 2026-12-10 | confirmed (secondary sources) |
| TDX KVM host support merge release | Fedora change page says "core TDX functionality in 6.15"; other reports say 6.16 | 2026-12-10 | **conflict** → `[VERIFY: 6.15 vs 6.16]` |
| Arm CCA realm guest documentation present in docs.kernel.org 6.13 | docs.kernel.org/6.13/arch/arm64/arm-cca.html | 2026-12-10 | confirmed (guest); host KVM CCA series still under review as of 6.18 `[VERIFY]` |
| Lab host kernel config: `CONFIG_KVM_AMD_SEV=y`, `CONFIG_INTEL_TDX_GUEST=y`, `CONFIG_SEV_GUEST=m`, `CONFIG_TDX_GUEST_DRIVER=m`, `CONFIG_IOMMU_DEFAULT_DMA_LAZY=y`, `kvm.nx_huge_pages=N` (CPU not affected by iTLB multihit) | `/boot/config-6.8.0-149-generic`, sysfs | 2026-12-10 | confirmed |

## References

- docs.kernel.org, *KVM*: <https://docs.kernel.org/virt/kvm/index.html>
- docs.kernel.org, *AMD Memory Encryption*: <https://docs.kernel.org/arch/x86/amd-memory-encryption.html>
- docs.kernel.org, *Intel Trust Domain Extensions (TDX)*: <https://docs.kernel.org/arch/x86/tdx.html>
- docs.kernel.org, *Arm Confidential Compute Architecture*: <https://docs.kernel.org/arch/arm64/arm-cca.html>
- QEMU, *Invocation* (`-sandbox`, `-run-with`): <https://www.qemu.org/docs/master/system/qemu-manpage.html>
- QEMU, *Security*: <https://www.qemu.org/docs/master/system/security.html>
- Firecracker, *Jailer*: <https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md>
- gVisor, *Platform Guide*: <https://gvisor.dev/docs/architecture_guide/platforms/>
