# labs/common — Disposable lab VMs, shared library and toolchain installer

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (guest kernels: Debian 13 6.12, Ubuntu 24.04 6.8, Rocky 9 5.14, Rocky 10 / RHEL 10 6.12, Fedora current) · **Distributions:** host: any Linux with QEMU/KVM; guests: Debian 13, Ubuntu 24.04 LTS, Fedora (current), Rocky Linux 9 and 10 · **Tools:** QEMU ≥ 6.2, OVMF/edk2, swtpm ≥ 0.6, cloud-init, OpenSSH, bash ≥ 4.4, shellcheck 0.11 · **Architectures:** x86_64 host and guests (ARM64 guests: see [24.1](../../docs/24-laboratories/24.1-development-environment.md)) · **Maturity:** tested (smoke test below) · **Verified:** 2026-12-14 by a real KVM run on an Ubuntu 22.04 host

## Contents

- [1. Why every lab runs in a disposable VM](#1-why-every-lab-runs-in-a-disposable-vm)
- [2. What is in this directory](#2-what-is-in-this-directory)
- [3. The safety contract of lib.sh](#3-the-safety-contract-of-libsh)
- [4. Host requirements](#4-host-requirements)
- [5. Creating, using and destroying a lab VM](#5-creating-using-and-destroying-a-lab-vm)
- [6. Getting the repository into the VM](#6-getting-the-repository-into-the-vm)
- [7. Per-lab VM requirements](#7-per-lab-vm-requirements)
- [8. Installing the toolchain inside the VM](#8-installing-the-toolchain-inside-the-vm)
- [9. Optional: Vagrant](#9-optional-vagrant)
- [10. Supply-chain checks on cloud images](#10-supply-chain-checks-on-cloud-images)
- [11. Troubleshooting](#11-troubleshooting)
- [12. Smoke-test record](#12-smoke-test-record)
- [Verification log](#verification-log)
- [References](#references)

## 1. Why every lab runs in a disposable VM

The labs load security policies, change the LSM list on the kernel command line, enroll Secure Boot keys,
switch IMA appraisal to enforcing, load kernel modules and replace firewall rulesets. Each of these can
lock you out of a machine or make it unbootable, and several (lockdown, `module.sig_enforce=1`,
`audit -e 2`, IMA appraisal) cannot be undone without a reboot. A container is **not** a substitute:
containers share the host kernel, so a policy, a module or a `sysctl` changed "in a container" is changed
on the host. Hence the rule: **every state-changing lab step runs in a throwaway VM** `[LAB ONLY]`.

The VMs built here are unprivileged on the host: QEMU runs as your user, networking is QEMU user mode
(SLIRP), no bridge, no tap device, no root and no libvirt daemon. The only host privilege used is
membership in the `kvm` group (read/write on `/dev/kvm`) for hardware acceleration; without it QEMU falls
back to TCG emulation, which works but is 5–20× slower.

```mermaid
flowchart LR
  subgraph Host["Host (unprivileged user)"]
    C[create-vm.sh] -->|download + verify| I[(images/ cache<br/>read-only base qcow2)]
    C --> O[<name>/disk.qcow2<br/>copy-on-write overlay]
    C --> S[seed.iso<br/>cloud-init NoCloud]
    C --> Q[qemu-system-x86_64<br/>KVM or TCG]
    C -.optional.-> T[swtpm socket<br/>TPM 2.0]
    C -.optional.-> F[OVMF code + vars<br/>Secure Boot]
    H[ssh-vm.sh] -->|127.0.0.1:port| Q
    D[destroy-vm.sh] -->|kill recorded PIDs,<br/>rm VM dir| Q
  end
  subgraph Guest["Guest VM (disposable)"]
    L[user lab<br/>sudo inside guest only] --> R[labs/lab-NN/run.sh<br/>lks_require_lab_vm OK: kvm]
  end
  Q --- Guest
```

## 2. What is in this directory

| Path | Runs on | Purpose |
|---|---|---|
| `lib.sh` | host and guest | Shared helpers sourced by every lab script: argument parsing, the VM guard, dry-run, distribution detection, package installation, backup/restore, PASS/FAIL checks |
| `vm/create-vm.sh` | host | Download and verify a cloud image, build a qcow2 overlay and a cloud-init seed, start QEMU (optional UEFI, Secure Boot, TPM) |
| `vm/ssh-vm.sh` | host | Log in or run a command as user `lab` with the per-VM key and a per-VM `known_hosts` |
| `vm/list-vms.sh` | host | List VMs with state, SSH port, memory, CPUs, UEFI/SB/TPM flags and base image |
| `vm/destroy-vm.sh` | host | Stop QEMU and swtpm (only PIDs recorded in the VM directory) and delete the VM directory |
| `vm/cloud-init/{user-data,meta-data}.tmpl` | host | cloud-init templates rendered into the seed ISO |
| `vagrant/Vagrantfile` | host | Optional alternative using Vagrant + the libvirt provider |
| `install-toolchain.sh` | guest | Install the SPEC §25 toolchain by group, with verified per-distribution package tables |

## 3. The safety contract of `lib.sh`

Every lab script follows the same pattern:

```bash
#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=../common/lib.sh
. "$(dirname "$(readlink -f "$0")")/../common/lib.sh"
lks_parse_common_args "$@"; set -- "${LKS_ARGS[@]+"${LKS_ARGS[@]}"}"
lks_require_lab_vm      # before ANY state change
lks_need_root           # state changes run as root INSIDE the guest
lks_run nft -f ruleset.nft   # printed instead of executed under --dry-run
```

| Flag / function | Behavior |
|---|---|
| `--dry-run` | `LKS_DRY_RUN=1`: `lks_run` prints `[dry-run] <command>` and changes nothing. Allowed on any host, including your workstation. |
| `--i-am-in-a-lab-vm` | Explicit override of the VM check, for a bare-metal throwaway lab box or nested setups where `systemd-detect-virt --vm` prints `none`. Logged as a warning. |
| `--verbose` / `-v` | Echo each executed command to stderr. |
| `lks_require_lab_vm` | Exits with an error unless `systemd-detect-virt --vm` names a hypervisor (`kvm`, `qemu`, `vmware`, `microsoft`, `oracle`, `xen`, …), the override flag is set, or this is a dry run. Containers (`docker`, `podman`, `lxc`) are deliberately rejected because they share the host kernel. |
| `lks_need_root` | Requires UID 0 for the real run (inside the guest). `[ROOT REQUIRED]` steps are justified in each lab README. |
| `lks_backup FILE` / `lks_restore FILE` | Keep a one-time `FILE.lks-bak` so `cleanup.sh` can restore the original. |
| `lks_check DESC CMD…` / `lks_summary` | Read-only verification helpers used by `verify.sh`; exit status 1 if any check failed. |
| `lks_detect_distro` / `lks_pkg_install` | Family detection from `/etc/os-release` (`ID`, `ID_LIKE`) and the matching package manager. |

What the guard prints on a non-VM host (recorded on the authors' Ubuntu 22.04 workstation):

```text
$ ./install-toolchain.sh --group bpf
[lab] ERROR: refusing to change state: systemd-detect-virt --vm reports 'none'.
       Run this lab in a disposable VM (see labs/common/README.md),
       or pass --i-am-in-a-lab-vm if this machine really is a throwaway lab box.
       Use --dry-run to see what would be done.
```

Scripts are linted with `shellcheck -x -P SCRIPTDIR labs/common/*.sh labs/common/vm/*.sh labs/lab-*/*.sh`.

## 4. Host requirements

| Need | Debian / Ubuntu | Fedora / RHEL / Rocky | openSUSE | Arch |
|---|---|---|---|---|
| QEMU (x86_64 system emulator, `qemu-img`) | `qemu-system-x86`, `qemu-utils` | `qemu-kvm` (RHEL/Rocky) or `qemu-system-x86-core` + `qemu-img` (Fedora) | `qemu-x86`, `qemu-tools` `[VERIFY]` | `qemu-base` (or `qemu-desktop`) |
| UEFI firmware (labs 8, 9, 21) | `ovmf` | `edk2-ovmf` | `qemu-ovmf-x86_64` `[VERIFY]` | `edk2-ovmf` (no pre-enrolled MS keys: Secure Boot starts in setup mode) |
| Software TPM 2.0 (lab 21) | `swtpm`, `swtpm-tools` | `swtpm`, `swtpm-tools` | `swtpm` | `swtpm` |
| Seed ISO builder (any one) | `cloud-image-utils` (`cloud-localds`), `genisoimage` or `xorriso` | `cloud-utils` `[VERIFY]`, `genisoimage` or `xorriso` | `xorriso` or `mkisofs` `[VERIFY]` | `libisoburn` (`xorriso`) or `cdrtools` |
| OpenSSH client, `gpg`, `curl`, `sha256sum`/`sha512sum` | `openssh-client`, `gnupg`, `curl`, `coreutils` | `openssh-clients`, `gnupg2`, `curl`, `coreutils` | `openssh-clients`, `gpg2`, `curl` | `openssh`, `gnupg`, `curl` |

Host checks (read-only):

```bash
ls -l /dev/kvm && id -nG | tr ' ' '\n' | grep -x kvm   # hardware acceleration available?
qemu-system-x86_64 --version
ls /usr/share/qemu/firmware/ 2>/dev/null               # firmware descriptors used to find OVMF
command -v swtpm cloud-localds genisoimage xorriso mkisofs
```

Adding yourself to the `kvm` group is a host administration decision `[ROOT REQUIRED: group membership is managed by root]`; the scripts never do it for you.

## 5. Creating, using and destroying a lab VM

```bash
cd labs/common/vm
./create-vm.sh --distro fedora --name lab03 --memory 4096 --cpus 2     # SELinux labs
./create-vm.sh --distro debian13 --name lab08 --secure-boot            # lockdown lab (implies --uefi)
./create-vm.sh --distro debian13 --name lab21 --secure-boot --tpm      # IMA/EVM lab
./create-vm.sh --distro rocky10 --name lab01 --cpus 8 --memory 8192 --disk 60   # kernel builds
./create-vm.sh --distro ubuntu2404 --name lab05 --dry-run              # show every step, change nothing

./list-vms.sh
./ssh-vm.sh lab03                       # interactive shell as user "lab"
./ssh-vm.sh lab03 sudo sestatus         # one command
./destroy-vm.sh lab03                   # stop QEMU (+ swtpm) and delete the VM directory
```

| Option | Default | Notes |
|---|---|---|
| `--distro` | (required) | `debian13`, `ubuntu2404`, `fedora` (current release auto-detected; force with `LKS_FEDORA_RELEASE=NN`), `rocky9`, `rocky10` |
| `--name` | (required) | `[a-z0-9][a-z0-9-]{0,31}` |
| `--memory` / `--cpus` / `--disk` | 4096 MiB / 2 / 20 GiB | Kernel builds (labs 1, 11) want ≥ 8 GiB RAM, ≥ 4 vCPUs and ≥ 60 GiB disk |
| `--ssh-key` | first of `~/.ssh/id_ed25519.pub`, `id_ecdsa.pub`, `id_rsa.pub` | A per-VM key is always generated too; `ssh-vm.sh` uses it |
| `--uefi` | off | OVMF instead of SeaBIOS |
| `--secure-boot` | off | OVMF Secure Boot build with Microsoft keys enrolled (implies `--uefi`); the distributions' shim is signed by the Microsoft UEFI CA, so the guest boots normally |
| `--tpm` | off | swtpm TPM 2.0 on an unprivileged UNIX socket; the guest sees `/dev/tpm0` and `/dev/tpmrm0` |
| `--no-wait` | off | Do not wait for SSH and cloud-init |

State lives in `${LKS_VM_DIR:-$HOME/.local/share/lks-lab-vms}/<name>/` (disk overlay, seed ISO, per-VM SSH
key and `known_hosts`, `ssh_port`, `qemu.pid`, `swtpm.pid`, `console.log`, `vm.env`, a `start.sh` to restart
the VM after a guest reboot or power-off). Cached, verified base images live in `${LKS_VM_DIR}/images/` and
are shared; `destroy-vm.sh` never deletes them — remove them by hand with `rm -rf "${LKS_VM_DIR}/images"`.

**Snapshots before risky steps.** Labs 7, 8, 9 and 21 change boot behavior. Before the risky step, power the
guest off and copy the overlay (`cp --reflink=auto disk.qcow2 disk.pre-lab.qcow2`), or use
`qemu-img snapshot -c pre-lab disk.qcow2` while the VM is stopped. Restoring is copying back.

## 6. Getting the repository into the VM

The VM has outbound network access through SLIRP, but the simplest reproducible method is to stream the
`labs/` tree (it is self-contained; the labs only *reference* other directories):

```bash
REPO=/path/to/enforcing-linux
tar -C "$REPO" -cf - labs | labs/common/vm/ssh-vm.sh lab03 tar -C /home/lab -xf -
labs/common/vm/ssh-vm.sh lab03 'cd ~/labs/lab-03-selinux-configure && sudo ./run.sh'
```

To copy the whole repository (for labs that use `scripts/audit/lks-audit` or `examples/`), replace `labs`
with `.` in the `tar -C "$REPO" -cf - …` command, or `git clone` it inside the guest.

## 7. Per-lab VM requirements

| Lab | Recommended guest | `create-vm.sh` flags | Why |
|---|---|---|---|
| 01 hardened kernel build | `debian13`, `rocky10` | `--cpus 8 --memory 8192 --disk 60` | Full kernel build and packaging (`bindeb-pkg` / `binrpm-pkg`) |
| 02 inspect kernel config | any (read-only, also safe on a host) | — | Read-only inspection |
| 03, 04 SELinux | `fedora`, `rocky9`, `rocky10` | — | SELinux enforcing with the targeted policy and `selinux-policy-devel` |
| 05, 06 AppArmor | `debian13`, `ubuntu2404` | — | AppArmor enabled by default |
| 07 TOMOYO | `debian13` | snapshot first | Debian 13's kernel has `CONFIG_SECURITY_TOMOYO=y` and TOMOYO in the default active list (measured below); `tomoyo-tools` was removed from Debian testing in 2024-12 and is not in Debian 13, so the lab builds the upstream tools from a checksum-pinned tarball |
| 08 kernel lockdown | `debian13` or `ubuntu2404` | `--secure-boot` | Debian/Ubuntu kernels enter lockdown=integrity when booted with Secure Boot |
| 09 module signing | `debian13`, `ubuntu2404` | `--secure-boot` | MOK enrollment and signature enforcement |
| 10 secure C driver | any with matching headers | — | `insmod` of a lab module |
| 11 Rust-for-Linux | `fedora` or `debian13` | `--cpus 8 --memory 8192 --disk 60` | Needs a self-built kernel with `CONFIG_RUST=y`; distribution kernels used here do not enable it `[VERIFY: per distro]` |
| 12, 13 eBPF / XDP | `debian13`, `fedora`, `ubuntu2404` | — | BTF (`/sys/kernel/btf/vmlinux`), bpftool, libbpf |
| 14 seccomp | any | — | |
| 15 SSH | any | — | |
| 16 systemd | any (systemd ≥ 252 recommended) | — | `systemd-analyze security` |
| 17 rootless containers | `fedora`, `ubuntu2404`, `debian13` | — | Podman rootless, userns |
| 18 nftables | any | — | Firewall changes with automatic rollback |
| 19 auditd | any | — | `audit -e 2` makes rules immutable until reboot |
| 20 OpenSCAP | `rocky9`/`rocky10` (best SSG coverage), `ubuntu2404`, `debian13` | — | SCAP content availability differs per distribution |
| 21 IMA/EVM | `debian13` or `fedora` | `--secure-boot --tpm`, snapshot first; plus a second VM with `--uefi --tpm` (no Secure Boot) for the fix-mode part | TPM PCR 10; appraisal can make the guest unbootable; since `ima_appraise=fix` is ignored when booted with Secure Boot (`ima_appraise_parse_cmdline()`), fix mode needs a VM without it |
| 22 kernel security audit | any (read-only) | — | |
| 23 kernel CVE analysis | any | `--disk 40` if you clone a kernel tree | |
| 24 remediation pipeline | `debian13` + `rocky10` | — | Audit → plan → apply → re-audit in a VM |

## 8. Installing the toolchain inside the VM

```bash
sudo ./install-toolchain.sh --list                         # show groups and the packages for this distro
sudo ./install-toolchain.sh --group kernel-build,clang,bpf # several groups at once
sudo ./install-toolchain.sh --all --rustup                 # everything; Rust via rustup at the kernel's version
sudo ./install-toolchain.sh --group analysis --no-extra-repos   # RHEL family: do not enable CRB/EPEL
./install-toolchain.sh --group bpf --dry-run               # print the plan (allowed anywhere)
```

Groups: `kernel-build`, `clang`, `bpf`, `rust`, `analysis`, `debug`, `cross`, `security-tools`. The package
tables (with the index each name was checked against) are inside the script; the reasons behind each tool are
in [24.1 Development and build environment](../../docs/24-laboratories/24.1-development-environment.md).
On Rocky/RHEL the script enables CRB and EPEL for packages such as `dwarves`, `sparse` or `bpftrace` unless
`--no-extra-repos` is passed.

Dry run recorded on the authors' Ubuntu 22.04 host:

```text
$ ./install-toolchain.sh --group bpf --dry-run
[lab] distribution: ubuntu 22.04 (variant ubuntu), kernel 6.8.0-149-generic
[lab] groups: bpf
[dry-run] apt-get update
[lab] installing 5 packages
[dry-run] env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libbpf-dev bpftrace linux-tools-common linux-tools-6.8.0-149-generic linux-headers-6.8.0-149-generic
[lab] done.
```

## 9. Optional: Vagrant

`vagrant/Vagrantfile` provides the same five guests with the libvirt provider (`vagrant-libvirt` plugin):

```bash
cd labs/common/vagrant
LKS_DISTRO=debian13 vagrant up --provider=libvirt
vagrant ssh
vagrant destroy -f
```

Boxes: `debian/trixie64`, `cloud-image/ubuntu-24.04`, `rockylinux/9`, `cloud-image/rocky-10`, and Fedora's
own libvirt box downloaded from dl.fedoraproject.org with a pinned SHA-256 (Fedora does not publish to the
Vagrant registry). Vagrant with libvirt usually needs membership in the `libvirt` group and a running
`libvirtd`; the QEMU scripts above need neither, which is why they are the primary path.

## 10. Supply-chain checks on cloud images

`create-vm.sh` never boots an image it has not verified:

| Distribution | Checksum file | Signature checked |
|---|---|---|
| Debian 13 | `https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS` | none published for cloud images (HTTPS only) |
| Ubuntu 24.04 | `https://cloud-images.ubuntu.com/noble/current/SHA256SUMS` | `SHA256SUMS.gpg` (detached), Ubuntu cloud image signing key pinned by fingerprint |
| Fedora | `Fedora-Cloud-<rel>-<compose>-x86_64-CHECKSUM` | clear-signed with the Fedora key from `https://fedoraproject.org/fedora.gpg` |
| Rocky 9 / 10 | `<image>.CHECKSUM` | `<image>.CHECKSUM.asc` with `RPM-GPG-KEY-Rocky-<v>` |

The base image is stored read-only and named after its checksum; each VM gets a copy-on-write overlay, so a
compromised or broken guest can never alter the cached image.

## 11. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `KVM not available, using TCG` | `/dev/kvm` missing or no access | Enable VT-x/AMD-V in firmware, load `kvm_intel`/`kvm_amd`, get `kvm` group membership; or accept slow TCG |
| `--secure-boot`: no firmware found | OVMF Secure Boot build not installed | Install `ovmf` / `edk2-ovmf`; on Arch, enroll keys yourself (setup mode) |
| SSH times out | cloud-init still running (first boot takes 30–120 s, longer under TCG) | `tail -f $LKS_VM_DIR/<name>/console.log` |
| `REMOTE HOST IDENTIFICATION HAS CHANGED` | — | Cannot happen with `ssh-vm.sh`: it uses a per-VM `known_hosts`; if you use plain `ssh`, pass the same options |
| Guest does not come back after `reboot` | QEMU exits on guest power-off in some configurations | Run `$LKS_VM_DIR/<name>/start.sh` |
| Guest unbootable after a lab (IMA, lockdown, module signing) | Expected failure mode of those labs | Restore the overlay snapshot, or destroy and recreate the VM |
| `refusing to change state … reports 'none'` inside a guest | Nested virtualization or an unusual hypervisor not reported by `systemd-detect-virt` | Pass `--i-am-in-a-lab-vm` after double-checking you are in the guest |

## 12. Smoke-test record

A real run (2026-12-10 to 2026-12-14) on an Ubuntu 22.04 host, KVM enabled, as an unprivileged user:

```text
$ create-vm.sh --distro debian13 --name smoke --uefi --secure-boot --tpm
$ list-vms.sh
NAME   DISTRO    STATE    PORT  MEM   CPU  UEFI SB  TPM IMAGE
smoke  debian13  running  2222  2048  2    yes  yes yes debian-13-genericcloud-amd64.5edd7292735159fc.qcow2
$ ssh-vm.sh smoke 'uname -r; systemd-detect-virt --vm; cat /sys/kernel/security/lsm; echo; cat /sys/kernel/security/lockdown; mokutil --sb-state'
6.12.121+deb13-cloud-amd64
kvm
lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm
none [integrity] confidentiality
SecureBoot enabled
$ ssh-vm.sh smoke 'grep -E "CONFIG_LSM=|CONFIG_SECURITY_TOMOYO=|CONFIG_IMA_APPRAISE=|CONFIG_EVM=|MODULE_SIG_FORCE" /boot/config-$(uname -r)'
# CONFIG_MODULE_SIG_FORCE is not set
CONFIG_SECURITY_TOMOYO=y
CONFIG_IMA_APPRAISE=y
CONFIG_EVM=y
CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,integrity,apparmor,selinux,smack,tomoyo,bpf,ipe"
$ destroy-vm.sh smoke
[lab] stopping QEMU (pid 518562)
[lab] VM smoke destroyed
```

Note that this is the Debian **cloud** kernel flavor (`linux-image-cloud-amd64`); the generic flavor
(`linux-image-amd64`) is installed on physical machines and differs in drivers, not in the LSM list `[VERIFY: compare /boot/config of both flavors]`.

## Verification log

| Claim | How verified | Date |
|---|---|---|
| Unprivileged QEMU/KVM + OVMF Secure Boot + swtpm + cloud-init path works | Real smoke test, section 12 | 2026-12-14 |
| Debian 13 cloud kernel: TOMOYO and AppArmor both active by default; lockdown=integrity under Secure Boot | Read in the guest from `/sys/kernel/security/{lsm,lockdown}` | 2026-12-14 |
| The VM guard refuses on a non-VM host; dry runs change nothing | Run on the authors' host | 2026-12-14 |
| Cloud image URLs and checksum/signature scheme | Checked by sub-author L0 against the distribution download sites | 2026-12-10 |
| Host package names marked `[VERIFY]` (openSUSE, some Fedora/Arch) | Not checked on the package indexes | open |

## References

- QEMU documentation, *Invocation* and *Network emulation (user mode)*. https://www.qemu.org/docs/master/system/invocation.html
- cloud-init documentation, *NoCloud datasource*. https://cloudinit.readthedocs.io/en/latest/reference/datasources/nocloud.html
- swtpm project. https://github.com/stefanberger/swtpm
- TianoCore EDK II / OVMF. https://github.com/tianocore/tianocore.github.io/wiki/OVMF
- systemd, `systemd-detect-virt(1)`. https://www.freedesktop.org/software/systemd/man/latest/systemd-detect-virt.html
- Debian cloud images. https://cloud.debian.org/images/cloud/
- Ubuntu cloud images. https://cloud-images.ubuntu.com/
- Fedora Cloud. https://fedoraproject.org/cloud/download
- Rocky Linux images. https://download.rockylinux.org/pub/rocky/
- vagrant-libvirt. https://vagrant-libvirt.github.io/vagrant-libvirt/
