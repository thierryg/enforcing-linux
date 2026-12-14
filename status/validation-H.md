# Validation log — workstream H (chapters 23, 24, 25, 26; labs/; configs/reference/)

*Lead: workstream H. Period: 2026-12-10 – 2026-12-14. Host: Ubuntu 22.04.5, kernel 6.8.0-149-generic (HWE), x86_64, unprivileged user (`kvm` group member), `systemd-detect-virt` = `none`.*
*Rule (CONTRIBUTING §6): only what was actually run is recorded as run. Nothing was installed on the host; no sudo/root was used; nothing was applied to the host.*

## Contents

- [1. Summary](#1-summary)
- [2. Lead checks (2026-12-14)](#2-lead-checks-2026-12-14)
- [3. What could not be tested on this host](#3-what-could-not-be-tested-on-this-host)
- [4. Containers and processes](#4-containers-and-processes)
- [5. Sub-author records](#5-sub-author-records)

## 1. Summary

| Deliverable | Files | Lines | Status |
|---|---|---|---|
| `docs/23-reference-architectures/` | 11 | ~5,400 | README + A–J, 14 sections each |
| `docs/24-laboratories/` | 2 | ~1,400 | README (lab index, safety model) + 24.1 development environment (SPEC §25) |
| `docs/25-distribution-matrix/` | 10 | ~5,050 | README, 25.1–25.7 family pages, 25.9 master matrix, 25.10 package-name map |
| `docs/26-comparisons/` | 15 | ~4,600 | README + 14 comparisons, 11 criteria each, no winner/loser verdicts |
| `labs/` | ~150 | ~16,600 | `common/` (lib.sh, QEMU/KVM provisioning, Vagrantfile, install-toolchain.sh) + 24 labs, each README with the 13 SPEC §24 sections |
| `configs/reference/A`–`J` | ~76 | ~4,000 | sysctl.d, audit rules, kernel cmdline, nftables, systemd drop-ins, K8s/container configs |
| Fragments | 2 | — | `docs/27-glossary/fragments/23-26.md` (151 terms), `docs/28-bibliography/fragments/23-26.md` (405 entries, deduplicated by URL) |

## 2. Lead checks (2026-12-14)

| Check | Command | Result |
|---|---|---|
| shellcheck (0.11.0) on every script | `shellcheck -x -P SCRIPTDIR labs/common/*.sh labs/common/vm/*.sh labs/lab-*/*.sh labs/lab-*/src/*.sh` | clean (0 findings; a few justified inline disables) |
| Every lab README has the 13 numbered sections | `grep -c '^## [0-9]\+\. '` on all 24 READMEs | 24/24 = 13 |
| VM guard: real runs refuse on a non-VM host | every step of every `run.sh` and every `cleanup.sh`, no flags | 76 state-changing steps + 25 `cleanup.sh` refused with `refusing to change state: systemd-detect-virt --vm reports 'none'`; 15 read-only steps ran (`inspect`, `status`, `check`, lab-24 stages without `--apply`) |
| Dry runs change nothing | every step with `--dry-run` | 94/94 steps rc 0 once required arguments/confirmations are given (`bootparam off`, `bootparam integrity`); `lab-19 immutable` and `lab-21 fix-mode` deliberately require an extra confirmation flag even in dry-run |
| Lab 24 `apply` without `--apply` | `run.sh apply` / `run.sh --apply apply` | previews only / refused by the guard; no file in `/etc/sysctl.d` touched |
| Read-only steps that need root | lab-03 `diagnose`, lab-06 `exercise`, lab-08 `probe` | exit 1 with `this step needs root inside the lab VM` (expected; they read root-only logs/interfaces) |
| Toolchain installer | `install-toolchain.sh --group bpf` / `--dry-run` | refused / printed the apt plan (see labs/common/README.md §8) |
| `create-vm.sh --dry-run` | debian13 with `--uefi --secure-boot --tpm` | prints every step; real smoke test below |
| Relative links in docs/23–26, labs, configs/reference | Python link checker | 0 broken links into workstream-H paths; 5 links with wrong chapter directory names fixed (`09-namespaces-cgroups`→`19-containers`, etc.) |
| Build artifacts left in the tree | `find labs configs/reference -name '*.o' -o -name '*.ko' …` | none |
| Contradiction between pages | 25.4 vs 25.10 (Arch `aide`) | resolved: AUR-only; 25.4 and 25.9 corrected |

### Provisioning smoke test (labs/common/vm), real KVM run

Started by sub-author L0 on 2026-12-10 (interrupted by an API limit while the VM was running);
checked and torn down by the lead on 2026-12-14. LKS_VM_DIR was inside the session scratchpad.

| Step | Command | Result |
|---|---|---|
| create | `create-vm.sh --distro debian13 --name smoke --uefi --secure-boot --tpm` | Debian 13 genericcloud image downloaded and SHA512-verified (Debian does not sign cloud SHA512SUMS); q35 + KVM + OVMF_CODE_4M.ms.fd (Secure Boot, MS keys) + swtpm; SSH forwarded on 127.0.0.1:2222 |
| list | `list-vms.sh` | `smoke debian13 running 2222 2048 2 yes yes yes ...` |
| ssh | `ssh-vm.sh smoke '...'` | user `lab`, passwordless sudo inside the guest (`sudo -n true` OK) |
| guest facts | `uname -r` | `6.12.121+deb13-cloud-amd64`; `systemd-detect-virt --vm` = `kvm` |
| | `/sys/kernel/security/lsm` | `lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm` |
| | `/sys/kernel/security/lockdown` | `none [integrity] confidentiality`; `mokutil --sb-state` = `SecureBoot enabled` |
| | `/boot/config-*` | `CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,integrity,apparmor,selinux,smack,tomoyo,bpf,ipe"`, `CONFIG_SECURITY_TOMOYO=y`, `CONFIG_IMA_APPRAISE=y`, `CONFIG_EVM=y`, `# CONFIG_MODULE_SIG_FORCE is not set` |
| | `/dev/tpm0`, `/dev/tpmrm0`; `/proc/sys/kernel/tainted` | present; `0` |
| destroy | `destroy-vm.sh smoke` | QEMU stopped, VM dir removed; `pgrep qemu-system\|swtpm` empty; cached image directory deleted |

Conclusions: the unprivileged QEMU/KVM + cloud-init + OVMF Secure Boot + swtpm path works end to end on an
Ubuntu 22.04 host. On Debian 13, Secure Boot puts lockdown in integrity mode, and AppArmor and TOMOYO are
both in the active LSM list by default.

## 3. What could not be tested on this host

- **Every state-changing lab step inside a VM**, except the provisioning smoke test above: SELinux policy loads (labs 3–4), AppArmor (5–6), TOMOYO (7), lockdown/module signing/IMA under Secure Boot (8, 9, 21), module loading (10–11), BPF/XDP attachment (12–13), firewall/audit rule loading (18–19), OpenSCAP remediation (20), lab-24 apply/rollback. Their "Expected output" sections say whether output is measured (host, container or VM) or representative.
- **Container-based checks were partly refused** by the session's permission policy for one sub-author (labs 3–8: the lab-04 SELinux module was not compiled and upstream tomoyo-tools were not built). Other sub-authors ran checks in short-lived `debian:trixie`/Rocky containers (labs 14, 15, 16, 18, 20 and reference configs). The policy was not worked around.
- **Rust-for-Linux (lab 11)**: needs a `CONFIG_RUST=y` kernel; the host's Ubuntu HWE kernel does not have it.
- **Confidential computing (23.J)**: no SEV-SNP/TDX/CCA hardware or guest was available.
- **Android/ChromeOS/SUSE runtime values** (25.3, 25.7): taken from vendor source trees and documentation, not observed on running systems.

## 4. Containers and processes

- `lksr1-val` (created by sub-author R1, exited): removed by the lead with `docker rm`.
- `wsH-L2` (created by sub-author L2): gone before the lead's final check (`docker ps -a` shows no workstream-H container).
- Temporary containers of L2b and L3a: removed by their authors. No image was removed, nothing was pruned.
- Smoke-test VM `smoke`: QEMU and swtpm stopped by `destroy-vm.sh`, VM directory and cached image deleted; `pgrep qemu-system|swtpm` empty.
- Fragment merge script kept outside the repository (session scratchpad).

## 5. Sub-author records

The first wave of sub-authors (distribution pages 25.1, 25.2, 25.4–25.6; architectures A–H; comparisons 01–06 and the 26 README; labs 01–02 and 09–12; `labs/common` scripts) was interrupted by an API usage limit before writing validation fragments. Their verification evidence is in the **Verification log** section of each page they wrote; their bibliography entries were derived from each page's References section during the fragment merge. Records of the authors who finished follow, verbatim.

### Partial notes left by the interrupted labs 09–16 author (L2)

```text
L15 container (debian:trixie, OpenSSH 10.0p2 Debian-7+deb13u4, ssh-audit 3.3.0-2):
- first sshd -t FAILED: "unsupported PubkeyAuthOptions option touch-required,verify-required" -> fixed to space-separated; then "sshd -t: OK"
- sshd -T -C user=lks-bob: chrootdirectory /srv/sftp/%u, forcecommand internal-sftp -l INFO -u 0027, permittty no
- kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
- alice cert login: uid=1000(lks-alice) ...; uncertified key: Permission denied (publickey); root: Permission denied (publickey)
- bob ssh shell: "This service allows sftp connections only."; sftp: pwd=/, put upload/h ok, cd /etc -> No such file
- ssh-audit -n: no warn/fail lines for kex/enc/mac; info about Terrapin + chacha20 note
- default cert extensions include permit-X11/agent-forwarding -> use -O clear
L14: seccomp_raw ran on host 3/3 PASS; libseccomp variant in container libseccomp-dev 2.6.0-2 3/3 PASS; pfc printed.
L10: make module W=1 clean, checkpatch 0/0/0 drv, uapi 1 CHECK (BIT macro, false positive for UAPI). test built; readelf BIND_NOW, FLAGS_1 NOW PIE
L09: openssl req; sign-file sha512 -> modinfo sig_id PKCS#7 signer "LKS lab 09 module signing key" sig_hashalgo sha512; kmodsign (sbsigntool on Ubuntu 22.04) also works. host tainted=4097 lockdown "none [integrity] confidentiality"
L12: full build incl loader against headers libbpf.a OK; sections tracepoint/sched/sched_process_exec, .maps, .BTF, .BTF.ext
L13: xdp_fw.bpf.o built; maps blocklist_v4, blocklist_v6, xdp_stats
```

### Sub-author L0b

#### Validation — L0b (docs/24-laboratories/24.1-development-environment.md)

File: REPO/docs/24-laboratories/24.1-development-environment.md — 1198 lines, 4 Mermaid diagrams.

#### Verified (2026-12-14)
- Minimum versions: Documentation/process/changes.rst + scripts/min-tool-version.sh at v6.12 and v6.18
  (git.kernel.org stable plain view). 6.12: GCC 5.1, Clang 13.0.1, binutils 2.25; 6.18: GCC 8.1, Clang 15.0.0,
  binutils 2.30; both: rustc 1.78.0, bindgen 0.65.1, pahole 1.16.
- lib/Kconfig.debug v6.18: DEBUG_INFO_BTF pahole >=116, >=121 for DWARF5; split BTF 119; BTF tags 123 (Clang); lang_exclude 124.
- Makefile v6.18: clang-analyzer/clang-tidy -> run-clang-tools.py, requires CONFIG_CC_IS_CLANG.
- Documentation/kbuild/{llvm,reproducible-builds}.rst, dev-tools/{kasan,kmsan,kfence,sparse,coccinelle}.rst,
  process/debugging/{gdb-kernel-debugging,kgdb}.rst, rust/quick-start.rst (all v6.18).
- kernel/configs/hardening.config 6.12 vs 6.18 diff: CFI_CLANG->CFI, +INIT_ON_FREE_DEFAULT_ON, +KSTACK_ERASE.
- include/linux/security.h v6.12: LOCKDOWN_DBG_WRITE_KERNEL / LOCKDOWN_DBG_READ_KERNEL. lib/Kconfig.kcsan: depends on !KASAN.
- syzkaller docs (kernel_configs.md, setup_ubuntu-host..., setup.md "Go 1.23+") and go.mod ("go 1.26.0") — discrepancy noted in text.
- https://www.kernel.org/signature.html (procedure, fingerprints, sha256sums.asc); releases.json (6.18.68, 6.12.122).
- Gentoo names via packages.gentoo.org/<cat>/<pkg>.json (200): dev-util/pahole, sys-devel/sparse, dev-util/coccinelle,
  dev-util/bpftool, dev-libs/libbpf, dev-util/bindgen, dev-debug/gdb, dev-debug/bpftrace, llvm-core/clang, llvm-core/lld,
  app-emulation/qemu, app-emulation/virt-manager, sys-devel/crossdev, dev-lang/go, dev-util/diffoscope, app-crypt/gnupg.
- nixpkgs: pkgs/by-name {pahole,sparse,coccinelle,smatch,libbpf,bpftools,diffoscope,bpftrace,virt-manager,qemu,gdb}; rust-bindgen in all-packages.nix.
- Debian..Alpine package names reused verbatim from labs/common/install-toolchain.sh (checked 2026-12-10).

#### Commands run on the authors' Ubuntu 22.04 host (read-only, outputs in scratchpad)
- gcc 11.4.0, clang 14.0.0, /usr/bin/ld 2.38 (PATH ld = Homebrew 2.46.1), rustc 1.75.0, bpftool v7.4.0/libbpf 1.4,
  gpg 2.2.27, go 1.18.1, qemu 6.2.0, gdb 12.1, diffoscope 205; /boot/config: CC_VERSION_TEXT gcc-12, PAHOLE_VERSION=125,
  KFENCE=y with SAMPLE_INTERVAL=0, GDB_SCRIPTS=y, DEBUG_INFO_BTF=y.
- bpftool btf dump file /sys/kernel/btf/vmlinux format c (150942 lines); clang -g -O2 --target=bpf -mcpu=v3 on a
  helper-free program (libbpf-dev absent); bpftool gen skeleton OK (scratchpad/bpf-L0b/).
- curl linux-6.18.68.tar.sign + gpg --list-packets: issuer 647F...693E (GKH), created 2026-12-14. Tarball NOT downloaded.
- shellcheck 0.11 on the extracted worked-example script: clean.

#### Not tested
- Worked example end to end (150 MB download, needs lab VM); kernel builds, make rustavailable, coccicheck, smatch,
  clang-analyzer, syzkaller, QEMU arm64 boot (no qemu-system-aarch64 on host); gpg --verify of a full tarball.

#### Open [VERIFY]
BPF -mcpu=v3 default LLVM version; RHEL CRB repo id; Alpine LLVM path; openSUSE cross prefix and rustNNNN-src name;
Fedora kernels with CONFIG_RUST; NixOS pkgsCross path; Void names; virt-manager Alpine; diffoscope EL/openSUSE/Alpine;
Smatch build deps; scan-build with Kbuild; Linux on Coverity Scan; KCSAN compiler minimums; transparency-log tooling.

### Sub-author L1b

#### Validation — L1b (labs 03–08: SELinux, AppArmor, TOMOYO, lockdown)

Date: 2026-12-14. Host: Ubuntu 22.04, kernel 6.8.0-149-generic, `systemd-detect-virt --vm` = `none`.
Driver script: /tmp/claude-1000/s/631446889657/scratchpad/l1b-test/val.sh (full log: l1b-test/val.txt, read-only runs: l1b-test/ro.txt).

#### Files written
labs/lab-03-selinux-configure/{README.md,run.sh,verify.sh,cleanup.sh}
labs/lab-04-selinux-custom-policy/{README.md,run.sh,verify.sh,cleanup.sh,src/{lab04d.c,lab04d.te,lab04d.fc,lab04d.if,lab04d.service,lab04d.conf,Makefile}}
labs/lab-05-apparmor-configure/{README.md,run.sh,verify.sh,cleanup.sh}
labs/lab-06-apparmor-profile/{README.md,run.sh,verify.sh,cleanup.sh,src/{lab06-fetch.c,lab06.conf,usr.local.bin.lab06-fetch,Makefile}}
labs/lab-07-tomoyo/{README.md,run.sh,verify.sh,cleanup.sh}
labs/lab-08-kernel-lockdown/{README.md,run.sh,verify.sh,cleanup.sh}
READMEs: 292 / 294 / 261 / 299 / 307 / 298 lines, each with 13 numbered sections + Verification log + References.

#### Commands run and trimmed output
```
$ shellcheck -x -P SCRIPTDIR run.sh verify.sh cleanup.sh   (shellcheck 0.11.0, in each lab dir)
lab-03..lab-08: clean (0 findings; two justified SC2009 / two SC2016 disables with comments)
$ <lab>/run.sh --dry-run <every step> ; <lab>/cleanup.sh --dry-run
35 runs rc=0, 129 "[dry-run]" lines, nothing changed. (On this Ubuntu host lks_pkg_install
prints apt-get even for the Fedora/Rocky labs: expected, the family is detected at run time.)
$ <lab>/run.sh <first step> ; <lab>/cleanup.sh            (real runs)
[lab] ERROR: refusing to change state: systemd-detect-virt --vm reports 'none'.   rc=1  (x11)
lab-08 `run.sh probe` (read-only) -> "this step needs root inside the lab VM" rc=1
$ run.sh (no step) -> usage text, rc=2
$ gcc -O2 -Wall -Wextra -Wformat=2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now
  lab04d.c -> BUILD-OK (no warnings); lab06-fetch.c -> BUILD-OK (after fixing two -Wformat-truncation)
$ apparmor_parser -Q -K (AppArmor parser 3.0.4, host; profile copies with abi/3.0)
  lab06 profile rc=0; lab05 demo profile rc=0; negative control "dgramm" ->
  "AppArmor parser error ... line 2: Invalid network entry." rc=1
  original abi/4.0 file on this 3.0 host -> "Could not open 'abi/4.0'" (expected; trixie/noble ship abi/4.0)
$ lab04 .te fix->cleanup sed round trip on a copy -> identical (ROUNDTRIP-OK)
$ verify.sh (all six, non-root, read-only) -> expected FAILs (labs not deployed); lab-05 4/9 pass, lab-08 7/8 pass
$ lab-08 run.sh inspect (host)
none [integrity] confidentiality ; SecureBoot enabled ; CONFIG_LOCK_DOWN_IN_SECURE_BOOT=y (Ubuntu name, no EFI_),
CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y, CONFIG_LOCK_DOWN_KERNEL_FORCE_NONE=y ; sig_enforce=Y
$ lab-07 run.sh inspect (host)
CONFIG_SECURITY_TOMOYO=y, LOADER=/sbin/tomoyo-init, TRIGGER=/sbin/init, CONFIG_LSM="landlock,lockdown,yama,integrity,apparmor",
/sys/kernel/security/lsm = lockdown,capability,landlock,yama,apparmor (no tomoyo); no /sys/kernel/security/tomoyo
$ sha256sum tomoyo-tools-2.6.1-20250707.tar.gz (two independent SourceForge downloads)
f5d1f422df0f68937245fb97c18336bcd813221955cbcdb3b1a3f65b3cae1a06 (identical)
```

#### Facts verified (sources)
- v6.12 DEFINE_LSM flags: tomoyo = LSM_FLAG_LEGACY_MAJOR; apparmor, selinux = LEGACY_MAJOR|EXCLUSIVE
  (git.kernel.org stable tree, security/{tomoyo/tomoyo.c,apparmor/lsm.c,selinux/hooks.c}?h=v6.12).
- Lead measurement (Debian 13 VM, 6.12.121+deb13-cloud-amd64, Secure Boot): /sys/kernel/security/lsm =
  lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm; lockdown none [integrity] confidentiality.
  => TOMOYO and AppArmor stack by default; lab 07 keeps AppArmor (no lsm= needed).
- Debian 6.12 config (salsa kernel-team/linux, debian/6.12/trixie, debian/config/config): CONFIG_SECURITY_TOMOYO=y,
  POLICY_LOADER="/sbin/tomoyo-init", ACTIVATION_TRIGGER="/sbin/init", DEFAULT_SECURITY_APPARMOR=y,
  CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,integrity,apparmor,selinux,smack,tomoyo,bpf,ipe",
  SECURITY_LOCKDOWN_LSM=y, LOCK_DOWN_KERNEL_FORCE_NONE=y, LOCK_DOWN_IN_EFI_SECURE_BOOT=y, DEVMEM/STRICT_DEVMEM/IO_STRICT_DEVMEM=y.
- **tomoyo-tools is NOT in Debian 13**: tracker.debian.org/pkg/tomoyo-tools "REMOVED from testing" 2024-12-30;
  packages.debian.org lists bookworm (2.6.1-20210910-1+b1) only. Lab 07 builds upstream 2.6.1-20250707 (sha256-pinned),
  same paths as the old package (/sbin/tomoyo-init, /usr/lib/tomoyo/init_policy, /usr/sbin/tomoyo-*; bookworm .deb unpacked).
- TOMOYO kernel strings/behavior (v6.12 load_policy.c, common.c, domain.c, audit.c): "Not activating Mandatory Access Control
  as %s does not exist.", "Calling %s to load policy. Please wait.", "TOMOYO: 2.6.0", enforcing returns -EPERM, audit header format.
  init_policy.c: PROFILE_VERSION=20150505, profiles 0-3, grant_log=no reject_log=yes, managers from /usr/sbin.
- Lockdown (v6.12): lockdown.c (only-raise logic, messages, lockdown_write strings), include/linux/security.h enum,
  security/security.c lockdown_reasons[]; check sites mem.c (DEV_MEM), kcore.c (KCORE), tracefs/inode.c (checked at
  file/dir CREATION -> runtime raise does not empty tracefs), kexec.c (KEXEC), hibernate.c ([disabled]), bpf helpers.
- AppArmor packages: trixie apparmor 4.1.0-1 (aa-status, apparmor_parser, abi/3.0+4.0), apparmor-utils (aa-genprof,
  aa-logprof, aa-autodep, aa-enforce, aa-complain...); noble apparmor ships /usr/lib/sysctl.d/10-apparmor.conf and
  /etc/apparmor.d/unprivileged_userns. apparmor_restrict_unprivileged_userns absent from upstream v6.12 lsm.c (Ubuntu patch).
  Default on 24.04: Launchpad bug 2046477; bypasses: Qualys 2025 advisory.

#### Not tested (and why)
- No lab was executed in a VM; real runs are refused on this host by design. Section 8 outputs other than those marked
  "measured" or "recorded on the lab host" are reconstructed from source/log formats.
- Container validation (debian:trixie build of tomoyo-tools; Fedora build of lab04d.pp; parsing profiles with apparmor 4.x)
  was attempted but denied by the session's permission policy. These are the highest-value checks to run next.

#### Open [VERIFY] items
- lab03: matchpathcon /srv/x -> var_t on Fedora 43/Rocky 10; tcp/8093, 8094 unlabeled in targeted policy; SELinux runtime-disable removal release (6.4).
- lab04: module builds on Fedora 43/Rocky 10 (corenet_port, systemd_unit_file); interface chosen by audit2allow -R;
  sepolgen-ifgen in policycoreutils-devel; init_daemon_domain covers journald stdio; Debian devel Makefile path.
- lab05: unshare error text on 24.04; lsm list with apparmor=0; openSUSE default switch to SELinux; exact 10-apparmor.conf content.
- lab06: upstream kernel support for fine-grained network rules as of 6.18; exact net denial record fields on 6.12.
- lab07: release in which TOMOYO dropped LSM_FLAG_EXCLUSIVE (believed 5.1); Ubuntu 24.04 GA CONFIG_LSM; tomoyo-tools build on trixie gcc 14; learned ACL lines.
- lab08: Fedora/Rocky lockdown-in-SB symbol name; Debian patch "EFI Secure Boot mode" wording; kexec-tools debconf default; kexec_load EPERM text.

### Sub-author L2b

#### Validation — L2b (labs 12–16 README + lab 13–16 scripts)

Date: 2026-12-14. Host: Ubuntu 22.04, kernel 6.8.0-149-generic, systemd 249, OpenSSH 8.9p1, clang 14, shellcheck 0.11.0, `systemd-detect-virt --vm` = none.

#### Files written
- labs/lab-12-ebpf-tracing/README.md (271 lines)
- labs/lab-13-xdp-firewall/{README.md (256), run.sh, verify.sh, cleanup.sh}
- labs/lab-14-seccomp-filter/{README.md (271), run.sh, verify.sh, cleanup.sh}
- labs/lab-15-ssh-hardening/{README.md (304), run.sh, verify.sh, cleanup.sh}
- labs/lab-16-systemd-hardening/{README.md (265), run.sh, verify.sh, cleanup.sh}
Existing src/ files and lab-12 scripts are unchanged (no bugs found).

#### Static checks
- `shellcheck -x -P SCRIPTDIR labs/lab-1[2-6]*/*.sh` → clean (15 scripts).
- Each README has exactly 13 `## N. Title` sections, a header block, a Lab card, a Verification log and References.

#### Dry runs (host) — all rc=0
`run.sh --dry-run` for lab12 (3 s), lab13 `demo`, lab14 `all`, lab15 `all`, lab16 `all`; `cleanup.sh --dry-run` for all five. The full output is in scratchpad/dry-L2b.txt. Example (lab 13):
```
[dry-run] nsenter --net=/run/netns/lks13-srv bpftool net attach xdpdrv pinned /sys/fs/bpf/lks13/xdp_fw dev lks13-s
[dry-run] bpftool map update pinned /sys/fs/bpf/lks13/blocklist_v6 key hex fd 13 00 00 00 00 00 00 00 00 00 00 00 00 00 02 value 1
```
#### Real runs refuse on the host
lab12 run.sh, lab13 `setup`, lab14 `build`, lab15 `prepare`, lab16 `baseline`, and all cleanup.sh scripts exit with rc=1 and the message: `[lab] ERROR: refusing to change state: systemd-detect-virt --vm reports 'none'.`

#### Builds
- Lab 13: `make -C src LIBBPF_CFLAGS=-I$KH/tools/bpf/resolve_btfids/libbpf/include` → `xdp_fw.bpf.o: ELF 64-bit LSB relocatable, eBPF`. The BTF contains VAR blocklist_v4/blocklist_v6/xdp_stats in DATASEC .maps, and the program is in section `xdp`. `make clean` was run afterwards.
- Lab 14 (host): `make raw` + `./seccomp_raw` → 3/3 PASS (output copied into README §8). `./verify.sh` → all PASS (the libseccomp check is skipped on the host). `make clean` was run afterwards.
- Lab 14 (temporary container wsH-L2b-tmp, debian:trixie, libseccomp-dev 2.6.0-2): both variants built, libseccomp 3/3 PASS, `--pfc` output recorded. verify.sh: 2 expected FAILs (no /boot/config; Docker's own seccomp profile → Seccomp: 2).
- Lab 12: not rebuilt. The previous author's notes record a full build (sections tracepoint/sched/sched_process_exec, .maps, .BTF, .BTF.ext).
- Lab 13 address helpers were unit-tested: fd13::2, ::1, 2001:db8:0:1::abcd, fe80::1:2:3:4 and 10.13.0.2 gave correct byte lists; bad input was rejected.

#### Lab 15 end-to-end (temporary container, OpenSSH 10.0p2 Debian-7+deb13u4, ssh-audit 3.3.0-2)
`run.sh --i-am-in-a-lab-vm all` → `sshd -t: OK`. Alice's certificate → OK (uid=1000(lks-alice)). Uncertified key / root → `Permission denied (publickey).` Bob → `This service allows sftp connections only.` SFTP: pwd=/, put upload/h ok, `cd /etc` → No such file. The certificate has only the `permit-pty` extension. `sshd -T` shows the mlkem768x25519-sha256 KEX first and `requiredrsasize 3072`. ssh-audit: no fail/warn. verify.sh 18/18 PASS. `cleanup.sh --delete-keys` restored the defaults (empty sshd_config.d, users and groups gone, permitrootlogin without-password).
Bugs found and fixed while testing:
1. `sshd -T | grep -q` under pipefail → SIGPIPE false negative that dropped RequiredRSASize. Fixed by capturing the output first.
2. PerSourcePenalties (OpenSSH 9.8+) blocked ssh-audit after the refused-login tests ("Not allowed at this time"). The audit step now reloads sshd first, and wait_sshd checks `ss -ltn` instead of connecting.
3. The drop-in backup could restore the lab's own file on cleanup. run.sh now refuses to overwrite foreign files, and cleanup removes the drop-in only if it carries the lab header.
4. A race just after SIGHUP (connection refused). Fixed by adding wait_sshd.
(A systemctl shim performing `pkill -HUP sshd` replaced systemd in the container.)

#### Lab 16 offline analysis
- Host, systemd 249: `systemd-analyze security --offline=true` → `unrecognized option '--offline=true'`. `run.sh offline` dies cleanly ("need systemd >= 250").
- Container, systemd 257.13-1~deb13u1, as user nobody: baseline 9.4 UNSAFE, hardened 0.9 SAFE. `--threshold=30` gives exit 1 for baseline and 0 for hardened. Remaining items: RootDirectory/RootImage, RestrictAddressFamilies ~AF_UNIX and ~AF_INET*, PrivateNetwork, DeviceAllow, IPAddressDeny.
- Finding: offline analysis of a bare unit path merges drop-ins from the host's /etc/systemd/system/<name>.d/, so run.sh stages the files under `--root=$(mktemp -d)`.

#### Containers
- wsH-L2 (named in the task) did not exist when this author started. Nothing was done to it.
- The temporary container wsH-L2b-tmp (debian:trixie) was created for the checks above and removed with `docker rm -f`. No images were touched and nothing was pruned. Other containers present (svs-*) belong to someone else and were not touched.

#### Not tested (and why)
- Loading or attaching BPF (labs 12/13): this would modify the host kernel; not a VM.
- Lab 14 `audit`/`systemd` steps, and all online lab 16 steps: they need root and systemd as PID 1 in a VM.
- Lab 15 on Ubuntu 24.04, Fedora and Rocky; FIDO2 enrollment (no token).

#### Open [VERIFY] items
- L12: the bpftrace version that first accepts `args.field`; the commit_creds kprobe one-liner on 6.18; the oldest libbpf that builds the loader.
- L13: the `"formatted"` key in `bpftool -j map dump` for per-CPU maps with BTF (stats parsing); record a real demo run.
- L14: libseccomp-devel in CRB on Rocky 9/10; the scmp_sys_resolver package on Fedora; the coreutils uname EPERM message; the type=1326 field order on 6.12.
- L15: the OpenSSH version on Fedora and on Rocky 10; ssh-audit packaging in EPEL and openSUSE; sntrup761 in RHEL 9 builds; FIPS-mode behaviour.
- L16: the online exposure values; python3 http.server under ~@resources; the namespace list and Seccomp_filters count printed by probe; the systemd version on Rocky 10.

### Sub-author L3a

#### Validation record — L3a (labs 17, 18, 19, 20)

Date: 2026-12-14. Host: Ubuntu 22.04, kernel 6.8.0-149, nftables 1.0.2, not a VM. Temporary Docker containers
(`lks-l3a-*`, from local images debian:trixie, rockylinux:9, ubuntu:24.04, fedora:latest, almalinux:9, alpine:3.21)
were created and all removed; no images pulled or removed, no prune.

#### Static checks (host)
- `shellcheck -x -P SCRIPTDIR` (0.11) on all 13 scripts (run/verify/cleanup x4 + lab-17 src/probe.sh): clean.
- `--dry-run`: `lab-17 run.sh all`, `lab-18 run.sh all`, `lab-19 run.sh all` and `immutable --yes-until-reboot`,
  `lab-20 run.sh` and `--remediate`, all four `cleanup.sh`: rc=0, only `[dry-run]` lines.
- Real runs refuse on the host: `lab-17 run.sh prepare`, `lab-18 run.sh apply`, `lab-19 run.sh install`, `lab-20 run.sh`
  -> `refusing to change state: systemd-detect-virt --vm reports 'none'`.
- Each README: exactly 13 `## N.` sections; 267 / 260 / 246 / 238 lines.

#### Lab 18 nftables
- `nft -c -f ruleset.nft` as a normal user on the host: **rc=1, no message** (netlink cache needs CAP_NET_ADMIN).
  rockylinux:9 container without NET_ADMIN (nft 1.0.9): `netlink: Error: cache initialization failed: Operation not permitted`.
- `unshare -rn nft -c -f ruleset.nft` on the host: rc=0. debian:trixie container (nft 1.1.3, NET_ADMIN): rc=0. `run.sh check`
  uses the unshare fallback automatically for non-root.
- Functional test in an unprivileged user+net namespace on the host (veth to a nested netns, same addresses as run.sh test):
  tcp/8080 v4+v6 open, tcp/9090 filtered, ping and ping6 (ND through `ct state invalid drop`) OK, SSH meter: ok1..ok6 then X7..X10,
  10.200.18.2 inserted in @ssh_block_v4 with 10m timeout. First attempt showed v6 8080 "filtered": OpenBSD nc listens IPv4-only;
  run.sh starts `nc -4` and `nc -6` listeners (ncat: one dual-stack listener).
- `verify.sh` against the ruleset loaded in that namespace: 12/12 PASS (two patterns fixed: nft prints the vmap sorted; 7 sets not 8).

#### Lab 19 auditd
- `ausyscall` in Debian 13 (audit 4.0.2), Ubuntu 24.04 (3.1.2), Rocky 9 (3.1.5): every syscall in b64 rules resolves for x86_64 and
  aarch64, every syscall in b32 rules for i386 and arm (stime/umount excluded on purpose; clock_*64 added to b32).
- augenrules source read (4.0.2): last bare -D emitted first, last -e last. Debian 13 / Rocky 9 `rules.d/audit.rules` contents read.
  Rocky `auditd.service` has `RefuseManualStop=yes`. Sample rules: Debian `/usr/share/doc/auditd/examples/audit-rules/`, Rocky `/usr/share/audit/sample-rules/`.
- NOT run: loading rules (audit is not namespaced; auditctl in a container would change the host's rules). Section 8 output is the
  documented format, marked [VERIFY].

#### Lab 20 OpenSCAP
- Rocky 9 container: scap-security-guide 0.1.83 (Rocky rebuild), openscap-scanner 1.3.16, `ssg-rl9-ds.xml` + `ssg-rhel9-ds.xml`,
  profiles (anssi_bp28_*, cis, cis_server_l1, cis_workstation_l1/l2, stig, stig_gui). Full `run.sh --i-am-in-a-lab-vm --profile
  anssi_bp28_minimal` + `verify.sh`: 8/8 PASS; pass 13, fail 2, NA 24, notchecked 1, score 89.58; bash fix 2 blocks, `bash -n` OK.
- Rocky 10: RPM file list from dl.rockylinux.org (scap-security-guide-0.1.83-1.el10_3.rocky.0.1): `ssg-rl10-ds.xml`, `ssg-rhel10-ds.xml`; openscap-scanner 1.4.6.
- Debian 13: ssg-debian/ssg-debderived 0.1.76 (packages.debian.org confirms 0.1.76-1): **no debian13 data stream**; debian12 DS on
  trixie -> 35/35 notapplicable. Upstream v0.1.83 zip (GitHub API: asset list, .sha512 format `hash  filename`) contains
  `ssg-debian13-ds.xml` and `ssg-ubuntu2404-ds.xml` (extracted via HTTP range requests). `run.sh --content` + `verify.sh` 8/8 PASS
  (cis_level1_server: 154/6/266, score 94.53). Harmless `openscap-cpe-dict.xml` error during `generate fix` documented.
- Ubuntu 24.04: openscap-scanner 1.3.9, ssg-debderived 0.1.71 (stops at ubuntu2204); upstream ubuntu2404 DS evaluated: 132/6/270.
- Fedora 45 container: scap-security-guide 0.1.82, ssg-fedora-ds.xml profiles; AlmaLinux 9: ssg-almalinux9-ds.xml.
- openscap-utils ships autotailor, oscap-podman (Debian 13, Rocky 9). USG commands from documentation.ubuntu.com.
- NOT run: `--remediate`, the zip download path in run.sh.

#### Lab 17 Podman
- Versions: Debian 13 podman 5.4.2 / passt / uidmap; Ubuntu 24.04 podman 4.9.3 (vendored containers/common default slirp4netns);
  Rocky 9 podman 5.8.5; Rocky 10 podman 6.1.4 (AppStream listing); Fedora 45 podman 6.2.1.
- Podman 6.0.0 release notes (GitHub API; repo now github.com/podman-container-tools/podman): slirp4netns, CNI, iptables, cgroup v1, BoltDB removed.
- `Host.RootlessNetworkCmd` present in 5.4.2 info.go, absent in 5.0.0 -> run.sh reads `podman inspect .HostConfig.NetworkMode`.
- containers/common apparmor_linux.go: rootless skips the default AppArmor profile. Ubuntu 24.04 apparmor package ships
  podman/crun/runc/buildah/rootlesskit/slirp4netns profiles; Ubuntu docker.io has no rootless setup tool.
- containers seccomp.json (Debian 13): kexec_load denied; bpf/open_by_handle_at cap-gated; add_key unlisted; keyctl/ptrace allowed.
- `useradd` in debian:trixie allocates subuid/subgid 100000:65536. probe.sh run in rootful Docker (alpine:3.21) with cap-drop=all,
  no-new-privileges, read-only: output in README section 8 (identity map 0 0 4294967295, CapEff/CapBnd 0, NoNewPrivs 1, Seccomp 2).
- Rootless Podman inside a Docker container (seccomp/apparmor unconfined) failed: `newuidmap: write to uid_map failed: Operation not
  permitted`; rootless outputs in README section 8 are expected values, marked [VERIFY].
- `systemd-run --machine=user@ --user --pipe --wait` taken from Podman troubleshooting.md.

#### Open [VERIFY] items
- lab-17: record section 8 on fedora + debian13; openSUSE package names; userdel subid removal per distro; whether
  `systemd-run --machine=user@` needs systemd-container (package added to be safe).
- lab-18: openSUSE netcat name (Rocky 10 nft 1.1.5, Fedora 45 nft 1.1.6 filled in).
- lab-19: record section 8 in VMs; Arch audit=1 default;
  io_uring audit coverage; auditctl -l rendering of auid!=unset on audit 4.0.
- lab-20: openSUSE package names; VM run on rocky9 and debian13.

### Sub-author L3b

#### Validation — L3b (labs 21–24), 2026-12-14

Host: Ubuntu 22.04.5 LTS, kernel 6.8.0-149-generic, bare metal (systemd-detect-virt: none), SB on, uid 1000. No VM was available to this sub-author; Docker not used.

#### Commands run (trimmed)
- shellcheck 0.11 `-x -P <labdir>` on every script of labs 21/22/23/24: clean.
- Lab 21: `run.sh --dry-run {measure,lab-fs,policy,evm-hmac,fix-mode,fix-label,enforce,reset}` rc 0 (fix-mode refuses because host SB=on, by design); real `run.sh measure` and `cleanup.sh` refused (VM guard); `run.sh status` and `verify.sh` read-only (fail as expected: no root, IMA not in 6.8 LSM list).
- Lab 22: `audit.sh` text/JSON real run (rc 1; 41 PASS/4 WARN/1 FAIL/2 INFO/1 SKIP); `run.sh --engine audit.sh --quiet` rc 1; `run.sh --quiet` (lks-audit) rc 2, 158 checks, score 75.8; `verify.sh` 8/8 PASS.
- Lab 23: `check-cve.sh` rc 0 (FIXED, HWE 6.8 ≥ mainline 6.8); `--cve CVE-2022-0847` rc 0; 7 `--kernel` what-ifs (6.1.75 VULNERABLE, 6.1.76/6.6.15 FIXED, 4.19.306 VULNERABLE, 5.4.0-100-generic / RHEL el7/el9 UNKNOWN-VENDOR); bad id rc 2.
- Lab 24: `run.sh --engine lab22 all` rc 0; lks-audit `plan` (6 actions/9 manual/5 already ok); plan twice → identical md5; `report`; `--dry-run --apply apply` rc 0; real `--apply apply` refused; `verify.sh` 7/7 PASS; `cleanup.sh --dry-run` rc 0, real refused; `py_compile` OK; `ansible-playbook --syntax-check` OK; YAML parse OK.

#### Fixes to pre-existing audit.sh
- exec bit; weakening-param list: `efi=disable_early_pci_dma` (a hardening option) → `efi=no_disable_early_pci_dma`; `slab_nomerge=0` → `slab_merge`; `page_poison=0` dropped (kernel-parameters.txt v6.12).

#### Facts verified (sources)
- IMA v6.12 source (github torvalds/linux v6.12 + local tree): SB override of ima_appraise= (ima_appraise.c), signed-path requirement (ima_fs.c ima_write_policy), one-shot policy file removal (ima_release_policy), sb_arch_rules (ima_efi.c), REQUIRE_POLICY_SIGS rule (ima_policy.c), IMA_UPDATE_XATTR (ima_main.c), evm_write_key -EPERM, EVMKEY "evm-key"; magic numbers (uapi magic.h).
- CVE-2024-1086: cveawg.mitre.org (CNA Google, 2024-01-31, CVSS 7.8 vector, CWE-416, 3.15–<6.8); cdn.kernel.org ChangeLogs (fixed 4.19.307/5.4.269/5.10.210/5.15.149/6.1.76/6.6.15/6.7.3; predecessors lack it); vulns.git cve/rejected/2024/CVE-2024-26609 (sha1 f342de4e…, same stable list); Debian tracker; ubuntu.com (versions, 19 USNs, LSN-0102/0103); access.redhat.com (mitigations, RHSA-2024:1607 RHEL8 kernel-4.18.0-513.24.1.el8_9, RHSA-2024:2394 RHEL9 kernel-5.14.0-427.13.1.el9_4); CISA KEV JSON (2024-05-30, due 2024-06-20, ransomware Known; Dirty Pipe 2022-04-25). Dirty Pipe: Debian tracker (5.10.92-2 DSA-5092-1, fix 9d2231c5d74e 5.17-rc6), ChangeLogs 5.10.102/5.15.25/5.16.11.
- Packages: packages.debian.org trixie (ima-evm-utils 1.5-2 /usr/bin/evmctl, tpm2-tools 5.7-1, keyutils, attr, ansible-core 2.19.11, openscap-scanner 1.4.2, ssg-debderived), packages.fedoraproject.org, pkgs.alpinelinux.org (community), AUR, packages.ubuntu.com noble.
- All README reference URLs returned HTTP 200 (curl).

#### Not tested
- Any VM run (labs 21 and 24 apply/re-audit/rollback; lab 21 measurement/appraisal/EVM). Lab 21 §8 values beyond lead's measured status facts are illustrative and labeled so.
- Ansible play against a host, GitHub Actions workflow, oscap.

#### Open items
- [VERIFY] Debian 13 6.12 values of IMA_APPRAISE_BOOTPARAM, IMA_ARCH_POLICY, IMA_WRITE_POLICY, IMA_READ_POLICY, IMA_APPRAISE_REQUIRE_POLICY_SIGS
- [VERIFY] evmctl 1.5 `ima_measurement --validate` flags; "missing-HMAC" cause string
- [VERIFY] openSUSE tpm2.0-tools; Gentoo/NixOS IMA package atoms; openSUSE/Arch/Alpine names in lab 24
- [VERIFY] Rocky/Alma kernel NVRs identical to RHEL; Dirty Pipe introduction commit f6dd975583bd (from write-up)
- [VERIFY] GitHub-hosted runner KVM udev rule still needed

### Sub-author R3

#### Validation — R3 (workstream H: 23 README, 23.I, 23.J, configs H/I/J, READMEs B/D/F/G, 26.07)

#### Files written
- docs/23-reference-architectures/README.md (221 lines)
- docs/23-reference-architectures/23.I-secure-build-server.md (427)
- docs/23-reference-architectures/23.J-confidential-computing.md (404)
- docs/26-comparisons/26.07-seccomp-lsm-capabilities.md (333)
- configs/reference/H/{README.md, kernel-hardening.cfg, kernel-cmdline.txt, 99-lks-ref-h.conf, lks-ref-h.rules, nftables.nft}
- configs/reference/I/{README.md, kernel-cmdline.txt, 99-lks-ref-i.conf, lks-ref-i.rules, nftables.nft}
- configs/reference/J/{README.md, kernel-cmdline.txt, 99-lks-ref-j.conf, lks-ref-j.rules, nftables.nft}
- configs/reference/{B,D,F,G}/README.md

#### Checks run (all read-only, nothing applied)
- nftables: `unshare -rn nft -c -f` (nft v1.0.2) on H, I, J -> ok (I first failed on `meta skuid "lks-proxy"`: user must exist; switched to numeric `define PROXY_UID`). Re-ran on B, D, F, G -> ok.
- sysctl: every key of 99-lks-ref-{h,i,j}.conf exists under /proc/sys (6.8.0-149 host). B, D, F: all present; G: only net.bridge.* absent (needs br_netfilter, documented).
- Kconfig: every CONFIG_* in H/kernel-hardening.cfg exists in both 6.12 and 7.4-rc6 trees (INIT_STACK_ALL_ZERO is an indented choice entry in security/Kconfig.hardening).
- Kernel parameters: console=null (kernel/printk/printk.c), lockdown=, loglevel=, mem_encrypt= (host SME) in kernel-parameters.txt 7.4-rc6. rd.luks.* documented as systemd-cryptsetup-generator options.
- G YAML (ruby YAML.load_file), G/F TOML (python tomllib), F/daemon.json (json) -> ok.
- Mermaid: all 5 new diagrams rendered with mmdc (@mermaid-js/mermaid-cli from npx cache) -> ok.
- Relative links in all new Markdown files resolve to existing paths.
- No shell scripts written (shellcheck not applicable).

#### Facts verified (sources)
- SEV-SNP guest + TDX guest 5.19: https://kernelnewbies.org/Linux_5.19
- TDX guest attestation driver 6.2: https://kernelnewbies.org/Linux_6.2
- SEV-SNP hypervisor (KVM host) 6.11: https://kernelnewbies.org/Linux_6.11
- Arm CCA protected-VM guest 6.13: https://kernelnewbies.org/Linux_6.13
- KVM TDX host + "Enlightened vTPM support for SVSM on SEV-SNP" 6.16: https://kernelnewbies.org/Linux_6.16
- Tree checks: 6.12 lacks arm-cca-guest, tdx-host, kvm/vmx/tdx.c, TCG_SVSM; has SVSM guest code in arch/x86/coco/sev/. 7.4-rc6 has ARM_CCA_GUEST, KVM_INTEL_TDX, TCG_SVSM (tpm_svsm), kvm_amd.sev_snp and kvm_intel.tdx module params; uapi SNP_GET_REPORT, TDX_CMD_GET_REPORT0.
- Arm CCA KVM host not merged (series v12–v15/v16, 2025–2026): https://lkml.iu.edu/2607.1/16227.html (web search)
- BadRAM CVE-2024-21944 / AMD-SB-3015: https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3015.html
- SLSA v1.2 current, Build L0–L3 text, hermeticity not required: https://slsa.dev/spec/v1.2/build-track-basics ; announcement 2025-11: https://slsa.dev/blog/2025/11/announce-slsa-v1.2
- Kernel reproducible builds knobs: Documentation/kbuild/reproducible-builds.rst (7.4-rc6); MODULE_SIG_KEY PKCS#11 URI: certs/Kconfig.
- 26.07: seccomp actions (uapi seccomp.h 6.12), no_new_privs check and MAX_INSNS_PER_PATH (kernel/seccomp.c 7.4-rc6), entry function __secure_computing (6.12) vs __seccomp_permit_syscall (7.4-rc6), static-call LSM dispatch in 6.12, LSM_HOOK counts 268/280, CAP_LAST_CAP, cap_capable/cap_bprm_creds_from_file/DEFINE_LSM(capability). Host /proc/sys/kernel/seccomp/actions_avail read.

#### Not tested
- No file was installed or loaded (sysctl, auditctl, augenrules not run; auditctl/ausyscall not installed on the host). Audit syscall names chosen from the generic + x86_64 tables by knowledge.
- H fragment not merged/built (no arm64 build performed in this pass).
- UKI build, configfs-tsm, snpguest: require a CVM.

#### Open [VERIFY] / [UNVERIFIED] items
- 23.I: Debian/Ubuntu fapolicyd maturity; cosign in EPEL 10; syft Fedora package name; RHEL 10 fapolicyd rules.d layout.
- 23.J: configfs-tsm merge release (6.7); arm-cca-guest driver release (6.13 or 6.14); Heckler/WeSee references; COCONUT-SVSM vTPM persistence; TDX in-TEE vTPM per provider; QEMU release with upstream TDX.
- 26.07: io_uring LSM hooks release (5.16); container engine default capability counts; openSUSE package for scmp_sys_resolver.
- B/README: none new.

### Sub-author C2

#### Validation — workstream H, sub-author C2 (docs/26-comparisons/26.08–26.14)

#### Files
26.08-namespaces-cgroups-vms.md, 26.09-ima-evm-dm-verity-fs-verity.md, 26.10-secure-boot-vs-measured-boot.md,
26.11-docker-podman-lxc-firecracker.md, 26.12-lynis-openscap-auditd-osquery.md, 26.13-kernel-live-patching.md,
26.14-distribution-hardening-approaches.md (each 300–335 lines). No scripts written (nothing to shellcheck).

#### Web verification (2026-12-10)
- namespaces(7) /proc/PID/ns versions (cgroup 4.6, ipc/net/uts 3.0, mnt/pid/user 3.8, time 5.6, pid_for_children 4.12): https://man7.org/linux/man-pages/man7/namespaces.7.html
- Livepatch consistency model, sysfs, limitations: https://docs.kernel.org/livepatch/livepatch.html
- Consistency model merged 4.12 (SUSE blog) — CORRECTS brief's "5.1"; atomic replace 5.1: https://www.suse.com/blog/upstream-live-patching-yet/ , https://lore.kernel.org/all/nycvar.YFH.7.76.1903051601280.19912@cbobk.fhfr.pm/T/
- IMA/EVM moved to LSM infrastructure in 6.9; "integrity: Remove LSM": https://kernelnewbies.org/Linux_6.9
- IPE docs in 6.12 tree: https://docs.kernel.org/6.12/admin-guide/LSM/ipe.html
- PCR registry 0–15: https://uapi-group.org/specifications/specs/linux_tpm_pcr_registry/
- systemd-pcrlock 255, experimental, PolicyAuthorizeNV: https://www.freedesktop.org/software/systemd/man/255/systemd-pcrlock.html
- Microsoft UEFI CA 2011 expiry 2026-06-27, 2023 CA, RHEL dual-signed shim: https://access.redhat.com/articles/7128933 , https://lwn.net/Articles/1079808/ , https://wiki.almalinux.org/documentation/secure-boot-2023-certificates
- Incus fork (LXD 5.16, announced 2023-08-07, 0.1 Oct 2023): https://linuxcontainers.org/incus/announcement/
- Firecracker jailer steps: https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md
- Docker default seccomp (~44 of 300+ blocked): https://docs.docker.com/engine/security/seccomp/
- Ubuntu 24.04 userns restriction: https://ubuntu.com/blog/ubuntu-23-10-restricted-unprivileged-user-namespaces
- Tumbleweed SELinux default (snapshot 20250211): https://news.opensuse.org/2025/02/13/tw-plans-to-adopt-selinux-as-default/
- SLES 16.0 SELinux default enforcing, permissive for SAP: https://www.suse.com/c/what-is-new-in-suse-linux-enterprise-server-16-0
- Lynis GPL-3.0/CISOfy/2007: https://github.com/CISOfy/lynis ; osquery LF 2019-06-18: linuxfoundation.org press release
- Ubuntu Pro free 5 machines / Livepatch: https://ubuntu.com/pro
- klp-build in 6.19 objtool pull: https://lkml.iu.edu/hypermail/linux/kernel/2512.0/00371.html
- arm64 HAVE_LIVEPATCH applied to arm64 for-next July 2025: linux-arm-kernel archive

#### Commands run on lab host (read-only)
- `ls /proc/self/ns` → cgroup ipc mnt net pid pid_for_children time time_for_children user uts
- `cat /sys/fs/cgroup/cgroup.controllers` → cpuset cpu io memory hugetlb pids rdma misc
- `cat /sys/kernel/security/lsm` → lockdown,capability,landlock,yama,apparmor
- `cat /sys/kernel/security/lockdown` → none [integrity] confidentiality
- `mokutil --sb-state` → SecureBoot enabled
- `ls /sys/kernel/livepatch` → No such file or directory
- `docker info --format '{{json .SecurityOptions}} {{.ServerVersion}}'` → ["name=apparmor","name=seccomp,profile=builtin","name=cgroupns"] 25.0.3
- `lynis --version` → 3.0.7

#### Not tested
IMA/EVM, dm-verity/fs-verity, IPE, TPM sealing, live patch loading, Firecracker/Incus/Podman: require root, a lab VM, or packages not installed; host must not be modified. Livepatch sample C code not compiled (needs kernel build tree with CONFIG_LIVEPATCH and module signing; documented as [LAB ONLY]).

#### Open [VERIFY]/[UNVERIFIED] items (≈100 markers, mostly package names)
- 26.08: systemd 256 cgroup v1 removal; Kubernetes cgroup v1 maintenance version; Debian unprivileged_userns_clone in trixie; linux-hardened userns default; gVisor/Firecracker/Kata package names.
- 26.09: portable EVM merge version; dm-verity FEC version; IMA fs-verity digest support (5.19); overlayfs verity= version; Btrfs fs-verity 5.15; Fedora IMA-signed RPMs; package names.
- 26.10: systemd-cryptenroll 248 / systemd-measure 252; per-distro SB lockdown patches; SUSE lockdown/measured-boot tooling; TPM2 event log kernel version; keyring intro versions; TrenchBoot status; 2024 SBAT dual-boot incident; package names.
- 26.11: Podman default caps; LXC default seccomp list; LXD license; Docker rootless GA 20.10; Podman 5.0 pasta default; Firecracker seccomp doc re-read; crun vs CVE-2024-21626; Incus/Firecracker packaging.
- 26.12: OpenSCAP NIST validation; CaC cadence; osquery eBPF minimum kernel; audispd merge in audit 3.0; journald audit multicast; package names.
- 26.13: arm64 livepatch mainline release; shadow vars 4.13 / callbacks 4.15 / state API 5.5; RHEL kpatch lifecycle; AlmaLinux live patching; Amazon Linux KLP; SUSE package naming; klp_register_patch removal in 5.1.
- 26.14: SLES 16 AppArmor availability; RHEL 10 FIPS procedure; NixOS hardened profile status; Alpine/Gentoo grsecurity dates; fresh-install defaults table cells; AL2023 SELinux mode.
- [UNVERIFIED]: no head-to-head benchmarks (integrity mechanisms, audit tools, linux-hardened, toolchain hardening); KernelCare overhead.

### Sub-author D4

#### Validation — D4 (25.3 SUSE, 25.7 Android/ChromeOS, 25.10 package map), 2026-12-14

No scripts written; no state changed on the host; no Docker used. All checks read-only via curl/WebFetch.
Working data: /tmp/claude-1000/s/631446889657/scratchpad/d4/ (indexes, *.names lists, kernel configs).

#### Verified (sources)
- SUSE kernel configs: raw.githubusercontent.com/SUSE/kernel-source/{stable,SL-16.0,SL-16.1,SLE15-SP7}/config/x86_64/default
  - SL-16.x 6.12.0: CONFIG_LSM="landlock,lockdown,yama,integrity,selinux,bpf", DEFAULT_SECURITY_SELINUX
  - SLE15-SP7 6.4.0: CONFIG_LSM="integrity,apparmor,selinux,bpf", DEFAULT_SECURITY_APPARMOR
  - stable 7.3.8: CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,integrity,apparmor,selinux,smack,tomoyo,bpf"
  - all: LOCK_DOWN_IN_EFI_SECURE_BOOT=y, LOCKDOWN_LSM_EARLY=y, MODULE_SIG=y, MODULE_SIG_FORCE/ALL unset, INIT_ON_ALLOC off; DMESG_RESTRICT off only on TW
- Flavors via GitHub API config/{x86_64,arm64}; TW/Leap16 kernel packages via download.opensuse.org ?jsontable
- SLES 16.0/16.1 release notes (documentation.suse.com); Leap/SLES dates via endoflife.date API; TW SELinux (lists.opensuse.org factory 2025-02-12)
- Android ACK table: source.android.com/docs/core/architecture/kernel/android-common; gki_defconfig android16-6.12 / android17-6.18 (android.googlesource.com ?format=TEXT)
- ChromeOS Flex: support.google.com/chromeosflex/answer/11542901; crdyboot repo
- Package map: Debian trixie + Ubuntu noble Packages.xz; Fedora mdapi f45/epel10/rawhide; CentOS Stream 10 primary.xml.zst; openSUSE TW + Leap 16.0 listings; Arch JSON API; Alpine edge APKINDEX; Void x86_64-repodata; packages.gentoo.org JSON/search; NixOS packages.json.br

#### Commands run (trimmed)
- curl ... | python3 name-extraction; grep -xF per name across 9 indexes (results in d4/*.names)
- Matrix fragment check: 8 rows x 14 columns, no cell > 12 words

#### Not tested
- No live SUSE, Android or ChromeOS system available: runtime values (/sys/kernel/security/lsm, lockdown, installer cmdline) not observed.

#### Open [VERIFY]/[UNVERIFIED]
25.3: shim cert names; SolidDriver MOK flow; 10-unsupported-modules.conf on 16; AppArmor userland in SLES 16; TW installer SELinux params; Live Patching/klp on 16; ssg-sle16 datastream + CIS/STIG for 16; auditd default; SUSEConnect name on 16; SL Micro release/kernel/firewall/SSG; Yama/Landlock on stock SP7; OVAL file names; pattern name `selinux`.
25.7: effective GKI CONFIG_LSM and lockdown; MODULE_SIG_PROTECT; 16K kernel naming; perf restriction; netd dump; MTE/Advanced Protection; android-base.config names; ChromeOS kernel branches, LSM list, Chromium OS LSM features, host SELinux mode, firewall daemons, config path, AUE policy, CIS scope, Android merge; pKVM upstream extent; minijail flags; Admin console policy label. SELinux-since-5.0 etc. from source.android.com not re-fetched.
25.10: Void apparmor contents; service names (Void runit, ClamAV units, AIDE timer, Alpine nftables file); Alpine/Void versioned clang names. tomoyo-tools removal date and SSG gaps taken from lead brief (consistent with index absence).
