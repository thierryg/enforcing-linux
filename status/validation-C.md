# Validation log — workstream C (chapters 08, 09, 13)

Host: Ubuntu 22.04.5, kernel 6.8.0-149-generic x86_64, GCC 11.4, Clang 14, glibc 2.35, systemd 249, Docker 25.0.3 (runc), libseccomp runtime 2.5.3, shellcheck. Everything was run as **uid 1000, without sudo**. No sysctl or kernel state was changed. Runs were made 2026-12-10, with a final re-run 2026-12-14.

Legend: PASS = actually run, result as expected. STATIC = syntax/structure checks only. NOT RUN = with the reason.

## Summary

| Item | Build | Run | Result |
|---|---|---|---|
| `examples/seccomp/01-strict-mode` | gcc + clang, `-Werror` | yes | PASS |
| `examples/seccomp/02-allowlist-arch` (7 scenarios incl. i386/x32 bypass) | gcc + clang | yes | PASS |
| `examples/seccomp/03-arg-filter` | gcc + clang | yes | PASS |
| `examples/seccomp/04-tsync-threads` | gcc + clang | yes | PASS |
| `examples/seccomp/05-user-notif-supervisor` | gcc + clang | yes | PASS |
| `examples/seccomp/06-sandbox-launcher` | gcc + clang | yes (4 checks) | PASS |
| `examples/seccomp/07-libseccomp-variants` | gcc, against libseccomp-dev 2.5.3 **headers extracted from the .deb without installing** (`apt-get download` + `dpkg-deb -x`), linked to the system `libseccomp.so.2` | yes | PASS |
| `examples/seccomp/profiles/oci/*.json` (6) | generated + validated (names vs 6.8 `unistd_64.h`, libseccomp compile for x86_64 + aarch64) | custom-daemon and container-baseline runtime-tested | PASS (2 runtime) / STATIC (4) |
| `examples/seccomp/profiles/systemd/*` (6) | `systemd-analyze verify` (copies with `ExecStart=/bin/true`) | custom-daemon + container group set via `systemd-run --user` | PASS (2 runtime) / STATIC (4) |
| `examples/c/caps-01..04` | gcc `-Werror` | yes (own unprivileged user namespace) | PASS |
| `scripts/kernel/mitigations-report.sh` | shellcheck clean | `--text`, `--json` (valid JSON), `--quiet`, `--config` | PASS |

## Chapter 13: seccomp

### Build flags

`-std=gnu11 -Wall -Wextra -Werror -Wshadow -Wconversion -Wno-sign-conversion -O2 -D_FORTIFY_SOURCE=2 (GCC 11; =3 with clang 14) -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack`. Checked with `readelf`: `DYN (PIE)`, `BIND_NOW`, `FLAGS_1 NOW PIE`, `GNU_RELRO`, non-executable `GNU_STACK`, and `__stack_chk_fail`/`__*_chk` imports present.

### `make test` (GCC), final run 2026-12-14

```text
kernel 6.8.0-149-generic, x86_64; uid 1000
  01 strict mode               PASS
  02 allowlist + arch          PASS
  03 argument filter           PASS
  04 tsync                     PASS
  05 user notification         PASS
  06 sandbox: filter active    PASS
  06 sandbox: unshare -U       PASS (blocked)
  06 sandbox: ptrace           PASS (blocked)
  06 sandbox: setarch -R       PASS (blocked)
passed: 9  failed: 0
```

`make clean && make CC=clang && ./run-tests.sh` → `passed: 9  failed: 0`. Neither compiler produced warnings.

### Key observations (full outputs in each example README)

- 01: child using raw `exit` exits 0; `getpid` → SIGKILL; `exit()` → `exit_group` → SIGKILL. Audit record seen in `journalctl -k`: `type=1326 … comm="strict" sig=9 arch=c000003e syscall=39 … code=0x0`.
- 02: `[broken]` denylist without arch check is **bypassed** via `int $0x80` (i386 getpid returned the PID); `[fixed]`, `[i386]` and `[x32]` killed with SIGSYS (31). x32 is disabled in this kernel (`# CONFIG_X86_X32_ABI is not set`), yet the filter still saw `nr|0x40000000`. TRAP siginfo: `si_code=1 si_syscall=257 si_arch=0xc000003e si_errno=42`.
- 03: AF_NETLINK and AF_UNIX-with-high-bits → `EAFNOSUPPORT`; clone/unshare `CLONE_NEWUSER` → `EPERM` (both succeed unfiltered on this host); `clone3` → `ENOSYS` while fork still works; pty TIOCSTI: kernel's own answer `EIO` (`dev.tty.legacy_tiocsti=0`), filtered `EPERM`; `mprotect(PROT_EXEC)` → `EACCES`.
- 04: TSYNC failure returned the worker TID (atomic: caller unfiltered too); `TSYNC|TSYNC_ESRCH` → `-1 ESRCH`.
- 05: `SECCOMP_GET_NOTIF_SIZES` = 80/24/64; ADDFD+SEND injected a memfd as fd 3; CONTINUE; emulated mkdir; EPERM outside BASE; POLLHUP at exit; `WAIT_KILLABLE_RECV` accepted. **Bug found and fixed**: `SECCOMP_IOCTL_NOTIF_SET_FLAGS` takes its flags by value. Passing a pointer gave `EINVAL`. Confirmed in `kernel/seccomp.c` v6.12 (`seccomp_notify_set_flags(…, unsigned long flags)`).
- 06: `NoNewPrivs 1`, `Seccomp 2`, 127-instruction filter; `unshare -U`, `strace`, `setarch -R` denied; `-n` gives only `lo` and `CapBnd 0`; `-k` exit 159 (SIGSYS); sh/ls/Python threads work. **Bug found and fixed during development**: a jump offset in the personality block (`jf 7` instead of 8) made every syscall return `EPERM`, and the process died with SIGSEGV. This motivated the jump-arithmetic warning in docs/13.2.
- 07: `libseccomp runtime 2.5.3, API level 6`; both programs `RESULT: OK`. libseccomp behaviors confirmed with small test programs:
  - an unconditional rule swallows conditional rules for the same syscall;
  - a rule whose action equals the default action → `-EACCES`;
  - two comparisons on one argument → `-EINVAL`;
  - `futex_waitv` and `set_mempolicy_home_node` are unknown to 2.5.3.

### Profiles

```text
$ python3 validate_profiles.py --unistd /usr/src/linux-headers-6.8.0-149-generic/arch/x86/include/generated/uapi/asm/unistd_64.h
container-baseline.json ok  (555 cBPF insns, x86_64+aarch64)
custom-daemon.json      ok  (281)
nginx.json              ok  (412)
postgresql.json         ok  (419)
sshd.json               ok  (418)
unbound.json            ok  (365)
(warnings: futex_waitv / set_mempolicy_home_node unknown to libseccomp 2.5.3)
```

Runtime tests:

- **custom-daemon, native**: `validate_profiles.py --run oci/custom-daemon.json -- ./custom-daemon/echod 18096` → echo reply, `/proc/<pid>/status` `NoNewPrivs 1 Seccomp 2 Seccomp_filters 1`. Negative: `/bin/sh -c 'ls / | head -1'` → `Cannot fork`.
- **container-baseline, native**: shell pipeline works; `unshare -U` → `EPERM`.
- **Docker 25.0.3, container-baseline** (`debian:trixie`, an image already present; nothing pulled): `NoNewPrivs 0 Seccomp 2`; `ls`, `perl`, `apt-get --version` OK; `unshare -U` → `EPERM`.
- **Docker, custom-daemon** (`--cap-drop ALL --user 65534:65534`, binary copied in with `docker cp`, because the daemon cannot see this path for bind mounts):
  - first enforcing attempt failed (`runc create failed: … operation not permitted`);
  - an `SCMP_ACT_LOG` copy showed `runc:[2:INIT]` calling `capget`(125), `prctl`(157), `chdir`(80);
  - the next attempt failed on `setgroups`; after adding the `RUNC_INIT` rule, the echo reply was received both with and without `--security-opt no-new-privileges`;
  - with NNP, the LOG run showed no runc syscalls at all;
  - `docker exec … sh` inside the profile fails (`Cannot fork`), as expected.
- **systemd 249**: `systemd-run --user` with the custom-daemon directive set → echo reply, `Seccomp_filters: 17`. Negative: sh → `Pipe call failed`. Container group set: `unshare -U` → `EPERM`.
- `systemd-analyze verify` of all six systemd files: no errors for our units (only unrelated host-unit noise).
- NOT RUN: nginx, PostgreSQL, Unbound/BIND and sshd profiles against the real daemons. They are not installed on the host, and installing them needs root. They are marked `[UNVERIFIED: runtime]` in the docs.

Docker containers created: `wsC-seccomp-baseline` (`--rm`) and `wsC-seccomp-echod` (removed after each test). `docker ps -a --filter name=wsC-` is empty. No image was pulled or removed.

### Other checks

- `shellcheck examples/seccomp/run-tests.sh scripts/kernel/mitigations-report.sh` → clean.
- `python3 -m py_compile profiles/gen_oci_profiles.py profiles/validate_profiles.py` → OK (validator also run with `/usr/bin/python3` 3.10 and Homebrew Python 3.14; library lookup needed absolute-path fallbacks for the latter).
- Facts checked against `kernel/seccomp.c` v6.12: function names, `MAX_INSNS_PER_PATH` = 32768, 4-instruction penalty, NNP/`CAP_SYS_ADMIN` check in `seccomp_prepare_filter()`, `EPOLLHUP` when `users == 0`, `SET_FLAGS` by value. The 5.16 SSB default change was checked against the LKML seccomp v5.16 pull request.

## Chapter 08: capabilities demos

Run unprivileged: each program creates its own user namespace (`kernel.unprivileged_userns_clone=1`, `kernel.apparmor_restrict_unprivileged_userns=0`). Re-run on 2026-12-14 after `make clean && make` (`-Werror`, no warnings):

```text
caps-01 drop_caps : start Eff/Prm = all 41 (userns root) -> end Prm 0, Bnd = net_bind_service only,
                    securebits=0xc3 (NOROOT, NOROOT_LOCKED, NO_CAP_AMBIENT_RAISE, NO_CAP_AMBIENT_RAISE_LOCKED), chroot("/") after execve: EPERM
caps-02 ambient   : scenarios pass; without ambient: bind(0.0.0.0:80) EACCES, chroot EPERM after exec
caps-03 bounding  : cap_last_cap=40, 41 of 41 in bounding set, PR_CAPBSET_READ(41) EINVAL,
                    unprivileged PR_CAPBSET_DROP(sys_admin) EPERM (needs CAP_SETPCAP)
caps-04 filecaps  : v3 xattr written in userns: permitted net_raw, rootid 1000;
                    executed on host: CapEff 0; in a new userns (0->1000) with SECBIT_NOROOT: CapEff 0x2000
```

Full transcripts: the example READMEs. The chapter text (08.1–08.10) was checked against capabilities(7) on the host and the 6.8 UAPI headers. Not run: SELinux/AppArmor policy snippets in 08.10 (loading policy needs root; marked accordingly in the section).

## Chapter 09: memory security and `mitigations-report.sh`


Host: Ubuntu 22.04.5, kernel 6.8.0-149-generic (built with GCC 12.3.0), Intel i7-1360P, run as uid 1000, 2026-12-10. Nothing was run with sudo, and no sysctl or other kernel state was changed.

### shellcheck
```
$ shellcheck scripts/kernel/mitigations-report.sh && echo SC_OK
SC_OK
```

### Text run (trimmed)
```
$ scripts/kernel/mitigations-report.sh; echo "exit=$?"
Kernel: 6.8.0-149-generic  Arch: x86_64  SMT: on  EUID: 1000
CPU: 13th Gen Intel(R) Core(TM) i7-1360P
  smep present / smap present / umip present / ibt present / user_shstk present / pti absent ...
  reg_file_data_sampling [mitigated] Mitigation: Clear Register File
  spec_store_bypass      [mitigated] Mitigation: Speculative Store Bypass disabled via prctl
  spectre_v1             [mitigated] Mitigation: usercopy/swapgs barriers and __user pointer sanitization
  spectre_v2             [mitigated] Mitigation: Enhanced / Automatic IBRS; IBPB: conditional; PBRSB-eIBRS: SW sequence; BHI: BHI_DIS_S
  vmscape                [mitigated] Mitigation: IBPB before exit to userspace
  (12 others: Not affected)
  mitigation-related parameters: (none: kernel defaults apply)
  net.core.bpf_jit_harden unreadable; vm.mmap_rnd_bits unreadable (root-only)
  weak/absent kconfig: INIT_ON_FREE_DEFAULT_ON=n, SLAB_MERGE_DEFAULT=y, LIST_HARDENED=n, BUG_ON_DATA_CORRUPTION=n,
    X86_KERNEL_IBT=n, CFI_CLANG absent, KSTACK_ERASE absent, SLAB_BUCKETS absent, LEGACY_VSYSCALL_NONE=n,
    PROC_KCORE=y, DEVMEM=y, IO_STRICT_DEVMEM=n
Summary: vulnerable=0 mitigated=5 not_affected=12 kconfig_weak_or_absent=12 high_findings=0
exit=0
```

### JSON, quiet, alternate config, usage error
```
$ scripts/kernel/mitigations-report.sh --json > mit.json; echo "exit=$?"; python3 -m json.tool mit.json >/dev/null && echo JSON_OK
exit=0
JSON_OK
$ scripts/kernel/mitigations-report.sh --quiet      -> findings "(none)" + summary line
$ scripts/kernel/mitigations-report.sh --json --config fake.gz   (gzip fragment with 3 options)
  CONFIG_RANDOMIZE_BASE ok, CONFIG_STRICT_KERNEL_RWX weak ("is not set"), CONFIG_MITIGATION_PAGE_TABLE_ISOLATION ok (renamed-symbol alternative resolved)
$ scripts/kernel/mitigations-report.sh --bogus; echo "exit=$?"
mitigations-report.sh: unknown option: --bogus ... exit=2
```
I did not test exit code 1 (high finding), because this host has no vulnerable entries and no weakening parameters. I did not test exit code 3, because it needs a non-Linux host. ARM64 code paths were not run because no ARM64 host was available.

### Observations used in the chapter text
```
$ for i in 1 2; do grep -m1 stack /proc/self/maps; done     -> 7fffad804000-... / 7ffc283b9000-... (ASLR active)
$ readelf -n /bin/ls | grep feature                           -> x86 feature: IBT, SHSTK
$ readelf -h /bin/ls | grep Type                              -> DYN (Position-Independent Executable file)
$ readelf -d /bin/ls | grep FLAGS                             -> BIND_NOW; FLAGS_1 NOW PIE
$ grep x86_ /proc/self/status                                 -> x86_Thread_features: (empty; glibc 2.35 does not enable SHSTK)
$ head -c 120 /proc/kallsyms                                  -> 0000000000000000 A fixed_percpu_data ... (kptr_restrict=1)
$ dmesg                                                       -> read kernel buffer failed: Operation not permitted
$ ls /sys/kernel/slab | grep -c '^kmalloc-rnd-'               -> 195 (RANDOM_KMALLOC_CACHES active)
$ cat /sys/module/kfence/parameters/sample_interval           -> Permission denied (root-only)
$ grep -i specul /proc/self/status                            -> Speculation_Store_Bypass: thread vulnerable; SpeculationIndirectBranch: conditional enabled
$ grep -m1 -wo -e pcid -e invpcid /proc/cpuinfo               -> invpcid, pcid
$ cat /proc/version                                           -> ... x86_64-linux-gnu-gcc-12 (Ubuntu 12.3.0-1ubuntu1~22.04.3) 12.3.0 ...
$ apt-cache policy checksec spectre-meltdown-checker cpuid    -> 2.4.0-1 / 0.44-3 / 20211210-1 (candidates)
```

### Doc snippet tested
The fragment-diff loop in `docs/09-memory-security/09.11-x86-vs-arm64.md` was run against the x86_64 fragment and printed 13 `differs:` lines. That matches the weak items the report found.

### Link check
I wrote a Python script that checks the relative links and `#anchors` in `docs/09-memory-security/*.md`. It found 0 broken in-chapter links. Links to other chapters (`../03-`, `../08-`, `../13-`, `../16-`, `../28-`) point to READMEs that other workstreams own.

Final re-run 2026-12-14:

```text
$ scripts/kernel/mitigations-report.sh --quiet
-- Findings --
  (none)
Summary: vulnerable=0 mitigated=5 not_affected=12 kconfig_weak_or_absent=12 high_findings=0
$ scripts/kernel/mitigations-report.sh --json | python3 -m json.tool >/dev/null && echo json-ok
json-ok
```

## Open verification items (all `[VERIFY]` in chapters 08, 09, 13)

### Chapter 13
- Exact release for `SECCOMP_IOCTL_NOTIF_SET_FLAGS`/`SYNC_WAKE_UP` (6.6); 3.8 KILL semantics row.
- Generic-entry adoption per arch (x86 5.8; arm64 status); the `seccomp_types.h` header move.
- `Seccomp_filters:` status line version; `has_duplicate_listener()` semantics.
- Mainline 7.x seccomp changes; status of the deep-argument-inspection proposal.
- Kubernetes field and SeccompDefault versions; Docker version that dropped io_uring; runc `WAIT_KILLABLE_RECV` support version; OCI `defaultErrnoRet`/`listenerPath` spec versions.
- systemd directive introduction versions; the condition under which systemd forces NNP.
- CVE details: CVE-2009-0835, CVE-2017-5226, CVE-2019-10063, CVE-2019-2054, CVE-2022-30594, CVE-2020-29373; Google 2023 io_uring statement; `kernel.io_uring_disabled` (6.6); `ia32_emulation=` (6.7); `vsyscall=xonly` default (5.3).
- Distribution libseccomp versions; package names (Debian `seccomp`, SUSE `libseccomp-tools`, Void headers package).
- Runtime completeness of the nginx/PostgreSQL/Unbound/sshd profiles (`[UNVERIFIED]`).

### Chapter 08
- [VERIFY]
- [VERIFY: 2.6.26]
- [VERIFY: 3.2]
- [VERIFY: 5.10]
- [VERIFY: AppArmor in-kernel stacking version]
- [VERIFY: article URLs]
- [VERIFY: attribute name libcap_ng]
- [VERIFY: capsh --drop syntax for "all but one" in libcap 2.44 (Ubuntu 22.04) vs 2.69+]
- [VERIFY: capsh in the default output of pkgs.libcap]
- [VERIFY: Docker version that set ip_unprivileged_port_start=0 by default]
- [VERIFY: exact 2.5.x merge]
- [VERIFY: hook name "capable" available as BPF LSM attach point since 5.7]
- [VERIFY: Landlock audit 6.15]
- [VERIFY: mainline 7.x — no new CAP_* as of the authors' knowledge]
- [VERIFY: SafeSetID gid support version, 5.10]
- [VERIFY: Seccomp_filters line version]
- [VERIFY: systemd version introducing RestrictFileSystems=]
- [VERIFY: Ubuntu 24.04 default value 1]

### Chapter 09
- x86_64 KASLR on by default since 4.12; resume/hibernation restriction lifted in 4.8
- FGKASLR and SLAB_VIRTUAL still unmerged in mainline 7.x
- STACKLEAK→KSTACK_ERASE rename and Clang support in the final 6.17 release; arm64 STACKLEAK since 5.2
- ARM64 KPTI 4.15 vs 4.16; Kconfig MITIGATION_* renames in 6.9 (PAGE_TABLE_ISOLATION, UNMAP_KERNEL_AT_EL0)
- ARM64 BTI kernel 5.10; GCS 6.13; POE 6.12; E0PD 5.6; EPAN 5.13; UAO removed in 5.11; SCS on RISC-V 6.9
- Versions: ITS 6.15, TSA 6.16, VMSCAPE 6.17 (and its CVE number), attack vector controls 6.17, old_microcode 6.16; TSA boot options
- SSB default changed from seccomp to prctl in 5.16
- kCFI minimum Clang version; GCC kCFI status; FineIBT register/preamble changes and `cfi=` options for 6.12/6.18; LSM static calls 6.12; x86 stack-protector symbol change 6.15
- Kernel IBT for user space not upstream (mainline 7.x); x86 kernel shadow stack not upstream
- SLUB: swab() diffusion and free pointer moved mid-object (5.7); freelist_ptr_encode/decode rename (6.5); SLAB_BUCKETS first users (6.11); slub_debug→slab_debug (6.8)
- Hardened usercopy: FALLBACK removed in 5.16, PAGESPAN removed in 5.18; kmem_cache_args (6.12); field-spanning memcpy warning (6.0)
- MDWE PR_MDWE_NO_INHERIT 6.6; systemd version that uses PR_SET_MDWE; glibc 2.41 execstack change; glibc shstk tunable policy
- EXECMEM 6.10; ROX module text 6.14; DEBUG_CREDENTIALS removed in 6.8; 6.14 modprobe_path binfmt autoload removal
- /proc/iomem zeroing version; Ubuntu perf_event_paranoid=4 semantics
- EntryBleed applicability to Raptor Lake; per-distribution defaults (Debian, RHEL, Fedora, SUSE, Arch, Gentoo, Alpine, NixOS, Android GKI, ChromeOS)
- Package names outside Debian/Ubuntu for checksec, spectre-meltdown-checker and cpuid
- mmap_rnd_bits default values per distribution
