# Validation log — workstream I (docs/31 implementation cookbook)

Dates: 2026-12-10 (builds), 2026-12-14 (docs completion). Host: Ubuntu 22.04.5, kernel 6.8.0-149-generic, x86_64, GCC 11.4.0, Clang 14.0.0, bpftool 7.4.0 / libbpf 1.4, rustc 1.75.
**Nothing was loaded, booted or run with privileges.** No sudo, no insmod, no BPF load, no QEMU boot (compile-only constraint).

## 1. In-tree LSM `enforcer` against Linux 6.12.121

### 1.1 Source download and verification
```
$ curl -fsSL -o sha256sums.asc https://cdn.kernel.org/pub/linux/kernel/v6.x/sha256sums.asc
$ gpg --auto-key-locate clear,wkd --locate-keys autosigner@kernel.org
gpg: key 632D3A06589DA6B1: public key "Kernel.org checksum autosigner <autosigner@kernel.org>" imported
$ gpg --verify sha256sums.asc
gpg: Good signature from "Kernel.org checksum autosigner <autosigner@kernel.org>" [unknown]
Primary key fingerprint: B886 8C80 BA62 A1FF FAF5  FDA9 632D 3A06 589D A6B1
$ grep ' linux-6.12.121.tar.xz$' sha256sums.asc | sha256sum -c -
linux-6.12.121.tar.xz: OK
```
The key was fetched over WKD (trust on first use); its fingerprint matches the one used for the signature. Latest longterm releases at the time (kernel.org releases.json): 6.12.121, 6.18.67.

### 1.2 Baseline build (pristine tree)
`make O=kbuild defconfig && make -j12 vmlinux`: exit 0, 0 warnings.

### 1.3 Patch series
- Created in a scratch git import of the tarball and exported with `git format-patch` (3 patches).
- `git am patches/*.patch` on the pristine import: applies; `git diff` against the development tree is empty.
- The repository copy of `security/enforcer/` is byte-identical to the tree (`diff -r`).
- `scripts/checkpatch.pl --strict` (6.12.121 copy) on each patch:
```
0001-lsm-reserve-an-LSM-ID-...        total: 0 errors, 0 warnings, 0 checks, 33 lines checked
0002-security-add-the-enforcer-...    total: 0 errors, 0 warnings, 0 checks, 1305 lines checked
0003-Documentation-describe-...      total: 0 errors, 0 warnings, 0 checks, 73 lines checked
```
- Issues found and fixed during development:
  - `pr_fmt` used `ENFORCER_NAME` before it was defined: a build error, fixed.
  - checkpatch flagged a line over 100 columns, an undocumented `DEFINE_MUTEX` and a short Kconfig help text: fixed.
  - checkpatch flagged an undocumented `__setup` (`kernel-parameters.txt` entry moved into 0002) and a missing MAINTAINERS entry (added): fixed.

### 1.4 Configuration and builds
```
scripts/config --enable SECURITY_ENFORCER --enable SECURITYFS \
  --set-str LSM "landlock,lockdown,yama,loadpin,safesetid,selinux,smack,tomoyo,apparmor,ipe,enforcer,bpf"
make olddefconfig
→ CONFIG_SECURITY_ENFORCER=y, CONFIG_SECURITYFS=y, CONFIG_SECURITY_NETWORK=y, CONFIG_AUDIT=y
```
Note: `olddefconfig` alone would have kept the old `CONFIG_LSM` string.

| Command | Result |
|---|---|
| `make W=1 security/enforcer/` (GCC 11.4) | CC ×4, AR, **0 warnings** |
| `make CC=clang W=1 security/enforcer/` (Clang 14, separate O= dir) | **0 warnings**. `LLVM=1` was impossible: no `ld.lld` on the host |
| `make -j12 vmlinux` | exit 0, 0 warnings. `nm`: `enforcer_init`, `enforcer_hooks`, `__lsm_enforcer`, `enforcer_securityfs_init`. `objdump -t`: `__lsm_enforcer` in `.init.data`, next to `__lsm_selinux`. `strings`: the new `CONFIG_LSM` value and `enforcer=` |
| `make -j12 bzImage` | exit 0, `arch/x86/boot/bzImage` 13,612,544 bytes |
| `make modules_prepare && make modules` | exit 0 (needed for the 6.12 kmod links, §3) |

The defconfig build enables SELinux only among the major LSMs (no Yama, Landlock or BPF LSM), so the expected boot-time list is `capability,selinux,enforcer` (not observed).

### 1.5 API verification (all against 6.12.121 unless stated)
- **Hook prototypes:**
  - checked in `include/linux/lsm_hook_defs.h`: bprm_check_security, bprm_creds_for_exec, file_open, socket_connect, socket_sendmsg, task_kill, ptrace_access_check, kernel_module_request, cred_prepare, cred_transfer;
  - also compiler-checked through `LSM_HOOK_INIT`;
  - unchanged at v6.18 (git.kernel.org).
- **Version history** (git.kernel.org `plain/` HTTP codes): `lsm_count.h` 404 at v6.11, 200 at v6.12 and v6.18. `uapi/linux/lsm.h` 404 at v6.7, 200 at v6.8. The last upstream ID is `LSM_ID_IPE 113` at 6.12 and 6.18.
- **Framework behavior:**
  - `security_add_hooks()` panics on overflow ("Too many LSMs registered");
  - `append_ordered_lsm()` only sets `enabled` if it is NULL;
  - `lsm_set_blob_size()` converts sizes to offsets;
  - `common_lsm_audit()` logs `AUDIT_AVC` with `GFP_ATOMIC|__GFP_NOWARN`;
  - `securityfs_init` is a `core_initcall`;
  - in `init/main.c`, `parse_args()` (line 912) runs before `security_init()` (line 1056);
  - `check_kill_permission()` skips the hook for `!si_fromuser()`.

### 1.6 User-space tool `enforcerctl`
| Check | Result |
|---|---|
| `make -C tools` (`-Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie -z relro -z now`) | OK |
| `tools/test-enforcerctl.sh` (scratch directory instead of securityfs, unprivileged) | "all enforcerctl tests passed". First run found a missing `O_TRUNC`; fixed |
| Same tests with `-fsanitize=address,undefined` (system toolchain; linuxbrew ld had to be bypassed) | passed |
| `make -C tools static` | static-pie binary produced |
| shellcheck: `test-enforcerctl.sh`, `scripts/fetch-verify-build.sh`, `tests/vm-selftest.sh` | clean |
| checkpatch on `enforcerctl.c` | 1 warning (literal "usage" string): user-space false positive, ignored |

### 1.7 Not tested
- Boot in QEMU, hook behavior, audit record format, securityfs behavior, `tests/vm-selftest.sh`: **not run** (compile-only constraint). Expected outputs in the README are derived from the code and labelled as such.
- `scripts/fetch-verify-build.sh` was shellchecked but not run end to end; its steps mirror the commands above.
- No ARM64 build. No sparse or smatch (not installed). Documentation (rst) not built with Sphinx.

## 2. BPF LSM policy engine, Aya, bpftrace (from the BPF sub-agent, 2026-12-10)


Date: 2026-12-10. Host: Ubuntu 22.04.5 HWE, kernel 6.8.0-149-generic, x86_64. Nothing was loaded, attached or pinned. No privilege was used.

### Tools
- clang 14.0.0-1ubuntu1.1, gcc 11.4.0, bpftool v7.4.0 (libbpf v1.4), static libbpf 1.4 from `/usr/src/linux-headers-6.8.0-149-generic/tools/bpf/resolve_btfids/libbpf/`
- rustc/cargo 1.75.0 (no rustup, no nightly, no bpf-linker, no rustfmt); bpftrace not installed

### examples/ebpf/cookbook-lsm-policy-engine (C, libbpf + CO-RE + skeleton)
Build out of tree (no artifacts in the repo):
```
$ make OUT=/tmp/claude-1000/s/631446889657/scratchpad/bpf-work/build
bpftool btf dump file /sys/kernel/btf/vmlinux format c > .../vmlinux.h
clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -Wall -Werror ... -c src/lsm_policy.bpf.c
bpftool gen object .../lsm_policy.bpf.o .../lsm_policy.tmp.o
bpftool gen skeleton .../lsm_policy.bpf.o name lsm_policy > .../lsm_policy.skel.h
cc -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE ... -c src/lsmctl.c
cc -pie -Wl,-z,relro,-z,now lsmctl.o libbpf.a -lelf -lz -o lsmctl
rc=0, 0 warnings, 0 errors
```
Problems found and fixed during the build: (1) a map named `config` clashed with `typedef struct config_s config` in vmlinux.h, so it was renamed `lsmpol_cfg`; (2) `bpf_ntohs` needed `<bpf/bpf_endian.h>`; (3) the skeleton struct is `struct lsm_policy` (from `name lsm_policy`), not `lsm_policy_bpf`.

Offline checks (`make check`, rc=0):
```
llvm-objdump -h: lsm/bprm_check_security 0x400, lsm/file_open 0x3d0, lsm/socket_connect 0x9f0, lsm/task_kill 0x390, license, .maps
bpftool btf dump file lsm_policy.bpf.o: FUNC 'lsmpol_exec' 'lsmpol_open' 'lsmpol_connect' 'lsmpol_kill' (linkage=global)
bpftool gen min_core_btf /sys/kernel/btf/vmlinux min.btf lsm_policy.bpf.o
  -> CO-RE relocations resolve to: task_struct, file, inode, super_block, linux_binprm, sockaddr, sockaddr_in6, sockaddr_in
readelf: Type DYN (PIE), BIND_NOW, FLAGS_1 NOW PIE, GNU_RELRO present; __stack_chk_fail referenced
```
CLI error paths, run unprivileged (none changes any state):
```
$ lsmctl list           -> "lsmctl: /sys/fs/bpf/cookbook_lsm/lsmpol_cfg: Permission denied (is the engine loaded?)" rc=1
$ lsmctl net add 10.0.0.300/8 -> "lsmctl: invalid address '10.0.0.300'" rc=1
$ lsmctl bogus          -> usage, rc=2
```
sha256: lsm_policy.bpf.o dfdb5285…29d5, lsmctl d948c698…a1e (host-specific vmlinux.h).

NOT tested, and why:
- Verifier acceptance, attach and enforcement were not tested, because loading BPF programs is forbidden on the lab host. The host also lacks `bpf` in the active LSM list (`lockdown,capability,landlock,yama,apparmor`), so the hooks would not run even if the programs were loaded.
- ARM64 build: not attempted (needs an arm64 vmlinux.h).

### Kernel facts verified (v6.12.121 tree; v6.8 and v6.12 `kernel/bpf/bpf_lsm.c` from git.kernel.org)
- LSM programs need CAP_BPF and CAP_PERFMON (`bpf_prog_load()`: `is_perfmon_prog_type()` includes BPF_PROG_TYPE_LSM). No CAP_MAC_ADMIN check. BTF load needs CAP_BPF.
- `bpf_lsm_disabled_hooks` and `bpf_lsm_get_retval_range()` ([-MAX_ERRNO,0]; [0,1] for bool hooks) are present at v6.12.0 and absent at v6.8.
- `sleepable_lsm_hooks` contains bprm_check_security, file_open and socket_connect, and does not contain task_kill (6.8 and 6.12).
- Tracing links (`bpf_tracing_link_lops`) have no `.detach`.
- `check_kill_permission()` skips `!si_fromuser()`. Only `__sys_connect_file()` calls `security_socket_connect()`. TFO uses `__inet_stream_connect()`.
- Lockdown `LOCKDOWN_BPF_READ_KERNEL` (confidentiality tier) withholds `bpf_probe_read_kernel`.
- `bpf_d_path` is allowed for LSM programs only on sleepable hooks (`bpf_d_path_allowed()`). `bpf_get_fsverity_digest` is registered for BPF_PROG_TYPE_LSM.
- `MINORBITS = 20` (`include/linux/kdev_t.h`). This is why lsmctl converts st_dev with `kdev_from_st()`.
- The host 6.8 BTF contains bpf_lsm_{bprm_check_security,file_open,socket_connect,task_kill,kernel_module_request,ptrace_access_check}.
- The four `security_*` functions probed by the bpftrace script exist in security/security.c (v6.12) and in the host /proc/kallsyms.

### examples/rust/aya-lsm-policy (Aya)
- The API was checked against the published crate sources downloaded from static.crates.io into the scratchpad: aya 0.16.0, aya-ebpf 0.3.0, aya-ebpf-macros 0.4.0, aya-ebpf-bindings 0.3.0 and libc 0.2.177 (`libc::major` is a safe const fn on Linux). aya-tool's `generate <names>` subcommand was checked on GitHub main.
- aya 0.16.0 has `edition = "2024"` and `rust-version = "1.98.0"`, while the host has 1.75, so it could not be built. No nightly and no bpf-linker. **Not compiled.**
- Only the common crate was compiled: `rustc --edition 2021 --crate-type lib --emit=metadata` succeeded. Sizes: Event=48, InodeKey=16, NetRule=8, FileRule=8.
- aya-ebpf 0.3.0 has no CO-RE field relocation (grep for preserve_access_index/core: none), so vmlinux.rs must be generated for each target kernel.

### bpftrace prototype
- `bpftrace/lsm_policy_prototype.bt`: not executed, because bpftrace is not installed. Marked [UNVERIFIED].

**Lead re-check (2026-12-10):**
- `make OUT=<scratchpad>` rebuilt the engine independently: exit 0.
- `llvm-objdump -h` shows sections `lsm/bprm_check_security`, `lsm/file_open`, `lsm/socket_connect`, `lsm/task_kill`, `license`, `.maps`.
- The sub-agent had left `build/` artifacts in the repository; removed with the Makefile's own `make clean`.

## 3. Kernel modules (from the kmod sub-agent, 2026-12-10)


Nothing was loaded (no insmod, no sudo). Build artifacts were removed from the repo with `make clean`.

### Build against 6.8.0-149-generic (host headers), W=1

Command (per module): `make KDIR=/lib/modules/6.8.0-149-generic/build` → `make -C $KDIR M=$PWD W=1 modules`

| Module | Result |
|---|---|
| kmod-netfilter-hook/nfdeny.ko | CC, MODPOST, LD OK; 0 compiler warnings; no undefined symbols |
| kmod-kprobe-monitor/kpmon.ko | OK, 0 warnings |
| kmod-keyring/kkeyring.ko | OK, 0 warnings (resolves keyring_alloc, verify_pkcs7_signature, kernel_read_file_from_path_initns, key_type_asymmetric) |
| kmod-tracepoint-consumer/tpexec.ko | OK, 0 warnings |

Trimmed output (nfdeny):
```
  CC [M]  .../kmod-netfilter-hook/nfdeny.o
  MODPOST .../kmod-netfilter-hook/Module.symvers
  CC [M]  .../kmod-netfilter-hook/nfdeny.mod.o
  LD [M]  .../kmod-netfilter-hook/nfdeny.ko
  BTF [M] .../kmod-netfilter-hook/nfdeny.ko
Skipping BTF generation ... due to unavailability of vmlinux
```
Kbuild notes "the compiler differs from the one used to build the kernel". The kernel was built by
`x86_64-linux-gnu-gcc-12` 12.3.0 and the local compiler is `gcc-12` 12.3.0: same version, so the warning is benign.

### Build against 6.12.121 (scratchpad O= tree, defconfig-based), W=1

Command: `make -C /tmp/claude-1000/s/631446889657/scratchpad/kbuild M=<copy> W=1 KBUILD_MODPOST_WARN=1 KBUILD_EXTRA_SYMBOLS=<kbuild>/vmlinux.symvers modules`
(sources copied to /tmp/claude-1000/s/631446889657/scratchpad/kmod-work/ so the repo stays clean)

- CC stage: all 4 compile with 0 warnings.
- MODPOST: no "undefined" warnings for any of the 4 modules. Only "Module.symvers is missing" is printed, because that tree only built `vmlinux`.
- Final `.ko` link: NOT done. `make[2]: *** No rule to make target '…/nfdeny.ko', needed by '__modfinal'`,
  because `scripts/module.lds` is absent (the tree has not run `modules_prepare`). The fork was not allowed to run that target in the parent's tree.
- Negative control: a module that calls `restrict_link_by_builtin_trusted()` gives
  `ERROR: modpost: "restrict_link_by_builtin_trusted" … undefined!` on 6.8 and the same as a WARNING on 6.12. This proves
  that modpost resolution was active, and confirms that the symbol is not exported.

### checkpatch (6.8 copy: /usr/src/linux-headers-6.8.0-149-generic/scripts/checkpatch.pl --strict --no-tree -f)

```
nfdeny.c:   total: 0 errors, 0 warnings, 0 checks, 445 lines checked
kpmon.c:    total: 0 errors, 0 warnings, 0 checks, 174 lines checked
kkeyring.c: total: 0 errors, 0 warnings, 0 checks, 246 lines checked
tpexec.c:   total: 0 errors, 0 warnings, 0 checks, 98 lines checked
```
(When run with `*.c` while build artifacts were present, checkpatch also flagged the generated `*.mod.c` files. That is not source code and is not relevant.)

### Not tested, and why
- Loading, run-time behavior and the expected output in the READMEs: forbidden on the host (no insmod, no root). This needs a lab VM.
- sparse (`make C=1`): not run (sparse is not installed) `[VERIFY]`.
- ARM64 build: not run (no cross toolchain). The code has no arch-specific parts, and `regs_get_kernel_argument()`/`regs_return_value()` exist in arm64 `asm/ptrace.h` at 6.8 and 6.12.

**Lead completion of the 6.12 link (2026-12-10):** after `make modules_prepare` and `make modules` in the 6.12.121 build tree (Module.symvers created), each module was copied to the scratchpad and built:
```
make -C kbuild M=<scratch>/kmod-<name> W=1 modules
  LD [M]  nfdeny.ko   LD [M]  kpmon.ko   LD [M]  kkeyring.ko   LD [M]  tpexec.ko
modinfo -F vermagic → 6.12.121-g3e7db16b023d SMP preempt mod_unload
```
0 warnings, no unresolved symbols. Not loaded.

## 4. Documentation
- docs/31-implementation-cookbook: README.md, 31.1 (lead), 31.2 (BPF sub-agent), 31.3 (kmod sub-agent), 31.4 (lead).
- Fragments: docs/27-glossary/fragments/31.md (44 entries), docs/28-bibliography/fragments/31.md. Every URL in the bibliography returned HTTP 200 on 2026-12-10 or 2026-12-14.

## 5. Open [VERIFY] / [UNVERIFIED] items
- **31.1:**
  - the 2.6.24 "static LSM" commit;
  - Smack `task_kill` errno and AppArmor flags at 6.12;
  - location of the LSM maintainers' new-LSM guidelines;
  - package names for Gentoo/Void/NixOS and QEMU packages;
  - cloud-image root device;
  - all runtime behavior.
- **31.2:**
  - verifier acceptance on 6.8 and 6.12;
  - fs-verity kfunc version;
  - aya-tool installation;
  - default `CONFIG_LSM` per distribution;
  - bpftrace syntax;
  - the Aya port is uncompiled (needs rustc ≥ 1.98, nightly and bpf-linker).
- **31.3:**
  - fprobe signature change version;
  - `.blacklist` keyring use;
  - PKCS#7 authenticated attributes and errnos;
  - `exit_rtnl` origin;
  - `nf_register_hook()` removal (4.13);
  - Secure Boot ⇒ lockdown per distribution;
  - kprobe config per distribution.
- **31.4:** Landlock ABI numbers and audit version; `BPF_LSM_CGROUP` version; per-hook static keys for BPF LSM; seccomp bitmap version.

## 6. Scratchpad cleanup (2026-12-14)
Deleted, with no copy kept:
- the linux-6.12.121 tree (1.9 GB, including the scratch git repository holding the 3 commits);
- the tarball and `sha256sums.asc` (143 MB);
- the GCC and Clang build trees (874 MB);
- the 6.12 kmod and BPF verification builds;
- the downloaded crate sources and the temporary GnuPG home.

The patch series in `examples/c/lsm-demo-intree/patches/` reproduces the tree from any verified 6.12.121 tarball (`scripts/fetch-verify-build.sh`). Small build logs (`kbuild-*.log`) remain in the scratchpad; they are not needed. No Docker containers were created by this workstream.

## Lead follow-up (2026-12-14): BPF policy engine verified

`build/lsm_policy.bpf.o` went through workstream D's QEMU harness (guest kernel = host
6.8.0-149, real in-kernel verifier): PASS for lsmpol_exec (217 verified insns), lsmpol_open (211),
lsmpol_connect (714) and lsmpol_kill (198). Load only: these runs did not attach the programs or
test enforcement.
