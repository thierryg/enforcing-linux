# Validation log — workstream E (chapters 14 and 15)

Scope: `docs/14-drivers-c/`, `docs/15-drivers-rust/`, `examples/c/drivers/01..10`, `examples/rust/kernel/01..04`, `scripts/kernel/driver-audit.sh`, `docs/27-glossary/fragments/14-15.md`, `docs/28-bibliography/fragments/14-15.md`.

Lab host: Ubuntu 22.04.5 HWE, kernel **6.8.0-149-generic** x86_64. The kernel was built by `x86_64-linux-gnu-gcc-12` 12.3.0; `gcc` 11.4.0, `gcc-12` 12.3.0, glibc 2.35, rustc 1.75.0, shellcheck 0.11.0, bash 5.1.16. Dates: 2026-12-10 to 2026-12-14.

**Hard rules respected:** no module was loaded (`insmod`/`modprobe`/`rmmod` were never run), no root/sudo was used, no containers were created and no git write commands were run. Everything below is compilation, static analysis, or read-only runtime inspection. **No test program was executed against a loaded module**, so every "expected output" section in the example READMEs describes the code's behavior and is not a captured log.

## 1. C kernel modules (`examples/c/drivers/`)

### Commands

```sh
cd examples/c/drivers/<NN-name>
make clean && make W=1     # == make -C /lib/modules/6.8.0-149-generic/build M=$PWD modules W=1, plus the test program
/usr/src/linux-headers-6.8.0-149-generic/scripts/checkpatch.pl --strict --no-tree -f <each .c/.h>
make UCC=gcc-12 FORTIFY=3 test_<name>   # user space with _FORTIFY_SOURCE=3
```

Kbuild selects `gcc-12` and prints `warning: the compiler differs from the one used to build the kernel` (`gcc-12` vs `x86_64-linux-gnu-gcc-12`, both 12.3.0). That note is not a compiler diagnostic and is excluded from the counts.

### Results (final pass, 2026-12-14)

| Module | .ko | Test program | W=1 diagnostics | checkpatch --strict (errors/warnings/checks) |
|---|---|---|---|---|
| 01-minimal-chardev | lks_minimal.ko | test_minimal | 0 | lks_minimal.c 0/0/0; test_minimal.c 0/0/0 |
| 02-secure-chardev | lks_secure.ko | test_secure | 0 | lks_secure.c 0/0/0; test_secure.c 0/0/0 |
| 03-ioctl | lks_ioctl.ko | test_ioctl | 0 | lks_ioctl.c 0/0/0; test_ioctl.c 0/0/0; lks_ioctl.h 0/0/**2** |
| 04-sysfs | lks_sysfs.ko | test_sysfs | 0 | lks_sysfs.c 0/0/0; test_sysfs.c 0/0/0 |
| 05-access-restrictions | lks_restricted.ko | test_restricted | 0 | lks_restricted.c 0/0/0; test_restricted.c 0/0/0 |
| 06-capabilities | lks_caps.ko | test_caps | 0 | lks_caps.c 0/0/0; test_caps.c 0/0/0; lks_caps.h 0/0/0 |
| 07-safe-memory | lks_mem.ko | test_mem | 0 | lks_mem.c 0/0/0; test_mem.c 0/0/0; lks_mem.h 0/0/0 |
| 08-concurrency | lks_conc.ko | test_conc | 0 | lks_conc.c 0/0/0; test_conc.c 0/0/0; lks_conc.h 0/0/0 |
| 09-safe-usercopy | lks_ucopy.ko | test_ucopy | 0 | lks_ucopy.c 0/0/0; test_ucopy.c 0/0/0; lks_ucopy.h 0/0/0 |
| 10-audit-integration | lks_audit.ko | test_audit | 0 | lks_audit.c 0/0/0; test_audit.c 0/0/0; lks_audit_trace.h 0/0/**3** |

All `.ko` files report `vermagic: 6.8.0-149-generic SMP preempt mod_unload modversions`. BTF generation is skipped ("unavailability of vmlinux"), which is normal for headers-only builds. Build artifacts were removed afterwards (`make clean`). A `.gitignore` covers them.

Justified remaining CHECKs (5):
- `03-ioctl/lks_ioctl.h`: 2 × `CHECK: Prefer using the BIT macro`. `BIT()` comes from kernel-internal `linux/bits.h` and is not usable in a UAPI header shared with user space.
- `10-audit-integration/lks_audit_trace.h`: 3 × alignment / "Lines should not end with a '('". This is the canonical `TRACE_EVENT()` layout used by every in-tree trace header.

`sparse` (`make C=2`), smatch and Coccinelle are **not installed** on the lab host, so they were not run.

### User-space variants

All ten test programs build cleanly with the default flags (`gcc` 11.4, `-D_FORTIFY_SOURCE=2`) and with `make UCC=gcc-12 FORTIFY=3` (`_FORTIFY_SOURCE=3`, glibc 2.35).

### Defects found and fixed during validation

| # | Finding | How it was detected | Fix |
|---|---|---|---|
| 1 | `audit_log_untrustedstring()` is **not exported** to modules | `ERROR: modpost: "audit_log_untrustedstring" [...lks_audit.ko] undefined!`; confirmed absent from `Module.symvers` (6.8) and from the `EXPORT_SYMBOL` list of `kernel/audit.c` at v6.18 | `lks_audit_cmd()` applies the `audit_string_contains_control()` rule (quoted vs `%*phN` hex) itself |
| 2 | `no_llseek` removed upstream | grep of `include/linux/fs.h` at v6.12 and v6.18 (present as `#define no_llseek NULL` in 6.8) | 05 relies on `stream_open()` and leaves `.llseek` unset |
| 3 | `-D_FORTIFY_SOURCE=3` fails under `-Werror` ("redefined") | Ubuntu GCC predefines `_FORTIFY_SOURCE=2` | All Makefiles use `-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=$(FORTIFY)` |
| 4 | `LINUX_VERSION_CODE` guard flagged by checkpatch | checkpatch WARNING ×2 on 01 | Code targets ≥ 6.4; older signature documented in the README |
| 5 | `test_ucopy.c`: `-Werror=stringop-overread` on a deliberately invalid pointer | gcc 11 | The pointer is returned by a `noipa` helper |
| 6 | checkpatch on test programs: `static const`, braces, `volatile` | checkpatch | Fixed (`static const`, braces, C11 `atomic_int`) |
| 7 | `__counted_by` comment claimed GCC 15 / Clang 18 unconditionally | `include/linux/compiler_types.h` gates it on `CONFIG_CC_HAS_COUNTED_BY` | Comment corrected |

### Forward-compatibility API checks (headers fetched from github.com/torvalds/linux)

`class_create(const char *)` (6.8/6.12/6.18), `kmem_cache_create_usercopy()` and `KMEM_CACHE_USERCOPY()` (still present at v6.12/v6.18 as a "legacy wrapper" next to the new `struct kmem_cache_args`), `DEVICE_ATTR_ADMIN_RO`, `audit_log_start`/`audit_log_task_info`, `noop_llseek`, `fixed_size_llseek`, `compat_ptr_ioctl` and `stream_open`: all present at v6.12 and v6.18. The modules were **not** compiled against 6.12/6.18 trees (no such build trees exist on the host).

Introduction versions checked by fetching the file at the bracketing tags: `copy_struct_from_user` 5.4; `compat_ptr_ioctl` 5.5; `kfree_sensitive` 5.9; `sysfs_emit` 5.10; `check_mul_overflow`/`array_size`/`struct_size` 4.18; `size_add`/`size_mul` 5.18; `refcount.h` 4.11; `REFCOUNT_FULL` removed in 5.5; `HARDENED_USERCOPY` 4.8; `kmem_cache_create_usercopy` 4.16; `HARDENED_USERCOPY_FALLBACK` removed in 5.16; `vm_flags_set` 6.3; `RANDOM_KMALLOC_CACHES` 6.6; `__assign_str(dst)` single argument 6.10; `security_file_ioctl_compat` 6.8; Landlock `IOCTL_DEV` 6.10; `sysfs_file_change_owner` 5.7; `driver.dev_groups` 5.4; `MODULE_SIG_SHA1` removed in 6.13; `strlcpy` absent from 6.8 `string.h`.

### Module signing (02 README)

A throwaway RSA-3072 key was generated in the scratchpad, and `scripts/sign-file sha512` was run on a copy of `lks_secure.ko`. `modinfo` then showed `sig_id: PKCS#7`, `signer: LKS lab module signing key` and `sig_hashalgo: sha512`, and the file ends with `~Module signature appended~`. The signed module was **not loaded**.

Additional check: `make LKS_DEMO=y` in 09 defines the violation ioctl (`nm` shows `lks_violate` twice). The default build does not (0).

## 2. `scripts/kernel/driver-audit.sh`

```
$ shellcheck scripts/kernel/driver-audit.sh            -> no findings (0.11.0)
$ ./scripts/kernel/driver-audit.sh --no-color --src examples/c/drivers
  files scanned: 26; HIGH 2, MEDIUM 3, LOW 0, INFO 2; exit 1
```

All seven findings are intentional patterns in the lab modules: DA008 on the 0666 nodes of 06 and 10, DA009 and 2 × DA010 on the contrast checks in 06, and 2 × DA005 on copies bounded on the preceding lines in 08 and 10.

A synthetic vulnerable file in the scratchpad gave 7 HIGH, 5 MEDIUM, 3 LOW and 2 INFO findings (DA001, DA003–DA008, DA010, DA013, DA015–DA017, DA020–DA022, DA024). The comment and string-literal stripping were confirmed: `strcpy` inside a comment did not match.

Heuristic false positives found and fixed: `07777` matched `0777` (DA008), `capable(` inside a string literal (DA010), and an `if (... &&` continuation line flagged as an ignored `copy_to_user()` (DA003). One false negative was fixed: `%px` was missed because string literals were emptied, so DA013 now uses a comment-only stripped copy.

Runtime pass on the host, unprivileged (`uid=1000`, 0.74 s, exit 1 because of the HIGH taint findings). Signer names of locally enrolled keys are **redacted**:

```
kernel.tainted: 4097  -> HIGH TAINT bit 0 (P), MEDIUM TAINT bit 12 (O)
module.sig_enforce: Y; lockdown: none [integrity] confidentiality; kptr_restrict 1; dmesg_restrict 1
kernel config: /boot/config-6.8.0-149-generic (MODULE_SIG=y, MODULE_SIG_FORCE not set, HARDENED_USERCOPY=y,
  FORTIFY_SOURCE=y, UBSAN_BOUNDS=y, INIT_ON_ALLOC_DEFAULT_ON=y, INIT_STACK_ALL_ZERO=y,
  IOMMU_DEFAULT_DMA_LAZY=y, INTEL_IOMMU_DEFAULT_ON=y, LIST_HARDENED not set)
Loaded modules: 380; out-of-tree (O): 5 (4 proprietary GPU modules signed with a local MOK key <redacted>,
  1 v4l2loopback whose signer is reported as "Build time autogenerated kernel key"); unsigned (E): 0
IOMMU units 2, IOMMU groups 18; thunderbolt domain0 security=user, iommu_dma_protection=1
World-writable device nodes outside the expected list: 21 (MEDIUM WWDEV); world-writable module parameters: 0
```

## 3. Rust kernel modules (`examples/rust/kernel/`)

**Not compiled.** The host kernel 6.8.0-149-generic is built without `CONFIG_RUST` (no `CONFIG_RUST` line in `/boot/config-6.8.0-149-generic`). The examples are pinned to **v6.18** APIs (`miscdevice` 6.13+, `read_iter`/`write_iter` in `MiscDevice` 6.18, the `UserPtr` newtype 6.17). The host rustc is 1.75.0, while v6.18 needs ≥ 1.78.0, and `bindgen` and `rustfmt` are not installed.

What was done:
- Every API used was checked by reading the v6.18 sources (`rust/kernel/{lib,prelude,miscdevice,uaccess,ioctl,iov,cred,task,sync,alloc/kvec,init}.rs`, `rust/macros/module.rs`, `rust/pin-init/src/lib.rs`, `samples/rust/rust_misc_device.rs`). Details are in the chapter 15 verification log.
- Parse check, `rustc --edition 2021 --crate-type lib --emit=metadata <file>.rs` (rustc 1.75): every error is a name-resolution error (E0405/E0412/E0425/E0432/E0433, because the `kernel` crate and its macros are absent). There are **no syntax errors** in any of the four files. This is not a build.
- The C test programs `02-misc-device/test_lks_rust_misc.c` and `04-safe-usercopy/test_lks_rust_usercopy.c` compile cleanly with `-Wall -Wextra -Werror -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now` (gcc 11.4), and with `_FORTIFY_SOURCE=3` (gcc-12).
- `rustfmt --check` was not run (rustfmt is absent).

Steps to build in a VM (also in `examples/rust/kernel/README.md` and `docs/15-drivers-rust/15.5-building-rust-modules.md`): build a v6.18 kernel with `make LLVM=1 rustavailable` passing and `CONFIG_RUST=y`, boot it in a disposable VM, then run `make -C <kernel-build> M=$PWD LLVM=1` in each example directory (or copy the sources under `samples/rust/` and enable them in Kconfig, the `samples/rust` pattern), then load as root `[LAB ONLY]`.

## 4. Documentation checks

- **CVE ids**: every CVE cited in chapter 14 was checked with the NVD API 2.0 (`services.nvd.nist.gov/rest/json/cves/2.0?cveId=`): CVE-2009-1185, 2012-0056, 2013-2596, 2014-1739, 2016-0728, 2016-2384, 2016-3951, 2016-4482, 2016-6480, 2019-14814, 2019-18683, 2019-19523, 2020-14386, 2021-28660, 2022-1419, 2022-41218, 2023-2002, 2023-35823, 2023-35824 and 2023-35828. In chapter 15, CVE-2025-68260 (Rust Binder `death_list` race in `unsafe` code) was also checked with the NVD API. The fix commit for CVE-2020-14386 (acf69c946233, "net/packet: fix overflow in tpacket_rcv", Or Cohen, 2020-09-04) was checked through the GitHub API.
- **External URLs** in the chapter 14 references and the bibliography fragment returned HTTP 200 (docs.kernel.org, NDSS, thunderspy.io, USENIX, kroah.com, syzkaller, smatch, LWN, rust-for-linux.com, kernel.org toolchains, freedesktop udev). The nvd.nist.gov web pages return 403 to scripted clients, so the CVEs were confirmed through the API instead.
- **Local links**: all relative links in `docs/14-drivers-c`, `docs/15-drivers-rust`, `examples/c/drivers` and `examples/rust/kernel` resolve (checked with a Python script).
- **Fragments**: the glossary has 58 entries and the bibliography 67, after deduplication.

## 5. Open `[VERIFY]` items

- Chapter 14: per-distribution module-signing paths and policies (Ubuntu shim-signed MOK path, SUSE, Arch, Gentoo, Alpine); padding coverage of `-ftrivial-auto-var-init=zero` per compiler; x32 availability per distribution; Ubuntu `kernel.apparmor_restrict_unprivileged_userns`; the file_ns_capable commit tag (3.9); ANSSI item recommending the IOMMU; whether Kernel DMA Protection covers the DMA part of Thunderspy; firmware pre-boot DMA protection details; virtio hardening version (5.17+); tasklet removal in 7.x; `ethtool_puts()` first version (6.11 or 6.12); `[UNVERIFIED]` configfs DT overlays not in mainline.
- Chapter 15: merge release of the Rust `miscdevice` `fops.owner` fix; the release that drops "experiment" wording from `Documentation/rust/index.rst`; primary-source wording for "first Rust CVE"; Nova/Tyr feature level; `irq.rs` API surface; Rust NVMe out-of-tree location; per-distribution `CONFIG_RUST` status; 7.x abstractions.
