# Validation record: workstream A (chapters 01–03, configs/kernel, scripts/kernel)

Date: 2026-12-10 to 2026-12-14. Lab host: Ubuntu 22.04, kernel 6.8.0-149-generic (x86_64), active LSMs
`lockdown,capability,landlock,yama,apparmor`, UEFI Secure Boot enabled (lockdown `integrity`), gcc 11.4, clang 14,
shellcheck 0.11.0, jq. Kconfig merges for Clang were run in disposable containers from the existing image
`lab/kernel:7.3` (clang 19.1.7, lld, gcc 14; image not created or removed by this workstream), started with
`docker run --rm --name wsA-kconfig-validate --user <uid>:<gid>`, so they removed themselves.
`docker ps -a | grep wsA` is empty on 2026-12-14. No image was removed and no prune was run.

**Nothing was changed on the host:** no sudo or root, no module loaded, no sysctl, firewall or LSM state changed.
All host values below come from unprivileged reads.

Source trees used for symbol and function checks (sparse clones, read-only): mainline **v7.4-rc6**
(commit 07aa4b02beee, 2026-12-09), **v6.18**, **v6.12**, plus the Ubuntu 6.8 config/headers on the host and
individual files fetched from **v7.3** on GitHub.

## 1. Results summary

| Item | Check | Result |
|---|---|---|
| `configs/kernel/*.config` (7 fragments) | every symbol looked up in 6.8 (Ubuntu), v6.12, v6.18, v7.4-rc6 Kconfig | every symbol exists in at least one tree; per-version gaps documented in `configs/kernel/README.md` |
| | `merge_config.sh -m` + `olddefconfig` with Clang 19.1.7 (container) | see §2: all "not honored" entries explained (renames or toolchain) |
| | same with host gcc 11.4 on v7.4-rc6 x86_64 | 130 requested, 6 not honored (adds `INIT_STACK_ALL_ZERO`, `CFI`, `RANDSTRUCT_FULL`, which need Clang or a newer GCC) |
| `scripts/kernel/check-kconfig.sh` 1.0.0 | `shellcheck -x` | clean |
| | runs on host config, merged configs, distro configs; JSON through `jq` | see §3 |
| `scripts/kernel/attack-surface-inventory.sh` 1.0.0 | `shellcheck -x` | clean |
| | text run, `-q`, `-v`, `--json \| jq -e .` as an unprivileged user | runs in about 1.3 s; exit 2 (partial: denied probes, expected); JSON valid; bad option → exit 1 |
| Chapter 01 | 01.1–01.18 present (01.17, 01.18 written in this session) | links checked; 13-row cards in each principle file |
| Chapter 02 | 02.1–02.21 present (02.13–02.21 written in this session) | every function/file name grepped in v7.4-rc6 (or v7.3 where the sparse clone lacked the dir); intra-repo links resolve |
| Chapter 03 | README, 03.1–03.17 | option sections 03.1–03.9 with 8 sub-points per option; projects 03.10–03.17 with 15 sub-points |
| Fragments | glossary and bibliography for 01, 02, 03, 03-projects | all 77 distinct URLs returned HTTP 200 on 2026-12-14 (one wrong USB doc URL fixed); glossary links resolve from `docs/27-glossary/` |

## 2. Kconfig merge validation (requested / not honored)

| Tree / arch / fragments | Toolchain | Requested | Not honored | Explanation |
|---|---|---|---|---|
| v7.4-rc6 x86_64 hardened | clang 19.1.7 | 130 | 3 | `DEBUG_WX` (renamed `CHECK_WX` in 7.4-rc), `RANDOM_KMALLOC_CACHES` (transitional; `KMALLOC_PARTITION_CACHES` is set), `KSTACK_ERASE` (Clang 19 lacks the needed flag) |
| v7.4-rc6 arm64 hardened | clang 19.1.7 | 133 | 3 | same three |
| v6.18 x86_64 / arm64 hardened | clang 19.1.7 | 130 / 133 | 2 / 2 | `KMALLOC_PARTITION_CACHES` (7.2+), `KSTACK_ERASE` (6.17+, toolchain) |
| v6.12 + compat-6.12 x86_64 / arm64 | clang 19.1.7 | 136 / 139 | 6 / 6 | new-name symbols absent in 6.12 (`CFI`, `KSTACK_ERASE`, `KMALLOC_PARTITION_CACHES`, `HARDENED_USERCOPY_DEFAULT_ON`...), GCC-plugin lines with Clang |
| v7.4-rc6 x86_64 + lsm-apparmor | clang 19.1.7 | 131 | 4 | the three above + `DEFAULT_SECURITY_SELINUX` (overridden by AppArmor default, intended) |
| v7.4-rc6 x86_64 + debug-sanitizers | clang 19.1.7 | 172 | 3 | same three |
| v7.4-rc6 x86_64 + debug-kmsan | clang 19.1.7 | 136 | 4 | the three + `INIT_STACK_ALL_ZERO` (incompatible with KMSAN, intended) |
| v7.4-rc6 arm64 + debug-kcsan | clang 19.1.7 | 137 | 5 | the three + `ARM64_SW_TTBR0_PAN`, `KASAN_HW_TAGS` (conflict with KCSAN build, documented) |
| v7.4-rc6 x86_64 hardened | gcc 11.4 (host) | 130 | 6 | the three + `INIT_STACK_ALL_ZERO`, `CFI`, `RANDSTRUCT_FULL` |

Fixes made because of this validation: `CONFIG_EXPERT=y` added (so `X86_VSYSCALL_EMULATION`/`MODIFY_LDT_SYSCALL`
are honored), `BLK_DEV_IO_TRACE` disabled (it forced `DEBUG_FS`), BPF_LSM dependencies added for arm64,
arm32-only `HARDEN_BRANCH_PREDICTOR` removed, both `RANDOM_KMALLOC_CACHES` and `KMALLOC_PARTITION_CACHES` listed,
removed symbols (`ACPI_CUSTOM_METHOD`, `USELIB`, `FRAME_POINTER`, `REF_TRACKER`, `UBSAN_DIV_ZERO`) dropped.

## 3. check-kconfig.sh runs

| Input | Pass | Fail | Absent | Skip | Score | Exit |
|---|---|---|---|---|---|---|
| Host `/boot/config-6.8.0-149-generic` | 56 | 24 (1 high: `MODULE_SIG_FORCE`) | 5 | 8 | 70 % | 3 |
| Merged v7.4-rc6 x86_64 (clang) | 84 | 0 | 1 | — | — | 0 |
| Merged v7.4-rc6 arm64 (clang) | 81 | 0 | 1 | — | — | 0 |
| Merged v6.12 x86_64 + compat | 83 | 0 | 2 | — | — | 0 |
| Merged v7.4-rc6 x86_64 (gcc 11.4) | 81 | 0 | 4 | — | — | 0 |
| Fedora / Arch 7.3.8 / Arch linux-hardened 7.3.5 / Debian (partial, 22 absent) / Ubuntu | | | | | 72 % / 68 % / 81 % / 74 % / 70 % | 3 |

Exit-code checks: `-j` on host config → 3, valid JSON; `-f low` → 3; `-f none` → 0; bad option → 1;
`/nonexistent` → 2; non-config file (`/etc/hostname`) → 2; gzip config accepted.

The host's high-severity failure (`MODULE_SIG_FORCE` unset) is compensated at run time: Secure Boot is on, so
the Ubuntu out-of-tree `LOCK_DOWN_IN_SECURE_BOOT` raises lockdown to `integrity` and `sig_enforce` reads `Y`.
03.2 and 03.9 were corrected to say so (they previously assumed Secure Boot was off); 01.16 already described it.

## 4. attack-surface-inventory.sh on the lab host (2026-12-14, unprivileged)

| Section | Result |
|---|---|
| Kernel/LSM | 6.8.0-149-generic; `lockdown,capability,landlock,yama,apparmor`; lockdown `integrity`; tainted 4097; no weakening cmdline flags |
| Modules | 387 loaded; notable: bluetooth, nf_tables, kvm, kvm_intel, thunderbolt; `modules_disabled=0`; `sig_enforce=Y` |
| Syscalls | seccomp available (all 8 actions); `IA32_EMULATION=y`, `X86_X32_ABI=n`; `io_uring_disabled=0`; `max_user_namespaces=157345`; `unprivileged_userns_clone=1`; AppArmor userns restriction 0; `unprivileged_userfaultfd=0` |
| Devices | 20 ioctl-heavy nodes read-write for the user (kvm, dri, nvidia, vhost, vfio, usb), 15 partial, 13 none |
| Pseudo-fs | debugfs, tracefs, bpffs, pstore mounted but not listable; securityfs, configfs, efivarfs listable; `/proc/kcore` present; no `hidepid` |
| Sysctls | `unprivileged_bpf_disabled=2`, `bpf_jit_enable=1`, `bpf_jit_harden` denied, `perf_event_paranoid=4`, `kptr_restrict=1`, `dmesg_restrict=1`, `ptrace_scope=1`, `kexec_load_disabled=0`, `randomize_va_space=2`, `sysrq=176`, `ldisc_autoload=1`, `legacy_tiocsti=0`, protected_* 1/1/1/2, `suid_dumpable=0`, `warn_limit=0`, `oops_limit=10000`; also `vm.mmap_min_addr=65536` (sysctl) |
| Netlink | 11 families with open sockets |
| Privileged binaries | 31 setuid, 15 setgid, 7 file-capability binaries (search incomplete: unreadable dirs → exit 2) |
| Sockets | 110 listening, 100 not loopback |
| USB/Thunderbolt | 4 root hubs `authorized_default=1` (usbcore param -1); Thunderbolt `domain0 security=user`; 18 IOMMU groups |

## 5. Open `[VERIFY]` items

Counts on 2026-12-14: chapter 01: 40, chapter 02: 63, chapter 03: 208 (about 142 of them in the project sections
03.10–03.17). Main groups:

- **Version-of-introduction claims** written from memory (for example `mseal` 6.10, iommufd 6.2, Landlock ABI
  numbers for `IOCTL_DEV` and abstract-socket scoping, pagemap PFN restriction).
- **CVE descriptions** in 02.17–02.20 (IDs are well known; wording to re-check against NVD).
- **Statistics** (Google io_uring kCTF figure, syzkaller USB bug count, driver share of the source tree).
- **Project history** in 03.10–03.17 (dates, maintainers, feature lists of PaX/grsecurity, LKPP: no authoritative
  source found).
- **Distribution packaging** details (some Alpine/Gentoo package names in 02.16).
- `drivers/char/mem.c` returns 404 on master but exists at v7.3: possible move in 7.4 (`[VERIFY: new location]`).
- Ubuntu patch that sets `sig_enforce` under Secure Boot (01.16).

## 6. Problems encountered

- Docker could not bind-mount a path under `~/Downloads` ("file exists"); fragments were copied to the scratchpad.
- Some curl loops replaced downloaded configs with 404 pages; each file was re-fetched and checked individually.
- Sub-agents A1, A2 and A3 stopped on rate limits; their unfinished parts (01.17, 01.18, 02.13–02.21, the
  inventory script) were completed directly.
- Links from chapters 01–03 to `docs/23-reference-architectures/README.md` and `docs/25-distribution-matrix/README.md`
  point to files owned by other workstreams that do not exist yet.
