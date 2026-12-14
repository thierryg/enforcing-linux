# PROJECT_STATUS

*Last update: 2026-12-14. Phases 1–8 complete; Phase 9 deliverables produced. Verification work remains (see "Open verification items").*

## Phase tracker

| Phase | Description | Status |
|---|---|---|
| 1 | Research and architecture (`ARCHITECTURE.md`) | ✅ |
| 2 | Documentation foundation (README, SUMMARY, CONTRIBUTING, LICENSE, skeletons, build) | ✅ |
| 3 | Core technical documentation: chapters 00–31 | ✅ (every chapter written; see open items) |
| 4 | Code implementation | ✅ |
| 5 | Audit toolkit (`lks-audit`, 158 checks) and sanity toolkit (`lks-sanity`) | ✅ |
| 6 | Laboratory validation | 🟡 compile/parse/unprivileged and QEMU/container validation done; no state-changing lab run end to end in a VM yet |
| 7 | Comparative analysis: 14 comparisons × 11 criteria | ✅ |
| 8 | Final review: glossary/bibliography merge, index, SUMMARY, link check (0 broken links) | ✅ |
| 9 | Final deliverables (Markdown, code, PDF, coverage report) | ✅ |

## Size

| Item | Amount |
|---|---|
| Documentation | 32 chapter directories, ~350 Markdown files, ~70,000 lines |
| Glossary / bibliography / index | 704 terms / 800 references in 10 categories / 1,801 index entries |
| Examples | ~24,600 lines of C, Rust, eBPF, Python, Go, Bash, nftables, SELinux, AppArmor, TOMOYO |
| Scripts, tools and tests | ~10,300 lines |
| Labs | 24 labs + VM provisioning, ~16,600 lines |
| Configs | 135 files (kernel fragments, ssh, pam, ima, fstab, containers, reference architectures A–J) |
| Repository total | ~167,000 tracked lines |

## Workstreams and validation summary

Details, commands and outputs are in `status/validation-<WS>.md`.

| WS | Chapters | What was actually validated | Not validated |
|---|---|---|---|
| A | 01–03 | `check-kconfig.sh` and `attack-surface-inventory.sh` run unprivileged (shellcheck clean); hardened fragments merge with 0 failures; ch02 function names grepped against v7.4-rc6; 77 bibliography URLs return HTTP 200 | Booting a hardened kernel |
| B | 04–07 | Landlock sandboxer 12/12; 7 AppArmor profiles parse with 3.0.4 (+3 for 4.x with 4.1); 7 SELinux modules build against refpolicy; TOMOYO policy checker reports 0 errors; owner notes verified claim by claim (04 verification log); BPF LSM programs pass the real 6.8 verifier (QEMU) after a lead fix | Policy enforcement at runtime; `webctr.cil`; Landlock ABI ≥ 5 |
| C | 08, 09, 13 | seccomp examples 9/9 (GCC and Clang, `-Werror`); libseccomp variants; capability demos in user namespaces; `mitigations-report.sh`; two profiles (custom daemon, container baseline) run under Docker | nginx/PostgreSQL/Unbound/sshd profiles against the real daemons |
| D | 10–12 | eBPF objects pass the real verifier in a QEMU guest on the host kernel, with 77/77 functional tests; Rust XDP loaders drop packets in the guest; 8 nftables rulesets validate 8/8 and pass functional tests 20/20 (after SYNPROXY fixes); Python tests pass | tracefs/bpftrace recipes, BCC, the eBPF crate of the Aya example |
| E | 14–15 | 10 C modules: `W=1` with 0 diagnostics, `checkpatch --strict` 0 errors/0 warnings; 21 CVEs checked against NVD; `driver-audit.sh` | Rust modules (the host kernel has no `CONFIG_RUST`); sparse/smatch/Coccinelle; loading any module |
| F | 16–20 | systemd units pass `verify` on 249/257 and run in Debian 13 (exposure 0.9–1.6); sshd tested live (certificates, revocation, SFTP chroot); PAM tested with pamtester; ELF hardening demos; ns demos | FIDO2/U2F, authselect on RHEL, CET, arm64, systemd IP firewall directives |
| G | 21–22 | `lks-audit`: 158 checks, Bash/Python parity, pytest 25/25, CLI 15/15, Go vet/test, cargo test, C helper; 8 distribution containers with 0 errors | The refusal path of `remediate.sh --apply` (permission guard; checked by code review only) |
| H | 23–26, labs | shellcheck clean; VM guard refuses state changes on bare metal (76 runs + 25 cleanups refused); KVM smoke test (Debian 13, Secure Boot, TPM, AppArmor+TOMOYO) | State-changing lab steps end to end; lab 4 policy module |
| I | 31 | `enforcer` LSM patches apply to 6.12.121 (tarball signature-checked), `checkpatch` 0/0/0, build with GCC and Clang `W=1`, vmlinux/bzImage build; 4 kmods build on 6.8 and 6.12; BPF policy engine passes the real 6.8 verifier (lead run) | Booting `enforcer`; the Aya port (needs rustc ≥ 1.98 nightly); bpftrace |
| J | 30 | `lks-sanity` run unprivileged (and in Debian 13); 53 harness tests; the VM guard refuses on bare metal | kselftest/LTP inside a VM (virtme-ng not installed) |

## Coverage matrix (SPEC sections)

Legend: ✅ done · 🟡 partial · ⛔ not possible on the lab host (reason).

| SPEC § | Topic | Doc | Code | Compiled/parsed | Tested | Sources cited |
|---|---|---|---|---|---|---|
| 2 | Principles | ✅ | — | — | — | ✅ |
| 3 | Distributions | ✅ | ✅ detect.sh | ✅ | ✅ 8 distros | ✅ (303 VERIFY) |
| 4 | Kernel architecture, attack surface, CONFIG_* | ✅ | ✅ | ✅ | ✅ | ✅ |
| 5 | LSM / SELinux / AppArmor / TOMOYO | ✅ | ✅ | ✅ | 🟡 parse only | ✅ |
| 6 | Hardening projects | ✅ | — | — | — | ✅ (LKPP: no authoritative source) |
| 7 | Memory safety | ✅ | ✅ | ✅ | ✅ report | ✅ |
| 8 | DAC/MAC/RBAC/capabilities | ✅ | ✅ | ✅ | ✅ | ✅ |
| 9 | Namespaces/cgroups | ✅ | ✅ | ✅ | ✅ | ✅ |
| 10 | seccomp | ✅ | ✅ | ✅ | ✅ | ✅ |
| 11 | Network/firewall | ✅ | ✅ | ✅ | ✅ QEMU + netns | ✅ |
| 12 | eBPF security | ✅ | ✅ | ✅ | ✅ verifier | ✅ |
| 13 | Drivers C / Rust | ✅ | ✅ | ✅ C / ⛔ Rust (no CONFIG_RUST) | 🟡 | ✅ |
| 14 | Tracing | ✅ | ✅ | ✅ | 🟡 | ✅ |
| 15 | User space | ✅ | ✅ | ✅ | ✅ containers | ✅ |
| 16 | Secure/Measured Boot | ✅ | ✅ | ✅ | 🟡 KVM smoke test | ✅ |
| 17 | Filesystems | ✅ | ✅ | ✅ | ✅ | ✅ |
| 18 | Containers/VMs | ✅ | ✅ | ✅ | ✅ | ✅ |
| 19 | Vulnerability management | ✅ | ✅ cve-check | ✅ | ✅ | ✅ |
| 20 | Audit toolkit | ✅ | ✅ | ✅ | ✅ | ✅ |
| 21 | Compliance | ✅ | ✅ | ✅ | 🟡 | 🟡 (77 UNVERIFIED control ids) |
| 22 | Reference architectures | ✅ | ✅ configs | ✅ | 🟡 | ✅ |
| 23 | Comparisons | ✅ | — | — | — | ✅ |
| 24–25 | Labs, build environment | ✅ | ✅ | ✅ shellcheck | 🟡 dry runs + KVM smoke | ✅ |
| 27 | TOC, index, glossary, bibliography | ✅ | ✅ doctools | ✅ | ✅ 0 broken links | — |
| owner | Test suites and sanity (30) | ✅ | ✅ | ✅ | ✅ | ✅ |
| owner | Implementation cookbook (31) | ✅ | ✅ | ✅ | 🟡 verifier only | ✅ |

## Open verification items

In `docs/` there are about **2,450 `[VERIFY]` markers** and **150 `[UNVERIFIED]` markers** (labs and examples carry more). Most of them concern version-of-introduction numbers, distribution package names, and post-2025 facts. They are counted per chapter below and listed per workstream in `status/validation-*.md`. They are deliberately visible instead of guessed.

| Chapter | VERIFY | UNVERIFIED |
|---|---|---|
| 25 distribution matrix | 286 | 21 |
| 10 network | 210 | 0 |
| 03 kernel hardening | 208 | 18 |
| 26 comparisons | 168 | 5 |
| 09 memory security | 144 | 0 |
| 17 Secure Boot | 143 | 1 |
| 12 tracing | 126 | 1 |
| 19 containers | 111 | 3 |
| 22 compliance | 51 | 77 |
| others | < 100 each | — |

## Corrections found during validation (selection)

- The owner's LSM notes: only SELinux, Smack and AppArmor are exclusive (TOMOYO has stacked since 5.1); LSM static calls arrived in 6.12, not 6.9; Falco does not use BPF LSM; Hornet is in linux-next, not merged in 7.4-rc6; no new LSM was added in 6.13–7.3.
- `lsm-02-exec-guard`: a `bool` rodata flag made the verifier reject the program. Fixed by using `__u32`.
- nftables SYNPROXY defects in three rulesets; seccomp `SECCOMP_IOCTL_NOTIF_SET_FLAGS` takes its flags by value; libseccomp 2.5.3 ignores conditional rules shadowed by unconditional ones.
- Kernel API facts from builds: `audit_log_untrustedstring()` is not exported; `no_llseek` was removed in 6.12.
- Distribution facts: `tomoyo-tools` is not in Debian 13; `ssg-debian` has no Debian 13 content; `ima_appraise=fix` is ignored under Secure Boot; TDX guest support arrived in 5.19.

## Next steps (recommended)

1. Run the state-changing labs end to end in disposable VMs (`labs/common/`), starting with 3/4 (SELinux), 7 (TOMOYO), 13 (XDP), 18 (nftables) and 21 (IMA/EVM).
2. Build a `CONFIG_RUST=y` kernel in a VM and compile `examples/rust/kernel/`; boot the `enforcer` LSM kernel and run `examples/c/lsm-demo-intree/tests/vm-selftest.sh`.
3. Work down the `[VERIFY]` list, starting with docs/25 and docs/22 (compliance control ids).
4. Install sparse/smatch/Coccinelle/bpftrace/virtme-ng in a lab VM and complete the static-analysis and kselftest runs.
