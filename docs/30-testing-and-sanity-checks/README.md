# 30 — Test Suites and Sanity Checks (Kernel and User Space)

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (notes for 7.x marked; selftest targets and KUnit suites checked against mainline 7.4-rc6) · **Distributions:** Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10 and Fedora 43, SLES 15 SP6/openSUSE Tumbleweed, Arch, Gentoo, Alpine, Void, NixOS ·
> **Tools:** kselftest and KUnit (in-tree), LTP with kirk, syzkaller, virtme-ng ≥ 1.x, stress-ng, fio, smartmontools, rasdaemon, ShellCheck 0.11 · **Architectures:** x86_64, ARM64 (with arch-specific items marked) · **Maturity:** production practice (sanity checks) / developer tooling (sanitizers, fuzzers) ·
> **Verified:** 2026-12-10 against the torvalds/linux tree (7.4-rc6), docs.kernel.org, the LTP, kirk and virtme-ng repositories, and Repology/Debian/Fedora/Arch package indexes

*Owner addition (2026-12-10): "detail all the test suites and sanity checks of a Linux system, user space and kernel".*

## Contents

| § | File | Scope |
|---|---|---|
| 30.0 | this page | Overview, the testing pyramid, quick start, security analysis, verification log |
| 30.1 | [Kernel test suites](30.1-kernel-test-suites.md) | kselftest, KUnit, LTP, syzkaller/syzbot, trinity, 0-day, KernelCI, LKFT, CKI, ktest.pl, fstests, blktests, kvm-unit-tests, `perf test`, radix-tree, torture tests, dm/verity, ima-evm-utils, TPM |
| 30.2 | [Kernel dynamic and static checking](30.2-kernel-dynamic-and-static-checking.md) | lockdep, KASAN, KMSAN, KCSAN, KFENCE, UBSAN, kmemleak, DEBUG_PAGEALLOC, SLUB debug, fault injection, KCOV, lockup detectors; sparse, smatch, Coccinelle, checkpatch, clang-analyzer, W=1/W=2, objtool, checkstack, decode_stacktrace, kdump/crash |
| 30.3 | [Boot and runtime kernel sanity](30.3-boot-and-runtime-kernel-sanity.md) | Taint decoding, dmesg triage, CPU vulnerabilities, module signing, lockdown, LSMs, sysctl drift, RAS (rasdaemon/mcelog/EDAC), SMART/NVMe, memory testers, stress-ng, fio verify, perf health, time sync |
| 30.4 | [User-space test suites and sanity](30.4-userspace-test-suites-and-sanity.md) | Package integrity per package manager, glibc and systemd test suites, distribution QA frameworks, service sanity, filesystem checks, network sanity, security sanity tools, binary hardening checks, sanitizers and fuzzers |
| 30.5 | [Test strategy](30.5-test-strategy.md) | Layered test plan, test matrix, reproducible VM harness, triage and bisection, flaky-test management |
| 30.6 | [The lks-sanity toolkit](30.6-lks-sanity-toolkit.md) | `scripts/sanity/lks-sanity`, `tests/sanity/` harness, `kselftest-in-vm.sh`, `ltp-in-vm.sh`, recorded results on the lab host |

## Overview

"Testing" a Linux system covers three different questions, and the tools differ for each:

1. **Is the code correct?** Functional and regression suites: kselftest, KUnit, LTP, fstests, the glibc and systemd suites, distribution autopkgtests. They run against a kernel or package *under test*, normally in a VM, and they are allowed to break it.
2. **Is the code robust against hostile or unexpected input?** Fuzzers and sanitizers: syzkaller with KASAN/KCOV in the kernel, libFuzzer/AFL++/honggfuzz with ASan/UBSan in user space. They exist to make the system crash. **They are lab-only by construction.**
3. **Is this running system healthy right now?** Sanity checks: taint flags, kernel log triage, hardware error counters, failed units, package integrity, filesystem error state, clock synchronization. They are read-only and are safe to run in production. This is what [`lks-sanity`](30.6-lks-sanity-toolkit.md) automates.

Security work needs all three. A hardening change (a new seccomp filter, an LSM policy, `lockdown=confidentiality`, a `CONFIG_*` flip from [chapter 03](../03-kernel-hardening/README.md)) is only "done" when (1) the relevant selftests still pass, (2) nothing regresses under the sanitizer kernel, and (3) the deployed fleet shows no new taint, WARN or failed units.

### Boundaries with other chapters

| Topic | Where |
|---|---|
| Security *posture* checks, scoring, compliance mapping (`scripts/audit/lks-audit`) | [21 — Audit](../21-audit/README.md), [22 — Compliance](../22-compliance/README.md) (workstream G) |
| Build environment, toolchains, building syzkaller and sanitizer kernels | [24 — Laboratories](../24-laboratories/README.md) (workstream H) |
| KASAN/KFENCE as *exploit mitigations* in production | [09 — Memory security](../09-memory-security/README.md) |
| BPF verifier internals | [11 — eBPF](../11-ebpf/README.md) |
| This chapter | Functional, regression, robustness, sanitizer and health checks, and how to run them safely |

### The test pyramid for a Linux system

```mermaid
flowchart TB
  subgraph LAB["Disposable VM / lab only"]
    F["Fuzzing<br/>syzkaller · trinity · AFL++ · libFuzzer · honggfuzz"]
    S["Sanitizer kernels and binaries<br/>KASAN · KMSAN · KCSAN · UBSAN · lockdep · ASan/TSan/MSan"]
    I["Integration and system suites<br/>LTP · fstests · blktests · kvm-unit-tests · systemd TEST-* · autopkgtest · openQA"]
    U["Unit and self tests<br/>KUnit · kselftest · glibc make check · meson test"]
    ST["Static analysis<br/>sparse · smatch · Coccinelle · clang-analyzer · checkpatch · W=1"]
  end
  subgraph PROD["Production-safe, read-only"]
    H["Health and sanity checks<br/>taint · dmesg triage · RAS/EDAC/AER · SMART · failed units · package verify · fs error state · time sync<br/>(lks-sanity)"]
  end
  ST --> U --> I --> S --> F
  F -. "regressions found become new unit/selftests" .-> U
  I --> H
```

### Safety classes used in this chapter

| Marker | Meaning | Examples |
|---|---|---|
| *(none)* | Read-only, safe on production | `lks-sanity`, `systemctl --failed`, `dpkg --verify`, reading `/proc/sys/kernel/tainted` |
| `[ROOT REQUIRED: …]` | Needs privilege but changes nothing | `smartctl -H`, `ras-mc-ctl --summary`, `rpm -Va` with full coverage |
| `[LAB ONLY]` | Changes kernel or system state, can crash, corrupt or hang | kselftest, LTP, syzkaller, trinity, stress-ng, fault injection, rcutorture, memtester, `fio` writes, KASAN kernels |

## Quick start

```bash
# 1. Production-safe health check (unprivileged; read-only)
scripts/sanity/lks-sanity all              # text; exit 0 / 1 (WARN) / 2 (FAIL)
scripts/sanity/lks-sanity --json --quick all > sanity.json
scripts/sanity/lks-sanity decode-taint "$(cat /proc/sys/kernel/tainted)"

# 2. Kernel selftests in a throw-away VM (virtme-ng boots the kernel you built)
tests/sanity/kselftest-in-vm.sh build --kernel-src ~/src/linux --targets "seccomp landlock lsm"
tests/sanity/kselftest-in-vm.sh vng   --kernel-src ~/src/linux --targets "seccomp landlock lsm"

# 3. LTP in a throw-away VM
tests/sanity/ltp-in-vm.sh build --prefix ~/ltp-install
tests/sanity/ltp-in-vm.sh vng --prefix ~/ltp-install --suites "syscalls cve"

# 4. Self-test of the toolkit itself
tests/sanity/run-tests.sh                   # TAP output, 53 tests
```

## Security analysis

**What testing protects.** Regression suites (kselftest `seccomp`, `landlock`, `lsm`, `bpf`; LTP `cve`, `capability`, `containers`) catch the re-introduction of known security bugs and verify that an enforcement mechanism still enforces after a kernel or configuration change. Sanitizer kernels and fuzzers find *new* memory-safety and concurrency bugs before attackers do: syzbot alone has reported thousands of kernel bugs since 2017. Sanity checks give an operator early signals of compromise or instability: an unexpected `E` (unsigned module) or `O` taint, a `WARN` in the kernel log, a modified binary in `dpkg --verify`.

**What testing does not protect.** Passing tests prove only the absence of the bugs the tests look for. Specifically:

- A clean `dpkg --verify` / `rpm -Va` does not prove that the system is not compromised: an attacker with root can modify the package database, and the database itself is not signed per file. Use IMA appraisal or dm-verity ([chapter 17](../17-secure-boot/README.md)) and offline AIDE databases for tamper evidence.
- Taint flags can be *cleared* only by rebooting, but a rootkit with kernel write access can forge `/proc` output. Sanity checks from inside a compromised kernel are advisory.
- kselftests verify the documented ABI. They do not test your policy: a Landlock ruleset or a seccomp filter of your own needs its own tests (see the examples in [13 — seccomp](../13-seccomp/README.md) and [04 — LSM](../04-lsm/README.md)).
- Sanitizers find bugs only on executed paths. Coverage matters more than run time.

**Attack surface added by testing.** Debug kernels (`KASAN`, `KCOV`, `FAULT_INJECTION`, `DEBUG_FS`) expose interfaces such as `/sys/kernel/debug/kcov` and `fail_function/inject` that must never reach production. The test runners themselves often need root. Run them in VMs whose disks are discarded afterwards.

## Distribution notes

- **Debian/Ubuntu**: `ltp` is **not packaged** (the last Debian package was in squeeze, 2011 `[HISTORICAL]`); build it from source. `virtme-ng` is packaged in Ubuntu 24.04 and Debian 13, not in Ubuntu 22.04 (use `pip install virtme-ng`). `debsums` and `dpkg --verify` both exist. Unprivileged `dpkg --verify` cannot read root-only files (it reports `missing … (Permission denied)`).
- **RHEL/Fedora**: kernel testing upstream of RHEL runs in CKI. `tmt` and `rpminspect` are in Fedora and EPEL 10. `mcelog` is still packaged for RHEL 10/CentOS Stream 10, but `rasdaemon` is the recommended RAS daemon.
- **SUSE**: openSUSE Tumbleweed packages `xfstests` and `blktests` (the only family in our matrix that does). openQA is the SUSE release gate.
- **Arch**: `pacman -Qkk` needs the mtree files shipped in the packages; packages without them only get existence checks.
- **Gentoo**: tests are enabled per package with `FEATURES=test` (and the `test` USE flag). `qcheck` (portage-utils) or `equery check` (gentoolkit) verify installed files.
- **Alpine**: `apk audit` lists files that differ from the package database. `abuild check` runs a package's `check()` function.
- **NixOS**: `nix-store --verify --check-contents` re-hashes store paths. NixOS VM tests (`nixosTest` / `pkgs.testers.runNixOSTest`) are the distribution's integration suite.

## Verification log

| Claim | Source | Result |
|---|---|---|
| Selftest target names (seccomp, landlock, lsm, capabilities, bpf, net, net/netfilter, mm, x86, arm64, tpm2, kexec, ftrace, lkdtm, …) | `tools/testing/selftests/Makefile` `TARGETS +=` lines, torvalds/linux at 7.4-rc6 | Confirmed |
| `run_kselftest.sh` options `-s -p -t -S -c -l -d -f -n -o` | `tools/testing/selftests/run_kselftest.sh` usage() | Confirmed |
| KUnit security suites: AppArmor (`SECURITY_APPARMOR_KUNIT_TEST`, `.kunitconfig`), Landlock (`SECURITY_LANDLOCK_KUNIT_TEST`, `.kunitconfig`), IPE (`SECURITY_IPE_KUNIT_TEST`), commoncap (`SECURITY_COMMONCAP_KUNIT_TEST`) | `security/*/Kconfig`, `security/Kconfig` at 7.4-rc6 | Confirmed; no SELinux, Smack, TOMOYO or Yama KUnit suite exists in that tree |
| Taint bits 0–19 and letters, bit 19 = `J` (fwctl) | `Documentation/admin-guide/tainted-kernels.rst`, `kernel/panic.c` `taint_flags[]` | Confirmed |
| KUnit `--arch` QEMU configs (x86_64, arm64, riscv, s390, …) | `tools/testing/kunit/qemu_configs/` | Confirmed |
| KMSAN on x86_64 and s390 only; KASAN SW/HW tags on arm64 only | `select HAVE_ARCH_KMSAN` / `HAVE_ARCH_KASAN_{SW,HW}_TAGS` in `arch/*/Kconfig` | Confirmed |
| LTP runner is kirk (`kirk -f syscalls`), runltp kept | LTP `doc/users/quick_start.rst`, LTP tree `runltp`, kirk `libkirk/main.py` | Confirmed |
| LTP `runtest/` contains `cve`, `capability`, `containers`, `controllers`, `ima`, `smack`, `syscalls` | LTP GitHub tree listing | Confirmed |
| virtme-ng options `--run`, `--user`, `--rwdir`, `--memory`, `--cpus`, `--exec` | virtme-ng `virtme_ng/run.py` | Confirmed |
| Package names | Repology API, sources.debian.org, mdapi.fedoraproject.org, archlinux.org JSON | Per-table; gaps marked |
| `lks-sanity` runs unprivileged on Ubuntu 22.04 / 6.8 and in a Debian 13 container | Local runs, see [30.6](30.6-lks-sanity-toolkit.md) and `status/validation-J.md` | Done |

Open `[VERIFY]` items are listed at the end of each section file.

## References

- Kernel documentation: *Kernel Testing Guide* (`Documentation/dev-tools/testing-overview.rst`), *Kernel self-test* (`kselftest.rst`), *KUnit*, *Tainted kernels*. <https://docs.kernel.org/dev-tools/testing-overview.html>
- LTP: <https://github.com/linux-test-project/ltp>, kirk: <https://github.com/linux-test-project/kirk>
- syzkaller: <https://github.com/google/syzkaller>, syzbot dashboard: <https://syzkaller.appspot.com/>
- virtme-ng: <https://github.com/arighi/virtme-ng>
- KernelCI: <https://kernelci.org/>, LKFT: <https://lkft.linaro.org/>, CKI: <https://cki-project.org/>
- Full list: [`docs/28-bibliography/fragments/30.md`](../28-bibliography/fragments/30.md)
