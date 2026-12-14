# Validation log — workstream J (docs/30-testing-and-sanity-checks)

Host: Ubuntu 22.04.5 LTS, kernel 6.8.0-149-generic x86_64, uid 1000 (groups include adm, kvm, docker), no sudo or root used.
Dates: 2026-12-10 to 2026-12-14. ShellCheck 0.11.0.

## 1. Static checks

```
$ shellcheck -x scripts/sanity/lks-sanity tests/sanity/*.sh
(no output)  exit 0
$ bash -n scripts/sanity/lks-sanity   -> ok
```

## 2. Test harness

```
$ tests/sanity/run-tests.sh
    TAP version 13
    ok 1 - bash -n parses lks-sanity
    ok 2 - shellcheck clean (lks-sanity + tests/sanity/*.sh)
    ok 3 - --help exits 0
    ok 4 - --help lists subcommands
    ok 5 - --version exits 0
    ok 6 - --version prints version
    ok 7 - no subcommand -> exit 64
    ok 8 - unknown subcommand -> exit 64
    ok 9 - unknown option -> exit 64
    ok 10 - two subcommands -> exit 64
    ok 11 - bad --format -> exit 64
    ok 12 - decode-taint non-integer -> exit 64
    ok 13 - taint 0 -> no flags
    ok 14 - taint 4097 -> P+O (bits 0,12)
    ok 15 - taint 128 -> D is FAIL
    ok 16 - taint 512 -> W is WARN
    ok 17 - taint 524288 -> J (bit 19, fwctl)
    ok 18 - taint 262144 -> N (test)
    ok 19 - bit 20 (unknown) flagged for review
    ok 20 - all 20 bits decode in order
    ok 21 - clean kernel fixture -> exit 0
    ok 22 - clean fixture: taint PASS
    ok 23 - clean fixture: vulns PASS
    ok 24 - clean fixture: empty log PASS
    ok 25 - oops fixture -> exit 2 (FAIL)
    ok 26 - oops fixture: taint FAIL with D and W
    ok 27 - oops fixture: log triage counts oops
    ok 28 - oops fixture: log triage counts fs error
    ok 29 - oops fixture: log triage counts i/o error
    ok 30 - oops fixture: log triage counts OOM
    ok 31 - vulnerable fixture -> exit 1 (WARN)
    ok 32 - vulnerable fixture: cpu_vulns WARN
    ok 33 - oom counter -> WARN
    ok 34 - HardwareCorrupted > 0 -> FAIL
    ok 35 - hardware FAIL -> exit 2
    ok 36 - EDAC corrected errors -> WARN
    ok 37 - AER correctable errors -> WARN
    ok 38 - sysctl drift detected
    ok 39 - sysctl baseline match -> PASS
    ok 40 - unreadable kernel log -> SKIPPED (needs root)
    ok 41 - JSON output parses and is consistent
    ok 42 - JSON mode keeps exit code
    ok 43 - --skip removes kernel.taint
    ok 44 - --skip of the failing checks -> exit 0
    ok 45 - smartctl check -> SKIPPED (needs root) when unprivileged
    ok 46 - live 'kernel --quick' exits 0/1/2 (got 0)
    ok 47 - live run left no files in TMPDIR or the working directory
    ok 48 - dpkg --verify: md5 mismatch counted, 50-style paths not
    ok 49 - dpkg --verify: Permission denied counted as unreadable
    ok 50 - kselftest-in-vm.sh refuses to run on bare metal (exit 3)
    ok 51 - kselftest-in-vm.sh --help exits 0
    ok 52 - ltp-in-vm.sh refuses to run on bare metal (exit 3)
    ok 53 - ltp-in-vm.sh --help exits 0
    1..53
    # all 53 passed
```

## 3. lks-sanity, unprivileged, on the lab host (full run, text)

```
$ scripts/sanity/lks-sanity --no-color all
lks-sanity 1.0.0  subcommand=all  distro=ubuntu 22.04 (debian)  pkg=dpkg  kernel=6.8.0-149-generic  euid=1000

[kernel]
  INFO    kernel.version             kernel 6.8.0-149-generic (x86_64)
  INFO    kernel.taint               kernel tainted: 4097 [PO]
  INFO    kernel.log                 kernel log: segfault=1
  PASS    kernel.cpu_vulns           17 CPU vulnerability entries: all 'Not affected' or 'Mitigation'
  INFO    kernel.security_state      LSMs=lockdown,capability,landlock,yama,apparmor lockdown=integrity module.sig_enforce=Y
  PASS    kernel.oom                 no OOM kills since boot
  PASS    kernel.psi                 pressure stall (PSI): cpu: some avg10=0.02 avg300=0.18; memory: some avg10=0.00 avg300=0.00; io: some avg10=4.14 avg300=2.11
  SKIPPED kernel.sysctl_drift        SKIPPED: no --baseline FILE given

[hardware]
  PASS    hw.edac                    EDAC: 0 CE / 0 UE on 2 controller(s)
  PASS    hw.pcie_aer                PCIe AER: no errors on 6 AER-capable devices
  PASS    hw.memory_poison           no poisoned memory pages (HardwareCorrupted: 0 kB)
  SKIPPED hw.ras                     SKIPPED: neither rasdaemon nor mcelog installed
  PASS    hw.thermal                 12 thermal zones; hottest thermal_zone8(TCPU) at 86 C
  SKIPPED hw.smart                   SKIPPED (needs root): smartctl opens block devices with SG_IO/NVMe admin commands

[services]
  WARN    services.state             systemd state: degraded (at least one unit failed)
  WARN    services.failed_system     failed system units: 3
  WARN    services.failed_user       failed user units: 2
  INFO    services.journal_errors    95 journal entries at priority err or higher this boot (journalctl -b -p err)
  SKIPPED services.coredumps         SKIPPED: coredumpctl not installed
  INFO    services.boot_time         Startup finished in 25.826s (kernel) + 15.467s (userspace) = 41.293s 

[packages]
  PASS    packages.dpkg_audit        dpkg --audit: no broken packages
  FAIL    packages.verify            dpkg --verify: 5 non-conffile checksum mismatch(es), 10 missing file(s), 12 modified conffile(s); 71 path(s) unreadable unprivileged (re-run as root for full coverage)
  PASS    packages.reboot_required   running kernel's modules are installed; no reboot flag

[userspace]
  PASS    fs.readonly                no block-backed filesystem is mounted read-only
  PASS    fs.errors                  ext4/btrfs error counters are zero (2 counters)
  WARN    fs.space                   filesystems >= 90% full: /=91% 
  PASS    time.sync                  clock synchronized (timedatectl NTPSynchronized=yes, NTP service=yes)

Summary: PASS=12 WARN=4 FAIL=1 INFO=6 SKIPPED=4  -> exit 2
Command exited with non-zero status 2
elapsed=121.32s
exit=2
jexit=1
json-valid
```

Details (from `-v`, trimmed, recorded 2026-12-10): the failed system units were a network mount, `iptables-restore.service` and a snap agent. The `dpkg --verify` mismatches are `/usr/bin/7za` and `/usr/bin/7zr` (replaced outside dpkg) and files of a self-updating endpoint agent in `/opt`. The missing files belong to a vendor package under `/opt` and to a removed nautilus extension. The journal errors are summarized by identifier only (sudo, libvirtd, thermald, systemd, …). Earlier runs during heavy parallel load reported `hw.thermal WARN` (TCPU 97–98 °C against a critical trip of 110 °C). That is a true finding, and the thermal check was redesigned to use the zones' trip points after the first version flagged the CPU package temperature with a fixed threshold.

JSON mode: `scripts/sanity/lks-sanity --json --quick all` gave exit 1 (dpkg --verify skipped by --quick) and `python3 -m json.tool` accepted the output.

`--quick` runtime: about 1 s. Full runtime: 121–203 s, dominated by `dpkg --verify`.

## 4. lks-sanity in a disposable Debian 13 container (docker, uid 1000)

Container `lks-sanity-j-test` (image `debian:trixie`, already present locally). Scripts were copied in with `docker cp`, and the container was removed afterwards with `docker rm`. No images were pulled or removed and nothing was pruned.

```
distro=debian 13 (debian)  pkg=dpkg
kernel.log         SKIPPED (needs root): kernel log not readable (dmesg_restrict=1 and no journal access …)
services.systemd   SKIPPED: systemd is not PID 1
time.sync          SKIPPED: no timedatectl/chronyc …
Summary: PASS=10 WARN=1 FAIL=0 INFO=3 SKIPPED=7  -> exit 1
kselftest-in-vm.sh: refusing to run kernel tests here (virtualization detected: container:unknown).  guard_exit=3
```

## 5. VM helpers

```
$ systemd-detect-virt            -> none
$ tests/sanity/kselftest-in-vm.sh run --ksft-dir /nonexistent
kselftest-in-vm.sh: refusing to run kernel tests here (virtualization detected: none).   rc=3
$ tests/sanity/ltp-in-vm.sh vng --dry-run
ltp-in-vm.sh: virtme-ng (vng) not found   rc=2
```

**Not run:** an end-to-end kselftest or LTP execution in a VM. virtme-ng is not packaged for Ubuntu 22.04, and installing it (pip) or building a test kernel and LTP was out of scope for a no-host-modification run. The `build` and `vng` modes are therefore validated only by shellcheck, `--help` and the error paths. No stress, fuzzing or destructive test was run on the host.

## 6. Fact verification (sources)

- Kernel tree: a blobless shallow clone of torvalds/linux at 7.4-rc6, kept in the session scratchpad outside the repository and deleted at the end. Files checked: `tools/testing/selftests/Makefile` (TARGETS), `run_kselftest.sh` (usage), `Documentation/dev-tools/{kselftest,kunit/run_wrapper,kasan}.rst`, `Documentation/admin-guide/tainted-kernels.rst` and `kernel/panic.c` (20 taint flags, J = fwctl), `security/{Kconfig,apparmor/Kconfig,landlock/Kconfig,ipe/Kconfig}` and `.kunitconfig` files (the AppArmor, Landlock, IPE and commoncap KUnit suites exist; there is no SELinux/Smack/TOMOYO/Yama KUnit suite), `lib/Kconfig.{kasan,kmsan,kcsan,kfence,ubsan,debug}`, `mm/Kconfig.debug`, `arch/{x86,arm64,s390,powerpc,riscv,loongarch}/Kconfig` (sanitizer arch support), the top-level `Makefile` (clang-analyzer, checkstack, kselftest-merge, C=1/2, W=), `Documentation/fault-injection/fault-injection.rst`, `Documentation/admin-guide/mm/slab.rst` and `kernel-parameters.txt` (`slab_debug`, legacy `slub_debug`), `tools/testing/kunit/qemu_configs/`.
- LTP: `README.rst`, `doc/users/quick_start.rst`, the `runtest/` listing; kirk `libkirk/main.py` (options); PyPI kirk 4.2.0.
- virtme-ng: `README.md` and `virtme_ng/run.py` (`--run`, `--user`, `--rwdir`, `--memory`, `--cpus`, `--exec`); PyPI 1.42.
- Packages: the Repology API v1 (about 55 projects), Debian madison for trixie binaries (afl++, openscap-scanner, zfsutils-linux, linux-perf, virtme-ng, trinity, rasdaemon, kdump-tools …; mcelog, smatch and honggfuzz are absent), Fedora mdapi rawhide (kernel-selftests-internal, virtme-ng, tmt, rpminspect, american-fuzzy-lop …; trinity, xfstests, kvm-unit-tests and honggfuzz are absent), archlinux.org JSON. Debian's last `ltp` package was in squeeze.
- Bibliography URLs: the docs.kernel.org, LKFT, CKI, KernelCI, lkp-tests, stress-ng, kvm-unit-tests, blktests, trinity and syzbot URLs were checked and returned HTTP 200.

## 7. Open [VERIFY] items (summary)

- First releases: taint J (≈ 6.15), the AER sysfs counters (≈ 4.17), the AppArmor/Landlock KUnit suites, the `slub_debug`→`slab_debug` rename (≈ 6.9), `SECURITY_COMMONCAP_KUNIT_TEST`, `KSFT_BUILD_REPORT`, Landlock `audit_test`/`tsync_test`.
- Package names: RHEL 10 selftests package; perf on Gentoo/Alpine/NixOS; virtme-ng on SUSE/nixpkgs; edac-utils and memtester on openSUSE; sparse outside Debian/Fedora/Arch; Fedora `american-fuzzy-lop` = AFL++; the Debian libFuzzer package.
- Tool syntax: `apk audit` flags and letters; the systemd mkosi integration-test invocation; the rpminspect profile path; kirk `--sut qemu` parameters; mkosi CLI spelling; `fsck.f2fs --dry-run`; the trinity root behavior (`--dangerous`); stress-ng `security` class membership; the `dmsetup status` verity corruption flag; whether KASAN sets a taint bit.
- The IPE KUnit run command (exact Kconfig dependency set); minimum compiler versions for the sanitizers.
