# Validation log — workstream G (SPEC §19, §20, §21)

*Host: Ubuntu 22.04.5 LTS, kernel 6.8.0-149-generic (x86_64), bash 5.1, Python 3.10.12 (pytest 9.2),
Go 1.18.1, rustc/cargo 1.75.0, GCC 11.4, shellcheck 0.11.0. All runs unprivileged (uid 1000, no sudo).
Dates: 2026-12-10 (toolkit runs) and 2026-12-14 (tests, companions, containers, CVE tooling).*

Nothing in this log modified the host. `scripts/hardening/remediate.sh --apply` was **never executed**.
One attempt to run it, intended only to exercise its refusal path, was blocked by the session's
permission guard. It was not retried, and the refusal logic is verified by code review only.

## 1. Deliverables

| Path | What | Status |
|---|---|---|
| `scripts/audit/lks-audit`, `lib.sh`, `kernel.sh`, `system.sh`, `catalog.psv` | Bash launcher, library, modules, 158-check catalog | tested |
| `scripts/network/network-audit.sh` | Network module (standalone or sourced) | tested |
| `scripts/distribution/detect.sh` | Distribution/platform detection (library + `--json`) | tested on host + 8 containers |
| `scripts/reporting/render.sh` | Text/JSON/CSV renderers, score | tested |
| `scripts/audit/python/lksaudit/` (+ `schema/report.schema.json`) | Python twin, schema validator | tested (parity) |
| `scripts/audit/go/` (`lksdiff`) | Report summary / drift detection | vet + tests pass |
| `scripts/audit/rust/` (`lks-fsscan`) | Parallel SUID/SGID/WW/file-caps scanner | tests pass, run on host |
| `scripts/audit/c/` (`lks-procstatus`) | Caps / NoNewPrivs / seccomp decoder | built with strict flags, tested |
| `scripts/audit/tools/gen-catalog-md.py` | Generates docs/21-audit/21.2 | run |
| `scripts/hardening/remediate.sh` | Remediation planner (dry-run default) | dry-run tested only |
| `scripts/kernel/cve-check.py`, `cve-check.sh` | Kernel CVE lookups (OSV, vulns.git, NVD, EPSS, KEV, distro tools) | tested live (network) |
| `tests/audit/fixtures.py`, `test_lksaudit.py`, `test_cli.sh` | Unit, parity, CLI tests | pass |
| `docs/21-audit/` (README, 21.1–21.7), `docs/22-compliance/` (README, 22.1–22.5) | Documentation | written |
| `docs/27-glossary/fragments/21-22.md`, `docs/28-bibliography/fragments/21-22.md` | Fragments | written |

## 2. Static analysis and unit tests (2026-12-14)

```text
$ shellcheck -x scripts/audit/lks-audit scripts/audit/*.sh scripts/network/*.sh scripts/reporting/*.sh \
      scripts/distribution/*.sh scripts/hardening/remediate.sh scripts/kernel/cve-check.sh tests/audit/test_cli.sh
shellcheck: 0 findings (12 files)
$ python3 -m py_compile scripts/audit/python/lksaudit/*.py scripts/kernel/cve-check.py scripts/audit/tools/gen-catalog-md.py tests/audit/*.py
ok
$ python3 -m pytest tests/audit -q
25 passed, 1 warning in 5.00s          # warning comes from a third-party anyio pytest plugin, not from this code
$ tests/audit/test_cli.sh
15 passed, 0 failed
$ cd scripts/audit/go && gofmt -l . && go vet ./... && go test ./...
ok      lksdiff                          # gofmt: no files listed; go vet: no findings
$ cd scripts/audit/rust && cargo test --offline
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
$ RUSTFLAGS="-D warnings" cargo build --release --offline
    Finished release [optimized] target(s) in 13.53s
$ cargo clippy
error: no such command: `clippy`       # NOT AVAILABLE on this host (Ubuntu rustc 1.75 without clippy); -D warnings used instead
$ make -C scripts/audit/c test         # -Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=2 (GCC 11) -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now
json ok
nnp ok
```

Cargo network access was tested: `cargo fetch` of `libc 0.2` into a scratch `CARGO_HOME` worked.
The Rust tool still uses `std` only, so that it builds offline.

**Bugs found by the tests and fixed:**
1. `detect.sh: lks_detect_init()` ended with a false `[[ … ]] && …` under `set -e` when `--root`
   was used. Fixed with an `if`. Found by the parity test.
2. The CLI test expectations wrongly assumed the clean fixture exits 1. Corrected to 0.

## 3. Full toolkit run on the lab host (unprivileged)

```text
$ time scripts/audit/lks-audit -q -f json -o sh.json ; echo rc=$?
[*] lks-audit 1.0.0 on Ubuntu 22.04.5 LTS (family debian, apt), kernel 6.8.0-149-generic, privileged=false
[*] running unprivileged: root-only checks will be SKIPPED (needs root)
[*] score 75.8/100, coverage 91.0%, FAIL 43, SKIPPED 10
real 38.3s   rc=2
$ cd scripts/audit/python && time python3 -m lksaudit -f json -o py.json ; echo rc=$?
real 14.0s   rc=2
$ python3 -m lksaudit --validate sh.json   -> valid
$ python3 -m lksaudit --validate py.json   -> valid
bash {'total': 158, 'pass': 79, 'fail': 43, 'warn': 12, 'info': 9, 'skipped': 10, 'na': 5, 'error': 0, 'score': 75.8, 'coverage': 91.0, 'worst_failed_severity': 'high'}
py   {... identical ...}; per-check status differences: none
$ lksdiff diff sh.json py.json
score 75.8 -> 75.8 (+0.0), coverage 91.0% -> 91.0%
no status changes
0 regression(s), 0 improvement(s)        rc=0
$ lksdiff summary sh.json
score 75.8/100 coverage 91.0% | PASS 79 FAIL 43 WARN 12 INFO 9 SKIPPED 10 NA 5 ERROR 0
  FAIL high     SYS-021
  FAIL medium   KRN-020 KCF-017 KCF-027 SYS-012 SYS-013 SYS-022 SYS-031 SYS-040 SYS-060 SYS-070 SYS-071 NSC-001 NSC-007
  FAIL low      (29 items: low-severity sysctls, KSPP build options, SSH X11/MaxAuthTries, PAM faillock, hidepid, umask …)
```

**SKIPPED (needs root) on this host:** KRN-013 and KRN-014 (AppArmor profile list), KSC-006
(`bpf_jit_harden` is 0600), SYS-005 (shadow), SYS-050 and SYS-051 (sudoers 0440), NET-004 and
NET-005 (nft/iptables), NET-011 (bpftool). SYS-091 is also SKIPPED because it is opt-in with
`--deep`.
**N/A:** KRN-012 (no SELinux), KCF-014 and KCF-030 (ARM64 only), KCF-022 (`DEBUG_CREDENTIALS`,
kernel ≥ 6.7), KCF-028 (`DEVKMEM`, ≥ 5.13). This exercises the version gating required by
§20.4.

**False positives found on the first run and fixed before the final run:**
- SYS-080 reported `/etc/cron.daily/google-chrome mode 777`. That was the symlink's own mode;
  the check now uses `stat -L`.
- NET-002 flagged Docker veth interfaces as promiscuous. Bridge ports (`brport/`) are now
  reported as promiscuous by design.
- SYS-095 and NET-008 reported ERROR because of glob/pipefail aborts. Both are now guarded.
- KRN-013 and KRN-014 were WARN when unprivileged. They are now `SKIPPED (needs root)`, as §20.4
  requires.

## 4. Companion tools on the host

```text
$ target/release/lks-fsscan            # default roots, 16 threads, warm cache
# 1328 findings, 844036 entries scanned, 94 unreadable        real 1.02s  rc=1
      7 file_caps   15 sgid   35 suid   1219 world_writable   52 world_writable_dir_no_sticky
# same SUID/SGID (49 files), world-writable (1219) and non-sticky dirs (52) counts as bash SYS-010/012/013
$ find <same roots> -xdev -type f \( -perm -4000 -o -perm -2000 \) | wc -l    # one class only
49                                                              real 0.58s
$ ./lks-procstatus      -> bounding set 000001ffffffffff (41 caps, up to cap_checkpoint_restore), eff/prm empty, seccomp disabled
$ setpriv --no-new-privs ./lks-procstatus | grep no_new_privs   -> no_new_privs 1
```

The 1,219 world-writable files are under `/usr/local/Wolfram/…`, a third-party install. They are
a real finding on this host and not a tool error.

## 5. Remediation planner (dry-run only)

```text
$ scripts/hardening/remediate.sh --plan /tmp/…/plan.sh sh.json ; echo rc=$?
remediate: plan written to …/plan.sh (dry-run, nothing changed)
remediate: DRY-RUN — no change made. Re-run with --apply to execute (root, interactive).
rc=0
# plan: 12 sysctl lines (/etc/sysctl.d/99-lks-remediation.conf), 4 sshd lines (drop-in, Include + sshd -t guarded),
#       auditd install (apt) + enable, UMASK 027; MANUAL list: firewall, forwarding, one-way sysctls,
#       userns/io_uring, mount options, PAM, MAC, kernel rebuild options (KCF-*), taint investigation
```

`--apply` refusal conditions (root, TTY, host/kernel match, typed `APPLY <hostname>`, exit 5) were
reviewed in the code but **not executed** (see the note at the top).

## 6. Multi-distribution detection and audit in containers (2026-12-14)

Method:
- `docker run --rm --name lks-g-<img> --user 65534:65534 --network none -i <img>`, with the
  scripts streamed in as a tar archive on stdin.
- The Docker daemon cannot see the repository path, so bind mounts failed with "mkdir … file
  exists". openSUSE Leap has no `tar`, so it used `docker create` + `docker cp` + `start -a`,
  then `docker rm`.
- All `lks-g-*` containers were removed. No image was removed and no prune was run.
- Images pulled for this test: ubuntu:24.04, fedora:latest, rockylinux:9, almalinux:9,
  opensuse/leap:15.6, archlinux:latest and bash:5 (Alpine-based). debian:trixie was already
  present.

| Image | distro_id → family | pkg mgr | Checks | ERROR | Score | Coverage |
|---|---|---|---|---|---|---|
| debian:trixie | debian (Debian 13) → debian | apt | 158 | 0 | 73.3 | 61.3 % |
| ubuntu:24.04 | ubuntu (24.04.5 LTS) → debian | apt | 158 | 0 | 72.8 | 61.3 % |
| fedora:latest | fedora (Fedora 45) → rhel | dnf | 158 | 0 | 72.1 | 61.0 % |
| rockylinux:9 | rocky (9.9) → rhel | dnf | 158 | 0 | 72.7 | 61.7 % |
| almalinux:9 | almalinux (9.9) → rhel | dnf | 158 | 0 | 72.4 | 61.3 % |
| opensuse/leap:15.6 | opensuse-leap → suse | zypper | 158 | 0 | 71.9 | 60.8 % |
| archlinux:latest | arch → arch | pacman | 158 | 0 | 73.3 | 59.6 % |
| bash:5 | alpine (3.25.0) → alpine | apk | 158 | 0 | 74.6 | 59.7 % |

Inside containers:
- `init=container(bash)`, `virt=container:docker` and `lsm_list=unavailable` (securityfs is not
  mounted in the container), so the LSM checks are SKIPPED.
- Kernel checks describe the **host** kernel. This is why 21.5 says not to gate images on KRN/KSC/KCF.
- Not tested: Void, NixOS, Guix, Clear, Slackware, OpenWrt, Yocto, Buildroot, Android, ChromeOS.
  Detection for these is mapping logic only, marked [UNVERIFIED] in 21.1.

## 7. CVE tooling (network, read-only; only package/version/CVE ids sent, generic User-Agent)

```text
$ cve-check.py cve CVE-2024-1086
  not in vulns.git published/ (assigned by another CNA, or rejected); see NVD/OSV below
  NVD V31: 7.8 HIGH CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H (source cve-coordination@google.com)
  CWE: CWE-416
  assigner: cve-coordination@google.com, published 2024-01-31
  EPSS: 0.23926 (percentile 0.980) as of 2026-12-14
  CISA KEV: YES, added 2024-05-30, due 2024-06-20, ransomware use: Known
$ for k in 6.1.119 6.1.120 6.8.0 6.13.2 4.9; do cve-check.py cve CVE-2024-56614 --kernel $k; done   # kernel CNA record
  AFFECTED   — 6.1.119 >= introduced 4.18 and in no fixed branch range
  UNAFFECTED — 6.1.120 in [6.1.120, 6.1.*]
  AFFECTED   — 6.8.0 >= introduced 4.18 and in no fixed branch range (6.8 branch EOL upstream)
  UNAFFECTED — 6.13.2 in [6.13, *]
  UNAFFECTED — 4.9 in [0, 4.18)
$ cve-check.py kev-kernel | tail -1
33 Linux kernel entries in KEV catalog 2026.12.11
$ cve-check.py osv          (auto: Ubuntu:22.04:LTS, linux-signed-hwe-6.8 -> linux-hwe-6.8, 6.8.0-149.149~22.04.1)
OSV query: ecosystem=Ubuntu:22.04:LTS package=linux-hwe-6.8 version=6.8.0-149.149~22.04.1
  page 1: 89 record(s) so far (more pending)        # one page takes ~22 s server-side (timed with curl)
  page 2: 113 … page 3: 137 (stopped after 3 pages; --max-pages 3)
137+ OSV record(s) list linux-hwe-6.8 6.8.0-149.149~22.04.1 as affected in Ubuntu:22.04:LTS   rc=1  real 32.6s
# UBUNTU-CVE-* records = CVEs Ubuntu has not marked fixed for this package (many old "deferred/ignored" ones);
# OSV "affected" here is the distribution's view (backport-aware), not an exploitability verdict.
$ cve-check.py osv --ecosystem Debian:12 --package linux --version 6.1.66-1 --max-pages 5
10350 OSV record(s) list linux 6.1.66-1 as affected in Debian:12 (5 pages, truncated)   rc=1
```

**Bugs found and fixed:**
- The first OSV query used the signed-image source package (`linux-signed-hwe-6.8`) and returned
  0 records. `unsigned_source()` now maps signed packages to the indexed source package.
- An unbounded OSV pagination loop ran for more than 10 minutes, because a kernel package has
  hundreds of pages at ~22 s each. It is now capped by `--max-pages` (default 20), prints
  per-page progress, and marks results as truncated. UBUNTU-CVE records carry the CVE in
  `upstream`, not `aliases`, so the CVE column now falls back to that field.

## 8. Open [VERIFY] items

- Mainline version of the x86 `CONFIG_MITIGATION_*` renames (the host 6.8 config already has
  `MITIGATION_RETPOLINE` but not `MITIGATION_PAGE_TABLE_ISOLATION`; the catalog accepts both names).
- CIS section numbers come from ComplianceAsCode mappings of CIS v2.0.0. Current releases are
  Ubuntu 22.04 v3.0.0 and RHEL 9 v3.0.1, and the numbering may have shifted.
- STIG versions (RHEL 9 V2R10, Ubuntu 22.04 V2R8) per ComplianceAsCode; public.cyber.mil was not
  reachable.
- ANSSI R-titles come from the ComplianceAsCode mirror because the PDF is behind bot protection.
  Mappings ending in `?` are unverified.
- Common Criteria CC:2022 transition status; CVSS v3.1 publication month; EPSS v4 date (secondary
  sources only).
- Debian signed/unsigned kernel version pairing in `cve-check.py unsigned_source()`.
- Package names for Void (`libcap-progs`) and NixOS attributes in 21.3.
- From 21.6/21.7 (vuln-management docs):
  - CVSS 3.1 month; BOD 26-04 content; EPSS v4 date and API parameters.
  - A primary source for why the kernel CNA publishes no CVSS (cve.rst does not state it).
  - Livepatch: consistency model in 4.12, arm64 version, SUSE kGraft→klp release, KernelCare engine.
  - Distribution feed paths (Debian JSON, Red Hat CSAF/OVAL, SUSE); vulnix status; Gentoo kernel GLSAs.
  - CVE-2024-1086 UAF wording against the fix commit; total OSV record count for linux-hwe-6.8.
  - AF_XDP privilege prerequisite; zypper `--cve` syntax.
- From 22.x: the CIS v3.x renumbering; RHEL 10 FIPS workflow and package names; the usg profile list per
  Ubuntu release; the SSDF revision (800-218r1).

**Upstream vs. distribution verdict (documented in 21.7).** `cve-check.py cve CVE-2024-56614
--kernel 6.8.0` reports AFFECTED (upstream ranges; the 6.8 branch is EOL). Ubuntu's tracker shows
`linux-hwe-6.8` on jammy as "Fixed in 6.8.0-57.59~22.04.1", so the lab host (6.8.0-149) is fixed
by a backport. This is why the method trusts the distribution tracker over upstream version ranges
for vendor kernels.
