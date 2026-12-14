# Validation log — workstream F (chapters 16–20)

Lab host: Ubuntu 22.04.5, kernel 6.8.0-149-generic, systemd 249, OpenSSH 8.9p1, GCC 11.4, Clang 14, rustc 1.75, Docker. No sudo, no host configuration changes. Disposable Docker containers named `wsF-*` were used for tests that need root inside a container or newer packages (image `svs-test:trixie`, already present; nothing pulled). All `wsF-*` containers were removed; no image was removed or pruned.

Dates: 2026-12-10 (runs) and 2026-12-14 (finishing). Only commands that were actually run are listed.

## Chapter 16 — ELF hardening (`examples/c/elf-hardening`)

```console
$ make            # 7 binaries, -Wall -Wextra -Werror
$ make check
./elf-check.sh demo-plain demo-hardened demo-clang demo-clang-cfi demo-runpath rust-demo-default rust-demo-hardened
FILE                         PIE   RELRO    NX             CANARY  FORTIFY  CET        RPATH      RUNPATH    TEXTREL
demo-plain                   no    no       no(execstack)  no      0        none       -          -          no
demo-hardened                yes   full     yes            yes     4        IBT+SHSTK  -          -          no
demo-clang                   yes   full     yes            yes     4        IBT+SHSTK  -          -          no
demo-clang-cfi               yes   full     yes            yes     4        IBT+SHSTK  -          -          no
demo-runpath                 yes   full     yes            yes     4        IBT+SHSTK  -          ./lib      no
rust-demo-default            yes   full     yes            no      0        none       -          -          no
rust-demo-hardened           yes   full     yes            no      0        none       -          -          no
$ ./run-demo.sh   (trimmed)
### plain: two runs, main/global fixed (no PIE)
main        = 0x401340
main        = 0x401340
[exit status 0]
### hardened: two runs, everything moves (PIE)
main        = 0x5e620ac634a0
main        = 0x5a0ea87654a0
[exit status 0]
### plain, 64-byte copy into 16-byte buffer (silent corruption or SIGSEGV)
[exit status 139, killed by signal 11 (SEGV)]
### gcc hardened (FORTIFY=2 -> __strcpy_chk aborts)
*** buffer overflow detected ***: terminated
[exit status 134, killed by signal 6 (ABRT)]
### clang hardened (FORTIFY=3)
*** buffer overflow detected ***: terminated
[exit status 134, killed by signal 6 (ABRT)]
### clang CFI build, same input
*** buffer overflow detected ***: terminated
[exit status 134, killed by signal 6 (ABRT)]
### rust default: bounds-checked, refuses
refused: input of 64 bytes does not fit in 16
[exit status 1]
### rust default: u8 overflow wraps silently
255 + 1 = 0
[exit status 0]
### rust hardened: overflow-checks=on panics (panic=abort -> SIGABRT)
thread 'main' panicked at rust-demo/src/main.rs:43:21:
[exit status 134, killed by signal 6 (ABRT)]
### LD_PRELOAD is honored for a normal (AT_SECURE=0) execution
main        = 0x61ec7a9594a0
AT_SECURE   = 0
[exit status 0]
### gcc hardened: mistyped indirect call is NOT detected
indirect call through mistyped pointer returned 42
[exit status 0]
### clang -fsanitize=cfi: mistyped indirect call traps (SIGILL)
[exit status 132, killed by signal 4 (ILL)]
$ readelf -n demo-hardened | grep feature  ->  Properties: x86 feature: IBT, SHSTK
$ objdump -d demo-hardened | grep -c endbr64  ->  37
$ shellcheck elf-check.sh run-demo.sh  ->  clean
```

Fixed during testing: `rustc -C relro-level=full` is rejected by stable rustc 1.75 ("unknown codegen option: `relro-level`") and was removed. Not tested: setuid secure-execution (needs root), SHSTK enforcement (glibc 2.35), arm64.

## Chapter 16 — systemd units (`examples/systemd`)

Host, systemd 249, `systemd-analyze verify --man=no` (unprivileged):

```text
nginx.service:   Command /usr/sbin/nginx is not executable: No such file or directory   (nginx not installed: expected)
unbound.service: Command /usr/sbin/unbound(-checkconf,-control) is not executable      (expected)
example-daemon.service:57: Unknown key name 'RestrictFileSystems' in section 'Service', ignoring.   (systemd < 250)
backup-etc.service / .timer: no unit-specific findings
```

Container `wsF-systemd-test` (Debian 13, systemd 257 as PID 1, `--cap-add SYS_ADMIN`, seccomp/AppArmor unconfined for the container, private cgroupns, cgroupfs remounted rw; packages nginx, unbound, unbound-anchor, postgresql, openssh-server, python3 installed inside it):

```text
vendor  nginx.service    9.6 UNSAFE      vendor unbound.service 9.6 UNSAFE     vendor ssh.service 9.6 UNSAFE
--offline nginx/nginx.service                 1.5 OK
--offline unbound/unbound.service             1.6 OK
--offline example-daemon/example-daemon.service 0.9 SAFE (before PrivateUsers was commented out; 1.1 OK after)
--offline backup-job/backup-etc.service       0.9 SAFE
systemd-analyze verify (257): all five files clean
```

Runtime:

```text
nginx:     active; curl -> HTTP 200; reload_ok; workers: Uid 33, CapEff=CapAmb=0x400, NoNewPrivs 1, Seccomp 2
           extra "listen 8081" -> nginx: [emerg] bind() to 0.0.0.0:8081 failed (1: Operation not permitted)
unbound:   1st try 226/NAMESPACE (ExecPaths= /usr/sbin/unbound-anchor missing) -> fixed with "-" prefix
           then active; dig example.org OK; dnssec-failed.org -> SERVFAIL; +dnssec -> flags "ad";
           unbound-control status OK; reload_ok; Uid 100, CapEff=0x400, Seccomp 2; score 1.6 OK
postgresql@17-main + drop-in: 1st try "Error: Could not change user id" (Debian pg_ctlcluster runs as root)
           -> added User=/Group=postgres; active; psql "select 1+1" -> 2; CapEff/CapBnd 0, NoNewPrivs 1,
           Seccomp 2; score 1.2 OK (vendor 9.6)
ssh + drop-in: active; score 9.3 (vendor 9.6); session /proc/self/cgroup = 0::/system.slice/ssh.service
           (no pam_systemd in the container)
example-daemon: PrivateUsers=yes + ProtectProc=<noaccess|ptraceable|invisible> -> 217/USER
           "Failed to set up user namespacing: No such file or directory"; ProtectProc=default -> active.
           Each directive alone works. Template keeps ProtectProc=invisible, PrivateUsers commented [VERIFY on a VM].
           Final: active, curl -> HTTP 200, Uid 62812 (dynamic), CapEff 0, NoNewPrivs 1, Seccomp 2, score 1.1 OK
backup-etc (2nd container wsF-systemd-test2 with --cap-add DAC_READ_SEARCH, because Docker's default
           bounding set lacks it): backup_rc=0; archive contains etc/shadow, etc/gshadow and a 0400 file owned by
           UID 4242; timer listed for next 02:30+random; score 0.9 SAFE
Not verified: IPAddressDeny=/Allow= ("bpf-firewall: Attaching egress BPF program ... failed: Invalid argument"
           inside Docker); RestrictFileSystems= (no BPF LSM on the host kernel).
```

## Chapter 16 — OpenSSH (`configs/ssh`)

```text
host 8.9p1  sshd -t -f <copy with throwaway host keys>                 rc=0
host 8.9p1  + sshd_config.d/10-openssh-9.9plus.conf   Unsupported KEX algorithm "mlkem768x25519-sha256"  (expected)
10.0p2      main + drop-in                                              rc=0
10.0p2      sshd -T -C user=alice(admins),addr=198.51.100.7:
              authenticationmethods publickey,keyboard-interactive:pam; kbdinteractiveauthentication yes;
              allowtcpforwarding local; disableforwarding no; permitopen localhost:5432 localhost:8080;
              kexalgorithms mlkem768x25519-sha256,...; requiredrsasize 3072
            user=bob(sftp-only): chrootdirectory /srv/sftp/%u; forcecommand internal-sftp -d /upload ...; permittty no
            user=breakglass addr=203.0.113.9: denyusers breakglass   (192.0.2.5 and 2001:db8:100::5: allowed, certs only)
Live sshd (port 2222, container):
  carol, CA certificate         -> login-ok as carol; log: Accepted publickey ... ID carol@test (serial 1) CA ED25519 ...
  bob, sftp                     -> put /tmp/up.txt; pwd = /upload; ls / = /upload; file in /srv/sftp/bob/upload/
  bob, ssh id                   -> This service allows sftp connections only.
  breakglass from 127.0.0.1     -> Permission denied; log: not allowed because listed in DenyUsers
  PerSourcePenalties            -> srclimit_penalise: ipv4: new 127.0.0.1/32 active penalty of 60 seconds ...
  carol after ssh-ca-setup.sh revoke -> Permission denied; log: Authentication key ED25519-CERT ... revoked by file
  alice, key + TOTP via sshpass -> not completed: kex_exchange_identification: Connection reset by peer
                                   (client address still penalized); the TOTP module was verified with pamtester instead
ssh-ca-setup.sh (host, scratch dir): init, sign-user (ID, serial 1, principals alice/admin, source-address, permit-pty),
  sign-host, revoke -> ssh-keygen -Q: REVOKED / ok
shellcheck ssh-ca-setup.sh sftp-chroot-setup.sh -> clean; sftp-chroot-setup.sh dry-run OK, --apply refuses non-root
Not tested: FIDO2 sk keys (no authenticator).
```

## Chapter 16 — PAM (`configs/pam`, Debian 13 container, Linux-PAM 1.7)

```text
pam-auth-update --enable faillock faillock_notify pwhistory --force   -> stacks as in 16.1
  bug found: account line in Primary block was jumped over by pam_unix [success=2]; profile changed to Account-Type: Additional
pamtester login carol authenticate: wrong x5 -> Permission denied; 6th -> Authentication failure;
  correct while locked -> Authentication failure; faillock --reset; correct -> account management done;
  fail+success -> 0 tally records
pwscore: Summer2024! too short; carolcarol-password-1 contains user name; aaaa... palindrome;
  abcdefgh12345678 monotonic sequence; "correct horse battery staple" 100; Mx7#qL9!vR2@tZp4 58
pamtester -I rhost=... access-test: carol@10.1.2.3 ok; carol@203.0.113.5 denied; alice@192.0.2.7 ok;
  alice@198.51.100.1 denied; bob@198.51.100.9 ok; root@192.0.2.7 denied
su - carol: core=0 nproc_soft=1024 nproc_hard=1024 nofile_hard=65536
TOTP (google-authenticator -t -d -f -r 3 -R 30 -w 3): 000000 -> failure; oathtool code -> success; replay -> failure
authselect-hardening.sh: shellcheck clean; dry-run only (no RHEL-family image; nothing pulled)
Not tested: pam_u2f, pam-config (SUSE).
```

## Workstream F: chapters 17 and 19, 2026-12-14

Host: Ubuntu 22.04.5 LTS, kernel 6.8.0-149-generic, systemd 249 (249.11-0ubuntu3.23), gcc 11.4.0, Python 3.14.5 (Homebrew, no PyYAML) and /usr/bin/python3 3.10.12 (PyYAML 5.4.1), Docker 25.0.3, Docker Compose v2.24.6, runc 1.1.12. Everything ran as uid 1000. No sudo, no host configuration change, no kernel module, no EFI/TPM access, no container started, no image pulled or removed.

### Step 2: configs/ima

```text
$ python3 -m py_compile configs/ima/check-policy.py
(no output, exit 0; the generated __pycache__ was removed)

$ python3 configs/ima/check-policy.py configs/ima/*.policy
0 error(s) in 6 file(s)                          exit 0

$ python3 configs/ima/check-policy.py <scratch>/bad.policy     # negative test, 3 deliberate errors
bad.policy:1: unknown func BOGUS
bad.policy:2: template= is only valid with measure
bad.policy:3: appraise_type=sigv3 requires digest_type=verity before it
3 error(s) in 1 file(s)                          exit 1
```

Finding (documented in configs/ima/README.md, not changed in code): the current ABI document also allows `appraise func=BPRM_CHECK appraise_type=sigv3` without `digest_type=verity`, which the linter rejects; and the ABI's fs-verity example names template `ima-sigv3`, which IMA-templates.rst does not define (it defines `ima-sigv2`).

Not tested: loading any policy (`ima_policy=`, writing /sys/kernel/security/ima/policy, signed policy). Reason: needs root and changes kernel state, `[LAB ONLY]`; needs a disposable VM.

### Step 4: configs/fstab

Copies of configs/fstab/*.mount in /tmp/claude-1000/s/631446889657/scratchpad/wsF19/, plus a throwaway dev-shm.mount (deleted afterwards):

```text
$ systemd-analyze verify --man=no ./tmp.mount        exit 0
$ systemd-analyze verify --man=no ./var-tmp.mount    exit 0
  (only host noise in both: "netplan-ovs-cleanup.service: Failed to open ... Permission denied",
   "/lib/systemd/system/snapd.service:23: Unknown key name 'RestartMode' ...")
$ systemd-analyze verify --man=no ./dev-shm.mount    exit 1
dev-shm.mount: Cannot create mount unit for API file system /dev/shm. Refusing.
Unit dev-shm.mount has a bad unit file setting.
```

Decision: no configs/fstab/dev-shm.mount. The fstab line (applied by systemd-remount-fs.service, whose man page says it remounts "the kernel API file systems" with fstab options) is the supported method. README updated with the reasoning and these results.

Not tested: installing the units or the fstab line, and whether a `dev-shm.mount.d/` drop-in has any effect at boot. Reason: needs root and a reboot of a disposable VM.

### Step 5: namespace demos

```text
$ make -B -C examples/c/ns-01-userns-unshare
cc -O2 -Wall -Wextra -Werror -std=gnu11 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -fstack-clash-protection -o ns_unshare ns_unshare.c -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
make exit=0
$ ./ns_unshare
[parent] uid=1000 gid=1000 pid=2165088
[parent] CapEff:	0000000000000000
[parent] after unshare: uid=0 (mapped), still pid=2165088 (CLONE_NEWPID applies to children only)
[child] getpid()=1 getppid()=0 (PID 1 of the new PID ns)
[child] NSpid:	2165089	1
[child] CapEff:	000001ffffffffff
[child] processes visible in new /proc: 1
[child] sethostname() -> Operation not permitted (expected: UTS ns not owned by us)
[child] access(/etc/shadow, R_OK) -> Permission denied (expected)
[parent] child (host-visible pid 2165089) exited with 0
exit 0

$ make -B -C examples/c/ns-02-clone3-pivot-root
cc ... -o ns_pivot ns_pivot.c ...                 make exit=0
$ ./ns_pivot
[parent] clone3 -> child pid 2165102 in host PID ns
[child] pid=1 uid=0 (inside new namespaces)
[child] hostname=ns-demo
[child] ls /: tmp proc lib64 lib bin usr
[child] ls /proc/self/ns: net uts ipc pid pid_for_children user mnt cgroup time time_for_children
[child] /home exists? no
[child] create in /usr -> Read-only file system (expected: RO bind)
[child] umount /usr -> ok (only affects our mount ns)
[parent] child exited with 0; removed /tmp/ns-pivot-GUU3Ai
exit 0
```

`-B` was used because the existing binaries were newer than the sources. Output matches the expected output in both READMEs. Added `.gitignore` (`ns_unshare`, `ns_pivot`) in each directory.

### Step 5: configs/containers

```text
$ python3 -I -c 'json.load(...)' configs/containers/docker/daemon.json
daemon.json: valid JSON, 15 top-level keys: default-address-pools, default-cgroupns-mode, default-ipc-mode, default-ulimits, experimental, features, icc, init, ip, live-restore, log-driver, log-opts, no-new-privileges, userland-proxy, userns-remap
$ dockerd --validate --config-file configs/containers/docker/daemon.json
configuration OK                                  exit 0
$ docker compose -f configs/containers/compose/compose.hardened.yaml config -q
(no output)                                       exit 0
$ /usr/bin/python3 yaml.safe_load_all on each manifest
kubernetes/00-namespace.yaml 1 doc(s): Namespace/hardened-app
kubernetes/10-serviceaccount.yaml 1 doc(s): ServiceAccount/webapp
kubernetes/20-deployment.yaml 1 doc(s): Deployment/webapp
kubernetes/30-networkpolicy.yaml 3 doc(s): NetworkPolicy/default-deny-all, NetworkPolicy/webapp-allow-ingress-from-ingress-controller, NetworkPolicy/allow-dns-egress
kubernetes/40-seccomp-localhost-example.yaml 1 doc(s): Pod/seccomp-localhost-demo
kubernetes/50-resourcequota-limitrange.yaml 2 doc(s): ResourceQuota/hardened-app-quota, LimitRange/hardened-app-defaults
lxc-incus/incus-hardened-profile.yaml 1 doc(s): (Incus profile, no kind field)
$ /usr/bin/python3 -m py_compile configs/containers/kubernetes/check-restricted.py     exit 0 (__pycache__ removed)
$ /usr/bin/python3 configs/containers/kubernetes/check-restricted.py configs/containers/kubernetes/*.yaml
checked 2 pod spec(s), 0 violation(s)             exit 0
$ /usr/bin/python3 configs/containers/kubernetes/check-restricted.py <scratch>/bad-pod.yaml   # negative test
... 9 violation(s) (hostPID, privileged, allowPrivilegeEscalation, runAsNonRoot, capabilities.drop ALL, seccompProfile, plus 3 extra checks)
exit 1
```

Note: the default `python3` (Homebrew 3.14.5) has no PyYAML; the YAML checks used the system `/usr/bin/python3` 3.10.12.

Not tested: applying the Kubernetes manifests (no cluster), running Compose or Quadlet containers (instruction: do not start containers), Incus/LXC profiles (not installed), `podman-system-generator --dryrun` for the Quadlet files (not run in this pass).

### Documentation checks (steps 1 and 3)

- 17.9 incident CVEs verified by web search: BootHole CVE-2020-10713 (CERT/CC VU#174059), Baton Drop CVE-2022-21894 and CVE-2023-24932 (ESET), LogoFAIL CVE-2023-40238/39538/39539/5058 (CERT/CC VU#811862), PKfail CVE-2024-8105 (CERT/CC VU#455367, NVD), Bootkitty (ESET 2024-11-27). The Bootkitty-LogoFAIL link has a single secondary source and is marked `[VERIFY]`.
- 19.9: all 23 CVE ids plus CVE-2019-19921 fetched from the MITRE CVE Services API; all PUBLISHED, descriptions and affected versions match the text. One `[VERIFY]` resolved (LXC and CVE-2019-5736: lxc commit 6400238, no separate CVE).
- 38 reference URLs used in the new References sections checked with `curl -L`: all HTTP 200.
- Chapter 17 README Contents links to 17.10, 17.11 and 17.12, which do not exist; noted on the page.

Open markers after this pass: chapter 17 has 124 in section files plus 16 on README.md (140 total, no `[UNVERIFIED]`); chapter 19 has 100 in section files (99 `[VERIFY]`, 1 `[UNVERIFIED]`) plus 8 on README.md (108 total). configs/ima/README.md adds 3 and configs/fstab/README.md has 3.

## Chapters 18 and 20

Their per-chapter verification logs are in `docs/18-filesystem-security/README.md#verification-log` and `docs/20-virtualization/README.md#verification-log` (written by the authoring sub-agent; unprivileged demos and checks recorded there). The `configs/fstab` re-checks are in the chapter 17/19 section above.

## Containers created and removed

`wsF-systemd-test`, `wsF-systemd-test2` (both removed). No images were pulled, removed or pruned.
