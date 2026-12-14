# Validation record: workstream B (chapters 04–07)

Date: 2026-12-10 to 2026-12-14. Lab host: Ubuntu 22.04.5, kernel 6.8.0-149-generic (x86_64), active LSMs
`lockdown,capability,landlock,yama,apparmor`, Landlock ABI 4 (errata 0xd), gcc 11.4, clang 14, bpftool 7.4.0 /
libbpf 1.4, apparmor_parser 3.0.4, shellcheck 0.11.0. Disposable containers (debian:trixie, all named `wsB-*`) were
used for SELinux refpolicy and AppArmor 4.1 tooling. Files were copied in with `docker cp`, and the containers were
removed afterwards (`docker ps -a | grep wsB` is empty on 2026-12-14). No image was removed and no prune was run.

**Nothing was loaded:** no kernel module, BPF program, MAC policy or profile, and no sysctl or LSM state was
changed. No command used sudo or root.

## 1. Results summary

| Item | Check | Result |
|---|---|---|
| `examples/c/landlock-sandbox` | `make` (gcc, strict flags, FORTIFY=2), `make CC=clang` | builds, no warnings. `readelf`: PIE, BIND_NOW, RELRO |
| | `./test.sh` (re-run 2026-12-14) | **12 passed, 0 failed** (ABI 4; ABI ≥ 6 features degrade or refuse with `--strict` as designed) |
| `examples/c/lsm-01-syscalls` | build (gcc, clang) + run | runs. `lsm_list_modules`: `lockdown(108) capability(100) landlock(110) yama(105) apparmor(104)`. `lsm_get_self_attr`: `apparmor: "unconfined"`, rc=0 |
| `examples/ebpf/lsm-01-connect-cidr` | `make` (vmlinux.h from host BTF, clang -target bpf -Werror, skeleton, loader vs libbpf.a) | builds. `llvm-objdump` shows section `lsm/socket_connect` |
| | `./connect_guard --check` | rc=3, "BPF LSM NOT in the active LSM list" (expected on this host). **Not loaded** |
| `examples/ebpf/lsm-02-exec-guard` | `make` | builds. Sections `lsm/bprm_check_security`, `lsm/mmap_file`, `lsm/file_mprotect` |
| | `./exec_guard --check` | rc=3. **Not loaded** |
| `examples/apparmor` (7 profiles) | `make -C examples/apparmor check` = `apparmor_parser -Q -K` (host 3.0.4, re-run 2026-12-14) | **7/7 PARSE OK** |
| | parser 4.1.0 in `wsB-tools` | 7/7 abi/3.0 + 3/3 abi/4.0 variants PARSE OK (details in §3) |
| `examples/selinux` (7 modules + CIL) | refpolicy 2.20250213 / policycoreutils 3.8.1 in `wsB-tools` | 7/7 `.pp` compiled and linked with `semodule -n` (rc=0). `acmed_cil.cil` OK. `webctr.cil` **not validated** (needs Fedora container-selinux) |
| `examples/tomoyo` | `make check` (`tomoyo-lint.sh`) | **0 errors, 0 warnings** on 5 files |
| | `make tables KSRC=<7.3.8 tree>` | "All embedded keyword tables match" |
| | negative test (bad policy with TOMOYO 1.8-only keywords) | 6 errors, as intended |
| | `tomoyo-checkpolicy` 2.6.1 (Ubuntu deb, extracted unprivileged) | 0 errors (domain 110 lines, exception 60 lines) |
| Shell scripts | `shellcheck` on landlock `test.sh`, `tomoyo-lint.sh`, all `examples/selinux` and `examples/apparmor` scripts | clean |

## 2. Not tested (and why)

- Loading BPF LSM programs, AppArmor profiles, SELinux modules or TOMOYO policy: needs root and a disposable VM
  (`[LAB ONLY]`). The BPF LSM is also inactive on the host (`bpf` is not in `lsm=`).
- Landlock ABI ≥ 5 behavior (ioctl, scopes, audit, UDP, `NO_NEW_PRIVS` flag): the host kernel is ABI 4. The code
  paths compile, and their degradation was tested.
- `lsm=` worked examples in 04.4: derived from the 7.3.8 source, not booted.
- SELinux enforcement: Debian container only (no SELinux kernel). `webctr.cil` was not validated.
- AppArmor fine-grained inet rules: they compile, but enforcement could not be shown (see §3).

## 3. Chapter 06 detail (AppArmor)

Defects found and fixed during validation:
- The 4.1 parser rejects local accesses (create/bind/listen/...) in a rule that has `peer=(...)`:
  "network 'create', ... accesses cannot be used with peer socket conditionals". The nginx.v4 rules were split into a local rule and a peer rule. A negative test reproduces the error.
- `[` used inside an alternation `{...,[}` gives "Regex grouping error"; it is now quoted as a separate rule `"/usr/bin/\[" rix,`.
- 04-postgresql: removed a wrong `m` rule on the data directory (`m` grants PROT_EXEC mmap); it is now `deny ... xm`.

### Runtime evidence (read-only)

```
$ docker run --rm debian:trixie cat /proc/self/attr/current
docker-default (enforce)
$ docker run --rm --security-opt apparmor=unconfined debian:trixie cat /proc/self/attr/current
unconfined
$ aa-enabled            -> Yes
$ cat /sys/module/apparmor/parameters/enabled -> Y
$ aa-status             -> "You do not have enough privilege to read the profile set." (needs root)
$ ls /proc/sys/kernel | grep apparmor
apparmor_display_secid_mode  apparmor_restrict_unprivileged_io_uring
apparmor_restrict_unprivileged_unconfined  apparmor_restrict_unprivileged_userns
apparmor_restrict_unprivileged_userns_complain  apparmor_restrict_unprivileged_userns_force
unprivileged_userns_apparmor_policy
$ cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns -> 0   (22.04 default)
```
The containers wsB-aa-probe and wsB-aa-probe2 were run with --rm and removed themselves.

`systemd-analyze verify 07-systemd-service/metrics-exporter.service` reported only that `/usr/local/bin/metrics-exporter` does not exist, which is expected because there is no binary. It reported no unknown directives.

### Feature-set experiments (container, parser 4.1.0, `--warn=all`)

- Host kernel feature set exported unprivileged: `aa-features-abi -x -w host-6.8.features` (2545 bytes).
- Compiling against the parser's built-in default kernel features (the container has no securityfs) warns "ptrace/signal rules not enforced" and "extended network unix socket rules not enforced". These warnings are about the default feature set, not about the profiles.
- `--kernel-features host-6.8.features`: nginx.v4 and sshd give no warnings. acme-agent.v4 and docker-nginx-hardened.v4 warn "io_uring rules not enforced" for a bare `deny io_uring,`.
- With `network_v8/af_inet` removed from the feature file, `apparmor_parser -S | sha256sum` gives byte-identical output and no warning. So the compile step does not show whether ip/port conditionals will be enforced; doc 06.3 §3 marks them [VERIFY].
- Host parser 3.0.4 with `--warn=all` reports "deny unix socket rule not enforced, can't be downgraded to generic network rule" for `audit deny network,` (acme-collect), `deny network raw/packet` (docker-nginx-hardened) and `deny network netlink` (metrics-exporter). The unix part of a broad network deny is not enforced by 3.0.4 on this kernel. This is documented in 06.3.

## 4. Chapter 05 detail (SELinux)

## Chapter 05 — SELinux policy examples (`examples/selinux/`)

**Environment.** The lab host (Ubuntu 22.04, kernel 6.8.0-149) has no SELinux user space (`checkpolicy`, `semodule`, `secilc` are absent) and SELinux is not in its active `lsm=` list. All policy work ran in the disposable container `wsB-tools` (image `debian:trixie`, which was already present), with these Debian 13 packages: `checkpolicy 3.8.1-1`, `secilc 3.8.1-1`, `policycoreutils 3.8.1-2`, `policycoreutils-python-utils 3.8.1-2`, `setools 4.5.1`, `selinux-policy-dev` and `selinux-policy-default 2:2.20250213-13~deb13u1` (Reference Policy 2.20250213, binary policy version 34, MLS/MCS enabled). Files were copied in with `docker cp` because bind mounts fail on this host.

**Nothing was loaded into any kernel.** SELinux is `disabled` inside the container (`sestatus`). `semodule -n` builds and links modules in the container's private policy store (`/var/lib/selinux/default`) and does **not** reload. Linking checks every module against the complete distribution policy, so it catches undefined types, attributes, roles and interfaces.

### 1. Compiling the refpolicy-style modules with the distribution devel Makefile

```
$ cd /work/selinux/<dir> && make        # wraps make -f /usr/share/selinux/devel/Makefile NAME.pp
01-sshd           Compiling default local_sshd_akc module / Creating default local_sshd_akc.pp policy package
02-webserver      Compiling default local_websrv module   / Creating ... local_websrv.pp
03-database       Compiling default local_pgsql module    / Creating ... local_pgsql.pp
04-dns            Compiling default local_named module    / Creating ... local_named.pp
05-container      Compiling default local_webctr module   / Creating ... local_webctr.pp
06-custom-app     Compiling default myapp module          / Creating ... myapp.pp
07-custom-daemon  Compiling default acmed module          / Creating ... acmed.pp
```

Problems found and fixed while building:
- `07-custom-daemon`: `acmed.te:134:ERROR 'syntax error' at token 'optional'`. The cause was that `sysnet_dns_name_resolve()` expands to `optional_policy` blocks, and checkmodule does not accept those inside `tunable_policy`. I moved it out of the conditional and documented this in the module.
- `05-container`: the shared Makefile's pattern rule needs `.fc` and `.if` files. I added a comment-only `.fc` and a one-interface `.if`.
- `03-database`: `auth_read_passwd()` exists in Fedora's policy but not in Debian refpolicy (where `/etc/passwd` is `etc_t`). Fixed with `ifdef(\`auth_read_passwd', ...)`. The same `ifdef` technique selects `files_runtime_file` (refpolicy since 2020) or `files_pid_file` (Fedora) in `acmed.te`.

### 2. Linking every module into the full Debian policy (no reload)

```
$ semodule -n -X 400 -i 0*/*.pp 07-custom-daemon/acmed_cil.cil ; echo $?
0
$ semodule -lfull | grep '^400 '
400 acmed            pp
400 acmed_cil        cil
400 local_named      pp
400 local_pgsql      pp
400 local_sshd_akc   pp
400 local_webctr     pp
400 local_websrv     pp
400 myapp            pp
```

The first CIL attempt failed with `Type acmec_exec_t is invalid for role object_r / Invalid filecon`. CIL file types need an explicit `(roletype object_r ...)`. I fixed and documented this in `acmed_cil.cil`. The only libsemanage warning was `add_user: user sddm not in password file`, which comes from the distribution policy and is unrelated.

### 3. Checks against the resulting kernel policy (policy.34)

```
$ matchpathcon /usr/sbin/acmed /run/acmed/sock /srv/www/shop/uploads/x.png /srv/pgsql/data/base \
               /etc/bind/tsig/k.key /usr/local/libexec/ssh-akc /home/alice/.myapp/state
/usr/sbin/acmed               system_u:object_r:acmed_exec_t:s0
/run/acmed/sock               system_u:object_r:acmed_runtime_t:s0
/srv/www/shop/uploads/x.png   system_u:object_r:httpd_shop_rw_content_t:s0
/srv/pgsql/data/base          system_u:object_r:postgresql_db_t:s0
/etc/bind/tsig/k.key          system_u:object_r:named_tsig_key_t:s0
/usr/local/libexec/ssh-akc    system_u:object_r:sshd_akc_exec_t:s0
/home/alice/.myapp/state      unconfined_u:object_r:myapp_home_t:s0

$ sesearch -T -s sshd_t -t sshd_akc_exec_t      -> type_transition sshd_t sshd_akc_exec_t:process sshd_akc_t;
$ sesearch -A -s httpd_t -t websrv_backend_port_t
allow httpd_t port_type:tcp_socket name_connect; [ httpd_can_network_connect ]:True
allow httpd_t websrv_backend_port_t:tcp_socket name_connect;
$ sesearch -T -s init_t -t acmed_exec_t          -> type_transition init_t acmed_exec_t:process acmed_t;
$ sesearch -A -s init_t -t acmed_t -c process2  -> allow init_t init_domain_type:process2 { nnp_transition nosuid_transition };
$ sesearch -A -s acmed_t -t http_port_t          -> allow acmed_t http_port_t:tcp_socket name_connect; [ acmed_can_network_connect ]:True
$ sesearch -T -s myapp_t -t user_home_dir_t     -> type_transition myapp_t user_home_dir_t:dir myapp_home_t .myapp;
$ sesearch -T -s unconfined_t -t myapp_exec_t   -> type_transition unconfined_t myapp_exec_t:process myapp_t;
$ sesearch -A -s webctr_t -t http_port_t -c tcp_socket -> allow webctr_t http_port_t:tcp_socket name_bind;
$ sesearch -A -s pgbackup_t -t postgresql_t -c unix_stream_socket -> allow pgbackup_t postgresql_t:unix_stream_socket connectto;
$ sesearch -A -s pgbackup_t -t postgresql_db_t   -> (no rules: the backup job cannot read the cluster files)
```

Observation: in Debian refpolicy, `init_t` already holds `process2 { nnp_transition nosuid_transition }` on the `init_domain_type` attribute. The explicit rule in `acmed.te` and `local_pgsql.te` is therefore redundant on that policy. `sesearch` did not list it as a separate rule `[VERIFY: whether libsemanage optimized it away; semanage.conf has no optimize-policy line]`.

### 4. The neverallow / audit2allow demonstration (used in 05.9)

A module containing exactly what `audit2allow` generates for one shadow AVC (`allow sshd_akc_t shadow_t:file { open read };`):

```
expand-check=1 in semanage.conf:
neverallow check failed at .../400/local_sshd_akc/cil:121
  (neverallow sshd_akc_t shadow_t (file (ioctl read write create ...)))
    allow at .../400/bad_akc/cil:4
      (allow sshd_akc_t shadow_t (file (read open)))
rc=1
default semanage.conf (expand-check=0):
rc=0      <- the dangerous rule is accepted silently
```

`audit2why` and `audit2allow` were run on a synthetic `audit.log` excerpt (three AVCs) against policy.34:

```
$ audit2allow -p policy.34 -i avc.log
#!!!! This avc can be allowed using one of the these booleans:
###     httpd_can_network_connect, allow_ypbind
allow httpd_t unreserved_port_t:tcp_socket name_connect;
allow httpd_t user_home_t:file write;
allow sshd_akc_t shadow_t:file read;
$ sepolgen-ifgen -p policy.34 && audit2allow -p policy.34 -R -i avc.log
corenet_tcp_connect_generic_port(httpd_t)
userdom_manage_user_home_content_files(httpd_t)
auth_tunable_read_shadow(sshd_akc_t)
```

Note: `audit2allow` from policycoreutils 3.8 refuses to run without `-p` when SELinux is disabled (`ValueError: You must specify the -p option`). `-R` needs `/var/lib/sepolgen/interface_info`, which `sepolgen-ifgen` generates.

### 5. The udica-style CIL (`05-container/webctr.cil`): NOT validated

```
$ semodule -n -i webctr.cil base_container.cil net_container.cil   # templates fetched from
  # github.com/containers/container-selinux/udica-templates (main)
Failed to resolve typeattributeset statement at .../base_container/cil:7
```

This is the expected result. `base_container.cil` adds `svirt_sandbox_domain`, an attribute that exists only in Fedora/RHEL `container-selinux` and not in Debian refpolicy. The syntax of `webctr.cil` matches udica's own expected output (`tests/test_basic.podman.cil` in github.com/containers/udica), but I did not compile it against a Fedora policy. `[VERIFY on Fedora/RHEL VM]`

### 6. Shell scripts

```
$ shellcheck 01-sshd/sshd-selinux-tuning.sh 01-sshd/ssh-akc 02-webserver/websrv-selinux-tuning.sh \
             03-database/pgsql-selinux-tuning.sh 03-database/pg-nightly-dump 04-dns/named-selinux-tuning.sh
(no findings)
```

I did not run the scripts against a real policy: they need root and an SELinux-enabled host.

### Not tested
- Loading any module into an SELinux kernel, runtime behavior (AVCs, transitions), and the booleans on a Fedora/RHEL policy. This needs an SELinux-enabled lab VM.
- Building against Fedora `selinux-policy-devel` headers. I resolved the interface differences with `ifdef()`, but the build itself is unverified.

### 7. 2026-12-14 resumption
Nothing was re-run. The documentation and READMEs were completed from the results above. The wsB-tools container had been removed, and no new container was needed.

## 5. Source-level verification

The Linux 7.3.8 tree (from the local image `lab/kernel:7.3`, read with `docker run --rm --network none`) was used
to check every framework claim in chapter 04 (hook counts, flags, `lsm_order_parse`, blobs, LSM IDs, audit
numbers). The full claim-by-claim record is in
[docs/04-lsm/04.14-verification-log.md](../docs/04-lsm/04.14-verification-log.md).

## Lead follow-up (2026-12-14): lsm-02-exec-guard verifier fix

Workstream D's QEMU harness (examples/ebpf/verify, guest kernel = host 6.8.0-149) rejected
`lsm-02-exec-guard`: `At program exit the register R0 has smin=-128 smax=127 should have been in [-4095, 0]`.
Cause: `enforce` was a `const volatile bool`. Clang lowered `enforce ? -EPERM : 0` to
`neg; <<= 56; s>>= 56` on the loaded byte, and the verifier only knows that byte is 0..255.
An explicit `if` did not help, because clang folded it back to the same sequence.
Fix: `enforce` is now `__u32`, which forces a conditional jump.
Re-run: `./run-vm.sh -f '^lsm-'` → PASS for guard_bprm (144 insns), guard_mmap (118) and
guard_mprotect (126); lsm-01 guard_connect still PASS (295).
