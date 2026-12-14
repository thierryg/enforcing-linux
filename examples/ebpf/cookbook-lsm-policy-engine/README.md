# cookbook-lsm-policy-engine: a map-driven BPF LSM policy engine (libbpf + CO-RE)

> **Kernel baseline:** BPF LSM since 5.7. Tested by compiling against 6.8 (lab host BTF). Semantics are checked against the v6.8 and v6.12.121 sources · **Tools:** clang ≥ 14, bpftool ≥ 7.x (lab: 7.4.0), libbpf ≥ 1.0 (lab: 1.4, static) · **Architectures:** x86_64 (built), ARM64 (CO-RE, `ARCH=arm64`, not built) · **Maturity:** teaching example, not a product · **Verified:** 2026-12-10, compile only. Nothing was loaded.

Walkthrough: [docs/31-implementation-cookbook/31.2-bpf-lsm-policy-engine.md](../../../docs/31-implementation-cookbook/31.2-bpf-lsm-policy-engine.md).
For smaller BPF LSM programs, see `examples/ebpf/lsm-*` (workstream B). For XDP, tc and cgroup firewalls, see `examples/ebpf/{xdp,tc,cgroup}-*` (workstream D).

## What it enforces

| Hook (`SEC`) | Rule map | Key → value | Verdict |
|---|---|---|---|
| `lsm/bprm_check_security` | `exec_deny` (HASH) | `{dev, ino}` → `{cgroup_id}` (0 = any cgroup) | `-EACCES` |
| `lsm/file_open` | `open_deny` (HASH) | `{dev, ino}` → `{cgroup_id}` | `-EACCES` |
| `lsm/socket_connect` | `net_deny_v4`, `net_deny_v6` (LPM_TRIE) | CIDR → up to 8 ports (0 ports = all) | `-EACCES` |
| `lsm/task_kill` | `protected_tgids` (HASH) | TGID → 1 | `-EPERM` |

The connect and kill rules apply to every task (`scope all`) or only to tasks whose cgroup v2 id is in `scoped_cgroups` (`scope cgroups`). Every match is sent to the `events` ring buffer and counted in the per-CPU `stats` map. `mode audit` (the default when the maps are first created) only logs. `mode enforce` logs and denies.

Security property: a privileged operator can enforce exec, open, connect and signal policy on a stock distribution kernel. No kernel rebuild and no module are needed, and the policy can change at run time.

## Prerequisites

- A kernel with `CONFIG_BPF_LSM=y`, `CONFIG_DEBUG_INFO_BTF=y` and `CONFIG_BPF_SYSCALL=y`.
- **`bpf` must be in the active LSM list.** Check with `cat /sys/kernel/security/lsm`. If it is missing, add it to the `lsm=` kernel parameter, for example `lsm=landlock,lockdown,yama,integrity,apparmor,bpf`, or to `CONFIG_LSM`. The lab host runs `lockdown,capability,landlock,yama,apparmor`, which does not include `bpf`. On that host the programs **would load and attach, but the hooks would never run**, because the `bpf_lsm_*` static calls are not enabled. Check this before you trust a "deny" rule.
- Kernel lockdown must not be in `confidentiality` mode. The programs use `bpf_probe_read_kernel()` (through `BPF_CORE_READ`), and `kernel/trace/bpf_trace.c` withholds that helper under `LOCKDOWN_BPF_READ_KERNEL`, so loading fails with an unknown-helper verifier error. `integrity` mode, the lab host's mode, is fine.
- Build packages:

| Family | Command |
|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install clang llvm libelf-dev zlib1g-dev make` plus `linux-tools-$(uname -r)` (Ubuntu) or `bpftool` (Debian 12+). The libbpf dev package is `libbpf-dev`. |
| RHEL/Fedora/CentOS Stream/Rocky/Alma | `dnf install clang llvm elfutils-libelf-devel zlib-devel make bpftool libbpf-devel` |
| SUSE/openSUSE | `zypper install clang llvm libelf-devel zlib-devel make bpftool libbpf-devel` |
| Arch/Manjaro | `pacman -S clang llvm libelf zlib make bpf libbpf` |
| Alpine | `apk add clang llvm elfutils-dev zlib-dev make bpftool libbpf-dev` |
| Gentoo / Void / NixOS | `[VERIFY: package names]` (Gentoo `dev-util/bpftool`, `dev-libs/libbpf`; NixOS `pkgs.bpftools`, `pkgs.libbpf`) |

The Makefile links the static libbpf that ships with the Ubuntu kernel headers (`KHDR=/usr/src/linux-headers-6.8.0-149-generic`). To use a distribution libbpf, override `LIBBPF_INC=/usr/include LIBBPF_A=-lbpf`.

## Build (no privilege)

```sh
make                 # build/vmlinux.h, build/lsm_policy.bpf.o, build/lsm_policy.skel.h, build/lsmctl
make check           # offline sanity: sections, BTF FUNCs, CLI starts
make OUT=/tmp/x      # out-of-tree build directory
```

Expected (trimmed; this is the real lab-host output):

```
bpftool btf dump file /sys/kernel/btf/vmlinux format c > build/vmlinux.h
clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -Wall -Werror ... -c src/lsm_policy.bpf.c -o build/lsm_policy.tmp.o
bpftool gen object build/lsm_policy.bpf.o build/lsm_policy.tmp.o
bpftool gen skeleton build/lsm_policy.bpf.o name lsm_policy > build/lsm_policy.skel.h
cc -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE ... -c src/lsmctl.c
cc -pie -Wl,-z,relro,-z,now build/lsmctl.o .../libbpf.a -lelf -lz -o build/lsmctl
  3 lsm/bprm_check_security     00000400 ...
  4 lsm/file_open               000003d0 ...
  5 lsm/socket_connect          000009f0 ...
  6 lsm/task_kill               00000390 ...
```

`_FORTIFY_SOURCE=2` is deliberate. GCC 11 has no `__builtin_dynamic_object_size`, so level 3 would fall back to level 2 anyway. Use `make FORTIFY=3` with GCC ≥ 12 or Clang ≥ 9 (the user-space build uses `$(CC)`).

## Run `[LAB ONLY]` `[ROOT REQUIRED: loading BPF_PROG_TYPE_LSM needs CAP_BPF + CAP_PERFMON (kernel/bpf/syscall.c: bpf_prog_load(), is_perfmon_prog_type()); pinning needs write access to bpffs, which is root-owned 0700 by default]`

Use a disposable VM booted with `bpf` in `lsm=`. Prefer scoped capabilities to a full root shell:

```sh
# Capability-scoped (no CAP_SYS_ADMIN) when /sys/fs/bpf/cookbook_lsm is writable by the service user:
sudo setpriv --reuid=lsmpol --regid=lsmpol --init-groups \
     --inh-caps=+bpf,+perfmon --ambient-caps=+bpf,+perfmon ./build/lsmctl load --pin-links
# Simple lab form:
sudo ./build/lsmctl load --pin-links      # attached; links pinned under /sys/fs/bpf/cookbook_lsm
```

Then, as the same principal:

```sh
sudo ./build/lsmctl exec add /usr/bin/nc.openbsd
sudo ./build/lsmctl open add /etc/shadow --cgroup /sys/fs/cgroup/untrusted.slice
sudo ./build/lsmctl net add 169.254.169.254/32 80      # cloud metadata endpoint
sudo ./build/lsmctl net add fd00::/8
sudo ./build/lsmctl protect add "$(pidof auditd)"
sudo ./build/lsmctl scope cgroups && sudo ./build/lsmctl cgroup add /sys/fs/cgroup/untrusted.slice
sudo ./build/lsmctl list
sudo ./build/lsmctl events &                           # stream the audit trail
sudo ./build/lsmctl mode enforce
```

Expected output `[UNVERIFIED: not executed — the lab host forbids loading; format taken from lsmctl.c]`:

```
$ nc.openbsd -h
bash: /usr/bin/nc.openbsd: Permission denied
$ curl -m2 http://169.254.169.254/        # from a task in untrusted.slice
curl: (7) Failed to connect to 169.254.169.254 port 80 ...: Permission denied
# lsmctl events
1234.567890123 exec    DENIED pid=4242 tgid=4242 uid=1000 cgroup=8123 comm=bash dev=253:1 ino=1311234 ret=-13
1235.001122334 connect DENIED pid=4250 tgid=4250 uid=1000 cgroup=9001 comm=curl daddr=169.254.169.254 dport=80 ret=-13
# lsmctl stats
hook          matched       denied   rb_dropped
exec                1            1            0
...
```

## Cleanup

```sh
sudo ./build/lsmctl unload     # unlinks pinned links (detaches) and maps, removes the directory
make clean
```

If `load` ran without `--pin-links`, pressing Ctrl-C detaches the programs. The maps stay pinned so that the policy survives a reload. `unload` removes them.

## Security analysis

- **Protects:** exec and open of specific inodes, including hard links and bind mounts of the same inode, outbound `connect()` (and `io_uring` connect, which goes through `__sys_connect_file()`), user-space signals to protected processes, and all of this per cgroup.
- **Does not protect:** copies of a denied binary (new inode), `ld.so /path/to/binary` (mmap, not exec: add `mmap_file`/`file_mprotect`), unconnected UDP `sendto()` and TCP Fast Open (`sendmsg(MSG_FASTOPEN)` connects inside `tcp_sendmsg_fastopen()` without calling `security_socket_connect()`: add `socket_sendmsg`), PID reuse after a protected process exits, and anyone holding `CAP_SYS_ADMIN` (they can reach the maps with `BPF_MAP_GET_FD_BY_ID`, unlink the pins or kill the loader). See 31.2 §Pitfalls.
- **Fail mode:** fail-open. If a map lookup or a probe read fails, the hook allows. If the ring buffer is full, the event is dropped (`rb_dropped`), but the verdict still applies.
