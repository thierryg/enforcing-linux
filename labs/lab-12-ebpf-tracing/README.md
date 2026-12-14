# Lab 12 — eBPF tracing: a libbpf CO-RE execve tracer with a ring buffer, and bpftrace

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (works on any kernel ≥ 5.8 with BTF) · **Distributions:** Debian 13 (recommended), Ubuntu 24.04 LTS, Fedora, Rocky Linux 9/10 · **Tools:** clang/LLVM, libbpf ≥ 1.0 `[VERIFY: oldest libbpf that builds the loader]`, bpftool, bpftrace, GNU make, gcc · **Architectures:** x86_64, ARM64 · **Maturity:** stable (ring buffer since 5.8, CO-RE with `CONFIG_DEBUG_INFO_BTF=y`) · **Verified:** 2026-12-10 against docs.kernel.org (bpf/ringbuf, bpf/btf, bpf/libbpf), libbpf and bpftrace upstream documentation, packages.debian.org, packages.ubuntu.com, packages.fedoraproject.org, and a build on the lab host

**Lab card:** VM `debian13` (2 GiB RAM, 2 vCPUs, 20 GiB disk) · 45–60 min · intermediate · SPEC §11.3, §12, §24 (lab 12) · `[LAB ONLY]` `[ROOT REQUIRED: loading BPF programs needs CAP_BPF + CAP_PERFMON]`

## Contents

1. [Objectives](#1-objectives)
2. [Prerequisites](#2-prerequisites)
3. [Required packages](#3-required-packages)
4. [Architecture](#4-architecture)
5. [Source code](#5-source-code)
6. [Configuration](#6-configuration)
7. [Execution commands](#7-execution-commands)
8. [Expected output](#8-expected-output)
9. [Verification](#9-verification)
10. [Troubleshooting](#10-troubleshooting)
11. [Cleanup](#11-cleanup)
12. [Security analysis](#12-security-analysis)
13. [Further exercises](#13-further-exercises)

## 1. Objectives

- Build a **CO-RE** (Compile Once – Run Everywhere) BPF program: generate `vmlinux.h` from the running kernel's BTF, compile with `clang -target bpf -g -O2`, generate a libbpf **skeleton** with `bpftool gen skeleton`, and link a small user-space loader.
- Stream events from the kernel to user space through a **BPF ring buffer** (`BPF_MAP_TYPE_RINGBUF`), and compare it with the older per-CPU perf buffer.
- Trace every successful `execve()` with process ID, parent ID, UID, **audit login UID** (`loginuid`), command name and file name: the core of an exec-auditing EDR sensor.
- Write the same tracer in **bpftrace**, and use bpftrace one-liners for quick security triage.
- Understand what this kind of tracer can and cannot see, and which privileges and sysctls govern BPF.

## 2. Prerequisites

- VM: `labs/common/vm/create-vm.sh --distro debian13 --name lab12`, then `labs/common/vm/ssh-vm.sh lab12`. Copy the repository into the VM as described in `labs/common/README.md`.
- Toolchain: `sudo labs/common/install-toolchain.sh --group clang,bpf` (clang/LLVM, libbpf headers and library, bpftool, bpftrace, kernel headers).
- Kernel: `CONFIG_BPF_SYSCALL=y`, `CONFIG_DEBUG_INFO_BTF=y` (exposes `/sys/kernel/btf/vmlinux`). All five lab distributions enable both in their stock kernels.
- Background reading: [docs/11-ebpf](../../docs/11-ebpf/README.md) (verifier, maps, CO-RE, privileges) and [docs/12-ftrace-tracing](../../docs/12-ftrace-tracing/README.md) (tracepoints, kprobes).

## 3. Required packages

| Distribution | Command |
|---|---|
| Debian 13 | `apt install clang llvm libbpf-dev bpftool bpftrace make gcc pkg-config` |
| Ubuntu 24.04 | `apt install clang llvm libbpf-dev bpftrace make gcc pkg-config linux-tools-common linux-tools-$(uname -r)` (Ubuntu ships `bpftool` inside `linux-tools-<release>`; `/usr/sbin/bpftool` is a wrapper from `linux-tools-common`) |
| Fedora | `dnf install clang llvm libbpf-devel bpftool bpftrace make gcc pkgconf-pkg-config` |
| Rocky 9 / 10 | `dnf config-manager --set-enabled crb && dnf install clang llvm libbpf-devel bpftool bpftrace make gcc pkgconf-pkg-config` (`libbpf-devel` is in CRB) |
| openSUSE Tumbleweed | `zypper install clang llvm libbpf-devel bpftool bpftrace make gcc pkg-config` |
| Arch | `pacman -S clang llvm libbpf bpf bpftrace make gcc pkgconf` (the bpftool package is named `bpf`) |

The package names match `labs/common/install-toolchain.sh --group bpf`. `vmlinux.h` comes from the running kernel's BTF, so **no kernel headers package is needed** to build the BPF object. The user-space loader needs only the libbpf headers and library, plus `libelf` and `zlib`, which are pulled in as dependencies.

## 4. Architecture

```mermaid
flowchart LR
  subgraph BUILD[Build time, in the VM]
    BTF[/sys/kernel/btf/vmlinux/] -->|bpftool btf dump format c| VH[vmlinux.h]
    VH --> CL[clang -target bpf -g -O2]
    SRCB[execsnoop.bpf.c] --> CL --> OBJ[execsnoop.bpf.o<br/>.BTF + .BTF.ext CO-RE relocs]
    OBJ -->|bpftool gen skeleton| SKEL[execsnoop.skel.h<br/>object embedded]
    SKEL --> GCC[gcc -fPIE -pie, full RELRO] --> LOADER[execsnoop]
  end
  subgraph KERNEL[Kernel]
    TP[tracepoint sched:sched_process_exec] --> PROG[handle_exec<br/>verified, JITed]
    PROG -->|bpf_ringbuf_reserve/submit| RB[(ring buffer 256 KiB<br/>shared by all CPUs)]
  end
  LOADER -->|bpf&#40;BPF_PROG_LOAD&#41; + CO-RE relocation<br/>BPF_LINK_CREATE| PROG
  RB -->|mmap + epoll<br/>ring_buffer__poll| LOADER
  BT[bpftrace execsnoop.bt] -.->|same tracepoint,<br/>LLVM at run time| TP
```

The tracepoint `sched:sched_process_exec` fires once per **successful** exec, after the new image is installed. `comm` is therefore already the new program's name, and failed attempts (`ENOENT`, `EACCES`) are not reported. To see failed attempts, trace `syscalls:sys_enter_execve` and `sys_exit_execve` (exercise 2).

## 5. Source code

All files are in [`src/`](src/):

| File | Role |
|---|---|
| [`execsnoop.h`](src/execsnoop.h) | Event layout shared by the kernel and user sides: `ts_ns`, `pid`, `ppid`, `uid`, `auid`, `comm[16]`, `filename[256]`. |
| [`execsnoop.bpf.c`](src/execsnoop.bpf.c) | Kernel side: `SEC("tracepoint/sched/sched_process_exec")`, a `BPF_MAP_TYPE_RINGBUF` map of 256 KiB, a `const volatile int filter_uid` set by the loader before load (the verifier treats it as a constant, so dead branches are pruned), `BPF_CORE_READ(task, real_parent, tgid)` for the parent, and `bpf_core_field_exists(task->loginuid)` so the same object loads on kernels without `CONFIG_AUDIT`. The file name is read from the tracepoint's `__data_loc` field (the low 16 bits are the offset inside the record). |
| [`execsnoop.c`](src/execsnoop.c) | Loader: `execsnoop_bpf__open()`, set `rodata->filter_uid`, `__load()`, `__attach()`, then `ring_buffer__new()` and a 100 ms `ring_buffer__poll()` loop. Options: `-u UID` (only that user), `-d SECONDS` (stop after N seconds). `SIGINT`/`SIGTERM` stop it cleanly. |
| [`execsnoop.bt`](src/execsnoop.bt) | The same tracer in about ten lines of bpftrace. |
| [`Makefile`](src/Makefile) | `vmlinux.h` → `execsnoop.bpf.o` → `execsnoop.skel.h` → `execsnoop`. BPF flags: `-g -O2 -Wall -Wextra -Werror -target bpf -D__TARGET_ARCH_{x86,arm64}`. Loader flags follow CONTRIBUTING.md: `-D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now`. `make bpf` builds only the object and skeleton. |

Two design choices matter for security tooling:

- **Ring buffer, not perf buffer.** `bpf_ringbuf_reserve()` writes in place, preserves event order across CPUs, and a full buffer only drops the current event (the program checks for `NULL`). With a per-CPU perf buffer, events from different CPUs arrive out of order, and memory is wasted on idle CPUs. See [docs.kernel.org/bpf/ringbuf.html](https://docs.kernel.org/bpf/ringbuf.html).
- **`loginuid`, not only `uid`.** After `sudo` or `su`, `uid` is 0, but `loginuid` (set by `pam_loginuid` at login, inherited by children, and made unchangeable with `auditctl --loginuid-immutable`) still names the human who logged in. `AUID unset` (4294967295) marks daemons that were never part of a login session.

## 6. Configuration

Nothing is configured persistently. The lab only checks the following read-only settings:

| Setting | Lab expectation | Why |
|---|---|---|
| `kernel.unprivileged_bpf_disabled` | `2` (Debian/Ubuntu/Fedora default with `CONFIG_BPF_UNPRIV_DEFAULT_OFF=y`) or `1` | `2` = disabled, root may re-enable; `1` = disabled until reboot. Never `0` on a production system. |
| `net.core.bpf_jit_harden` | `0` in the lab, `2` recommended in production | Constant blinding against JIT spraying. It costs some performance. |
| `kernel.perf_event_paranoid` | distribution default | Tracepoints opened through `perf_event_open()` need `CAP_PERFMON`. |
| Kernel lockdown | `none` or `integrity` | In `confidentiality` mode, `bpf_probe_read_kernel()` is refused, which breaks most tracers. |

Privileges: since 5.8 the loader needs **`CAP_BPF` + `CAP_PERFMON`** instead of `CAP_SYS_ADMIN`. To run it without full root inside the VM:

```bash
sudo setpriv --inh-caps +bpf,+perfmon --ambient-caps +bpf,+perfmon \
     --reuid "$(id -u)" --regid "$(id -g)" --init-groups src/execsnoop -d 5
```

`CAP_SYS_RESOURCE` is no longer needed for the memlock limit: since 5.11 BPF memory is charged to the memory cgroup, and libbpf ≥ 1.0 handles `RLIMIT_MEMLOCK` itself.

## 7. Execution commands

### 7.1 Scripted run

```bash
cd labs/lab-12-ebpf-tracing
sudo ./run.sh 5          # build, libbpf tracer for 5 s, then bpftrace for 5 s
sudo ./verify.sh
sudo ./cleanup.sh
```

`run.sh` starts a small background workload (`id`, `true`, `uname`, an exec as `nobody`, an `sh -c exec`) so that events appear even in an idle VM.

### 7.2 Step by step

```bash
cd src
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I. -c execsnoop.bpf.c -o execsnoop.bpf.o
bpftool gen skeleton execsnoop.bpf.o > execsnoop.skel.h
make                                   # the loader, with the hardening flags
sudo ./execsnoop                       # Ctrl-C to stop
sudo ./execsnoop -u 1000 -d 30         # only UID 1000, for 30 s
```

While it runs, look at it from a second shell:

```bash
sudo bpftool prog show name handle_exec            # id, tag, jited size, btf_id
sudo bpftool link show                             # the tracepoint link
sudo bpftool map show name events                  # ringbuf, max_entries 262144
sudo bpftool prog dump xlated name handle_exec | head -n 20
```

### 7.3 bpftrace

```bash
sudo bpftrace src/execsnoop.bt
```

Security triage one-liners (bpftrace ≥ 0.19 `args.field` syntax; older releases use `args->field`):

```bash
# Every exec attempt, including failed ones, with the caller's comm
sudo bpftrace -e 'tracepoint:syscalls:sys_enter_execve { printf("%-6d %-16s %s\n", pid, comm, str(args.filename)); }'
# Who opens /etc/shadow?
sudo bpftrace -e 'tracepoint:syscalls:sys_enter_openat /str(args.filename) == "/etc/shadow"/ { printf("%s pid=%d uid=%d\n", comm, pid, uid); }'
# Processes that gain root credentials (kprobe: unstable ABI, may be inlined)
sudo bpftrace -e 'kprobe:commit_creds { $c = (struct cred *)arg0; if ($c->euid.val == 0 && uid != 0) { printf("%s pid=%d uid=%d -> euid 0\n", comm, pid, uid); } }'
# ptrace() callers (debuggers, injectors)
sudo bpftrace -e 'tracepoint:syscalls:sys_enter_ptrace { printf("%s pid=%d request=%d target=%d\n", comm, pid, args.request, args.pid); }'
# Module loads
sudo bpftrace -e 'tracepoint:module:module_load { printf("module %s by %s\n", str(args.name), comm); }'
# Exec count per UID, printed on Ctrl-C
sudo bpftrace -e 'tracepoint:sched:sched_process_exec { @execs[uid] = count(); }'
# List available probes
sudo bpftrace -l 'tracepoint:sched:*'
```

## 8. Expected output

Expected output in a Debian 13 VM. The PIDs, timestamps and AUID depend on your session. The header and columns come from `execsnoop.c`.

```text
$ sudo ./run.sh 5
[lab] build: vmlinux.h -> execsnoop.bpf.o -> skeleton -> loader
...
[lab] libbpf tracer for 5s  [CAP_BPF + CAP_PERFMON, or root]
TIME(s)        PID     PPID    UID    AUID   COMM             FILENAME
412.803114     2311    2309    0      1000   id               /usr/bin/id
412.804022     2312    2309    0      1000   true             /bin/true
412.804871     2313    2309    0      1000   uname            /usr/bin/uname
412.809530     2314    2309    65534  1000   true             /bin/true
412.811207     2316    2309    0      1000   echo             /bin/echo
[lab] bpftrace version for 5s
Attaching 2 probes...
PID      PPID     UID    COMM             FILENAME
2321     2319     0      id               /usr/bin/id
...
```

Notes on the output:

- `AUID 1000` on root-owned processes: the workload ran under `sudo` from the `lab` user's SSH session. That is the attribution `loginuid` provides.
- The `runuser -u nobody` line shows `UID 65534` and the same AUID.
- The `sh -c 'exec /bin/echo'` line shows `COMM echo`, because the event fires after exec has replaced the image.
- The build on the lab host (Ubuntu 22.04, 6.8) produced an object with the sections `tracepoint/sched/sched_process_exec`, `.maps`, `.BTF` and `.BTF.ext`, and a PIE loader with `BIND_NOW`.

## 9. Verification

```bash
sudo ./verify.sh
```

| Check | Meaning |
|---|---|
| `/sys/kernel/btf/vmlinux` readable | CO-RE is possible. |
| `CONFIG_BPF_SYSCALL=y`, `CONFIG_DEBUG_INFO_BTF=y` | Read from `/boot/config-$(uname -r)` or `/proc/config.gz`. |
| `unprivileged_bpf_disabled != 0` | Unprivileged users cannot load programs. |
| `execsnoop.bpf.o` is eBPF with BTF | `file` and `bpftool btf dump file`. |
| Loader is PIE with `BIND_NOW` | `readelf -d`. |
| No `handle_exec` left loaded | `bpftool prog show`. The programs live only as long as the loader's file descriptors. |

A warning, not a failure, is printed when `net.core.bpf_jit_harden=0`.

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `no /sys/kernel/btf/vmlinux` | The kernel was built without `CONFIG_DEBUG_INFO_BTF=y`. Use a distribution kernel, or rebuild (needs `pahole`). |
| `fatal error: 'bpf/bpf_helpers.h' file not found` | libbpf headers are missing. Install `libbpf-dev`/`libbpf-devel`, or on Ubuntu 22.04 use the vendored copy from the headers package (see the comment at the top of `src/Makefile`). |
| `failed to load BPF object: -1` / `Operation not permitted` | Missing `CAP_BPF`/`CAP_PERFMON`, or lockdown in `confidentiality` mode (`cat /sys/kernel/security/lockdown`). |
| `libbpf: failed to find BTF for extern` or CO-RE relocation errors | `vmlinux.h` came from another kernel. That is fine for CO-RE, but a field that does not exist on the target must be guarded with `bpf_core_field_exists()`. |
| Verifier log `R1 invalid mem access 'scalar'` | Direct dereference of a kernel pointer. Use `BPF_CORE_READ()`/`bpf_probe_read_kernel()`. |
| bpftrace: `ERROR: Can not access field 'filename' on expression of type 'none'` | Old bpftrace: replace `args.filename` with `args->filename`. |
| Missed events under load | Ring buffer full: enlarge `max_entries` (a power of two, a multiple of the page size), or filter in the kernel (`-u`). |

## 11. Cleanup

```bash
sudo ./cleanup.sh            # kill a leftover execsnoop, make clean
sudo ./cleanup.sh --dry-run  # show what would be done
```

Nothing is pinned in bpffs, so no BPF object survives the loader. `bpftool prog show | grep handle_exec` must print nothing.

## 12. Security analysis

- **Observation, not enforcement.** A tracepoint program cannot block an exec. Enforcement needs BPF LSM (`lsm/bprm_check_security`, `CONFIG_BPF_LSM=y` and `bpf` in `lsm=`), seccomp, or a MAC policy. See [docs/11-ebpf](../../docs/11-ebpf/README.md) and [docs/04-lsm](../../docs/04-lsm/README.md).
- **Evasion.** `filename` is the path passed to `execve()`. It can be a symlink, a `/proc/self/fd/N` path (`fexecve`, memfd), or a relative path. Production sensors also record the resolved `bprm->file` path, the inode and the executable's hash. The `comm` field can be changed by the process itself with `prctl(PR_SET_NAME)`. Interpreters (`python -c`) exec only the interpreter.
- **Tracer tampering.** Any process with `CAP_SYS_ADMIN`/`CAP_BPF` can list, detach or replace BPF programs. A root attacker can kill the loader. Protect the sensor with a MAC policy, the BPF token/delegation model, or by sending events off-host quickly.
- **Information exposure.** The tracer sees command lines and paths of every user, so its output is sensitive. Keep `kernel.unprivileged_bpf_disabled` at 1 or 2: unprivileged BPF has been the root cause of several verifier privilege-escalation CVEs.
- **Least privilege.** Run the loader with `CAP_BPF,CAP_PERFMON` only (section 6), and drop them after attach if the design allows.

## 13. Further exercises

1. Add `argv` capture. The arguments are not part of the `sched_process_exec` record, so attach a second program to `syscalls:sys_enter_execve` and read `args->argv[0..N]` with `bpf_probe_read_user_str()`. Correlate the two by PID.
2. Report failed exec attempts with `sys_exit_execve` (`ret < 0`), and print `errno`.
3. Replace the tracepoint with `SEC("fentry/...")` or `SEC("tp_btf/sched_process_exec")` (BTF-typed raw tracepoint) and compare the overhead with `bpftool prog profile`.
4. Rewrite the loader with libbpf-rs or Aya (Rust), or with Python bindings, as listed in SPEC §12.
5. Convert it into an enforcement tool with BPF LSM: deny exec from `/tmp` (`lsm/bprm_check_security`, return `-EPERM`). Test it in the VM only.

See also: [lab 13](../lab-13-xdp-firewall/README.md) (XDP, maps as a control plane), [../../examples/ebpf/](../../examples/ebpf/).

## Verification log

- Lab host (Ubuntu 22.04, kernel 6.8): a full build of the BPF object, skeleton and loader against the vendored libbpf in the kernel headers package succeeded. The object contains `tracepoint/sched/sched_process_exec`, `.maps`, `.BTF` and `.BTF.ext`. Recorded by the previous author in the workstream notes; artifacts removed with `make clean`.
- **Not run on the host:** loading the program (no root, not a VM). The expected output in section 8 follows the loader's `printf` formats and the tracepoint semantics.
- `run.sh --dry-run 3` and `cleanup.sh --dry-run` ran on the host (rc=0). A real `run.sh` refused to run ("systemd-detect-virt --vm reports 'none'").
- Open items: `[VERIFY: bpftrace version that first accepts args.field]`; `[VERIFY: commit_creds kprobe one-liner on 6.18 (inlining, struct cred field types)]`.

## References

- Kernel documentation, *BPF ring buffer*: https://docs.kernel.org/bpf/ringbuf.html
- Kernel documentation, *BPF Type Format (BTF)*: https://docs.kernel.org/bpf/btf.html
- Kernel documentation, *libbpf* (program types, CO-RE): https://docs.kernel.org/bpf/libbpf/index.html
- Kernel documentation, *BPF LSM*: https://docs.kernel.org/bpf/prog_lsm.html
- libbpf, *BPF CO-RE reference guide*: https://nakryiko.com/posts/bpf-core-reference-guide/
- libbpf-bootstrap (skeleton examples): https://github.com/libbpf/libbpf-bootstrap
- bpftrace reference: https://github.com/bpftrace/bpftrace/blob/master/man/adoc/bpftrace.adoc
- capabilities(7), `CAP_BPF` and `CAP_PERFMON`: https://man7.org/linux/man-pages/man7/capabilities.7.html
- Kernel documentation, *sysctl/kernel* (`unprivileged_bpf_disabled`): https://docs.kernel.org/admin-guide/sysctl/kernel.html
