# kmod-kprobe-monitor — monitoring-only kprobes on `commit_creds` and `security_file_open` (`kpmon`)

> **Kernel baseline:** 6.12 LTS (also built against 6.8.0-149-generic, Ubuntu 22.04 HWE) · **Architectures:** x86_64, ARM64 (`regs_get_kernel_argument()` exists on both) ·
> **Maturity:** teaching example · **SPEC:** §11.3, §14 · **Walkthrough:** [31.3](../../../docs/31-implementation-cookbook/31.3-kernel-modules-for-security.md#2-kpmon--kprobes-for-monitoring-not-enforcement)

## Purpose

- A **kprobe** on `commit_creds()` reports UID/EUID transitions: su/sudo/setuid binaries,
  `setresuid()`, and also a kernel exploit's classic `commit_creds(prepare_kernel_cred(0))`
  when it calls the real function.
- A **kretprobe** on `security_file_open()` reports opens that *some* LSM denied
  (non-zero return), with the file name and errno.

The module **only observes**. It never changes a return value. The README and
[31.3 §2](../../../docs/31-implementation-cookbook/31.3-kernel-modules-for-security.md#2-kpmon--kprobes-for-monitoring-not-enforcement)
explain why probes are not an enforcement mechanism. To enforce, use an LSM
(`examples/c/lsm-demo-intree`, `examples/ebpf/cookbook-lsm-policy-engine`). For the
same kind of tracing without a module, see `examples/ebpf/trace-*` (workstream D)
and the bpftrace prototype in `examples/ebpf/cookbook-lsm-policy-engine`.

## Prerequisites

- `CONFIG_KPROBES=y`, `CONFIG_KRETPROBES=y` (both enabled on Ubuntu, Fedora, Debian and RHEL kernels `[VERIFY: per distro]`).
- Kernel headers (the same packages as for [kmod-netfilter-hook](../kmod-netfilter-hook/README.md#prerequisites)).
- The probed symbols must exist and be probeable:
  `grep -w -e commit_creds -e security_file_open /proc/kallsyms` (names are visible
  without root; addresses read as zero).

## Build (no privileges)

```sh
make            # W=1 against the running kernel
make checkpatch
```

**Recorded result (2026-12-10):** builds with no warnings at `W=1` against `6.8.0-149-generic`.
checkpatch reports `0 errors, 0 warnings, 0 checks`. The module was **never loaded**. Against the 6.12.121 tree (`defconfig`-based build in the scratchpad), the source compiles with no warnings at `W=1` and modpost resolves every symbol (checked with a negative control). The final `.ko` link was later completed by the workstream lead, after `modules_prepare` + `modules` in that tree: the `.ko` links with no warnings and vermagic `6.12.121-g3e7db16b023d` (see `status/validation-I.md` §3). Never loaded.

## Run `[LAB ONLY]` `[ROOT REQUIRED: CAP_SYS_MODULE to load; kprobes have no unprivileged interface]`

```sh
insmod ./kpmon.ko                 # optional: maxactive=128
su - nobody -s /bin/sh -c id      # triggers a commit_creds() uid transition
# Generate an LSM denial (needs AppArmor/SELinux in enforcing mode, e.g. an aa profile denying a file)
dmesg | grep kpmon
```

### Expected output (illustrative, not observed: the module was not loaded)

```
kpmon: probes armed: commit_creds (kprobe), security_file_open (kretprobe, maxactive=64)
kpmon: cred change pid=2412 comm=su uid=0->65534 euid=0->65534
kpmon: open denied by LSM pid=2533 comm=cat file=shadow err=-13
```

## Cleanup `[LAB ONLY]` `[ROOT REQUIRED: module removal]`

```sh
rmmod kpmon     # dmesg shows: unloaded: cred_events=N open_denials=M kprobe_nmissed=0 kretprobe_nmissed=0
make clean
```

## Security analysis: why this is monitoring, not enforcement

1. **No safe veto.** A kprobe pre-handler *can* modify `regs` and return 1 to skip the
   instruction (or with `CONFIG_FUNCTION_ERROR_INJECTION`, use
   `override_function_with_return()`), but only functions annotated
   `ALLOW_ERROR_INJECTION()` are allowed for that, and changing state mid-function leaves
   locks, reference counts and partially-built objects inconsistent. LSM hooks exist
   precisely so that a policy can say "no" at a point where the caller handles the error.
2. **Races / TOCTOU.** A probe sees arguments when the probe fires. The kernel may act on data
   that changes afterwards. An LSM hook is placed after the kernel has copied and resolved
   the object.
3. **Coverage is fragile.** The compiler can inline a function or clone it as `.isra`/`.constprop`,
   a new kernel can rename it, and some functions are `notrace`/`NOKPROBE_SYMBOL`. In those cases
   `register_kprobe()` fails (`-EINVAL`/`-ENOENT`) or, worse, misses some call sites. An exploit that
   writes `cred` fields directly (without `commit_creds()`) is invisible to this probe.
4. **Losses.** A kretprobe drops events when its `maxactive` instances are exhausted. The
   module reports this as `kretprobe_nmissed` at unload. A kprobe misses events when it fires
   recursively (`nmissed`).
5. **Privilege.** Loading needs `CAP_SYS_MODULE`. If lockdown is active, unsigned modules are refused.
   Lockdown's `LOCKDOWN_KPROBES` reason (in `kernel/trace/trace_kprobe.c` and
   `trace_fprobe.c`, verified at 6.12) blocks only the **tracefs** `kprobe_events`
   interface. It does not block `register_kprobe()` called by an already-loaded (signed) module.
6. **Log integrity.** `printk` is rate-limited and an attacker with root can clear it.
   Forward these events to a remote collector or use the audit subsystem.
