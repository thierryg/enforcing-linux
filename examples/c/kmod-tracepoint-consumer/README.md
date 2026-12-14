# kmod-tracepoint-consumer — `sched_process_exec` from a module (`tpexec`)

> **Kernel baseline:** 6.12 LTS (also built against 6.8.0-149-generic, Ubuntu 22.04 HWE) · **Architectures:** any with `CONFIG_TRACEPOINTS` ·
> **Maturity:** teaching example · **SPEC:** §14 · **Walkthrough:** [31.3](../../../docs/31-implementation-cookbook/31.3-kernel-modules-for-security.md#4-tpexec--consuming-a-tracepoint-from-a-module)

## Purpose

`tpexec` attaches a probe to the stable `sched_process_exec` tracepoint, which fires after a successful
`execve()` once the point of no return has passed, and logs pid, uid/euid and file name
(rate-limited). It is the module counterpart of
`bpftrace -e 'tracepoint:sched:sched_process_exec { ... }'` and of the BPF tracing examples in
`examples/ebpf/trace-*` (workstream D). Prefer those in practice: they need no module and the
verifier checks them.

### Why the generic registration API

`sched_process_exec` is **not** `EXPORT_TRACEPOINT_SYMBOL[_GPL]`'d (grep of `kernel/` at 6.12
finds no such export). The type-checked `register_trace_sched_process_exec()` inline therefore
references an unexported `__tracepoint_sched_process_exec`, and modpost would fail. The module uses
the exported generic path instead:
`for_each_kernel_tracepoint()` (name lookup) and `tracepoint_probe_register()`. It keeps
compile-time type safety through `check_trace_callback_type_sched_process_exec()`.

## Build (no privileges)

```sh
make
make checkpatch
```

**Recorded result (2026-12-10):** builds with no warnings at `W=1` against 6.8.0-149-generic, and checkpatch reports `0/0/0`. The module was **never loaded**. Against the 6.12.121 tree (`defconfig`-based build in the scratchpad), the source compiles with no warnings at `W=1` and modpost resolves every symbol (checked with a negative control). The final `.ko` link was later completed by the workstream lead, after `modules_prepare` + `modules` in that tree: the `.ko` links with no warnings and vermagic `6.12.121-g3e7db16b023d` (see `status/validation-I.md` §3). Never loaded.

## Run `[LAB ONLY]` `[ROOT REQUIRED: CAP_SYS_MODULE to load the module]`

```sh
insmod ./tpexec.ko
/bin/true; ls >/dev/null
dmesg | grep tpexec
```

### Expected output (illustrative, not observed)

```
tpexec: attached to sched_process_exec
tpexec: exec pid=3101 old_pid=3101 uid=1000 euid=1000 file=/bin/true
tpexec: exec pid=3102 old_pid=3102 uid=1000 euid=1000 file=/usr/bin/ls
```

## Cleanup `[LAB ONLY]` `[ROOT REQUIRED: module removal]`

```sh
rmmod tpexec      # "detached, N exec events seen"
make clean
```

## Security analysis

- **Monitoring only.** The tracepoint fires *after* the exec has succeeded. A tracepoint probe returns
  `void` and cannot veto. Use `bprm_check_security`/`bprm_creds_for_exec` (an LSM) to block.
- **Stable vs fragile.** Tracepoints are maintained interfaces. They are not ABI, but they change
  much less often than function names that kprobes depend on (compare `kmod-kprobe-monitor`).
- **`bprm->filename` is the name as passed to exec** (or `/dev/fd/N` for `execveat`). It is not a
  canonical path, and symlinks and mount namespaces make it ambiguous. For identity, use the inode
  (`bprm->file`) or IMA measurements.
- **Unload safety:** `tracepoint_probe_unregister()` followed by
  `tracepoint_synchronize_unregister()` guarantees that no CPU is still executing the probe when
  the module text is freed.
