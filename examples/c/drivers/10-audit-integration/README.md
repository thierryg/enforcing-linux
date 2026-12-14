# 10 — Driver with audit integration

**Purpose.** This example reports security-relevant driver events through three channels, each used for what it is good at.

| Channel | API (verified exported on 6.8 and in `kernel/audit.c` at v6.18) | Purpose |
|---|---|---|
| Linux audit | `audit_log_start()`, `audit_log_format()`, `audit_log_task_info()`, `audit_log_end()`, `audit_enabled` (GPL) | A tamper-evident, policy-driven record of privileged requests (allowed and denied), with pid/auid/uid/comm/exe and the syscall's audit context |
| Kernel log | `pr_notice_ratelimited()` | Operator visibility, rate limited so a loop cannot flood `dmesg` (default `DEFAULT_RATELIMIT_INTERVAL` 5 s / `DEFAULT_RATELIMIT_BURST` 10) |
| Tracepoint | `TRACE_EVENT(lks_audit_op, ...)` → `lks_audit:lks_audit_op` | Zero cost when disabled. High-volume telemetry for ftrace, perf and eBPF. **Not** an audit trail: root can disable it, and nothing guarantees delivery |

Protocol on `/dev/lks_audit`: write `status` (anyone) or `reset` (needs `CAP_SYS_ADMIN` in the initial user namespace, checked with `file_ns_capable()` against the opener). Anything else gives `-EINVAL` and is recorded.

**Finding from compilation.** The first version called `audit_log_untrustedstring()`. `modpost` rejected it: `ERROR: modpost: "audit_log_untrustedstring" [...lks_audit.ko] undefined!`. That function is **not exported** to modules (absent from `Module.symvers` on 6.8 and from the `EXPORT_SYMBOL` list of `kernel/audit.c` at v6.18). The module now encodes user-supplied text itself with the same rule as `audit_string_contains_control()`: quoted if every byte is in 0x21..0x7e and not `"` (and, stricter, not `\`), otherwise hex (`%*phN`). Without that encoding, a command such as `x res=1 auid=0` would inject fake fields into the record.

**Record type.** `AUDIT_KERNEL_OTHER` (1316) is documented in `include/uapi/linux/audit.h` as "For use by 3rd party modules". `ausearch` shows it as `KERNEL_OTHER`.

**Portability.** The tracepoint records the operation as a number decoded by `__print_symbolic()` rather than `__string()`/`__assign_str()`, because `__assign_str()` lost its second argument in 6.10, and a numeric field keeps one source tree building on 6.8 through 6.18 (checked in `include/trace/stages/stage6_event_callback.h`: `__assign_str(dst, src)` at v6.9, `__assign_str(dst)` at v6.10). Out-of-tree tracepoints follow `samples/trace_events/`: `TRACE_INCLUDE_PATH .` plus `CFLAGS_lks_audit.o := -I$(src)` in the Makefile.

## Build

```sh
make W=1
```

## Install and test `[LAB ONLY]` `[ROOT REQUIRED: CAP_SYS_MODULE; reading the audit log and tracefs needs root]`

Install `auditd` first (`apt install auditd` / `dnf install audit` / `zypper install audit` / `pacman -S audit` / `apk add audit`).

```sh
sudo insmod ./lks_audit.ko
echo 1 | sudo tee /sys/kernel/tracing/events/lks_audit/lks_audit_op/enable
./test_audit                        # unprivileged: reset is denied
sudo ausearch -m KERNEL_OTHER -ts recent -i
sudo journalctl -k | grep lks_audit # rate-limited notices + "callbacks suppressed"
sudo cat /sys/kernel/tracing/trace | grep lks_audit_op
echo 0 | sudo tee /sys/kernel/tracing/events/lks_audit/lks_audit_op/enable
```

## Expected output

This output is expected from the code. It was not captured (the module was not loaded on the lab host).

```
$ ./test_audit
write status                       -> ok
write reset                        -> Operation not permitted
write forged-field string          -> Invalid argument
50 x reset (rate-limit test)       -> done
read: counter=1
```

Expected audit record shape (raw, not `-i`):

```
type=KERNEL_OTHER msg=audit(...): op=lks_audit cmd="reset" res=0 ppid=... pid=... auid=1000 uid=1000 gid=1000 ... comm="test_audit" exe="/.../test_audit" ...
type=KERNEL_OTHER msg=audit(...): op=lks_audit cmd=7820726573... res=0 ...
```

The second record shows the injection attempt hex-encoded (`x res=1 auid=0` contains spaces). The trace buffer contains lines such as `lks_audit_op: op=reset uid=1000 result=-1`, and `dmesg` shows at most 10 "reset denied" notices per 5 s followed by `lks_write: NN callbacks suppressed`.

## Cleanup

```sh
sudo rmmod lks_audit
make clean
```

## Security analysis

- **Protects against:** silent abuse of privileged driver operations (every attempt is attributable to an auid), field injection into audit records, and log flooding.
- **Does not protect against:** an attacker with root, who can stop auditd, change rules or disable tracepoints. Ship audit records off-host. With `audit=0` or `auditctl -e 0`, the module emits nothing (`audit_enabled` check). When auditd is not running, records fall back to the kernel log through `kauditd` (rate-limited by `auditctl -r`).
- **Design rule:** audit *decisions*, not data. Never log secrets or full payloads. The 0666 node exists only so the lab can produce denials.

**Validation (6.8.0-149-generic):** `make W=1` gives 0 diagnostics. `checkpatch --strict` gives `lks_audit.c` 0/0/0, `test_audit.c` 0/0/0 and `lks_audit_trace.h` 0 errors / 0 warnings / 3 checks (the canonical `TRACE_EVENT()` layout).
