# 02 — Rust Misc Character Device (`lks_rust_misc`)

**Pinned kernel:** Linux v6.18 (`CONFIG_RUST=y`, `make LLVM=1`). Minimum: **6.18**
(`MiscDevice::read_iter`/`write_iter`, `kernel::iov`, `fs::Kiocb` first appear in v6.18).

**Not compiled on the lab host** (no `CONFIG_RUST` in 6.8.0-149-generic; `rustc` 1.75). The C test
program *is* compiled on the host. See [../README.md](../README.md).

## Purpose

A `/dev/lks-rust-misc` node with per-open state: `write` stores up to 4096 bytes, `read` returns
them, and `ioctl(LKS_MISC_GET_LEN)` returns the stored length. Modeled on
`samples/rust/rust_misc_device.rs` @ v6.18.

## Security properties demonstrated

| Property | How |
|---|---|
| Bounded user-controlled allocation | `write_iter` returns `EFBIG` if `iov.len() > 4096` **before** allocating. The upstream sample reserves `iov.len()` unconditionally (`IovIterSource::copy_from_iter_vec` → `reserve(self.len())`). |
| Open-time credentials | `file.cred().euid()` — the `f_cred` captured at `open(2)` (`rust/kernel/fs/file.rs`, `rust/kernel/cred.rs`), not `current`. |
| ioctl validation | The full 32-bit `cmd` is matched (dir/type/nr/size); the `UserSlice` is bounded by `_IOC_SIZE(cmd)`; anything else → `ENOTTY`. |
| Per-file state lifetime | `type Ptr = Pin<KBox<Self>>`, created in `open`, dropped once in `release`. |
| Locking | Buffer lives inside `Mutex<Inner>`; no access without the guard. |
| Restrictive default node mode | `MiscDeviceOptions` (v6.18) has only `name`; mode stays 0 → node is `crw------- root root`. |

## Build (unprivileged)

```sh
make KDIR=/path/to/linux-v6.18        # lks_rust_misc.ko + test_lks_rust_misc
make test-prog                        # C test only; works on the lab host
make test-prog UCC=gcc-12 FORTIFY=3   # _FORTIFY_SOURCE=3 (needs GCC >= 12)
```

## Install and test

`[LAB ONLY]` `[ROOT REQUIRED: insmod/rmmod need CAP_SYS_MODULE; the node is 0600 root]` — VM only.

```sh
sudo insmod ./lks_rust_misc.ko
ls -l /dev/lks-rust-misc              # crw------- 1 root root 10, <minor> ...
sudo ./test_lks_rust_misc
sudo dmesg | tail -n 8
# The test has exited, so no fd is open. Only now:
sudo rmmod lks_rust_misc
```

Optional least-privilege access instead of running the test as root — a udev rule granting a
dedicated group (create the group first):

```sh
# /etc/udev/rules.d/90-lks-rust-misc.rules   [LAB ONLY] [ROOT REQUIRED: system udev rules]
KERNEL=="lks-rust-misc", SUBSYSTEM=="misc", GROUP="lksdev", MODE="0660"
```

## Expected output

```text
[PASS] write stores the message
[PASS] read returns the stored message
[PASS] LKS_MISC_GET_LEN reports the stored length
[PASS] ioctl with a mismatched size is rejected (ENOTTY)
[PASS] oversized write is rejected (EFBIG)
ALL PASSED (0 failure(s))
```

Kernel log (`dev_info!` uses the `dev_printk` prefix `<class/driver> <device>:`; the exact prefix
for a class device without a driver is `[UNVERIFIED]`):

```text
lks_rust_misc: registering /dev/lks-rust-misc
misc lks-rust-misc: open by euid 0
misc lks-rust-misc: release
```

## Cleanup

```sh
# Close all fds first (see warning below), then:      [LAB ONLY] [ROOT REQUIRED]
sudo rmmod lks_rust_misc
sudo rm -f /etc/udev/rules.d/90-lks-rust-misc.rules && sudo udevadm control --reload
make clean KDIR=/path/to/linux-v6.18
```

## Security analysis

- **Warning — unload with open fd:** in v6.18, `rust/kernel/miscdevice.rs` does not set
  `file_operations.owner`, so the module is not pinned by open files; `rmmod` while
  `/dev/lks-rust-misc` is open leads to a use-after-free of module text. Upstream fixes were
  posted in 2026 `[VERIFY: merged release]`. This is a defect in the abstraction, not in this
  driver, and safe Rust cannot express the fix.
- No capability check is performed per command: authorization is the node mode (0600 or the udev
  group). v6.18 has no safe `capable()` wrapper; see
  [15.2](../../../../docs/15-drivers-rust/15.2-kernel-crate-abstractions.md#files-and-credentials).
- `dev_info!` on every `open` is user-triggerable log output; there is no ratelimited Rust print
  macro in v6.18. Acceptable for a lab example, not for production.
- No `compat_ioctl` is implemented: the abstraction installs `compat_ptr_ioctl`, which is correct
  here because the only argument is a `u64`.
