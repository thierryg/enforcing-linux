# 03 — Driver with a defensive ioctl interface

**Purpose.** This example implements an ioctl ABI the way reviewers expect it. The UAPI header [`lks_ioctl.h`](lks_ioctl.h) is shared with user space, and [`lks_ioctl.c`](lks_ioctl.c) validates everything.

**Security properties.**

| Rule | Implementation |
|---|---|
| Fixed-layout ABI | Only `__u32`/`__u64`, explicit zero padding, no pointers (`__u64` + `u64_to_user_ptr()`), and `BUILD_BUG_ON(sizeof(...) != 16)` |
| Full command match | `switch (cmd)` on the full 32-bit value (`_IOC(dir, type, nr, size)`), so a caller compiled against a different struct size gets `-ENOTTY` |
| Correct errno for unknown commands | `-ENOTTY` (as `ioctl(2)` specifies), never `-EINVAL` |
| Single fetch | Each input struct is copied once with `copy_from_user()` and validated in kernel memory, so there is no double fetch |
| Strict validation | Unknown flag bits, non-zero `reserved`/`pad` and out-of-range values give `-EINVAL`. Reserved fields are what make future extensions safe |
| No stack disclosure | Output structs are `memset()` to zero before being filled |
| Write authority from `open()` | State-changing commands require `file->f_mode & FMODE_WRITE` (the DAC/LSM decision made at open time), or `-EBADF` |
| 32-bit callers | `.compat_ioctl = compat_ptr_ioctl` is enough because the layout is identical on ILP32 and LP64 |
| Extensible structs | `LKS_IOC_SET_CFG_EXT(size)` uses `copy_struct_from_user()` (5.4+). A shorter struct gets a zeroed tail, and a longer one gets `-E2BIG` unless the extra bytes are zero (the same contract as `openat2(2)`, `clone3(2)` and `sched_setattr(2)`) |

**Prerequisites.** Linux ≥ 5.4 for `copy_struct_from_user()` and ≥ 5.5 for `compat_ptr_ioctl()` (both checked by fetching `include/linux/uaccess.h` and `include/linux/fs.h` at the v5.3/v5.4/v5.5 tags). You also need the headers.

## Build

```sh
make W=1
```

## Install and test `[LAB ONLY]` `[ROOT REQUIRED: CAP_SYS_MODULE; the node is 0600]`

```sh
sudo insmod ./lks_ioctl.ko
sudo ./test_ioctl
```

## Expected output

This output is expected from the code. It was not captured (the module was not loaded on the lab host).

```
[ok] GET_INFO returns ABI v1
[ok] SET_CFG valid config
[ok] SET_CFG unknown flag bit -> EINVAL
[ok] SET_CFG threshold out of range -> EINVAL
[ok] SET_CFG non-zero reserved -> EINVAL
[ok] SET_CFG bad user pointer -> EFAULT
[ok] wrong magic -> ENOTTY
[ok] right nr, wrong size -> ENOTTY
[ok] READ_BUF copies at most the caller's length
[ok] SET_CFG_EXT larger struct, zero tail -> accepted
[ok] SET_CFG_EXT larger struct, non-zero tail -> E2BIG
[ok] SET_CFG_EXT shorter (old) struct -> accepted, tail zeroed
[ok] SET_CFG on read-only fd -> EBADF
[ok] GET_CFG on read-only fd allowed
[ok] RESET
PASS
```

The command value of `LKS_IOC_SET_CFG` is `0x4010be02`. Decoded: direction `_IOC_WRITE` = 1 (bits 31..30), size 16 (bits 29..16), type 0xBE (bits 15..8), nr 2 (bits 7..0). These are the generic `asm-generic/ioctl.h` values. Alpha, MIPS, PowerPC and SPARC use a different direction/size split.

## Cleanup

```sh
sudo rmmod lks_ioctl
make clean
```

## Security analysis

- **Protects against:** struct confusion between ABI versions, double-fetch TOCTOU (each struct is fetched once), silent acceptance of garbage flags (which would block future extensions), kernel stack disclosure through padding, and a confused deputy that changes state through a read-only descriptor.
- **Does not protect against:** a privileged caller misusing a valid command. Authorization beyond `FMODE_WRITE` is the topic of [06](../06-capabilities/). It also does not protect against concurrent `SET_CFG` calls racing each other logically: the mutex makes each update atomic, but "last writer wins".
- **Audit hint:** `checkpatch` reports two `CHECK: Prefer using the BIT macro` items in the UAPI header. They are false positives here, because `BIT()` (`linux/bits.h`) is not exported to user space.

**Validation (6.8.0-149-generic):** `make W=1` gives 0 diagnostics. `checkpatch --strict` gives `lks_ioctl.c` 0/0/0, `test_ioctl.c` 0/0/0 and `lks_ioctl.h` 0 errors / 0 warnings / 2 checks (justified above).
