# 04 — Safe User-Space Copies (`lks_rust_usercopy`)

**Pinned kernel:** Linux v6.18 (`CONFIG_RUST=y`, `make LLVM=1`). Minimum: **6.17**
(`UserPtr` newtype in the prelude and `UserSliceReader::strcpy_into_buf` first appear in v6.17).

**Not compiled on the lab host** (no `CONFIG_RUST`; `rustc` 1.75). The C test program *is*
compiled on the host. See [../README.md](../README.md).

## Purpose

A misc device `/dev/lks-rust-usercopy` with four ioctls over a fixed-width ABI:

| Command | Argument | Effect |
|---|---|---|
| `LKS_UC_SET_NAME` = `_IOW('L', 0x10, struct lks_uc_buf)` | `{ptr, len, flags}` | copy a NUL-terminated printable name, max 32 bytes incl. NUL |
| `LKS_UC_PUT_BLOB` = `_IOW('L', 0x11, struct lks_uc_buf)` | `{ptr, len, flags}` | copy up to 4096 bytes |
| `LKS_UC_GET_BLOB` = `_IOW('L', 0x12, struct lks_uc_buf)` | `{ptr, len, flags}` | copy `min(len, stored)` bytes out; returns the count |
| `LKS_UC_GET_INFO` = `_IOR('L', 0x13, struct lks_uc_info)` | `{name_len, blob_len, generation}` | report state |

## Security properties demonstrated

| Property | How (APIs verified in `rust/kernel/uaccess.rs` @ v6.18) |
|---|---|
| Header copy bounded by the declared size | `UserSlice::new(UserPtr::from_addr(arg), _IOC_SIZE(cmd)).reader()`; full-`cmd` match guarantees `_IOC_SIZE` = 16 |
| Single fetch of every header field | `UserSliceReader::read::<u64/u32>()` advances the cursor; a second read of the same bytes would need an explicit `clone_reader()` |
| Validate before use | `flags == 0`, `len <= max` (`E2BIG`), `u64 → usize` conversion checked (`EFAULT` on 32-bit overflow) |
| Bounded string copy | `strcpy_into_buf` (`strncpy_from_user` underneath) into a 32-byte stack buffer; result is always NUL-terminated; then content validation (`is_ascii_graphic`) |
| Bounded bulk copy | `UserSlice::new(ptr, len).reader().read_all(&mut KVec, GFP_KERNEL)` with `len <= 4096` |
| Atomic update on fault | Copy into a fresh `KVec` outside the lock; swap in only on success, so a faulting page never leaves a half-written blob |
| No padding/infoleak on output | Replies written field by field (`write::<u32>`, `write::<u64>`); no struct with padding is copied |
| No `unsafe` | Integers already implement `FromBytes`/`AsBytes`; no driver-side `unsafe impl` needed |
| Portable ABI | Only `__u64`/`__u32` fields, explicit reserved `flags`; identical layout for 32- and 64-bit callers, so the default `compat_ptr_ioctl` is correct |

## Build (unprivileged)

```sh
make KDIR=/path/to/linux-v6.18        # lks_rust_usercopy.ko + test_lks_rust_usercopy
make test-prog                        # C test only; works on the lab host
make test-prog UCC=gcc-12 FORTIFY=3
```

## Install and test

`[LAB ONLY]` `[ROOT REQUIRED: insmod/rmmod need CAP_SYS_MODULE; the node is 0600 root]` — VM only.

```sh
sudo insmod ./lks_rust_usercopy.ko
sudo ./test_lks_rust_usercopy
sudo rmmod lks_rust_usercopy          # only after the test has exited (no open fd)
```

## Expected output

```text
[PASS] SET_NAME with a valid name
[PASS] SET_NAME with a space is rejected (EINVAL)
[PASS] non-zero reserved flags are rejected (EINVAL)
[PASS] name length above the limit is rejected (E2BIG)
[PASS] PUT_BLOB of 64 bytes
[PASS] PUT_BLOB above 4096 bytes is rejected (E2BIG)
[PASS] PUT_BLOB from an unmapped address fails (EFAULT)
[PASS] GET_BLOB returns the stored bytes
[PASS] GET_INFO reports name_len=7 blob_len=64 generation=2
[PASS] unknown or mis-sized command is rejected (ENOTTY)
ALL PASSED (0 failure(s))
```

## Cleanup

```sh
sudo rmmod lks_rust_usercopy 2>/dev/null || true   # [LAB ONLY] [ROOT REQUIRED]
make clean KDIR=/path/to/linux-v6.18
```

## Security analysis

- Compared with the C equivalent (chapter 14, example 09): the classic bugs — copying `user_len`
  bytes into a fixed buffer, double-fetching a length field, leaking struct padding, forgetting
  the NUL terminator — are not expressible in this safe code. What remains is validation logic
  (limits, flags, content), which is written out explicitly.
- `CONFIG_HARDENED_USERCOPY` still applies to the kernel-side buffers (`_copy_from_user` path).
- The same `fops.owner` caveat as example 02 applies: never unload while an fd is open (v6.18).
- Any process that can open the node can make the driver allocate up to 4 KiB per open file;
  the number of open files is bounded by `RLIMIT_NOFILE`, not by this driver.
