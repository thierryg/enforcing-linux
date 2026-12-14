# 09 — Driver with secure copy_from_user/copy_to_user

**Purpose.** This example shows every common user/kernel copy primitive used correctly, and it confines user copies of a slab object to a **hardened-usercopy whitelist**.

| Primitive | Where | Contract enforced |
|---|---|---|
| `copy_from_user()` / `copy_to_user()` | `read()`, `GET_NAME` | They return the number of bytes **not** copied; any non-zero value becomes `-EFAULT` |
| `memdup_user()` | `write()` | The size is bounded (≤ 4096) **before** allocating; the result is `ERR_PTR()`-checked |
| `strncpy_from_user()` | `SET_NAME` | `< 0` → error; `== size` → no NUL found (the destination is *not* terminated) → `-ENAMETOOLONG`; copied to a stack buffer, then published under the lock |
| `kmem_cache_create_usercopy()` | `lks_init()` | Only `struct lks_session.name` (offset/size from `offsetof()`/`sizeof_field()`) may be copied to or from user space |
| `memset()` before `copy_to_user()` | `GET_NAME` | The bytes after the NUL cannot leak earlier stack contents |
| `kfree_sensitive()`, `memzero_explicit()` | `release()`, `write()` | Payloads and the per-session secret are wiped before being freed |

**How the whitelist works.** With `CONFIG_HARDENED_USERCOPY=y` (introduced in 4.8; slab whitelists in 4.16; the permissive `CONFIG_HARDENED_USERCOPY_FALLBACK` was removed in 5.16, all checked in `security/Kconfig` and `include/linux/slab.h` at those tags), `copy_{to,from}_user()` call `check_object_size()`. For a length that is **not** a compile-time constant, `mm/usercopy.c: __check_object_size()` verifies that the range does not span pages it should not, is not on another stack frame, is not kernel text, and, for slab objects, lies entirely inside the cache's `[useroffset, useroffset + usersize)` window (`__check_heap_object()` in `mm/slub.c`). A violation calls `usercopy_abort()`, which logs `usercopy: Kernel memory exposure attempt detected ...` and `BUG()`s, killing the task. `kmalloc-*` caches are whitelisted in full. Caches created with plain `kmem_cache_create()` have `usersize = 0`, so **any** runtime-sized user copy from them aborts.

In this module, `read()` copies `s->name` with a runtime length (`strnlen()`), so the check runs and passes. `GET_NAME` copies a stack struct with a constant size, so the slab check is not involved.

## Build

```sh
make W=1
# [LAB ONLY] demonstration variant with a deliberate whitelist violation:
make clean && make LKS_DEMO=y      # adds -DLKS_USERCOPY_VIOLATION_DEMO (ioctl 0xBE/0x5f)
```

Verified: `nm lks_ucopy.ko | grep -c lks_violate` gives 2 with `LKS_DEMO=y` and 0 without it.

## Install and test `[LAB ONLY]` `[ROOT REQUIRED: CAP_SYS_MODULE; node is 0600]`

```sh
sudo insmod ./lks_ucopy.ko
sudo ./test_ucopy
grep lks_session /proc/slabinfo     # [ROOT REQUIRED: /proc/slabinfo is 0400]
```

Violation demo (disposable VM only; it oopses the calling task and taints the kernel with `D`): build with `LKS_DEMO=y`, load the module, write a payload, then issue `ioctl(fd, _IO(0xBE, 0x5f), buf)`. Expect `usercopy: Kernel memory exposure attempt detected from SLUB object 'lks_session' (offset 64, size 5)!` `[UNVERIFIED: exact offset depends on struct layout and mutex size in the build config]`.

## Expected output

This output is expected from the code. It was not captured (the module was not loaded on the lab host).

```
[ok] SET_NAME alice
[ok] SET_NAME too long -> ENAMETOOLONG
[ok] SET_NAME bad pointer -> EFAULT
[ok] GET_NAME returns alice
[ok] GET_NAME tail is zeroed (no leak)
[ok] write payload
[ok] write above limit -> EINVAL
[ok] write bad pointer -> EFAULT
[ok] lseek 0
[ok] read with short buffer -> EINVAL
[ok] read record
PASS
```

## Cleanup

```sh
sudo rmmod lks_ucopy
make clean
```

## Security analysis

- **Protects against:** heap and stack over-reads/over-writes through user copies (the whitelist is a backstop for a bug elsewhere), unterminated strings, unbounded allocations from `write()`, kernel-pointer or secret disclosure through padding, and secrets lingering in freed memory.
- **Does not protect against:** a wrong whitelist (whitelisting too much defeats it), constant-size copies (not checked at runtime by design), or a logic bug that copies the wrong but whitelisted field. Hardened usercopy can be disabled at boot with `hardened_usercopy=off`.
- **TOCTOU:** user memory can change between two reads. Copy once, then validate the kernel copy. Never re-read a length from user space after validating it (the double-fetch class, chapter [14.9](../../../../docs/14-drivers-c/14.9-vulnerability-classes.md)).

**Validation (6.8.0-149-generic):** `make W=1` gives 0 diagnostics (both variants). `checkpatch --strict` gives 0/0/0 on all three files. The test program initially failed under `-Werror=stringop-overread` (GCC saw the deliberately invalid pointer), so the pointer now comes from a `noipa` helper.
