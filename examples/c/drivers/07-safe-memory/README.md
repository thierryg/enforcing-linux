# 07 — Driver with safe memory handling

**Purpose.** Three ioctls take user-controlled sizes (`count × elem_size`, `offset + len`, `nr` table entries) and turn them into allocations and copies **without integer overflow**, without undersized buffers and without disclosing stale heap data.

**Security properties.**

| Risk | Defense in `lks_mem.c` |
|---|---|
| `count * size` wraps, then a small buffer is overrun | `check_mul_overflow()` → `-EOVERFLOW`, then an explicit bound (`LKS_MEM_MAX_BLOB`, 1 MiB) |
| `offset + len` wraps a `u32` and passes `end <= size` | `check_add_overflow()` before the comparison |
| Header + flexible array size overflows | `struct_size(tbl, entries, nr)` saturates at `SIZE_MAX`, so `kvzalloc()` fails instead of under-allocating; `array_size()` for the copy length |
| Unbounded user-driven memory consumption | Hard caps, plus `GFP_KERNEL_ACCOUNT` to charge the caller's memory cgroup |
| Large allocations failing from fragmentation | `kvzalloc()` falls back to `vmalloc`; always freed with `kvfree()` |
| Stale heap data read back | Zeroing allocators (`kvzalloc`), and `memset()` on output structs |
| Bounds-checker visibility | `entries[] __counted_by(nr)` with `nr` set **before** the array is written (active with `CONFIG_CC_HAS_COUNTED_BY`, i.e. GCC ≥ 15 or recent Clang; a no-op on the GCC 12 lab build) |
| Publication race | The new object is fully built, then swapped under the mutex; the old one is freed after unlock |

Helpers live in `include/linux/overflow.h`: `check_*_overflow()`, `array_size()` and `struct_size()` since 4.18, and `size_add()`/`size_mul()` since 5.18 (checked by fetching `overflow.h` at the v4.17, v4.18, v5.17 and v5.18 tags).

## Build

```sh
make W=1
```

## Install and test `[LAB ONLY]` `[ROOT REQUIRED: CAP_SYS_MODULE; node is 0600]`

```sh
sudo insmod ./lks_mem.ko
sudo ./test_mem
```

## Expected output

This output is expected from the code. It was not captured (the module was not loaded on the lab host).

```
[ok] SET_BLOB 4 x 16 bytes
[ok] SET_BLOB above LKS_MEM_MAX_BLOB -> EINVAL
[ok] SET_BLOB zero size -> EINVAL
[ok] READ_AT in bounds
[ok] READ_AT past end -> EINVAL
[ok] READ_AT offset+len wraps -> EOVERFLOW
[ok] SET_ENTRIES nr=3
[ok] SET_ENTRIES nr=0xffffffff -> EINVAL (bound)
[ok] SET_ENTRIES non-zero pad -> EINVAL
[ok] INFO reflects blob 64 bytes, 3 entries, sum 60
PASS
```

On a 32-bit kernel (`size_t` = 32 bits), `count=0x10000, elem_size=0x10001` takes the `-EOVERFLOW` path instead of the bound.

## Cleanup

```sh
sudo rmmod lks_mem
make clean
```

## Security analysis

- **Protects against:** integer-truncation-to-out-of-bounds-write (the CVE-2020-14386 `tpacket_rcv()` pattern, see chapter [14.9](../../../../docs/14-drivers-c/14.9-vulnerability-classes.md)), uninitialized-memory disclosure, and memory exhaustion beyond the caps and the cgroup limit.
- **Does not protect against:** logic errors in the bounds themselves (a cap that is too high), or a use-after-free if the lock discipline were broken. `READ_AT` holds the mutex across `copy_to_user()`, which is legal (mutexes may sleep) but means a faulting user buffer stalls other callers. A production driver would copy to a bounce buffer or use a refcounted blob.
- **Kernel-side backstops (not substitutes):** `CONFIG_FORTIFY_SOURCE`, `CONFIG_UBSAN_BOUNDS`, `CONFIG_INIT_ON_ALLOC_DEFAULT_ON` and `CONFIG_HARDENED_USERCOPY` (all `=y` on the lab kernel, per `driver-audit.sh --runtime`).

**Validation (6.8.0-149-generic):** `make W=1` gives 0 diagnostics. `checkpatch --strict` gives 0/0/0 on all three files (a `BIT()` CHECK was removed by writing `0x100000U`).
