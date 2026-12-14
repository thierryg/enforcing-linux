# 02 — Secure character device (and module signing)

**Purpose.** A 4 KiB read/write buffer device, hardened. It is the template for a simple data-path driver, and it is also where this book explains **module signing**.

**Security properties.**

| Property | How |
|---|---|
| Restrictive node | `miscdevice.mode = 0600` (the devtmpfs mode; a udev rule can still override it) |
| No uninitialized-memory disclosure | The buffer is `kzalloc()`ed, and reads are limited to the high-water mark `len` of bytes actually written |
| Offset and length bounds | `simple_read_from_buffer()`/`simple_write_to_buffer()` check `*ppos` and clamp `count`. `fixed_size_llseek()` clamps seeks to `[0, 4096]` |
| No infinite write loop | A write at the end returns `-ENOSPC`. `simple_write_to_buffer()` alone would return 0, and a naive `while (left) write()` loop would then spin forever |
| No data race | A mutex protects `data` and `len`. `mutex_lock_interruptible()` lets a blocked task be killed |
| Secret hygiene | `kfree_sensitive()` wipes the buffer on unload |
| No ioctl surface | `.unlocked_ioctl` is absent, so `ioctl(2)` returns `-ENOTTY` |

**Prerequisites.** Linux ≥ 4.x for all the APIs used (`kfree_sensitive()` ≥ 5.9, renamed from `kzfree()`). You also need the headers (see the [package table](../README.md#prerequisites)).

## Build

```sh
make W=1
```

## Module signing

The lab kernel has `CONFIG_MODULE_SIG=y`, `CONFIG_MODULE_SIG_SHA512=y` and `CONFIG_MODULE_SIG_FORCE` unset. When Secure Boot is active, Ubuntu turns on lockdown (integrity) and signature enforcement, so an unsigned module is refused. Distribution kernels sign their in-tree modules with an ephemeral build key whose private half is destroyed, so out-of-tree modules need **your own key**, trusted by the kernel through the MOK list (shim) or a built-in/secondary keyring.

The steps below were **verified on the lab host** with a throwaway key (signing only, no loading):

```sh
# 1. Create a signing key (keep the private key offline in real life; use a hardware token if you can).
openssl req -new -x509 -newkey rsa:3072 -sha256 -nodes -days 365 \
  -subj "/CN=LKS lab module signing key/" -keyout lab.priv -outform DER -out lab.der

# 2. Sign. The hash must be accepted by the kernel; use the configured one:
grep CONFIG_MODULE_SIG_HASH /boot/config-$(uname -r)        # "sha512" on the lab host
/lib/modules/$(uname -r)/build/scripts/sign-file sha512 lab.priv lab.der lks_secure.ko

# 3. Check.
modinfo lks_secure.ko | grep -E '^(signer|sig_id|sig_key|sig_hashalgo)'
tail -c 28 lks_secure.ko | od -c | head -2      # "~Module signature appended~"
```

Output observed on the lab host:

```
sig_id:         PKCS#7
signer:         LKS lab module signing key
sig_key:        45:CC:6D:1D:8C:90:76:E9:1A:7F:AB:F7:63:A2:56:ED:28:2F:36:DA
sig_hashalgo:   sha512
```

4. Make the kernel trust the key `[LAB ONLY]` `[ROOT REQUIRED: changes the platform trust store]`:
   - **shim/MOK (most UEFI distributions):** `sudo mokutil --import lab.der`, reboot, and enroll the key in MokManager. Check with `mokutil --list-enrolled`. On Linux ≥ 6.0 with `CONFIG_INTEGRITY_MACHINE_KEYRING=y`, MOK keys are loaded into the `.machine` keyring, which is linked to the secondary trusted keyring and is therefore accepted for module signatures (`sudo keyctl show %:.machine`). Older distribution kernels relied on vendor patches for the same effect `[VERIFY: per-distribution keyring policy]`;
   - **custom kernels:** put the certificate in `CONFIG_SYSTEM_TRUSTED_KEYS`, or let the kernel generate `certs/signing_key.pem` and use `make modules_install`, which signs automatically when `CONFIG_MODULE_SIG_ALL=y`;
   - **DKMS** (Debian/Ubuntu/Fedora): DKMS signs with `/var/lib/dkms/mok.key` / `mok.pub` (Ubuntu) once enrolled `[VERIFY: path per DKMS version]`.
5. Strip-then-sign: if you strip a module, strip it **before** signing. `strip` removes the appended signature.

See chapter [17 Secure Boot](../../../../docs/17-secure-boot/README.md) for the trust chain, and [`scripts/hardening/sign-module.sh`](../../../../scripts/hardening/) (workstream owning chapter 17) for an automated helper.

## Install and test `[LAB ONLY]` `[ROOT REQUIRED: CAP_SYS_MODULE]`

```sh
sudo insmod ./lks_secure.ko
ls -l /dev/lks_secure            # crw------- root root
sudo ./test_secure
```

## Expected output

This output is expected from the code. It was not captured (the module was not loaded on the lab host).

```
[ok] write stores the payload
[ok] lseek to 0
[ok] read returns exactly the bytes written (no stale data)
[ok] lseek beyond buffer rejected (EINVAL)
[ok] lseek to end of buffer allowed
[ok] write at end fails with ENOSPC
[ok] ioctl not implemented (ENOTTY)
PASS
```

As an unprivileged user, `./test_secure` prints `open /dev/lks_secure: Permission denied`.

## Cleanup

```sh
sudo rmmod lks_secure
make clean
rm -f lab.priv lab.der           # and, if enrolled: sudo mokutil --delete lab.der
```

## Security analysis

- **Protects against:** out-of-bounds read/write through `*ppos` or `count`, disclosure of stale heap data, torn updates from concurrent writers, unprivileged access (DAC), loading of a tampered module (when signatures are enforced).
- **Does not protect against:** a privileged (root) user. Root can read the buffer, and root can load any module unless signature enforcement and lockdown are active. Signing proves origin, not correctness: a signed vulnerable module is still vulnerable.
- **Design note:** the buffer is global, so all openers share it. Per-open state would go in `file->private_data` (see [09](../09-safe-usercopy/)).

**Validation (6.8.0-149-generic):** `make W=1` gives 0 diagnostics. `checkpatch --strict` gives 0/0/0 on both files (the test program was fixed for "const array should probably be static const").
