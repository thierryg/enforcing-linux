# 01 — Minimal character device

**Purpose.** This is the smallest *correct* character driver. It reserves a device number, registers a `struct cdev`, creates a class and a device so that devtmpfs/udev create `/dev/lks_minimal`, and undoes every step in reverse order on failure and on unload. `read()` returns a fixed message, and `write()` accepts and discards data.

**Security property.** It shows the baseline that every later example builds on:

- the error path unwinds in strict reverse order (`goto err_*`), so a failed load never leaks a device number or leaves a dangling cdev;
- `simple_read_from_buffer()` validates `*ppos` and clamps `count`, so the module never indexes a kernel buffer with an unchecked user offset;
- `.owner = THIS_MODULE` pins the module while a file is open, which prevents a use-after-free of the module text on `rmmod`;
- the default device-node mode is root-only (0600 from devtmpfs for a class without a `devnode` callback). Example 05 shows how to choose it explicitly.

**Prerequisites.** Linux ≥ 6.4, where `class_create()` takes only the name. On older kernels, use `class_create(THIS_MODULE, "lks_minimal")`. You also need the kernel headers (see the [package table](../README.md#prerequisites)).

## Build

```sh
make W=1          # builds lks_minimal.ko and test_minimal
```

## Install and test `[LAB ONLY]` `[ROOT REQUIRED: loading a module needs CAP_SYS_MODULE]`

In a disposable VM:

```sh
sudo insmod ./lks_minimal.ko
ls -l /dev/lks_minimal          # crw------- 1 root root <major>, 0 ...
sudo ./test_minimal             # root: the node is 0600
cat /sys/class/lks_minimal/lks_minimal/dev
```

## Expected output

This output is expected from the code. It was not captured, because the module was not loaded on the lab host.

```
$ sudo ./test_minimal
read 23 bytes: hello from lks_minimal
second read returned 0 (EOF expected)
write accepted 10 bytes
PASS
$ dmesg | tail -n 1
lks_minimal: registered 236:0          # the major number is dynamic
```

## Cleanup

```sh
sudo rmmod lks_minimal
make clean
```

## Security analysis

| Aspect | Status |
|---|---|
| Buffer bounds | Enforced by `simple_read_from_buffer()`. `write()` copies nothing. |
| Access control | DAC only (root-only node). There are no driver-level checks. |
| Concurrency | No shared mutable state, so no lock is needed. |
| Unload safety | `.owner` pins the module. `cdev_del()` runs before the device number is released. |
| Weakness kept on purpose | A static `struct cdev`. In a hot-pluggable driver, the cdev must be embedded in a refcounted object and tied to it with `cdev_device_add()`/`cdev_set_parent()` (see [08](../08-concurrency/) and chapter [14.2](../../../../docs/14-drivers-c/14.2-character-devices.md)). |

**Validation (6.8.0-149-generic):** `make W=1` gives 0 diagnostics. `checkpatch --strict` on `lks_minimal.c` and `test_minimal.c` gives 0/0/0. An earlier `LINUX_VERSION_CODE` guard was removed after checkpatch flagged it.
