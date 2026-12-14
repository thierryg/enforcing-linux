# 08 — Driver with concurrency protection

**Purpose.** This example uses the four main kernel synchronization tools, each where it fits, and demonstrates the most misunderstood lifetime rule in drivers: **the device object must outlive every open file, not the device node.**

| Tool | Protects | Why this tool |
|---|---|---|
| `struct mutex lock` | Writers of `msg`, the `dead` transition | Process context, may sleep (`kzalloc`, `copy_from_user` are done *before* taking it) |
| `spinlock_t stats_lock` | `reads`/`writes` counters | Tiny critical section on the fast path, never sleeps |
| RCU (`__rcu msg`) | The read-mostly message | Readers never block writers. `rcu_replace_pointer()` publishes, `kfree_rcu()` frees after a grace period |
| `refcount_t ref` | The `struct lks_dev` lifetime | One "bus" reference + one per open file. Saturates and WARNs on overflow/underflow instead of wrapping into a UAF (since 4.11; `atomic_t` gives no such protection) |
| `lks_cur_lock` | The global "current device" pointer | `open()` looks up the object and takes its reference atomically with respect to disconnect |

**The lifetime problem.** `misc_deregister()`/`cdev_del()` remove the node, but files that are already open keep calling the driver's `file_operations` with `file->private_data` pointing at the device object. If the disconnect path frees that object, the next `read()` is a use-after-free. That is a long-running bug class in USB and hot-plug drivers. Here, `DISCONNECT` (simulated hot-unplug) only marks the object `dead` and drops the bus reference, and the final `close()` frees it. `fops.owner = THIS_MODULE` keeps the module *code* loaded. It does **not** keep the device *object* alive.

**RCU rule shown in `lks_read()`.** `copy_to_user()` can fault and sleep, and sleeping inside `rcu_read_lock()` is forbidden (with `CONFIG_PREEMPT_RCU` it is a bug, and lockdep/`CONFIG_DEBUG_ATOMIC_SLEEP` reports it). The reader therefore copies the message to a stack buffer inside the read-side section and copies to user space after `rcu_read_unlock()`.

## Build

```sh
make W=1          # test program links with -pthread
```

## Install and test `[LAB ONLY]` `[ROOT REQUIRED: CAP_SYS_MODULE; DISCONNECT/RECONNECT need CAP_SYS_ADMIN at open time]`

Ideally use a kernel with `CONFIG_PROVE_LOCKING=y`, `CONFIG_DEBUG_ATOMIC_SLEEP=y` and `CONFIG_KASAN=y` (a debug VM kernel) so that a locking or lifetime mistake is reported instead of silently corrupting memory.

```sh
sudo insmod ./lks_conc.ko
sudo ./test_conc            # stress: 2 writers + 2 readers x 20000 ops
sudo ./test_conc --unplug   # plus disconnect / reconnect
dmesg | grep -iE 'lockdep|BUG|KASAN' || echo "no kernel reports"
```

## Expected output

This output is expected from the code. It was not captured (the module was not loaded on the lab host).

```
[ok] no torn reads under concurrent writers
after stress: gen=1 refs=2 dead=0 reads=20000 writes=40000
read on old fd after disconnect: No such device
new open after disconnect: No such device
old fd (object kept alive by this fd): gen=1 refs=1 dead=1 reads=20000 writes=40000
new fd: gen=2 refs=2 dead=0 reads=0 writes=0
PASS
```

`refs=2` is the bus reference plus the test's open file. After disconnect, the old object survives with `refs=1` (only the test's fd) until it is closed.

## Cleanup

```sh
sudo rmmod lks_conc
make clean
```

## Security analysis

- **Protects against:** UAF after hot-unplug, refcount overflow/underflow (saturation), torn reads, data races on counters, and sleeping in atomic context.
- **Does not protect against:** logical races between two writers (last writer wins), or a refcount *leak* (a missing put leaks memory; `refcount_t` cannot detect that). For real hardware, embed the `struct cdev` in the refcounted object and parent it with `cdev_device_add()` so the char-dev core also holds a reference (chapter [14.2](../../../../docs/14-drivers-c/14.2-character-devices.md)).
- **Module unload:** `kfree_rcu()` needs no module code after the grace period. A module that passes its own callback to `call_rcu()` must call `rcu_barrier()` in its exit function.

**Validation (6.8.0-149-generic):** `make W=1` gives 0 diagnostics. `checkpatch --strict` gives 0/0/0 on all three files (the test program was switched from `volatile` to C11 `atomic_int`).
