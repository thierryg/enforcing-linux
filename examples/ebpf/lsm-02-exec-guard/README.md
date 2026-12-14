# lsm-02-exec-guard: BPF LSM "no code execution from tmpfs/ramfs"

Chapter: [04.6 BPF LSM](../../../docs/04-lsm/04.6-bpf-lsm.md)

## Purpose and security property

This example denies executing code from files on writable scratch filesystems (by superblock magic, default
`TMPFS_MAGIC` and `RAMFS_MAGIC`: `/tmp`, `/dev/shm`, `/run`, and **memfd**). The usual staging area for droppers
becomes non-executable even where `noexec` mounts are missing or removable. Three hooks are needed:

| Hook | Bypass it closes |
|---|---|
| `bprm_check_security` | `execve("/dev/shm/x")`, `fexecve(memfd)` |
| `mmap_file` (`PROT_EXEC`) | `/lib64/ld-linux-x86-64.so.2 /dev/shm/x` (the loader maps it, so no exec check on the file) |
| `file_mprotect` (+`PROT_EXEC`) | `mmap(PROT_READ)` then `mprotect(PROT_EXEC)` |

`--audit` mode reports without denying. Always deploy in audit mode first, because some software legitimately
executes from `/tmp` or `/run` (installers, JIT caches, systemd generators in `/run`).

## Prerequisites, build

As in [lsm-01-connect-cidr](../lsm-01-connect-cidr/README.md#prerequisites): BPF LSM active, BTF, clang, bpftool,
libbpf. `make`, then `make check`.

## Run (disposable VM only)

```bash
# [LAB ONLY] [ROOT REQUIRED: CAP_BPF + CAP_PERFMON]
sudo ./exec_guard --audit                       # observe first
sudo ./exec_guard --cgroup /sys/fs/cgroup/sandbox   # enforce for one subtree
cp /bin/true /dev/shm/t && /dev/shm/t           # -> Operation not permitted (inside the cgroup)
/lib64/ld-linux-x86-64.so.2 /dev/shm/t          # -> error while loading ... Operation not permitted
```

## Expected output

On the lab host, `./exec_guard --check` exits with status 3 and reports `BPF LSM: NOT active`. On an enabled VM the
loader prints `exec_guard attached in ENFORCE mode` and event lines such as
`DENY  bprm_check_security pid=… comm=bash ino=… s_magic=0x1021994 … /dev/shm/t` (format from `on_event()`; not
observed on the lab host).

## Cleanup

Ctrl-C detaches. `rm /dev/shm/t`, `make clean`.

## Security analysis

- **Protects:** execution of native code from the listed filesystems, through exec, the loader trick and
  mprotect.
- **Does not protect:** interpreters reading scripts as data (`sh /dev/shm/x.sh`, `python3 /tmp/x.py`). Anonymous
  executable memory (`mmap(MAP_ANONYMOUS|PROT_EXEC)`, JITs). Other writable filesystems (ext4 `/home`: add magics
  or use IPE/fapolicyd for allowlisting). Overlayfs-backed container roots report the overlay magic, not tmpfs.
- Compare with [IPE](../../../docs/04-lsm/04.11-ipe-ima-evm.md), which inverts the model (allow only verified
  storage) and covers modules, firmware and kexec too.
