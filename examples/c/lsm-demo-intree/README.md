# `enforcer`: a complete custom in-tree LSM for Linux 6.12.y

> **Kernel baseline:** 6.12 LTS, pinned to **v6.12.121** (hook prototypes checked in `include/linux/lsm_hook_defs.h` of that tree) · **Tools:** GCC ≥ 11 (tested 11.4), GNU make, flex, bison, bc, libelf, OpenSSL headers · **Architectures:** x86_64 tested; nothing in the code is architecture-specific · **Maturity:** teaching example, `[OUT-OF-TREE]` (not upstream) · **Verified:** 2026-12-10, compiled against linux-6.12.121 (sha256 checked against kernel.org's signed `sha256sums.asc`)

Walkthrough: [docs/31-implementation-cookbook/31.1-in-tree-lsm-enforcer.md](../../../docs/31-implementation-cookbook/31.1-in-tree-lsm-enforcer.md).

## What it is

LSMs are **not loadable modules**. They are linked into the kernel image, ordered by `CONFIG_LSM` (or `lsm=` on the command line), and initialized from `security_init()` before user space exists. To add one you patch the kernel tree. This directory contains:

| Path | Content |
|---|---|
| `security/enforcer/` | The LSM source (also contained in patch 0002): `enforcer.c` (hooks, registration, boot parameter), `policy.c` (parser, RCU publication), `fs.c` (securityfs), `audit.c` (decisions, statistics, audit), `enforcer.h`, `Kconfig`, `Makefile` |
| `patches/0001-…` | `include/uapi/linux/lsm.h`: `LSM_ID_ENFORCER` (a **local** value, 1000); `include/linux/lsm_count.h`: one more static-call slot |
| `patches/0002-…` | `security/enforcer/*`, the `source` line in `security/Kconfig`, `security/Makefile`, `enforcer` in every `CONFIG_LSM` default (just before `bpf`), the `enforcer=` entry in `kernel-parameters.txt`, a MAINTAINERS entry |
| `patches/0003-…` | `Documentation/admin-guide/LSM/enforcer.rst` (copy in `Documentation/`) and its index entry |
| `tools/enforcerctl.c` | User-space policy tool (check, load, show, mode, stats) |
| `tools/test-enforcerctl.sh` | Host-safe tool tests (scratch directory instead of securityfs) |
| `policy/example.policy` | Example policy |
| `scripts/fetch-verify-build.sh` | Download 6.12.y, verify the signature and checksum, apply, configure, build |
| `tests/vm-selftest.sh` | `[LAB ONLY]` functional test to run inside the QEMU guest |

## The policy model

Enforcer is a deliberately small **deny-list**:

| Rule | Who it applies to | Hook(s) | Error |
|---|---|---|---|
| `deny_exec PATH` | every task | `bprm_check_security` | `-EACCES` |
| `confine PATH` | the task that executes PATH, and its descendants (flag in the cred blob, never cleared) | `bprm_creds_for_exec`, `cred_prepare`, `cred_transfer` | — |
| `deny_open PATH` | confined tasks | `file_open` | `-EACCES` |
| `deny_connect ADDR[/LEN] [PORT]` | confined tasks; IPv4, IPv6 and v4-mapped IPv6 | `socket_connect`, `socket_sendmsg` | `-EACCES` |
| (built in) | confined → unconfined signals | `task_kill` | `-EPERM` |
| (built in) | confined → unconfined ptrace and `/proc/PID/*` access | `ptrace_access_check` | `-EPERM` |
| `deny_modreq confined\|all` | module autoload requests | `kernel_module_request` | `-EPERM` |
| (built in) | confined tasks cannot write the policy or mode | securityfs `write` | `-EPERM` |

Interface: `/sys/kernel/security/enforcer/{policy,mode,stats}`. Writing `lock` to `mode` makes it enforcing and makes policy and mode immutable until reboot. Writes need `CAP_MAC_ADMIN` in the initial user namespace, checked both against the opener's credentials (`file_ns_capable()`) and the writer's (`capable()`).

## Prerequisites (build host)

| Family | Command |
|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install build-essential flex bison bc libelf-dev libssl-dev curl gpg` |
| RHEL/Fedora/CentOS Stream/Rocky/Alma/Oracle/Amazon | `dnf install gcc make flex bison bc elfutils-libelf-devel openssl-devel perl curl gnupg2` |
| SUSE/openSUSE | `zypper install gcc make flex bison bc libelf-devel libopenssl-devel curl gpg2` |
| Arch/Manjaro | `pacman -S base-devel bc libelf openssl curl gnupg` |
| Gentoo | toolchain present; `emerge --ask sys-devel/bc dev-libs/elfutils` `[VERIFY: atom names]` |
| Alpine | `apk add build-base flex bison bc elfutils-dev openssl-dev perl linux-headers curl gnupg` |
| Void | `xbps-install base-devel flex bison bc elfutils-devel openssl-devel curl gnupg` `[VERIFY]` |
| NixOS | `nix-shell -p gnumake gcc flex bison bc elfutils openssl perl curl gnupg` `[VERIFY]` |

Lab VM (QEMU): `qemu-system-x86` (Debian/Ubuntu, Fedora), `qemu-x86` (openSUSE) `[VERIFY]`, `qemu-system-x86` (Arch) `[VERIFY]`, `qemu-system-x86_64` (Alpine) `[VERIFY]`, plus a static busybox (`busybox-static` on Debian/Ubuntu).

No step on the build host needs root.

## Build

```bash
# Everything in a scratch directory, as an unprivileged user.
./scripts/fetch-verify-build.sh "$HOME/kbuild-enforcer" 6.12.121 enforcer   # security/enforcer/ only, W=1
./scripts/fetch-verify-build.sh "$HOME/kbuild-enforcer" 6.12.121 bzImage    # bootable image

# User-space tool
make -C tools            # enforcerctl (PIE, RELRO, FORTIFY_SOURCE=2 on GCC 11)
make -C tools check      # host-safe tests, no privileges
make -C tools static     # enforcerctl-static, for a busybox initramfs
```

Manual equivalent:

```bash
cd linux-6.12.121
for p in /path/to/lsm-demo-intree/patches/*.patch; do patch -p1 < "$p"; done   # or: git am patches/*.patch
make O=../build defconfig
scripts/config --file ../build/.config --enable SECURITY_ENFORCER --enable SECURITYFS \
  --set-str LSM "landlock,lockdown,yama,loadpin,safesetid,selinux,smack,tomoyo,apparmor,ipe,enforcer,bpf"
make O=../build olddefconfig
make O=../build W=1 security/enforcer/
make O=../build -j"$(nproc)" bzImage
```

`make olddefconfig` keeps an existing `CONFIG_LSM` string even though patch 0002 changes its Kconfig default, so set it explicitly. Distribution configs override `CONFIG_LSM` as well (Ubuntu 22.04 HWE ships `landlock,lockdown,yama,integrity,apparmor`).

### Recorded results (2026-12-10, GCC 11.4, x86_64; details in `status/validation-I.md`)

| Step | Result |
|---|---|
| `sha256sums.asc` signature (kernel.org checksum autosigner, key fetched over WKD) and tarball sha256 | Good signature; `linux-6.12.121.tar.xz: OK` |
| `git am` of the 3 patches on the pristine import; tree identical to the development tree | OK |
| `checkpatch.pl --strict` (6.12.121 copy) on the 3 patches | 0 errors, 0 warnings, 0 checks |
| `make W=1 security/enforcer/` | 0 warnings |
| `make vmlinux` (defconfig + enforcer) | OK, 0 warnings; `__lsm_enforcer`, `enforcer_hooks` present |
| `make bzImage` | OK (`arch/x86/boot/bzImage`, about 13 MB) |
| `tools/`: `-Wall -Wextra -Werror`, tests, ASan+UBSan run, shellcheck | OK |
| Boot / functional test | **Not run** (compile-only workstream). `tests/vm-selftest.sh` is untested. |

## Boot in a lab VM `[LAB ONLY]`

Never boot this kernel on a workstation or server. Use a disposable QEMU guest.

**Minimal busybox initramfs** (no root needed on the host; `-enable-kvm` needs access to `/dev/kvm`, otherwise QEMU uses TCG):

```bash
mkdir -p initramfs/{bin,dev,proc,sys,tmp,root,etc}
cp "$(command -v busybox)" initramfs/bin/busybox          # must be statically linked
cp tools/enforcerctl-static initramfs/bin/enforcerctl
cp policy/example.policy initramfs/etc/enforcer.policy
cat > initramfs/init <<'EOF'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t securityfs securityfs /sys/kernel/security
mount -t devtmpfs devtmpfs /dev 2>/dev/null
cat /sys/kernel/security/lsm; echo
cat /sys/kernel/security/enforcer/mode
exec setsid cttyhack sh
EOF
chmod +x initramfs/init
(cd initramfs && find . | cpio -o -H newc | gzip -9) > initramfs.cpio.gz

qemu-system-x86_64 -m 1G -smp 2 -nographic -no-reboot \
  -kernel "$HOME/kbuild-enforcer/build-6.12.121/arch/x86/boot/bzImage" \
  -initrd initramfs.cpio.gz \
  -append "console=ttyS0 panic=-1 enforcer=permissive lsm.debug"
```

The example policy names paths that do not exist in the initramfs. Write a policy that matches the guest, for example `deny_exec /bin/busybox` is a bad idea (everything is busybox); copy a binary first (`cp /bin/busybox /tmp/bb2`) and deny the copy.

**Full distribution guest** (to run `tests/vm-selftest.sh`, which needs bash, setpriv and a writable `/root`): boot a cloud image with `-drive file=debian-13-genericcloud-amd64.qcow2,if=virtio` and `-append "root=/dev/vda1 console=ttyS0 lsm=lockdown,yama,enforcer,bpf"`. The defconfig used here builds virtio-blk, virtio-net and ext4 in, but the image's root file system type and partition number must match `[VERIFY: per image]`.

### Expected output (not observed: derived from the code)

```text
[    0.0xxxxx] LSM: initializing lsm=capability,selinux,enforcer
[    0.0xxxxx] enforcer: initialized, mode=permissive
...
capability,selinux,enforcer
permissive
```

With `defconfig`, SELinux is the only other LSM that is built in, so `/sys/kernel/security/lsm` should list `capability,selinux,enforcer` (SELinux runs with no policy loaded). With `lsm.debug` the framework also prints the blob sizes (`cred blob size`, `task blob size`).

A denial in enforcing mode, without auditd (kauditd prints to the console):

```text
audit: type=1400 audit(…): lsm=enforcer op=exec action=denied pid=… comm="sh" path="/tmp/bb2" dev="…" ino=…
```

## Cleanup

Shut the VM down (`poweroff -f`). Nothing is installed on the build host; delete the scratch directory (`$HOME/kbuild-enforcer`) to reclaim about 3 GB.

## Upstreaming: what would be required

This series is **not** upstreamable as is, and is not meant to be:

1. **An LSM ID.** Since 6.8, `struct lsm_id` carries an `LSM_ID_*` value from the UAPI header `include/uapi/linux/lsm.h`. User space sees it through `lsm_list_modules(2)`, `lsm_get_self_attr(2)` and `lsm_set_self_attr(2)`. Upstream allocates the next sequential number when an LSM is merged (113 is IPE in 6.12). No range is reserved for out-of-tree LSMs, so the 1000 used here could collide with another vendor's LSM; it is still very unlikely to collide with an upstream allocation.
2. **The static-call slot.** 6.12 dispatches hooks through static calls sized by `MAX_LSM_COUNT` (`include/linux/lsm_count.h`). Forgetting the entry makes `security_add_hooks()` panic with "Too many LSMs registered" when every other counted LSM is built in.
3. **Review by the LSM maintainers** on linux-security-module@vger.kernel.org, documentation under `Documentation/admin-guide/LSM/`, a MAINTAINERS entry with a real, committed maintainer, and a convincing case for a new LSM instead of a BPF LSM program or an extension of an existing LSM. The LSM tree publishes guidelines for new LSMs `[VERIFY: the current location of the "new LSM" guidelines in the LSM maintainers' repository]`.
4. **Tests** (KUnit or kselftests) and an answer to the known gaps listed below.

## Security analysis

**What it enforces.** A global exec deny-list by inode; for confined tasks, a file-open deny-list by inode, a connect/sendto deny-list by prefix and port, a signal and ptrace barrier towards unconfined tasks, and a module-autoload barrier.

**What it does not enforce (known gaps, deliberate for a teaching LSM):**

- Deny-lists are not least privilege: a **copy** of a denied binary is a different inode and runs. Use an allow-list design (IPE, fs-verity/dm-verity, IMA appraisal) for execution control.
- `deny_exec` does not cover `ld.so /path/to/binary`, interpreters reading a script (`python3 file.py`), or `mmap(PROT_EXEC)` of a file. Covering those needs `mmap_file` and `file_mprotect`.
- Paths are resolved at policy load time in the writer's mount namespace. An overlayfs lower-layer file opened directly is a different inode from its overlay view.
- Pinned paths block unmounting until the policy is replaced.
- Only AF_INET/AF_INET6 connect and sendmsg with an explicit address are checked. SCTP `sctp_connectx()` uses the `sctp_bind_connect` hook, which this LSM does not implement; io_uring connect goes through the same `security_socket_connect()`.
- `task_kill` sees only user-originated signals (`check_kill_permission()` returns early for kernel-generated ones).
- A process with `CAP_MAC_ADMIN` that is not confined can rewrite the policy. Use `lock` after loading.

**Fail-safe properties.** Unparseable policies are rejected as a whole and the previous policy stays active. An empty policy denies nothing, so a misconfigured boot does not lock the machine out. Permissive mode audits would-be denials without enforcing them.
