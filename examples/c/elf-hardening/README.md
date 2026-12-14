# ELF hardening: same program, with and without toolchain hardening

Companion code for [16.4 Executable and library security](../../../docs/16-userspace-hardening/16.4-executable-library-security.md).

## Purpose and security property

`demo.c` is built five ways with GCC and Clang, and `rust-demo/` twice with `rustc`. `elf-check.sh` is a read-only `checksec`-like script that uses only `readelf`. It shows what each flag writes into the ELF image (PIE, RELRO, BIND_NOW, `PT_GNU_STACK`, `__stack_chk_fail`, `*_chk` FORTIFY symbols, the x86 CET property note, RPATH/RUNPATH, TEXTREL). `run-demo.sh` shows what each flag changes at run time:

| Variant | Compiler | Flags (summary) | What happens on a 64-byte `strcpy` into `char[16]` |
|---|---|---|---|
| `demo-plain` | GCC 11 | `-fno-stack-protector -no-pie -z norelro -z lazy -z execstack -D_FORTIFY_SOURCE=0 -fcf-protection=none` | silent corruption, then `SIGSEGV` on return |
| `demo-hardened` | GCC 11 | `-D_FORTIFY_SOURCE=2 -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -fPIE -pie -z relro -z now -z noexecstack` | `*** buffer overflow detected ***` + `SIGABRT` |
| `demo-clang` | Clang 14 | the same with `-D_FORTIFY_SOURCE=3` | same abort |
| `demo-clang-cfi` | Clang 14 | + `-flto -fvisibility=hidden -fsanitize=cfi` (gold + LLVMgold plugin) | same abort; **also** traps (`SIGILL`) on a mistyped indirect call |
| `demo-runpath` | GCC 11 | hardened + `-Wl,-rpath,./lib --enable-new-dtags` | anti-example: a CWD-relative RUNPATH |
| `rust-demo-default` | rustc 1.75 | `-C opt-level=2` | bounds check refuses the copy; `u8` overflow wraps |
| `rust-demo-hardened` | rustc 1.75 | `+ -C overflow-checks=on -C panic=abort -z now -z noexecstack` | overflow panics, abort |

## Prerequisites

| Family | Command |
|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install build-essential clang binutils rustc` (Clang CFI with gold also needs `llvm` for `LLVMgold.so`; on Ubuntu 22.04 it is in `llvm-14`, a dependency of `clang-14`) |
| RHEL/Fedora/CentOS Stream/Rocky/Alma | `dnf install gcc clang llvm binutils rust` (EPEL not needed; `binutils-gold` provides gold on Fedora/RHEL 9) `[VERIFY: package name binutils-gold on RHEL 10]` |
| SUSE/openSUSE | `zypper install gcc clang llvm binutils-gold rust` `[VERIFY: binutils-gold split on SLES 16]` |
| Arch/Manjaro | `pacman -S base-devel clang llvm rust` |
| Gentoo | `emerge --ask sys-devel/gcc sys-devel/clang dev-lang/rust` (gold: `sys-devel/binutils` with `USE=gold`) |
| Alpine | `apk add build-base clang llvm rust` (musl: `_FORTIFY_SOURCE` needs the `fortify-headers` package, which `build-base` pulls in) |
| Void | `xbps-install base-devel clang llvm rust` |
| NixOS | `nix-shell -p gcc clang llvm rustc binutils` (note: the Nix cc-wrapper injects its own hardening flags, controlled by `hardeningDisable`) |

No kernel feature beyond ASLR (`kernel.randomize_va_space=2`) is needed. Nothing requires root.

## Build and run

```console
$ make            # builds all 7 binaries
$ make check      # ELF property table
$ make run        # runtime behavior (aborts and traps are expected)
$ make clean
```

### Expected output (lab host: Ubuntu 22.04, GCC 11.4, Clang 14, glibc 2.35, rustc 1.75, kernel 6.8)

```text
FILE                         PIE   RELRO    NX             CANARY  FORTIFY  CET        RPATH      RUNPATH    TEXTREL
demo-plain                   no    no       no(execstack)  no      0        none       -          -          no
demo-hardened                yes   full     yes            yes     4        IBT+SHSTK  -          -          no
demo-clang                   yes   full     yes            yes     4        IBT+SHSTK  -          -          no
demo-clang-cfi               yes   full     yes            yes     4        IBT+SHSTK  -          -          no
demo-runpath                 yes   full     yes            yes     4        IBT+SHSTK  -          ./lib      no
rust-demo-default            yes   full     yes            no      0        none       -          -          no
rust-demo-hardened           yes   full     yes            no      0        none       -          -          no
```

Runtime highlights (trimmed):

```text
### plain: two runs, main/global fixed (no PIE)
main        = 0x4012f0          <- identical on every run
### hardened: two runs, everything moves (PIE)
main        = 0x603ab03e7450
main        = 0x5e9f25002450
### gcc hardened (FORTIFY=2 -> __strcpy_chk aborts)
*** buffer overflow detected ***: terminated
[exit status 134, killed by signal 6 (ABRT)]
### rust hardened: overflow-checks=on panics
attempt to add with overflow
[exit status 134, killed by signal 6 (ABRT)]
### gcc hardened: mistyped indirect call is NOT detected
indirect call through mistyped pointer returned 42
### clang -fsanitize=cfi: mistyped indirect call traps (SIGILL)
[exit status 132, killed by signal 4 (ILL)]
```

`elf-check.sh -j FILE` prints one JSON object per file for use in CI.

## Security analysis

- **What the flags buy.** PIE + ASLR removes fixed code addresses (ret2text, fixed ROP gadgets). Full RELRO (`-z relro -z now`) makes the GOT read-only after relocation, which removes GOT overwrite. `noexecstack` keeps the stack NX. FORTIFY turns overflows with a compile-time-known destination size into an abort. The canary catches linear stack overflows that reach the return address. `-fstack-clash-protection` probes each page of large stack allocations. `-fcf-protection=full` emits `ENDBR64` and marks the binary IBT/SHSTK-compatible.
- **What they do not buy.** FORTIFY cannot check a destination whose size is not known (level 3 widens coverage to sizes computed at run time). The canary does not detect non-linear writes, overwrites of local variables or function pointers, or information leaks. The CET note is only a *marking*: user-space shadow stacks need a CET-capable CPU, Linux ≥ 6.6 with `CONFIG_X86_USER_SHADOW_STACK`, and glibc ≥ 2.39 with the `glibc.cpu.x86_shstk` tunable. Upstream Linux does not enforce user-space IBT. Clang CFI checks only the *type* of an indirect call target, so a call to another function of the same type still passes.
- **Rust.** Safe Rust removes the memory-corruption class demonstrated here, but `rustc` 1.75 emits no stack canaries and no CET notes on stable. Integer overflow wraps in release builds unless `overflow-checks` is on. Any `unsafe` block or C dependency falls back to the C threat model.
- **RUNPATH anti-pattern.** A relative RUNPATH (`./lib`) resolves against the process's current directory, so anyone who controls the CWD can supply a library. Use `$ORIGIN`-relative paths or none. In secure-execution mode (`AT_SECURE=1`) the loader ignores `LD_LIBRARY_PATH`, accepts only slash-free `LD_PRELOAD` names found in the standard search directories (and only if those objects are set-user-ID), and restricts `$ORIGIN` expansion (see ld.so(8)). Absolute RUNPATH entries are still honored, so they must point to root-owned, non-writable directories.

## Cleanup

`make clean`. No files are created outside this directory.
