# aya-lsm-policy: a BPF LSM policy engine in Rust (Aya), a subset of the C engine

> **Kernel baseline:** BPF LSM ≥ 5.7. Semantics checked against 6.8 and 6.12 (see 31.2) · **Tools:** aya 0.16.0, aya-ebpf 0.3.0 (pinned with `=`), rustc ≥ 1.98 stable for user space, nightly + `rust-src` + `bpf-linker` for the eBPF crate · **Architectures:** x86_64, ARM64 (`bpfel-unknown-none`) · **Maturity:** teaching example · **Verified:** 2026-12-10. **API checked against the published crate sources. Not compiled.**

`[UNVERIFIED: not compiled]` aya 0.16.0 declares `edition = "2024"` and `rust-version = "1.98.0"`. The lab host has rustc/cargo 1.75, with no rustup, no nightly and no `bpf-linker`, so neither crate that depends on Aya could be built. Only `aya-lsm-policy-common` was compiled (rustc 1.75, edition 2021 override), to check struct sizes: `Event` = 48, `InodeKey` = 16, `NetRule` = 8.

Walkthrough and comparison with the libbpf version: [docs/31-implementation-cookbook/31.2-bpf-lsm-policy-engine.md](../../../docs/31-implementation-cookbook/31.2-bpf-lsm-policy-engine.md#the-aya-rust-port). The full-featured engine is [examples/ebpf/cookbook-lsm-policy-engine](../../ebpf/cookbook-lsm-policy-engine/).

## What it does

| Program | Hook | Map | Verdict |
|---|---|---|---|
| `lsmpol_open` | `file_open` | `FILE_DENY: HashMap<InodeKey, FileRule>` | `-EACCES` |
| `lsmpol_connect` | `socket_connect` (IPv4 only) | `NET_DENY_V4: LpmTrie<[u8;4], NetRule>` | `-EACCES` |

Events go to `EVENTS: RingBuf`. `MODE` holds key 0, where 0 means audit and 1 means enforce. Maps are pinned in `/sys/fs/bpf/aya_lsm_policy` (mode 0700). Both programs honor the trailing `ret` argument (`ctx.arg(argc)`).

## Layout

```
Cargo.toml                    workspace (user space + common)
aya-lsm-policy-common/        #[repr(C)] shared types, aya::Pod behind feature "user"
aya-lsm-policy-ebpf/          #![no_std] eBPF programs (built separately, nightly)
  .cargo/config.toml          target bpfel-unknown-none, build-std=core, --btf
  src/main.rs
  src/vmlinux.rs              NOT shipped: generate for your target kernel (below)
aya-lsm-policy/               loader + CLI
```

## Build (no privilege)

```sh
# 1. Toolchains (user-local; nothing system-wide)
rustup toolchain install stable nightly
rustup component add rust-src --toolchain nightly
cargo install bpf-linker            # links LLVM bitcode into BPF ELF, emits BTF
# 2. Kernel bindings for the TARGET kernel (no CO-RE for Rust field accesses)
cargo install --git https://github.com/aya-rs/aya aya-tool      # [VERIFY: install method]
aya-tool generate file inode super_block sockaddr sockaddr_in \
    > aya-lsm-policy-ebpf/src/vmlinux.rs
# 3. eBPF object
(cd aya-lsm-policy-ebpf && cargo +nightly build --release)
# 4. Loader (embeds the object with include_bytes_aligned!)
cargo build --release -p aya-lsm-policy
cargo clippy -p aya-lsm-policy -- -D warnings
```

**CO-RE caveat.** `aya-ebpf` 0.3.0 has no equivalent of clang's `preserve_access_index`, so the offsets of `file.f_inode`, `inode.i_sb` and the other fields are baked in from `vmlinux.rs`. Rebuild for every kernel you deploy to. The C engine relocates them at load time.

## Run `[LAB ONLY]` `[ROOT REQUIRED: CAP_BPF + CAP_PERFMON to load BPF_PROG_TYPE_LSM; write access to bpffs]`

Requires `bpf` in `/sys/kernel/security/lsm`. Without it the programs attach but never run.

```sh
sudo ./target/release/aya-lsm-policy --deny-open /etc/shadow --deny-connect 169.254.169.254:80
sudo ./target/release/aya-lsm-policy --enforce --deny-open /etc/shadow
```

Expected output `[UNVERIFIED: not executed]`:

```
attached (enforce); Ctrl-C to detach
open    tgid=4242 cgroup=8123 dev=253:1 ino=1311234 ret=-13
connect tgid=4250 cgroup=9001 daddr=169.254.169.254 dport=80 ret=-13
```

## Cleanup

Ctrl-C (or killing the process) closes the link fds, and the kernel detaches the programs. The pinned maps stay. Remove them with:

```sh
sudo rm -r /sys/fs/bpf/aya_lsm_policy
```

## Security analysis

The pitfalls are the same as for the C engine (31.2 §Pitfalls): `bpf` must be active in `lsm=`, copies and `ld.so` evade inode rules, `sendmsg`/TFO evade connect rules, and anyone holding `CAP_BPF`/`CAP_SYS_ADMIN` can tamper with it. On top of those, this port has **no IPv6 handling at all**. An `AF_INET6` socket connecting to `::ffff:a.b.c.d` bypasses `NET_DENY_V4`, which the C version handles. Treat the port as a demonstration of the Aya API, not as a policy you can deploy.
