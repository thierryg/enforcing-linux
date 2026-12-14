# aya-xdp-blocklist — the XDP blocklist with Aya (pure-Rust eBPF)

**Purpose.** Show both halves of an Aya project, and be honest about which half the lab host can build.

| Crate | Role | Toolchain | Lab host status |
|---|---|---|---|
| `aya-xdp-blocklist` | user-space loader (Aya 0.12, pure Rust: no libbpf, no libelf) | stable Rust ≥ 1.75 | **built, unit-tested, and run in the QEMU guest** |
| `aya-xdp-blocklist-common` | `#[repr(C)]` types shared by both sides (`no_std`) | stable | built |
| `aya-xdp-blocklist-ebpf` | the XDP program in Rust (`aya-ebpf`) | **nightly** + `rust-src` + `bpf-linker`, target `bpfel-unknown-none` | **not built** (rustc 1.75 stable only, no rustup, no bpf-linker) — `[UNVERIFIED]` |

The Rust eBPF program uses the same program and map names as the C object
[`xdp-01-blocklist`](../../ebpf/xdp-01-blocklist/README.md), so the loader runs either object. On
the lab host it was tested with the C object: that exercises Aya's ELF/BTF parser, map creation,
LPM updates through `aya::maps::LpmTrie`, the program load through the real verifier, and the XDP
link attach.

## Build

```sh
cargo test                                         # stable, unprivileged
RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target x86_64-unknown-linux-gnu
# eBPF side (another machine):
rustup toolchain install nightly --component rust-src && cargo install bpf-linker
cd aya-xdp-blocklist-ebpf && cargo +nightly build --release
```

Toolchain packages: Debian/Ubuntu `apt install cargo rustc` (too old for current Aya; use
rustup), Fedora `dnf install cargo rust`, Arch `pacman -S rustup`, Alpine `apk add rustup`, NixOS
`pkgs.rustup`. Aya itself is a crates.io dependency. `bpf-linker` needs LLVM and is installed with
`cargo install bpf-linker`. Gentoo: `dev-lang/rust` or rustup.

## Run

```sh
# [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]
sudo ip netns exec fw ./aya-xdp-blocklist ../../ebpf/xdp-01-blocklist/xdp_blocklist.bpf.o veth0 192.0.2.2/32
```

## Expected output (actual: QEMU guest, kernel 6.8.0-149-generic, `vm-test.sh` via `LKS_VM_EXTRA`)

```
PASS aya: ping 127.0.0.3 dropped by XDP (Aya loader, C object)
PASS aya: ping 127.0.0.1 (not blocked) answered
PASS aya: after loader exit 127.0.0.3 answers again
```

To reproduce: copy the static binary and `vm-test.sh` (as `run.sh`) into a directory, then run
`LKS_VM_EXTRA=<dir> ../../ebpf/verify/run-vm.sh`.

## Security analysis

- Aya's loader is memory-safe Rust and links no C (no libbpf/libelf), which shrinks the
  privileged loader's attack surface. The eBPF side still contains `unsafe` blocks for packet
  pointers: Rust's guarantees stop at the verifier boundary, and the **verifier** enforces
  memory safety in the kernel.
- Versions are pinned (`aya = "=0.12.0"`) because newer releases need a newer rustc. Pinning and
  `Cargo.lock` are also supply-chain controls for a component that runs with CAP_BPF.
