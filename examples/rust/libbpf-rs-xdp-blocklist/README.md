# libbpf-rs-xdp-blocklist — loading the C/CO-RE object from Rust with libbpf-rs

**Purpose.** Use the reference C library (libbpf, through `libbpf-sys`) from a Rust control plane.
It loads the clang-built object of [`xdp-01-blocklist`](../../ebpf/xdp-01-blocklist/README.md),
fills its LPM maps, and attaches it with an XDP `bpf_link`.

**Why it matters.** This is the common production split: BPF programs in C with CO-RE, and the
control plane in a memory-safe language. Compared with Aya, libbpf-rs gets libbpf's exact
semantics (CO-RE, skeletons via `libbpf-cargo`, new features first), at the cost of linking C
(libbpf, libelf, zlib) into the privileged loader.

## Build

```sh
cargo test                                   # 3 unit tests (LPM key layout)
RUSTFLAGS="-L native=/usr/lib/x86_64-linux-gnu -C target-feature=+crt-static" \
  cargo build --release --target x86_64-unknown-linux-gnu   # static binary (libbpf-sys "static")
```

Pins for rustc 1.75 (lab host): `libbpf-rs = "=0.23.3"` and `libbpf-sys = "=1.4.5"`, because
libbpf-sys 1.7 requires rustc ≥ 1.82 (cargo 1.75 has no MSRV-aware resolver). `Cargo.lock` is
committed. Native build dependencies for libbpf-sys: a C compiler, `make`, `pkg-config`, the
libelf and zlib development packages (Debian/Ubuntu `libelf-dev zlib1g-dev`, Fedora
`elfutils-libelf-devel zlib-devel`, Arch `libelf zlib`, Alpine `elfutils-dev zlib-dev`
`[VERIFY: static libelf/zlib availability per distribution]`). `cargo clippy` could not be run:
clippy is not installed on the lab host.

## Run

```sh
# [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]
sudo ip netns exec fw ./libbpf-rs-xdp-blocklist ../../ebpf/xdp-01-blocklist/xdp_blocklist.bpf.o \
     "$(cat /sys/class/net/veth0/ifindex)" 192.0.2.2/32 2001:db8:bad::/48
```

## Expected output (actual: QEMU guest, kernel 6.8.0-149-generic, `vm-test.sh`)

```
PASS libbpf-rs: ping 127.0.0.1 (not blocked) answered
PASS libbpf-rs: ping 127.0.0.2 dropped by XDP (blocklist 127.0.0.2/32)
PASS libbpf-rs: after loader exit (link dropped) 127.0.0.2 answers again
```

The third line shows the `bpf_link` property: when the owning process dies, the XDP program is
detached. The legacy netlink attach used by the C loaders does not behave that way.

## Security analysis

The loader validates all CIDRs before making any `bpf()` call. Programs and maps are looked up by
name, and a missing name is an error rather than a panic. The link is held for the process
lifetime and never pinned, so a crashed control plane cannot leave a stale filter behind. The
reverse risk follows from that: a supervisor restart briefly removes the protection. Pin the link
(`Link::pin`) if fail-closed persistence matters more.
