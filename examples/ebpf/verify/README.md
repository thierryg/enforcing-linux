# verify — QEMU harness: real in-kernel verifier + functional tests, without touching the host

**Why.** Loading BPF needs CAP_BPF; the lab host runs `kernel.unprivileged_bpf_disabled=2` and
must not have programs loaded or attached on it. Offline verifiers (PREVAIL) do not implement the
Linux verifier's exact rules. So the harness boots a **disposable QEMU/KVM guest from the same
kernel image as the host** (`linux-image-unsigned-$(uname -r)`, fetched with `apt-get download`;
it is unpacked, never installed). The guest's in-kernel verifier is therefore the one that would
judge the programs on the host.

## What runs in the guest

`run-vm.sh` builds an initramfs containing static busybox, the static `vmtest` binary (libbpf 1.4,
libelf and zlib linked statically, `-static-pie`) and every `examples/ebpf/*/*.bpf.o`. `/init`
then mounts proc, sysfs, bpffs, cgroup2 and tracefs, adds 192.0.2.1 and 198.51.100.1 to `lo`, and
runs:

1. `vmtest load /obj`: every object through `bpf_object__load()`. On success it prints
   `verified_insns` (`bpf_prog_info`, 5.16), the xlated size and the JIT size. On failure it prints
   the full verifier log.
2. `vmtest test /obj`: `tests.h`, 80+ cases. `BPF_PROG_TEST_RUN` with crafted packets
   (`pkt.h`) for XDP, tc, socket filter, cgroup_skb and netfilter programs; real cgroup-v2 attach +
   `connect()`/`sendto()` for the cgroup_skb and sock_addr examples; ring-buffer and perf-buffer
   event delivery for ctl-09.
3. `vmtest attach OBJ CMD`: auto-attach tracing objects, run a trigger, and count ring-buffer records.

Lines start with `PASS`/`FAIL`/`SKIP`/`INFO`. The script exits non-zero on any FAIL.

## Usage

```sh
make -C ..                      # builds every example and verify/vmtest
./run-vm.sh                     # downloads the kernel image into ~/.cache/lks-ebpf-vm once
./run-vm.sh -k /path/vmlinuz -f '^(xdp|tc)-' -o out/run.log
```

Requirements: `qemu-system-x86_64` (KVM if `/dev/kvm` is writable, otherwise TCG), `busybox-static`,
`cpio`, `gzip`; a Debian/Ubuntu host for the automatic kernel download (elsewhere pass `-k`).
The `uapi-overlay/` directory symlinks the kernel's own `linux/bpf.h`, because Ubuntu 22.04's
`/usr/include/linux/bpf.h` (5.15 UAPI) lacks `verified_insns`.

## Results on the lab host (2026-12-10, guest kernel 6.8.0-149-generic, KVM)

All firewall objects (xdp-01/02/03/08, tc-04, cgroup-05/06, sock-07, ctl-09 ×2, nf-10) load,
and their functional tests pass. All trace-* objects load. Full log excerpts and the bugs the harness
caught (xdp-08 verifier rejection, cgroup_skb test_run without direct packet access, netfilter
test_run hook layout) are in [`status/validation-D.md`](../../../status/validation-D.md).

## Safety

Everything happens inside the guest, which has no network (`-nic none`). The host only runs an
unprivileged QEMU process. Temporary files are created with `mktemp` and removed on exit.
