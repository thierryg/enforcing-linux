# examples/python — Python and eBPF (chapter 11.10)

| Directory | What | Dependencies | Tested here |
|---|---|---|---|
| [`bpf-01-pinned-map-ctl`](bpf-01-pinned-map-ctl/README.md) | Control plane for pinned LPM blocklists via raw `bpf(2)` + ctypes | none | unit tests + `mypy --strict`; live maps not run (needs CAP_BPF) |
| [`bpf-02-bcc-xdp-blocklist`](bpf-02-bcc-xdp-blocklist/README.md) | XDP IPv4 blocklist written with BCC | BCC Python bindings | `py_compile`, `mypy --strict`; BCC not installed |

pyroute2 can attach existing BPF programs to tc (`IPRoute().tc(... bpf ...)`) but does not compile BPF.
It is not installed on the lab host and is discussed in [11.10](../../docs/11-ebpf/11.10-language-bindings.md).
