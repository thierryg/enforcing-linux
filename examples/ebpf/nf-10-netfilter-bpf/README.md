# nf-10-netfilter-bpf — an eBPF program as a netfilter hook (`BPF_PROG_TYPE_NETFILTER`)

**Purpose.** Show the 6.4 program type that registers a BPF program **as a netfilter hook**,
interleaved by priority with nftables/iptables base chains, and returning netfilter verdicts.

**Mechanism.** `bpf_program__attach_netfilter()` (libbpf 1.3) → `BPF_LINK_CREATE` with
`attach_type = BPF_NETFILTER` → `net/netfilter/nf_bpf_link.c: bpf_nf_link_attach()` →
`nf_register_net_hook()` with `{pf, hooknum, priority}`. The program then runs from
`nf_hook_slow()` like any `nf_hook_ops`. Its context is `struct bpf_nf_ctx { const struct
nf_hook_state *state; struct sk_buff *skb; }`. The verifier only accepts the return values
`NF_DROP` (0) and `NF_ACCEPT` (1). Packet bytes are read through the `bpf_dynptr_from_skb()` and
`bpf_dynptr_slice()` kfuncs.

Why use it rather than XDP/tc: it runs after defragmentation and, at priority > −200
(`NF_IP_PRI_CONNTRACK`), after conntrack has classified the packet. It is visible in
`nft list hooks` `[VERIFY: nftables version that lists BPF hooks]` and in `bpftool link`.

Demo policy: drop inbound IPv4 TCP to `blocked_port` (default 23) at `NF_INET_LOCAL_IN`, priority −128.
Per-path counters (`nfstats`) explain every verdict.

## Build / run

```sh
make
# [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]
sudo ip netns exec fw ./nf_filter -p 23 -r -128
sudo ip netns exec fw bpftool link show          # type netfilter, prog nf_block_port
```

## Expected output (QEMU harness, actual)

```
PASS load nf-10-netfilter-bpf__nf_filter.bpf.o/nf_block_port type=netfilter verified_insns=141 …
PASS nf_block_port: TCP to blocked port 23 -> NF_DROP -> 0
PASS nf_block_port: TCP to port 22 -> NF_ACCEPT -> 1
PASS nf_block_port: UDP -> NF_ACCEPT -> 1
INFO nf_block_port path[5]=1        # NFP_DROP_PORT
```

Test-run caveat found while building this example: `bpf_prog_test_run_nf()` (`net/bpf/test_run.c`)
defaults to `hook = NF_INET_LOCAL_OUT`, and for that hook it expects a **bare IP packet without an
Ethernet header**. The first test run therefore read the Ethernet header as IP and returned
ACCEPT. The harness now passes `ctx_in = {hook = NF_INET_LOCAL_IN, pf = NFPROTO_IPV4}`, and the
kernel then strips the Ethernet header (`eth_type_trans()`).

## Security analysis

- It is a full netfilter hook: a buggy program at an early priority drops traffic before your
  nftables ruleset sees it, and `nft list ruleset` will not show it. Audit with `nft list hooks`
  and `bpftool link`.
- The link is owned by the loader's FD (detached on exit unless pinned), and the kernel rejects
  `NF_IP_PRI_FIRST`/`NF_IP_PRI_LAST`.
- Requires `CONFIG_NETFILTER_BPF_LINK=y` (Ubuntu 6.8: check `/boot/config-$(uname -r)`).
