# tc-04-conntrack — stateful host filter in tc (TCX or clsact) with a BPF conntrack map

**Purpose.** Ingress default-deny with reply tracking: inbound packets are accepted only if they
answer a flow this host opened, target an allowed local service, or are ICMP control messages the
stack needs.

**Security property.** Unsolicited inbound traffic is dropped before netfilter, and the connection
state is an inspectable BPF map (`bpftool map dump name ct_table`).

## How it works

```mermaid
sequenceDiagram
  participant App as local app
  participant EG as ct_egress (tc egress)
  participant CT as ct_table (LRU hash)
  participant IN as ct_ingress (tc ingress)
  participant Peer
  App->>EG: SYN 192.0.2.10:40000 → 198.51.100.1:443
  EG->>CT: insert reply key {198.51.100.1:443 → 192.0.2.10:40000} state NEW
  EG-->>Peer: TC_ACT_OK
  Peer->>IN: SYN-ACK 198.51.100.1:443 → 192.0.2.10:40000
  IN->>CT: lookup hit → state ESTABLISHED, refresh
  IN-->>App: TC_ACT_OK
  Peer->>IN: SYN 203.0.113.5 → :22 (no entry, no service)
  IN-->>Peer: TC_ACT_SHOT
```

Timeouts are `.rodata` constants: TCP established 3600 s, TCP new/closing 30 s, UDP 60 s, ICMP 30 s.
Entries expire lazily on lookup; the LRU map evicts under pressure.

**Attach.** TCX first (kernel 6.6, `bpf_program__attach_tcx()`, libbpf 1.3): link-based, owned by the
loader's file descriptor, and ordered with `bpf_mprog`. If TCX is unavailable, the loader falls back
to a `clsact` qdisc plus `bpf_tc_attach()` (`-L` forces the fallback). Under TCX, returning
`TC_ACT_OK` ends the chain (`TCX_PASS`). Return `TCX_NEXT` (-1) instead if other programs, for
example a CNI's, must still run after this one.

## Build / run

```sh
make
# [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]
sudo ip netns exec fw ./tc_conntrack -i veth0 -t 22 -u 51820
sudo ip netns exec fw bpftool map dump name ct_table      # live state
```

## Expected output (QEMU harness, actual)

```
PASS ct_ingress: unsolicited SYN to tcp/22 (no service) dropped -> 2
PASS ct_ingress: SYN to tcp/22 after opening service passed -> 0
PASS ct_egress: outbound SYN tracked -> 0
PASS ct_ingress: SYN-ACK reply matched conntrack entry -> 0
PASS ct_ingress: same peer, wrong source port dropped -> 2
PASS ct_egress: outbound DNS query tracked -> 0
PASS ct_ingress: DNS reply matched -> 0
PASS ct_ingress: UDP to untracked port dropped -> 2
PASS ct_egress: ICMP echo request tracked -> 0
PASS ct_ingress: ICMP echo reply matched -> 0
PASS ct_ingress: unsolicited echo reply dropped -> 2
PASS ct_ingress: ICMP dest-unreachable allowed (PMTUD) -> 0
PASS ct_ingress: ICMPv6 neighbor solicitation allowed -> 0
```

## Security analysis: this is not nf_conntrack

| Property | `nf_conntrack` | this example |
|---|---|---|
| TCP window tracking (`tcp_in_window()`) | yes | **no**: a blind attacker who guesses the 4-tuple can inject |
| ICMP errors matched to the embedded flow ("related") | yes | accepted by type only |
| Helpers (FTP, SIP), NAT, zones | yes | no |
| Fragment handling | defrag before conntrack | non-first fragments passed to the stack (`nf_defrag` + netfilter must back it) |
| Table exhaustion behavior | drop new flows (`nf_conntrack_max`) | LRU eviction: a flood of **outbound** flows can evict live entries (fail-closed for replies) |

Use it to learn the mechanics, as a pre-filter in front of nftables, or in environments where
netfilter is not available. Do not use it as a replacement for `ct state established,related`.
