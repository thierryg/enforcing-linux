# ctl-09-control-plane — dynamic XDP policy driven by a C control plane (`fwctl`)

**Purpose.** Show the production pattern for eBPF firewalls. The data-plane program is loaded and
verified **once**, the whole policy lives in maps, and a user-space control plane changes it at
runtime. Drop events reach user space through a **ring buffer** or, in a second build of the same
source, a **perf buffer**.

## Components

| File | Role |
|---|---|
| `fw_dynamic.bpf.c` | XDP rule engine: source bans (LPM v4/v6, optional expiry) → per-(proto, port) ALLOW/DROP rules → default action for NEW TCP (SYN without ACK) and UDP |
| `fw_dynamic.bpf.o` / `fw_dynamic_perf.bpf.o` | Same source; the second is compiled with `-DFW_USE_PERFBUF` (see the Makefile rule) |
| `fw_dynamic.skel.h` / `fw_dynamic_perf.skel.h` | Two libbpf skeletons (`struct fw_dynamic_bpf`, `struct fw_dynamic_perf_bpf`) |
| `fwctl.c` | Control plane: `run` (load, pin, attach, stream events) and policy sub-commands on the pinned maps |
| `fw_dynamic.h` | Shared map value/key types |

Maps (pinned in `PINDIR`, default `/sys/fs/bpf/fwctl`, mode 0700): `fw_cfg` (array[1]:
default_action, log_drops), `block_v4`/`block_v6` (LPM; value `{expires_ns, hits}`), `port_rules`
(hash), `fwstats` (per-CPU), `events`.

### Ring buffer vs perf buffer

| | `BPF_MAP_TYPE_RINGBUF` (5.8) | `BPF_MAP_TYPE_PERF_EVENT_ARRAY` (4.3) |
|---|---|---|
| Buffers | one, shared by all CPUs | one per CPU |
| Ordering | global, in submission order | per CPU only |
| API (BPF side) | `bpf_ringbuf_reserve()` + `submit()` (zero copy) or `bpf_ringbuf_output()` | `bpf_perf_event_output()` (copies from the stack) |
| Memory | sized once | N_CPU × pages, mostly idle |
| Loss reporting | reservation fails (count it yourself) | `lost_cb` per CPU |
| User side | `ring_buffer__new/poll` | `perf_buffer__new/poll` |

## Usage

```sh
make
# data plane — [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN] [LAB ONLY]
sudo ip netns exec fw ./fwctl run -i veth0 -m skb            # or: run ... --perf
# policy (other terminal, same netns not required — maps are global objects)
sudo ./fwctl allow tcp 22
sudo ./fwctl default drop               # NEW inbound TCP/UDP without a rule is dropped
sudo ./fwctl block 203.0.113.0/24 600   # 10-minute ban (CLOCK_MONOTONIC, like bpf_ktime_get_ns)
sudo ./fwctl list; sudo ./fwctl stats; sudo ./fwctl gc
```

Event line (illustrative): `drop default-drop proto=6 192.0.2.2:51000 -> 192.0.2.1:80`.

## Expected output (QEMU harness, actual — run for BOTH objects)

```
PASS load ctl-09-control-plane__fw_dynamic.bpf.o/fw_dynamic type=xdp verified_insns=13053 …
PASS load ctl-09-control-plane__fw_dynamic_perf.bpf.o/fw_dynamic type=xdp verified_insns=13210 …
PASS fw_dynamic: SYN to tcp/22 (allow rule) passed -> 2
PASS fw_dynamic: SYN to tcp/80 (default drop) dropped -> 1
PASS fw_dynamic: ACK to tcp/80 passed (not NEW) -> 2
PASS fw_dynamic: SYN from banned 203.0.113.0/24 dropped -> 1
PASS fw_dynamic: SYN from EXPIRED ban 192.0.2.0/24 passed -> 2
PASS fw_dynamic: after `default allow`, SYN to tcp/80 passed -> 2
PASS ctl-09-control-plane__fw_dynamic.bpf.o: ring buffer delivered 2 drop events
PASS ctl-09-control-plane__fw_dynamic_perf.bpf.o: perf buffer delivered 2 drop events
```

## Security analysis

- **Who can change the policy**: anyone who can `BPF_OBJ_GET` the pinned maps. That takes file
  permission on the pin path plus the `bpf(2)` permission checks: with
  `kernel.unprivileged_bpf_disabled ≠ 0`, effectively CAP_BPF. The pin directory is created with
  mode 0700. LSMs can mediate map access (`security_bpf_map()`; SELinux `bpf { map_read map_write }`).
  For read-only consumers, open with `BPF_F_RDONLY` (`bpf_obj_get_opts(.file_flags)`).
- **Atomicity**: each element update is atomic, but a multi-rule change is not. Packets can see a
  half-applied policy. For transactional swaps, build a new inner map and switch it in a
  `BPF_MAP_TYPE_HASH_OF_MAPS`/`ARRAY_OF_MAPS`, or flip a generation index in `fw_cfg`.
- **Expiry is lazy**: expired bans stop matching immediately (checked per packet), but they occupy
  trie slots until `fwctl gc` deletes them. Run `gc` from a timer.
- **Persistence**: the legacy XDP attachment survives the loader (SIGKILL); `run` detaches on
  SIGINT/SIGTERM. For a supervisor-independent data plane, use `bpf_program__attach_xdp()`
  (a `bpf_link`, 5.9) and pin the link. Pinned links survive the process and are removed with
  `rm` on the pin.
