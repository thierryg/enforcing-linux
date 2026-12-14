# Validation record — workstream D (chapters 10, 11, 12)

*Lab host: Ubuntu 22.04.5 HWE, kernel 6.8.0-149-generic x86_64, clang 14.0.0, gcc 11.4, bpftool v7.4.0
(libbpf 1.4), nftables v1.0.2, rustc/cargo 1.75.0 (no rustup, no clippy), Python 3.14 (linuxbrew),
shellcheck, mypy, QEMU/KVM. Host sysctls: `kernel.unprivileged_bpf_disabled=2`,
`kernel.perf_event_paranoid=4`, `/sys/kernel/tracing` mode 0700 root.*
*Records from 2026-12-10 (initial) and 2026-12-14 (resumed after interruption).*

Per CONTRIBUTING §6: only what was actually run is recorded as passed. Nothing was loaded into,
attached to, or traced on the host kernel. No sudo was used and the host firewall was never
touched. BPF loading happened only inside a disposable QEMU guest. nftables loading happened only
inside unprivileged user+net namespaces.

## 1. Summary

| Item | Result |
|---|---|
| eBPF firewall examples (10 dirs, 11 objects) | compiled `-Werror`; **all load** through the 6.8 verifier in the VM; **77/77 functional tests pass** |
| eBPF tracing examples trace-01..07 | compiled; **all load** in the VM; attach smoke tests: trace-01, 02, 05 produced records; 03, 07 attached |
| User-space loaders (C) | compiled with the hardening flags; PIE + full RELRO confirmed (`readelf -d`: BIND_NOW, FLAGS_1 NOW PIE) |
| nftables rulesets 01–08 | **8/8 PASS** `nft -c` + real load + reload in `unshare -Urn`; container/k8s rulesets also pass the coexistence check |
| nftables traffic tests | **20/20 PASS** after fixing 3 defects (§4) |
| Python | `py_compile`, 4 unit tests, `mypy --strict`: pass. Live-map operations not run (CAP_BPF) |
| Rust libbpf-rs | `cargo test` 3/3; static build; **end-to-end XDP test in VM 3/3** |
| Rust Aya (user space) | `cargo test` 1/1; static build; **end-to-end XDP test in VM 3/3** |
| Rust Aya (eBPF side) | **not built**: needs nightly + rust-src + bpf-linker (absent) |
| Shell (`examples/nftables/*.sh`, `examples/ebpf/verify/run-vm.sh`, `examples/bash/trace-*/*.sh`, `examples/rust/*/vm-test.sh`) | `shellcheck` clean; `bash -n` clean |
| tracefs recipes (`examples/bash/trace-0[1-6]`) | **not run**: tracefs is root-only on the host |
| bpftrace recipes | **not run**: bpftrace not installed |
| BCC example | **not run**: BCC not installed |

## 2. eBPF build

```
$ make -C examples/ebpf          # rc=0
clang -g -O2 -Wall -Wextra -Werror -Wno-unused-parameter -target bpf -D__TARGET_ARCH_x86 ... -c xdp_blocklist.bpf.c
bpftool gen skeleton xdp_blocklist.bpf.o > xdp_blocklist.skel.h
cc -Wall -Wextra -Werror -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE ... -pie -Wl,-z,relro,-z,now libbpf.a -lelf -lz
$ readelf -d xdp-01-blocklist/xdp_blocklist | grep -E 'BIND_NOW|FLAGS'
 0x0000000000000018 (BIND_NOW)
 0x000000006ffffffb (FLAGS_1)            Flags: NOW PIE
```
Notes: `-U_FORTIFY_SOURCE` is needed because Ubuntu GCC predefines `_FORTIFY_SOURCE=2` and
`-Werror` rejects the redefinition. GCC 11 treats level 3 as 2. `verify/vmtest` is linked
`-static-pie` and uses a `uapi-overlay/` of the kernel's own `linux/bpf.h`, because the 5.15 UAPI
in `/usr/include` lacks `bpf_prog_info.verified_insns`. Generated files (`common/vmlinux.h`,
`*.skel.h`, `uapi-overlay/`, Rust `target/`) are gitignored (`git check-ignore` confirmed).

## 3. QEMU verifier harness (`examples/ebpf/verify/run-vm.sh`)

Guest: the same kernel image as the host, `linux-image-unsigned-6.8.0-149-generic` fetched with
`apt-get download` (unpacked only), booted with `-enable-kvm -cpu host -m 1024 -nic none` and an
initramfs (static busybox, static vmtest, all objects).
Guest reports `bpf_jit_enable=1 jit_harden=0`.

### 3.1 Load (in-kernel verifier), final run 2026-12-14

```
PASS load cgroup-05-skb-egress__cgroup_egress.bpf.o/cg_egress type=cgroup_skb verified_insns=269
PASS load cgroup-06-connect-allowlist__connect_allowlist.bpf.o/allow_connect4 type=cgroup_sock_addr verified_insns=76
PASS load cgroup-06-connect-allowlist__connect_allowlist.bpf.o/allow_connect6 type=cgroup_sock_addr verified_insns=79
PASS load cgroup-06-connect-allowlist__connect_allowlist.bpf.o/allow_sendmsg4 type=cgroup_sock_addr verified_insns=76
PASS load cgroup-06-connect-allowlist__connect_allowlist.bpf.o/allow_sendmsg6 type=cgroup_sock_addr verified_insns=79
PASS load ctl-09-control-plane__fw_dynamic.bpf.o/fw_dynamic type=xdp verified_insns=13053
PASS load ctl-09-control-plane__fw_dynamic_perf.bpf.o/fw_dynamic type=xdp verified_insns=13210
PASS load nf-10-netfilter-bpf__nf_filter.bpf.o/nf_block_port type=netfilter verified_insns=141
PASS load sock-07-socket-filter__syn_filter.bpf.o/syn_only type=socket_filter verified_insns=104
PASS load tc-04-conntrack__tc_conntrack.bpf.o/ct_egress type=sched_cls verified_insns=11646
PASS load tc-04-conntrack__tc_conntrack.bpf.o/ct_ingress type=sched_cls verified_insns=8588
PASS load trace-01-exec__trace_exec.bpf.o/handle_exec type=tracepoint verified_insns=88
PASS load trace-02-connect__trace_connect.bpf.o/trace_tcp_connect type=tracing verified_insns=74
PASS load trace-03-drop-reasons__drop_reasons.bpf.o/handle_kfree_skb type=tracepoint verified_insns=60
PASS load trace-04-module-load__trace_module.bpf.o/{enter_init_module,enter_finit_module,module_load} type=tracepoint
PASS load trace-05-cred-change__trace_cred.bpf.o/on_commit_creds type=tracing verified_insns=620
PASS load trace-06-file-open__trace_open.bpf.o/on_file_open_exit type=tracing verified_insns=130
PASS load trace-07-error-injection-demo__errinj.bpf.o/deny_unshare type=kprobe verified_insns=9
PASS load xdp-01-blocklist__xdp_blocklist.bpf.o/xdp_blocklist type=xdp verified_insns=713
PASS load xdp-02-port-filter__xdp_port_filter.bpf.o/xdp_port_filter type=xdp verified_insns=4536
PASS load xdp-03-ratelimit-synguard__xdp_ratelimit.bpf.o/xdp_ratelimit type=xdp verified_insns=6178
PASS load xdp-08-proto-validate__xdp_validate.bpf.o/xdp_validate type=xdp verified_insns=8945
PASS load lsm-01-connect-cidr__connect_guard.bpf.o/guard_connect type=lsm verified_insns=295   (workstream B)
FAIL load lsm-02-exec-guard__exec_guard.bpf.o                                                 (workstream B, see §6)
```

### 3.2 Functional tests: `SUMMARY test pass=77 fail=0 skip=0`

Per example (full lines in each example README):
xdp-01 5/5 (v4/v6 in and out of the list, IHL<5 malformed); xdp-02 8/8; xdp-03 4/4 (25 SYNs → 20
pass, #21 dropped; NULL, SYN+FIN dropped); tc-04 13/13 (TCP/UDP/ICMP reply tracking, wrong sport
dropped, PMTUD and NDP allowed); cgroup-05 6/6 (3 test_run + real cgroup attach: `sendto` allowed
/ `EPERM` / ok after detach); cgroup-06 5/5 (real `connect()`/`sendto()`, including the
unconnected-UDP bypass blocked by sendmsg4 and a sendmsg6 deny); sock-07 4/4; xdp-08 15/15;
ctl-09 7/7 per variant (ring buffer and perf buffer each delivered exactly 2 drop events, runtime
`default allow` change took effect without reload); nf-10 3/3.

### 3.3 Attach smoke tests (tracing)

```
PASS attach trace-01-exec__trace_exec.bpf.o: trigger '/bin/true' produced 1 ring-buffer records
PASS attach trace-02-connect__trace_connect.bpf.o: trigger 'nc' produced 1 ring-buffer records
PASS attach trace-05-cred-change__trace_cred.bpf.o: trigger 'vmtest' produced 1 ring-buffer records   (vmtest setuid)
PASS attach trace-03-drop-reasons__drop_reasons.bpf.o: 1 program(s) attached (no ring buffer)
PASS attach trace-07-error-injection-demo__errinj.bpf.o: 1 program(s) attached (no ring buffer)
```
trace-06 is load-tested only: it emits only for a loader-set `.rodata` prefix or LSM denials.
The trace-07 enforcement effect was **not** demonstrated: the trigger `unshare -U true` exits 126
in the busybox guest with or without the program.

### 3.4 End-to-end XDP on real traffic (Rust loaders, `LKS_VM_EXTRA`)

```
PASS libbpf-rs: ping 127.0.0.1 (not blocked) answered
PASS libbpf-rs: ping 127.0.0.2 dropped by XDP (blocklist 127.0.0.2/32)
PASS libbpf-rs: after loader exit (link dropped) 127.0.0.2 answers again
PASS aya: ping 127.0.0.3 dropped by XDP (Aya loader, C object)
PASS aya: ping 127.0.0.1 (not blocked) answered
PASS aya: after loader exit 127.0.0.3 answers again
```

### 3.5 Defects the harness found (all fixed)

| Example | Symptom | Root cause | Fix |
|---|---|---|---|
| xdp-08 | verifier: `math between pkt pointer and register with unbounded min value is not allowed` | `be16` byte swap loses the 0..0xffff bound; pointer + unbounded scalar | compare lengths: `tot > (__u32)(data_end - l3)` |
| cgroup-05 | test_run denied allowed destinations | `bpf_prog_test_run_skb()` sets up direct packet access only for tc/LWT (`net/bpf/test_run.c` v6.8) | `bpf_skb_load_bytes()` |
| nf-10 | test_run ACCEPTed blocked port | `bpf_prog_test_run_nf()` defaults to `NF_INET_LOCAL_OUT` = bare IP, no L2 (source read) | test passes `ctx_in {hook=LOCAL_IN, pf=IPV4}`; per-path counters added |
| ctl-09 | compile error | map named `config` collides with a vmlinux.h symbol | renamed `fw_cfg` |
| nf-10 loader | compile error | `<linux/netfilter.h>` drags `<linux/in.h>`, conflicting with glibc | local constants |

## 4. nftables (`examples/nftables`)

```
$ ./validate.sh            # unshare -Urn: nft -c -f, then real load + reload in a throwaway netns
01-workstation/ruleset.nft               PASS check+load+reload (53 objects)
02-server/ruleset.nft                    PASS check+load+reload (86 objects)
03-router/ruleset.nft                    PASS check+load+reload (73 objects)
04-gateway/ruleset.nft                   PASS check+load+reload (117 objects)
05-dmz/ruleset.nft                       PASS check+load+reload (103 objects)
06-high-security-server/ruleset.nft      PASS check+load+reload (80 objects)
07-container-host/ruleset.nft            PASS check+load+reload (75 objects) +coexist
08-kubernetes-node/ruleset.nft           PASS check+load+reload (72 objects) +coexist
ALL PASS
```
Plain `nft -c` as an unprivileged user fails silently (rc=1) on this host; the user-namespace path
is required. Object counts can shift by one or two after the 2026-12-14 fixes.

`./functional-test.sh` (`unshare -Urnpm`, veth topologies, socat/ping traffic): initially
17 passed / 3 failed; after the fixes **20 passed / 0 failed**. The defects:
1. **02-server**, TCP/80 and TCP/443 via SYNPROXY failed. The local socket's SYN-ACK to the
   replayed SYN is ct INVALID at LOCAL_OUT, and the output chain dropped it. Debug counters showed
   4 invalid packets with sport 80/443. Fix: a narrow `tcp sport @synproxy_ports tcp flags &
   (syn|ack) == (syn|ack) ct state invalid accept` before the vmap. The same fix went into
   06-high-security-server.
2. **03-router**, WAN SSH from outside `MGMT_WAN` completed a handshake, because SYNPROXY answers
   before the source policy. Fix: restrict notrack/synproxy to `MGMT_WAN4/6`.
Documented in docs/10 §10.11 4.1 and in the ruleset READMEs.

## 5. Python and Rust

```
$ make -C examples/python/bpf-01-pinned-map-ctl check
Ran 4 tests ... OK
mypy --strict bpfmapctl.py -> Success: no issues found in 1 source file
$ python3 bpfmapctl.py key 203.0.113.0/24  ->  IPv4 key: 18 00 00 00 cb 00 71 00
$ make -C examples/python/bpf-02-bcc-xdp-blocklist check   -> py_compile, mypy --strict OK, make_key OK
$ python3 bcc_xdp_blocklist.py lo 192.0.2.0/24  -> "error: BCC Python bindings not installed" rc=1
$ cargo test   (libbpf-rs-xdp-blocklist)   test result: ok. 3 passed
$ cargo test   (aya-xdp-blocklist)         test result: ok. 1 passed
```
libbpf-rs: `libbpf-sys 1.7.1` refused rustc 1.75 ("requires rustc 1.82"); pinned
`libbpf-rs =0.23.3`, `libbpf-sys =1.4.5` (feature `static`; static build needed
`-L native=/usr/lib/x86_64-linux-gnu`). Aya: `aya =0.12.0` builds on 1.75. `cargo clippy`: not
installed, so not run.

## 6. Findings for other workstreams

- **lsm-02-exec-guard (workstream B)** is rejected by the 6.8 verifier:
  `At program exit the register R0 has smin=-128 smax=127 should have been in [-4095, 0]`.
  The compiler emits `enforce ? -EPERM : 0` as `r8 = -r8; r8 <<= 56; r8 s>>= 56` on a `u8`
  rodata value, which loses the range. Suggested fix: branch explicitly (`if (enforce) return -EPERM; return 0;`)
  or make `enforce` a `bool` compared against 0 before the return.
- The top-level `examples/ebpf/Makefile` builds every `*/Makefile`, including B's `lsm-*` and
  `cookbook-*` dirs. All of them build (rc=0).

## 7. Not tested / limitations

Native-driver and offloaded XDP; throughput; ARM64 builds; the Rust eBPF crate; the BCC program;
the Python control plane against live maps; tracefs/bpftrace recipes on a real host; trace-07's
enforcement effect.

## 8. Open `[VERIFY]` items (chapters 10–12, main ones)

- Docker nftables firewall backend version; Podman/netavark nftables default; kube-proxy
  nftables GA version and ipvs deprecation; Calico nftables dataplane status (10.10).
- CSF/LFD and Shorewall project status (10.9).
- BPF signing upstream state (Hornet, signed-program loading in 6.18/6.19) (11.7).
- Per-command `bpf()` permission checks after the 6.x refactors, in relation to
  `unprivileged_bpf_disabled` (11.6, ctl-09, bpf-01).
- `bpf_skb_ct_lookup` kfunc availability per program type; Alpine kernel BTF (10.12).
- fprobe-event/eprobe/tracefs `gid=` introduction versions; Debian/Ubuntu
  `perf_event_paranoid` levels 3/4; the Phantom attack (DEF CON 29) reference (12.x).
- `BPF_CGROUP_INET_EGRESS` vs `NF_INET_POST_ROUTING` ordering (cgroup-05 README); v4-mapped
  connects and connect4 (cgroup-06); nftables version that lists BPF hooks (nf-10).
- Distribution package names marked `[VERIFY]` in the example READMEs (RHEL CRB `libbpf-devel`,
  the Gentoo clang category, SUSE/Alpine/Void BCC packages).
