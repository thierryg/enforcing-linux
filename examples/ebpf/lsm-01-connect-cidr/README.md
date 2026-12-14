# lsm-01-connect-cidr: BPF LSM egress deny-list by CIDR, per cgroup

Chapter: [04.6 BPF LSM](../../../docs/04-lsm/04.6-bpf-lsm.md)

## Purpose and security property

A BPF LSM program on **`socket_connect`** returns `-EPERM` for `connect(2)` to destinations in an IPv4/IPv6 CIDR
deny list (LPM tries). It covers **IPv4-mapped IPv6** destinations on dual-stack sockets, which would otherwise
bypass the IPv4 rules. Optionally, the policy applies only to tasks inside one cgroup v2 subtree
(`bpf_current_task_under_cgroup()`). Denials are streamed to user space through a ring buffer.

Typical use: forbid workloads from reaching the cloud metadata service (`169.254.169.254/32`, `fd00:ec2::254/128`)
or internal management networks, independently of the network namespace and firewall.

## Prerequisites

- Linux ≥ 5.7 with `CONFIG_BPF_LSM=y`, `CONFIG_DEBUG_INFO_BTF=y`, BPF JIT, and **`bpf` in the active LSM list**.
  The loader refuses to run otherwise, because attached programs would silently never execute.
- Build: clang ≥ 10, bpftool, libbpf ≥ 1.0, libelf, zlib. Package names per family are in
  [04.6 §9](../../../docs/04-lsm/04.6-bpf-lsm.md#9-enabling-it-per-distribution). The Makefile defaults to the
  libbpf copy in Ubuntu's `linux-headers-$(uname -r)` package. Override `LIBBPF_INC`/`LIBBPF_LIBS` for `libbpf-dev`.
- Load/attach: `[ROOT REQUIRED: CAP_BPF + CAP_PERFMON]` `[LAB ONLY]`.

## Build

```bash
make           # bpftool btf dump → vmlinux.h; clang -target bpf; bpftool gen skeleton; gcc loader
make check     # unprivileged prerequisite report (loads nothing)
```

## Run (disposable VM only)

```bash
# [LAB ONLY] [ROOT REQUIRED: CAP_BPF + CAP_PERFMON]
sudo mkdir /sys/fs/cgroup/sandbox
sudo ./connect_guard --cgroup /sys/fs/cgroup/sandbox --deny 169.254.169.254/32 --deny 10.0.0.0/8 --deny fd00::/8
# in another shell:
echo $$ | sudo tee /sys/fs/cgroup/sandbox/cgroup.procs
curl -m2 http://169.254.169.254/      # -> curl: (7) ... Operation not permitted
```

## Expected output

On the lab host (BPF LSM inactive), `./connect_guard --check` exits with status 3:

```text
kernel BTF (/sys/kernel/btf/vmlinux): present
active LSMs: lockdown,capability,landlock,yama,apparmor
BPF LSM: NOT in the active LSM list -> lsm/ programs can load and attach but never run (bpf_lsm_* stubs are not
  registered as hooks).
  Fix (LAB ONLY): CONFIG_BPF_LSM=y and add "bpf" to lsm= on the kernel command line.
kernel.unprivileged_bpf_disabled: 2 (BPF_PROG_TYPE_LSM always needs CAP_BPF+CAP_PERFMON)
```

On an enabled VM, a denied connection prints a line such as
`DENY connect pid=… uid=… comm=curl cgroup=… dst=169.254.169.254 port=80` (format from `on_event()`; not observed
on the lab host).

## Cleanup

Ctrl-C (or SIGTERM): the skeleton is destroyed, the BPF link is closed and the hook detached. Then
`sudo rmdir /sys/fs/cgroup/sandbox` and `make clean`.

## Security analysis

- **Protects:** egress to listed networks through `connect()` (TCP, and UDP `connect`), including from inside
  other network namespaces, because the hook is global.
- **Does not protect:** UDP `sendto()` without `connect()` (add a `socket_sendmsg` program), raw sockets (deny
  `CAP_NET_RAW`), traffic from other cgroups when `--cgroup` is used, or proxies outside the cgroup that connect on
  the workload's behalf. **Detaching the loader is fail-open**: pin the link or supervise the loader, and restrict
  `CAP_BPF`.
- An earlier BPF program's denial (`ret != 0`) is preserved. Rules are inserted *before* attaching, so there is no
  empty-policy window.
