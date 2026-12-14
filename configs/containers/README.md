# configs/containers — Hardened container configurations

Chapter: [19 — Namespaces, cgroups, process isolation and containers](../../docs/19-containers/README.md).
Every file is a **template**. Pin image digests, adapt UIDs, ports and paths, and test in a
disposable environment first `[LAB ONLY]`.

| Path | Engine | What it hardens | Validated on the lab host |
|---|---|---|---|
| [`docker/daemon.json`](docker/daemon.json) | Docker Engine ≥ 23 (`--validate` exists since 23.0) | daemon-wide defaults: `userns-remap`, `no-new-privileges`, `icc=false`, loopback default bind IP, no userland proxy, private cgroup/IPC namespaces, `init`, journald logging, `live-restore` | `dockerd --validate --config-file daemon.json` → `configuration OK` (Docker 25.0.3). **Not** installed on the host. |
| [`compose/compose.hardened.yaml`](compose/compose.hardened.yaml) | Docker Compose v2 (Compose Specification) | per-service: non-root UID, read-only rootfs, `cap_drop: [ALL]`, `no-new-privileges`, pids/memory/CPU limits, `noexec` tmpfs, internal network, read-only config bind | `docker compose config -q` OK; run with `debian:trixie` (see below) |
| [`podman-quadlet/*.container`, `*.network`](podman-quadlet/) | Podman ≥ 4.4 (Quadlet), cgroup v2 | rootless systemd-managed containers: `UserNS=auto`, `ReadOnly`, `DropCapability=all`, `NoNewPrivileges`, `Mask=`, limits | INI syntax parsed only. Podman is not installed on the lab host, so the units were **not** run. |
| [`kubernetes/`](kubernetes/) | Kubernetes ≥ 1.30 (`appArmorProfile` field), ≥ 1.25 (PSA) | PSS `restricted` namespace labels, Deployment `securityContext`, `hostUsers: false`, no SA token, default-deny NetworkPolicy, Localhost seccomp, quotas | YAML parsed (`yq`, PyYAML). [`check-restricted.py`](kubernetes/check-restricted.py): 0 violations. No cluster, so no server-side dry run. |
| [`lxc-incus/`](lxc-incus/) | LXC ≥ 4.0 (`lxc.cgroup2.*`), Incus 6.x / LXD 5.x | unprivileged idmap, isolated idmap, no nesting, cgroup v2 device allow-list, AppArmor/seccomp | YAML parsed; keys checked against the Incus docs. Not run. |

## Results of the Compose test run (Docker 25.0.3, kernel 6.8, Ubuntu 22.04)

The lab host's Docker address pools were exhausted, and its daemon could not `stat` the bind source
under `$HOME`. The test therefore used an override that set `network_mode: none` and dropped the
bind mount. Everything else ran as written:

```text
uid=65534(nobody) gid=65534(nogroup) groups=65534(nogroup)
CapEff:	0000000000000000
CapBnd:	0000000000000000
NoNewPrivs:	1
Seccomp:	2                                  # filter mode (Docker default profile)
touch: cannot touch '/x': Read-only file system
tmp-writable
sh: 1: /tmp/t: Permission denied            # noexec tmpfs
128                                         # pids.max
268435456                                   # memory.max (256 MiB)
docker-default (enforce)                    # AppArmor
/sbin/docker-init -- sleep infinity         # init: true
unshare: unshare failed: Operation not permitted
mount: /mnt: must be superuser to use mount.
```

The test removed only its own containers (`docker compose -p lks-hardened down`). No image was
pulled or removed.

## Rules applied everywhere

1. **Never** mount `/var/run/docker.sock`, `/run/containerd/containerd.sock`, `/run/podman/podman.sock`
   or host `/` into a container. Access to the socket is root on the host.
2. **Never** use `--privileged`, `--pid=host`, `--net=host`, `--ipc=host`, `--userns=host`,
   `--cap-add=SYS_ADMIN`, `--security-opt seccomp=unconfined` or `apparmor=unconfined` for
   untrusted workloads.
3. Drop **all** capabilities and add back the minimum. `NET_BIND_SERVICE` is rarely needed:
   `net.ipv4.ip_unprivileged_port_start` is namespaced per network namespace.
4. Use a read-only root filesystem with `noexec,nosuid,nodev` tmpfs for scratch space.
5. Set `pids`, memory and CPU limits. A fork bomb in one container must not take down the host.
6. Use user namespaces: `userns-remap`, rootless Podman, `UserNS=auto`, `hostUsers: false`, or the
   Incus/LXC idmap.
7. Keep the runtime's default seccomp and LSM profiles. Make them stricter, never weaker.

## Daemon notes

- `userns-remap: "default"` creates the `dockremap` user and the `/etc/subuid` and `/etc/subgid`
  ranges. It is **incompatible** with `--pid=host`/`--net=host` combined with userns, with some
  volume plugins, and with existing image storage (images are re-extracted under
  `/var/lib/docker/<uid>.<gid>/`). Rootless Docker (`dockerd-rootless-setuptool.sh`) is a stronger
  alternative.
- `ip: 127.0.0.1` makes `-p 8080:80` bind to loopback unless an address is given explicitly. This
  avoids the well-known bypass where published ports skip host `INPUT` firewall rules, because
  Docker inserts DNAT in `PREROUTING` and accepts the traffic in its `DOCKER` chain.
- `nproc` is deliberately **not** set in `default-ulimits`. RLIMIT_NPROC counts processes per real
  UID across the host, and with userns-remap all containers share the same remapped UID. Use
  `--pids-limit` (the cgroup `pids.max`) instead.
- `icc: false` applies only to the default `bridge` network. User-defined networks need
  `com.docker.network.bridge.enable_icc=false` or separate networks.
