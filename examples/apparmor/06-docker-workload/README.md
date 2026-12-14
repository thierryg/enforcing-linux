# 06 — AppArmor profile for a Docker / containerd / Podman workload

**Purpose:** replace Docker's generic `docker-default` profile with a workload-specific one for the official `nginx` image.

**Security property:** `docker-default` allows every file access (`file,`), every capability in the bounding set (`capability,`) and every network family (`network,`). It only blocks known-dangerous kernel interfaces (`/proc/sysrq-trigger`, `/proc/kcore`, most of `/sys`, `mount`). This profile keeps those protective denies and replaces the blanket allows with an allow-list. The result: no raw or packet sockets, no exec outside the entrypoint toolchain, read-only web content, no `mount`/`umount`/`pivot_root`, and with the 4.x variant no nested user namespaces and no io_uring.

## How a container gets its profile

```mermaid
sequenceDiagram
  participant CLI as docker run --security-opt apparmor=P
  participant D as dockerd / containerd
  participant R as runc / crun
  participant K as kernel (AppArmor)
  CLI->>D: create container (AppArmorProfile=P)
  D->>R: OCI spec: process.apparmorProfile = "P"
  R->>K: write "exec P" to /proc/self/attr/apparmor/exec (aa_change_onexec)
  R->>K: execve(entrypoint)
  K-->>R: new task label = P (enforce)
```

The profile has **no attachment path**, because inside the container the binary paths are meaningless to the host. The runtime selects it by name. If profile `P` is not loaded, `docker run` fails.

## Files

| File | ABI | Content |
|---|---|---|
| `docker-nginx-hardened` | 3.0 | full allow-list profile |
| `docker-nginx-hardened.v4` | 4.0 | compact variant with `deny userns`, `deny io_uring` |

## Prerequisites

- Docker Engine (or Podman, or containerd/nerdctl) on an AppArmor host: Ubuntu, Debian or openSUSE Leap 15.
- Kubernetes ≥ 1.30: `securityContext.appArmorProfile: {type: Localhost, localhostProfile: docker-nginx-hardened}`. The profile must be loaded on every node (DaemonSet, or tools such as the Security Profiles Operator). The older annotation `container.apparmor.security.beta.kubernetes.io/<container>` is deprecated.

## Validate

```sh
make check      # PARSE OK: docker-nginx-hardened
make check-v4   # PARSE OK: docker-nginx-hardened.v4
```

On the lab host, an *unmodified* container runs under the built-in profile:

```
$ docker run --rm debian:trixie cat /proc/self/attr/current
docker-default (enforce)
```

## Install and test `[LAB ONLY]` `[ROOT REQUIRED: policy load]`

```sh
sudo apparmor_parser -r docker-nginx-hardened
docker run -d --name web --read-only --tmpfs /var/cache/nginx --tmpfs /var/run \
  --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID --cap-add NET_BIND_SERVICE \
  --security-opt apparmor=docker-nginx-hardened -p 8080:80 nginx:stable
curl -sI http://localhost:8080/ | head -1          # HTTP/1.1 200 OK
docker exec web cat /proc/1/attr/current           # docker-nginx-hardened (enforce)
docker exec web sh -c 'echo x > /usr/share/nginx/html/index.html'   # Permission denied
docker exec web apt-get update                      # exec of /usr/bin/apt-get denied
```

`docker exec` processes enter the **same** profile as the container. That is why the interactive tests above are denied too. For debugging, use a separate `--security-opt apparmor=unconfined` debug container that shares the namespaces, never a weakened production profile.

## Cleanup

`docker rm -f web; sudo apparmor_parser -R docker-nginx-hardened`

## Security analysis

- AppArmor works together with the container's seccomp filter, capability bounding set and namespaces. It is the layer that still holds when a capability has to be granted (for example `dac_override` for the entrypoint).
- `deny network raw` closes the classic `CAP_NET_RAW` ARP/DNS-spoofing path inside a cluster network even if a runtime grants `NET_RAW` by default. Docker grants it by default; containerd/CRI-O may not, depending on configuration `[VERIFY]`.
- Path-based rules match paths **inside the container's mount namespace**. A bind mount at a different path changes what the rules mean, so profile and mount layout must be reviewed together.
- `privileged: true` / `--privileged` disables the AppArmor profile (it runs `unconfined`). Never combine it with this profile and expect confinement.
