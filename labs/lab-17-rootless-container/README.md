# Lab 17 — Rootless containers with Podman: subordinate IDs, user namespaces, pasta, and a hardened run

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (user namespaces `CONFIG_USER_NS`, cgroup v2; Rocky 9's 5.14 also works) · **Distributions:** Debian 13 (Podman 5.4.2), Ubuntu 24.04 LTS (Podman 4.9.3), Fedora 45 (Podman 6.2.1), Rocky Linux 9 (Podman 5.8.5) / 10 (Podman 6.1.4) · **Tools:** podman, passt/pasta, newuidmap/newgidmap (shadow-utils), crun, systemd-run, loginctl; Docker rootless as an alternative · **Architectures:** x86_64, ARM64 · **Maturity:** stable · **Verified:** 2026-12-14 against the Podman release notes (5.0, 6.0), Podman `troubleshooting.md` and `rootless.md`, containers/common source (`pkg/apparmor`), user_namespaces(7), subuid(5), Docker rootless documentation, and package databases of Debian 13, Ubuntu 24.04, Rocky 9/10 and Fedora 45

**Lab card:** VM `fedora` or `rocky9` (SELinux) **and** `debian13` or `ubuntu2404` (AppArmor), 2 GiB RAM, 2 vCPUs · 60 min · intermediate · SPEC §9, §18, §24 (lab 17) · `[LAB ONLY]` `[ROOT REQUIRED: creating the lab user, subordinate ID ranges and lingering; the containers themselves run without root]`

## Contents

1. [Objectives](#1-objectives)
2. [Prerequisites](#2-prerequisites)
3. [Required packages](#3-required-packages)
4. [Architecture](#4-architecture)
5. [Source code](#5-source-code)
6. [Configuration](#6-configuration)
7. [Execution commands](#7-execution-commands)
8. [Expected output](#8-expected-output)
9. [Verification](#9-verification)
10. [Troubleshooting](#10-troubleshooting)
11. [Cleanup](#11-cleanup)
12. [Security analysis](#12-security-analysis)
13. [Further exercises](#13-further-exercises)

## 1. Objectives

- Create a dedicated unprivileged user and give it **subordinate UID/GID ranges** (`/etc/subuid`, `/etc/subgid`); understand how the setuid helpers `newuidmap`/`newgidmap` turn them into a **user namespace** mapping.
- Read the mapping with `podman unshare cat /proc/self/uid_map`, and see which host UID owns a file written by a container.
- Identify the **rootless network stack**: pasta (passt) by default since Podman 5.0, slirp4netns removed in Podman 6.0, slirp4netns still the default on Ubuntu 24.04's Podman 4.9.
- Run a container with **no capabilities** (`--cap-drop=all`), **`no-new-privileges`**, a **read-only rootfs**, the **default seccomp profile**, and resource limits; compare with the defaults.
- See how the host MAC layer applies: **SELinux** (`container_t`, `:Z` relabeling) on Fedora/Rocky versus **AppArmor** on Debian/Ubuntu, where rootless Podman does **not** apply a profile to the container.
- Know the Docker rootless alternative and how it differs.

## 2. Prerequisites

- VMs: `labs/common/vm/create-vm.sh --distro fedora --name lab17f` and `--distro debian13 --name lab17d`. Run the same lab on both and compare section 8.
- Network access from the VM to `docker.io` (the probe image is built `FROM docker.io/library/alpine:3.22`).
- cgroup v2 (default on every listed release). Podman 6 refuses to run on cgroup v1.
- Background: [docs/09 namespaces and cgroups](../../docs/09-namespaces-cgroups/README.md), [docs/18 container security](../../docs/18-container-security/README.md), [configs/containers/](../../configs/containers/).

## 3. Required packages

| Distribution | Command | Podman | Default rootless network |
|---|---|---|---|
| Debian 13 | `apt install podman passt uidmap systemd-container` | 5.4.2 | pasta |
| Ubuntu 24.04 | `apt install podman passt slirp4netns uidmap systemd-container` | 4.9.3 | slirp4netns (pasta with `--network=pasta`) |
| Fedora 45 | `dnf install podman passt systemd-container` | 6.2.1 | pasta (slirp4netns removed) |
| Rocky 9 | `dnf install podman passt systemd-container` (`shadow-utils` provides `newuidmap`) | 5.8.5 | pasta |
| Rocky 10 | as Rocky 9 | 6.1.4 | pasta (slirp4netns removed) |
| openSUSE Tumbleweed | `zypper install podman passt` `[VERIFY: package names]` | current | pasta |
| Arch | `pacman -S podman passt` | current | pasta |
| Docker rootless (alternative) | Docker's repository: `docker-ce docker-ce-rootless-extras` (Debian/Ubuntu/Fedora/RHEL), or the static `rootless` installer | — | RootlessKit + slirp4netns or pasta |

Versions were read from the distribution package databases on 2026-12-14: `dpkg-query`/`apt-cache policy` in `debian:trixie` and `ubuntu:24.04` containers, `rpm -q` in `rockylinux:9`, `dnf info` in `fedora:latest` (fc45), and the Rocky 10 AppStream directory listing. The Ubuntu 24.04 and Debian 13 `docker.io` packages do **not** ship `dockerd-rootless-setuptool.sh` (checked in the Ubuntu 24.04 package file list); use Docker's own repository for rootless Docker.

## 4. Architecture

```mermaid
flowchart TB
  subgraph HOST["Host (initial user namespace)"]
    U["lks-rootless uid 1001<br/>/etc/subuid lks-rootless:165536:65536"]
    NU["newuidmap / newgidmap<br/>setuid root or file caps<br/>writes uid_map after checking /etc/subuid"]
    P[podman] --> NU
    U --> P
    PA["pasta (passt)<br/>user-mode TCP/UDP/ICMP translation,<br/>no root, no bridge"]
    SEL["SELinux: container_t + MCS pair<br/>(applied in rootless mode)"]
    AA["AppArmor: rootless Podman applies NO profile<br/>(containers/common pkg/apparmor)"]
  end
  subgraph USERNS["Container user namespace (owned by uid 1001)"]
    MAP["uid_map:<br/>0 → 1001 (1 id)<br/>1..65536 → 165536..231071"]
    C["container process uid 10001<br/>= host uid 175536<br/>caps: none (cap-drop=all)<br/>no_new_privs, seccomp mode 2<br/>rootfs read-only"]
  end
  P -->|crun: clone NEWUSER, NEWNS, NEWPID, NEWNET, NEWIPC, NEWUTS, NEWCGROUP| USERNS
  PA <-->|tap fd in container netns| C
  SEL -.-> C
  AA -.-> C
```

Why rootless matters: in a rootful container, uid 0 inside **is** uid 0 on the host (the identity map `0 0 4294967295`, see section 8), so any escape lands as root. In a rootless container, uid 0 inside is the unprivileged user outside, and capabilities held inside the namespace apply only to objects that namespace owns. The kernel attack surface is still shared: an exploitable kernel bug reachable from inside a user namespace is reachable from a rootless container too (section 12).

## 5. Source code

| File | Role |
|---|---|
| [`src/Containerfile`](src/Containerfile) | `FROM docker.io/library/alpine:3.22`, a non-root user (uid 10001), `probe.sh` as entrypoint. |
| [`src/probe.sh`](src/probe.sh) | POSIX sh: prints `id`, `uid_map`, `gid_map`, `CapEff`/`CapBnd`, `NoNewPrivs`, `Seccomp`, the LSM label from `/proc/self/attr/current`, and tests rootfs, `/tmp`, `/data` writes and `chown`. |
| [`run.sh`](run.sh) | `prepare`, `inspect`, `build`, `harden`, `all`. All Podman commands run as `lks-rootless` through `systemd-run --machine=lks-rootless@ --user --pipe --wait`. |
| [`verify.sh`](verify.sh) | 12 checks: user, subuid/subgid, linger, mapping, hardened-run properties, pasta default. |
| [`cleanup.sh`](cleanup.sh) | `podman system reset --force` as the user, disable linger, `userdel -r`. |

The hardened invocation:

```bash
podman run --rm --name lks17-hardened \
  --cap-drop=all \
  --security-opt no-new-privileges \
  --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m \
  --pids-limit 64 --memory 64m \
  -v "$HOME/lab17/data:/data:Z" \
  localhost/lks-probe:17
```

**Why `systemd-run --machine=user@`.** Rootless Podman with cgroup v2 needs a real login session: `XDG_RUNTIME_DIR=/run/user/UID`, the user's D-Bus, and a delegated cgroup subtree from `user@UID.service`. `sudo -u` and `su -c` provide none of these and fail with `XDG_RUNTIME_DIR ... is not owned by the current user` or cgroup errors. The Podman troubleshooting guide documents exactly this `systemd-run` invocation (or `machinectl shell user@`, or `ssh user@localhost`). `loginctl enable-linger` keeps the user manager running without a login.

## 6. Configuration

| File | Purpose |
|---|---|
| `/etc/subuid`, `/etc/subgid` | `user:start:count`. `useradd` from shadow-utils allocates 65536 IDs for new non-system users (`SUB_UID_MIN`, `SUB_UID_COUNT` in `/etc/login.defs`); `run.sh` adds a range with `usermod --add-subuids` only if none exists. Ranges must not overlap between users. |
| `~/.config/containers/containers.conf` | Per-user overrides: `[network] default_rootless_network_cmd = "pasta"`, `[containers] default_capabilities = [...]`, `seccomp_profile = "..."`, `no_new_privileges`. System-wide: `/etc/containers/containers.conf`, defaults in `/usr/share/containers/containers.conf`. |
| `~/.config/containers/storage.conf` | Storage driver (overlay with native rootless overlay on kernel ≥ 5.13, or fuse-overlayfs). |
| `/usr/share/containers/seccomp.json` | Default seccomp profile (containers-common): an allowlist with argument filters (for example `clone`/`unshare` namespace flags, `personality`), default action `SCMP_ACT_ERRNO`. Shown by `podman info` as `seccompProfilePath`. |
| `kernel.apparmor_restrict_unprivileged_userns` (Ubuntu 24.04) | Set to 1 by default: unconfined programs may create a user namespace but get no capabilities in it. Ubuntu's `apparmor` package ships `/etc/apparmor.d/podman`, `crun`, `runc`, `buildah`, `rootlesskit`, `slirp4netns` profiles that grant `userns`. |
| `user.max_user_namespaces` | 0 disables user namespaces (some hardening guides do this); rootless containers then cannot start. |

SELinux versus AppArmor for a bind mount: on Fedora/Rocky, `:Z` relabels the host directory to `container_file_t` with the container's MCS categories, so only that container can use it (`:z` = shared label for several containers). Without it, `container_t` cannot write a `user_home_t` directory and the probe prints `/data: NOT writable`. On Debian/Ubuntu (no SELinux) the option is ignored.

## 7. Execution commands

```bash
cd ~/enforcing-linux/labs/lab-17-rootless-container
sudo ./run.sh --dry-run all
sudo ./run.sh prepare
sudo ./run.sh inspect
sudo ./run.sh build
sudo ./run.sh harden
sudo ./verify.sh
# interactive, as the lab user
sudo machinectl shell lks-rootless@
podman unshare cat /proc/self/uid_map
podman run --rm -it --cap-drop=all --security-opt no-new-privileges docker.io/library/alpine:3.22 sh
podman top -l user huser capeff seccomp label      # in another shell: user vs host user, caps, LSM label
ps -o user,pid,cmd -u 175536                         # on the host: the container process as a subordinate uid
```

Docker rootless, for comparison (Docker's repository installed):

```bash
sudo apt install docker-ce docker-ce-rootless-extras uidmap     # or dnf on Fedora/RHEL
dockerd-rootless-setuptool.sh install                           # as the unprivileged user
systemctl --user enable --now docker
export DOCKER_HOST=unix://$XDG_RUNTIME_DIR/docker.sock
docker info --format '{{.SecurityOptions}}'                     # name=seccomp,... name=rootless
```

## 8. Expected output

The values below follow from the documented behavior and the versions above; they have **not** been recorded in a VM yet `[VERIFY: record on fedora and debian13]`. The probe itself was executed in a rootful Docker container on the authors' Ubuntu 22.04 host, which gives the contrast:

```text
# rootful Docker, same flags (host: Ubuntu 22.04, Docker, AppArmor)
id:            uid=10001 gid=0(root) groups=0(root)
uid_map:        0 0 4294967295;          <- identity map: container uid = host uid
CapEff:	0000000000000000
CapBnd:	0000000000000000
NoNewPrivs:	1
Seccomp:	2
LSM label:     docker-default (enforce)
rootfs:        read-only
chown to 0:    denied (no CAP_CHOWN)
```

Rootless Podman on Debian 13 (lab user `lab` = 1000 with `100000:65536`, so `lks-rootless` = 1001 with `165536:65536`):

```text
[lab] user namespace of rootless Podman (inside / outside / length)
         0       1001          1
         1     165536      65536
...
net backend:    netavark
NetworkMode: pasta
[lab] 1) default rootless run: Podman's 11 default capabilities, seccomp on
id:            uid=10001(probe) gid=10001(probe) groups=10001(probe)
uid_map:        0 1001 1; 1 165536 65536;
CapEff:	0000000000000000          <- non-root user: no effective caps
CapBnd:	00000000800405fb          <- CHOWN DAC_OVERRIDE FOWNER FSETID KILL SETGID SETUID SETPCAP NET_BIND_SERVICE SYS_CHROOT SETFCAP
NoNewPrivs:	0
Seccomp:	2
LSM label:     unconfined           <- AppArmor host: no profile in rootless mode
rootfs:        WRITABLE
[lab] 2) hardened ...
CapBnd:	0000000000000000
NoNewPrivs:	1
Seccomp:	2
rootfs:        read-only
/tmp:          writable
/data:         writable (see owner on the host)
[lab] 3) on the host: who owns the file the container (uid 10001) wrote?
-rw-r--r-- 1 175536 175536 29 Dec 14 18:00 written-by-container
```

On Fedora/Rocky the label line reads `system_u:system_r:container_t:s0:c123,c456` (random MCS pair per container), and `selinux: true`. On Ubuntu 24.04 (Podman 4.9.3) `NetworkMode` is `slirp4netns`. `0x800405fb` decodes to exactly the 11 capabilities in `default_capabilities` of containers.conf (`capsh --decode=800405fb`).

## 9. Verification

```bash
sudo ./verify.sh
```

Twelve checks: the user, its subuid and subgid ranges, linger, the mapping (`0 <uid> 1` then `1 <start> 65536`), a hardened run with zero effective and bounding capabilities, `NoNewPrivs: 1`, `Seccomp: 2`, a read-only rootfs, and no override of the pasta default on Podman ≥ 5. The checks run a throwaway `--rm` container as the lab user.

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `newuidmap: write to uid_map failed: Operation not permitted` | No range for the user in `/etc/subuid`, `newuidmap` lost its setuid bit or file capability, or Podman runs inside a container without the privileges to nest user namespaces (seen in a Docker container during this lab's validation). |
| `cannot clone: Operation not permitted` / `user namespaces are not enabled` | `user.max_user_namespaces=0`, or a seccomp/AppArmor policy forbids `unshare(CLONE_NEWUSER)`. Ubuntu 24.04: check `dmesg` for `apparmor="DENIED" operation="userns_create"` and that `/etc/apparmor.d/podman` is loaded. |
| `XDG_RUNTIME_DIR ... is not owned by the current user`, `no systemd user session` | Podman started with `sudo -u`/`su`. Use `systemd-run --machine=user@ --user`, `machinectl shell user@` or SSH. |
| `ERRO[0000] cannot find newuidmap` | Debian/Ubuntu: install `uidmap`. |
| `pasta failed ... not found` | Install `passt`. On Podman 6, `--network=slirp4netns` is rejected: slirp4netns support was removed. |
| `/data: NOT writable` on Fedora/Rocky | Missing `:Z` (SELinux), or the directory is not owned by the container uid: `podman unshare chown 10001:10001 dir`. |
| `--memory`: `cgroup controller memory not available` | The memory controller is not delegated to the user (`cat /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.controllers`); add a `Delegate=` drop-in for `user@.service`. |
| Ports < 1024 cannot be published | Rootless: `net.ipv4.ip_unprivileged_port_start` (default 1024). Publish 8080 instead, or lower the sysctl knowingly. |

## 11. Cleanup

```bash
sudo ./cleanup.sh --dry-run
sudo ./cleanup.sh
```

`podman system reset --force` runs as the user and deletes its containers, images, volumes and storage, including files owned by subordinate UIDs that the user could not remove with `rm` (it runs inside the user namespace). Then linger is disabled, the session is terminated and `userdel -r` removes the account, its home and its `/etc/subuid` and `/etc/subgid` entries `[VERIFY: subid removal per distribution]`.

## 12. Security analysis

- **What rootless gives:** a container escape lands as an unprivileged host user with no access to other users' files, no `CAP_*` in the initial namespace, and resources limited by that user's cgroup. Image files owned by subordinate UIDs cannot be modified even by the user outside the namespace without `podman unshare`.
- **What it does not give:** the kernel is shared. User namespaces expose code paths to unprivileged users that otherwise need `CAP_SYS_ADMIN` or `CAP_NET_ADMIN` (mounting some filesystems, nftables in a private netns, as used in [lab 18](../lab-18-nftables/README.md)); many local privilege-escalation CVEs were reachable only through unprivileged user namespaces, which is why Ubuntu restricts them and some baselines set `user.max_user_namespaces=0` on hosts that do not run rootless containers. That is the trade-off: rootless containers versus a smaller kernel attack surface.
- **Capabilities:** `--cap-drop=all` empties the bounding set, so even a setuid binary in the image cannot regain capabilities in the container's namespace; `no-new-privileges` (`PR_SET_NO_NEW_PRIVS`) additionally stops setuid/file-capability elevation and is required for unprivileged seccomp filter installation.
- **seccomp:** the default profile (`/usr/share/containers/seccomp.json`, checked in Debian 13's containers-common) denies by default (`SCMP_ACT_ERRNO`); `kexec_load` is always denied, `open_by_handle_at` and `bpf` are allowed only when the container holds `CAP_DAC_READ_SEARCH` or `CAP_SYS_ADMIN`/`CAP_BPF` (never with `--cap-drop=all`), and `add_key` is not listed at all; `keyctl`, `ptrace` and argument-filtered `personality` stay allowed. It reduces, but does not replace, kernel hardening. See [lab 14](../lab-14-seccomp-filter/README.md).
- **MAC asymmetry:** on SELinux hosts, rootless containers still run as `container_t` with MCS separation, which blocks container-to-container access and access to host files that are not `container_file_t`. On AppArmor hosts, containers/common skips the `containers-default` profile in rootless mode, so the container process is AppArmor-unconfined; isolation rests on the user namespace, capabilities and seccomp. Rootful Podman and Docker do apply `containers-default-*` / `docker-default`.
- **Read-only rootfs:** prevents persistence and binary replacement inside the container; combine with `noexec` tmpfs mounts for scratch space.
- **Network:** pasta runs as the user, needs no bridge or iptables/nftables rules on the host, and forwards published ports from host sockets. A rootless container cannot sniff or spoof on host interfaces.
- **Docker rootless** gives equivalent user-namespace isolation through RootlessKit, but the daemon remains a long-running process per user; Podman is daemonless (each container is a child of conmon).

## 13. Further exercises

1. Run with `--userns=keep-id` and compare `id`, the mapping and file ownership in `/data`. When is it useful (developer bind mounts) and what does it weaken?
2. Write a custom seccomp profile that also denies `ptrace` and `personality` (`--security-opt seccomp=profile.json`), and confirm with `grep Seccomp_filters /proc/self/status`.
3. Turn the hardened run into a **Quadlet** unit (`~/.config/containers/systemd/lks-probe.container`) with `ReadOnly=true`, `DropCapability=all`, `NoNewPrivileges=true`, and start it with `systemctl --user`.
4. On Fedora, compare `podman run --security-opt label=disable` with the default and read the AVC denials (`ausearch -m avc -ts recent`) when `:Z` is missing.
5. Set `user.max_user_namespaces=0` in a VM and observe which programs break (Podman, Chromium/Firefox sandboxes, bubblewrap/Flatpak).
6. Repeat with Docker rootless and compare `docker info` security options, network driver, and the process tree (`pstree -u`).

## Verification log

- Package versions (Debian 13, Ubuntu 24.04, Rocky 9, Fedora 45) from container package databases; Rocky 10 from the `dl.rockylinux.org` AppStream listing (podman 6.1.4).
- Podman 5.0 made pasta the default (Podman blog, 5.0 release); Podman 6.0 removed slirp4netns, CNI, iptables, cgroup v1 and BoltDB (release notes of v6.0.0, repository now `github.com/podman-container-tools/podman`). Podman 4.9.3's vendored containers/common sets `DefaultRootlessNetworkCmd: "slirp4netns"`. `Host.RootlessNetworkCmd` exists in Podman 5.4.2 `libpod/define/info.go` but not in 5.0.0, so `run.sh` reads the network mode from `podman inspect` instead.
- containers/common `pkg/apparmor/apparmor_linux.go`, `CheckProfileAndLoadDefault()`: in rootless mode the default profile is skipped ("Skipping loading default AppArmor profile (rootless mode)").
- Ubuntu 24.04 `apparmor` package file list: `/etc/apparmor.d/{podman,crun,runc,buildah,rootlesskit,slirp4netns}` present. Ubuntu 24.04 `docker.io` contains no rootless setup tool.
- `/usr/share/containers/seccomp.json` (Debian 13) inspected for `kexec_load`, `open_by_handle_at`, `bpf`, `add_key`, `keyctl`, `ptrace`, `personality`.
- `useradd` in `debian:trixie` allocated `lks-rootless:100000:65536` in both `/etc/subuid` and `/etc/subgid`.
- `probe.sh` executed in a rootful Docker container (alpine:3.21) with `--cap-drop=all --security-opt no-new-privileges --read-only`: output in section 8.
- Attempt to run rootless Podman 5.4.2 inside a Docker container failed at `newuidmap` (nested user namespaces); the rootless outputs are therefore not recorded.
- `shellcheck -x` clean; `run.sh --dry-run all` and `cleanup.sh --dry-run` rc=0 on the host; real `run.sh prepare` refused (not a VM).
- Open items: `[VERIFY: record section 8 on fedora and debian13]`, `[VERIFY: openSUSE package names]`, `[VERIFY: subid removal by userdel per distribution]`, `[VERIFY: whether systemd-run --machine=user@ needs systemd-container (machined)]`.

## References

- Podman, *Basic setup and use of Podman in a rootless environment* (`rootless.md`): https://github.com/podman-container-tools/podman/blob/main/docs/tutorials/rootless_tutorial.md
- Podman `troubleshooting.md` (rootless + cgroup v2 sessions, `systemd-run --machine=user@`): https://github.com/podman-container-tools/podman/blob/main/troubleshooting.md
- Podman blog, *Podman 5.0 has been released* (pasta default): https://blog.podman.io/2024/03/podman-5-0-has-been-released/
- Podman v6.0.0 release notes: https://github.com/podman-container-tools/podman/releases/tag/v6.0.0
- passt/pasta: https://passt.top/passt/about/
- containers/common, `pkg/apparmor/apparmor_linux.go`: https://github.com/containers/common/blob/main/pkg/apparmor/apparmor_linux.go
- containers.conf(5): https://github.com/containers/common/blob/main/docs/containers.conf.5.md
- user_namespaces(7): https://man7.org/linux/man-pages/man7/user_namespaces.7.html
- subuid(5) and newuidmap(1): https://man7.org/linux/man-pages/man5/subuid.5.html
- Docker, *Rootless mode*: https://docs.docker.com/engine/security/rootless/
- Ubuntu, *Unprivileged user namespace restrictions* (24.04): https://ubuntu.com/blog/ubuntu-23-10-restricted-unprivileged-user-namespaces
