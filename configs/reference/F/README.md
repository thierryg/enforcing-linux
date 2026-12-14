# Reference configuration F — Container host (Podman / Docker)

Companion files for [docs/23-reference-architectures/23.F-container-host.md](../../../docs/23-reference-architectures/23.F-container-host.md). Kernel baseline 6.12 LTS / 6.18 LTS; x86_64 and ARM64. Verified 2026-12-10.

| File | Install path | Purpose |
|---|---|---|
| `99-lks-ref-f.conf` | `/etc/sysctl.d/99-lks-ref-f.conf` | 29 keys (all present in `/proc/sys`): `unprivileged_bpf_disabled=2`, JIT hardening, ptrace, kexec, filesystem protections; user namespaces stay enabled for rootless containers |
| `lks-ref-f.rules` | `/etc/audit/rules.d/lks-ref-f.rules` | Engine/runtime binaries, engine configuration and ID maps, the Docker socket, namespace and escape-primitive syscalls; `-f 1`, `-e 2` |
| `kernel-cmdline.txt` | bootloader configuration | `lsm=landlock,lockdown,yama,selinux,bpf`, `lockdown=integrity`, memory hardening |
| `nftables.nft` | `/etc/nftables.d/` or included from the distribution nftables configuration | Host policy in its own `table inet lks_host`; **never** `flush ruleset`, which would delete Docker's or netavark's NAT tables |
| `containers.conf` | `/etc/containers/containers.conf` | Podman ≥ 5.0 defaults: reduced default capabilities (Podman default minus `SYS_CHROOT`), keys from containers.conf(5) |
| `daemon.json` | `/etc/docker/daemon.json` | Docker Engine: `userns-remap`, `no-new-privileges`, `icc=false`, `live-restore`, no userland proxy, journald logging |

## Distributions

Debian 13, Ubuntu 24.04 LTS, RHEL 9/10 and rebuilds, Fedora 41+, SLES 16 / openSUSE; image-based Fedora CoreOS and Flatcar (use Ignition/Butane to place the same files). On AppArmor distributions (Debian, Ubuntu) replace `selinux` with `apparmor` in `kernel-cmdline.txt`; containers then run under the engine's default AppArmor profile (`containers-default-<version>` for Podman, `docker-default` for Docker). Use either `containers.conf` (Podman) or `daemon.json` (Docker), or both if both engines are installed.

## Validate without root (changes nothing on the host)

```console
$ unshare -rn nft -c -f nftables.nft && echo nft-ok
$ for k in $(grep -oE '^[a-z0-9_.]+' 99-lks-ref-f.conf); do test -e "/proc/sys/${k//.//}" || echo "absent: $k"; done
$ python3 -c 'import json,sys; json.load(open("daemon.json")); print("json ok")'
$ python3 -c 'import tomllib; tomllib.load(open("containers.conf","rb")); print("toml ok")'
```

## Install on a lab VM `[LAB ONLY]`

`userns-remap` changes Docker's storage root (`/var/lib/docker/<uid>.<gid>/`): existing images and containers become invisible. Use a fresh VM.

```console
# install -m 0644 99-lks-ref-f.conf /etc/sysctl.d/ && sysctl --system
# install -m 0640 lks-ref-f.rules /etc/audit/rules.d/ && augenrules --load
# install -D -m 0600 nftables.nft /etc/nftables.d/lks-ref-f.nft && nft -f /etc/nftables.d/lks-ref-f.nft
# install -m 0644 containers.conf /etc/containers/containers.conf          # Podman
# install -m 0644 daemon.json /etc/docker/daemon.json && systemctl restart docker   # Docker
# podman info --format '{{.Host.Security}}' ; docker info --format '{{.SecurityOptions}}'
```

Make the nftables file persistent through the distribution mechanism (an `include` line in `/etc/nftables.conf` or `/etc/sysconfig/nftables.conf`), loaded **before** the engine starts so the engine's tables are added after it.

## Rollback

Remove the files, `nft delete table inet lks_host`, restart the engine, `sysctl --system`, then reboot to clear `-e 2` and the one-way sysctls (`kernel.kexec_load_disabled=1`).
