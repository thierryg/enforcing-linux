# AppArmor example profiles

Companion code for [Chapter 06 — AppArmor](../../docs/06-apparmor/README.md).

| Dir | Workload | Shows | 4.x variant |
|---|---|---|---|
| [01-sshd](01-sshd/) | OpenSSH `sshd` (incl. `sshd-session`/`sshd-auth` split) | child profiles (`Cx`), `Ux` boundary, deny rules over `dac_override` | — |
| [02-nginx](02-nginx/) | nginx web server / reverse proxy | exec denial (no webshell exec), log/cache confinement | `ip=`/`port=` network, `deny userns` |
| [03-apache2](03-apache2/) | Apache httpd 2.4 + `mod_apparmor` | hats (`^HAT`), per-vhost confinement | — |
| [04-postgresql](04-postgresql/) | PostgreSQL 14–17 | data-dir-only writes, `archive_command` child profile | — |
| [05-custom-app](05-custom-app/) | custom agent + helper | `Px ->` named transition, `set rlimit`, `audit` rules, `owner` | egress to one IP:port, `priority=` |
| [06-docker-workload](06-docker-workload/) | nginx container image | container profile (no attachment), docker-default protective rules | `deny userns`, `deny io_uring` |
| [07-systemd-service](07-systemd-service/) | systemd service | `AppArmorProfile=` + systemd sandbox | — |

## Validate (unprivileged, loads nothing)

```sh
make check        # every abi/3.0 profile: apparmor_parser -Q -K
make check-v4     # abi/4.0 variants; skipped automatically with a 3.x parser
```

`-Q` (`--skip-kernel-load`) compiles the policy without loading it. `-K` (`--skip-cache`) neither reads nor writes the binary cache. Together they need no privilege and do not change the kernel state.

To validate the 4.x variants on a host that only has AppArmor 3.x, use a disposable container:

```sh
docker run -d --name aa4 debian:trixie sleep infinity
docker exec aa4 sh -c 'apt-get update && apt-get install -y --no-install-recommends apparmor make'
docker cp . aa4:/work && docker exec aa4 make -C /work check check-v4
docker rm -f aa4          # remove only the container you created
```

## Install (any example)

`[LAB ONLY]` `[ROOT REQUIRED: loading policy into the kernel needs CAP_MAC_ADMIN]`

```sh
sudo install -m 0644 <profile> /etc/apparmor.d/
sudo apparmor_parser -r -W /etc/apparmor.d/<profile>   # -r replace, -W write cache
sudo aa-complain /etc/apparmor.d/<profile>              # start in complain mode
# exercise the service, then review: sudo aa-logprof
sudo aa-enforce /etc/apparmor.d/<profile>
```

Cleanup: `sudo apparmor_parser -R /etc/apparmor.d/<profile> && sudo rm /etc/apparmor.d/<profile>`.

Package names for the tools (verified 2026-12-10):

| Family | Command |
|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install apparmor apparmor-utils apparmor-profiles apparmor-profiles-extra` |
| RHEL/Fedora/CentOS Stream/Rocky/Alma/Oracle/Amazon | **not packaged** for enforcement (SELinux is the MAC). Fedora has no `apparmor` package in the main repositories `[VERIFY]` |
| SUSE/openSUSE | `zypper install apparmor-parser apparmor-utils apparmor-profiles` (SLES 16 defaults to SELinux) |
| Arch/Manjaro | `pacman -S apparmor` (plus kernel `lsm=` parameter) |
| Gentoo | `emerge --ask sys-apps/apparmor sys-apps/apparmor-utils` (kernel `CONFIG_SECURITY_APPARMOR=y`) |
| Alpine | `apk add apparmor apparmor-utils apparmor-profiles` `[VERIFY: apparmor-profiles in community]` |
| Void | `xbps-install apparmor` |
| NixOS | `security.apparmor.enable = true;` (`environment.systemPackages = [ pkgs.apparmor-utils ];`) |
