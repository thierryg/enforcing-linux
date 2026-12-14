# Reference configuration D — High-security infrastructure server

Companion files for [docs/23-reference-architectures/23.D-high-security-server.md](../../../docs/23-reference-architectures/23.D-high-security-server.md) (PKI/CA, identity provider, secrets vault, HSM front end). Kernel baseline 6.12 LTS / 6.18 LTS; x86_64 and ARM64. Verified 2026-12-10.

| File | Install path | Purpose |
|---|---|---|
| `99-lks-ref-d.conf` | `/etc/sysctl.d/99-lks-ref-d.conf` | Strictest sysctl set (49 keys, all checked against `/proc/sys`); several one-way keys; `kernel.modules_disabled` is deliberately **not** here |
| `lks-ref-d.rules` | `/etc/audit/rules.d/lks-ref-d.rules` | STIG/OSPP-style rules reduced to syscalls present on x86_64 and aarch64; `-f 2` (panic when records cannot be delivered) and `-e 2` |
| `kernel-cmdline.txt` | bootloader configuration | Commented command line: `lsm=landlock,lockdown,yama,selinux`, `lockdown=confidentiality`, signed modules, memory hardening |
| `nftables.nft` | `/etc/sysconfig/nftables.conf` (RHEL/Fedora) or `/etc/nftables.conf` | Default drop in all chains; every flow named by destination and port (bastions, clients, DNS, NTP, mirror, log host) |
| `sudoers.d/10-lks-ref-d` | `/etc/sudoers.d/10-lks-ref-d` (mode 0440) | Session recording (`log_input`, `log_output`), `use_pty`, `noexec` for the operator command alias, separate operator and admin groups |
| `systemd/system/lks-modules-lock.service` | `/etc/systemd/system/` | One-shot unit that sets `kernel.modules_disabled=1` after udev coldplug, nftables, storage and network are up |
| `systemd/system/lks-protected.service.d/50-lks-hardening.conf` | `/etc/systemd/system/<service>.service.d/` | Sandbox drop-in for the protected service; rename the directory to the real unit (for example `vault.service.d/`) |

## Distributions

RHEL 10 and clones (primary), Fedora 43, SLES 16, Ubuntu 24.04 LTS with Ubuntu Pro, Debian 13. The design assumes SELinux enforcing; on Ubuntu/Debian replace `selinux` with `apparmor` in `kernel-cmdline.txt` and expect weaker confinement of the protected service. The audit rules header notes the location of the OSPP sample rules per distribution.

## Validate without root (changes nothing on the host)

```console
$ unshare -rn nft -c -f nftables.nft && echo nft-ok
$ for k in $(grep -oE '^[a-z0-9_.]+' 99-lks-ref-d.conf); do test -e "/proc/sys/${k//.//}" || echo "absent: $k"; done
$ visudo -c -f sudoers.d/10-lks-ref-d          # syntax check only
$ systemd-analyze verify systemd/system/lks-modules-lock.service
```

## Install on a lab VM `[LAB ONLY]`

This is the most disruptive set in the series. Snapshot first, keep a console, and read the warnings:

- `-f 2` panics the kernel if audit records cannot be written: set `disk_full_action = halt` (or `single`) and monitor `/var/log/audit` space **before** loading the rules.
- `lks-modules-lock.service` makes module loading impossible until reboot. List every module needed later (on-demand filesystems, USB HSM drivers, IPsec/AF_ALG algorithms) in `/etc/modules-load.d/` first.

```console
# install -m 0644 99-lks-ref-d.conf /etc/sysctl.d/ && sysctl --system
# install -m 0600 nftables.nft /etc/sysconfig/nftables.conf && nft -c -f /etc/sysconfig/nftables.conf && systemctl enable --now nftables
# install -m 0440 sudoers.d/10-lks-ref-d /etc/sudoers.d/ && visudo -c
# install -D -m 0644 systemd/system/lks-protected.service.d/50-lks-hardening.conf /etc/systemd/system/<service>.service.d/50-lks-hardening.conf
# install -m 0644 systemd/system/lks-modules-lock.service /etc/systemd/system/
# systemctl daemon-reload && systemd-analyze security <service>
# install -m 0640 lks-ref-d.rules /etc/audit/rules.d/ && augenrules --load
# systemctl enable lks-modules-lock.service     # only after a reboot test without it
```

## Rollback

`systemctl disable lks-modules-lock.service`, remove the files, `nft flush ruleset`, `systemctl daemon-reload`, then reboot: `-e 2`, `kernel.modules_disabled=1`, `kernel.yama.ptrace_scope=3` and the other one-way settings clear only at reboot.
