# Reference configuration A — Hardened workstation

Companion files for [docs/23-reference-architectures/23.A-hardened-workstation.md](../../../docs/23-reference-architectures/23.A-hardened-workstation.md). Kernel baseline 6.12 LTS / 6.18 LTS; x86_64 and ARM64. Verified 2026-12-10.

| File | Install path | Purpose |
|---|---|---|
| `99-lks-ref-a.conf` | `/etc/sysctl.d/99-lks-ref-a.conf` | Kernel and network sysctls (37 keys, all checked against `/proc/sys`) |
| `lks-ref-a.rules` | `/etc/audit/rules.d/lks-ref-a.rules` | auditd rules for augenrules(8); ends with `-e 2` (immutable until reboot) |
| `kernel-cmdline.txt` | merged into the bootloader configuration | Commented kernel command line |
| `nftables.nft` | `/etc/nftables.conf` (Debian/Ubuntu/Arch) or `/etc/sysconfig/nftables.conf` (RHEL/Fedora) | Default-deny inet ruleset with egress allow-list |
| `systemd/coredump.conf.d/lks-ref-a.conf` | `/etc/systemd/coredump.conf.d/` | Disable core dump storage |
| `systemd/journald.conf.d/lks-ref-a.conf` | `/etc/systemd/journald.conf.d/` | Persistent, sealed journal |
| `systemd/system/tmp.mount.d/lks-ref-a.conf` | `/etc/systemd/system/tmp.mount.d/` | `/tmp` as tmpfs with `nosuid,nodev,noexec` |
| `usbguard/usbguard-daemon.conf.lks-ref-a` | merge into `/etc/usbguard/usbguard-daemon.conf` | Block-by-default USB policy |

## Distributions

Debian 13, Ubuntu 24.04/26.04 LTS, Fedora 43, RHEL 10 and clones, openSUSE Leap 16/Tumbleweed, SLES 16, Arch. On SELinux distributions (Fedora, RHEL, SLES 16, Tumbleweed) replace `apparmor` with `selinux` in the `lsm=` line of `kernel-cmdline.txt`. On distributions with firewalld or ufw active, use either the front end or `nftables.nft`, not both.

## Validate without root (changes nothing on the host)

```console
$ unshare -rn nft -c -f nftables.nft && echo nft-ok      # user + network namespace
$ systemd-analyze verify tmp.mount                        # after copying the drop-in, in a VM or container
$ for k in $(grep -oE '^[a-z0-9_.]+' 99-lks-ref-a.conf); do test -e "/proc/sys/${k//.//}" || echo "absent: $k"; done
```

## Install on a lab VM `[LAB ONLY]`

Take a snapshot first, and keep console access: the firewall blocks inbound SSH and the audit rules become immutable.

```console
# install -m 0644 99-lks-ref-a.conf /etc/sysctl.d/ && sysctl --system
# install -m 0640 lks-ref-a.rules /etc/audit/rules.d/ && augenrules --load
# install -m 0600 nftables.nft /etc/nftables.conf && systemctl enable --now nftables
# install -D -m 0644 systemd/coredump.conf.d/lks-ref-a.conf /etc/systemd/coredump.conf.d/lks-ref-a.conf
# install -D -m 0644 systemd/journald.conf.d/lks-ref-a.conf /etc/systemd/journald.conf.d/lks-ref-a.conf
# install -D -m 0644 systemd/system/tmp.mount.d/lks-ref-a.conf /etc/systemd/system/tmp.mount.d/lks-ref-a.conf
# systemctl daemon-reload && systemctl restart systemd-journald && systemctl enable tmp.mount
```

Kernel command line: Debian/Ubuntu edit `GRUB_CMDLINE_LINUX` in `/etc/default/grub` and run `update-grub`; RHEL/Fedora run `grubby --update-kernel=ALL --args="..."`; UKI/systemd-boot setups edit `/etc/kernel/cmdline` and rebuild the image. Edit `define DNS_V4`, `DNS_V6` and `VPN_V4` in `nftables.nft` to your network before loading it. Package names: `nftables`, `usbguard`; auditd is `auditd` on Debian/Ubuntu and `audit` on RHEL/Fedora/SUSE/Arch.

## Rollback

Remove the files, run `sysctl --system`, `nft flush ruleset`, and reboot (required to clear `-e 2` audit immutability and the one-way sysctls `kernel.unprivileged_bpf_disabled=1` and `kernel.kexec_load_disabled=1`).
