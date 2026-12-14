# Reference configuration E — Network firewall and gateway

Companion files for [docs/23-reference-architectures/23.E-firewall-gateway.md](../../../docs/23-reference-architectures/23.E-firewall-gateway.md). Kernel baseline 6.12 LTS / 6.18 LTS; x86_64 and ARM64. Verified 2026-12-10.

| File | Install path | Purpose |
|---|---|---|
| `99-lks-ref-e.conf` | `/etc/sysctl.d/99-lks-ref-e.conf` | Forwarding, anti-spoofing, conntrack sizing, kernel surface reduction |
| `lks-ref-e.rules` | `/etc/audit/rules.d/lks-ref-e.rules` | auditd rules for augenrules(8); `-f 2` (panic on audit failure) and `-e 2` |
| `kernel-cmdline.txt` | bootloader configuration | Commented kernel command line (`lockdown=confidentiality`, `oops=panic`, serial console) |
| `nftables.nft` | `/etc/nftables.conf` (Debian/Ubuntu/Arch) or `/etc/sysconfig/nftables.conf` (RHEL/Fedora) | Zone firewall: WAN/LAN/DMZ/MGMT, IPv4 NAT, routed IPv6, default deny in every chain |
| `nftables-netdev-ingress.nft` | `/etc/nftables-netdev-ingress.nft` | Optional netdev ingress bogon filter on `wan0` and an example flowtable; devices must exist |
| `systemd/system/nftables-netdev.service` | `/etc/systemd/system/` | Loads the netdev file after the network is up; reloads with `nftables.service` |
| `systemd/system/dnsmasq.service.d/lks-ref-e.conf` | `/etc/systemd/system/dnsmasq.service.d/` | Sandbox for the LAN DHCP/DNS/RA service |

## Distributions

Debian 13, Ubuntu 24.04/26.04 LTS, RHEL 10 and clones, Fedora 43, openSUSE Leap 16 / SLES 16, Arch, Alpine (OpenRC: use the nftables and sysctl files only). On SELinux distributions replace `apparmor` with `selinux` in `kernel-cmdline.txt`. Disable firewalld or ufw: this ruleset owns the whole netfilter configuration (`flush ruleset`).

Packages (names checked on the distribution package sites): `nftables`, `conntrack` + `conntrackd` (Debian/Ubuntu) or `conntrack-tools` (RHEL/Fedora/SUSE/Arch), `keepalived`, `dnsmasq`, `chrony`; auditd is `auditd` on Debian/Ubuntu and `audit` elsewhere.

## Validate without root (changes nothing on the host)

```console
$ unshare -rn nft -c -f nftables.nft && echo ok
$ unshare -rn sh -c 'for i in wan0 lan0 dmz0; do ip link add $i type dummy; done;
      nft -c -f nftables.nft && nft -c -f nftables-netdev-ingress.nft' && echo ok
$ systemd-analyze verify ./systemd/system/nftables-netdev.service   # in a VM/container with nftables.service
```

`unshare -rn` creates a user and network namespace owned by the caller; the ruleset is checked (or even loaded) there and disappears with the namespace.

## Install on a lab VM `[LAB ONLY]`

Use a VM with four NICs (or VLAN sub-interfaces) renamed to `wan0`, `lan0`, `dmz0`, `mgmt0` with systemd `.link` files, or edit the `define` lines. Keep a serial console: a wrong ruleset cuts SSH.

```console
# echo nf_conntrack > /etc/modules-load.d/lks-conntrack.conf && modprobe nf_conntrack
# install -m 0644 99-lks-ref-e.conf /etc/sysctl.d/ && sysctl --system
# nft -c -f nftables.nft && install -m 0600 nftables.nft /etc/nftables.conf
# systemctl enable --now nftables
# install -m 0600 nftables-netdev-ingress.nft /etc/
# install -m 0644 systemd/system/nftables-netdev.service /etc/systemd/system/
# install -D -m 0644 systemd/system/dnsmasq.service.d/lks-ref-e.conf /etc/systemd/system/dnsmasq.service.d/lks-ref-e.conf
# systemctl daemon-reload && systemctl enable --now nftables-netdev
# install -m 0640 lks-ref-e.rules /etc/audit/rules.d/ && augenrules --load
```

Load `nf_conntrack` before `sysctl --system`, otherwise the `net.netfilter.*` keys do not exist yet and are skipped. Test from each zone (`nc -vz`, `ping -6`) and watch `journalctl -k -g lks-E`.

## Rollback

`nft flush ruleset` restores pass-all forwarding **and** leaves `ip_forward=1`: on a real gateway, set `sysctl -w net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0` first, then flush. Remove the files and reboot to clear `-e 2`, `kernel.yama.ptrace_scope=3` and the other one-way settings.
