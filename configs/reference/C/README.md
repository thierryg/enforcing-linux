# Reference configuration C — Internet-facing production server

Companion files for [docs/23-reference-architectures/23.C-internet-facing-server.md](../../../docs/23-reference-architectures/23.C-internet-facing-server.md). Kernel baseline 6.12 LTS / 6.18 LTS; x86_64 and ARM64. Verified 2026-12-10.

| File | Install path | Purpose |
|---|---|---|
| `99-lks-ref-c.conf` | `/etc/sysctl.d/99-lks-ref-c.conf` | Kernel, network and SYN-flood sysctls (48 keys, all checked against `/proc/sys`) |
| `lks-ref-c.rules` | `/etc/audit/rules.d/lks-ref-c.rules` | auditd rules (web-shell indicators, privilege use); `-c` continue-on-error, `-e 2` at the end |
| `kernel-cmdline.txt` | merged into the bootloader configuration | Commented kernel command line (`lockdown=integrity`, `oops=panic`) |
| `nftables.nft` | `/etc/nftables.conf` (Debian/Ubuntu/Arch) or `/etc/sysconfig/nftables.conf` (RHEL/Fedora) | Public 80/443, SSH from management only, dynamic per-source blocklist, per-UID egress |
| `systemd/system/nginx.service.d/lks-hardening.conf` | `/etc/systemd/system/nginx.service.d/` | Sandboxing drop-in for the distribution nginx unit |
| `systemd/system/lks-app.service` | `/etc/systemd/system/` | Example application unit: no capabilities, cgroup-BPF egress allow-list |
| `systemd/sysusers.d/lks-app.conf` | `/etc/sysusers.d/` | Fixed UID 950 for the application account (referenced by nft and audit rules) |
| `apparmor/usr.sbin.nginx` | `/etc/apparmor.d/usr.sbin.nginx` | Minimal nginx profile (AppArmor distributions only) |

## Distributions

Debian 13, Ubuntu 24.04/26.04 LTS, RHEL 10 and clones, Fedora 43, SLES 16 / openSUSE Leap 16, SLES 15 SP6+. On SELinux distributions (RHEL, Fedora, SLES 16) replace `apparmor` with `selinux` in `kernel-cmdline.txt` and skip `apparmor/`: nginx runs in the `httpd_t` domain of the targeted policy. The nginx worker user is `www-data` (UID 33) on Debian/Ubuntu and `nginx` (a dynamically allocated system UID) on RHEL/Fedora/SUSE: edit `UID_WEB` in `nftables.nft` and `uid=33` in `lks-ref-c.rules`. Likewise set `UID_APT` (Debian/Ubuntu `_apt` user) from `id -u _apt`.

## Validate without root (changes nothing on the host)

```console
$ unshare -rn nft -c -f nftables.nft && echo nft-ok
$ for k in $(grep -oE '^[a-z0-9_.]+' 99-lks-ref-c.conf); do test -e "/proc/sys/${k//.//}" || echo "absent: $k"; done
$ apparmor_parser -Q -K apparmor/usr.sbin.nginx       # parse only, nothing loaded
$ systemd-analyze verify systemd/system/lks-app.service   # in a VM or container
```

`net.netfilter.*` keys appear only after `nf_conntrack` is loaded.

## Install on a lab VM `[LAB ONLY]`

Snapshot first and keep console access: SSH is accepted only from `MGMT_V4`/`MGMT_V6`.

```console
# install -m 0644 99-lks-ref-c.conf /etc/sysctl.d/ && sysctl --system
# install -m 0640 lks-ref-c.rules /etc/audit/rules.d/ && augenrules --load
# install -m 0600 nftables.nft /etc/nftables.conf && nft -c -f /etc/nftables.conf && systemctl enable --now nftables
# install -D -m 0644 systemd/sysusers.d/lks-app.conf /etc/sysusers.d/lks-app.conf && systemd-sysusers
# install -D -m 0644 systemd/system/nginx.service.d/lks-hardening.conf /etc/systemd/system/nginx.service.d/lks-hardening.conf
# systemctl daemon-reload && systemctl restart nginx && systemd-analyze security nginx.service
# install -m 0644 apparmor/usr.sbin.nginx /etc/apparmor.d/ && aa-complain /etc/apparmor.d/usr.sbin.nginx
```

After a week without unexpected `apparmor="ALLOWED"` records in complain mode, switch to enforce with `aa-enforce /etc/apparmor.d/usr.sbin.nginx`.

## Rollback

Remove the files, `systemctl daemon-reload`, `nft flush ruleset`, `sysctl --system`, then reboot to clear the audit immutability (`-e 2`) and the one-way sysctls (`kernel.unprivileged_bpf_disabled=1`, `kernel.kexec_load_disabled=1`).
