# Reference configuration B — Hardened Linux server

Companion files for [docs/23-reference-architectures/23.B-hardened-server.md](../../../docs/23-reference-architectures/23.B-hardened-server.md). Kernel baseline 6.12 LTS / 6.18 LTS; x86_64 and ARM64. Verified 2026-12-10.

| File | Install path | Purpose |
|---|---|---|
| `99-lks-ref-b.conf` | `/etc/sysctl.d/99-lks-ref-b.conf` | Kernel, filesystem and network sysctls (48 keys, all checked against `/proc/sys`) |
| `lks-ref-b.rules` | `/etc/audit/rules.d/lks-ref-b.rules` | auditd rules for augenrules(8); `-f 1` and `-e 2` |
| `kernel-cmdline.txt` | bootloader configuration | Commented kernel command line (`lockdown=integrity`, `module.sig_enforce=1`, memory hardening, `oops=panic`) |
| `nftables.nft` | `/etc/nftables.conf` (Debian/Ubuntu/Arch) or `/etc/sysconfig/nftables.conf` (RHEL/Fedora) | Default deny in input, forward and output; the `define` block at the top is the only per-site part |
| `ssh/50-lks-ref-b.conf` | `/etc/ssh/sshd_config.d/50-lks-ref-b.conf` | sshd hardening drop-in (keys only, no root login); OpenSSH ≥ 8.0 |
| `systemd/system.conf.d/lks-ref-b.conf` | `/etc/systemd/system.conf.d/` | Manager defaults: no core files, resource accounting for every unit |
| `systemd/journald.conf.d/lks-ref-b.conf` | `/etc/systemd/journald.conf.d/` | Persistent, sealed (FSS) and size-limited journal |
| `systemd/coredump.conf.d/lks-ref-b.conf` | `/etc/systemd/coredump.conf.d/` | `Storage=none`: core dumps of servers contain secrets |
| `systemd/system/lks-example-app.service` | `/etc/systemd/system/` | Template network daemon with the full systemd sandbox (systemd ≥ 247; `RestrictFileSystems=` needs 250 and BPF LSM) |

## Distributions

RHEL 10 and Rocky/Alma 10, Debian 13, Ubuntu 24.04 LTS, SLES 15 SP6/SP7 and SLES 16. `kernel-cmdline.txt` uses AppArmor; on SELinux distributions (RHEL, Fedora, SLES 16) use the commented `lsm=landlock,lockdown,yama,selinux,bpf` line. auditd is the `auditd` package on Debian/Ubuntu and `audit` on RHEL/SUSE. `sshd_config.d/` drop-ins are read only if the main `sshd_config` has `Include /etc/ssh/sshd_config.d/*.conf` (default on all target distributions). Journal sealing needs `journalctl --setup-keys` once; store the verification key off the host.

## Validate without root (changes nothing on the host)

```console
$ unshare -rn nft -c -f nftables.nft && echo nft-ok
$ for k in $(grep -oE '^[a-z0-9_.]+' 99-lks-ref-b.conf); do test -e "/proc/sys/${k//.//}" || echo "absent: $k"; done
$ systemd-analyze verify systemd/system/lks-example-app.service   # reports the missing ExecStart binary until you edit it
```

## Install on a lab VM `[LAB ONLY]`

Snapshot first and keep console access: SSH is accepted only from `ADMIN_V4`/`ADMIN_V6`.

```console
# install -m 0644 99-lks-ref-b.conf /etc/sysctl.d/ && sysctl --system
# install -m 0640 lks-ref-b.rules /etc/audit/rules.d/ && augenrules --load
# install -m 0600 nftables.nft /etc/nftables.conf && nft -c -f /etc/nftables.conf && systemctl enable --now nftables
# install -m 0600 ssh/50-lks-ref-b.conf /etc/ssh/sshd_config.d/ && sshd -t && systemctl reload sshd   # "ssh" on Debian/Ubuntu
# for d in system.conf.d journald.conf.d coredump.conf.d; do install -D -m 0644 systemd/$d/lks-ref-b.conf /etc/systemd/$d/lks-ref-b.conf; done
# systemctl daemon-reexec && systemctl restart systemd-journald
# install -m 0644 systemd/system/lks-example-app.service /etc/systemd/system/ && systemctl daemon-reload
# systemd-analyze security lks-example-app.service
```

Apply the command line with `grubby --update-kernel=ALL --args="..."` (RHEL/Fedora) or `GRUB_CMDLINE_LINUX` + `update-grub` (Debian/Ubuntu), then reboot. Keep a second SSH session open while reloading sshd. The sshd drop-in is checked with `sshd -t` after installation (it needs the host keys, so run it as root on the VM).

## Rollback

Remove the files, `systemctl daemon-reload`, `nft flush ruleset`, `sysctl --system`, reload sshd, then reboot to clear the audit immutability (`-e 2`) and the one-way sysctls (`kernel.unprivileged_bpf_disabled=1`, `kernel.kexec_load_disabled=1`).
