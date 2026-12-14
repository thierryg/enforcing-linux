# Reference configuration I — Secure build server

Companion files for [docs/23-reference-architectures/23.I-secure-build-server.md](../../../docs/23-reference-architectures/23.I-secure-build-server.md). They configure the **build host**, which runs one ephemeral KVM builder VM per job; the signing service is hardened as in [D](../D/README.md). Kernel baseline 6.12 LTS / 6.18 LTS; x86_64 and ARM64. Verified 2026-12-10.

| File | Install path | Purpose |
|---|---|---|
| `99-lks-ref-i.conf` | `/etc/sysctl.d/99-lks-ref-i.conf` | Server baseline plus builder-host choices: no forwarding (builders are not routed), `io_uring_disabled=2`, `unprivileged_userfaultfd=0`; all keys checked against `/proc/sys` |
| `lks-ref-i.rules` | `/etc/audit/rules.d/lks-ref-i.rules` | Build trust anchors: runner configuration, builder images, fapolicyd/SELinux policy, `policy.json`, trust stores, PKCS#11 configuration, repository keys; flags any use of signing tools on the host; runner-UID namespace/mount syscalls; `-f 1`, `-e 2` |
| `kernel-cmdline.txt` | bootloader configuration or `/etc/kernel/cmdline` | `lockdown=integrity`, signed modules, memory hardening, `mitigations=auto,nosmt` (builder VMs are hostile guests) |
| `nftables.nft` | `/etc/sysconfig/nftables.conf` (RHEL/Fedora) or `/etc/nftables.conf` | Own `table inet lks_build` (does not flush libvirt's tables): builders on `lksbr0` reach only the dependency proxy (3128); host egress only to CI, artifact repository, signing service, DNS, NTP, log host; upstream mirrors only for the proxy UID |

## Distributions

RHEL 10 and clones (primary: SELinux + `fapolicyd` + libvirt/svirt), Fedora 43, SLES 16; Debian 13 / Ubuntu 24.04 with AppArmor (replace `selinux` with `apparmor` in `kernel-cmdline.txt`). Edit before use: the `define` block of `nftables.nft` (addresses, `BUILDER_IF`, `PROXY_UID`), the runner UID `960` in `lks-ref-i.rules`, and the watched runner directory (`/etc/gitlab-runner/` or `/etc/buildkite-agent/`; a watch on an absent directory loads as long as its parent exists, and `-c` keeps loading past any line that does fail).

## Validate without root (changes nothing on the host)

```console
$ unshare -rn nft -c -f nftables.nft && echo nft-ok
$ for k in $(grep -oE '^[a-z0-9_.]+' 99-lks-ref-i.conf); do test -e "/proc/sys/${k//.//}" || echo "absent: $k"; done
```

## Install on a lab VM `[LAB ONLY]`

Use a VM with nested virtualization (or bare metal) and console access: SSH is accepted only from `ADMIN_V4`/`ADMIN_V6`, and `mitigations=auto,nosmt` halves the visible CPU threads.

```console
# install -m 0644 99-lks-ref-i.conf /etc/sysctl.d/ && sysctl --system
# virsh net-define lksbr0.xml && virsh net-start lksbr0      # write lksbr0.xml yourself: an isolated network, no <forward> element
# install -m 0600 nftables.nft /etc/sysconfig/nftables.conf && nft -c -f /etc/sysconfig/nftables.conf && systemctl enable --now nftables
# install -m 0640 lks-ref-i.rules /etc/audit/rules.d/ && augenrules --load
# grubby --update-kernel=ALL --args="$(grep -vE '^(#|$)' kernel-cmdline.txt | tr '\n' ' ')" && reboot
# fapolicyd --debug-deny          # in a second terminal, while running a test job; then systemctl enable --now fapolicyd
```

Start a builder VM on `lksbr0` and check that `curl https://example.org` fails while the dependency proxy on the host bridge address answers; `journalctl -k -g lks-I` shows the blocked attempts.

## Rollback

Remove the files, `nft delete table inet lks_build`, `grubby --update-kernel=ALL --remove-args="..."`, `sysctl --system`, then reboot to clear `-e 2` and the one-way sysctls (`kernel.unprivileged_bpf_disabled=1`, `kernel.kexec_load_disabled=1`).
