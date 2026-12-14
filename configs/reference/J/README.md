# Reference configuration J — Confidential computing guest

Companion files for [docs/23-reference-architectures/23.J-confidential-computing.md](../../../docs/23-reference-architectures/23.J-confidential-computing.md): a single-workload confidential VM on AMD SEV-SNP, Intel TDX or Arm CCA. Kernel baseline 6.12 LTS / 6.18 LTS (guest); x86_64 (SNP, TDX) and ARM64 (CCA). Verified 2026-12-10.

In production these files are **baked into the measured image**: a change to the command line changes the UKI and therefore the measurements the verifier expects.

| File | Install path | Purpose |
|---|---|---|
| `99-lks-ref-j.conf` | `/etc/sysctl.d/99-lks-ref-j.conf` | Server baseline plus `kexec_load_disabled=1` (kexec leaves the attested state), `suid_dumpable=0` (cores contain decrypted memory), `user.max_user_namespaces=0`; all keys checked against `/proc/sys` |
| `lks-ref-j.rules` | `/etc/audit/rules.d/lks-ref-j.rules` | Attestation devices (`/dev/sev-guest`, `/dev/tdx_guest`, configfs-tsm), vTPM nodes, crypttab and boot paths, keyring syscalls, ptrace and `process_vm_readv`, module/kexec/bpf; `-c` so one file loads on SNP, TDX and CCA; `-e 2` |
| `kernel-cmdline.txt` | `/etc/kernel/cmdline`, embedded as the UKI `.cmdline` section | `lockdown=confidentiality`, signed modules, memory hardening, low console log level (the console is host-readable), `rd.luks.*` for the attestation-gated root |
| `nftables.nft` | `/etc/nftables.conf` or `/etc/sysconfig/nftables.conf` | Input from the load balancer and a bastion only; egress to the key broker/verifier, provider DNS, NTS time, log host, back end |

## Distributions

Ubuntu 24.04 LTS CVM images (replace `selinux` with `apparmor` in `kernel-cmdline.txt`), RHEL 10, Fedora 43, SLES 16. Guest support needed: SEV-SNP or TDX guest (upstream since 5.19, attestation interfaces since 5.19/6.2), configfs-tsm, and for an in-TEE vTPM on SNP the `tpm_svsm` driver (6.16+). Edit the `define` block (`KBS_V4`, `DNS_V4` for your provider, `NTS_V4`) and the `REPLACE_WITH_LUKS_UUID` placeholder.

## Validate without root (changes nothing on the host)

```console
$ unshare -rn nft -c -f nftables.nft && echo nft-ok
$ for k in $(grep -oE '^[a-z0-9_.]+' 99-lks-ref-j.conf); do test -e "/proc/sys/${k//.//}" || echo "absent: $k"; done
```

## Build into a UKI `[LAB ONLY]`

Test first in an ordinary VM, then in a confidential VM.

```console
# install -m 0644 99-lks-ref-j.conf /etc/sysctl.d/
# install -m 0640 lks-ref-j.rules /etc/audit/rules.d/ && augenrules --load
# install -m 0600 nftables.nft /etc/nftables.conf && nft -c -f /etc/nftables.conf && systemctl enable nftables
# grep -vE '^(#|$)' kernel-cmdline.txt | tr '\n' ' ' > /etc/kernel/cmdline     # after replacing placeholders
# ukify build --linux=/boot/vmlinuz-$(uname -r) --initrd=/boot/initrd.img-$(uname -r) \
      --cmdline=@/etc/kernel/cmdline --output=/efi/EFI/Linux/lks-j.efi    # sign it for Secure Boot as well
```

After boot inside the CVM: `dmesg | grep -i -E 'SEV|TDX|Memory Encryption'`, `cat /sys/kernel/security/lockdown` shows `[confidentiality]`, `/proc/cmdline` equals the UKI `.cmdline`, and a configfs-tsm report can be generated (23.J §7.1). Publish the new expected measurements to the verifier before rollout.

## Rollback

Deploy the previous image (and keep its measurements in the verifier policy until the rollback is complete). On a lab VM: remove the files, `nft flush ruleset`, rebuild the UKI with the old command line, reboot.
