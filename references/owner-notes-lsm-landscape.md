# Owner research notes — LSM and hardening landscape (UNVERIFIED INPUT)

> These notes were supplied by the project owner (originally in French) as **starting material**.
> Their own author says parts were written from memory and are unverified.
> Every statement must be checked against kernel documentation and source before it
> appears in `docs/`. Corrections are recorded in `docs/04-lsm/` ("Verification log").

## Claims about the upstream LSM framework (stated as from docs.kernel.org, kernel 7.4-rc6)

- An LSM is not a loadable module. LSMs are selected at build time (`CONFIG_LSM`) and the
  list can be overridden at boot with `lsm=`. Active list: `cat /sys/kernel/security/lsm`.
- Major (MAC) LSMs: SELinux (2.6.0, labels/types), Smack (2.6.25, simple labels — Tizen,
  embedded, automotive), TOMOYO (2.6.30, path-based with learning mode), AppArmor (2.6.36,
  path-based per-program profiles — Ubuntu, Debian, SUSE).
- Claim to verify: "the kernel still accepts only one major LSM at a time, but AppArmor,
  TOMOYO and Smack can now run alongside the minor LSMs."  *(Needs precise re-statement:
  the exclusive-LSM rules have changed several times with LSM stacking work.)*
- Minor LSMs: capability/commoncap (always present, always first), Yama (3.4, ptrace scope),
  LoadPin (4.7, modules/firmware from one filesystem), SafeSetID (5.1, setuid/setgid
  transition allowlist), Lockdown (5.4, integrity/confidentiality), BPF LSM / KRSI (5.7),
  Landlock (5.13, unprivileged self-sandboxing), IMA/EVM (made LSMs in 6.9),
  IPE (6.12, execution based on immutable properties such as dm-verity/fs-verity).
- Out-of-tree / removed / proposed: AKARI (TOMOYO as LKM), CaitSith (TOMOYO successor),
  Medusa DS9 (Slovak academic project), SARA (W^X hardening, proposed, never merged),
  Hornet (eBPF program signature verification, proposed 2025), RSBAC and grsecurity/PaX
  (independent patchsets, not LSMs), LIDS (abandoned), Root Plug (example LSM, removed
  ~2.6.3x), LKRG (loadable exploit-detection module, not using the LSM interface).
- Tools built on BPF LSM without being LSMs: KubeArmor, Tetragon (Cilium), Falco,
  systemd `RestrictFileSystems=`.

## Classification (from memory, unverified)

- MAC: SELinux, AppArmor, Smack, TOMOYO/AKARI/CaitSith, RSBAC (RC, ACL, MAC, Bell-LaPadula),
  grsecurity RBAC (with learning), LIDS (abandoned), Medusa DS9, Landlock (unprivileged
  sandbox), BPF LSM/KubeArmor/Tetragon (eBPF policies, container-oriented).
- Kernel hardening: grsecurity/PaX (commercial since 2017), KSPP, linux-hardened (Arch),
  Openwall (-ow, PaX precursor), Exec Shield (old Red Hat patch), LKRG, Lockdown/LoadPin/
  Yama/IPE (upstream), hardened_malloc/GrapheneOS (user space / Android).
- Other OSes: TrustedBSD MAC Framework (mac_biba, mac_mls, mac_lomac, mac_portacl), Capsicum,
  HardenedBSD (FreeBSD); pledge/unveil (OpenBSD); Seatbelt/Sandbox, SIP, TCC (macOS/iOS);
  Mandatory Integrity Control, AppContainer, WDAC (Windows); Trusted Extensions, RBAC
  (Solaris/illumos); Trusted AIX, RBAC (AIX); SEAndroid (Android).
- User-space sandboxing: seccomp-bpf, Firejail, Bubblewrap (Flatpak), systemd
  ProtectSystem/SystemCallFilter, gVisor, Kata Containers.
- Common grsecurity replacement today: linux-hardened (or KSPP options) + Lockdown + Yama +
  LKRG + AppArmor or SELinux.
