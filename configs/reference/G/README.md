# Reference configuration G — Kubernetes worker node

Companion files for [docs/23-reference-architectures/23.G-kubernetes-worker.md](../../../docs/23-reference-architectures/23.G-kubernetes-worker.md). Kernel baseline 6.12 LTS / 6.18 LTS; x86_64 and ARM64. Verified 2026-12-10.

| File | Install path | Purpose |
|---|---|---|
| `99-lks-ref-g.conf` | `/etc/sysctl.d/99-lks-ref-g.conf` | 32 keys: the values that kubelet `protectKernelDefaults: true` requires (`vm.overcommit_memory=1`, `vm.panic_on_oom=0`, `kernel.panic=10`, `kernel.panic_on_oops=1`, `kernel.keys.root_maxkeys`, …) plus hardening keys; `net.bridge.*` keys exist only after `br_netfilter` is loaded |
| `lks-ref-g.rules` | `/etc/audit/rules.d/lks-ref-g.rules` | Node-level auditd rules: kubelet binary, configuration and PKI, runtime binaries and configuration, CNI configuration, namespace/mount syscalls by logged-in users, module loading, kexec; `-f 1`, `-e 2` |
| `kernel-cmdline.txt` | bootloader configuration or node image definition | `lsm=landlock,lockdown,yama,selinux,bpf`, `lockdown=integrity`, memory hardening |
| `nftables.nft` | node image | Node-local policy in `table inet lks_node` (kubelet 10250 from control plane, health ports, NodePort range); **never** `flush ruleset`: kube-proxy and the CNI own their tables |
| `kubelet-config.yaml` | merged into `/var/lib/kubelet/config.yaml` | KubeletConfiguration excerpt: anonymous auth off, webhook authorization, `readOnlyPort: 0`, `protectKernelDefaults: true`, `seccompDefault: true` (CIS references in comments) |
| `containerd-config.toml` | `/etc/containerd/config.toml` (containerd 2.x, config version 3) | CRI plugin: `enable_selinux = true` on SELinux nodes, AppArmor kept enabled on AppArmor nodes |
| `crio-10-lks.conf` | `/etc/crio/crio.conf.d/10-lks.conf` | CRI-O equivalent: `selinux = true`, built-in default seccomp profile, `apparmor_profile = "crio-default"` |
| `audit-policy.yaml` | control plane: `--audit-policy-file=/etc/kubernetes/audit-policy.yaml` | Kubernetes API audit policy (not a node file; included because node security depends on API audit) |

## Distributions

Ubuntu 24.04 LTS, Debian 13, RHEL 9/10, RHEL CoreOS (OpenShift: use MachineConfig objects instead of copying files), Fedora CoreOS and Flatcar (Ignition), Talos Linux and Bottlerocket (configuration through their APIs/settings; the values still apply), SLES 16. On AppArmor nodes replace `selinux` with `apparmor` in `kernel-cmdline.txt` and set the AppArmor options in the runtime file. Use `containerd-config.toml` **or** `crio-10-lks.conf`, matching the node's runtime.

## Validate without root (changes nothing on the host)

```console
$ unshare -rn nft -c -f nftables.nft && echo nft-ok
$ for k in $(grep -oE '^[a-z0-9_.]+' 99-lks-ref-g.conf); do test -e "/proc/sys/${k//.//}" || echo "absent: $k"; done   # net.bridge.* absent without br_netfilter
$ python3 -c 'import tomllib; [tomllib.load(open(f,"rb")) for f in ("containerd-config.toml","crio-10-lks.conf")]; print("toml ok")'
$ ruby -ryaml -e 'YAML.load_file("kubelet-config.yaml"); YAML.load_file("audit-policy.yaml"); puts "yaml ok"'
```

## Install on a lab VM `[LAB ONLY]`

Production nodes are immutable images (23.G §11: never patch a node in place). In a lab, on a node joined with kubeadm:

```console
# echo br_netfilter > /etc/modules-load.d/k8s.conf && modprobe br_netfilter
# install -m 0644 99-lks-ref-g.conf /etc/sysctl.d/ && sysctl --system
# install -m 0640 lks-ref-g.rules /etc/audit/rules.d/ && augenrules --load
# install -D -m 0600 nftables.nft /etc/nftables.d/lks-ref-g.nft && nft -f /etc/nftables.d/lks-ref-g.nft
# # merge kubelet-config.yaml fields into /var/lib/kubelet/config.yaml, then:
# systemctl restart kubelet && journalctl -u kubelet -n 50
# install -m 0644 crio-10-lks.conf /etc/crio/crio.conf.d/10-lks.conf && systemctl restart crio   # or containerd
```

The kubelet refuses to start with `protectKernelDefaults: true` if the sysctls differ from its expected values: load the sysctl file first.

## Rollback

Restore the previous kubelet and runtime configuration, `nft delete table inet lks_node`, remove the files, `sysctl --system`, drain and reboot the node (clears `-e 2`). In production, roll back by redeploying the previous node image.
