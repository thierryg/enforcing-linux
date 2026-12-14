# bpf-02-bcc-xdp-blocklist — the XDP IPv4 blocklist with BCC (Python)

**Purpose.** The same policy as [`xdp-01-blocklist`](../../ebpf/xdp-01-blocklist/README.md)
(IPv4 part), written with the BCC toolkit, to contrast the two development models.

| | BCC (this example) | libbpf + CO-RE (xdp-01) |
|---|---|---|
| Compilation | at **run time**, on the target, by BCC's embedded clang/LLVM | at build time; ship a `.bpf.o` |
| Target dependencies | BCC + LLVM (~100+ MB) + kernel headers (or BTF in recent BCC) | libbpf only (or a static loader) |
| Portability | recompiled per kernel | CO-RE relocations from BTF |
| Attack surface on the target | a compiler running as root on production hosts | none at run time |
| Map syntax | `BPF_LPM_TRIE(...)` macros, `table[key] = value` in Python | BTF-defined maps, `bpf_map__update_elem()` |

The upstream BCC project recommends libbpf-based tools for new work, and its `libbpf-tools/`
directory carries the CO-RE rewrites `[VERIFY: wording in iovisor/bcc README]`.

## Prerequisites (BCC Python bindings)

| Family | Command |
|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install python3-bpfcc bpfcc-tools linux-headers-$(uname -r)` |
| Fedora/RHEL/CentOS Stream/Rocky/Alma/Oracle | `dnf install python3-bcc bcc-tools kernel-devel` |
| SUSE/openSUSE | `zypper install python3-bcc bcc-tools` `[VERIFY]` |
| Arch/Manjaro | `pacman -S python-bcc bcc-tools` |
| Gentoo | `emerge --ask dev-util/bcc` |
| Alpine | `apk add py3-bcc bcc-tools` `[VERIFY]` |
| Void | `xbps-install python3-bcc` `[VERIFY]` |
| NixOS | `environment.systemPackages = [ pkgs.bcc ];` (Python module via `pkgs.python3Packages.bcc`) `[VERIFY]` |

**BCC is not installed on the lab host**, so the program was not loaded. The checks that were run:
`py_compile`, `mypy --strict` (bcc import ignored), key-encoding self-test, and the clean
"bindings not installed" error path (exit 1).

## Run

```sh
make check
# [ROOT REQUIRED: CAP_BPF + CAP_NET_ADMIN; older BCC needs CAP_SYS_ADMIN] [LAB ONLY]
sudo ip netns exec fw python3 bcc_xdp_blocklist.py veth0 192.0.2.2/32 --skb
```

Expected (format): `pass=12 drop=4` every 2 s; Ctrl-C detaches (`remove_xdp`).

## Security analysis

The policy is identical to xdp-01 for IPv4 (no IPv6 path, no events). The operational risk is
the toolchain: BCC compiles code as root at run time. Prefer CO-RE objects in production
([11.10](../../../docs/11-ebpf/11.10-language-bindings.md), [11.9](../../../docs/11-ebpf/11.9-secure-deployment-architecture.md)).
