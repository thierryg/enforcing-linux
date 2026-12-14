"""Build synthetic root filesystems for lks-audit tests (no root, no host access)."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Dict

HARDENED_SYSCTL: Dict[str, str] = {
    "kernel.randomize_va_space": "2", "kernel.dmesg_restrict": "1", "kernel.kptr_restrict": "2",
    "kernel.yama.ptrace_scope": "1", "kernel.unprivileged_bpf_disabled": "2", "kernel.perf_event_paranoid": "3",
    "kernel.kexec_load_disabled": "1", "kernel.sysrq": "0", "fs.protected_symlinks": "1",
    "fs.protected_hardlinks": "1", "fs.protected_fifos": "2", "fs.protected_regular": "2",
    "fs.suid_dumpable": "0", "dev.tty.ldisc_autoload": "0", "vm.unprivileged_userfaultfd": "0",
    "vm.mmap_min_addr": "65536", "kernel.modules_disabled": "1", "kernel.panic_on_oops": "1",
    "kernel.io_uring_disabled": "2", "kernel.tainted": "0",
    "net.ipv4.ip_forward": "0", "net.ipv6.conf.all.forwarding": "0", "net.ipv4.conf.all.rp_filter": "1",
    "net.ipv4.conf.default.rp_filter": "1", "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.default.accept_redirects": "0", "net.ipv6.conf.all.accept_redirects": "0",
    "net.ipv4.conf.all.secure_redirects": "0", "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0", "net.ipv6.conf.all.accept_source_route": "0",
    "net.ipv4.conf.all.log_martians": "1", "net.ipv4.icmp_echo_ignore_broadcasts": "1",
    "net.ipv4.icmp_ignore_bogus_error_responses": "1", "net.ipv4.tcp_syncookies": "1",
    "net.ipv6.conf.all.accept_ra": "0", "net.ipv6.conf.default.accept_ra": "0", "net.ipv4.tcp_rfc1337": "1",
}

KCONFIG_GOOD = """\
CONFIG_SECURITY=y
CONFIG_STRICT_KERNEL_RWX=y
CONFIG_STRICT_MODULE_RWX=y
CONFIG_RANDOMIZE_BASE=y
CONFIG_HARDENED_USERCOPY=y
CONFIG_FORTIFY_SOURCE=y
CONFIG_SLAB_FREELIST_HARDENED=y
CONFIG_SLAB_FREELIST_RANDOM=y
CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y
# CONFIG_INIT_ON_FREE_DEFAULT_ON is not set
CONFIG_STACKPROTECTOR_STRONG=y
CONFIG_VMAP_STACK=y
CONFIG_MITIGATION_PAGE_TABLE_ISOLATION=y
CONFIG_MODULE_SIG=y
CONFIG_MODULE_SIG_FORCE=y
CONFIG_SECURITY_LOCKDOWN_LSM=y
CONFIG_SECURITY_YAMA=y
CONFIG_DEBUG_CREDENTIALS=y
CONFIG_STRICT_DEVMEM=y
CONFIG_IO_STRICT_DEVMEM=y
CONFIG_KASAN=y
CONFIG_LSM="landlock,lockdown,yama,apparmor"
"""


def write(root: Path, rel: str, content: str, mode: int = 0o644) -> Path:
    p = root / rel.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    os.chmod(p, mode)
    return p


def build_root(root: Path, release: str = "6.1.0-test", hardened: bool = True) -> Path:
    """Create a fixture tree. hardened=False introduces known weaknesses."""
    sysctl = dict(HARDENED_SYSCTL)
    if not hardened:
        sysctl.update({"kernel.randomize_va_space": "0", "kernel.kptr_restrict": "1",
                       "net.ipv4.ip_forward": "1", "kernel.tainted": str((1 << 12) | (1 << 13))})
    for k, v in sysctl.items():
        write(root, "/proc/sys/" + k.replace(".", "/"), v + "\n")
    write(root, f"/boot/config-{release}", KCONFIG_GOOD)
    write(root, f"/boot/vmlinuz-{release}", "")
    write(root, "/sys/kernel/security/lsm", "lockdown,capability,landlock,yama,apparmor" if hardened
          else "capability")
    write(root, "/sys/kernel/security/lockdown", "none [integrity] confidentiality\n" if hardened
          else "[none] integrity confidentiality\n")
    write(root, "/sys/module/apparmor/parameters/enabled", "Y\n")
    write(root, "/sys/kernel/security/apparmor/profiles", "/usr/sbin/sshd (enforce)\nfoo (complain)\n")
    write(root, "/proc/cmdline", "BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro quiet\n" if hardened
          else "BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro mitigations=off nokaslr\n")
    write(root, "/proc/modules", "foo 16384 0 - Live 0x0000000000000000\n")
    write(root, "/sys/module/foo/taint", "" if hardened else "OE\n")
    write(root, "/etc/os-release", 'ID=debian\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nVERSION_ID="12"\n')
    passwd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\n"
    if not hardened:
        passwd += "toor:x:0:0::/root:/bin/sh\nsvc:x:500:500::/:/bin/bash\n"
    write(root, "/etc/passwd", passwd)
    write(root, "/etc/group", "root:x:0:\nalice:x:1000:\n" + ("docker:x:999:alice\n" if not hardened else ""))
    write(root, "/etc/shadow", "root:!:19000::::::\n", 0o640 if hardened else 0o644)
    write(root, "/etc/login.defs", "UID_MIN 1000\nUMASK 027\n" if hardened else "UID_MIN 1000\nUMASK 022\n")
    ssh = ("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nPasswordAuthentication yes\n")
    write(root, "/etc/ssh/sshd_config", ssh, 0o600)
    if hardened:
        write(root, "/etc/ssh/sshd_config.d/10-hardening.conf",
              "PermitRootLogin no\nPasswordAuthentication no\nX11Forwarding no\nMaxAuthTries 3\n")
    write(root, "/etc/pam.d/common-auth",
          "auth required pam_faillock.so preauth\nauth [success=1 default=ignore] pam_unix.so"
          + ("" if hardened else " nullok") + "\n")
    write(root, "/etc/pam.d/common-password", "password requisite pam_pwquality.so retry=3\n")
    mi = "22 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw" + (",hidepid=invisible" if hardened else "") + "\n"
    mi += "25 1 0:22 / /dev/shm rw,nosuid,nodev" + (",noexec" if hardened else "") + " - tmpfs tmpfs rw\n"
    if hardened:
        mi += "26 1 0:23 / /tmp rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n"
    write(root, "/proc/self/mountinfo", mi)
    write(root, "/proc/net/tcp",
          "  sl  local_address rem_address   st\n"
          "   0: 0100007F:0019 00000000:0000 0A\n"
          + ("   1: 00000000:0016 00000000:0000 0A\n" if not hardened else ""))
    for i, fl in (("lo", "0x9"), ("eth0", "0x1003" if hardened else "0x1103")):
        write(root, f"/sys/class/net/{i}/flags", fl + "\n")
        write(root, f"/sys/class/net/{i}/operstate", "up\n")
    return root
