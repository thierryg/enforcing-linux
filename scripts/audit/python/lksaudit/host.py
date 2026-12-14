"""Read-only host access layer.

All file access goes through :class:`Host` so that tests can point it at a fixture
tree (``root``). Commands are executed without a shell, with a timeout, and only
when ``root`` is the real filesystem.
"""
from __future__ import annotations

import gzip
import os
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Optional


class Unreadable(Exception):
    """Path exists but cannot be read by the current user."""


class Host:
    def __init__(self, root: str = "", kernel_release: Optional[str] = None,
                 arch: Optional[str] = None, force_unprivileged: bool = False) -> None:
        self.root = root.rstrip("/")
        self._release = kernel_release
        self._arch = arch
        self.force_unprivileged = force_unprivileged
        self._kconfig: Optional[Dict[str, str]] = None
        self.kconfig_source: Optional[str] = None

    # ------------------------------------------------------------ paths --
    def path(self, p: str) -> Path:
        return Path(self.root + p)

    def exists(self, p: str) -> bool:
        return os.path.lexists(self.path(p))

    def read_text(self, p: str) -> Optional[str]:
        """Return file content, None if missing; raise Unreadable on EACCES."""
        fp = self.path(p)
        try:
            return fp.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return None
        except (PermissionError, IsADirectoryError) as exc:
            raise Unreadable(str(fp)) from exc
        except OSError as exc:  # e.g. EIO on some /proc or /sys files
            raise Unreadable(str(fp)) from exc

    def read_first(self, p: str) -> Optional[str]:
        t = self.read_text(p)
        if t is None:
            return None
        return t.splitlines()[0].strip() if t else ""

    def listdir(self, p: str) -> List[str]:
        try:
            return sorted(os.listdir(self.path(p)))
        except (FileNotFoundError, NotADirectoryError):
            return []
        except PermissionError as exc:
            raise Unreadable(str(self.path(p))) from exc

    # ---------------------------------------------------------- identity --
    @property
    def is_root(self) -> bool:
        return (not self.force_unprivileged) and os.geteuid() == 0

    @property
    def uid(self) -> int:
        return os.geteuid()

    @property
    def is_live(self) -> bool:
        """True when auditing the real running system (commands allowed)."""
        return self.root == ""

    def kernel_release(self) -> str:
        return self._release or platform.release()

    def kernel_version(self) -> str:
        rel = self.kernel_release()
        for sep in "-+_~":
            rel = rel.split(sep, 1)[0]
        return rel

    def arch(self) -> str:
        return self._arch or platform.machine()

    # ------------------------------------------------------------ sysctl --
    def sysctl(self, key: str) -> Optional[str]:
        """Return value, None if absent; raise Unreadable if permission denied."""
        t = self.read_text("/proc/sys/" + key.replace(".", "/"))
        if t is None:
            return None
        return " ".join(t.split())

    # ----------------------------------------------------------- kconfig --
    def kconfig(self) -> Optional[Dict[str, str]]:
        if self._kconfig is not None:
            return self._kconfig if self.kconfig_source else None
        rel = self.kernel_release()
        cands = ["/proc/config.gz", f"/boot/config-{rel}",
                 f"/lib/modules/{rel}/build/.config", f"/usr/lib/modules/{rel}/config"]
        self._kconfig = {}
        for c in cands:
            fp = self.path(c)
            try:
                if c.endswith(".gz"):
                    with gzip.open(fp, "rt", encoding="utf-8", errors="replace") as fh:
                        text = fh.read()
                else:
                    text = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                if line.startswith("CONFIG_") and "=" in line:
                    k, v = line.split("=", 1)
                    self._kconfig[k] = v.strip('"')
                elif line.startswith("# CONFIG_") and line.endswith(" is not set"):
                    self._kconfig[line[2:].split()[0]] = "n"
            self.kconfig_source = c
            return self._kconfig
        return None

    # ---------------------------------------------------------- commands --
    def have(self, cmd: str) -> bool:
        return self.is_live and shutil.which(cmd) is not None

    def run(self, argv: List[str], timeout: int = 120) -> Optional[str]:
        """Run a read-only command; return stdout or None if unavailable/failed to start."""
        if not self.have(argv[0]):
            return None
        try:
            cp = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                                check=False, env={**os.environ, "LC_ALL": "C"})
        except (OSError, subprocess.TimeoutExpired):
            return None
        return cp.stdout

    def run_rc(self, argv: List[str], timeout: int = 60) -> Optional[int]:
        if not self.have(argv[0]):
            return None
        try:
            return subprocess.run(argv, capture_output=True, timeout=timeout, check=False).returncode
        except (OSError, subprocess.TimeoutExpired):
            return None
