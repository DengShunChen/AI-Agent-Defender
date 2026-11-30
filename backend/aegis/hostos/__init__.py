"""Host-OS abstraction layer. Use :func:`current` to get the backend for this machine.

Selection (cached for the process lifetime; hook-guard calls this per tool call):
    AEGIS_HOSTOS=darwin|linux|posix|psutil|unsupported   explicit override (testing)
    macOS  -> DarwinHost (libproc + kqueue)
    Linux  -> LinuxHost (procfs)
    Windows-> PsutilHost if psutil is installed (EXPERIMENTAL), else UnsupportedHost
    other POSIX -> GenericPosixHost (ps/lsof/signals)
"""

from __future__ import annotations

import os
import sys
from typing import Optional

from aegis.hostos.base import HostOS, ProcRow, TcpConn

__all__ = ["HostOS", "ProcRow", "TcpConn", "UnsupportedHost", "current", "make_host", "reset"]


class UnsupportedHost(HostOS):
    """Detection-only fallback: no process table, no containment (every action refused)."""

    def __init__(self, platform: str = sys.platform) -> None:
        self.name = f"unsupported-{platform}"


_current: Optional[HostOS] = None


def make_host(kind: Optional[str] = None) -> HostOS:
    kind = (kind or os.environ.get("AEGIS_HOSTOS", "")).strip().lower()
    if kind == "unsupported":
        return UnsupportedHost()
    try:
        if kind == "psutil":
            from aegis.hostos.psutil_host import PsutilHost

            return PsutilHost()
        if kind == "darwin" or (not kind and sys.platform == "darwin"):
            from aegis.hostos.posix import DarwinHost

            return DarwinHost()
        if kind == "linux" or (not kind and sys.platform.startswith("linux")):
            from aegis.hostos.posix import LinuxHost

            return LinuxHost()
        if kind == "posix" or (not kind and os.name == "posix"):
            from aegis.hostos.posix import GenericPosixHost

            return GenericPosixHost()
        if not kind and sys.platform == "win32":
            from aegis.hostos.psutil_host import PsutilHost

            return PsutilHost()
    except ImportError:  # e.g. psutil not installed on Windows
        pass
    return UnsupportedHost()


def current() -> HostOS:
    global _current
    if _current is None:
        _current = make_host()
    return _current


def reset(host: Optional[HostOS] = None) -> None:
    """Testing hook: drop (or replace) the cached backend."""
    global _current
    _current = host
