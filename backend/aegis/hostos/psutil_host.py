"""psutil backend: the default on Windows (EXPERIMENTAL, not verified on a Windows host).

``pip install -e .`` pulls psutil automatically on Windows. On macOS/Linux it can be forced with
``AEGIS_HOSTOS=psutil`` (that is how its logic is tested), but the native POSIX backends
stay the default there: ``psutil.net_connections()`` needs root on macOS, and its
``children()`` scans the whole process table (the CPU cost libproc avoids).

Containment on Windows: suspend/resume use NtSuspendProcess/NtResumeProcess (psutil),
terminate/kill use TerminateProcess. There is no graceful TERM on Windows, so the
response engine's "terminate, wait, kill" degrades to an immediate hard stop.
"""

from __future__ import annotations

import os
import sys
from typing import Any, Dict, Iterable, List, Optional, Tuple

import psutil

from aegis.hostos.base import HostOS, ProcRow, TcpConn

_IS_WINDOWS = sys.platform == "win32"


def _start_str(create_time: float) -> str:
    # One format for both start_time() and process_rows(): they are compared as strings.
    return f"{create_time:.6f}"


def _cmdline(p: "psutil.Process") -> str:
    try:
        parts = p.cmdline()
    except (psutil.Error, OSError):
        parts = []
    if not parts:
        try:
            parts = [p.name()]
        except (psutil.Error, OSError):
            return ""
    return " ".join(parts)[:500]


class _Translate:
    """Map psutil errors onto the os.kill-style exceptions the engines expect."""

    def __enter__(self) -> None:
        return None

    def __exit__(self, et, ev, tb) -> bool:
        if et is None:
            return False
        if issubclass(et, psutil.NoSuchProcess):
            raise ProcessLookupError(str(ev)) from ev
        if issubclass(et, psutil.AccessDenied):
            raise PermissionError(str(ev)) from ev
        return False


class PsutilProcAPI:
    def children(self, pid: int) -> List[int]:
        try:
            return [c.pid for c in psutil.Process(pid).children()]
        except (psutil.Error, OSError):
            return []

    def info(self, pid: int) -> Optional[Dict[str, Any]]:
        try:
            p = psutil.Process(pid)
            with p.oneshot():
                status = p.status()
                out: Dict[str, Any] = {
                    "ppid": p.ppid(),
                    "uid": p.uids().real if hasattr(p, "uids") else None,
                    "user": p.username(),
                    "tty": "??",
                    "stopped": status == psutil.STATUS_STOPPED,
                    "zombie": status == psutil.STATUS_ZOMBIE,
                    "start": _start_str(p.create_time()),
                }
                if hasattr(p, "terminal") and p.terminal():
                    out["tty"] = "tty"
                return out
        except (psutil.Error, OSError):
            return None

    def command(self, pid: int) -> str:
        try:
            return _cmdline(psutil.Process(pid))
        except (psutil.Error, OSError):
            return ""


class PsutilHost(HostOS):
    name = "windows" if _IS_WINDOWS else f"psutil-{sys.platform}"
    supports_containment = True
    WINDOWS_PROTECTED = ("c:\\windows\\", "\\systemroot\\", "%systemroot%")
    POSIX_PROTECTED = ("/System/", "/usr/libexec/", "/sbin/", "/usr/sbin/", "/usr/bin/login", "/bin/launchctl")

    def __init__(self) -> None:
        self.proc_api = PsutilProcAPI()
        try:
            self._me_user = psutil.Process(os.getpid()).username()
        except (psutil.Error, OSError):
            self._me_user = ""

    # ------------------------------------------------------------ process table
    def list_pid_ppid(self) -> Dict[int, int]:
        pairs: Dict[int, int] = {}
        for p in psutil.process_iter(["pid", "ppid"]):
            ppid = p.info.get("ppid")
            if ppid is not None:
                pairs[p.info["pid"]] = ppid
        return pairs

    def pid_exists(self, pid: int) -> Optional[bool]:
        try:
            return psutil.pid_exists(pid)
        except (psutil.Error, OSError):
            return None

    def process_rows(self, pids: Iterable[int]) -> Dict[int, ProcRow]:
        rows: Dict[int, ProcRow] = {}
        for pid in pids:
            try:
                p = psutil.Process(pid)
                with p.oneshot():
                    term = p.terminal() if hasattr(p, "terminal") else None
                    rows[pid] = ProcRow(
                        pid=pid, ppid=p.ppid(), user=_short_user(p.username()),
                        tty=os.path.basename(term) if term else "??",
                        start=_start_str(p.create_time()), command=_cmdline(p),
                    )
            except (psutil.Error, OSError):
                continue
        return rows

    def start_time(self, pid: int) -> str:
        try:
            return _start_str(psutil.Process(pid).create_time())
        except (psutil.Error, OSError):
            return ""

    # ------------------------------------------------------------ network
    def tcp_connections(self, pid: Optional[int] = None, established_only: bool = False) -> List[TcpConn]:
        try:
            if pid is not None:
                p = psutil.Process(pid)
                raw = p.net_connections("tcp") if hasattr(p, "net_connections") else p.connections("tcp")
            else:
                raw = psutil.net_connections("tcp")
        except (psutil.Error, OSError):
            return []
        names: Dict[int, str] = {}
        out: List[TcpConn] = []
        for c in raw:
            status = c.status or ""
            if established_only and status != psutil.CONN_ESTABLISHED:
                continue
            cpid = getattr(c, "pid", pid)
            if cpid and cpid not in names:
                try:
                    names[cpid] = psutil.Process(cpid).name()
                except (psutil.Error, OSError):
                    names[cpid] = ""
            if not c.laddr:
                continue
            out.append(TcpConn(
                pid=cpid or None, process=names.get(cpid or 0, ""),
                local=(c.laddr.ip, c.laddr.port),
                remote=(c.raddr.ip, c.raddr.port) if c.raddr else None,
                status=status,
            ))
        return out

    def peer_process(self, ip: str, port: int) -> Optional[Tuple[int, str]]:
        ip = ip.removeprefix("::ffff:")
        me = os.getpid()
        for c in self.tcp_connections():
            if c.pid and c.pid != me and c.local[1] == port and c.local[0].removeprefix("::ffff:") == ip:
                return c.pid, c.process
        return None

    # ------------------------------------------------------------ identity / policy
    def same_user(self, info: Dict[str, Any]) -> bool:
        if not _IS_WINDOWS and info.get("uid") is not None:
            return info["uid"] == os.getuid()
        return bool(self._me_user) and info.get("user") == self._me_user

    def is_protected_binary(self, command: str) -> bool:
        if _IS_WINDOWS:
            low = command.lower().lstrip('"')
            return low.startswith(self.WINDOWS_PROTECTED)
        return command.startswith(self.POSIX_PROTECTED)

    def is_gui_app(self, command: str) -> bool:
        if _IS_WINDOWS:
            # Conservative: anything installed under Program Files / WindowsApps is treated
            # as an app, so auto-response never touches it (manual containment still can).
            low = command.lower().lstrip('"')
            return "\\program files" in low or "\\windowsapps\\" in low
        return ".app/Contents/" in command

    def is_elevated(self) -> bool:
        if _IS_WINDOWS:
            try:
                import ctypes

                return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
            except (OSError, AttributeError):
                return False
        return os.geteuid() == 0

    # ------------------------------------------------------------ containment
    def suspend(self, pid: int) -> None:
        with _Translate():
            psutil.Process(pid).suspend()

    def resume(self, pid: int) -> None:
        with _Translate():
            psutil.Process(pid).resume()

    def terminate(self, pid: int) -> None:
        with _Translate():
            psutil.Process(pid).terminate()

    def kill(self, pid: int) -> None:
        with _Translate():
            psutil.Process(pid).kill()


def _short_user(name: str) -> str:
    return name.rsplit("\\", 1)[-1] if name else ""
