"""The host-OS seam: everything AegisAgent needs from the operating system.

Engines (behavior, response, deception, EDR, blue-team patrol) talk to a :class:`HostOS`
instead of calling ``ps``/``lsof``/signals/libproc directly, so a new OS is one new backend
rather than edits in ten modules.

Contract notes that backends MUST honour:

* **Process identity** is ``(pid, start)``. ``start_time(pid)`` and the ``start`` field of
  :meth:`HostOS.process_rows` must produce the *same string* for the same process: the
  behavior table, the in-memory agent allowlist, stored response actions and the UI all
  compare these strings to detect PID reuse. (``proc_api.info()["start"]`` is a separate,
  backend-internal identity used only to verify tree members; it may use another format.)
* **Containment** verbs raise ``ProcessLookupError`` / ``PermissionError`` / ``OSError``
  on failure, like ``os.kill``. A backend that cannot contain sets
  ``supports_containment = False``; the response engine then refuses every action.
* Everything here is unprivileged: no backend may require root/admin for detection.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Protocol, Tuple


@dataclass
class ProcRow:
    pid: int
    ppid: int
    user: str = ""
    tty: str = "??"
    start: str = ""
    command: str = ""


@dataclass
class TcpConn:
    pid: Optional[int]
    process: str                       # short process name (may be "")
    local: Tuple[str, int]
    remote: Optional[Tuple[str, int]]  # None for listening sockets
    status: str                        # "LISTEN", "ESTABLISHED", ...

    def describe(self) -> str:
        loc = f"{self.local[0]}:{self.local[1]}"
        if self.remote:
            loc += f"->{self.remote[0]}:{self.remote[1]}"
        return f"{loc} ({self.status})"


class ProcAPI(Protocol):
    """Fast, fork-free per-process queries (used on hot paths: hook-guard, tree watchers)."""

    def children(self, pid: int) -> List[int]: ...

    def info(self, pid: int) -> Optional[Dict[str, Any]]:
        """{"ppid", "uid", "tty", "stopped", "zombie", "start", optional "user"}"""
        ...

    def command(self, pid: int) -> str: ...


class HostOS:
    """Base class. Defaults describe a host where nothing is supported (fail safe)."""

    name = "unsupported"
    supports_containment = False
    proc_api: Optional[ProcAPI] = None

    # ------------------------------------------------------------ process table
    def list_pid_ppid(self) -> Dict[int, int]:
        return {}

    def pid_exists(self, pid: int) -> Optional[bool]:
        """Return None when this backend cannot verify process presence."""
        return None

    def process_rows(self, pids: Iterable[int]) -> Dict[int, ProcRow]:
        return {}

    def list_processes(self) -> List[ProcRow]:
        pairs = self.list_pid_ppid()
        rows = self.process_rows(list(pairs))
        return [rows.get(p) or ProcRow(pid=p, ppid=pp) for p, pp in pairs.items()]

    def start_time(self, pid: int) -> str:
        return ""

    def ancestry(self, pid: int, depth: int = 6) -> List[Dict[str, Any]]:
        """[{pid, ppid, user, command}] from pid upwards."""
        chain: List[Dict[str, Any]] = []
        cur = pid
        for _ in range(depth):
            if cur <= 1:
                break
            rows = self.process_rows([cur])
            row = rows.get(cur)
            if not row:
                break
            chain.append({"pid": cur, "ppid": row.ppid, "user": row.user, "command": row.command[:200]})
            cur = row.ppid
        return chain

    # ------------------------------------------------------------ network
    def tcp_connections(self, pid: Optional[int] = None, established_only: bool = False) -> List[TcpConn]:
        return []

    def peer_process(self, ip: str, port: int) -> Optional[Tuple[int, str]]:
        """Local process (pid, name) owning the TCP endpoint ip:port, excluding this process."""
        return None

    # ------------------------------------------------------------ identity / policy
    def same_user(self, info: Dict[str, Any]) -> bool:
        """Does the process described by proc_api.info() belong to the user running AegisAgent?"""
        return False

    def is_protected_binary(self, command: str) -> bool:
        return True

    def is_gui_app(self, command: str) -> bool:
        return True

    def is_elevated(self) -> bool:
        return False

    # ------------------------------------------------------------ containment
    def _unsupported(self, pid: int) -> None:
        raise OSError(f"process control is not supported on this platform ({self.name})")

    def suspend(self, pid: int) -> None:
        self._unsupported(pid)

    def resume(self, pid: int) -> None:
        self._unsupported(pid)

    def terminate(self, pid: int) -> None:
        self._unsupported(pid)

    def kill(self, pid: int) -> None:
        self._unsupported(pid)

    # ------------------------------------------------------------ telemetry
    def tree_watcher(self) -> Any:
        """Focused watcher for suspected agent process trees."""
        from aegis.telemetry import FocusedTreeWatcher

        # warm_every=1: without exec events, short-lived children are only caught when
        # every watched root is scanned every tick.
        return FocusedTreeWatcher(api=self.proc_api, warm_every=1)

    def capabilities(self) -> Dict[str, Any]:
        return {
            "platform": self.name,
            "process_api": self.proc_api is not None,
            "containment": self.supports_containment,
            "elevated": self.is_elevated(),
        }


def split_hostport(text: str) -> Optional[Tuple[str, int]]:
    """'1.2.3.4:443' / '[::1]:443' / '*:8080' -> (host, port)."""
    host, _, port = text.strip().rpartition(":")
    if not port.isdigit():
        return None
    return host.strip("[]"), int(port)


def own_pid() -> int:
    return os.getpid()
