"""Process telemetry for behavioral AI-agent detection.

Two kinds of sources feed :class:`aegis.behavior.BehaviorEngine`:

* :class:`ProcessSnapshotter` (default, unprivileged): polls the process table cheaply
  (``ps -axo pid=,ppid=``) and fetches argv only for PIDs not seen before. **Limitation:**
  commands that live for a few milliseconds (``whoami``, ``id``) are often gone before the
  next poll. Without root, the engine therefore leans on long-lived signals (agent runtime
  with LLM connections, child-process churn) rather than on catching every command.

* :class:`CollectorFileSource` (interface for a future privileged collector): a separate
  root-owned process (e.g. wrapping macOS ``eslogger exec`` or Linux auditd) appends
  newline-delimited JSON exec events to a file the unprivileged server tails. The server
  itself never runs as root. Event format (one object per line)::

      {"ts": 1764340000.12, "pid": 123, "ppid": 45, "user": "alice",
       "tty": "??", "command": "/usr/bin/whoami", "start": "optional start-time string"}

  No collector ships yet: its parser must be written against real eslogger/auditd output.
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional


@dataclass
class ProcInfo:
    pid: int
    ppid: int
    user: str = ""
    tty: str = "??"
    command: str = ""
    start: str = ""
    first_seen: float = field(default_factory=time.time)


@dataclass
class ProcessEvent:
    """A newly observed process (exec)."""

    ts: float
    pid: int
    ppid: int
    user: str = ""
    tty: str = "??"
    command: str = ""
    start: str = ""
    source: str = "poll"


def has_real_tty(tty: str) -> bool:
    """A controlling terminal (ttys003, pts/1) suggests a human at a keyboard; '??'/'?' does not."""
    t = (tty or "").strip()
    return bool(t) and t not in {"??", "?", "-"}


def _run(cmd: List[str], timeout: float = 3.0) -> str:
    try:
        return subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return ""


def process_start_time(pid: int) -> str:
    """Process start time string; (pid, start) identifies a process across PID reuse."""
    return " ".join(_run(["ps", "-o", "lstart=", "-p", str(pid)], timeout=1.5).split())


class ProcessSnapshotter:
    """Incremental process-table poller (unprivileged)."""

    source_name = "poll"

    def __init__(self) -> None:
        self.table: Dict[int, ProcInfo] = {}
        self.last_poll: float = 0.0

    def _list_pid_ppid(self) -> Dict[int, int]:
        out = _run(["ps", "-axo", "pid=,ppid="])
        pairs: Dict[int, int] = {}
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                pairs[int(parts[0])] = int(parts[1])
        return pairs

    def _details(self, pids: Iterable[int]) -> Dict[int, ProcInfo]:
        pid_list = [str(p) for p in pids]
        details: Dict[int, ProcInfo] = {}
        # ps accepts a comma-separated pid list; chunk to keep argv bounded
        for i in range(0, len(pid_list), 200):
            chunk = ",".join(pid_list[i:i + 200])
            out = _run(["ps", "-o", "pid=,ppid=,user=,tty=,lstart=,command=", "-p", chunk])
            for line in out.splitlines():
                parts = line.split(None, 9)
                # pid ppid user tty  Day Mon DD HH:MM:SS YYYY  command
                if len(parts) < 10 or not parts[0].isdigit():
                    continue
                pid, ppid = int(parts[0]), int(parts[1])
                details[pid] = ProcInfo(
                    pid=pid, ppid=ppid, user=parts[2], tty=parts[3],
                    start=" ".join(parts[4:9]), command=parts[9][:500],
                )
        return details

    def poll(self) -> List[ProcessEvent]:
        """Refresh the table; return events for processes not seen before."""
        now = time.time()
        pairs = self._list_pid_ppid()
        if not pairs:
            return []
        new_pids = [p for p in pairs if p not in self.table]
        details = self._details(new_pids) if new_pids else {}
        events: List[ProcessEvent] = []
        for pid in new_pids:
            info = details.get(pid) or ProcInfo(pid=pid, ppid=pairs[pid])  # exited before argv fetch
            info.first_seen = now
            self.table[pid] = info
            if self.last_poll:  # the very first poll is the baseline, not "new" activity
                events.append(ProcessEvent(ts=now, pid=pid, ppid=info.ppid, user=info.user, tty=info.tty,
                                           command=info.command, start=info.start, source=self.source_name))
        for gone in [p for p in self.table if p not in pairs]:
            del self.table[gone]
        self.last_poll = now
        return events


class CollectorFileSource:
    """Tails NDJSON exec events written by the privileged collector (``aegis collector``).

    Starts at the end of the file (no replay of history after a server restart) and
    follows rotation/truncation like ``tail -F``.
    """

    source_name = "collector"

    def __init__(self, path: str | Path) -> None:
        from aegis.collector import FileTailer

        self.path = Path(path)
        self._tailer = FileTailer(self.path, start_at_end=True)
        self.events_read = 0

    def available(self) -> bool:
        return self.path.is_file() and os.access(self.path, os.R_OK)

    def poll(self) -> List[ProcessEvent]:
        if not self.available():
            return []
        events: List[ProcessEvent] = []
        try:
            lines = self._tailer.read_lines()
        except OSError:
            return []
        for line in lines:
            try:
                raw = json.loads(line)
                events.append(ProcessEvent(
                    ts=float(raw.get("ts") or time.time()), pid=int(raw["pid"]), ppid=int(raw.get("ppid", 0)),
                    user=str(raw.get("user", "")), tty=str(raw.get("tty", "??")),
                    command=str(raw.get("command", ""))[:500], start=str(raw.get("start", "")),
                    source=self.source_name,
                ))
            except (ValueError, KeyError, TypeError):
                continue
        self.events_read += len(events)
        return events


def ancestry_from_table(table: Dict[int, ProcInfo], pid: int, depth: int = 8) -> List[ProcInfo]:
    chain: List[ProcInfo] = []
    cur: Optional[int] = pid
    seen = set()
    while cur and cur > 1 and cur not in seen and len(chain) < depth:
        seen.add(cur)
        info = table.get(cur)
        if not info:
            break
        chain.append(info)
        cur = info.ppid
    return chain


# ---------------------------------------------------------------------------
# Focused high-frequency watch on suspected agent process trees (unprivileged)
# ---------------------------------------------------------------------------
class _DarwinProcAPI:
    """libproc / sysctl via ctypes: direct syscalls, no fork (~10us per child listing)."""

    PROC_PIDTBSDINFO = 3
    NODEV = 0xFFFFFFFF

    def __init__(self) -> None:
        import ctypes
        import ctypes.util

        self.ct = ctypes
        self.lib = ctypes.CDLL(ctypes.util.find_library("proc"))
        self.libc = ctypes.CDLL(ctypes.util.find_library("c"))

        class BSDInfo(ctypes.Structure):
            _fields_ = [
                ("pbi_flags", ctypes.c_uint32), ("pbi_status", ctypes.c_uint32), ("pbi_xstatus", ctypes.c_uint32),
                ("pbi_pid", ctypes.c_uint32), ("pbi_ppid", ctypes.c_uint32), ("pbi_uid", ctypes.c_uint32),
                ("pbi_gid", ctypes.c_uint32), ("pbi_ruid", ctypes.c_uint32), ("pbi_rgid", ctypes.c_uint32),
                ("pbi_svuid", ctypes.c_uint32), ("pbi_svgid", ctypes.c_uint32), ("rfu_1", ctypes.c_uint32),
                ("pbi_comm", ctypes.c_char * 16), ("pbi_name", ctypes.c_char * 32), ("pbi_nfiles", ctypes.c_uint32),
                ("pbi_pgid", ctypes.c_uint32), ("pbi_pjobc", ctypes.c_uint32), ("e_tdev", ctypes.c_uint32),
                ("e_tpgid", ctypes.c_uint32), ("pbi_nice", ctypes.c_int32),
                ("pbi_start_tvsec", ctypes.c_uint64), ("pbi_start_tvusec", ctypes.c_uint64),
            ]

        self.BSDInfo = BSDInfo
        self._buf = (ctypes.c_int * 2048)()

    def children(self, pid: int) -> List[int]:
        n = self.lib.proc_listchildpids(pid, self._buf, self.ct.sizeof(self._buf))
        return [self._buf[i] for i in range(n)] if n > 0 else []

    def info(self, pid: int) -> Optional[Dict[str, Any]]:
        bi = self.BSDInfo()
        n = self.lib.proc_pidinfo(pid, self.PROC_PIDTBSDINFO, self.ct.c_uint64(0), self.ct.byref(bi), self.ct.sizeof(bi))
        if n != self.ct.sizeof(bi):
            return None
        # pbi_status: 1 SIDL, 2 SRUN, 3 SSLEEP, 4 SSTOP, 5 SZOMB
        return {"ppid": int(bi.pbi_ppid), "uid": int(bi.pbi_uid), "tty": "??" if bi.e_tdev == self.NODEV else "tty",
                "stopped": int(bi.pbi_status) == 4, "zombie": int(bi.pbi_status) == 5,
                "start": f"{int(bi.pbi_start_tvsec)}.{int(bi.pbi_start_tvusec):06d}"}

    def command(self, pid: int) -> str:
        import struct

        mib = (self.ct.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2
        size = self.ct.c_size_t(65536)
        buf = self.ct.create_string_buffer(size.value)
        if self.libc.sysctl(mib, 3, buf, self.ct.byref(size), None, 0) != 0 or size.value < 4:
            return ""
        raw = buf.raw[: size.value]
        argc = struct.unpack_from("i", raw)[0]
        parts = raw[4:].split(b"\0")
        i = 1  # parts[0] = exec path, followed by NUL padding, then argv
        while i < len(parts) and parts[i] == b"":
            i += 1
        return " ".join(p.decode("utf-8", "replace") for p in parts[i:i + argc])[:500]


class _LinuxProcAPI:
    """procfs backend. NOTE: not exercised on Linux in this codebase's test runs yet."""

    def children(self, pid: int) -> List[int]:
        kids: List[int] = []
        try:
            for tid in os.listdir(f"/proc/{pid}/task"):
                with open(f"/proc/{pid}/task/{tid}/children", encoding="ascii") as fh:
                    kids.extend(int(x) for x in fh.read().split())
        except (OSError, ValueError):
            pass
        return kids

    def info(self, pid: int) -> Optional[Dict[str, Any]]:
        try:
            with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as fh:
                stat = fh.read()
            fields = stat[stat.rindex(")") + 2:].split()
            state, ppid, tty_nr = fields[0], int(fields[1]), int(fields[4])
            starttime = fields[19]  # clock ticks since boot; stable identity for this pid
            uid = os.stat(f"/proc/{pid}").st_uid
        except (OSError, ValueError, IndexError):
            return None
        return {"ppid": ppid, "uid": uid, "tty": "tty" if tty_nr else "??",
                "stopped": state in {"T", "t"}, "zombie": state == "Z", "start": starttime}

    def command(self, pid: int) -> str:
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                return fh.read().replace(b"\0", b" ").decode("utf-8", "replace").strip()[:500]
        except OSError:
            return ""


def _proc_api() -> Optional[Any]:
    import sys

    try:
        if sys.platform == "darwin":
            return _DarwinProcAPI()
        if sys.platform.startswith("linux") and os.path.isdir("/proc/self/task"):
            return _LinuxProcAPI()
    except OSError:
        return None
    return None


_WRAPPER_NAMES = {"sh", "bash", "zsh", "dash", "fish", "ksh", "timeout", "env", "sudo", "xargs", "nohup", "nice", "time"}


def _is_wrapper_cmd(cmd: str) -> bool:
    first = (cmd or "").split()[0:1]
    return bool(first) and os.path.basename(first[0]).lstrip("-") in _WRAPPER_NAMES


class FocusedTreeWatcher:
    """Polls only the descendant trees of watched agent roots, at high frequency.

    The broad poller finds AI agent runtimes; this watcher then catches their 20 ms
    shell wrappers and recon commands that a 1 s ``ps`` poll would almost always miss.
    """

    source_name = "focused"

    def __init__(self, interval_seconds: float = 0.015, max_depth: int = 5, api: Optional[Any] = None,
                 warm_every: int = 16, hot_seconds: float = 60.0) -> None:
        self.api = api if api is not None else _proc_api()
        self.interval_seconds = interval_seconds
        self.max_depth = max_depth
        # Tiering: roots that spawned a child within hot_seconds are scanned every tick
        # (~65 Hz); idle ("warm") roots only every warm_every ticks (~4 Hz) to save CPU.
        self.warm_every = max(1, warm_every)
        self.hot_seconds = hot_seconds
        self._last_child: Dict[int, float] = {}
        self._tick = 0
        self._roots: set[int] = set()
        self._known: Dict[int, float] = {}
        self._cmds: Dict[int, str] = {}
        self._queue: List[ProcessEvent] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def available(self) -> bool:
        return self.api is not None

    def watch(self, pid: int) -> None:
        with self._lock:
            self._roots.add(pid)

    def unwatch(self, pid: int) -> None:
        with self._lock:
            self._roots.discard(pid)
            self._last_child.pop(pid, None)

    @property
    def hot_roots(self) -> List[int]:
        now = time.time()
        with self._lock:
            return sorted(r for r in self._roots if now - self._last_child.get(r, 0.0) <= self.hot_seconds)

    @property
    def roots(self) -> List[int]:
        with self._lock:
            return sorted(self._roots)

    def scan_once(self) -> None:
        if not self.api:
            return
        now = time.time()
        self._tick += 1
        scan_warm = self._tick % self.warm_every == 0
        with self._lock:
            roots = [r for r in self._roots
                     if scan_warm or now - self._last_child.get(r, 0.0) <= self.hot_seconds]
        alive: set[int] = set(self._known) if not scan_warm else set()
        for root in roots:
            frontier = [(root, 0)]
            while frontier:
                parent, depth = frontier.pop()
                if depth >= self.max_depth:
                    continue
                for kid in self.api.children(parent):
                    alive.add(kid)
                    if kid not in self._known:
                        self._known[kid] = now
                        info = self.api.info(kid) or {}
                        cmd = self.api.command(kid)
                        self._cmds[kid] = cmd
                        if _is_wrapper_cmd(cmd):
                            self._last_child[root] = now  # shell activity: promote root to hot
                        ev = ProcessEvent(ts=now, pid=kid, ppid=info.get("ppid", parent), tty=info.get("tty", "??"),
                                          command=cmd, source=self.source_name)
                        with self._lock:
                            self._queue.append(ev)
                    # Each children() call walks the kernel process list (O(nprocs)), so only
                    # descend through shell / wrapper processes: agent commands run beneath
                    # them, while long-lived helpers (MCP servers, language servers) are skipped.
                    if _is_wrapper_cmd(self._cmds.get(kid, "")):
                        frontier.append((kid, depth + 1))
        if scan_warm:  # only a full pass can tell which known pids are gone
            for pid in [p for p in self._known if p not in alive and now - self._known[p] > 5.0]:
                del self._known[pid]
                self._cmds.pop(pid, None)

    def drain(self) -> List[ProcessEvent]:
        with self._lock:
            out, self._queue = self._queue, []
        return out

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.scan_once()
            except Exception:
                pass
            self._stop.wait(self.interval_seconds)

    def start(self) -> None:
        if not self.api or (self._thread and self._thread.is_alive()):
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="aegis-focused-watch", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2.0)


class KqueueTreeWatcher:
    """Event-driven tracking of agent process trees via macOS kqueue (no root needed).

    The kernel notifies us when a watched process forks or execs (EVFILT_PROC with
    NOTE_FORK | NOTE_EXEC | NOTE_EXIT), so even ~5 ms commands such as ``whoami`` are seen.
    Children are registered recursively as they appear. Limitation: setuid binaries
    (ps, sudo, crontab, ...) still produce an exec event, but their argv cannot be read
    without root; they are recorded as a privileged exec.
    """

    source_name = "kqueue"
    PRIVILEGED = "[privileged/setuid exec - argv unavailable]"

    def __init__(self, api: Optional[Any] = None, hot_seconds: float = 60.0) -> None:
        import select
        import sys

        self._select = select
        self.api = None
        self._kq = None
        if sys.platform == "darwin" and hasattr(select, "kqueue"):
            self.api = api if api is not None else _proc_api()
            if self.api is not None:
                self._kq = select.kqueue()
        self.hot_seconds = hot_seconds
        self._flags = (select.KQ_NOTE_FORK | select.KQ_NOTE_EXEC | select.KQ_NOTE_EXIT) if self._kq else 0
        self._roots: set[int] = set()
        self._owner: Dict[int, int] = {}        # tracked pid -> root pid
        self._parent: Dict[int, int] = {}       # tracked pid -> parent pid
        self._cmd: Dict[int, str] = {}
        self._last_exec: Dict[int, float] = {}  # root -> last exec time
        self._queue: List[ProcessEvent] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def available(self) -> bool:
        return self._kq is not None

    def _register(self, pid: int) -> bool:
        try:
            self._kq.control([self._select.kevent(
                pid, self._select.KQ_FILTER_PROC, self._select.KQ_EV_ADD | self._select.KQ_EV_ENABLE, self._flags,
            )], 0, 0)
            return True
        except OSError:
            return False

    def watch(self, pid: int) -> None:
        if not self._kq:
            return
        with self._lock:
            if pid in self._roots:
                return
            self._roots.add(pid)
        if self._register(pid):
            with self._lock:
                self._owner[pid] = pid
                self._cmd[pid] = self.api.command(pid)
            self._adopt_existing(pid)

    def _adopt_existing(self, root: int, max_depth: int = 6) -> None:
        """Register descendants that already existed when the root was first watched
        (e.g. a long-running shell), so their future forks/execs are seen too."""
        frontier = [(root, 0)]
        while frontier:
            parent, depth = frontier.pop()
            if depth >= max_depth:
                continue
            for kid in self.api.children(parent):
                if kid in self._owner:
                    continue
                if self._register(kid):
                    with self._lock:
                        self._owner[kid] = root
                        self._parent[kid] = parent
                        self._cmd[kid] = self.api.command(kid)
                    frontier.append((kid, depth + 1))

    def unwatch(self, pid: int) -> None:
        with self._lock:
            self._roots.discard(pid)
            self._last_exec.pop(pid, None)
            for p in [p for p, r in self._owner.items() if r == pid]:
                self._owner.pop(p, None)
                self._parent.pop(p, None)
                self._cmd.pop(p, None)
        # kevents for dead/unowned pids are simply ignored when they fire

    @property
    def roots(self) -> List[int]:
        with self._lock:
            return sorted(self._roots)

    @property
    def hot_roots(self) -> List[int]:
        now = time.time()
        with self._lock:
            return sorted(r for r in self._roots if now - self._last_exec.get(r, 0.0) <= self.hot_seconds)

    def _emit(self, pid: int, cmd: str) -> None:
        root = self._owner.get(pid)
        if root is None or pid == root:
            return
        info = self.api.info(pid) or {}
        now = time.time()
        with self._lock:
            self._last_exec[root] = now
            self._queue.append(ProcessEvent(
                ts=now, pid=pid, ppid=info.get("ppid", self._parent.get(pid, root)), tty=info.get("tty", "??"),
                command=cmd or self.PRIVILEGED, source=self.source_name,
            ))

    def _on_fork(self, pid: int) -> None:
        root = self._owner.get(pid)
        if root is None:
            return
        for kid in self.api.children(pid):
            if kid in self._owner:
                continue
            with self._lock:
                self._owner[kid] = root
                self._parent[kid] = pid
            self._register(kid)
            cmd = self.api.command(kid)
            self._cmd[kid] = cmd
            # posix_spawn / fast exec: already running the new image before we registered
            if cmd and cmd != self._cmd.get(pid):
                self._emit(kid, cmd)

    def _on_exec(self, pid: int) -> None:
        if pid not in self._owner:
            return
        cmd = self.api.command(pid)
        if cmd and cmd == self._cmd.get(pid):
            return  # already emitted via the fork path
        self._cmd[pid] = cmd
        self._emit(pid, cmd)

    def _on_exit(self, pid: int) -> None:
        with self._lock:
            if pid in self._roots:
                return  # the engine decides when to drop a root
            self._owner.pop(pid, None)
            self._parent.pop(pid, None)
            self._cmd.pop(pid, None)

    def process_events(self, timeout: float = 0.5) -> None:
        if not self._kq:
            return
        for ev in self._kq.control(None, 256, timeout):
            pid = int(ev.ident)
            if ev.fflags & self._select.KQ_NOTE_FORK:
                self._on_fork(pid)
            if ev.fflags & self._select.KQ_NOTE_EXEC:
                self._on_exec(pid)
            if ev.fflags & self._select.KQ_NOTE_EXIT:
                self._on_exit(pid)

    def drain(self) -> List[ProcessEvent]:
        with self._lock:
            out, self._queue = self._queue, []
        return out

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.process_events(0.5)
            except Exception:
                time.sleep(0.1)

    def start(self) -> None:
        if not self._kq or (self._thread and self._thread.is_alive()):
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="aegis-kqueue-watch", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2.0)


def default_tree_watcher() -> Any:
    """kqueue (event-driven) on macOS, high-frequency procfs polling elsewhere."""
    kq = KqueueTreeWatcher()
    if kq.available:
        return kq
    # No unprivileged exec events on Linux: watched roots are always "hot" (warm_every=1),
    # otherwise a root whose children live a few ms would never get promoted.
    return FocusedTreeWatcher(interval_seconds=float(os.environ.get("AEGIS_FOCUS_INTERVAL", "0.015")), warm_every=1)
