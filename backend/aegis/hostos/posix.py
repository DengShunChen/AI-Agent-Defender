"""POSIX backends (macOS, Linux): libproc / procfs for hot paths, ps / lsof for tables,
signals for containment. Behaviour is identical to the pre-hostos code paths; in
particular ``start_time`` keeps the ``ps -o lstart`` format that stored identities use."""

from __future__ import annotations

import os
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Optional, Tuple

from aegis.hostos.base import HostOS, ProcRow, TcpConn, split_hostport


# Every `ps` call passes -ww: both procps and BSD ps truncate the command column to
# $COLUMNS (often exported by shells), which silently cut argv to the executable path.
# ps/lsof output is parsed positionally; a localized lstart (e.g. zh_TW: "日 11月/29 ...")
# has a different token count and would corrupt process identity and argv.


def _run(cmd: List[str], timeout: float = 3.0) -> str:
    try:
        return subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True, timeout=timeout,
                                       env={**os.environ, "LC_ALL": "C", "LANG": "C"})
    except (OSError, subprocess.SubprocessError):
        return ""


class DarwinProcAPI:
    """libproc / sysctl via ctypes: direct syscalls, no fork (~10us per child listing)."""

    PROC_PIDTBSDINFO = 3
    NODEV = 0xFFFFFFFF

    def __init__(self) -> None:
        import ctypes
        import ctypes.util

        self.ct = ctypes
        proc_lib = ctypes.util.find_library("proc")
        c_lib = ctypes.util.find_library("c")
        if not proc_lib or not c_lib:
            raise OSError("libproc/libc not available on this platform")
        self.lib = ctypes.CDLL(proc_lib)
        self.libc = ctypes.CDLL(c_lib)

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
        if n == self.ct.sizeof(bi):
            # pbi_status: 1 SIDL, 2 SRUN, 3 SSLEEP, 4 SSTOP, 5 SZOMB
            return {"ppid": int(bi.pbi_ppid), "uid": int(bi.pbi_uid), "tty": "??" if bi.e_tdev == self.NODEV else "tty",
                    "stopped": int(bi.pbi_status) == 4, "zombie": int(bi.pbi_status) == 5,
                    "start": f"{int(bi.pbi_start_tvsec)}.{int(bi.pbi_start_tvusec):06d}"}
        # XNU proc_pidinfo returns 0 for zombie processes; check os.kill(pid, 0) first so
        # non-existent or inaccessible processes return None without forking `ps`.
        try:
            os.kill(pid, 0)
        except OSError:
            return None
        out = _run(["ps", "-o", "ppid=,uid=,tty=,stat=", "-p", str(pid)])
        parts = out.split()
        if len(parts) >= 4 and parts[0].isdigit() and parts[1].isdigit() and parts[3].startswith("Z"):
            return {"ppid": int(parts[0]), "uid": int(parts[1]),
                    "tty": "??" if parts[2] == "??" else "tty",
                    "stopped": False, "zombie": True, "start": ""}
        return None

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


class LinuxProcAPI:
    """procfs backend (verified in the Linux Docker sandbox)."""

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



class PosixHost(HostOS):
    supports_containment = True
    # Same list on every POSIX host (the pre-hostos response engine applied it everywhere;
    # /usr/libexec holds system helpers on Fedora/RHEL too).
    PROTECTED_PREFIXES: Tuple[str, ...] = ("/System/", "/usr/libexec/", "/sbin/", "/usr/sbin/",
                                           "/usr/bin/login", "/bin/launchctl")

    def __init__(self, proc_api: Optional[Any] = None) -> None:
        self.proc_api = proc_api

    # ------------------------------------------------------------ process table
    def list_pid_ppid(self) -> Dict[int, int]:
        pairs: Dict[int, int] = {}
        for line in _run(["ps", "-ww", "-axo", "pid=,ppid="]).splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                pairs[int(parts[0])] = int(parts[1])
        return pairs

    def pid_exists(self, pid: int) -> Optional[bool]:
        if pid <= 0:
            return None
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return None
        return True

    _ROW_FIELDS = "pid=,ppid=,user=,tty=,lstart=,command="

    @staticmethod
    def _parse_rows(out: str) -> Dict[int, ProcRow]:
        rows: Dict[int, ProcRow] = {}
        for line in out.splitlines():
            parts = line.split(None, 9)
            # pid ppid user tty  Day Mon DD HH:MM:SS YYYY  command
            if len(parts) < 10 or not parts[0].isdigit():
                continue
            pid = int(parts[0])
            rows[pid] = ProcRow(pid=pid, ppid=int(parts[1]), user=parts[2], tty=parts[3],
                                start=" ".join(parts[4:9]), command=parts[9][:500])
        return rows

    def process_rows(self, pids: Iterable[int]) -> Dict[int, ProcRow]:
        pid_list = [str(p) for p in pids]
        rows: Dict[int, ProcRow] = {}
        # ps accepts a comma-separated pid list; chunk to keep argv bounded
        for i in range(0, len(pid_list), 200):
            chunk = ",".join(pid_list[i:i + 200])
            rows.update(self._parse_rows(_run(["ps", "-ww", "-o", self._ROW_FIELDS, "-p", chunk])))
        return rows

    def list_processes(self) -> List[ProcRow]:
        return list(self._parse_rows(_run(["ps", "-ww", "-axo", self._ROW_FIELDS])).values())  # one fork

    def start_time(self, pid: int) -> str:
        return " ".join(_run(["ps", "-o", "lstart=", "-p", str(pid)], timeout=1.5).split())

    def ancestry(self, pid: int, depth: int = 6) -> List[Dict[str, Any]]:
        chain: List[Dict[str, Any]] = []
        cur = pid
        for _ in range(depth):
            if cur <= 1:
                break
            out = _run(["ps", "-ww", "-o", "ppid=,user=,command=", "-p", str(cur)], timeout=1.5).strip()
            parts = out.split(None, 2)
            if len(parts) < 3 or not parts[0].isdigit():
                break
            ppid = int(parts[0])
            chain.append({"pid": cur, "ppid": ppid, "user": parts[1], "command": parts[2][:200]})
            cur = ppid
        return chain

    # ------------------------------------------------------------ network (lsof)
    def tcp_connections(self, pid: Optional[int] = None, established_only: bool = False) -> List[TcpConn]:
        cmd = ["lsof", "-nP"]
        if pid is not None:
            cmd += ["-a", "-p", str(pid)]
        cmd += ["-iTCP"]
        if established_only:
            cmd += ["-sTCP:ESTABLISHED"]
        cmd += ["-FpcnT"]
        return parse_lsof_tcp(_run(cmd, timeout=2.0 if pid is not None else 4.0))

    def peer_process(self, ip: str, port: int) -> Optional[Tuple[int, str]]:
        out = _run(["lsof", "-nP", f"-iTCP@{ip.removeprefix('::ffff:')}:{port}", "-Fpc"], timeout=2.0)
        me = os.getpid()
        pid: Optional[int] = None
        for line in out.splitlines():
            if line.startswith("p"):
                cand = int(line[1:]) if line[1:].isdigit() else None
                pid = cand if cand and cand != me else None
            elif line.startswith("c") and pid:
                return pid, line[1:]
        return (pid, "") if pid else None

    # ------------------------------------------------------------ identity / policy
    def same_user(self, info: Dict[str, Any]) -> bool:
        return info.get("uid") == os.getuid()

    def is_protected_binary(self, command: str) -> bool:
        return command.startswith(self.PROTECTED_PREFIXES)

    def is_gui_app(self, command: str) -> bool:
        return False

    def is_elevated(self) -> bool:
        return os.geteuid() == 0

    # ------------------------------------------------------------ containment
    @staticmethod
    def _sig(name: str) -> int:
        import signal

        return getattr(signal, name)

    def suspend(self, pid: int) -> None:
        os.kill(pid, self._sig("SIGSTOP"))

    def resume(self, pid: int) -> None:
        os.kill(pid, self._sig("SIGCONT"))

    def terminate(self, pid: int) -> None:
        os.kill(pid, self._sig("SIGTERM"))

    def kill(self, pid: int) -> None:
        os.kill(pid, self._sig("SIGKILL"))

    # ------------------------------------------------------------ telemetry
    def tree_watcher(self) -> Any:
        from aegis.telemetry import FocusedTreeWatcher

        # No unprivileged exec events: watched roots are always "hot" (warm_every=1),
        # otherwise a root whose children live a few ms would never get promoted.
        return FocusedTreeWatcher(interval_seconds=float(os.environ.get("AEGIS_FOCUS_INTERVAL", "0.015")),
                                  api=self.proc_api, warm_every=1)


class DarwinHost(PosixHost):
    name = "darwin"

    def __init__(self) -> None:
        try:
            api: Optional[Any] = DarwinProcAPI() if sys.platform == "darwin" else None
        except (OSError, TypeError, AttributeError):
            api = None
        super().__init__(api)

    def is_gui_app(self, command: str) -> bool:
        return ".app/Contents/" in command

    def tree_watcher(self) -> Any:
        from aegis.telemetry import KqueueTreeWatcher

        kq = KqueueTreeWatcher(api=self.proc_api)  # event-driven: sees ~5 ms commands
        return kq if kq.available else super().tree_watcher()


class LinuxHost(PosixHost):
    name = "linux"

    def __init__(self) -> None:
        super().__init__(LinuxProcAPI() if os.path.isdir("/proc/self/task") else None)


class GenericPosixHost(PosixHost):
    """Other POSIX systems (BSDs, ...): ps/lsof/signals work, no fast process API."""

    name = sys.platform


def parse_lsof_tcp(out: str) -> List[TcpConn]:
    """Parse ``lsof -F pcnT`` output (p=pid, c=command, n=name, T=TCP info lines)."""
    conns: List[TcpConn] = []
    pid: Optional[int] = None
    proc = ""
    pending: Optional[TcpConn] = None
    for line in out.splitlines():
        if not line:
            continue
        tag, val = line[0], line[1:]
        if tag == "p":
            pid, proc = (int(val) if val.isdigit() else None), ""
        elif tag == "c":
            proc = val
        elif tag == "n":
            local_s, _, remote_s = val.partition("->")
            local = split_hostport(local_s)
            if not local:
                pending = None
                continue
            pending = TcpConn(pid=pid, process=proc, local=local,
                              remote=split_hostport(remote_s) if remote_s else None,
                              status="LISTEN" if not remote_s else "ESTABLISHED")
            conns.append(pending)
        elif tag == "T" and val.startswith("ST=") and pending is not None:
            pending.status = val[3:]
    return conns
