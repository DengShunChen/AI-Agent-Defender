"""Privileged exec-event collector for Linux (auditd backend).

Linux has no unprivileged equivalent of macOS kqueue process events, so the unprivileged
AegisAgent server misses most millisecond-long commands. This small root process closes
that gap without giving the server root:

    auditd (kernel audit, execve rule)  ->  /var/log/audit/audit.log   (root, 0600)
            -> aegis collector (root): parse SYSCALL + EXECVE records per event
            -> /var/lib/aegis/exec-events.ndjson  (root:<reader group>, 0640)
            -> aegis serve (unprivileged): aegis.telemetry.CollectorFileSource

The output file is owned by root and only *readable* by the server's group, so a same-user
red-team agent can neither inject fake events nor truncate the file to blind the server.

Format notes (verified against real auditd 3.x output, see tests): records of one event
share ``audit(<ts>:<serial>)``; quoted values are literal, unquoted argument values are
hex-encoded (used whenever a value contains spaces, quotes or control characters); long
arguments are split as ``aN_len=… aN[0]=… aN[1]=…``; enriched logs append interpreted
fields after a ``\\x1d`` separator; auditd's log has no EOE records, so an event is
complete when its PROCTITLE arrives or the serial changes.

Why auditd rather than the netlink proc connector: the proc connector needs no daemon, but
the test sandbox kernel (Docker Desktop LinuxKit) is built without CONFIG_CONNECTOR, so a
proc-connector backend could not be verified here.
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

AUDIT_KEY = "aegis_exec"
RECORD_RE = re.compile(r"^type=(\w+) msg=audit\((\d+(?:\.\d+)?):(\d+)\):\s?(.*)$")
FIELD_RE = re.compile(r'([A-Za-z0-9_\[\]]+)=("[^"]*"|\S+)')
ARG_RE = re.compile(r"^a(\d+)$")
ARG_CHUNK_RE = re.compile(r"^a(\d+)\[(\d+)\]$")
HEX_RE = re.compile(r"^(?:[0-9A-Fa-f]{2})+$")


def _fields(body: str) -> Dict[str, str]:
    body = body.split("\x1d", 1)[0]  # drop auditd's enriched (interpreted) fields
    out: Dict[str, str] = {}
    for key, val in FIELD_RE.findall(body):
        out.setdefault(key, val)  # first occurrence wins (e.g. `uid` vs `auid`)
    return out


def _decode(val: str) -> str:
    if len(val) >= 2 and val[0] == val[-1] == '"':
        return val[1:-1]
    if HEX_RE.match(val):
        return bytes.fromhex(val).decode("utf-8", "replace")
    return val  # e.g. (null)


def _user_name(uid: int) -> str:
    try:
        import pwd  # lazy: this module is imported (for FileTailer) on non-POSIX hosts too

        return pwd.getpwuid(uid).pw_name
    except (ImportError, KeyError, OverflowError):
        return str(uid)


class AuditExecParser:
    """Turns audit.log lines into exec events (dicts in the CollectorFileSource format)."""

    def __init__(self, clock=time.time) -> None:
        self.clock = clock
        self._serial: Optional[str] = None
        self._event: Dict[str, Any] = {}
        self._last_line_at = 0.0

    def _start(self, serial: str, ts: str) -> None:
        self._serial = serial
        self._event = {"ts": float(ts), "syscall": None, "args": {}, "chunks": {}, "argc": None}

    def _complete(self) -> Optional[Dict[str, Any]]:
        ev, self._serial, self._event = self._event, None, {}
        sc = ev.get("syscall")
        if not sc or ev.get("argc") is None or sc.get("success") != "yes":
            return None
        argv: List[str] = []
        for i in range(ev["argc"]):
            if i in ev["chunks"]:
                hexed = "".join(part for _, part in sorted(ev["chunks"][i].items()))
                argv.append(_decode(hexed))
            else:
                argv.append(ev["args"].get(i, ""))
        try:
            pid, ppid, uid = int(sc["pid"]), int(sc["ppid"]), int(sc["uid"])
        except (KeyError, ValueError):
            return None
        tty = sc.get("tty", "(none)")
        return {
            "ts": ev["ts"],
            "pid": pid,
            "ppid": ppid,
            "uid": uid,
            "user": _user_name(uid),
            "tty": "??" if tty in {"(none)", ""} else tty,
            "command": " ".join(argv)[:500],
            "exe": _decode(sc.get("exe", "")),
            "source": "auditd",
        }

    def feed(self, line: str) -> List[Dict[str, Any]]:
        self._last_line_at = self.clock()
        m = RECORD_RE.match(line.strip())
        if not m:
            return []
        rtype, ts, serial, body = m.groups()
        done: List[Dict[str, Any]] = []
        if self._serial is not None and serial != self._serial:
            ev = self._complete()
            if ev:
                done.append(ev)
        if self._serial is None:
            self._start(serial, ts)
        f = _fields(body)
        if rtype == "SYSCALL":
            self._event["syscall"] = f
        elif rtype == "EXECVE":
            if "argc" in f:
                try:
                    self._event["argc"] = int(f["argc"])
                except ValueError:
                    pass
            for key, val in f.items():
                if (am := ARG_RE.match(key)):
                    self._event["args"][int(am.group(1))] = _decode(val)
                elif (cm := ARG_CHUNK_RE.match(key)):
                    self._event["chunks"].setdefault(int(cm.group(1)), {})[int(cm.group(2))] = val
        elif rtype == "PROCTITLE":  # last record of an exec event in auditd logs
            ev = self._complete()
            if ev:
                done.append(ev)
        return done

    def flush_idle(self, idle_seconds: float = 0.5) -> List[Dict[str, Any]]:
        """Complete a pending event if no further line arrived for a while."""
        if self._serial is not None and self.clock() - self._last_line_at >= idle_seconds:
            ev = self._complete()
            return [ev] if ev else []
        return []


class FileTailer:
    """`tail -F`: starts at the end, follows rotation (inode change) and truncation."""

    def __init__(self, path: str | Path, start_at_end: bool = True) -> None:
        self.path = Path(path)
        self._fh = None
        self._inode: Optional[int] = None
        self._start_at_end = start_at_end

    def _open(self, at_end: bool) -> None:
        if self._fh:
            self._fh.close()
        self._fh = self.path.open("r", encoding="utf-8", errors="replace")
        self._inode = os.fstat(self._fh.fileno()).st_ino
        if at_end:
            self._fh.seek(0, os.SEEK_END)

    def read_lines(self) -> List[str]:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return []
        if self._fh is None:
            self._open(at_end=self._start_at_end)
        elif st.st_ino != self._inode:
            rest = self._fh.readlines()  # drain the rotated file first
            self._open(at_end=False)
            return rest + self._fh.readlines()
        elif st.st_size < self._fh.tell():
            self._fh.seek(0)  # truncated in place
        return self._fh.readlines()


class EventWriter:
    """Appends NDJSON events to a root-owned file readable (not writable) by one group."""

    def __init__(self, path: str | Path, reader_gid: Optional[int] = None, max_bytes: int = 50 * 1024 * 1024) -> None:
        self.path = Path(path)
        self.reader_gid = reader_gid
        self.max_bytes = max_bytes
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = None
        self._reopen()

    def _reopen(self) -> None:
        if self._fh:
            self._fh.close()
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        os.fchmod(fd, 0o640)
        if self.reader_gid is not None:
            os.fchown(fd, -1, self.reader_gid)
        self._fh = os.fdopen(fd, "a", encoding="utf-8")

    def write(self, events: List[Dict[str, Any]]) -> None:
        import json

        if not events:
            return
        for ev in events:
            self._fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
        self._fh.flush()
        if self._fh.tell() >= self.max_bytes:
            os.replace(self.path, self.path.with_name(self.path.name + ".1"))  # keep one backup
            self._reopen()

    def close(self) -> None:
        if self._fh:
            self._fh.close()


# ---------------------------------------------------------------- audit rule management
RULE_ARGS = ["-F", "arch=b64", "-S", "execve", "-S", "execveat", "-k", AUDIT_KEY]


def audit_rule_present(run=subprocess.run) -> bool:
    res = run(["auditctl", "-l"], capture_output=True, text=True, timeout=10)
    return f"key={AUDIT_KEY}" in (res.stdout or "") or f"-k {AUDIT_KEY}" in (res.stdout or "")


def install_audit_rule(run=subprocess.run) -> bool:
    """Add the execve rule if missing. Returns True if this call added it."""
    if audit_rule_present(run):
        return False
    res = run(["auditctl", "-a", "always,exit", *RULE_ARGS], capture_output=True, text=True, timeout=10)
    if res.returncode != 0:
        raise RuntimeError(f"auditctl failed: {(res.stderr or '').strip()[:200]}")
    return True


def remove_audit_rule(run=subprocess.run) -> None:
    run(["auditctl", "-d", "always,exit", *RULE_ARGS], capture_output=True, text=True, timeout=10)


def run_collector(audit_log: str, output: str, reader_gid: Optional[int], max_bytes: int,
                  stop_event, poll_seconds: float = 0.1) -> None:
    tailer = FileTailer(audit_log, start_at_end=True)
    parser = AuditExecParser()
    writer = EventWriter(output, reader_gid=reader_gid, max_bytes=max_bytes)
    try:
        while not stop_event.is_set():
            events: List[Dict[str, Any]] = []
            for line in tailer.read_lines():
                events.extend(parser.feed(line))
            events.extend(parser.flush_idle())
            writer.write(events)
            if not events:
                stop_event.wait(poll_seconds)
    finally:
        writer.close()
