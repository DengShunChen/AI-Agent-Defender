"""Linux exec collector: auditd parser (against real captured auditd 3.x output), tailing,
output-file permissions and the server-side CollectorFileSource."""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest

from aegis.collector import AuditExecParser, EventWriter, FileTailer, install_audit_rule
from aegis.telemetry import CollectorFileSource

SAMPLE = Path(__file__).parent / "fixtures" / "audit_exec_sample.log"


def parse_all(lines):
    p = AuditExecParser()
    out = []
    for line in lines:
        out.extend(p.feed(line))
    p._last_line_at = 0  # force idle flush of the final pending event
    out.extend(p.flush_idle(0))
    return out


def test_parses_real_auditd_exec_events():
    events = parse_all(SAMPLE.read_text().splitlines())
    cmds = [e["command"] for e in events]
    assert "sh -c echo hello world >/dev/null" in cmds          # hex-encoded arg with spaces
    assert "/bin/echo quoted arg plain" in cmds                  # mixed hex + quoted args
    assert '/bin/echo x"y' in cmds                               # quote char -> hex-encoded
    assert "/bin/ls -la /tmp" in cmds
    long_arg = next(c for c in cmds if c.startswith("/bin/echo aaaa"))
    assert set(long_arg.split(" ", 1)[1]) == {"a"}               # aN[i] chunks reassembled (truncated to 500)
    ev = next(e for e in events if e["command"] == "/bin/ls -la /tmp")
    assert ev["pid"] == 1525 and ev["ppid"] == 1203 and ev["uid"] == 0
    assert ev["tty"] == "??" and ev["source"] == "auditd" and ev["exe"].startswith("/")


def test_uid_is_not_confused_with_auid():
    line_sys = ('type=SYSCALL msg=audit(1.0:9): arch=c00000b7 syscall=221 success=yes exit=0 items=2 '
                'ppid=10 pid=11 auid=1000 uid=0 gid=0 tty=pts1 comm="id" exe="/usr/bin/id" key="aegis_exec"')
    line_exe = 'type=EXECVE msg=audit(1.0:9): argc=1 a0="id"'
    line_pt = "type=PROCTITLE msg=audit(1.0:9): proctitle=6964"
    (ev,) = parse_all([line_sys, line_exe, line_pt])
    assert ev["uid"] == 0 and ev["tty"] == "pts1" and ev["command"] == "id"


def test_failed_exec_and_non_exec_records_are_ignored():
    lines = [
        'type=SYSCALL msg=audit(1.0:5): syscall=221 success=no exit=-2 ppid=1 pid=2 uid=0 tty=(none) exe="/x"',
        'type=EXECVE msg=audit(1.0:5): argc=1 a0="nope"',
        'type=SYSCALL msg=audit(1.0:6): syscall=206 success=yes exit=60 ppid=1 pid=3 uid=0 tty=(none)',
        "type=PROCTITLE msg=audit(1.0:6): proctitle=6175",
    ]
    assert parse_all(lines) == []


@pytest.mark.skipif(sys.platform == "win32", reason="open files cannot be renamed on Windows")
def test_tailer_starts_at_end_and_follows_rotation(tmp_path):
    log = tmp_path / "audit.log"
    log.write_text("old line\n")
    t = FileTailer(log, start_at_end=True)
    assert t.read_lines() == []                      # history is not replayed
    with log.open("a") as fh:
        fh.write("new 1\n")
    assert t.read_lines() == ["new 1\n"]
    with log.open("a") as fh:
        fh.write("tail of old file\n")
    log.rename(tmp_path / "audit.log.1")             # logrotate-style rotation
    log.write_text("first in new file\n")
    assert t.read_lines() == ["tail of old file\n", "first in new file\n"]


@pytest.mark.skipif(sys.platform == "win32", reason="collector is Linux-only (POSIX modes/ownership)")
def test_event_writer_permissions_and_rotation(tmp_path):
    out = tmp_path / "exec.ndjson"
    w = EventWriter(out, reader_gid=os.getgid(), max_bytes=300)
    for i in range(5):
        w.write([{"ts": 1.0, "pid": i, "ppid": 1, "user": "u", "tty": "??", "command": "x" * 80}])
    w.close()
    assert stat.S_IMODE(out.stat().st_mode) == 0o640
    assert (tmp_path / "exec.ndjson.1").exists()     # rotated, one backup kept


def test_collector_file_source_tails_new_events_only(tmp_path):
    out = tmp_path / "exec.ndjson"
    out.write_text(json.dumps({"ts": 1, "pid": 1, "ppid": 0, "command": "history"}) + "\n")
    src = CollectorFileSource(out)
    assert src.poll() == []
    with out.open("a") as fh:
        fh.write(json.dumps({"ts": 2, "pid": 42, "ppid": 7, "user": "agent", "tty": "??", "command": "whoami"}) + "\n")
        fh.write("not json\n")
    (ev,) = src.poll()
    assert (ev.pid, ev.ppid, ev.command, ev.source) == (42, 7, "whoami", "collector")


def test_install_rule_only_when_missing():
    calls = []

    class R:
        def __init__(self, out="", rc=0):
            self.stdout, self.returncode, self.stderr = out, rc, ""

    def run_present(cmd, **kw):
        calls.append(cmd)
        return R("-a always,exit -F arch=b64 -S execve -S execveat -F key=aegis_exec")

    assert install_audit_rule(run_present) is False and len(calls) == 1
    calls.clear()

    def run_missing(cmd, **kw):
        calls.append(cmd)
        return R("No rules")

    assert install_audit_rule(run_missing) is True
    assert calls[-1][:3] == ["auditctl", "-a", "always,exit"] and "aegis_exec" in calls[-1]
