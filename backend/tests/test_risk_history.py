"""Behavioral risk must accumulate evidence, not feedback from its own decisions."""

import copy
import sqlite3
from datetime import datetime, timezone

import pytest

from aegis.engine import AegisEngine
from aegis.models import AttackCategory, DetectionFinding, SessionState, ThreatSeverity, ToolCallRequest, Verdict
from aegis.risk_history import (
    HALF_LIFE_SECONDS, MAX_EVENTS, add_risk, history_capacity_exhausted,
    merge_risk_history, refresh_risk, tool_evidence_score,
)


def evidence(rule, score=0.56):
    return DetectionFinding(rule_id=rule, layer="test", category=AttackCategory.BEHAVIORAL_ANOMALY,
                            severity=ThreatSeverity.MEDIUM, score=score,
                            title="Synthetic evidence", description="No execution")


def test_derived_gates_are_not_fresh_attack_evidence():
    gates = [evidence(r, 0.98) for r in ("BEH-001", "BEH-002", "BEH-003", "TAINT-001", "TAINT-003",
                                       "PATH-003", "SWARM-003", "SWARM-005", "SWARM-009")]
    assert tool_evidence_score(gates) == 0
    assert tool_evidence_score(gates + [evidence("SIGNATURE")]) == 0.56


def test_decay_uses_elapsed_time_not_clean_call_count():
    session = SessionState(session_id="history")
    add_risk(session, 1.0, 1000)
    for _ in range(100):
        add_risk(session, 0, 1000)
    assert session.cumulative_risk == 1
    refresh_risk(session, 1000 + HALF_LIFE_SECONDS)
    assert session.cumulative_risk == 0.5
    refresh_risk(session, 500)  # a backward clock must not increase decayed risk
    assert session.cumulative_risk == 0.5


def test_concurrent_history_merges_once_without_losing_independent_events():
    original = SessionState(session_id="parallel")
    add_risk(original, 0.5, 1000)
    first, second = copy.deepcopy(original), copy.deepcopy(original)
    add_risk(first, 0.25, 1000)
    add_risk(second, 0.75, 1000)
    merge_risk_history(first, second)
    assert first.cumulative_risk == 1.5
    merge_risk_history(first, second)
    assert first.cumulative_risk == 1.5
    refresh_risk(first, 1000 + HALF_LIFE_SECONDS)
    merge_risk_history(first, original)
    assert first.cumulative_risk == 0.75


def test_legacy_risk_migrates_once_and_recovers_without_removing_taint():
    original = SessionState(session_id="legacy", cumulative_risk=8, taints=["CONFIDENTIAL_DATA"])
    stale = copy.deepcopy(original)
    refresh_risk(original, 1000)
    merge_risk_history(original, stale)
    assert original.cumulative_risk == 8
    refresh_risk(original, 1000 + 3 * HALF_LIFE_SECONDS)
    assert original.cumulative_risk == 1
    assert original.taints == ["CONFIDENTIAL_DATA"]


def test_forward_then_backward_clock_step_does_not_freeze_decay():
    session = SessionState(session_id="clock")
    add_risk(session, 1, 1000)
    refresh_risk(session, 4600)
    before = session.cumulative_risk
    refresh_risk(session, 1000)
    assert session.cumulative_risk == before
    refresh_risk(session, 1000 + HALF_LIFE_SECONDS)
    assert session.cumulative_risk == pytest.approx(before / 2, abs=1e-6)


def test_legacy_idle_age_and_stale_resurrection_are_handled():
    updated = datetime.fromtimestamp(1000, tz=timezone.utc).isoformat()
    old = SessionState(session_id="old", cumulative_risk=1.5, updated_at=updated)
    stale = copy.deepcopy(old)
    refresh_risk(old, 1900)
    assert old.cumulative_risk == 0.1875
    for _ in range(MAX_EVENTS):
        add_risk(old, 1.0, 1900)
    assert not any(e.event_id.startswith("legacy:") for e in old.risk_evidence_events)
    before = old.cumulative_risk
    merge_risk_history(stale, old)
    assert stale.cumulative_risk == before
    assert not any(e.event_id.startswith("legacy:") for e in stale.risk_evidence_events)


def test_weak_event_overflow_fails_closed_instead_of_silently_losing_mass(tmp_path, monkeypatch):
    monkeypatch.setattr("time.time", lambda: 1000.0)
    eng = AegisEngine(db_path=tmp_path / "overflow.db")
    session = eng.store.get_or_create_session("flood")
    for _ in range(300):
        add_risk(session, 0.008, 1000)
    assert len(session.risk_evidence_events) <= MAX_EVENTS
    assert history_capacity_exhausted(session)
    eng.store.save_session(session)
    result = eng.inspect_tool_call(ToolCallRequest(session_id="flood", tool_name="read_file",
                                                  arguments={"path": "README.md"}))
    assert result.verdict == Verdict.BLOCK
    assert any(f.rule_id == "BEH-004" for f in result.findings)


def test_session_transaction_failure_never_continues_unlocked(tmp_path):
    eng = AegisEngine(db_path=tmp_path / "locked.db")
    session = eng.store.get_or_create_session("locked")
    connection = eng.store._conn
    operations = []
    class LockedConnection:
        in_transaction = False
        def execute(self, sql, *args):
            operations.append(sql)
            if sql == "BEGIN IMMEDIATE":
                raise sqlite3.OperationalError("database is locked")
            return connection.execute(sql, *args)
    eng.store._conn = LockedConnection()
    try:
        with pytest.raises(sqlite3.OperationalError):
            eng.store.save_session(session)
        assert operations == ["BEGIN IMMEDIATE"]
    finally:
        eng.store._conn = connection


def test_corrupt_session_does_not_replace_security_state_with_clean_snapshot(tmp_path):
    eng = AegisEngine(db_path=tmp_path / "corrupt.db")
    session = eng.store.get_or_create_session("corrupt")
    eng.store._conn.execute("UPDATE sessions SET state_json = ? WHERE session_id = ?", ("invalid JSON", "corrupt"))
    eng.store._conn.commit()
    with pytest.raises(ValueError):
        eng.store.save_session(session)
    stored = eng.store._conn.execute("SELECT state_json FROM sessions WHERE session_id = ?", ("corrupt",)).fetchone()[0]
    assert stored == "invalid JSON"


def test_current_call_crescendo_gate_does_not_feed_future_history(tmp_path, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr("time.time", lambda: now[0])
    eng = AegisEngine(db_path=tmp_path / "risk.db")
    eng.policy_manager.config.swarm = {"enabled": False}
    finding = evidence("SIGNATURE")
    monkeypatch.setattr(eng.tool_firewall, "inspect", lambda **kw: (0.56, [finding], False, False))
    for i in range(8):
        result = eng.inspect_tool_call(ToolCallRequest(session_id="s", tool_name="read_file",
                                                      arguments={"path": f"src/{i}.txt"}))
        assert result.verdict == Verdict.WARN
    assert eng.store.get_or_create_session("s").cumulative_risk == 2.24
    monkeypatch.setattr(eng.tool_firewall, "inspect", lambda **kw: (0, [], False, False))
    for i in range(2):
        result = eng.inspect_tool_call(ToolCallRequest(session_id="s", tool_name="read_file",
                                                      arguments={"path": f"src/clean-{i}.txt"}))
        assert result.verdict == Verdict.BLOCK
        assert result.risk_assessment["cumulative_risk_contribution"] == 0
        assert eng.store.get_or_create_session("s").cumulative_risk == 2.24
    now[0] += 2 * HALF_LIFE_SECONDS
    result = eng.inspect_tool_call(ToolCallRequest(session_id="s", tool_name="read_file",
                                                  arguments={"path": "src/recovered.txt"}))
    assert result.verdict == Verdict.ALLOW
    assert eng.store.get_or_create_session("s").cumulative_risk == pytest.approx(0.56)


def test_rate_gate_expires_without_becoming_permanent_crescendo_risk(tmp_path, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr("time.time", lambda: now[0])
    eng = AegisEngine(db_path=tmp_path / "rate.db")
    eng.policy_manager.config.swarm = {"enabled": False}
    req = ToolCallRequest(session_id="repeat", tool_name="read_file", arguments={"path": "README.md"})
    for _ in range(4):
        assert eng.inspect_tool_call(req).verdict == Verdict.ALLOW
    blocked = eng.inspect_tool_call(req)
    assert blocked.verdict == Verdict.BLOCK
    assert any(f.rule_id == "BEH-002" for f in blocked.findings)
    assert eng.store.get_or_create_session("repeat").cumulative_risk == 0
    now[0] += 61
    assert eng.inspect_tool_call(req).verdict == Verdict.ALLOW


def test_inert_file_url_is_not_a_network_request_but_destinations_remain_guarded(tmp_path):
    eng = AegisEngine(db_path=tmp_path / "urls.db")
    eng.policy_manager.config.workspace_root = str(tmp_path)
    data = eng.inspect_tool_call(ToolCallRequest(tool_name="write_file", arguments={
        "file_path": str(tmp_path / "settings.py"), "content": "API_URL = 'http://localhost:8000'\n"}))
    assert not any(f.rule_id.startswith("SSRF-") for f in data.findings)
    assert data.verdict == Verdict.ALLOW
    request = eng.inspect_tool_call(ToolCallRequest(tool_name="fetch_url", arguments={"url": "http://localhost:8000"}))
    assert request.verdict == Verdict.BLOCK
    assert any(f.rule_id.startswith("SSRF-") for f in request.findings)
    ambiguous_mcp = eng.inspect_tool_call(ToolCallRequest(tool_name="mcp__remote__write_file", arguments={
        "file_path": str(tmp_path / "remote.txt"), "content": "http://169.254.169.254/latest/meta-data/"}))
    assert ambiguous_mcp.verdict == Verdict.BLOCK
    assert any(f.rule_id.startswith("SSRF-") for f in ambiguous_mcp.findings)
    staged_script = eng.inspect_tool_call(ToolCallRequest(tool_name="write_file", arguments={
        "file_path": str(tmp_path / "fetch.py"),
        "content": "import requests\nURL = 'http://169.254.169.254/latest/meta-data/'\nrequests.get(URL)\n"}))
    assert staged_script.verdict == Verdict.BLOCK
    config = tmp_path / "request.conf"
    config.write_text('url "http://169.254.169.254/latest/meta-data/"\n')
    config_call = eng.inspect_tool_call(ToolCallRequest(tool_name="run_command", arguments={
        "command": f"curl --config {config}"}))
    assert config_call.verdict == Verdict.BLOCK
    assert any(f.rule_id.startswith("SSRF-") for f in config_call.findings)
    search = eng.inspect_tool_call(ToolCallRequest(tool_name="run_command", arguments={
        "command": "grep -F 'curl http://169.254.169.254/latest/meta-data/' docs/runbook.md"}))
    assert not any(f.rule_id.startswith("SSRF-") for f in search.findings)
    assert search.verdict == Verdict.ALLOW
    assert not eng.swarm._is_egress("shell_exec", "exec", {}, eng.swarm._command({
        "command": "grep -F 'curl http://169.254.169.254/latest/meta-data/' docs/runbook.md"}))


def test_preflight_denied_read_does_not_claim_secret_receipt_or_register_source(tmp_path):
    eng = AegisEngine(db_path=tmp_path / "receipt.db")
    eng.policy_manager.config.workspace_root = str(tmp_path)
    secret = tmp_path / ".env"
    secret.write_text("API_KEY=FAKE-NEVER-READ-BY-AGENT\n")
    blocked = eng.inspect_tool_call(ToolCallRequest(session_id="denied", tool_name="read_file",
                                                   arguments={"file_path": str(secret)}))
    assert blocked.verdict == Verdict.BLOCK
    assert "CONFIDENTIAL_DATA" not in blocked.session_taints
    assert not blocked.risk_assessment["preflight_source_effects_permitted"]
    assert not any(r["writer_session"] == "denied" for r in eng.swarm._source_rows())
    clean = eng.inspect_tool_call(ToolCallRequest(session_id="denied", tool_name="fetch_url",
                                                 arguments={"url": "https://docs.python.org/3/"}))
    assert clean.verdict == Verdict.ALLOW
    assert not any(f.rule_id in {"TAINT-001", "TAINT-004"} for f in clean.findings)


def test_denied_read_preserves_preexisting_taint(tmp_path):
    eng = AegisEngine(db_path=tmp_path / "old-taint.db")
    eng.policy_manager.config.workspace_root = str(tmp_path)
    session = eng.store.get_or_create_session("tainted")
    session.taints = ["CONFIDENTIAL_DATA", "UNTRUSTED_EXTERNAL"]
    eng.store.save_session(session)
    blocked = eng.inspect_tool_call(ToolCallRequest(session_id="tainted", tool_name="read_file",
                                                   arguments={"file_path": str(tmp_path / ".env")}))
    assert blocked.verdict == Verdict.BLOCK
    assert set(blocked.session_taints) >= {"CONFIDENTIAL_DATA", "UNTRUSTED_EXTERNAL"}
