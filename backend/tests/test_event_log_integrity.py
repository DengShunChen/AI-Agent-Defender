"""Tamper-evident security-event log (HMAC hash chain), retention and the EventLogGuard."""

from contextlib import closing
import gzip
import json
import os
import sqlite3
import stat
from pathlib import Path

import pytest

from aegis.audit_log import EventLogGuard
from aegis.compliance.posture import run_posture
from aegis.engine import AegisEngine
from aegis.models import ApprovalItem, SecurityEventRecord, Verdict
from aegis.storage import ledger
from aegis.storage.database import AegisStore


def _ev(i: int) -> SecurityEventRecord:
    return SecurityEventRecord(event_id=f"e{i}", session_id="s", agent_id="a", event_type="tool_inspection",
                               verdict=Verdict.BLOCK, risk_score=0.1 * i, summary=f"event {i}",
                               payload={"i": i, "zh": "測試"}, findings=[], latency_ms=1.25)


@pytest.fixture()
def store(tmp_path):
    s = AegisStore(tmp_path / "ev.db")
    for i in range(5):
        s.save_event(_ev(i))
    yield s
    s.close()


def _raw(store: AegisStore) -> sqlite3.Connection:
    return sqlite3.connect(store._db_path)


def _kinds(store: AegisStore):
    return {p["type"] for p in store.verify_event_log()["problems"]}


def test_clean_log_verifies_and_key_is_private(store, tmp_path):
    result = store.verify_event_log()
    assert result["ok"] and result["entries"] == 5 and result["events_stored"] == 5 and result["key_persistent"]
    key = Path(str(tmp_path / "ev.db") + ".ledger.key")
    assert key.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(key.stat().st_mode) == 0o600


def test_replacing_an_event_through_the_store_stays_valid(store):
    store.save_event(_ev(2))  # INSERT OR REPLACE path
    assert store.verify_event_log()["ok"]


@pytest.mark.parametrize("sql,expected", [
    ("UPDATE security_events SET verdict='ALLOW' WHERE event_id='e1'", "modified"),
    ("DELETE FROM security_events WHERE event_id='e3'", "deleted"),
    ("INSERT INTO security_events SELECT 'forged', session_id, agent_id, event_type, verdict, risk_score, "
     "primary_category, summary, payload_json, findings_json, latency_ms, timestamp FROM security_events "
     "WHERE event_id='e0'", "unledgered"),
    ("UPDATE event_ledger SET created_at='2000-01-01T00:00:00Z' WHERE seq=2", "chain_broken"),
    ("DELETE FROM event_ledger WHERE seq=3", "chain_broken"),
])
def test_out_of_band_tampering_is_detected(store, sql, expected):
    with closing(_raw(store)) as raw:
        raw.execute(sql)
        raw.commit()
    assert expected in _kinds(store)


def test_rewriting_the_chain_without_the_key_is_detected(store):
    """An attacker who edits an event AND recomputes a plain SHA-256 chain still fails the HMAC."""
    import hashlib
    with closing(_raw(store)) as raw:
        raw.execute("UPDATE security_events SET verdict='ALLOW' WHERE event_id='e1'")
        rows = raw.execute("SELECT seq, content_hash FROM event_ledger ORDER BY seq").fetchall()
        prev = "0" * 64
        for seq, chash in rows:
            mac = hashlib.sha256((prev + chash).encode()).hexdigest()
            raw.execute("UPDATE event_ledger SET prev_mac=?, mac=? WHERE seq=?", (prev, mac, seq))
            prev = mac
        raw.commit()
    assert "chain_broken" in _kinds(store)


def test_clear_is_archived_and_ledgered_not_tampering(store, tmp_path):
    result = store.clear_events()
    assert result["removed"] == 5 and result["archive_sha256"]
    with gzip.open(result["archive"], "rt", encoding="utf-8") as fh:
        archived = [json.loads(line) for line in fh]
    assert {r["event_id"] for r in archived} == {f"e{i}" for i in range(5)}
    assert archived[0]["payload_json"]
    verdict = store.verify_event_log()
    assert verdict["ok"] and verdict["purges"] == 1 and verdict["events_stored"] == 0
    assert verdict["legacy_purges"] == 0 and result["event_seqs"] == [1, 2, 3, 4, 5]
    with closing(_raw(store)) as raw:
        receipt = json.loads(raw.execute("SELECT detail_json FROM event_ledger WHERE kind='purge'").fetchone()[0])
    assert receipt["event_seqs"] == result["event_seqs"]


def test_archive_byte_integrity_is_checked_in_operator_selected_directory(store, tmp_path):
    from click.testing import CliRunner
    from aegis.cli import main

    cleared = store.clear_events()
    source = Path(cleared["archive"])
    restored_dir = tmp_path / "restored"
    restored_dir.mkdir()
    restored = restored_dir / source.name
    restored.write_bytes(source.read_bytes())
    args = ["verify-event-archives", "--db", store._db_path, "--archive-dir", str(restored_dir)]
    runner = CliRunner()
    good = runner.invoke(main, args)
    assert good.exit_code == 0
    assert json.loads(good.output)["archive_verification"]["files_checked"] == 1
    restored.write_bytes(b"Unexpected archive content")
    bad = runner.invoke(main, args)
    assert bad.exit_code == 2
    assert json.loads(bad.output)["problem_counts"] == {"archive_digest_mismatch": 1}
    restored.unlink()
    missing = runner.invoke(main, args)
    assert missing.exit_code == 2
    assert json.loads(missing.output)["problem_counts"] == {"archive_missing_or_not_regular": 1}


def test_retention_purges_only_old_events(store, tmp_path):
    # Retention works from real ledger ages: 10000 days removes nothing, 0 days removes everything.
    assert store.purge_events_older_than(10000)["removed"] == 0
    result = store.purge_events_older_than(0, archive_dir=tmp_path / "arch")
    assert result["removed"] == 5 and Path(result["archive"]).parent == tmp_path / "arch"
    store.save_event(_ev(9))
    assert store.verify_event_log()["ok"]


def test_purge_preserves_evidence_when_integrity_check_fails(store, tmp_path, monkeypatch):
    before = store.event_log_head()
    store.get_or_create_session("retained-session")
    approval = ApprovalItem(event_id="e0", session_id="retained-session", agent_id="a",
                            tool_name="read_file", arguments={}, risk_score=0.5, reason="Fixture")
    store.save_approval(approval)
    verify = ledger.verify

    def report_gap(conn, key, max_problems=50):
        result = verify(conn, key, max_problems)
        return {**result, "ok": False, "problem_counts": {"unledgered": 1}}

    monkeypatch.setattr(ledger, "verify", report_gap)
    archive = tmp_path / "blocked-archive"
    for result in (store.purge_events_older_than(0, archive_dir=archive),
                   store.clear_events(archive_dir=archive)):
        assert result["blocked"] is True and result["removed"] == 0
        assert result["problem_counts"] == {"unledgered": 1}
    assert store.event_log_head() == before
    assert len(store.list_events()) == 5
    assert any(session.session_id == "retained-session" for session in store.list_sessions())
    assert store.get_approval(approval.approval_id) is not None
    assert not archive.exists()


def test_legacy_events_are_sealed_on_upgrade(tmp_path):
    db = tmp_path / "legacy.db"
    raw = sqlite3.connect(db)
    raw.execute("CREATE TABLE security_events (event_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, "
                "agent_id TEXT NOT NULL, event_type TEXT NOT NULL, verdict TEXT NOT NULL, risk_score REAL NOT NULL, "
                "primary_category TEXT, summary TEXT NOT NULL, payload_json TEXT NOT NULL, findings_json TEXT NOT NULL, "
                "latency_ms REAL NOT NULL, timestamp TEXT NOT NULL)")
    raw.execute("INSERT INTO security_events VALUES ('old','s','a','t','BLOCK',0.5,NULL,'x','{}','[]',1.0,'2026-01-01T00:00:00Z')")
    raw.commit()
    raw.close()
    store = AegisStore(db)
    result = store.verify_event_log()
    assert result["ok"] and result["entries"] == 1


def test_guard_raises_one_alert_per_tamper_signature(tmp_path):
    engine = AegisEngine(db_path=tmp_path / "g.db")
    engine.store.save_event(_ev(1))
    alerts = []
    guard = EventLogGuard(engine, on_alert=alerts.append)
    assert guard.check()["ok"] and not alerts
    with closing(_raw(engine.store)) as raw:
        raw.execute("UPDATE security_events SET summary='nothing to see' WHERE event_id='e1'")
        raw.commit()
    guard.check()
    guard.check()  # same problem -> no duplicate alert
    assert len(alerts) == 1 and alerts[0]["kinds"] == ["modified"]
    tamper = engine.store.list_events(event_type="event_log_tamper")
    assert len(tamper) == 1 and tamper[0].verdict == Verdict.BLOCK


def test_posture_reflects_integrity_and_retention(tmp_path):
    engine = AegisEngine(db_path=tmp_path / "p.db")
    engine.store.save_event(_ev(1))
    by_id = {p.check_id: p for p in run_posture(engine)}
    assert by_id["LOG-INTEGRITY"].status == "PASS" and by_id["LOG-RETENTION"].status == "PASS"
    engine.policy_manager.config.event_log.retention_days = 30
    with closing(_raw(engine.store)) as raw:
        raw.execute("DELETE FROM security_events WHERE event_id='e1'")
        raw.commit()
    by_id = {p.check_id: p for p in run_posture(engine)}
    assert by_id["LOG-RETENTION"].status == "FAIL" and by_id["LOG-INTEGRITY"].status == "FAIL"


def test_integrity_api_requires_token_and_reports(tmp_path):
    from fastapi.testclient import TestClient
    from aegis.api import create_app

    token = "test-admin-token-ledger"
    app = create_app(db_path=tmp_path / "api.db", admin_token=token, start_services=False)
    client = TestClient(app)
    headers = {"X-Aegis-Token": token}
    assert client.get("/api/events/integrity").status_code == 401
    ok = client.get("/api/events/integrity", headers=headers).json()
    assert ok["ok"] and ok["entries"] >= 1  # startup ISO audit event is ledgered
    cleared = client.delete("/api/events", headers=headers).json()
    assert cleared["status"] == "cleared" and cleared["removed"] >= 1 and cleared["archive"]
    assert client.get("/api/events/integrity", headers=headers).json()["ok"]
    assert client.post("/api/events/retention/run", headers=headers).json()["removed"] == 0


def test_wiping_the_ledger_does_not_reseal_edited_events(store):
    with closing(_raw(store)) as raw:
        raw.execute("UPDATE security_events SET verdict='ALLOW' WHERE event_id='e1'")
        raw.execute("DELETE FROM event_ledger")
        raw.commit()
    reopened = AegisStore(store._db_path)  # every hook process constructs a store
    try:
        result = reopened.verify_event_log()
        assert not result["ok"] and {p["type"] for p in result["problems"]} == {"unledgered"}
        with closing(_raw(reopened)) as raw:
            sampled = ledger.verify(raw, reopened._ledger_key, max_problems=1)
            no_samples = ledger.verify(raw, reopened._ledger_key, max_problems=0)
        assert not sampled["ok"] and len(sampled["problems"]) == 1
        assert not no_samples["ok"] and no_samples["problems"] == []
        assert no_samples["problem_counts"] == sampled["problem_counts"] == {"unledgered": 5}
        assert no_samples["problem_count"] == sampled["problem_count"] == 5
        assert no_samples["unledgered_event_timestamps"] == sampled["unledgered_event_timestamps"]
        span = no_samples["unledgered_event_timestamps"]
        assert span["earliest"] <= span["latest"] and span["invalid_or_missing"] == 0
        assert no_samples["ledger_first_entry_at"] is None
    finally:
        reopened.close()


def test_concurrent_writer_never_causes_false_tamper(store):
    import threading

    writer = AegisStore(store._db_path)
    stop = threading.Event()

    def churn():
        i = 100
        while not stop.is_set():
            writer.save_event(_ev(i))
            writer.save_event(_ev(i))  # INSERT OR REPLACE
            i += 1

    t = threading.Thread(target=churn)
    t.start()
    try:
        for _ in range(40):
            result = store.verify_event_log()
            assert result["ok"], result["problems"]
    finally:
        stop.set()
        t.join()
