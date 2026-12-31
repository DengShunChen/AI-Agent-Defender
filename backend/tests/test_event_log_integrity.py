"""Tamper-evident security-event log (HMAC hash chain), retention and the EventLogGuard."""

import gzip
import json
import sqlite3
import stat
from pathlib import Path

import pytest

from aegis.audit_log import EventLogGuard
from aegis.compliance.posture import run_posture
from aegis.engine import AegisEngine
from aegis.models import SecurityEventRecord, Verdict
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
    return s


def _raw(store: AegisStore) -> sqlite3.Connection:
    return sqlite3.connect(store._db_path)


def _kinds(store: AegisStore):
    return {p["type"] for p in store.verify_event_log()["problems"]}


def test_clean_log_verifies_and_key_is_private(store, tmp_path):
    result = store.verify_event_log()
    assert result["ok"] and result["entries"] == 5 and result["events_stored"] == 5 and result["key_persistent"]
    key = Path(str(tmp_path / "ev.db") + ".ledger.key")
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
    raw = _raw(store)
    raw.execute(sql)
    raw.commit()
    assert expected in _kinds(store)


def test_rewriting_the_chain_without_the_key_is_detected(store):
    """An attacker who edits an event AND recomputes a plain SHA-256 chain still fails the HMAC."""
    import hashlib
    raw = _raw(store)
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


def test_retention_purges_only_old_events(store, tmp_path):
    # Retention works from real ledger ages: 10000 days removes nothing, 0 days removes everything.
    assert store.purge_events_older_than(10000)["removed"] == 0
    result = store.purge_events_older_than(0, archive_dir=tmp_path / "arch")
    assert result["removed"] == 5 and Path(result["archive"]).parent == tmp_path / "arch"
    store.save_event(_ev(9))
    assert store.verify_event_log()["ok"]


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
    raw = _raw(engine.store)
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
    raw = _raw(engine.store)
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
    raw = _raw(store)
    raw.execute("UPDATE security_events SET verdict='ALLOW' WHERE event_id='e1'")
    raw.execute("DELETE FROM event_ledger")
    raw.commit()
    reopened = AegisStore(store._db_path)  # every hook process constructs a store
    result = reopened.verify_event_log()
    assert not result["ok"] and {p["type"] for p in result["problems"]} == {"unledgered"}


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


_WORKER = """
import sys
from aegis.models import SecurityEventRecord, Verdict
from aegis.storage.database import AegisStore
s = AegisStore(sys.argv[1])
for i in range(20):
    s.save_event(SecurityEventRecord(event_id=f"p{sys.argv[2]}-{i}", session_id="s", agent_id="a",
                                     event_type="t", verdict=Verdict.ALLOW, risk_score=0.0, summary="x",
                                     payload={}, findings=[], latency_ms=0.1))
"""


def test_first_start_by_many_processes_with_legacy_events(store):
    """Upgrade race: hook processes start together on a pre-ledger DB. One key, one valid chain."""
    import os
    import subprocess
    import sys

    raw = _raw(store)
    raw.execute("DROP TABLE event_ledger")  # back to a pre-ledger database with 5 events
    raw.commit()
    Path(store._db_path + ".ledger.key").unlink()
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
    procs = [subprocess.Popen([sys.executable, "-c", _WORKER, store._db_path, str(n)], env=env)
             for n in range(6)]
    assert [p.wait(timeout=60) for p in procs] == [0] * 6
    result = AegisStore(store._db_path).verify_event_log()
    assert result["ok"], result["problems"]
    assert result["events_stored"] == 5 + 6 * 20
    assert not list(Path(store._db_path).parent.glob("*.tmp"))


def test_corrupt_key_file_never_yields_a_weak_key(store):
    Path(store._db_path + ".ledger.key").write_text("")
    reopened = AegisStore(store._db_path)
    assert len(reopened._ledger_key) == 32 and not reopened.verify_event_log()["key_persistent"]
