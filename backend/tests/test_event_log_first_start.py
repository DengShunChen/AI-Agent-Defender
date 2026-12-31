"""First start of the event ledger: key creation and sealing under concurrent processes."""

import sqlite3
from pathlib import Path

import pytest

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


def test_key_creation_without_hard_link_support(tmp_path, monkeypatch):
    import os

    def no_link(*_a, **_k):
        raise PermissionError("hard links unsupported")

    monkeypatch.setattr(os, "link", no_link)
    first = AegisStore(tmp_path / "nolink.db")
    assert first._ledger_key_persistent and AegisStore(tmp_path / "nolink.db")._ledger_key == first._ledger_key
