"""Event-log guardian: periodic integrity verification and retention for the security-event log.

* ``check()`` verifies the HMAC hash chain (aegis.storage.ledger) against the stored events and
  raises one ``event_log_tamper`` BLOCK event per new tamper signature (edits, deletions, forged
  inserts, ledger rewrites), so an attacker covering their tracks becomes a SOC alert itself.
* ``enforce_retention()`` archives events older than ``event_log.retention_days`` (gzip JSONL,
  SHA-256 recorded in the ledger) and removes them as an authorised, ledgered purge.
"""

from __future__ import annotations

import threading
from typing import Any, Callable, Dict, Optional, Tuple

from aegis.models import SecurityEventRecord, Verdict, new_id


class EventLogGuard:
    def __init__(self, engine: Any, on_alert: Optional[Callable[[Dict[str, Any]], None]] = None) -> None:
        self.engine = engine
        self.on_alert = on_alert
        self.last_verification: Optional[Dict[str, Any]] = None
        self.last_retention: Optional[Dict[str, Any]] = None
        self._alerted: Optional[Tuple] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def config(self):
        return self.engine.policy_manager.config.event_log

    def check(self) -> Dict[str, Any]:
        result = self.engine.store.verify_event_log()
        self.last_verification = result
        if result["ok"]:
            self._alerted = None
            return result
        counts = result["problem_counts"]
        signature = (tuple(sorted(counts.items())),
                     tuple((p.get("type"), p.get("event_id"), p.get("seq")) for p in result["problems"]))
        if signature != self._alerted:
            self._alerted = signature
            kinds = sorted(counts)
            alert = {"problems": result["problems"], "kinds": kinds, "head": result["head"],
                     "problem_count": result["problem_count"], "problem_counts": counts}
            self.engine._emit_event(SecurityEventRecord(
                event_id=new_id("evt"), session_id="system:event-log", agent_id="event-log-guard",
                event_type="event_log_tamper", verdict=Verdict.BLOCK, risk_score=1.0,
                primary_category="defense_tampering",
                summary=f"[EventLogGuard] security-event log integrity violated: {', '.join(kinds)} "
                        f"({result['problem_count']} problem(s))",
                payload=alert, findings=[]))
            if self.on_alert:
                self.on_alert(alert)
        return result

    def enforce_retention(self) -> Dict[str, Any]:
        cfg = self.config
        if cfg.retention_days <= 0:
            self.last_retention = {"removed": 0, "disabled": True}
            return self.last_retention
        self.last_retention = self.engine.store.purge_events_older_than(cfg.retention_days, cfg.archive_dir)
        return self.last_retention

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="event-log-guard", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        import time

        next_retention = 0.0
        while True:
            try:
                now = time.monotonic()
                if now >= next_retention:
                    self.enforce_retention()
                    next_retention = now + self.config.retention_interval_seconds
                self.check()
            except Exception:  # noqa: BLE001 - the guardian must keep running
                pass
            if self._stop.wait(self.config.verify_interval_seconds):
                return
