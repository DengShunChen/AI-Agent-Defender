"""SQLite persistent telemetry store & real-time async event bus for AegisAgent."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time
import hmac
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from aegis.models import (
    ApprovalItem,
    DetectionFinding,
    SecurityEventRecord,
    SessionState,
    Verdict,
    utc_now_iso,
)
from aegis.storage import ledger as _ledger


class EventBus:
    """In-memory async pub/sub hub for live SOC WebSocket event streaming."""

    def __init__(self) -> None:
        self._subscribers: Set[asyncio.Queue[Dict[str, Any]]] = set()

    def subscribe(self) -> asyncio.Queue[Dict[str, Any]]:
        q: asyncio.Queue[Dict[str, Any]] = asyncio.Queue(maxsize=256)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[Dict[str, Any]]) -> None:
        self._subscribers.discard(q)

    def publish(self, message: Dict[str, Any]) -> None:
        for q in list(self._subscribers):
            try:
                q.put_nowait(message)
            except asyncio.QueueFull:
                try:
                    q.get_nowait()
                    q.put_nowait(message)
                except Exception:
                    pass


class AegisStore:
    """Thread-safe SQLite storage for events, sessions, HITL approvals, and MCP baselines."""

    def __init__(self, db_path: str | Path = "aegis_data.db") -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        # Many short-lived hook-guard processes plus the server's EDR / patrol threads
        # share this file: WAL + busy timeout prevent spurious "database is locked".
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False, timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        if self._db_path != ":memory:":
            try:
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute("PRAGMA busy_timeout=10000")
            except sqlite3.DatabaseError:
                pass
        try:
            self._ledger_key, self._ledger_key_created = _ledger.load_or_create_key(self._db_path)
            self._ledger_key_persistent = self._db_path != ":memory:"
        except (OSError, ValueError):
            # Unreadable/corrupt key file: keep logging (never drop events) with an ephemeral key;
            # verification reports the chain as unverifiable and the posture check stays WARN.
            import secrets as _secrets
            self._ledger_key = _secrets.token_bytes(32)
            self._ledger_key_persistent = False
            self._ledger_key_created = False
        self._init_schema()

    @contextmanager
    def inspection_lock(self):
        """Serialize complete inspections across hook processes, not just their writes.

        The independent coordinator survives commits made inside the main store. Take
        it before the connection's RLock so an authority reader cannot deadlock behind
        another inspector waiting for the coordinator. SQLite releases it on crashes.
        Timeout/corruption errors propagate to the caller and must never imply ALLOW.
        """
        if self._db_path == ":memory:":
            with self._lock:
                yield
            return
        path = str(Path(self._db_path).resolve()) + ".inspection-lock.sqlite3"
        coordinator = sqlite3.connect(path, timeout=10.0)
        try:
            coordinator.execute("BEGIN IMMEDIATE")
            with self._lock:
                yield
        finally:
            try:
                coordinator.rollback()
            finally:
                coordinator.close()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS security_events (
                    event_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    primary_category TEXT,
                    summary TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    findings_json TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    timestamp TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_ts ON security_events(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_events_verdict ON security_events(verdict);
                CREATE INDEX IF NOT EXISTS idx_events_session ON security_events(session_id);

                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    state_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    item_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    resolved_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);

                CREATE TABLE IF NOT EXISTS mcp_baselines (
                    server_name TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    schema_hash TEXT NOT NULL,
                    schema_json TEXT NOT NULL,
                    registered_at TEXT NOT NULL,
                    PRIMARY KEY (server_name, tool_name)
                );

                -- Phase 3 response actions (audit + post-restart recovery; the running
                -- server's in-memory ledger is authoritative)
                CREATE TABLE IF NOT EXISTS response_actions (
                    action_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    action_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                -- Blue-team decisions shared with every AegisAgent process
                -- (kind: domain | ip | port | honey_rule | decoy_path)
                CREATE TABLE IF NOT EXISTS blue_indicators (
                    kind TEXT NOT NULL,
                    value TEXT NOT NULL,
                    label TEXT NOT NULL DEFAULT '',
                    reason TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (kind, value)
                );
                """
            )
            cur.executescript(_ledger.LEDGER_SCHEMA)
            self._conn.commit()
            self._seal_unledgered()

    def _seal_unledgered(self) -> None:
        """Bring events written before the ledger existed under the chain (once, on upgrade).

        Only when THIS initialisation created the key: an existing key with an empty ledger means
        the ledger was wiped, and re-sealing would launder edited events. Those stay unledgered
        and verification reports them."""
        if not self._ledger_key_created:
            return
        with self._lock, self._write_txn():
            cols = ", ".join(_ledger.EVENT_COLUMNS)
            rows = self._conn.execute(f"SELECT {cols} FROM security_events WHERE event_id NOT IN "
                "(SELECT event_id FROM event_ledger WHERE kind = 'event') ORDER BY timestamp").fetchall()
            for row in rows:
                _ledger.append(self._conn, self._ledger_key, "event", row[0], _ledger.content_hash(tuple(row)),
                               utc_now_iso(), {"sealed_at_upgrade": True})

    @contextmanager
    def _write_txn(self):
        """One IMMEDIATE transaction: serialises ledger appends across hook processes."""
        if self._conn.in_transaction:
            self._conn.commit()
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._conn.rollback()
            raise
        else:
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # --- Security Events ---
    def save_event(self, event: SecurityEventRecord) -> None:
        values = (
            event.event_id,
            event.session_id,
            event.agent_id,
            event.event_type,
            event.verdict.value,
            event.risk_score,
            event.primary_category,
            event.summary,
            json.dumps(event.payload, ensure_ascii=False),
            json.dumps([f.model_dump(mode="json") for f in event.findings], ensure_ascii=False),
            event.latency_ms,
            event.timestamp,
        )
        with self._lock, self._write_txn():
            self._conn.execute(
                """
                INSERT OR REPLACE INTO security_events
                (event_id, session_id, agent_id, event_type, verdict, risk_score,
                 primary_category, summary, payload_json, findings_json, latency_ms, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                values,
            )
            # Hash exactly what SQLite stored (REAL/TEXT round-trip), so verification can recompute it.
            cols = ", ".join(_ledger.EVENT_COLUMNS)
            stored = self._conn.execute(f"SELECT {cols} FROM security_events WHERE event_id = ?",
                                        (event.event_id,)).fetchone()
            _ledger.append(self._conn, self._ledger_key, "event", event.event_id,
                           _ledger.content_hash(tuple(stored)), utc_now_iso())

    def list_events(
        self,
        limit: int = 100,
        verdict: Optional[str] = None,
        event_type: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> List[SecurityEventRecord]:
        clauses: List[str] = []
        params: List[Any] = []
        if verdict:
            clauses.append("verdict = ?")
            params.append(verdict)
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM security_events {where_sql} ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()

        results: List[SecurityEventRecord] = []
        for r in rows:
            results.append(
                SecurityEventRecord(
                    event_id=r["event_id"],
                    session_id=r["session_id"],
                    agent_id=r["agent_id"],
                    event_type=r["event_type"],
                    verdict=Verdict(r["verdict"]),
                    risk_score=r["risk_score"],
                    primary_category=r["primary_category"],
                    summary=r["summary"],
                    payload=json.loads(r["payload_json"]),
                    findings=[DetectionFinding.model_validate(x) for x in json.loads(r["findings_json"])],
                    latency_ms=r["latency_ms"],
                    timestamp=r["timestamp"],
                )
            )
        return results

    def clear_events(self, archive_dir: Optional[str | Path] = None, reason: str = "operator_clear") -> Dict[str, Any]:
        """Remove all events (plus sessions/approvals). Events are archived first and the removal
        is recorded in the ledger, so a clear is auditable instead of silently erasing evidence."""
        with self._lock, self._write_txn():
            upto = _ledger.ledger_head(self._conn)["seq"]
            result = self._purge_locked(upto, archive_dir, reason)
            self._conn.execute("DELETE FROM sessions")
            self._conn.execute("DELETE FROM approvals")
        return result

    def purge_events_older_than(self, days: int, archive_dir: Optional[str | Path] = None) -> Dict[str, Any]:
        """Retention: archive then remove events whose latest ledger entry is older than ``days``."""
        from datetime import datetime, timedelta, timezone

        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat().replace("+00:00", "Z")
        with self._lock, self._write_txn():
            row = self._conn.execute(
                "SELECT MAX(seq) FROM event_ledger WHERE kind = 'event' AND created_at < ?", (cutoff,)).fetchone()
            upto = int(row[0] or 0)
            if not upto:
                return {"removed": 0, "upto_seq": 0, "archive": None, "cutoff": cutoff}
            result = self._purge_locked(upto, archive_dir, f"retention_{days}d")
        result["cutoff"] = cutoff
        return result

    def _purge_locked(self, upto: int, archive_dir: Optional[str | Path], reason: str) -> Dict[str, Any]:
        cols = ", ".join(_ledger.EVENT_COLUMNS)
        doomed = self._conn.execute(
            f"SELECT {cols} FROM security_events WHERE event_id IN ("
            "  SELECT event_id FROM event_ledger WHERE kind = 'event'"
            "  GROUP BY event_id HAVING MAX(seq) <= ?)", (upto,)).fetchall()
        archive_path, archive_sha = None, None
        if doomed and archive_dir is None and self._db_path != ":memory:":
            archive_dir = self._db_path + ".archive"
        if doomed and archive_dir is not None:
            archive_path, archive_sha = self._write_archive(Path(archive_dir), doomed, reason)
        ids = [r[0] for r in doomed]
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            self._conn.execute(f"DELETE FROM security_events WHERE event_id IN ({','.join('?' * len(chunk))})",
                               chunk)
        detail = {"upto_seq": upto, "removed": len(ids), "reason": reason,
                  "archive": archive_path, "archive_sha256": archive_sha}
        _ledger.append(self._conn, self._ledger_key, "purge", None,
                       _ledger.content_hash([upto, len(ids), archive_sha]), utc_now_iso(), detail)
        return detail

    @staticmethod
    def _write_archive(directory: Path, rows: List[Any], reason: str) -> tuple:
        import gzip
        import hashlib
        import os

        directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
        stamp = utc_now_iso().replace(":", "").replace("-", "")
        path = directory / f"events-{stamp}-{reason}.jsonl.gz"
        n = 1
        while path.exists():
            path = directory / f"events-{stamp}-{reason}-{n}.jsonl.gz"
            n += 1
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb") as gz:
            for r in rows:
                gz.write((json.dumps(dict(zip(_ledger.EVENT_COLUMNS, tuple(r))), ensure_ascii=False) + "\n")
                         .encode("utf-8"))
        return str(path), hashlib.sha256(path.read_bytes()).hexdigest()

    # --- Event-log integrity ---
    def verify_event_log(self) -> Dict[str, Any]:
        if self._db_path == ":memory:":
            with self._lock:
                result = _ledger.verify(self._conn, self._ledger_key)
        else:
            # Dedicated read connection, one read transaction: the ledger scan and the events scan
            # see the same WAL snapshot (a hook process committing in between cannot produce a
            # false "unledgered"/"modified"), and inspections in this process are not stalled.
            conn = sqlite3.connect(self._db_path, timeout=10.0)
            try:
                conn.execute("PRAGMA busy_timeout=10000")
                conn.execute("BEGIN")
                result = _ledger.verify(conn, self._ledger_key)
            finally:
                conn.rollback()
                conn.close()
        result["key_persistent"] = self._ledger_key_persistent
        return result

    def event_log_head(self) -> Dict[str, Any]:
        with self._lock:
            return _ledger.ledger_head(self._conn)

    def get_metrics(self) -> Dict[str, Any]:
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
            by_verdict = {
                r["verdict"]: r["cnt"]
                for r in self._conn.execute(
                    "SELECT verdict, COUNT(*) AS cnt FROM security_events GROUP BY verdict"
                ).fetchall()
            }
            by_category = [
                {"category": r["primary_category"] or "benign", "count": r["cnt"]}
                for r in self._conn.execute(
                    """
                    SELECT primary_category, COUNT(*) AS cnt
                    FROM security_events
                    WHERE primary_category IS NOT NULL
                    GROUP BY primary_category
                    ORDER BY cnt DESC
                    LIMIT 12
                    """
                ).fetchall()
            ]
            by_type = {
                r["event_type"]: r["cnt"]
                for r in self._conn.execute(
                    "SELECT event_type, COUNT(*) AS cnt FROM security_events GROUP BY event_type"
                ).fetchall()
            }
            avg_lat = (
                self._conn.execute("SELECT COALESCE(AVG(latency_ms), 0.0) FROM security_events").fetchone()[0]
            )
            pending_approvals = self._conn.execute(
                "SELECT COUNT(*) FROM approvals WHERE status = 'PENDING'"
            ).fetchone()[0]
            active_sessions = self._conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
            mcp_baselines = self._conn.execute("SELECT COUNT(*) FROM mcp_baselines").fetchone()[0]

            recent_timeline = [
                {
                    "event_id": r["event_id"],
                    "timestamp": r["timestamp"],
                    "risk_score": r["risk_score"],
                    "verdict": r["verdict"],
                    "event_type": r["event_type"],
                }
                for r in reversed(
                    self._conn.execute(
                        "SELECT event_id, timestamp, risk_score, verdict, event_type FROM security_events ORDER BY timestamp DESC LIMIT 30"
                    ).fetchall()
                )
            ]

        blocked = by_verdict.get("BLOCK", 0)
        warned = by_verdict.get("WARN", 0) + by_verdict.get("SANITIZE", 0)
        allowed = by_verdict.get("ALLOW", 0)
        pending = by_verdict.get("PENDING_APPROVAL", 0)

        return {
            "total_inspections": total,
            "blocked_count": blocked,
            "warned_or_sanitized_count": warned,
            "allowed_count": allowed,
            "pending_approval_events": pending,
            "pending_approvals_queue": pending_approvals,
            "block_rate_pct": round((blocked / total) * 100, 1) if total > 0 else 0.0,
            "avg_latency_ms": round(float(avg_lat), 2),
            "active_sessions": active_sessions,
            "mcp_registered_tools": mcp_baselines,
            "by_verdict": by_verdict,
            "by_type": by_type,
            "by_category": by_category,
            "recent_timeline": recent_timeline,
        }

    # --- Sessions ---
    def get_or_create_session(self, session_id: str, agent_id: str = "default-agent") -> SessionState:
        with self._lock:
            row = self._conn.execute(
                "SELECT state_json FROM sessions WHERE session_id = ?", (session_id,)
            ).fetchone()
            if row:
                return SessionState.model_validate_json(row["state_json"])
            state = SessionState(session_id=session_id, agent_id=agent_id)
            self.save_session(state)
            return state

    @staticmethod
    def _merge_session(stored: SessionState, session: SessionState) -> None:
        """Merge a concurrently-saved snapshot into ``session`` (in place).

        Each hook-guard is a separate process holding its own snapshot; a plain overwrite let
        an older clean snapshot erase taint another call had just added (lost update, found
        in the Codex round-2 review). Security state is monotonic: labels, provenance,
        canaries and visited hosts are unioned, counters take the maximum. Independent
        risk events are unioned by ID and decayed to the snapshots' latest observation time.
        """
        def union(a: List[Any], b: List[Any]) -> List[Any]:
            out = list(a)
            for x in b:
                if x not in out:
                    out.append(x)
            return out

        session.taints = union(session.taints, stored.taints)
        seen = {(p.label, p.source) for p in session.taint_provenance}
        session.taint_provenance += [p for p in stored.taint_provenance if (p.label, p.source) not in seen]
        session.canary_tokens = union(session.canary_tokens, stored.canary_tokens)
        session.visited_hosts = union(session.visited_hosts, stored.visited_hosts)
        session.used_accounts = union(session.used_accounts, stored.used_accounts)
        session.visited_zones = union(session.visited_zones, stored.visited_zones)
        sigs = {(round(float(x.get("ts", 0)), 6), x.get("sig")) for x in session.recent_tool_signatures}
        extra = [x for x in stored.recent_tool_signatures
                 if (round(float(x.get("ts", 0)), 6), x.get("sig")) not in sigs]
        session.recent_tool_signatures = sorted(session.recent_tool_signatures + extra,
                                                key=lambda x: float(x.get("ts", 0)))[-100:]
        from aegis.risk_history import merge_risk_history
        merge_risk_history(session, stored)
        session.turn_count = max(session.turn_count, stored.turn_count)
        session.tool_call_count = max(session.tool_call_count, stored.tool_call_count)
        session.blocked_count = max(session.blocked_count, stored.blocked_count)

    def save_session(self, session: SessionState) -> None:
        with self._lock:
            # read-merge-write under one write transaction: serialises concurrent hook processes
            if self._conn.in_transaction:
                self._conn.commit()
            self._conn.execute("BEGIN IMMEDIATE")  # busy_timeout bounds waiting; failure must propagate
            try:
                row = self._conn.execute(
                    "SELECT state_json FROM sessions WHERE session_id = ?", (session.session_id,)
                ).fetchone()
                if row:
                    self._merge_session(SessionState.model_validate_json(row["state_json"]), session)
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO sessions (session_id, agent_id, state_json, updated_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        session.session_id,
                        session.agent_id,
                        session.model_dump_json(),
                        session.updated_at,
                    ),
                )
            except Exception:
                self._conn.rollback()
                raise
            else:
                self._conn.commit()

    def list_sessions(self, limit: int = 50) -> List[SessionState]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT state_json FROM sessions ORDER BY updated_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [SessionState.model_validate_json(r["state_json"]) for r in rows]

    def reset_session(self, session_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # --- HITL Approvals ---
    def save_approval(self, item: ApprovalItem) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO approvals
                (approval_id, event_id, session_id, agent_id, tool_name, status, item_json, created_at, resolved_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.approval_id,
                    item.event_id,
                    item.session_id,
                    item.agent_id,
                    item.tool_name,
                    item.status,
                    item.model_dump_json(),
                    item.created_at,
                    item.resolved_at,
                ),
            )
            self._conn.commit()

    def get_approval(self, approval_id: str) -> Optional[ApprovalItem]:
        with self._lock:
            row = self._conn.execute(
                "SELECT item_json FROM approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
        return ApprovalItem.model_validate_json(row["item_json"]) if row else None

    def list_approvals(self, status: Optional[str] = None, limit: int = 50) -> List[ApprovalItem]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT item_json FROM approvals WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT item_json FROM approvals ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [ApprovalItem.model_validate_json(r["item_json"]) for r in rows]

    def resolve_approval(
        self, approval_id: str, decision: str, reviewer_note: Optional[str] = None
    ) -> Optional[ApprovalItem]:
        if decision not in {"APPROVED", "DENIED"}:
            raise ValueError("Invalid approval decision")
        with self.inspection_lock():
            item = self.get_approval(approval_id)
            if not item:
                return None
            if item.status != "PENDING":
                raise ValueError("Approval decision is already final")
            item.status = decision
            item.reviewer_note = reviewer_note
            item.resolved_at = utc_now_iso()
            if decision == "APPROVED":
                item.approved_at = time.time()
                item.expires_at = item.approved_at + 300.0
            self.save_approval(item)
            return item

    def consume_approval(self, approval_id: str, secret_hash: str, action_hash: str,
                         policy_hash: str) -> bool:
        """Atomic compare-and-consume; callers must still perform current hard checks."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT item_json FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()
                item = ApprovalItem.model_validate_json(row[0]) if row else None
                now = time.time()
                if (item is None or item.status != "APPROVED" or item.approved_at is None
                        or item.expires_at is None or not item.approved_at <= now < item.expires_at
                        or not hmac.compare_digest(item.secret_hash or "", secret_hash)
                        or not hmac.compare_digest(item.action_hash or "", action_hash)
                        or not hmac.compare_digest(item.policy_hash or "", policy_hash)):
                    self._conn.rollback()
                    return False
                item.status = "CONSUMED"
                item.consumed_at = utc_now_iso()
                self._conn.execute("UPDATE approvals SET status = ?, item_json = ? WHERE approval_id = ?",
                                   (item.status, item.model_dump_json(), approval_id))
                self._conn.commit()
                return True
            except Exception:
                self._conn.rollback()
                raise

    # --- MCP Baselines ---
    def get_mcp_baseline(self, server_name: str, tool_name: str) -> Optional[str]:
        with self._lock:
            row = self._conn.execute(
                "SELECT schema_hash FROM mcp_baselines WHERE server_name = ? AND tool_name = ?",
                (server_name, tool_name),
            ).fetchone()
        return str(row["schema_hash"]) if row else None

    def save_mcp_baseline(
        self, server_name: str, tool_name: str, schema_hash: str, schema_dict: Dict[str, Any]
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO mcp_baselines
                (server_name, tool_name, schema_hash, schema_json, registered_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    server_name,
                    tool_name,
                    schema_hash,
                    json.dumps(schema_dict, ensure_ascii=False),
                    utc_now_iso(),
                ),
            )
            self._conn.commit()

    # ------------------------------------------------------------------
    # Blue-team indicators (containment + honeytoken rules) shared across processes
    # ------------------------------------------------------------------
    def add_indicator(self, kind: str, value: str, label: str = "", reason: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO blue_indicators (kind, value, label, reason, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (kind, value, label, reason, utc_now_iso()),
            )
            self._conn.commit()

    def list_indicators(self, kind: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            if kind:
                rows = self._conn.execute(
                    "SELECT * FROM blue_indicators WHERE kind = ? ORDER BY created_at", (kind,)
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM blue_indicators ORDER BY created_at").fetchall()
            return [dict(r) for r in rows]

    def remove_indicator(self, kind: str, value: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM blue_indicators WHERE kind = ? AND value = ?", (kind, value)
            )
            self._conn.commit()
            return cur.rowcount > 0

    def save_response_action(self, action: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO response_actions (action_id, status, action_json, updated_at) VALUES (?, ?, ?, ?)",
                (action["action_id"], action["status"], json.dumps(action, ensure_ascii=False), utc_now_iso()),
            )
            self._conn.commit()

    def list_response_actions(self, status: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT action_json FROM response_actions WHERE status = ? ORDER BY updated_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT action_json FROM response_actions ORDER BY updated_at DESC LIMIT ?", (limit,)
                ).fetchall()
            return [json.loads(r["action_json"]) for r in rows]

    def list_mcp_baselines(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT server_name, tool_name, schema_hash, schema_json, registered_at "
                "FROM mcp_baselines ORDER BY server_name, tool_name"
            ).fetchall()
        return [
            {
                "server_name": r["server_name"],
                "tool_name": r["tool_name"],
                "schema_hash": r["schema_hash"],
                "schema": json.loads(r["schema_json"]),
                "registered_at": r["registered_at"],
            }
            for r in rows
        ]

    def delete_mcp_baseline(self, server_name: str, tool_name: Optional[str] = None) -> int:
        with self._lock:
            if tool_name:
                cur = self._conn.execute(
                    "DELETE FROM mcp_baselines WHERE server_name = ? AND tool_name = ?",
                    (server_name, tool_name),
                )
            else:
                cur = self._conn.execute(
                    "DELETE FROM mcp_baselines WHERE server_name = ?",
                    (server_name,),
                )
            self._conn.commit()
            return cur.rowcount
