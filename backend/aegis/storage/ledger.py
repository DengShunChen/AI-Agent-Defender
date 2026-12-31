"""Tamper-evident ledger for the security-event log.

Every write to ``security_events`` appends an entry to ``event_ledger`` in the same SQLite
transaction. Each entry is an HMAC-SHA256 over the previous entry's MAC and the SHA-256 of the
event row exactly as stored, so the entries form a keyed hash chain:

* editing a stored event          -> its content hash no longer matches   (``modified``)
* deleting an event               -> a ledgered event is missing           (``deleted``)
* inserting around the ledger     -> an event has no ledger entry          (``unledgered``)
* editing / reordering the ledger -> the chain breaks                      (``chain_broken``)

Authorised removals (retention purge, operator clear) are themselves ledger entries
(``kind = purge``) carrying a sequence watermark and the archive's SHA-256, so they never read as
tampering. The HMAC key lives in a separate 0600 file next to the database (inside the protected
AegisAgent home by default): rewriting the chain requires the key, not just write access to the DB.

Scope (stated honestly in the posture check): a party that can read the key file, or that removes
the newest ledger entries together with their events (tail truncation), is not detected by the
chain alone. Export :func:`ledger_head` to an external system to close that gap.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

GENESIS = "0" * 64
EVENT_COLUMNS = ("event_id", "session_id", "agent_id", "event_type", "verdict", "risk_score",
                 "primary_category", "summary", "payload_json", "findings_json", "latency_ms", "timestamp")

LEDGER_SCHEMA = """
CREATE TABLE IF NOT EXISTS event_ledger (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,                -- event | purge
    event_id TEXT,
    content_hash TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    prev_mac TEXT NOT NULL,
    mac TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ledger_event ON event_ledger(event_id);
"""


def key_path(db_path: str) -> Optional[Path]:
    return None if db_path == ":memory:" else Path(db_path + ".ledger.key")


def load_or_create_key(db_path: str) -> Tuple[bytes, bool]:
    """Per-database HMAC key -> (key, created_now). Created once with 0600 permissions;
    ephemeral (and "created") for ``:memory:``."""
    path = key_path(db_path)
    if path is None:
        return secrets.token_bytes(32), True
    if not path.exists():
        # Write aside, then link into place: a process starting at the same moment sees either no
        # key or the complete key, never an empty file. link() fails if another process won.
        key = secrets.token_bytes(32)
        tmp = Path(f"{path}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(key.hex())
            os.link(tmp, path)
            return key, True
        except FileExistsError:
            pass
        finally:
            tmp.unlink()
    key = bytes.fromhex(path.read_text(encoding="ascii").strip())
    if len(key) != 32:
        raise ValueError(f"corrupt ledger key file: {path}")
    return key, False


def content_hash(values: Sequence[Any]) -> str:
    """SHA-256 of an event row exactly as stored (column order = EVENT_COLUMNS)."""
    blob = json.dumps(list(values), ensure_ascii=False, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _mac(key: bytes, prev_mac: str, kind: str, event_id: Optional[str], chash: str, detail_json: str,
         created_at: str) -> str:
    msg = "\x1f".join([prev_mac, kind, event_id or "", chash, detail_json, created_at])
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).hexdigest()


def append(conn: sqlite3.Connection, key: bytes, kind: str, event_id: Optional[str], chash: str,
           created_at: str, detail: Optional[Dict[str, Any]] = None) -> int:
    """Append one entry. Caller must hold a write transaction (BEGIN IMMEDIATE) for ordering."""
    row = conn.execute("SELECT mac FROM event_ledger ORDER BY seq DESC LIMIT 1").fetchone()
    prev = row[0] if row else GENESIS
    detail_json = json.dumps(detail or {}, sort_keys=True, separators=(",", ":"))
    mac = _mac(key, prev, kind, event_id, chash, detail_json, created_at)
    cur = conn.execute(
        "INSERT INTO event_ledger (kind, event_id, content_hash, detail_json, created_at, prev_mac, mac) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)", (kind, event_id, chash, detail_json, created_at, prev, mac))
    return int(cur.lastrowid)


def ledger_head(conn: sqlite3.Connection) -> Dict[str, Any]:
    row = conn.execute("SELECT seq, mac, created_at FROM event_ledger ORDER BY seq DESC LIMIT 1").fetchone()
    if not row:
        return {"seq": 0, "mac": GENESIS, "created_at": None}
    return {"seq": row[0], "mac": row[1], "created_at": row[2]}


def verify(conn: sqlite3.Connection, key: bytes, max_problems: int = 50) -> Dict[str, Any]:
    """Walk the chain and compare it with the stored events. Read-only."""
    problems: List[Dict[str, Any]] = []

    def problem(kind: str, **kw: Any) -> None:
        if len(problems) < max_problems:
            problems.append({"type": kind, **kw})

    prev = GENESIS
    latest: Dict[str, tuple] = {}
    watermark = 0
    entries = purges = 0
    chain_ok = True
    for seq, kind, event_id, chash, detail_json, created_at, prev_mac, mac in conn.execute(
            "SELECT seq, kind, event_id, content_hash, detail_json, created_at, prev_mac, mac "
            "FROM event_ledger ORDER BY seq"):
        entries += 1
        expected = _mac(key, prev, kind, event_id, chash, detail_json, created_at)
        if prev_mac != prev or not hmac.compare_digest(mac, expected):
            chain_ok = False
            problem("chain_broken", seq=seq)
        prev = mac
        if kind == "event":
            latest[event_id] = (seq, chash)
        elif kind == "purge":
            purges += 1
            try:
                watermark = max(watermark, int(json.loads(detail_json).get("upto_seq", 0)))
            except (ValueError, TypeError):
                problem("bad_purge_entry", seq=seq)

    cols = ", ".join(EVENT_COLUMNS)
    stored = 0
    seen = set()
    for row in conn.execute(f"SELECT {cols} FROM security_events"):
        stored += 1
        eid = row[0]
        seen.add(eid)
        entry = latest.get(eid)
        if entry is None:
            problem("unledgered", event_id=eid)
        elif content_hash(tuple(row)) != entry[1]:
            problem("modified", event_id=eid, seq=entry[0])
    for eid, (seq, _) in latest.items():
        if eid not in seen and seq > watermark:
            problem("deleted", event_id=eid, seq=seq)

    return {
        "ok": not problems,
        "chain_ok": chain_ok,
        "entries": entries,
        "events_stored": stored,
        "purges": purges,
        "purge_watermark": watermark,
        "problems": problems,
        "head": {"seq": entries and conn.execute("SELECT MAX(seq) FROM event_ledger").fetchone()[0], "mac": prev},
    }
