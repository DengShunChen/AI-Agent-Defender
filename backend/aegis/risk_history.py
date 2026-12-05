"""Time-based behavioral risk history, separate from permanent taint and quarantine.

Only independent event evidence contributes. A derived policy/rate/taint gate must not
feed itself. Risk decays with elapsed time, never with the number of clean requests.
Event IDs let concurrent hook snapshots merge without losing or duplicating evidence.
"""

from __future__ import annotations

import time
from datetime import datetime
from typing import Iterable

from aegis.models import DetectionFinding, RiskEvidenceEvent, SessionState, new_id

HALF_LIFE_SECONDS = 300.0
MAX_EVENTS = 256
OVERFLOW_HOLD_SECONDS = 3600.0

# These findings are decisions derived from prior evidence or usage policy, not new
# evidence of an attack. Their current-call BLOCK / HITL enforcement is unaffected.
DERIVED_RULES = frozenset({"BEH-001", "BEH-002", "BEH-003", "BEH-004", "ADAPT-001",
                           "TAINT-001", "TAINT-002", "TAINT-003", "TAINT-004", "PATH-003",
                           "SWARM-003", "SWARM-004", "SWARM-005", "SWARM-006", "SWARM-009",
                           "SWARM-018"})


def tool_evidence_score(findings: Iterable[DetectionFinding]) -> float:
    return max((f.score for f in findings if f.rule_id not in DERIVED_RULES), default=0.0)


def _contribution(event: RiskEvidenceEvent, now: float) -> float:
    return event.score * 2.0 ** (-max(0.0, now - event.timestamp) / HALF_LIFE_SECONDS)


def _initialize(session: SessionState, now: float) -> None:
    if session.risk_history_initialized:
        return
    if session.cumulative_risk > 0:
        try:
            updated = datetime.fromisoformat(session.updated_at).timestamp()
            anchor = min(now, updated) if now - updated >= 1.0 else now
        except (ValueError, OverflowError):
            anchor = now
        # One stable event ID prevents concurrent legacy snapshots from multiplying it.
        session.risk_evidence_events.append(RiskEvidenceEvent(
            event_id=f"legacy:{session.session_id}", score=session.cumulative_risk, timestamp=anchor))
    session.risk_history_initialized = True


def _rebase_clock(session: SessionState, now: float) -> None:
    previous = session.risk_history_updated_at
    if previous <= now + 5.0:
        return
    # Preserve effective risk when a clock jumps backwards, then resume decay on the
    # new clock. A future timestamp must not freeze this session for hours.
    session.risk_evidence_events = [RiskEvidenceEvent(
        event_id=e.event_id, score=_contribution(e, previous), timestamp=now)
        for e in session.risk_evidence_events]
    if session.risk_history_overflow_at is not None:
        elapsed = max(0.0, previous - session.risk_history_overflow_at)
        session.risk_history_overflow_at = max(0.0, now - elapsed)
    session.risk_history_updated_at = now


def history_capacity_exhausted(session: SessionState) -> bool:
    return (session.risk_history_overflow_at is not None
            and session.risk_history_updated_at - session.risk_history_overflow_at < OVERFLOW_HOLD_SECONDS)


def refresh_risk(session: SessionState, now: float | None = None) -> None:
    wall_now = time.time() if now is None else now
    _rebase_clock(session, wall_now)
    now = max(session.risk_history_updated_at, wall_now)
    _initialize(session, now)
    session.risk_history_updated_at = now
    # Retain the largest effective contributions so a flood of weak events cannot evict
    # stronger evidence. The existing per-session and host-wide budgets bound call rates.
    session.risk_evidence_events.sort(key=lambda e: (_contribution(e, now), e.event_id), reverse=True)
    session.risk_evidence_events = [e for e in session.risk_evidence_events if _contribution(e, now) >= 1e-9]
    if len(session.risk_evidence_events) > MAX_EVENTS:
        # Fail closed on accounting overflow instead of silently treating discarded
        # weak-event mass as safe. The guard outlives the ordinary five-minute half life.
        session.risk_history_overflow_at = now
    session.risk_evidence_events = session.risk_evidence_events[:MAX_EVENTS]
    session.cumulative_risk = round(sum(_contribution(e, now) for e in session.risk_evidence_events), 6)


def add_risk(session: SessionState, score: float, now: float | None = None) -> None:
    refresh_risk(session, now)
    if score > 0:
        session.risk_evidence_events.append(RiskEvidenceEvent(
            event_id=new_id("risk"), score=score, timestamp=session.risk_history_updated_at))
        refresh_risk(session, session.risk_history_updated_at)


def merge_risk_history(session: SessionState, stored: SessionState) -> None:
    # Use the snapshots' observation time, not time spent writing the database. This
    # gives deterministic merging and stops a stale snapshot from resurrecting old risk.
    wall_now = time.time()
    _rebase_clock(session, wall_now)
    _rebase_clock(stored, wall_now)
    now = max(session.risk_history_updated_at, stored.risk_history_updated_at) or wall_now
    if stored.risk_history_initialized:
        session.risk_history_initialized = True
        retained = {e.event_id for e in stored.risk_evidence_events if e.event_id.startswith("legacy:")}
        session.risk_evidence_events = [e for e in session.risk_evidence_events
                                        if not e.event_id.startswith("legacy:") or e.event_id in retained]
    else:
        _initialize(session, now)
    _initialize(stored, now)
    overflow_times = [t for t in (session.risk_history_overflow_at, stored.risk_history_overflow_at) if t is not None]
    session.risk_history_overflow_at = max(overflow_times) if overflow_times else None
    events: dict[str, RiskEvidenceEvent] = {}
    for event in stored.risk_evidence_events + session.risk_evidence_events:
        previous = events.get(event.event_id)
        if previous is None:
            events[event.event_id] = event
        else:
            events[event.event_id] = RiskEvidenceEvent(
                event_id=event.event_id, score=max(previous.score, event.score),
                timestamp=min(previous.timestamp, event.timestamp))
    session.risk_evidence_events = list(events.values())
    refresh_risk(session, now)
