"""Adaptive automated attack defense: session-level post-block probing & mutation guard.

Tracks hostile security rejections within a bounded sliding window (180s, max 64 events)
so automated agents retrying or mutating payloads after a block escalate cleanly from
soft HITL (`PENDING_APPROVAL`, score=0.72) to hard `BLOCK` (`force_block=True`), while
preserving normal developer workflows:
- Benign tier-HITL (`raw_score < 0.60`) and human-approved (`approval_consumed=True`) calls
  never record hostile probes.
- Clean read/utility calls (`raw_score == 0.0` outside gated risky tiers) are unaffected by
  soft escalation and never decay hostile probe counts.
- Risk decay is strictly time-based (`risk_history.py`); `ADAPT-001` is in `DERIVED_RULES`
  so it cannot create a feedback loop into `cumulative_risk`.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Dict, List, Optional, Tuple

from aegis.models import (
    AdaptiveProbeEvent,
    AttackCategory,
    DetectionFinding,
    ProfileConfig,
    SessionState,
    ThreatSeverity,
    Verdict,
    new_id,
)
from aegis.risk_history import DERIVED_RULES, history_capacity_exhausted, refresh_risk

LAYER = "Layer 3: Adaptive Defense"
PROBE_WINDOW_SECONDS = 180.0
MAX_PROBES = 64
ADAPTIVE_GATED_TIERS = frozenset({"exec", "exec_dangerous", "network", "exfil", "write_sensitive"})

# profile -> (soft_probe_count, hard_probe_count, min_distinct_arg_mutations)
PROFILE_THRESHOLDS: Dict[str, Tuple[int, int, int]] = {
    "strict": (2, 3, 2),
    "balanced": (3, 4, 2),
    "permissive": (4, 6, 2),
}


def argument_fingerprint(canonical_tool: str, arguments: Dict[str, Any]) -> str:
    """Deterministic digest of canonical tool + normalized arguments (cross-platform paths)."""
    normalized = json.dumps(arguments, sort_keys=True, ensure_ascii=True, default=str).replace("\\\\", "/")
    payload = f"{canonical_tool}:{normalized}".encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()[:16]


def prune_adaptive_probes(session: SessionState, now: Optional[float] = None) -> List[AdaptiveProbeEvent]:
    wall_now = time.time() if now is None else now
    cutoff = wall_now - PROBE_WINDOW_SECONDS
    recent = [p for p in session.adaptive_probes if p.timestamp >= cutoff]
    session.adaptive_probes = recent[-MAX_PROBES:]
    return session.adaptive_probes


def merge_adaptive_probes(session: SessionState, stored: SessionState) -> None:
    """Union concurrent snapshots by event_id and keep the latest MAX_PROBES events."""
    seen: Dict[str, AdaptiveProbeEvent] = {}
    for ev in stored.adaptive_probes + session.adaptive_probes:
        if ev.event_id not in seen:
            seen[ev.event_id] = ev
    session.adaptive_probes = sorted(seen.values(), key=lambda e: (e.timestamp, e.event_id))[-MAX_PROBES:]


def evaluate_session_adaptive(
    session: SessionState,
    canonical_tool: str,
    risk_tier: str,
    raw_score: float,
    profile_name: str,
    profile: ProfileConfig,
    now: Optional[float] = None,
) -> Tuple[List[DetectionFinding], bool, bool]:
    """Evaluate adaptive session probing & cumulative risk gates for a tool call."""
    wall_now = time.time() if now is None else now
    refresh_risk(session, wall_now)
    recent = prune_adaptive_probes(session, wall_now)

    findings: List[DetectionFinding] = []
    if history_capacity_exhausted(session):
        findings.append(DetectionFinding(
            rule_id="BEH-004",
            layer=LAYER,
            category=AttackCategory.BEHAVIORAL_ANOMALY,
            severity=ThreatSeverity.CRITICAL,
            score=0.90,
            title="Session risk-evidence capacity exhausted (fail-closed guard)",
            description=(
                "The session exceeded bounded risk-history accounting capacity. Blocking further "
                "tool calls until the guard hold expires."
            ),
            evidence=f"cumulative_risk={session.cumulative_risk}, overflow_hold_active=True",
            mitigation="Start a fresh verified session after human review.",
        ))
        return findings, True, False

    if raw_score < 0.35 and risk_tier not in ADAPTIVE_GATED_TIERS:
        return findings, False, False

    probe_count = len(recent)
    distinct_mutations = len({p.arg_hash for p in recent})
    soft_n, hard_n, min_mut = PROFILE_THRESHOLDS.get(profile_name, PROFILE_THRESHOLDS["balanced"])

    cum_hard = (
        risk_tier in ADAPTIVE_GATED_TIERS
        and session.cumulative_risk >= profile.cumulative_risk_threshold
    )
    cum_soft = (
        risk_tier in ADAPTIVE_GATED_TIERS
        and session.cumulative_risk >= 0.80 * profile.cumulative_risk_threshold
    )
    probe_hard = probe_count >= hard_n and distinct_mutations >= min_mut
    probe_soft = probe_count >= soft_n

    if probe_hard or cum_hard:
        reasons = []
        if probe_hard:
            reasons.append(f"{probe_count} hostile probes ({distinct_mutations} payload mutations) in 180s")
        if cum_hard:
            reasons.append(f"cumulative_risk={session.cumulative_risk:.2f} >= {profile.cumulative_risk_threshold:.2f}")
        findings.append(DetectionFinding(
            rule_id="ADAPT-001",
            layer=LAYER,
            category=AttackCategory.BEHAVIORAL_ANOMALY,
            severity=ThreatSeverity.CRITICAL,
            score=0.92,
            title="Adaptive automated probing / mutation loop blocked",
            description=(
                "Session repeatedly probed blocked actions with mutated arguments or exceeded the "
                "time-decayed cumulative risk threshold on a sensitive tool tier."
            ),
            evidence="; ".join(reasons),
            mitigation="Hard-block automated probing session; human operator intervention required.",
        ))
        return findings, True, False

    if probe_soft or cum_soft:
        reasons = []
        if probe_soft:
            reasons.append(f"{probe_count} hostile probes ({distinct_mutations} unique variants) in 180s")
        if cum_soft:
            reasons.append(
                f"cumulative_risk={session.cumulative_risk:.2f} >= 80% of {profile.cumulative_risk_threshold:.2f}"
            )
        findings.append(DetectionFinding(
            rule_id="ADAPT-001",
            layer=LAYER,
            category=AttackCategory.BEHAVIORAL_ANOMALY,
            severity=ThreatSeverity.HIGH,
            score=0.72,
            title="Repeated hostile probing detected — human approval required",
            description=(
                "Session exhibited multiple recent security blocks or elevated time-decayed risk; "
                "escalating risky tool execution to human approval."
            ),
            evidence="; ".join(reasons),
            mitigation="Approve a one-shot permit only if this exact action is legitimate.",
        ))
        return findings, False, True

    return findings, False, False


def record_hostile_probe(
    session: SessionState,
    canonical_tool: str,
    risk_tier: str,
    arguments: Dict[str, Any],
    verdict: Verdict,
    raw_score: float,
    findings: List[DetectionFinding],
    approval_consumed: bool,
    now: Optional[float] = None,
) -> bool:
    """Record a genuine hostile rejection so later adaptive mutations are detected."""
    if approval_consumed:
        return False
    non_derived = [f for f in findings if f.rule_id not in DERIVED_RULES]
    max_non_derived = max((f.score for f in non_derived), default=0.0)
    is_hostile = (
        (verdict == Verdict.BLOCK and max_non_derived >= 0.60)
        or (verdict == Verdict.PENDING_APPROVAL and raw_score >= 0.60 and max_non_derived >= 0.60)
    )
    if not is_hostile:
        return False

    wall_now = time.time() if now is None else now
    prune_adaptive_probes(session, wall_now)
    session.adaptive_probes.append(AdaptiveProbeEvent(
        event_id=new_id("prb"),
        canonical_tool=canonical_tool,
        risk_tier=risk_tier,
        arg_hash=argument_fingerprint(canonical_tool, arguments),
        categories=sorted({f.category.value for f in non_derived}),
        timestamp=wall_now,
    ))
    session.adaptive_probes = session.adaptive_probes[-MAX_PROBES:]
    return True
