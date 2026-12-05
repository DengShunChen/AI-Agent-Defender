"""Explainable reference weights, with non-dilutable detector and enforcement floors.

These are co-occurrence heuristics, NOT calibrated probabilities or independent evidence.
Repeated findings in one category contribute once. Soft evidence can request approval;
it cannot on its own create an automatic block or a SwarmGuard campaign.
"""

from __future__ import annotations

from typing import Any, Iterable

from aegis.models import AttackCategory, DetectionFinding, RiskWeightConfig


ADAPTIVE_DERIVED_RULES = frozenset({"ADAPT-001", "SWARM-018"})


def assess_tool_risk(
    raw_score: float,
    findings: Iterable[DetectionFinding],
    config: RiskWeightConfig,
    *,
    force_block: bool = False,
    requires_hitl: bool = False,
) -> dict[str, Any]:
    categories: dict[str, float] = {}
    for finding in findings:
        # Exclude derived adaptive rules from co-occurrence bonus so they never
        # double-count underlying attack categories, while preserving raw_score floor.
        if finding.rule_id in ADAPTIVE_DERIVED_RULES:
            continue
        category = finding.category.value
        categories[category] = max(categories.get(category, 0.0), finding.score)
    # Preserve the incoming aggregate exactly, including any detector-specific grading.
    floor = raw_score
    signals = []
    for category, score in sorted(categories.items(), key=lambda item: (-item[1], item[0])):
        weight = config.category_weights.get(AttackCategory(category), config.default_weight)
        # Exclude the strongest category (already represented by the raw maximum).
        # Low-level context (< WARN) must not inflate the approval queue.
        contribution = score * weight if config.enabled and signals and score >= 0.35 else 0.0
        signals.append({"category": category, "score": score, "weight": weight,
                        "contribution": round(contribution, 6)})
    bonus = min(config.max_bonus, sum(s["contribution"] for s in signals)) if config.enabled else 0.0
    reference = min(0.79, floor + (1.0 - floor) * bonus)
    # Keep a high-precision raw floor intact, including values just below BLOCK.
    effective = max(floor, round(reference, 4)) if bonus > 0 else floor
    return {
        "version": "reference-weights-1",
        "method": "bounded_category_cooccurrence_heuristic",
        "calibrated_probability": False,
        "raw_score": floor,
        "effective_score": effective,
        "applied_bonus": round(effective - floor, 6),
        "force_block": force_block,
        "requires_hitl": requires_hitl,
        "config": config.model_dump(mode="json"),
        "signals": signals,
    }
