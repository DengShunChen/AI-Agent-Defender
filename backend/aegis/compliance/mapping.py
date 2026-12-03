"""Map detections to threat-framework controls, at report/query time.

A finding is mapped by its ``AttackCategory`` (so every rule, including future ones, is covered),
with per-rule overrides for rules whose meaning is narrower than their category. This is a pure
function over findings that already exist; it never runs on the inspection hot path and does not
change ``DetectionFinding`` or ``SecurityEventRecord``.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any, Dict, Iterable, List, Mapping, Set

import yaml

from aegis.compliance.catalog import DATA_DIR

THREAT_FRAMEWORKS = ("owasp_llm_2025", "owasp_asi_2026", "mitre_atlas")


@lru_cache(maxsize=None)
def load_threat_mapping() -> Dict[str, Any]:
    data = yaml.safe_load((DATA_DIR / "threat_mapping.yaml").read_text(encoding="utf-8"))
    data.setdefault("exempt", {})
    data.setdefault("rules", {})
    return data


def _category_value(category: Any) -> str:
    return str(getattr(category, "value", category))


def controls_for(rule_id: str, category: Any) -> Dict[str, List[str]]:
    """Controls a single finding maps to, per framework (frameworks with none are omitted)."""
    mapping = load_threat_mapping()
    base = mapping["categories"].get(_category_value(category), {})
    override = mapping["rules"].get(rule_id, {})
    out: Dict[str, List[str]] = {}
    for framework in mapping["frameworks"]:
        ids = override.get(framework, base.get(framework, []))
        if ids:
            out[framework] = list(ids)
    return out


def _pair(finding: Any) -> tuple[str, Any]:
    if isinstance(finding, Mapping):
        return str(finding.get("rule") or finding.get("rule_id") or ""), finding.get("category")
    return str(getattr(finding, "rule_id", "")), getattr(finding, "category", None)


def map_findings(findings: Iterable[Any]) -> Dict[str, Set[str]]:
    """Union of controls over findings. Accepts DetectionFinding objects or {rule, category} dicts."""
    out: Dict[str, Set[str]] = {}
    for finding in findings:
        rule_id, category = _pair(finding)
        if category is None:
            continue
        for framework, ids in controls_for(rule_id, category).items():
            out.setdefault(framework, set()).update(ids)
    return out


def map_events(events: Iterable[Any]) -> Dict[str, Dict[str, int]]:
    """For SOC reporting: per framework, how many stored events touched each control."""
    counts: Dict[str, Dict[str, int]] = {}
    for event in events:
        findings = event.get("findings", []) if isinstance(event, Mapping) else getattr(event, "findings", [])
        for framework, ids in map_findings(findings).items():
            bucket = counts.setdefault(framework, {})
            for cid in ids:
                bucket[cid] = bucket.get(cid, 0) + 1
    return counts
