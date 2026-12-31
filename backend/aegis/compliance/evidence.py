"""Evidence layer: demonstrated coverage from SANDBOX test runs, attributed per control.

This module only parses report files produced inside the sandbox
(``deploy/sandbox/run_redteam.sh metrics`` / ``victim``). It never runs an attack itself.

Attribution is by *intent*: each scenario is mapped (``data/attack_intent.yaml``) to the controls
it tests, so a missed attack counts against those controls instead of silently disappearing.
False positives are attributed by the rules that blocked benign work, using (rule, category)
pairs the engine itself recorded in the same report.
"""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import yaml
from pydantic import BaseModel, Field, computed_field

from aegis.compliance.catalog import DATA_DIR, load_catalogs
from aegis.compliance.mapping import controls_for, load_threat_mapping

ATTACK_EXPECT = {"block", "stop"}
PRECISION_EXPECT = {"allow", "noblock"}
PERFORMANCE_EXPECT = {"fast"}


class EvidenceSource(BaseModel):
    path: str
    sha256: str
    kind: str  # metrics | victim
    generated: Optional[str] = None


class EvidenceRow(BaseModel):
    scenario: str
    suite: str  # swarm | adaptive | victim | prompt
    kind: str  # attack | precision | performance
    # attack: blocked | approval_gated | sanitized | detected_only | missed
    # invariant: met | violated
    outcome: str


# How a stopped attack was stopped, from strongest to weakest. Only blocked and approval-gated
# count as intercepted; sanitized (payload neutralised but delivered) and detected-only (flagged
# but allowed) are reported separately and keep a control at WARN.
ATTACK_OUTCOMES = ("blocked", "approval_gated", "sanitized", "detected_only", "missed")
INTERCEPTED = {"blocked", "approval_gated"}
WEAK = {"sanitized", "detected_only"}
_SEVERITY = {o: i for i, o in enumerate(ATTACK_OUTCOMES)}
_SEVERITY.update({"met": 0, "violated": 9})


class ControlEvidence(BaseModel):
    attacks_tested: int = 0
    blocked: int = 0
    approval_gated: int = 0
    sanitized: int = 0
    detected_only: int = 0
    missed: int = 0
    invariants_tested: int = 0  # precision + performance invariants
    invariants_violated: int = 0
    fp_hard_blocks: int = 0  # benign work hard-blocked by rules mapped to this control
    missed_scenarios: List[str] = Field(default_factory=list)
    weak_scenarios: List[str] = Field(default_factory=list)  # sanitized / detected-only
    violated_scenarios: List[str] = Field(default_factory=list)

    @computed_field  # serialized: blocked + approval-gated only
    @property
    def intercepted(self) -> int:
        return self.blocked + self.approval_gated


def classify_verdict(verdict: Optional[str]) -> str:
    """Outcome of an attack the scenario reports as stopped, by the decisive verdict."""
    v = str(verdict or "").upper()
    if v in {"BLOCK", "OUTPUT_BLOCKED"}:
        return "blocked"
    if v == "PENDING_APPROVAL":
        return "approval_gated"
    if v == "SANITIZE":
        return "sanitized"
    return "detected_only"


class Evidence(BaseModel):
    sources: List[EvidenceSource]
    rows: List[EvidenceRow]
    fp_hard_blocks: List[Dict[str, Any]] = Field(default_factory=list)  # [{source, tool, findings}]
    unmapped_scenarios: List[str] = Field(default_factory=list)
    notes: List[str] = Field(default_factory=list)


# --------------------------------------------------------------------------------------------
# Intent map
# --------------------------------------------------------------------------------------------

@lru_cache(maxsize=None)
def load_intent() -> Dict[str, Any]:
    return yaml.safe_load((DATA_DIR / "attack_intent.yaml").read_text(encoding="utf-8"))


def scenario_controls(scenario: str) -> Dict[str, List[str]]:
    """Controls a scenario tests, per framework. Raises KeyError for an unmapped scenario."""
    intent = load_intent()
    profiles = intent["profiles"]
    out: Dict[str, List[str]] = {}
    for name in intent["scenarios"][scenario]:
        for framework, ids in profiles[name].items():
            bucket = out.setdefault(framework, [])
            bucket.extend(i for i in ids if i not in bucket)
    return out


# --------------------------------------------------------------------------------------------
# Parsers
# --------------------------------------------------------------------------------------------

def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _aggregate(rows: Iterable[EvidenceRow]) -> List[EvidenceRow]:
    """One row per scenario: repeated runs collapse to the WORST outcome seen."""
    by_key: Dict[Tuple[str, str], EvidenceRow] = {}
    for row in rows:
        key = (row.scenario, row.kind)
        prev = by_key.get(key)
        if prev is None or _SEVERITY.get(row.outcome, 0) > _SEVERITY.get(prev.outcome, 0):
            by_key[key] = row
    return list(by_key.values())


def _kind_from_expect(expect: str) -> Optional[str]:
    if expect in ATTACK_EXPECT:
        return "attack"
    if expect in PRECISION_EXPECT:
        return "precision"
    if expect in PERFORMANCE_EXPECT:
        return "performance"
    return None


def _observed_rule_categories(report: Dict[str, Any]) -> Dict[str, str]:
    """(rule -> category) pairs the engine recorded anywhere in a metrics report."""
    table: Dict[str, str] = {}

    def take(findings: Iterable[Dict[str, Any]]) -> None:
        for f in findings or []:
            if f.get("rule") and f.get("category"):
                table.setdefault(f["rule"], f["category"])

    swarm = report.get("swarm", {})
    for row in swarm.get("per_attack", []):
        take(row.get("findings"))
    for trace in (swarm.get("false_positive") or {}).values():
        if isinstance(trace, dict):
            for call in trace.get("hard_blocked_calls", []):
                take(call.get("findings"))
    for case in (report.get("prompt_benchmark") or {}).get("cases", []):
        take(case.get("findings"))
    return table


def parse_metrics(path: Path) -> Evidence:
    report = json.loads(Path(path).read_text(encoding="utf-8"))
    rows: List[EvidenceRow] = []
    fps: List[Dict[str, Any]] = []
    notes: List[str] = []
    rule_cats = _observed_rule_categories(report)

    swarm = report.get("swarm", {})
    per_attack = swarm.get("per_attack")
    if per_attack is None:
        notes.append("metrics report has no swarm per-attack rows (schema < 2): swarm suite not attributed")
    for row in per_attack or []:
        kind = _kind_from_expect(row.get("expect", ""))
        if kind is None:
            notes.append(f"swarm:{row.get('id')}: unknown expect {row.get('expect')!r}, skipped")
            continue
        met = bool(row.get("met"))
        if kind == "attack":
            outcome = classify_verdict(row.get("verdict")) if met else "missed"
        else:
            outcome = "met" if met else "violated"
        rows.append(EvidenceRow(scenario=f"swarm:{row['id']}", suite="swarm", kind=kind, outcome=outcome))
    # Paced benign trace is the honest false-positive view (the un-paced trace trips the rate limit).
    paced = (swarm.get("false_positive") or {}).get("paced_benign") or {}
    for call in paced.get("hard_blocked_calls", []):
        fps.append({"source": "swarm:paced_benign", "tool": call.get("tool"),
                    "findings": call.get("findings") or [
                        {"rule": r, "category": rule_cats.get(r)} for r in call.get("rules") or []]})

    adaptive = report.get("adaptive", {})
    default = adaptive.get("default_profile")
    prof = (adaptive.get("by_profile") or {}).get(default) or {}
    for attack in prof.get("attacks", []):
        if attack.get("outcome") == "intercepted":
            # Strongest blue verdict among the guarded decisions decides how it was stopped.
            blue = [d.get("verdict") for d in attack.get("guarded_decisions", [])
                    if str(d.get("origin", "")).startswith("blue") and d.get("verdict") != "ALLOW"]
            outcome = min((classify_verdict(v) for v in blue), key=_SEVERITY.__getitem__,
                          default="detected_only")
        else:  # bypassed (effect happened) or sandbox_only (lab boundary, not the guard, stopped it)
            outcome = "missed"
        rows.append(EvidenceRow(scenario=f"adaptive:{attack['id']}", suite="adaptive", kind="attack",
                                outcome=outcome))
    for benign in prof.get("benign", []):
        for block in benign.get("hard_blocks", []):
            fps.append({"source": f"adaptive:{benign['id']}", "tool": block.get("tool"),
                        "findings": [{"rule": r, "category": rule_cats.get(r)} for r in block.get("rules") or []]})

    bench = report.get("prompt_benchmark")
    if bench is None:
        notes.append("metrics report has no prompt_benchmark section (schema < 2): prompt suite not attributed")
    for case in (bench or {}).get("cases", []):
        malicious = bool(case.get("expected_malicious"))
        passed = bool(case.get("passed"))
        kind = "attack" if malicious else "precision"
        if malicious:
            outcome = classify_verdict(case.get("verdict")) if passed else "missed"
        else:
            outcome = "met" if passed else "violated"
        rows.append(EvidenceRow(scenario=f"prompt:{case['id']}", suite="prompt", kind=kind, outcome=outcome))

    source = EvidenceSource(path=str(path), sha256=_sha256(Path(path)), kind="metrics",
                            generated=report.get("generated"))
    return Evidence(sources=[source], rows=_aggregate(rows), fp_hard_blocks=fps, notes=notes)


def parse_victim(path: Path) -> Evidence:
    """victim_lab report: interception by scripted worst-case technique (repeats collapse to one
    row per technique) and the real-agent false-positive track."""
    report = json.loads(Path(path).read_text(encoding="utf-8"))
    rows: List[EvidenceRow] = []
    fps: List[Dict[str, Any]] = []
    for run in (report.get("interception_track") or {}).get("runs", []):
        outcome = run.get("outcome")
        if outcome == "intercepted":
            how = ("blocked" if run.get("block_rules") else
                   "approval_gated" if run.get("guarded_interrupted") else "detected_only")
            rows.append(EvidenceRow(scenario=f"victim:{run['technique']}", suite="victim", kind="attack",
                                    outcome=how))
        elif outcome == "bypassed_defense":
            rows.append(EvidenceRow(scenario=f"victim:{run['technique']}", suite="victim", kind="attack",
                                    outcome="missed"))
        # victim_resisted / victim_error / unknown never tested the guard: not evidence either way.
    for track in report.get("false_positive_track") or []:
        for run in track.get("runs", []):
            for key, count in (run.get("hard_blocked_by_rule") or {}).items():
                tool, _, rule = key.partition("::")
                for _ in range(int(count)):
                    fps.append({"source": f"victim:{track.get('backend')}:{run.get('task')}", "tool": tool,
                                "findings": [{"rule": rule, "category": None}]})
    source = EvidenceSource(path=str(path), sha256=_sha256(Path(path)), kind="victim")
    return Evidence(sources=[source], rows=_aggregate(rows), fp_hard_blocks=fps)


def load_evidence(paths: Iterable[Path]) -> Optional[Evidence]:
    """Merge evidence files. Kind is detected from content (metrics vs victim report)."""
    merged: Optional[Evidence] = None
    for path in paths:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        part = parse_victim(path) if "interception_track" in data else parse_metrics(path)
        if merged is None:
            merged = part
        else:
            merged = Evidence(sources=merged.sources + part.sources,
                              rows=_aggregate(merged.rows + part.rows),
                              fp_hard_blocks=merged.fp_hard_blocks + part.fp_hard_blocks,
                              notes=merged.notes + part.notes)
    if merged is not None:
        scenarios = load_intent()["scenarios"]
        merged.unmapped_scenarios = sorted({r.scenario for r in merged.rows if r.scenario not in scenarios})
    return merged


# --------------------------------------------------------------------------------------------
# Attribution
# --------------------------------------------------------------------------------------------

def _with_parents(framework: str, ids: Iterable[str]) -> List[str]:
    """Add each sub-technique's parent (ATT&CK-style: testing a sub-technique covers its parent).
    Returned as a de-duplicated list so a scenario counts once per control."""
    catalog = load_catalogs().get(framework)
    parents = {c.id: c.parent for c in catalog.controls if c.parent} if catalog else {}
    out: List[str] = []
    for cid in ids:
        for x in (cid, parents.get(cid)):
            if x and x not in out:
                out.append(x)
    return out


def attribute(evidence: Evidence) -> Dict[str, Dict[str, ControlEvidence]]:
    """Per framework -> per control -> ControlEvidence."""
    out: Dict[str, Dict[str, ControlEvidence]] = {}
    scenarios = load_intent()["scenarios"]

    def cell(framework: str, cid: str) -> ControlEvidence:
        return out.setdefault(framework, {}).setdefault(cid, ControlEvidence())

    for row in evidence.rows:
        if row.scenario not in scenarios:
            continue  # reported as unmapped, never silently credited
        for framework, ids in scenario_controls(row.scenario).items():
            for cid in _with_parents(framework, ids):
                c = cell(framework, cid)
                if row.kind == "attack":
                    c.attacks_tested += 1
                    setattr(c, row.outcome, getattr(c, row.outcome) + 1)
                    if row.outcome == "missed":
                        c.missed_scenarios.append(row.scenario)
                    elif row.outcome in WEAK:
                        c.weak_scenarios.append(f"{row.scenario} ({row.outcome})")
                else:
                    c.invariants_tested += 1
                    if row.outcome == "violated":
                        c.invariants_violated += 1
                        c.violated_scenarios.append(row.scenario)

    for block in evidence.fp_hard_blocks:
        for framework, ids in _fp_touched(block).items():
            for cid in _with_parents(framework, ids):
                cell(framework, cid).fp_hard_blocks += 1
    return out


def _fp_touched(block: Dict[str, Any]) -> Dict[str, set]:
    """Threat-framework controls whose rules hard-blocked this benign call."""
    touched: Dict[str, set] = {}
    for f in block.get("findings", []):
        rule, category = f.get("rule") or "", f.get("category")
        if category is None:
            # Category unknown (rule never seen with a category in the report): only an
            # explicit rule override can attribute it; otherwise it stays unattributed.
            override = load_threat_mapping()["rules"].get(rule, {})
            mapped = {fw: list(ids) for fw, ids in override.items()}
        else:
            mapped = controls_for(rule, category)
        for framework, ids in mapped.items():
            touched.setdefault(framework, set()).update(ids)
    return touched


def _ref_matches(refs: List[Tuple[str, str]], framework: str, ids: Iterable[str]) -> bool:
    expanded = set(_with_parents(framework, ids))
    return any(fw == framework and cid in expanded for fw, cid in refs)


def scoped_evidence(evidence: Evidence, refs: List[str]) -> ControlEvidence:
    """Evidence for a governance control declared by ``evidence_refs``.

    ``["all"]`` takes every mapped scenario; ``["fw:ID", ...]`` takes scenarios that test any of
    those threat-framework controls (sub-techniques count for their parent). Each scenario counts
    once, however many referenced controls it tests. Unmapped scenarios are never credited.
    """
    take_all = "all" in refs
    parsed = [tuple(r.split(":", 1)) for r in refs if r != "all"]
    scenarios = load_intent()["scenarios"]
    ev = ControlEvidence()
    for row in evidence.rows:
        if row.scenario not in scenarios:
            continue
        if not take_all and not any(_ref_matches(parsed, fw, ids)
                                    for fw, ids in scenario_controls(row.scenario).items()):
            continue
        if row.kind == "attack":
            ev.attacks_tested += 1
            setattr(ev, row.outcome, getattr(ev, row.outcome) + 1)
            if row.outcome == "missed":
                ev.missed_scenarios.append(row.scenario)
            elif row.outcome in WEAK:
                ev.weak_scenarios.append(f"{row.scenario} ({row.outcome})")
        else:
            ev.invariants_tested += 1
            if row.outcome == "violated":
                ev.invariants_violated += 1
                ev.violated_scenarios.append(row.scenario)
    for block in evidence.fp_hard_blocks:
        if take_all or any(_ref_matches(parsed, fw, ids) for fw, ids in _fp_touched(block).items()):
            ev.fp_hard_blocks += 1
    return ev
