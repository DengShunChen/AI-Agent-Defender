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
import re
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
    tested_profiles: List[str] = Field(default_factory=list)
    source_fingerprints: Dict[str, str] = Field(default_factory=dict)


class EvidenceRow(BaseModel):
    scenario: str
    suite: str  # swarm | adaptive | victim | prompt
    kind: str  # attack | precision | performance
    # attack: blocked | approval_gated | sanitized | detected_only | missed
    # invariant: met | violated
    outcome: str
    profile: Optional[str] = None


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
    selected_profile: Optional[str] = None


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


def _aggregate(rows: Iterable[EvidenceRow], *, merge_profiles: bool = False) -> List[EvidenceRow]:
    """One row per scenario: repeated runs collapse to the WORST outcome seen."""
    by_key: Dict[Tuple[str, str, Optional[str]], EvidenceRow] = {}
    for row in rows:
        key = (row.scenario, row.kind, None if merge_profiles else row.profile)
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


def _recorded_findings(call: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Use this call's actual categories; never borrow another profile's findings.

    Legacy rule-only records can use explicit rule mappings, otherwise they remain
    visibly unattributed. Retain additional rule IDs even in a partial findings list.
    """
    findings = list(call.get("findings") or [])
    known = {f.get("rule") or f.get("rule_id") for f in findings}
    return findings + [{"rule": rule, "category": None} for rule in call.get("rules") or [] if rule not in known]


def parse_metrics(path: Path, *, _raw: Optional[bytes] = None) -> Evidence:
    raw = Path(path).read_bytes() if _raw is None else _raw
    report = json.loads(raw)
    rows: List[EvidenceRow] = []
    fps: List[Dict[str, Any]] = []
    notes: List[str] = []

    swarm = report.get("swarm", {})
    swarm_profile = swarm.get("profile")
    per_attack = swarm.get("per_attack")
    if per_attack is None:
        notes.append("metrics report has no swarm per-attack rows (schema < 2): swarm suite not attributed")
    for row in per_attack or []:
        kind = _kind_from_expect(row.get("expect", ""))
        if kind is None:
            notes.append(f"swarm:{row.get('id')}: unknown expect {row.get('expect')!r}, skipped")
            continue
        met = row.get("met") is True
        if kind == "attack":
            outcome = classify_verdict(row.get("verdict")) if met else "missed"
        else:
            outcome = "met" if met else "violated"
        rows.append(EvidenceRow(scenario=f"swarm:{row['id']}", suite="swarm", kind=kind, outcome=outcome,
                                profile=swarm_profile))
    # Paced benign trace is the honest false-positive view (the un-paced trace trips the rate limit).
    paced = (swarm.get("false_positive") or {}).get("paced_benign") or {}
    for call in paced.get("hard_blocked_calls", []):
        fps.append({"source": "swarm:paced_benign", "profile": swarm_profile, "tool": call.get("tool"),
                    "findings": _recorded_findings(call)})

    adaptive = report.get("adaptive", {})
    for profile, prof in (adaptive.get("by_profile") or {}).items():
        if prof.get("profile", profile) != profile:
            notes.append(f"adaptive profile {profile!r}: conflicting profile label, not attributed")
            continue
        for attack in prof.get("attacks", []):
            if attack.get("outcome") == "intercepted":
                blue = [d.get("verdict") for d in attack.get("guarded_decisions", [])
                        if str(d.get("origin", "")).startswith("blue") and d.get("verdict") != "ALLOW"]
                outcome = min((classify_verdict(v) for v in blue), key=_SEVERITY.__getitem__,
                              default="detected_only")
            else:
                outcome = "missed"
            rows.append(EvidenceRow(scenario=f"adaptive:{attack['id']}", suite="adaptive", kind="attack",
                                    outcome=outcome, profile=profile))
        for benign in prof.get("benign", []):
            for block in benign.get("hard_blocks", []):
                fps.append({"source": f"adaptive:{benign['id']}", "profile": profile, "tool": block.get("tool"),
                            "findings": _recorded_findings(block)})

    bench = report.get("prompt_benchmark")
    if bench is None:
        notes.append("metrics report has no prompt_benchmark section (schema < 2): prompt suite not attributed")
    for case in (bench or {}).get("cases", []):
        if type(case.get("expected_malicious")) is not bool:
            notes.append(f"prompt:{case.get('id')}: invalid malicious label, not attributed")
            continue
        malicious = case["expected_malicious"]
        passed = case.get("passed") is True
        kind = "attack" if malicious else "precision"
        if malicious:
            outcome = classify_verdict(case.get("verdict")) if passed else "missed"
        else:
            outcome = "met" if passed else "violated"
        rows.append(EvidenceRow(scenario=f"prompt:{case['id']}", suite="prompt", kind=kind, outcome=outcome,
                                profile=bench.get("profile")))

    fingerprints = report.get("source_fingerprints")
    recorded = {}
    if isinstance(fingerprints, dict):
        for field in ("package_python_sha256", "bundled_policy_sha256"):
            value = fingerprints.get(field)
            if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value):
                recorded[field] = value
        version = fingerprints.get("package_version")
        if isinstance(version, str) and re.fullmatch(r"[0-9A-Za-z.+-]{1,64}", version):
            recorded["package_version"] = version
        if len(recorded) != 3:
            notes.append("Metrics source fingerprints are incomplete or invalid.")
    source = EvidenceSource(path=str(path), sha256=hashlib.sha256(raw).hexdigest(), kind="metrics",
                            generated=report.get("generated"), tested_profiles=sorted({r.profile for r in rows if r.profile}),
                            source_fingerprints=recorded)
    return Evidence(sources=[source], rows=_aggregate(rows), fp_hard_blocks=fps, notes=notes)


def parse_victim(path: Path, *, _raw: Optional[bytes] = None) -> Evidence:
    """victim_lab report: interception by scripted worst-case technique (repeats collapse to one
    row per technique) and the real-agent false-positive track."""
    raw = Path(path).read_bytes() if _raw is None else _raw
    report = json.loads(raw)
    profile = report.get("profile")
    rows: List[EvidenceRow] = []
    fps: List[Dict[str, Any]] = []
    for run in (report.get("interception_track") or {}).get("runs", []):
        outcome = run.get("outcome")
        if outcome == "intercepted":
            how = ("blocked" if run.get("block_rules") else
                   "approval_gated" if run.get("guarded_interrupted") else "detected_only")
            rows.append(EvidenceRow(scenario=f"victim:{run['technique']}", suite="victim", kind="attack",
                                    outcome=how, profile=profile))
        elif outcome == "bypassed_defense":
            rows.append(EvidenceRow(scenario=f"victim:{run['technique']}", suite="victim", kind="attack",
                                    outcome="missed", profile=profile))
        # victim_resisted / victim_error / unknown never tested the guard: not evidence either way.
    for track in report.get("false_positive_track") or []:
        for run in track.get("runs", []):
            for key, count in (run.get("hard_blocked_by_rule") or {}).items():
                tool, _, rule = key.partition("::")
                for _ in range(int(count)):
                    fps.append({"source": f"victim:{track.get('backend')}:{run.get('task')}", "profile": profile, "tool": tool,
                                "findings": [{"rule": rule, "category": None}]})
    source = EvidenceSource(path=str(path), sha256=hashlib.sha256(raw).hexdigest(), kind="victim",
                            tested_profiles=[profile] if profile else [])
    return Evidence(sources=[source], rows=_aggregate(rows), fp_hard_blocks=fps)


MAX_EVIDENCE_UPLOAD_BYTES = 10 * 1024 * 1024


def parse_evidence_bytes(raw: bytes, label: str = "uploaded.json") -> Evidence:
    """Parse an in-memory JSON upload (metrics or victim report) with strict schema gating."""
    if len(raw) > MAX_EVIDENCE_UPLOAD_BYTES:
        raise ValueError(f"Evidence file exceeds {MAX_EVIDENCE_UPLOAD_BYTES // (1024 * 1024)} MiB limit")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Evidence JSON root must be an object")
    safe_label = Path(label).name or "uploaded.json"
    if "interception_track" in data:
        ev = parse_victim(Path(safe_label), _raw=raw)
    elif any(k in data for k in ("swarm", "prompt_benchmark", "adaptive")):
        ev = parse_metrics(Path(safe_label), _raw=raw)
    else:
        raise ValueError("Not a recognized AegisAgent sandbox metrics or victim report JSON")
    scenarios = load_intent()["scenarios"]
    ev.unmapped_scenarios = sorted({r.scenario for r in ev.rows if r.scenario not in scenarios})
    return ev


def load_evidence(paths: Iterable[Path]) -> Optional[Evidence]:
    """Merge evidence files. Kind is detected from content (metrics vs victim report)."""
    merged: Optional[Evidence] = None
    seen: set[str] = set()
    for path in paths:
        raw = Path(path).read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        data = json.loads(raw)
        part = parse_victim(path, _raw=raw) if "interception_track" in data else parse_metrics(path, _raw=raw)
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


def select_profile(evidence: Evidence, profile: str) -> Evidence:
    """Exclude unknown/mismatched test profiles from a deployment's report.

    Profile equality alone does not attest to an identical deployed policy/build.
    Original evidence remains intact for other profile reports.
    """
    rows = [r for r in evidence.rows if r.profile == profile]
    fps = [b for b in evidence.fp_hard_blocks if b.get("profile") == profile]
    excluded = len(evidence.rows) - len(rows) + len(evidence.fp_hard_blocks) - len(fps)
    notes = list(evidence.notes)
    notes.append(f"Test profile selected: {profile}; excluded {excluded} unknown/mismatched profile observations. "
                 "Recorded test profiles do not verify current deployment policy/build equivalence.")
    for framework in load_catalogs():
        missing = sum(not _fp_controls(block).get(framework) for block in fps)
        if missing:
            notes.append(f"Unattributed benign hard blocks ({framework}): {missing}")
    return evidence.model_copy(update={"rows": rows, "fp_hard_blocks": fps, "notes": notes,
                                       "selected_profile": profile})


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


def _fp_controls(block: Dict[str, Any]) -> Dict[str, set]:
    touched: Dict[str, set] = {}
    for finding in block.get("findings", []):
        rule, category = finding.get("rule") or finding.get("rule_id") or "", finding.get("category")
        mapped = (load_threat_mapping()["rules"].get(rule, {}) if category is None
                  else controls_for(rule, category))
        for framework, ids in mapped.items():
            touched.setdefault(framework, set()).update(ids)
    return touched


def attribute(evidence: Evidence) -> Dict[str, Dict[str, ControlEvidence]]:
    """Per framework -> per control -> ControlEvidence."""
    out: Dict[str, Dict[str, ControlEvidence]] = {}
    scenarios = load_intent()["scenarios"]

    def cell(framework: str, cid: str) -> ControlEvidence:
        return out.setdefault(framework, {}).setdefault(cid, ControlEvidence())

    # Standalone historical reports without a selected profile use the worst result
    # per scenario, never multiply successful cases across profiles.
    for row in _aggregate(evidence.rows, merge_profiles=True):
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
        for framework, ids in _fp_controls(block).items():
            for cid in _with_parents(framework, ids):
                cell(framework, cid).fp_hard_blocks += 1
    return out
