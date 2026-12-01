"""Reference-weight invariants and end-to-end enforcement (run in the Docker sandbox)."""

import math

import pytest
from pydantic import ValidationError

from aegis.engine import AegisEngine
from aegis.models import (
    AttackCategory, DetectionFinding, RiskWeightConfig, ThreatSeverity, ToolCallRequest, Verdict,
)
from aegis.scoring import assess_tool_risk


def finding(category, score=0.56):
    return DetectionFinding(rule_id="TEST", layer="test", category=category,
                            severity=ThreatSeverity.MEDIUM, score=score,
                            title="Synthetic evidence", description="No command execution")


def test_duplicate_category_does_not_inflate_risk():
    f = finding(AttackCategory.COMMAND_INJECTION)
    cfg = RiskWeightConfig()
    assert assess_tool_risk(0.56, [f] * 100, cfg) == assess_tool_risk(0.56, [f], cfg)
    assert assess_tool_risk(0.56, [f] * 100, cfg)["effective_score"] == 0.56


def test_distinct_categories_escalate_to_approval_and_are_explainable():
    fs = [finding(AttackCategory.COMMAND_INJECTION), finding(AttackCategory.DATA_EXFILTRATION)]
    result = assess_tool_risk(0.56, fs, RiskWeightConfig())
    assert result["effective_score"] == 0.6093
    assert result["calibrated_probability"] is False
    assert sum(s["contribution"] > 0 for s in result["signals"]) == 1
    assert result == assess_tool_risk(0.56, reversed(fs), RiskWeightConfig())


@pytest.mark.parametrize("raw", [0.0, 0.3, 0.56, 0.79, 0.79999, 0.80, 0.95, 1.0])
@pytest.mark.parametrize("weight", [0.0, 0.20, 1.0])
def test_weights_never_dilute_risk_or_create_soft_only_block(raw, weight):
    fs = [finding(c, raw) for c in AttackCategory]
    result = assess_tool_risk(raw, fs, RiskWeightConfig(default_weight=weight, max_bonus=0.5),
                              force_block=True, requires_hitl=True)
    assert math.isfinite(result["effective_score"])
    assert result["effective_score"] >= raw
    if raw < 0.80:
        assert result["effective_score"] < 0.80
    assert result["force_block"] and result["requires_hitl"]


def test_disabled_and_zero_weights_preserve_raw_score():
    fs = [finding(c) for c in AttackCategory]
    assert assess_tool_risk(0.56, fs, RiskWeightConfig(enabled=False))["effective_score"] == 0.56
    assert assess_tool_risk(0.56, fs, RiskWeightConfig(default_weight=0))["effective_score"] == 0.56


@pytest.mark.parametrize("cfg", [RiskWeightConfig(enabled=False), RiskWeightConfig(default_weight=0)])
def test_zero_bonus_is_exact_identity_even_with_higher_individual_finding(cfg):
    fs = [finding(AttackCategory.COMMAND_INJECTION, 0.9), finding(AttackCategory.DATA_EXFILTRATION)]
    raw = 0.599999
    result = assess_tool_risk(raw, fs, cfg)
    assert result["raw_score"] == result["effective_score"] == raw
    assert result["applied_bonus"] == 0
    assert all(s["contribution"] == 0 for s in result["signals"])


@pytest.mark.parametrize("updates", [
    {"default_weight": -0.1}, {"default_weight": 1.1}, {"default_weight": float("nan")},
    {"default_weight": float("inf")}, {"max_bonus": float("nan")}, {"max_bonus": 1},
    {"category_weights": {"data_exfiltration": -1}},
    {"category_weights": {"data_exfiltration": float("inf")}},
    {"category_weights": {"misspelled_category": 0.2}}, {"misspelled_option": True},
    {"default_weight": True}, {"default_weight": "0.2"}, {"enabled": "false"},
    {"category_weights": {"data_exfiltration": False}}, {"max_bonus": "0.2"},
])
def test_invalid_weight_policies_rejected(updates):
    with pytest.raises(ValidationError):
        RiskWeightConfig.model_validate(updates)


@pytest.mark.parametrize("force,hitl,score,expected", [
    (True, False, 0.1, Verdict.BLOCK),
    (False, True, 0.1, Verdict.PENDING_APPROVAL),
    (False, False, 0.95, Verdict.BLOCK),
    (False, False, 0.56, Verdict.PENDING_APPROVAL),
])
def test_engine_enforces_floors_and_audits_weights(tmp_path, monkeypatch, force, hitl, score, expected):
    eng = AegisEngine(db_path=tmp_path / "test.db")
    eng.policy_manager.config.swarm = {"enabled": False}
    fs = [finding(AttackCategory.COMMAND_INJECTION, score),
          finding(AttackCategory.DATA_EXFILTRATION, score)]
    monkeypatch.setattr(eng.tool_firewall, "inspect", lambda **kw: (score, fs, False, hitl))
    monkeypatch.setattr(eng.taint_engine, "evaluate_tool_flow", lambda **kw: (0, [], [], force))
    res = eng.inspect_tool_call(ToolCallRequest(session_id="synthetic", tool_name="read_file",
                                              arguments={"file_path": str(tmp_path / "readme.txt")}))
    assert res.verdict == expected
    assert res.risk_assessment["raw_score"] == score
    event = eng.store.list_events(event_type="tool_call")[0]
    assert event.payload["risk_assessment"] == res.risk_assessment
    assert eng.store.get_or_create_session("synthetic").cumulative_risk == round(score * 0.5, 4)
    if expected == Verdict.PENDING_APPROVAL:
        assert res.approval_id is not None


def test_weight_policy_round_trip_and_failed_update_is_atomic(tmp_path):
    eng = AegisEngine(db_path=tmp_path / "test.db")
    manager = eng.policy_manager
    manager.update_policy({"risk_weights": {"category_weights": {"data_exfiltration": 0.4}}})
    manager.update_policy({"risk_weights": {"category_weights": {"command_injection": 0.1}}})
    manager.update_policy({"risk_weights": {"max_bonus": 0.1}})
    assert manager.config.risk_weights.category_weights["data_exfiltration"] == 0.4
    assert manager.config.risk_weights.category_weights["command_injection"] == 0.1
    original = manager.config.model_dump(mode="json")
    with pytest.raises(ValidationError):
        manager.update_policy({"risk_weights": {"default_weight": float("nan")}})
    assert manager.config.model_dump(mode="json") == original
    path = tmp_path / "policy.yaml"
    manager.save_to_disk(path)
    from aegis.policies.manager import PolicyManager
    assert PolicyManager(path).config.risk_weights == manager.config.risk_weights
