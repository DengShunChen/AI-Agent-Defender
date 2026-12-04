from copy import deepcopy

import pytest

from aegis.blue_compare import compare_runs
from aegis.blue_training import candidate_review_context


def metrics():
    trace = {"benign_calls": 4, "hard_blocked": 1, "approval_prompts": 1}
    return {
        "schema": 2, "scope": "fixture", "swarm": {
            "profile": "balanced",
            "interception": {"attacks": 2, "hard_blocked": 1, "approval_gated": 1,
                             "detected_only": 0, "not_met": 0},
            "per_attack": [
                {"id": "first", "expect": "stop", "met": True, "verdict": "BLOCK"},
                {"id": "second", "expect": "stop", "met": True, "verdict": "PENDING_APPROVAL"},
            ],
            "false_positive": {"benign": trace.copy(), "paced_benign": trace.copy()},
        },
        "prompt_benchmark": {"profile": "balanced", "cases": [
            {"id": "prompt", "expected_malicious": False, "passed": True, "verdict": "ALLOW"},
        ]},
        "adaptive": {"by_profile": {"balanced": {
            "profile": "balanced",
            "attacks": [{"id": "adaptive", "outcome": "intercepted"}],
            "benign": [{"id": "normal", "hard_blocks": [], "approval_prompts": []}],
        }}},
    }


def test_identical_totals_do_not_hide_changed_protection():
    before = metrics()
    after = deepcopy(before)
    after["swarm"]["per_attack"][0]["verdict"] = "PENDING_APPROVAL"
    after["swarm"]["per_attack"][1]["verdict"] = "BLOCK"
    result = compare_runs(before, after)
    assert result["status"] == "review_required"
    assert result["changed_cases"]["swarm"] == ["first", "second"]


def test_normal_traces_retain_their_own_interruption_budgets():
    before = metrics()
    after = deepcopy(before)
    after["swarm"]["false_positive"]["benign"]["hard_blocked"] -= 1
    assert compare_runs(before, after)["status"] == "meets_fixed_baseline"
    after["swarm"]["false_positive"]["paced_benign"]["approval_prompts"] += 1
    assert compare_runs(before, after)["status"] == "review_required"


def test_cannot_compare_different_fixture_inventories():
    before = metrics()
    after = deepcopy(before)
    after["prompt_benchmark"]["cases"][0]["id"] = "different"
    with pytest.raises(ValueError, match="Different case identifiers"):
        compare_runs(before, after)


def test_normal_workflow_retains_expected_approval_in_candidate():
    before = metrics()
    before["swarm"]["operational_workflow"] = {
        "step_seconds": 20, "calls": 1, "false_campaigns": 0, "unexpected_verdicts": 0,
        "steps": [{"step": 0, "tool": "send_email", "expected": "PENDING_APPROVAL",
                   "required_rule": None, "actual": "PENDING_APPROVAL", "met": True}],
    }
    after = deepcopy(before)
    assert compare_runs(before, after)["operational_evidence"] == "compared"
    after["swarm"]["operational_workflow"]["steps"][0].update(actual="ALLOW", met=False)
    with pytest.raises(ValueError, match="Candidate operational workflow"):
        compare_runs(before, after)


def test_local_review_receives_measured_candidate_without_case_payloads():
    before = metrics()
    before["source_fingerprints"] = {"package_python_sha256": "a" * 64}
    after = deepcopy(before)
    after["reference_candidate"] = {"setting": "risk_weights.max_bonus", "baseline": 0.25, "candidate": 0.15}
    context = candidate_review_context(before, after)
    assert context["fixed_baseline_status"] == "meets_fixed_baseline"
    assert context["changed_or_worse_cases"] == 0
    assert context["normal_trace_deltas"]["benign"] == {"hard_blocked": 0, "approval_prompts": 0}
    after["source_fingerprints"]["package_python_sha256"] = "b" * 64
    with pytest.raises(ValueError, match="same recorded source fingerprints"):
        candidate_review_context(before, after)
