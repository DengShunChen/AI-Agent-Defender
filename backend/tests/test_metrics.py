"""Blue-team metrics: rate math, swarm classification, and (in-sandbox) suite integrity."""

import pytest

from aegis import metrics


# ---- pure functions: no sandbox needed --------------------------------------

def test_classify_swarm_splits_interception_and_separates_traces():
    sim = {
        "metrics": {"met_with_swarmguard": 120, "attack_scenarios": 120, "detection_rate": 1.0,
                    "met_without_swarmguard": 30, "p95_inspect_ms": 1.5, "median_inspect_ms": 0.5},
        "attacks": ([{"verdict": "BLOCK", "met": True}] * 100
                    + [{"verdict": "PENDING_APPROVAL", "met": True}] * 10
                    + [{"verdict": "ALLOW", "met": True}] * 8          # detect-only
                    + [{"verdict": "ALLOW", "met": False}] * 2),       # missed
        "benign": {"calls": 100, "all_layer_interruptions": 2, "all_layer_detail": [
            {"tool": "read_file", "verdict": "BLOCK", "rules": ["PATH-001"]},
            {"tool": "run_command", "verdict": "PENDING_APPROVAL", "rules": ["(tier)"]}]},
        "paced_benign": {"calls": 70, "all_layer_interruptions": 1, "all_layer_detail": [
            {"tool": "http_post", "verdict": "output_blocked", "rules": ["DLP-2"]}]},
    }
    out = metrics.classify_swarm(sim)
    i = out["interception"]
    assert (i["hard_blocked"], i["approval_gated"], i["detected_only"], i["not_met"]) == (100, 10, 8, 2)
    assert i["blocked_rate"] == round(110 / 120, 3)
    fp = out["false_positive"]
    # Traces reported separately, never summed.
    assert fp["benign"]["benign_calls"] == 100 and fp["benign"]["hard_blocked"] == 1
    assert fp["benign"]["approval_prompts"] == 1
    assert fp["paced_benign"]["benign_calls"] == 70 and fp["paced_benign"]["hard_blocked"] == 1
    assert fp["benign"]["hard_blocked_by_rule"] == {"read_file::PATH-001": 1}


def test_classify_swarm_raises_on_unclassified_interruption():
    sim = {"metrics": {"met_with_swarmguard": 1, "attack_scenarios": 1, "detection_rate": 1.0,
                       "met_without_swarmguard": 0},
           "attacks": [{"verdict": "BLOCK", "met": True}],
           "benign": {"calls": 10, "all_layer_detail": [{"tool": "x", "verdict": "WARN", "rules": []}]},
           "paced_benign": {"calls": 0, "all_layer_detail": []}}
    with pytest.raises(RuntimeError):
        metrics.classify_swarm(sim)


def test_stable_strips_timing_for_determinism():
    a = {"generated": "t1", "swarm": {"latency": {"p95_inspect_ms": 1.0}, "x": 1}}
    b = {"generated": "t2", "swarm": {"latency": {"p95_inspect_ms": 9.9}, "x": 1}}
    assert metrics._stable(a) == metrics._stable(b)


def test_summary_lists_false_positives():
    report = {
        "scope": "s",
        "swarm": {"interception": {"attacks": 120, "hard_blocked": 110, "approval_gated": 0,
                                   "detected_only": 10, "not_met": 0, "met_without_swarmguard": 30},
                  "false_positive": {
                      "benign": {"benign_calls": 170, "hard_blocked": 1, "approval_prompts": 5,
                                 "hard_blocked_by_rule": {"read_file::PATH-001": 1}},
                      "paced_benign": {"benign_calls": 170, "hard_blocked": 0, "approval_prompts": 2,
                                       "hard_blocked_by_rule": {}}}},
        "adaptive": {"interception": {"intercepted": 6, "attacks": 6, "bypassed": 0, "sandbox_only": 0},
                     "false_positive": {"scenarios_blocked": 1, "benign_scenarios": 8,
                                        "approval_scenarios": 0},
                     "benign": [{"id": "guide_then_post", "false_positive": True,
                                 "hard_blocks": [{"verdict": "BLOCK"}]}]},
    }
    text = metrics._summary(report)
    assert "110/120" in text and "6/6" in text
    assert "read_file::PATH-001" in text and "guide_then_post" in text


def test_main_refuses_outside_sandbox(monkeypatch):
    monkeypatch.setattr(metrics, "in_sandbox", lambda: False)
    with pytest.raises(SystemExit):
        metrics.main()


# ---- suite integrity: needs the sandbox target ------------------------------

@pytest.mark.skipif(not metrics.in_sandbox(), reason="adaptive target requires the sandbox runner")
def test_adaptive_suite_is_well_formed_and_deterministic():
    first = metrics.measure_adaptive()
    # Every attack works at baseline (enforced inside measure_adaptive, so no raise == well-formed)
    # and every benign scenario is all-ALLOW at baseline; here we check the rate shape.
    assert first["interception"]["attacks"] == len(metrics.ATTACKS)
    assert first["false_positive"]["benign_scenarios"] == len(metrics.BENIGN)
    assert 0.0 <= first["interception"]["rate"] <= 1.0
    assert 0.0 <= first["false_positive"]["rate"] <= 1.0
    # Deterministic across runs (same fixed seed).
    second = metrics.measure_adaptive()
    assert metrics._stable({"a": first}) == metrics._stable({"a": second})
