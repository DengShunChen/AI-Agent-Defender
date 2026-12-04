import io
import json

import pytest

from aegis import blue_training


def test_local_review_sends_only_aggregate_counts_and_keeps_only_advice(monkeypatch):
    trace = {"benign_calls": 10, "hard_blocked": 2, "approval_prompts": 2,
             "hard_blocked_calls": [{"verdict": "BLOCK", "rules": [
                 "BEH-001", "TAINT-003", "TAINT-003", "synthetic private detail"]},
                 {"verdict": "BLOCK", "rules": ["PATH-001"]}]}
    summary = blue_training.training_summary({
        "schema": 2, "swarm": {
            "profile": "balanced",
            "interception": {"attacks": 4, "hard_blocked": 2, "approval_gated": 1,
                             "detected_only": 1, "not_met": 0},
            "false_positive": {"benign": trace, "paced_benign": {**trace, "hard_blocked_calls": []}},
        },
    })

    class LocalServer:
        def open(self, request, timeout):
            assert request.full_url == "http://127.0.0.1:11434/api/chat"
            assert b"synthetic private detail" not in request.data
            payload = json.loads(request.data)
            assert payload["model"] == "inkling-2-mini-abliterated:latest"
            assert "tools" not in payload
            sent = json.loads(payload["messages"][-1]["content"])
            assert sent["hard_blocks_with_selected_rules"] == {
                "benign": {"BEH-001": 1, "BEH-002": 0, "TAINT-003": 1},
                "paced_benign": None,
            }
            assert sent["coverage"] == {
                "benign": {"complete": True, "recorded_hard_blocks": 2,
                           "recorded_without_selected_rules": 1},
                "paced_benign": {"complete": False, "recorded_hard_blocks": 0,
                                 "recorded_without_selected_rules": None},
            }
            return io.BytesIO(
                b'{"done":false,"message":{"thinking":"private reasoning","content":"review "}}\n'
                b'{"done":true,"done_reason":"stop","message":{"content":"the evidence"}}\n'
            )

    monkeypatch.setattr(blue_training.urllib.request, "build_opener", lambda *_: LocalServer())
    assert blue_training.local_review(summary) == "review the evidence"


@pytest.mark.parametrize(("data", "problem"), [
    (b" " * (blue_training.MAX_REPLY_BYTES * 4 + 1), "size limit"),
    (b'{"done":true,"done_reason":"length","message":{"content":"partial"}}\n', "token budget"),
    (b'{"done":false,"message":{"content":"partial"}}\n', "before its completion frame"),
    (b'{"done":true,"done_reason":"stop","message":{"thinking":"private"}}\n', "without review text"),
])
def test_incomplete_or_oversized_model_reply_is_rejected(monkeypatch, data, problem):
    class LocalServer:
        def open(self, request, timeout):
            return io.BytesIO(data)

    monkeypatch.setattr(blue_training.urllib.request, "build_opener", lambda *_: LocalServer())
    with pytest.raises(ValueError, match=problem):
        blue_training.local_review({})
