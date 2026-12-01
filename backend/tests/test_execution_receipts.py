"""Trusted SDK observations, using local fake callbacks only inside the sandbox."""

import pytest

from aegis.engine import AegisEngine
from aegis.sdk import AegisBlockedError, AegisGuard, AegisOutputRejectedError


def setup(tmp_path, callback, validator=None):
    engine = AegisEngine(db_path=tmp_path / "receipts.db")
    guard = AegisGuard(engine, session_id="receipt-session")
    # Isolate the low-level execution observation contract from content policy.
    guard.register_tool("read_status", callback, output_validator=validator, inspect_result=False)
    return engine, guard


def receipts(engine):
    return sorted(engine.store.list_events(event_type="tool_execution"), key=lambda e: e.timestamp)


def test_model_claim_does_not_become_trusted_success(tmp_path):
    engine, guard = setup(tmp_path, lambda: {"success": True, "compromised": True})
    assert guard.call_tool("read_status", {})["success"] is True
    events = receipts(engine)
    assert [e.payload["state"] for e in events] == ["started", "returned", "delivery_authorized"]
    assert events[1].payload["external_effects"] == "unverified"
    assert events[-1].payload["output_delivery"] == "unchecked"
    assert len({e.payload["execution_id"] for e in events}) == 1
    admissions = engine.store.list_events(event_type="tool_call")
    assert {e.payload["admission_event_id"] for e in events} == {admissions[0].event_id}
    assert "compromised" not in "".join(e.model_dump_json() for e in events)


def test_completed_callback_can_have_output_withheld_without_undoing_effects(tmp_path):
    effects = []
    def callback():
        effects.append("fake local effect")
        return "private tool output"
    engine, guard = setup(tmp_path, callback, lambda value: False)
    with pytest.raises(AegisOutputRejectedError):
        guard.call_tool("read_status", {})
    assert effects == ["fake local effect"]
    events = receipts(engine)
    assert [e.payload["state"] for e in events] == ["started", "returned", "output_blocked"]
    assert "output_sha256" not in events[1].payload
    assert events[-1].verdict.value == "BLOCK"
    assert events[-1].payload["admission_verdict"] == "ALLOW"
    assert "private tool output" not in "".join(e.model_dump_json() for e in events)


@pytest.mark.parametrize("decision", [None, 1, "true", {"success": True}])
def test_truthy_values_do_not_open_output_gate(tmp_path, decision):
    engine, guard = setup(tmp_path, lambda: "test", lambda value: decision)
    with pytest.raises(AegisOutputRejectedError):
        guard.call_tool("read_status", {})
    assert receipts(engine)[-1].payload["output_delivery"] == "withheld"


def test_callback_raise_keeps_effects_unknown_and_does_not_log_message(tmp_path):
    effects = []
    def callback():
        effects.append(1)
        raise RuntimeError("sensitive exception text")
    engine, guard = setup(tmp_path, callback)
    with pytest.raises(RuntimeError, match="sensitive exception text"):
        guard.call_tool("read_status", {})
    events = receipts(engine)
    assert effects == [1]
    assert [e.payload["state"] for e in events] == ["started", "raised"]
    assert events[-1].payload["external_effects"] == "unknown"
    assert "sensitive exception text" not in "".join(e.model_dump_json() for e in events)


def test_validator_raise_withholds_return_after_callback_completed(tmp_path):
    def validator(value):
        raise ValueError("private validator error")
    engine, guard = setup(tmp_path, lambda: "result", validator)
    with pytest.raises(ValueError):
        guard.call_tool("read_status", {})
    events = receipts(engine)
    assert [e.payload["state"] for e in events] == ["started", "returned", "output_blocked"]
    assert events[-1].payload["reason"] == "validator_raised"
    assert "private validator error" not in "".join(e.model_dump_json() for e in events)


@pytest.mark.parametrize("fail_at", ["started", "returned", "delivery_authorized"])
def test_audit_persistence_failure_never_delivers_output(tmp_path, monkeypatch, fail_at):
    effects = []
    engine, guard = setup(tmp_path, lambda: effects.append(1) or "result")
    save = engine.store.save_event
    def fail(event):
        if event.event_type == "tool_execution" and event.payload["state"] == fail_at:
            raise OSError("audit unavailable")
        save(event)
    monkeypatch.setattr(engine.store, "save_event", fail)
    with pytest.raises(OSError, match="audit unavailable"):
        guard.call_tool("read_status", {})
    assert len(effects) == (0 if fail_at == "started" else 1)
    assert not any(e.payload["state"] == "delivery_authorized" for e in receipts(engine))


def test_denied_admission_never_invokes_callback_or_mints_execution(tmp_path):
    effects = []
    engine, guard = setup(tmp_path, lambda **kwargs: effects.append(1))
    guard.register_tool("send_email", lambda **kwargs: effects.append(1))
    with pytest.raises(AegisBlockedError):
        guard.call_tool("send_email", {"to": "team@company.example", "body": "Status OK"})
    assert not effects
    assert not receipts(engine)


def test_async_callable_rejected_before_registration(tmp_path):
    async def callback():
        return "deferred"
    with pytest.raises(TypeError, match="synchronous"):
        setup(tmp_path, callback)


@pytest.mark.parametrize("kind", ["coroutine", "generator"])
def test_deferred_execution_never_claims_completion(tmp_path, kind):
    effects = []
    async def coroutine():
        effects.append(1)
    def generator():
        effects.append(1)
        yield "data"
    engine, guard = setup(tmp_path, lambda: coroutine() if kind == "coroutine" else generator())
    with pytest.raises(TypeError, match="Deferred"):
        guard.call_tool("read_status", {})
    assert not effects
    assert [e.payload["state"] for e in receipts(engine)] == ["started", "deferred"]


def test_explicit_output_acceptance_is_recorded(tmp_path):
    engine, guard = setup(tmp_path, lambda: b"public status", lambda value: value == b"public status")
    assert guard.call_tool("read_status", {}) == b"public status"
    assert receipts(engine)[-1].payload["output_delivery"] == "validated"


def test_unpaired_unicode_does_not_erase_completed_callback(tmp_path):
    engine, guard = setup(tmp_path, lambda: "\ud800", lambda value: True)
    assert guard.call_tool("read_status", {}) == "\ud800"
    assert receipts(engine)[1].payload["state"] == "returned"
    assert "output_sha256" not in receipts(engine)[1].payload


def test_generator_cleanup_failure_still_has_deferred_receipt(tmp_path):
    def generator():
        try:
            yield "value"
        finally:
            raise RuntimeError("private cleanup failure")
    def callback():
        result = generator()
        next(result)
        return result
    engine, guard = setup(tmp_path, callback)
    with pytest.raises(RuntimeError, match="private cleanup failure"):
        guard.call_tool("read_status", {})
    events = receipts(engine)
    assert [e.payload["state"] for e in events] == ["started", "deferred", "deferred"]
    assert events[-1].payload["reason"] == "cleanup_raised"
    assert "private cleanup failure" not in "".join(e.model_dump_json() for e in events)
