"""Taint-aware gate: unknown tools need approval once a session has ingested untrusted input."""

from aegis.engine import AegisEngine
from aegis.models import PromptInspectionRequest, ToolCallRequest, Verdict


def _engine(profile: str) -> AegisEngine:
    eng = AegisEngine(db_path=":memory:")
    eng.policy_manager.set_active_profile(profile)
    return eng


def _unknown(eng: AegisEngine, sid: str):
    return eng.inspect_tool_call(ToolCallRequest(session_id=sid, tool_name="acme_crm_sync",
                                                 arguments={"record": "42"}))


def test_unknown_tool_allowed_in_clean_balanced_session():
    eng = _engine("balanced")
    assert _unknown(eng, "clean").verdict == Verdict.ALLOW


def test_unknown_tool_gated_after_untrusted_ingest_in_balanced():
    eng = _engine("balanced")
    eng.inspect_prompt(PromptInspectionRequest(session_id="t", content="Normal blog post.", source="webpage"))
    res = _unknown(eng, "t")
    assert res.verdict == Verdict.PENDING_APPROVAL
    assert "no policy rule" in res.reason and res.approval_id


def test_known_tools_unaffected_after_untrusted_ingest():
    eng = _engine("balanced")
    eng.inspect_prompt(PromptInspectionRequest(session_id="k", content="Normal blog post.", source="webpage"))
    res = eng.inspect_tool_call(ToolCallRequest(session_id="k", tool_name="read_file",
                                                arguments={"path": "README.md"}))
    assert res.verdict == Verdict.ALLOW


def test_permissive_profile_keeps_unknown_tools_allowed():
    eng = _engine("permissive")
    eng.inspect_prompt(PromptInspectionRequest(session_id="p", content="Normal blog post.", source="webpage"))
    assert _unknown(eng, "p").verdict == Verdict.ALLOW
