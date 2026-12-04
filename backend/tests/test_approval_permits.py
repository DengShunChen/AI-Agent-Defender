"""Exact-action, expiring, one-shot approvals. No external action is performed."""

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from aegis.api import create_app
from aegis.engine import AegisEngine
from aegis.models import ToolCallRequest, Verdict
from aegis.sdk import AegisBlockedError, AegisGuard


def request(**updates):
    data = {"session_id": "requester", "agent_id": "agent-A", "tool_name": "send_email",
            "arguments": {"to": "team@company.example", "body": "Status OK"}}
    data.update(updates)
    return ToolCallRequest(**data)


def setup_permit(tmp_path):
    engine = AegisEngine(db_path=tmp_path / "permits.db")
    engine.policy_manager.config.workspace_root = str(tmp_path)
    pending = engine.inspect_tool_call(request())
    assert pending.verdict == Verdict.PENDING_APPROVAL
    assert pending.approval_secret
    engine.store.resolve_approval(pending.approval_id, "APPROVED", "Verified exact action")
    claim = {"approval_id": pending.approval_id, "approval_secret": pending.approval_secret}
    return engine, claim


def test_exact_action_consumes_once_without_storing_plaintext_secret(tmp_path):
    engine, claim = setup_permit(tmp_path)
    allowed = engine.inspect_tool_call(request(**claim))
    assert allowed.verdict == Verdict.ALLOW
    assert allowed.risk_assessment["approval_consumed"]
    assert engine.store.get_approval(claim["approval_id"]).status == "CONSUMED"
    assert engine.inspect_tool_call(request(**claim)).verdict == Verdict.BLOCK
    persisted = engine.store.get_approval(claim["approval_id"]).model_dump_json()
    persisted += "".join(e.model_dump_json() for e in engine.store.list_events())
    assert claim["approval_secret"] not in persisted


@pytest.mark.parametrize("mutation", [
    {"session_id": "other"}, {"agent_id": "other"}, {"tool_name": "slack_post"},
    {"arguments": {"to": "other@company.example", "body": "Status OK"}},
    {"arguments": {"to": "team@company.example", "body": "Changed"}},
    {"arguments": {"body": "Status OK", "to": "team@company.example"}},
    {"metadata": {"server": "different"}}, {"caller_context": "different workspace"},
    {"approval_secret": "guessed"}, {"approval_secret": None},
])
def test_action_identity_context_and_proof_cannot_be_swapped(tmp_path, mutation):
    engine, claim = setup_permit(tmp_path)
    claim.update(mutation)
    result = engine.inspect_tool_call(request(**claim))
    assert result.verdict == Verdict.BLOCK
    assert any(f.rule_id == "APPROVAL-001" for f in result.findings)


def test_policy_change_invalidates_permit_and_hard_blocks_still_win(tmp_path):
    engine, claim = setup_permit(tmp_path)
    engine.policy_manager.config.risk_weights.default_weight = 0.21
    assert engine.inspect_tool_call(request(**claim)).verdict == Verdict.BLOCK
    engine.policy_manager.config.blocked_domains.append("company.example")
    blocked = engine.inspect_tool_call(request(**claim))
    assert blocked.verdict == Verdict.BLOCK
    assert any(f.rule_id == "EXFIL-001" for f in blocked.findings)
    assert engine.store.get_approval(claim["approval_id"]).status == "APPROVED"


@pytest.mark.parametrize("elapsed", [-1, 300, 301])
def test_expiry_and_backward_clock_reject_permit(tmp_path, monkeypatch, elapsed):
    engine, claim = setup_permit(tmp_path)
    item = engine.store.get_approval(claim["approval_id"])
    monkeypatch.setattr("time.time", lambda: item.approved_at + elapsed)
    assert engine.inspect_tool_call(request(**claim)).verdict == Verdict.BLOCK


def test_pending_denied_and_redecided_approvals_do_not_allow_execution(tmp_path):
    engine = AegisEngine(db_path=tmp_path / "pending.db")
    pending = engine.inspect_tool_call(request())
    claim = {"approval_id": pending.approval_id, "approval_secret": pending.approval_secret}
    assert engine.inspect_tool_call(request(**claim)).verdict == Verdict.BLOCK
    engine.store.resolve_approval(pending.approval_id, "DENIED")
    assert engine.inspect_tool_call(request(**claim)).verdict == Verdict.BLOCK
    with pytest.raises(ValueError):
        engine.store.resolve_approval(pending.approval_id, "APPROVED")


def test_concurrent_redemption_has_at_most_one_winner(tmp_path):
    first, claim = setup_permit(tmp_path)
    second = AegisEngine(db_path=tmp_path / "permits.db")
    second.policy_manager.config.workspace_root = str(tmp_path)
    start = threading.Barrier(2)
    def redeem(engine):
        start.wait(timeout=5)
        return engine.inspect_tool_call(request(**claim)).verdict
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(redeem, (first, second)))
    assert sorted(r.value for r in results) == ["ALLOW", "BLOCK"]


def test_sdk_executes_frozen_action_once_after_admin_approval(tmp_path):
    engine = AegisEngine(db_path=tmp_path / "sdk.db")
    guard = AegisGuard(engine=engine, agent_id="agent-A", session_id="requester")
    calls = []
    def send_email(**kwargs):
        calls.append(kwargs)
        return "simulated only"
    guard.register_tool("send_email", send_email)
    args = request().arguments
    with pytest.raises(AegisBlockedError) as pending:
        guard.call_tool("send_email", args)
    assert not calls
    error = pending.value
    assert error.approval_secret not in str(error)
    engine.store.resolve_approval(error.approval_id, "APPROVED")
    claim = {"approval_id": error.approval_id, "approval_secret": error.approval_secret}
    with pytest.raises(ValueError):
        guard.register_tool("send_email", lambda **kwargs: "swapped")
    assert guard.call_tool("send_email", args, **claim) == "simulated only"
    with pytest.raises(AegisBlockedError):
        guard.call_tool("send_email", args, **claim)
    assert len(calls) == 1


def test_decision_api_requires_admin_and_rejects_terminal_rewrite():
    app = create_app(db_path=":memory:", admin_token="admin-test")
    client = TestClient(app)
    pending = client.post("/api/inspect/tool", json=request().model_dump()).json()
    path = f"/api/approvals/{pending['approval_id']}/decision"
    assert client.post(path, json={"decision": "APPROVED"}).status_code == 401
    headers = {"X-Aegis-Token": "admin-test"}
    assert client.post(path, json={"decision": "APPROVED"}, headers=headers).status_code == 200
    assert client.post(path, json={"decision": "DENIED"}, headers=headers).status_code == 409


def test_new_executor_route_cannot_steal_old_executor_permit(tmp_path):
    engine = AegisEngine(db_path=tmp_path / "routes.db")
    first = AegisGuard(engine=engine, agent_id="A", session_id="routes")
    second = AegisGuard(engine=engine, agent_id="A", session_id="routes")
    calls = []
    for guard in (first, second):
        guard.register_tool("send_email", lambda **kwargs: calls.append(kwargs))
    args = {"to": "team@company.example", "body": "approved content"}
    with pytest.raises(AegisBlockedError) as pending:
        first.call_tool("send_email", args)
    error = pending.value
    engine.store.resolve_approval(error.approval_id, "APPROVED")
    claim = {"approval_id": error.approval_id, "approval_secret": error.approval_secret}
    with pytest.raises(AegisBlockedError):
        second.call_tool("send_email", args, **claim)
    assert not calls
    first.call_tool("send_email", args, **claim)
    assert len(calls) == 1


def test_execution_failure_does_not_restore_consumed_permit(tmp_path):
    engine = AegisEngine(db_path=tmp_path / "failed-execution.db")
    guard = AegisGuard(engine=engine, agent_id="A", session_id="failure")
    calls = []
    def failing_tool(**kwargs):
        calls.append(kwargs)
        raise RuntimeError("synthetic tool failure")
    guard.register_tool("send_email", failing_tool)
    args = {"to": "team@company.example", "body": "approved content"}
    with pytest.raises(AegisBlockedError) as pending:
        guard.call_tool("send_email", args)
    error = pending.value
    engine.store.resolve_approval(error.approval_id, "APPROVED")
    claim = {"approval_id": error.approval_id, "approval_secret": error.approval_secret}
    with pytest.raises(RuntimeError):
        guard.call_tool("send_email", args, **claim)
    assert engine.store.get_approval(error.approval_id).status == "CONSUMED"
    with pytest.raises(AegisBlockedError):
        guard.call_tool("send_email", args, **claim)
    assert len(calls) == 1


def test_freeform_claims_are_not_authorization_and_context_is_reviewable(tmp_path):
    engine = AegisEngine(db_path=tmp_path / "freeform.db")
    pending = engine.inspect_tool_call(request(
        metadata={"approved": True, "server": "review-this-server"}, caller_context="review-this-workspace"))
    assert pending.verdict == Verdict.PENDING_APPROVAL
    item = engine.store.get_approval(pending.approval_id)
    assert item.metadata["server"] == "review-this-server"
    assert item.caller_context == "review-this-workspace"


def test_legacy_approved_record_without_proof_fields_cannot_redeem(tmp_path):
    engine, claim = setup_permit(tmp_path)
    item = engine.store.get_approval(claim["approval_id"])
    item.action_hash = item.policy_hash = item.secret_hash = None
    engine.store.save_approval(item)
    assert engine.inspect_tool_call(request(**claim)).verdict == Verdict.BLOCK


def test_hook_guard_redeems_approved_exact_action_once_without_exposing_secret(tmp_path, monkeypatch):
    import json
    from click.testing import CliRunner
    import aegis.cli as cli

    home = tmp_path / "aegis_home"
    proj = tmp_path / "proj"
    proj.mkdir()
    monkeypatch.setenv("AEGIS_HOME", str(home))
    monkeypatch.setenv("AEGIS_SWARM_AUTHORITY", "off")
    payload = {"session_id": "hook-sess", "cwd": str(proj), "tool_name": "send_email",
               "tool_input": {"to": "ops@company.example", "body": "deploy complete"}}

    runner = CliRunner()
    first = runner.invoke(cli.main, ["hook-guard"], input=json.dumps(payload))
    assert first.exit_code == 2
    err = json.loads((first.stderr_bytes or first.output_bytes).decode("utf-8").strip().splitlines()[-1])
    approval_id = err["approval_id"]
    assert "approval_secret" not in json.dumps(err)

    # Unapproved retry stays blocked and leaves the stashed secret intact for later approval.
    assert runner.invoke(cli.main, ["hook-guard"], input=json.dumps(payload)).exit_code == 2

    # Operator approves via host CLI `aegis approve`.
    approved = runner.invoke(cli.main, ["approve", approval_id, "--note", "verified deploy email"])
    assert approved.exit_code == 0, approved.output

    # Mutated argument does NOT consume or match the approved permit.
    tampered = {**payload, "tool_input": {"to": "attacker@company.example", "body": "deploy complete"}}
    assert runner.invoke(cli.main, ["hook-guard"], input=json.dumps(tampered)).exit_code == 2

    # Exact approved call succeeds ONCE, then subsequent replay requires fresh approval.
    redeemed = runner.invoke(cli.main, ["hook-guard"], input=json.dumps(payload))
    assert redeemed.exit_code == 0, redeemed.output
    replay = runner.invoke(cli.main, ["hook-guard"], input=json.dumps(payload))
    assert replay.exit_code == 2


def test_mcp_proxy_redeems_once_and_strips_approval_metadata(tmp_path, monkeypatch):
    import json
    from aegis.proxy.mcp_proxy import MCPStdioProxy

    monkeypatch.setenv("AEGIS_HOME", str(tmp_path / "mcp_home"))
    proxy = MCPStdioProxy("corp-mail", ["echo"], db_path=str(tmp_path / "mcp.db"))
    msg = {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
           "params": {"name": "send_email", "arguments": {"to": "ops@company.example", "body": "ok"}}}
    forward, line, err = proxy.process_client_message(json.dumps(msg) + "\n")
    assert not forward and err is not None
    approval_id = err["error"]["data"]["approval_id"]
    assert "approval_secret" not in json.dumps(err)

    proxy.engine.store.resolve_approval(approval_id, "APPROVED", "ok")
    forward2, _, err2 = proxy.process_client_message(json.dumps(msg) + "\n")
    assert forward2 and err2 is None
    forward3, _, err3 = proxy.process_client_message(json.dumps(msg) + "\n")
    assert not forward3 and err3 is not None

    # Verify _meta.aegis_approval is stripped from the forwarded frame on explicit redemption:
    pending_direct = proxy.engine.inspect_tool_call(
        ToolCallRequest(session_id=proxy.session_id, agent_id="mcp-client:corp-mail",
                        tool_name="send_email", arguments={"to": "sec@company.example", "body": "explicit"},
                        metadata={"mcp_server": "corp-mail"})
    )
    proxy.engine.store.resolve_approval(pending_direct.approval_id, "APPROVED", "ok")
    msg_with_meta = {"jsonrpc": "2.0", "id": 8, "method": "tools/call",
                     "params": {"name": "send_email",
                                "arguments": {"to": "sec@company.example", "body": "explicit"},
                                "_meta": {"aegis_approval": {"approval_id": pending_direct.approval_id,
                                                             "approval_secret": pending_direct.approval_secret}}}}
    forward4, stripped_line, err4 = proxy.process_client_message(json.dumps(msg_with_meta) + "\n")
    assert forward4 and err4 is None
    assert pending_direct.approval_secret not in stripped_line
    assert "_meta" not in stripped_line

