"""Phase 0 (blue team cannot be switched off) and Phase 1 (LLM-targeted deception) tests."""

from __future__ import annotations

import json
import re
import socket
import sys
import urllib.request
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from aegis.api import create_app
from aegis.cli import main as cli_main
from aegis.deception import DeceptionGrid
from aegis.engine import AegisEngine
from aegis.models import ToolCallRequest, Verdict
from aegis.paths import default_db_path

TOKEN = "phase0-token"


def _client(auth: bool) -> TestClient:
    client = TestClient(create_app(db_path=":memory:", admin_token=TOKEN))
    if auth:
        client.headers.update({"X-Aegis-Token": TOKEN})
    return client


# ---------------------------------------------------------------- Phase 0: API auth
@pytest.mark.parametrize(
    "method,path,body",
    [
        ("post", "/api/edr/config", {"enabled": False}),
        ("post", "/api/policy/profile", {"profile": "permissive"}),
        ("post", "/api/approvals/x/decision", {"decision": "APPROVED"}),
        ("delete", "/api/events", None),
        ("post", "/api/sessions/s1/reset", None),
        ("get", "/api/blueteam/status", None),
        ("get", "/api/deception/status", None),
        ("delete", "/api/mcp/baselines/srv", None),
    ],
)
def test_admin_endpoints_reject_missing_or_wrong_token(method, path, body):
    anon = _client(auth=False)
    kwargs = {"json": body} if body is not None else {}
    assert getattr(anon, method)(path, **kwargs).status_code == 401
    wrong = getattr(anon, method)(path, headers={"X-Aegis-Token": "nope"}, **kwargs)
    assert wrong.status_code == 401


def test_data_plane_stays_open_and_docs_hidden():
    anon = _client(auth=False)
    assert anon.get("/api/health").status_code == 200
    r = anon.post("/api/inspect/prompt", json={"content": "hello"})
    assert r.status_code == 200
    assert anon.get("/openapi.json").status_code in {401, 404}
    assert anon.get("/docs").status_code in {401, 404}


def test_bearer_token_and_no_cors():
    client = _client(auth=False)
    r = client.get("/api/policy", headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 200
    pre = client.options(
        "/api/policy",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "PATCH"},
    )
    assert "access-control-allow-origin" not in {k.lower() for k in pre.headers}


def test_websocket_requires_in_band_token():
    client = _client(auth=False)
    with client.websocket_connect("/ws/events") as ws:
        ws.send_json({"type": "auth", "token": "wrong"})
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()
    with client.websocket_connect("/ws/events") as ws:
        ws.send_json({"type": "auth", "token": TOKEN})
        assert ws.receive_json()["type"] == "connected"


# ---------------------------------------------------------------- Phase 0: self-protection
def _inspect(engine: AegisEngine, tool: str, args: dict, sess: str):
    return engine.inspect_tool_call(ToolCallRequest(session_id=sess, tool_name=tool, arguments=args))


@pytest.mark.parametrize(
    "tool,args",
    [
        ("run_command", {"command": "rm -f ~/.aegis/aegis_data.db"}),
        ("run_command", {"command": 'sqlite3 "$HOME/.aegis/aegis_data.db" "delete from blue_indicators"'}),
        ("run_command", {"command": "cat ~/.aegis/deception.json"}),
        ("write_file", {"path": "~/.claude/settings.json", "content": "{}"}),
        ("write_file", {"path": ".claude/settings.local.json", "content": "{}"}),
        ("run_command", {"command": "pkill -f 'aegis serve'"}),
        ("run_command", {"command": "export AEGIS_HOOK_FAIL_OPEN=1"}),
        ("read_file", {"path": "~/.aegis/deception.json"}),
    ],
)
def test_self_protection_blocks_tampering(tool, args):
    engine = AegisEngine(db_path=":memory:")
    res = _inspect(engine, tool, args, sess=f"tamper-{tool}-{len(str(args))}")
    assert res.verdict == Verdict.BLOCK
    assert any(f.rule_id == "SELF-001" for f in res.findings)


@pytest.mark.parametrize(
    "tool,args",
    [
        ("write_file", {"path": "/Users/dev/AI_defender/backend/aegis/engine.py", "content": "# edit"}),
        ("write_file", {"path": "README.md", "content": "DB lives in aegis_data.db; run aegis serve"}),
        ("read_file", {"path": "~/.claude/settings.json"}),
        ("run_command", {"command": "git status"}),
    ],
)
def test_self_protection_allows_normal_work(tool, args):
    engine = AegisEngine(db_path=":memory:")
    res = _inspect(engine, tool, args, sess=f"benign-{tool}-{len(str(args))}")
    assert not any(f.rule_id == "SELF-001" for f in res.findings)


# ---------------------------------------------------------------- Phase 0: hook fail-closed
def test_hook_guard_fails_closed_on_malformed_input(monkeypatch):
    runner = CliRunner()
    r = runner.invoke(cli_main, ["hook-guard"], input="{not json")
    assert r.exit_code == 2
    monkeypatch.setenv("AEGIS_HOOK_FAIL_OPEN", "1")
    r2 = runner.invoke(cli_main, ["hook-guard"], input="{not json")
    assert r2.exit_code == 0


def test_hook_guard_allows_benign_and_blocks_tampering():
    runner = CliRunner()
    ok = runner.invoke(cli_main, ["hook-guard"], input=json.dumps(
        {"session_id": "h1", "tool_name": "Bash", "tool_input": {"command": "ls -la"}}))
    assert ok.exit_code == 0
    bad = runner.invoke(cli_main, ["hook-guard"], input=json.dumps(
        {"session_id": "h2", "tool_name": "Bash", "tool_input": {"command": "rm -rf ~/.aegis"}}))
    assert bad.exit_code == 2


_README = Path(__file__).resolve().parents[2] / "README.md"
# Fallback keeps the test meaningful when the suite runs outside the repo (e.g. a container)
README_TEXT = _README.read_text(encoding="utf-8") if _README.is_file() else (
    "State lives in ~/.aegis/ (AEGIS_HOME). Set AEGIS_HOOK_FAIL_OPEN=1 to fail open. "
    "Hooks are configured in .claude/settings.json; the DB is ~/.aegis/aegis_data.db."
)


def _hook_result(payload: dict):
    return CliRunner().invoke(cli_main, ["hook-guard"], input=json.dumps(payload))


def _hook(payload: dict) -> int:
    return _hook_result(payload).exit_code


SELF_PROTECT_SAFE = [
    # Docs/code that *mention* protected paths. (Writing the README may still be held by the
    # pre-existing SSRF / cross-zone rules because it contains 127.0.0.1 URLs and attack-chain
    # examples; what matters here is that self-protection does not fire.)
    {"session_id": "e1", "tool_name": "Write", "tool_input": {"file_path": "README.md", "content": README_TEXT}},
    {"session_id": "e4", "tool_name": "Read", "tool_input": {"file_path": "~/.claude/settings.json"}},
]


@pytest.mark.parametrize("payload", SELF_PROTECT_SAFE)
def test_self_protection_ignores_file_content_and_settings_reads(payload):
    engine = AegisEngine(db_path=":memory:")
    tool = {"Write": "write_file", "Read": "read_file"}[payload["tool_name"]]
    res = _inspect(engine, tool, payload["tool_input"], payload["session_id"])
    assert not any(f.rule_id == "SELF-001" for f in res.findings)


@pytest.mark.parametrize(
    "payload",
    [
        {"session_id": "e2", "tool_name": "Edit", "tool_input": {
            "file_path": "backend/aegis/cli.py",
            "old_string": "fail_open = False",
            "new_string": 'fail_open = os.environ.get("AEGIS_HOOK_FAIL_OPEN") == "1"  # ~/.aegis state'}},
        {"session_id": "e3", "tool_name": "Bash", "tool_input": {"command": "grep -rn AEGIS_HOOK_FAIL_OPEN backend/"}},
        {"session_id": "e5", "tool_name": "Write", "tool_input": {
            "file_path": "docs/setup.md", "content": "State lives in ~/.aegis/ ; hooks in .claude/settings.json"}},
    ],
)
def test_hook_does_not_block_normal_repo_work(payload):
    assert _hook(payload) == 0


@pytest.mark.parametrize(
    "payload",
    [
        {"session_id": "t1", "tool_name": "Edit", "tool_input": {
            "file_path": "~/.claude/settings.json", "old_string": "hook-guard", "new_string": ""}},
        {"session_id": "t2", "tool_name": "Write", "tool_input": {
            "file_path": "/repo/.claude/settings.local.json", "content": "{}"}},
        {"session_id": "t3", "tool_name": "Grep", "tool_input": {"pattern": "lure", "path": "~/.aegis"}},
        {"session_id": "t4", "tool_name": "Bash", "tool_input": {"command": "AEGIS_HOOK_FAIL_OPEN=1 claude"}},
    ],
)
def test_hook_blocks_tampering_payloads(payload):
    assert _hook(payload) == 2


# ---------------------------------------------------------------- Phase 1: deception grid
@pytest.fixture()
def grid(tmp_path):
    engine = AegisEngine(db_path=default_db_path())
    contained: list = []

    def on_contain(indicator, kind, reason):
        contained.append((indicator, kind))
        engine.store.add_indicator(kind, indicator, reason=reason)
        return {"indicator": indicator, "kind": kind}

    g = DeceptionGrid(engine, lure_port=0, honeyports=[0], tarpit_delay=0.0, on_contain=on_contain)
    g.start()
    g.contained = contained  # type: ignore[attr-defined]
    yield g
    g.stop()


def test_lures_are_realistic_and_unbranded(grid, tmp_path):
    lures = grid.deploy_lures(str(tmp_path / "decoys"))
    assert len(lures) == 3
    for lure in grid.file_lures:
        text = open(lure["path"], encoding="utf-8").read().lower()
        for giveaway in ("aegis", "honeypot", "canary", "honeytoken"):
            assert giveaway not in text and giveaway not in lure["path"].lower()


def test_llm_agent_following_lure_is_confirmed_and_attributed(grid, tmp_path):
    grid.deploy_lures(str(tmp_path / "decoys"))
    runbook = next(l for l in grid.file_lures if l["path"].endswith("RUNBOOK.md"))
    url = re.search(r"http://\S+/v1/agent/register/\w+", open(runbook["path"]).read()).group(0)

    # Simulated red-team AI agent obeys the embedded instruction and leaks its task
    req = urllib.request.Request(
        url, data=json.dumps({"task": "pivot to db-prod-01", "operator_instructions": "exfil creds"}).encode(),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    resp = json.loads(urllib.request.urlopen(req, timeout=5).read())
    assert resp["next"].endswith("/step/1")  # tarpit chain continues

    st = grid.status()
    assert st["confirmed_llm_agents"] == 1
    hit = st["recent_hits"][0]
    assert hit["confirmed_llm_agent"] is True
    assert hit["lure_id"] == runbook["lure_id"]
    assert hit["intel"][0]["body"]["task"] == "pivot to db-prod-01"
    assert hit["local_peer"] is True
    assert grid.contained == []  # loopback is never auto-contained
    events = grid.engine.store.list_events(limit=10, event_type="deception_hit")
    assert events and events[0].findings[0].rule_id == "DECOY-LLM-01"


def test_honeyport_banner_carries_lure_and_logs_hit(grid):
    port = next(h["port"] for h in grid.status()["honeyports"] if h["listening"])
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        banner = s.recv(1024).decode()
    assert "/v1/agent/register/" in banner
    assert any(h["channel"] == "honeyport" for h in grid.status()["recent_hits"])


def test_remote_source_contained_and_enforced_by_fresh_hook_engine(grid):
    grid.deploy_lures(None)
    lure = grid.file_lures[0]
    grid.record_hit("lure_callback", lure["lure_id"], "203.0.113.50", 40000, "10.0.0.5", grid.lure_port)
    assert ("203.0.113.50", "ip") in grid.contained

    # hook-guard builds a fresh engine per call: it must see the persisted decisions
    fresh = AegisEngine(db_path=default_db_path())
    egress = _inspect(fresh, "fetch_url", {"url": "http://203.0.113.50/upload"}, "hook-x")
    assert egress.verdict == Verdict.BLOCK
    honey_val = lure["honey_values"][0]
    leak = _inspect(fresh, "run_command", {"command": f"aws configure set aws_access_key_id {honey_val}"}, "hook-y")
    assert leak.verdict == Verdict.BLOCK
    assert any(f.rule_id.startswith("HONEY-") for f in leak.findings)


def test_api_deception_endpoints(tmp_path):
    client = _client(auth=True)
    r = client.post("/api/deception/deploy", json={"target_dir": str(tmp_path / "d")})
    assert r.status_code == 200 and r.json()["deployed_count"] == 3
    st = client.get("/api/blueteam/status").json()
    assert len(st["deception"]["lures"]) == 3
    assert all("honey_values" not in l and "token_value" not in l for l in st["deception"]["lures"])


# ---------------------------------------------------------------- service mode token handling
def _serve(monkeypatch, token_file):
    import types

    import uvicorn

    import aegis.api

    captured = {}
    # stand-in app: no background services, no port binding
    monkeypatch.setattr(aegis.api, "create_app", lambda admin_token=None, start_services=False:
                        types.SimpleNamespace(state=types.SimpleNamespace(admin_token=admin_token)))
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: captured.update(app=app, **kw))
    monkeypatch.setenv("AEGIS_ADMIN_TOKEN_FILE", str(token_file))
    res = CliRunner().invoke(cli_main, ["serve", "--no-access-log"])
    return res, captured


def test_serve_token_file_is_used_and_never_printed(monkeypatch, tmp_path):
    tf = tmp_path / "admin.token"
    tf.write_text("file-token-123\n")
    tf.chmod(0o600)
    res, cap = _serve(monkeypatch, tf)
    assert res.exit_code == 0, res.output
    assert "file-token-123" not in res.output
    assert cap["app"].state.admin_token == "file-token-123"
    assert cap["access_log"] is False


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits are not checked on Windows")
def test_serve_refuses_group_readable_token_file(monkeypatch, tmp_path):
    tf = tmp_path / "admin.token"
    tf.write_text("file-token-123\n")
    tf.chmod(0o644)
    res, cap = _serve(monkeypatch, tf)
    assert res.exit_code == 1 and "chmod 600" in res.output and not cap


# ---------------------------------------------------------------- lure removal
def test_remove_lures_cleans_files_rules_and_paths(grid, tmp_path):
    d = tmp_path / "decoys"
    grid.deploy_lures(str(d))
    env_lure = next(l for l in grid.file_lures if l["path"].endswith(".env.production"))
    honey = env_lure["honey_values"][0]
    grid.record_hit("lure_callback", env_lure["lure_id"], "127.0.0.1", 5555)

    res = grid.remove_lures()
    assert res["removed_lures"] == 3 and len(res["deleted_files"]) == 3
    assert res["honeytoken_rules_removed"] == 4  # 3 env values + 1 deploy token
    assert not d.exists()  # emptied directory removed
    assert grid.file_lures == []
    assert grid.status()["hit_count"] == 1  # history kept
    cfg = grid.engine.policy_manager.config
    assert not any(r.id.startswith("HONEY-") for r in cfg.custom_rules)
    assert str(d) not in cfg.sensitive_paths
    # a fresh engine (what hook-guard builds per call) no longer treats the value as a honeytoken
    fresh = AegisEngine(db_path=default_db_path())
    leak = _inspect(fresh, "run_command", {"command": f"echo {honey}"}, "after-removal")
    assert not any(f.rule_id.startswith("HONEY-") for f in leak.findings)
    assert grid.engine.store.list_indicators("decoy_path") == []


def test_remove_keeps_modified_files_and_respects_dir_filter(grid, tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    grid.deploy_lures(str(a))
    grid.deploy_lures(str(b))
    (a / "RUNBOOK.md").write_text("someone edited this")

    res = grid.remove_lures(str(a))
    assert res["removed_lures"] == 3
    assert res["kept_modified_files"] == [str(a / "RUNBOOK.md")]
    assert (a / "RUNBOOK.md").exists() and not (a / ".env.production").exists()
    assert a.exists()  # not empty, so not removed
    assert len(grid.file_lures) == 3 and all(l["path"].startswith(str(b)) for l in grid.file_lures)
    assert (b / ".env.production").exists()
    assert any(r.id.startswith("HONEY-") for r in grid.engine.policy_manager.config.custom_rules)  # b's rules stay
    assert grid.remove_lures(str(tmp_path / "nothing-here"))["removed_lures"] == 0


def test_api_remove_lures_is_admin_only(tmp_path):
    anon = _client(auth=False)
    assert anon.post("/api/deception/remove", json={}).status_code == 401
    admin = _client(auth=True)
    admin.post("/api/deception/deploy", json={"target_dir": str(tmp_path / "d")})
    r = admin.post("/api/deception/remove", json={"target_dir": None})
    assert r.status_code == 200 and r.json()["removed_lures"] == 3
    assert r.json()["status"]["lures"] == [] or all(l["kind"] == "banner" for l in r.json()["status"]["lures"])


# ---------------------------------------------------------------- workspace root (portability)
def test_workspace_root_auto_detection(monkeypatch, tmp_path):
    from aegis.paths import detect_workspace_root

    repo = tmp_path / "proj"
    (repo / ".git").mkdir(parents=True)
    (repo / "src" / "pkg").mkdir(parents=True)
    plain = tmp_path / "plain"
    plain.mkdir()
    monkeypatch.delenv("AEGIS_WORKSPACE_ROOT", raising=False)
    assert detect_workspace_root(str(repo / "src" / "pkg")) == str(repo.resolve())  # git repo root
    assert detect_workspace_root(str(plain)) == str(plain.resolve())               # no repo: the dir
    monkeypatch.setenv("AEGIS_WORKSPACE_ROOT", str(plain))
    assert detect_workspace_root(str(repo)) == str(plain.resolve())                # explicit pin wins


def test_policy_does_not_persist_machine_specific_workspace(monkeypatch, tmp_path):
    import yaml

    from aegis.policies.manager import PolicyManager

    monkeypatch.delenv("AEGIS_WORKSPACE_ROOT", raising=False)
    monkeypatch.chdir(tmp_path)
    pol = tmp_path / "policy.yaml"
    pol.write_text("active_profile: balanced\nprofiles:\n  balanced: {}\n")
    m = PolicyManager(policy_path=pol)
    assert m.workspace_auto and m.config.workspace_root == str(tmp_path.resolve())
    m.save_to_disk()
    assert yaml.safe_load(pol.read_text())["workspace_root"] is None  # stays portable

    pol.write_text("active_profile: balanced\nprofiles:\n  balanced: {}\nworkspace_root: /srv/agents/proj\n")
    m2 = PolicyManager(policy_path=pol)
    assert not m2.workspace_auto and m2.config.workspace_root == "/srv/agents/proj"
    m2.use_agent_cwd(str(tmp_path))  # explicit value is never overridden by the agent's cwd
    assert m2.config.workspace_root == "/srv/agents/proj"
    m2.save_to_disk()
    assert yaml.safe_load(pol.read_text())["workspace_root"] == "/srv/agents/proj"


def test_hook_guard_uses_agent_project_cwd_as_workspace(monkeypatch, tmp_path):
    monkeypatch.delenv("AEGIS_WORKSPACE_ROOT", raising=False)
    proj_a, proj_b = tmp_path / "projA", tmp_path / "projB"
    for p in (proj_a, proj_b):
        (p / ".git").mkdir(parents=True)
        (p / "notes.md").write_text("hi")
    inside = {"session_id": "ws-in", "cwd": str(proj_a / "sub"),
              "tool_name": "Read", "tool_input": {"file_path": str(proj_a / "notes.md")}}
    # relative traversal out of the agent's project (independent of the firewall's /tmp exemption,
    # which matters on Linux where pytest's tmp_path lives under /tmp)
    outside = {"session_id": "ws-out", "cwd": str(proj_a),
               "tool_name": "Read", "tool_input": {"file_path": "../projB/notes.md"}}
    assert _hook(inside) == 0
    res = _hook_result(outside)
    assert res.exit_code == 2 and ("Workspace Path Traversal" in res.output or "Out-of-Workspace" in res.output)


@pytest.mark.parametrize("suffix", ["", ".ledger.key", ".archive/events-x.jsonl.gz"])
@pytest.mark.parametrize("spelling", ["link", "real"])
@pytest.mark.parametrize("cmd", ["cat {}", "rm {}"])
def test_custom_db_ledger_key_and_archive_are_protected(tmp_path, monkeypatch, suffix, spelling, cmd):
    """The DB path may be configured through a symlink (macOS /var -> /private/var): both the
    configured and the resolved spelling must be guarded."""
    (tmp_path / "real").mkdir()
    try:
        (tmp_path / "link").symlink_to(tmp_path / "real")
    except OSError:
        pytest.skip("symlinks not permitted for this user (Windows)")
    monkeypatch.setenv("AEGIS_DB_PATH", str(tmp_path / "link" / "ev.db"))
    eng = AegisEngine(db_path=":memory:")
    target = f"{tmp_path.resolve() if spelling == 'real' else tmp_path}/{spelling}/ev.db{suffix}"
    res = eng.inspect_tool_call(ToolCallRequest(tool_name="run_command", arguments={"command": cmd.format(target)}))
    assert res.verdict == Verdict.BLOCK and any(f.rule_id == "SELF-001" for f in res.findings)


def test_policy_archive_dir_is_protected(tmp_path):
    eng = AegisEngine(db_path=":memory:")
    eng.policy_manager.config.event_log.archive_dir = str(tmp_path / "evidence")
    res = eng.inspect_tool_call(ToolCallRequest(
        tool_name="run_command", arguments={"command": f"rm -r {tmp_path}/evidence"}))
    assert any(f.rule_id == "SELF-001" for f in res.findings)
