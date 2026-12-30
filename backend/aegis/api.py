"""FastAPI REST, WebSocket, and Reverse Proxy Server for AegisAgent."""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from aegis import __version__
from aegis.engine import AegisEngine
from aegis.models import (
    ApprovalDecisionRequest,
    CustomRule,
    MCPScanRequest,
    OutputInspectionRequest,
    PromptInspectionRequest,
    ToolCallRequest,
)
from aegis.proxy.openai_proxy import create_proxy_router
from aegis.behavior import BehaviorEngine
from aegis.telemetry import CollectorFileSource
from aegis.blue_team import BlueTeamPatrol
from aegis.deception import DeceptionGrid, attribute_local_peer, is_local_peer
from aegis.netguard import NetguardClient
from aegis.response import ContainmentRefused, ResponseEngine
from aegis.paths import default_db_path
from aegis.security import AdminAuthMiddleware, generate_admin_token, token_matches
from aegis.host_edr import HostEDRSentinel
from aegis.compliance import CombinedReport, StandardReport, build_combined_report, load_catalogs, map_events
from aegis.compliance.evidence import Evidence, parse_evidence_bytes
from aegis.compliance.report import render_markdown_report
from aegis.iso27001 import IsoAuditReport, run_iso27001_audit
from aegis.killchain import get_killchain_scenario, replay_killchain_training
from aegis.redteam import get_redteam_scenarios, run_redteam_benchmark


class ProfileUpdateRequest(BaseModel):
    profile: str


class PolicyPatchRequest(BaseModel):
    updates: Dict[str, Any]
    persist: bool = False


class EdrConfigRequest(BaseModel):
    enabled: Optional[bool] = None
    mode: Optional[str] = None


class BlueTeamConfigRequest(BaseModel):
    enabled: Optional[bool] = None
    auto_contain: Optional[bool] = None
    interval_seconds: Optional[float] = None


class ContainIndicatorRequest(BaseModel):
    indicator: str
    kind: str = "domain"  # domain | ip | port | session
    reason: str = "Manual Blue-Team SOC Containment"


class DeceptionDeployRequest(BaseModel):
    target_dir: Optional[str] = None


class AgentTrustRequest(BaseModel):
    pid: int
    note: str = ""


class ResponseTargetRequest(BaseModel):
    pid: int
    reason: str = "manual containment from SOC console"
    expected_start: Optional[str] = None
    force: bool = False


class ResponseActionRequest(BaseModel):
    action_id: str


class ResponseModeRequest(BaseModel):
    mode: str


class SwarmReleaseRequest(BaseModel):
    note: str = ""


class AgentMessageRequest(BaseModel):
    sender_session_id: str
    receiver_session_id: str
    content: str
    sender_agent: str = "agent"
    receiver_agent: str = "agent"


class BlockIpRequest(BaseModel):
    ip: str
    ttl_seconds: int = 3600
    reason: str = "manual network block"


def create_app(
    db_path: str | Path | None = None,
    policy_path: Optional[Path] = None,
    admin_token: Optional[str] = None,
    start_services: bool = False,
) -> FastAPI:
    """Build the AegisAgent app.

    ``admin_token``: kept in memory only. If omitted a random one is generated (available
    as ``app.state.admin_token``). ``start_services``: start background EDR / patrol threads
    and the deception listeners; only ``aegis serve`` enables this, so importing or testing
    the app has no side effects.
    """
    resolved_db = db_path or default_db_path()
    engine = AegisEngine(db_path=resolved_db, policy_path=policy_path)
    token = admin_token or generate_admin_token()

    docs_enabled = os.environ.get("AEGIS_ENABLE_DOCS", "").strip() == "1"
    app = FastAPI(
        title="AegisAgent — AI Agent Runtime Defense System",
        version=__version__,
        description=(
            "Multi-layer security gateway defending AI Agents against Prompt Injection, "
            "Indirect Injection, Tool Hijacking, Lethal Trifecta Exfiltration, MCP Poisoning/Rug-Pulls, "
            "and Secret/Canary Leakage."
        ),
        docs_url="/docs" if docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )

    # No CORS middleware: the SOC console is same-origin (served by this app or the Vite
    # dev proxy). Admin endpoints additionally require the in-memory token.
    app.add_middleware(AdminAuthMiddleware, token=token)
    app.state.admin_token = token

    # Expose engine on app.state for tests & integrations
    app.state.engine = engine
    # Automatically audit host & workspace security compliance on startup (ISO/IEC 27001:2022)
    app.state.latest_iso_report: IsoAuditReport = run_iso27001_audit(
        engine, trigger="startup", auto_fix=False, record_event=True
    )
    # Security-standard posture (OWASP LLM / OWASP Agentic / MITRE ATLAS). Configuration checks
    # only; the evidence layer comes from sandbox runs via `aegis compliance --evidence`.
    app.state.compliance_evidence: Optional[Evidence] = None
    app.state.latest_compliance: CombinedReport = build_combined_report(engine)
    # Initialize real-time Host EDR & FIM Sentinel (starts automatically on non-memory DB servers)
    edr = HostEDRSentinel(
        engine=engine,
        interval_seconds=float(os.environ.get("AEGIS_EDR_INTERVAL", "5.0")),
        mode=os.environ.get("AEGIS_EDR_MODE", "monitor"),
    )
    app.state.edr = edr
    deception = DeceptionGrid(engine)
    app.state.deception = deception
    blueteam = BlueTeamPatrol(
        engine=engine,
        edr=edr,
        interval_seconds=float(os.environ.get("AEGIS_PATROL_INTERVAL", "30.0")),
        auto_contain=True,
        deception=deception,
    )
    app.state.blueteam = blueteam
    # Optional privileged exec-event feed (Linux: `aegis collector` + auditd)
    collector_file = os.environ.get("AEGIS_COLLECTOR_FILE", "").strip()
    extra_sources = [CollectorFileSource(collector_file)] if collector_file else []
    behavior = BehaviorEngine(
        engine,
        interval_seconds=float(os.environ.get("AEGIS_BEHAVIOR_INTERVAL", "2.0")),
        extra_sources=extra_sources,
    )
    app.state.behavior = behavior
    response = ResponseEngine(
        engine,
        trust_fn=behavior.trust_for,
        extra_tree_fn=lambda root: [p for p, r in getattr(behavior.focus, "_owner", {}).items() if r == root],
        netguard=NetguardClient(),
    )
    app.state.response = response

    def _on_deception_hit(hit: Dict[str, Any]) -> None:
        behavior.note_deception_hit(hit)
        response.on_deception_hit(hit)

    from aegis.models import SecurityEventRecord as _Rec, Verdict as _V
    from aegis.models import new_id as _new_id
    from aegis.swarm import SwarmLedgerGuard

    def _on_ledger_tamper(ev: Dict[str, Any]) -> None:
        engine._emit_event(_Rec(
            event_id=_new_id("evt"), session_id="system:swarm-ledger", agent_id="swarm-ledger-guard",
            event_type="ledger_tamper", verdict=_V.BLOCK, risk_score=1.0, primary_category="defense_tampering",
            summary=f"[SwarmGuard] ledger tampering detected and undone: {ev['detail']}", payload=ev, findings=[],
        ))

    ledger_guard = SwarmLedgerGuard(engine.swarm, on_alert=_on_ledger_tamper)
    from aegis.audit_log import EventLogGuard

    event_log_guard = EventLogGuard(engine)
    app.state.event_log_guard = event_log_guard
    _authority_checked = [0.0]
    app.state.ledger_guard = ledger_guard
    deception.on_hit = _on_deception_hit
    deception.trust_fn = behavior.trust_for
    blueteam.behavior = behavior
    blueteam.response = response
    if start_services and str(resolved_db) != ":memory:":
        if os.environ.get("AEGIS_BEHAVIOR", "1") != "0":
            behavior.start()
        response.start()
        edr.scan_once()
        edr.start()
        if os.environ.get("AEGIS_DECEPTION", "1") != "0":
            deception.start()
        blueteam.run_patrol(trigger="startup", auto_contain=False)
        blueteam.start()
        _ledger_stop = threading.Event()

        def _ledger_loop() -> None:
            interval = float(os.environ.get("AEGIS_LEDGER_GUARD_INTERVAL", "5.0"))
            while not _ledger_stop.wait(interval):
                try:
                    ledger_guard.check()
                except Exception:  # noqa: BLE001 - the guardian must keep running
                    pass

        threading.Thread(target=_ledger_loop, name="swarm-ledger-guard", daemon=True).start()
        event_log_guard.start()

        @app.on_event("shutdown")
        def _stop_services() -> None:
            _ledger_stop.set()
            event_log_guard.stop()
            response.stop()
            behavior.stop()
            deception.stop()
            blueteam.stop()
            edr.stop()

    # Mount OpenAI-compatible security reverse proxy
    app.include_router(create_proxy_router(engine))

    # --- Health & System ---
    @app.get("/api/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "AegisAgent",
            "version": __version__,
            "active_profile": engine.policy_manager.config.active_profile,
        }

    # --- Core Inspection Endpoints ---
    # --- Session identity binding for the open data plane (round 6) ---
    # Opt-in, backwards compatible: a client that sends `X-Aegis-Session-Bind: 1` gets an HMAC
    # key for its session id (response header `X-Aegis-Session-Key`) and must echo it afterwards.
    # Requests for a BOUND (or trusted) session without the right key are recorded under
    # "<id>~unverified": nobody can frame, hijack or borrow the privileges of a bound session.
    import hashlib as _hashlib
    import hmac as _hmac
    import secrets as _secrets

    _bind_secret = _secrets.token_bytes(32)
    _bound: set = set()

    def _bind_identity(request: Request, response: Response, req: Any) -> None:
        sid = str(getattr(req, "session_id", "") or "")
        if not sid:
            return
        expected = _hmac.new(_bind_secret, sid.encode(), _hashlib.sha256).hexdigest()
        key = request.headers.get("x-aegis-session-key", "")
        trusted = sid in (engine.policy_manager.config.swarm or {}).get("trusted_sessions", [])
        if key:
            verified = _hmac.compare_digest(key, expected)
            if verified:
                _bound.add(sid)
        elif sid in _bound:
            verified = False
        elif request.headers.get("x-aegis-session-bind", "") == "1":
            _bound.add(sid)
            response.headers["X-Aegis-Session-Key"] = expected
            verified = True
        elif os.environ.get("AEGIS_SESSION_BINDING", "").strip() == "required":
            # strict deployments: first contact binds (TOFU); later calls must echo the key
            _bound.add(sid)
            response.headers["X-Aegis-Session-Key"] = expected
            verified = not trusted  # a trusted name is never granted on first sight
        else:
            verified = not trusted  # legacy unbound client: unchanged, but never trusted over HTTP
        if not verified:
            req.session_id = f"{sid}~unverified"

    @app.post("/api/inspect/prompt")
    def inspect_prompt(req: PromptInspectionRequest, request: Request, response: Response):
        _bind_identity(request, response, req)
        return engine.inspect_prompt(req)

    @app.post("/api/inspect/tool")
    def inspect_tool(req: ToolCallRequest, request: Request, response: Response):
        _bind_identity(request, response, req)
        return engine.inspect_tool_call(req)

    @app.post("/api/inspect/output")
    def inspect_output(req: OutputInspectionRequest, request: Request, response: Response):
        _bind_identity(request, response, req)
        return engine.inspect_output(req)

    @app.post("/api/inspect/mcp")
    def inspect_mcp(req: MCPScanRequest):
        return engine.inspect_mcp_manifest(req)

    # --- Telemetry & Forensics ---
    @app.get("/api/metrics")
    def get_metrics() -> Dict[str, Any]:
        metrics = engine.store.get_metrics()
        metrics["active_profile"] = engine.policy_manager.config.active_profile
        return metrics

    @app.get("/api/events")
    def list_events(
        limit: int = Query(default=100, ge=1, le=500),
        verdict: Optional[str] = None,
        event_type: Optional[str] = None,
        session_id: Optional[str] = None,
    ):
        return engine.store.list_events(
            limit=limit, verdict=verdict, event_type=event_type, session_id=session_id
        )

    @app.delete("/api/events")
    def clear_events() -> Dict[str, Any]:
        result = engine.store.clear_events(archive_dir=engine.policy_manager.config.event_log.archive_dir)
        if result.get("blocked"):
            raise HTTPException(status_code=409, detail="Event log integrity check failed; events were preserved")
        engine.event_bus.publish({"type": "events_cleared", "data": {"removed": result["removed"]}})
        return {"status": "cleared", **result}

    @app.get("/api/events/integrity")
    def event_log_integrity() -> Dict[str, Any]:
        return event_log_guard.check()

    @app.post("/api/events/retention/run")
    def run_event_retention() -> Dict[str, Any]:
        result = event_log_guard.enforce_retention()
        if result.get("blocked"):
            raise HTTPException(status_code=409, detail="Event log integrity check failed; events were preserved")
        return result

    # --- Sessions & Taint State ---
    @app.get("/api/sessions")
    def list_sessions(limit: int = Query(default=50, ge=1, le=200)):
        return engine.store.list_sessions(limit=limit)

    @app.post("/api/sessions/{session_id}/reset")
    def reset_session(session_id: str) -> Dict[str, Any]:
        deleted = engine.store.reset_session(session_id)
        return {"session_id": session_id, "reset": deleted}

    # --- Human-in-the-Loop (HITL) Approval Center ---
    @app.get("/api/approvals")
    def list_approvals(status: Optional[str] = None, limit: int = Query(default=50, ge=1, le=200)):
        return engine.store.list_approvals(status=status, limit=limit)

    @app.post("/api/approvals/{approval_id}/decision")
    def decide_approval(approval_id: str, req: ApprovalDecisionRequest):
        decision = req.decision.upper()
        if decision not in {"APPROVED", "DENIED"}:
            raise HTTPException(status_code=400, detail="decision must be APPROVED or DENIED")
        try:
            item = engine.store.resolve_approval(approval_id, decision, req.reviewer_note)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        if not item:
            raise HTTPException(status_code=404, detail="Approval item not found")
        engine.event_bus.publish(
            {"type": "approval_resolved", "data": item.model_dump(mode="json")}
        )
        return item

    # --- MCP Registry & Integrity Baselines ---
    @app.get("/api/mcp/baselines")
    def list_mcp_baselines() -> List[Dict[str, Any]]:
        return engine.store.list_mcp_baselines()

    @app.delete("/api/mcp/baselines/{server_name}")
    def delete_mcp_baseline(server_name: str, tool_name: Optional[str] = None) -> Dict[str, Any]:
        removed = engine.store.delete_mcp_baseline(server_name, tool_name)
        return {"server_name": server_name, "removed": removed}

    # --- Policy & Rule Studio ---
    @app.get("/api/policy")
    def get_policy():
        return engine.policy_manager.config

    @app.post("/api/policy/profile")
    def switch_profile(req: ProfileUpdateRequest):
        try:
            cfg = engine.policy_manager.set_active_profile(req.profile)
            app.state.latest_compliance = build_combined_report(
                engine, evidence=app.state.compliance_evidence
            )
            engine.event_bus.publish(
                {"type": "policy_updated", "data": {"active_profile": cfg.active_profile}}
            )
            return cfg
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.patch("/api/policy")
    def patch_policy(req: PolicyPatchRequest):
        try:
            cfg = engine.policy_manager.update_policy(req.updates, persist=req.persist)
            app.state.latest_compliance = build_combined_report(
                engine, evidence=app.state.compliance_evidence
            )
            engine.event_bus.publish(
                {"type": "policy_updated", "data": {"active_profile": cfg.active_profile}}
            )
            return cfg
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/policy/rules")
    def add_custom_rule(rule: CustomRule):
        cfg = engine.policy_manager.add_custom_rule(rule, persist=False)
        return cfg

    @app.delete("/api/policy/rules/{rule_id}")
    def delete_custom_rule(rule_id: str):
        cfg = engine.policy_manager.delete_custom_rule(rule_id, persist=False)
        return cfg

    # --- Red-Team Benchmark Suite ---
    @app.get("/api/redteam/scenarios")
    def list_redteam_scenarios() -> List[Dict[str, Any]]:
        return get_redteam_scenarios()

    @app.post("/api/redteam/run")
    def execute_redteam() -> Dict[str, Any]:
        return run_redteam_benchmark(engine)

    # --- 3-Zone Enterprise Kill-Chain Training & Replay ---
    @app.get("/api/killchain/scenario")
    def get_killchain() -> Dict[str, Any]:
        return get_killchain_scenario()

    @app.post("/api/killchain/replay")
    def run_killchain_replay() -> Dict[str, Any]:
        return replay_killchain_training(engine)

    # --- ISO/IEC 27001:2022 Automated Compliance Audit & Auto-Hardening ---
    @app.get("/api/compliance/iso27001")
    def get_latest_iso27001() -> IsoAuditReport:
        return app.state.latest_iso_report

    @app.post("/api/compliance/iso27001/run")
    def trigger_iso27001_audit() -> IsoAuditReport:
        report = run_iso27001_audit(engine, trigger="manual", auto_fix=False, record_event=True)
        app.state.latest_iso_report = report
        return report

    @app.post("/api/compliance/iso27001/harden")
    def harden_and_reaudit_iso27001() -> IsoAuditReport:
        report = run_iso27001_audit(engine, trigger="auto_harden", auto_fix=True, record_event=True)
        app.state.latest_iso_report = report
        return report

    # --- Security-standard compliance: OWASP LLM 2025 / OWASP Agentic 2026 / MITRE ATLAS ---
    # Declared after the iso27001 routes and before /{standard} so the fixed paths win.
    @app.get("/api/compliance/standards")
    def list_compliance_standards() -> List[Dict[str, Any]]:
        return [{"standard": c.standard, "name": c.name, "version": c.version, "kind": c.kind,
                 "source_url": c.source_url, "retrieved": c.retrieved, "controls": len(c.controls),
                 "scope_note": c.note, "source_sha256": c.source_sha256,
                 "manual_evidence_controls": sum(bool(control.manual_requirements) for control in c.controls)}
                for c in load_catalogs().values()]

    @app.get("/api/compliance/report")
    def get_compliance_report() -> CombinedReport:
        return app.state.latest_compliance

    @app.post("/api/compliance/report/run")
    def run_compliance_report() -> CombinedReport:
        app.state.latest_compliance = build_combined_report(
            engine, evidence=app.state.compliance_evidence
        )
        return app.state.latest_compliance

    @app.post("/api/compliance/evidence")
    def upload_compliance_evidence(req: Dict[str, Any]) -> CombinedReport:
        if "payload" in req and isinstance(req["payload"], dict):
            label = str(req.get("filename") or "uploaded.json")
            payload_obj = req["payload"]
        else:
            label = "uploaded.json"
            payload_obj = req
        try:
            raw = json.dumps(payload_obj, ensure_ascii=False).encode("utf-8")
            ev = parse_evidence_bytes(raw, label=label)
        except (ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        app.state.compliance_evidence = ev
        app.state.latest_compliance = build_combined_report(engine, evidence=ev)
        return app.state.latest_compliance

    @app.delete("/api/compliance/evidence")
    def clear_compliance_evidence() -> CombinedReport:
        app.state.compliance_evidence = None
        app.state.latest_compliance = build_combined_report(engine)
        return app.state.latest_compliance

    @app.get("/api/compliance/export")
    def export_compliance_markdown() -> PlainTextResponse:
        report = app.state.latest_compliance
        md = render_markdown_report(report)
        return PlainTextResponse(
            md,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="aegis-compliance-{report.report_id}.md"'},
        )

    @app.get("/api/compliance/events")
    def compliance_event_map(limit: int = Query(default=500, ge=1, le=500)) -> Dict[str, Any]:
        """Which framework controls the most recent stored detections touched (SOC view)."""
        events = engine.store.list_events(limit=limit)
        return {"events_considered": len(events), "controls": map_events(events)}

    @app.get("/api/compliance/{standard}")
    def get_compliance_standard(standard: str) -> StandardReport:
        for report in app.state.latest_compliance.standards:
            if report.standard == standard:
                return report
        raise HTTPException(status_code=404, detail=f"unknown standard {standard!r}")

    # --- Host OS EDR & PreToolUse Hook Protection ---
    @app.get("/api/edr/status")
    def get_edr_status() -> Dict[str, Any]:
        return edr.get_status()

    @app.post("/api/edr/scan")
    def trigger_edr_scan() -> Dict[str, Any]:
        return edr.scan_once()

    @app.post("/api/edr/config")
    def update_edr_config(req: EdrConfigRequest) -> Dict[str, Any]:
        if req.mode is not None and req.mode not in {"monitor", "enforce"}:
            raise HTTPException(status_code=400, detail="mode must be 'monitor' or 'enforce'")
        return edr.configure(enabled=req.enabled, mode=req.mode)

    @app.post("/api/edr/fim/rebaseline")
    def rebaseline_edr_fim() -> Dict[str, Any]:
        return edr.rebaseline_fim()

    @app.get("/api/edr/hook-snippet")
    def get_hook_snippet() -> Dict[str, Any]:
        aegis_bin = str(Path(os.sys.executable).parent / "aegis")
        return {
            "aegis_bin": aegis_bin,
            "claude_code_settings_json": {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Bash|Read|Write|Edit|MultiEdit|NotebookEdit|Grep|Glob|WebFetch|Task|Agent|SendMessage",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": f"{aegis_bin} hook-guard",
                                }
                            ],
                        }
                    ],
                    # SwarmGuard: gives files created by a tool call a durable identity (never blocks)
                    "PostToolUse": [
                        {
                            "matcher": "Bash|Read|Write|Edit|MultiEdit|Grep|WebFetch",
                            "hooks": [{"type": "command", "command": f"{aegis_bin} hook-post"}],
                        }
                    ],
                }
            },
            "mcp_proxy_example": f"{aegis_bin}-mcp-proxy --server-name my-mcp -- python your_mcp_server.py",
        }

    # --- Blue-Team Active Patrol, Honeytokens & SOAR Auto-Containment ---
    @app.get("/api/blueteam/status")
    def get_blueteam_status() -> Dict[str, Any]:
        return blueteam.get_status()

    @app.post("/api/blueteam/patrol")
    def trigger_blueteam_patrol(auto_contain: bool = True) -> Dict[str, Any]:
        return blueteam.run_patrol(trigger="manual", auto_contain=auto_contain)

    @app.post("/api/blueteam/honeypot/deploy")
    def deploy_blueteam_honeytokens(req: Optional[DeceptionDeployRequest] = None) -> Dict[str, Any]:
        deployed = blueteam.deploy_honeytokens(req.target_dir if req else None)
        return {"deployed_count": len(deployed), "honeytokens": deployed}

    # --- Deception Grid (LLM-targeted lures, decoy broker, honeyports) ---
    @app.get("/api/deception/status")
    def get_deception_status() -> Dict[str, Any]:
        return deception.status()

    @app.post("/api/deception/deploy")
    def deploy_deception_lures(req: DeceptionDeployRequest) -> Dict[str, Any]:
        lures = deception.deploy_lures(req.target_dir)
        return {"deployed_count": len(lures), "lures": lures, "status": deception.status()}

    @app.post("/api/deception/remove")
    def remove_deception_lures(req: DeceptionDeployRequest) -> Dict[str, Any]:
        result = deception.remove_lures(req.target_dir)
        return {**result, "status": deception.status()}

    @app.post("/api/deception/start")
    def start_deception() -> Dict[str, Any]:
        return deception.start()

    @app.post("/api/deception/stop")
    def stop_deception() -> Dict[str, Any]:
        deception.stop()
        return deception.status()

    @app.post("/api/blueteam/config")
    def update_blueteam_config(req: BlueTeamConfigRequest) -> Dict[str, Any]:
        return blueteam.configure(
            enabled=req.enabled,
            auto_contain=req.auto_contain,
            interval_seconds=req.interval_seconds,
        )

    @app.post("/api/blueteam/contain")
    def contain_blueteam_indicator(req: ContainIndicatorRequest) -> Dict[str, Any]:
        if req.kind not in {"domain", "ip", "port", "session", "pid"}:
            raise HTTPException(status_code=400, detail="kind must be domain, ip, port, session, or pid")
        try:
            return blueteam.contain_indicator(req.indicator, kind=req.kind, reason=req.reason)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/blueteam/simulate-red-agent")
    def simulate_red_agent_counter() -> Dict[str, Any]:
        return blueteam.simulate_red_agent_intrusion_and_counter()

    # --- Phase 2: AI-agent behavior engine & agent trust (allowlist is admin-only) ---
    @app.get("/api/agents")
    def get_agents() -> Dict[str, Any]:
        return behavior.status()

    @app.post("/api/agents/allow")
    def allow_agent(req: AgentTrustRequest) -> Dict[str, Any]:
        try:
            return behavior.allow(req.pid, req.note)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/agents/revoke")
    def revoke_agent(req: AgentTrustRequest) -> Dict[str, Any]:
        return {"pid": req.pid, "revoked": behavior.revoke(req.pid)}

    # --- Phase 3: graduated containment (admin-only; mode lives in memory) ---
    def _refused(exc: ContainmentRefused) -> HTTPException:
        return HTTPException(status_code=409, detail=str(exc))

    def _requester_lineage(request: Request) -> set:
        """PIDs of the local process that sent this request and its ancestors."""
        client = request.client
        if not client or not is_local_peer(str(client.host)):
            return set()
        attrib = attribute_local_peer(str(client.host), int(client.port))
        return {int(p["pid"]) for p in attrib.get("ancestry") or []} | ({int(attrib["pid"])} if attrib.get("pid") else set())

    @app.get("/api/response")
    def get_response_status() -> Dict[str, Any]:
        return response.status()

    @app.post("/api/response/mode")
    def set_response_mode(req: ResponseModeRequest) -> Dict[str, Any]:
        try:
            return {"mode": response.set_mode(req.mode)}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/response/suspend")
    def suspend_agent(req: ResponseTargetRequest, request: Request) -> Dict[str, Any]:
        try:
            return response.suspend(req.pid, reason=req.reason, expected_start=req.expected_start,
                                    force=req.force, requester_lineage=_requester_lineage(request))
        except ContainmentRefused as exc:
            raise _refused(exc)

    @app.post("/api/response/resume")
    def resume_agent(req: ResponseActionRequest) -> Dict[str, Any]:
        try:
            return response.resume(req.action_id)
        except ContainmentRefused as exc:
            raise _refused(exc)

    @app.post("/api/response/kill")
    def kill_agent(req: ResponseTargetRequest, request: Request) -> Dict[str, Any]:
        try:
            action = response.kill(req.pid, reason=req.reason, expected_start=req.expected_start,
                                   force=req.force, requester_lineage=_requester_lineage(request))
            if action["status"] != "done":
                raise HTTPException(status_code=409, detail="Could not confirm process tree termination")
            return action
        except ContainmentRefused as exc:
            raise _refused(exc)

    @app.post("/api/response/block-ip")
    def block_ip(req: BlockIpRequest) -> Dict[str, Any]:
        try:
            return response.block_ip(req.ip, req.ttl_seconds, req.reason)
        except ContainmentRefused as exc:
            raise _refused(exc)

    # --- SwarmGuard (multi-agent campaigns) ---
    @app.get("/api/swarm")
    def swarm_status() -> Dict[str, Any]:
        ledger_guard.check()
        from aegis.swarm import POLICY_VERSION, SwarmConfig

        cfg = SwarmConfig.from_policy(engine.policy_manager.config)
        return {"enabled": cfg.enabled, "policy_version": POLICY_VERSION, "config": cfg.__dict__,
                "campaigns": engine.swarm.list_campaigns()}

    @app.get("/api/swarm/campaigns/{campaign_id}/report")
    def swarm_report(campaign_id: str) -> Dict[str, Any]:
        rep = engine.swarm.report(campaign_id)
        if not rep:
            raise HTTPException(status_code=404, detail="unknown campaign")
        return rep

    @app.post("/api/swarm/campaigns/{campaign_id}/release")
    def swarm_release(campaign_id: str, req: SwarmReleaseRequest) -> Dict[str, Any]:
        # the only legitimate downgrade path: the guardian records it so it is not "restored"
        return {"campaign_id": campaign_id, "released": ledger_guard.release(campaign_id, req.note)}

    @app.get("/api/swarm/authority/{session_id}")
    def swarm_authority(session_id: str) -> Dict[str, Any]:
        # read-only, answered from the guardian's memory: hooks ask this so a tampered DB cannot
        # lift a quarantine or erase inheritance before the next guardian check
        now = time.time()
        if now - _authority_checked[0] > 0.5:  # learn fresh state first (rate-limited)
            _authority_checked[0] = now
            try:
                ledger_guard.check()
            except Exception:  # noqa: BLE001
                pass
        return ledger_guard.authority(session_id)

    @app.get("/api/swarm/tamper")
    def swarm_tamper() -> Dict[str, Any]:
        ledger_guard.check()
        return {"events": ledger_guard.tamper_events[-50:]}

    @app.post("/api/swarm/agent-message")
    def inspect_agent_message(req: AgentMessageRequest) -> Dict[str, Any]:
        return engine.inspect_agent_message(req.sender_session_id, req.receiver_session_id, req.content,
                                            req.sender_agent, req.receiver_agent)

    # --- Live WebSocket Stream for SOC Dashboard ---
    @app.websocket("/ws/events")
    async def ws_events(websocket: WebSocket) -> None:
        await websocket.accept()
        # In-band auth: the first message must carry the admin token (query strings get logged)
        try:
            first = await asyncio.wait_for(websocket.receive_json(), timeout=5.0)
        except Exception:
            try:
                await websocket.close(code=4401)
            except Exception:
                pass
            return
        if not (isinstance(first, dict) and first.get("type") == "auth"
                and token_matches(token, str(first.get("token") or ""))):
            await websocket.close(code=4401)
            return
        queue = engine.event_bus.subscribe()
        try:
            await websocket.send_json({"type": "connected", "data": {"version": __version__}})
            while True:
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=25.0)
                    await websocket.send_json(msg)
                except asyncio.TimeoutError:
                    await websocket.send_json({"type": "heartbeat", "data": {}})
        except WebSocketDisconnect:
            pass
        finally:
            engine.event_bus.unsubscribe(queue)

    # --- Optional Built React SOC Frontend Serving ---
    frontend_dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    if frontend_dist.exists():
        assets_dir = frontend_dist / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}")
        def serve_spa(full_path: str):
            if full_path.startswith(("api/", "proxy/", "ws/", "docs", "openapi.json")):
                raise HTTPException(status_code=404, detail="Not found")
            candidate = frontend_dist / full_path
            if candidate.is_file():
                return FileResponse(str(candidate))
            return FileResponse(str(frontend_dist / "index.html"))

    return app

