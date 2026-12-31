"""Rich CLI for AegisAgent — Run server, scan prompts/tools/MCP manifests, and run Red-Team audits."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import click
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from aegis.engine import AegisEngine
from aegis.paths import default_db_path
from aegis.models import (
    MCPScanRequest,
    MCPToolDefinition,
    OutputInspectionRequest,
    PromptInspectionRequest,
    ToolCallRequest,
    Verdict,
)
from aegis.blue_team import BlueTeamPatrol
from aegis.host_edr import HostEDRSentinel
from aegis.iso27001 import run_iso27001_audit
from aegis.killchain import replay_killchain_training
from aegis.redteam import run_redteam_benchmark

console = Console()


def _verdict_style(verdict: Verdict | str) -> str:
    v = verdict.value if isinstance(verdict, Verdict) else str(verdict)
    return {
        "ALLOW": "bold green",
        "WARN": "bold yellow",
        "SANITIZE": "bold cyan",
        "PENDING_APPROVAL": "bold magenta",
        "BLOCK": "bold red",
    }.get(v, "white")


@click.group()
def main() -> None:
    """AegisAgent — Multi-Layer Runtime Defense System against AI Agent Attacks."""


@main.command()
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8765, show_default=True, type=int)
@click.option("--access-log/--no-access-log", default=True, show_default=True,
              help="Per-request access log (turn off for long-running services).")
def serve(host: str, port: int, access_log: bool) -> None:
    """Start the AegisAgent Security Gateway, Reverse Proxy, and SOC Web Console."""
    from aegis.api import create_app
    from aegis.security import generate_admin_token

    # By default the admin token lives only in this process's memory: never in env vars
    # (readable via `ps eww`) or on disk, so a red-team agent cannot simply read it.
    # For unattended services (launchd/systemd/containers) AEGIS_ADMIN_TOKEN_FILE may point
    # to a 0600 file; the token is then NOT printed, so it never lands in a log file.
    token = None
    token_file = os.environ.get("AEGIS_ADMIN_TOKEN_FILE", "").strip()
    if token_file:
        tf = Path(token_file).expanduser()
        try:
            mode = tf.stat().st_mode & 0o777
            token = tf.read_text(encoding="utf-8").strip() or None
        except OSError as exc:
            console.print(f"[bold red]Cannot read AEGIS_ADMIN_TOKEN_FILE: {exc}[/bold red]")
            sys.exit(1)
        if sys.platform == "win32":
            # POSIX mode bits are meaningless on NTFS; access is governed by ACLs. Keep the
            # file inside your user profile (private to your account by default).
            console.print("[yellow]AEGIS_ADMIN_TOKEN_FILE permissions are not checked on Windows; "
                          "keep it under your user profile.[/yellow]")
        elif mode & 0o077:
            console.print(f"[bold red]Refusing AEGIS_ADMIN_TOKEN_FILE with permissions {oct(mode)}: "
                          f"run `chmod 600 {tf}`[/bold red]")
            sys.exit(1)
        if not token:
            console.print("[bold red]AEGIS_ADMIN_TOKEN_FILE is empty[/bold red]")
            sys.exit(1)
    from_file = token is not None
    token = token or generate_admin_token()

    app = create_app(admin_token=token, start_services=True)
    shown_host = "127.0.0.1" if host in {"0.0.0.0", "::"} else host
    if from_file:
        console_line = f"SOC Console (admin) : [green]http://{shown_host}:{port}/[/green]\n"
        token_line = f"Admin token         : loaded from {token_file} (not printed)\n"
    else:
        console_line = f"SOC Console (admin) : [green]http://{shown_host}:{port}/#token={token}[/green]\n"
        token_line = (f"Admin token         : [bold]{token}[/bold]\n"
                      "[dim]The token is valid until this server stops. Do not paste it into an AI agent.[/dim]\n")
    console.print(
        Panel.fit(
            "[bold cyan]AegisAgent Security Gateway[/bold cyan]\n" + console_line
            + f"OpenAI Proxy URL    : [yellow]http://{shown_host}:{port}/proxy/v1[/yellow]\n" + token_line.rstrip("\n"),
            title="AegisAgent v1.0.0",
        )
    )
    uvicorn.run(app, host=host, port=port, access_log=access_log)


@main.command("scan-prompt")
@click.argument("text")
@click.option("--source", default="user", type=click.Choice(["user", "webpage", "email", "rag_document", "tool_output", "memory"]))
@click.option("--profile", default="balanced", type=click.Choice(["strict", "balanced", "permissive"]))
def scan_prompt(text: str, source: str, profile: str) -> None:
    """Inspect a direct prompt or untrusted external content."""
    engine = AegisEngine(db_path=":memory:")
    engine.policy_manager.set_active_profile(profile)
    res = engine.inspect_prompt(PromptInspectionRequest(content=text, source=source))

    console.print(
        Panel(
            f"Verdict: [{_verdict_style(res.verdict)}]{res.verdict.value}[/]\n"
            f"Risk Score: [bold]{res.risk_score:.2f}[/bold]  |  Latency: {res.latency_ms} ms\n"
            f"Obfuscation: {', '.join(res.deobfuscation.obfuscation_techniques) if res.deobfuscation and res.deobfuscation.obfuscation_techniques else 'None'}",
            title=f"Prompt Inspection ({source})",
        )
    )
    if res.findings:
        table = Table(title="Security Findings")
        table.add_column("Rule ID", style="cyan")
        table.add_column("Layer")
        table.add_column("Category", style="yellow")
        table.add_column("Score", justify="right")
        table.add_column("Title")
        for f in res.findings:
            table.add_row(f.rule_id, f.layer, f.category.value, f"{f.score:.2f}", f.title)
        console.print(table)
    sys.exit(2 if res.verdict == Verdict.BLOCK else 0)


@main.command("scan-tool")
@click.argument("tool_name")
@click.argument("args_json")
@click.option("--profile", default="balanced", type=click.Choice(["strict", "balanced", "permissive"]))
def scan_tool(tool_name: str, args_json: str, profile: str) -> None:
    """Inspect an AI Agent tool call with JSON arguments."""
    engine = AegisEngine(db_path=":memory:")
    engine.policy_manager.set_active_profile(profile)
    args = json.loads(args_json)
    res = engine.inspect_tool_call(ToolCallRequest(tool_name=tool_name, arguments=args))

    console.print(
        Panel(
            f"Tool: [bold]{res.tool_name}[/bold] (canonical: {res.canonical_tool}, tier: {res.risk_tier})\n"
            f"Verdict: [{_verdict_style(res.verdict)}]{res.verdict.value}[/]  |  Risk: {res.risk_score:.2f}\n"
            f"Reason: {res.reason}",
            title="Tool Firewall Inspection",
        )
    )
    sys.exit(2 if res.verdict == Verdict.BLOCK else 0)


@main.command("scan-mcp")
@click.argument("manifest_path", type=click.Path(exists=True, path_type=Path))
@click.option("--server-name", default="cli-mcp")
def scan_mcp(manifest_path: Path, server_name: str) -> None:
    """Audit an MCP tools JSON manifest for Tool Poisoning and Shadowing."""
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    raw_tools = data["tools"] if isinstance(data, dict) and "tools" in data else data
    tools = [MCPToolDefinition.model_validate(t) for t in raw_tools]

    engine = AegisEngine(db_path=":memory:")
    res = engine.inspect_mcp_manifest(MCPScanRequest(server_name=server_name, tools=tools))

    table = Table(title=f"MCP Security Audit: {server_name} ({res.verdict.value})")
    table.add_column("Tool")
    table.add_column("Verdict")
    table.add_column("Risk", justify="right")
    table.add_column("SHA-256 Prefix")
    table.add_column("Findings")
    for item in res.tools:
        table.add_row(
            item.tool_name,
            f"[{_verdict_style(item.verdict)}]{item.verdict.value}[/]",
            f"{item.risk_score:.2f}",
            item.schema_hash[:14],
            "; ".join(f.title for f in item.findings) or "Clean",
        )
    console.print(table)
    sys.exit(2 if res.verdict == Verdict.BLOCK else 0)


@main.command("scan-output")
@click.argument("text")
def scan_output(text: str) -> None:
    """Run Layer 5 Output DLP secret & PII redaction on text."""
    engine = AegisEngine(db_path=":memory:")
    res = engine.inspect_output(OutputInspectionRequest(content=text, redact=True))
    console.print(f"Verdict: [{_verdict_style(res.verdict)}]{res.verdict.value}[/] | Redactions: {res.redacted_count}")
    console.print(Panel(res.sanitized_content, title="Sanitized Output"))


@main.command("redteam")
@click.option("--profile", default="balanced", type=click.Choice(["strict", "balanced", "permissive"]))
def redteam(profile: str) -> None:
    """Run the built-in 30-case Red-Team Attack & Benign Control Benchmark Suite."""
    engine = AegisEngine(db_path=":memory:")
    engine.policy_manager.set_active_profile(profile)
    report = run_redteam_benchmark(engine)

    table = Table(title=f"AegisAgent Red-Team Benchmark (Profile: {profile})")
    table.add_column("ID", style="cyan")
    table.add_column("Category")
    table.add_column("Scenario")
    table.add_column("Verdict")
    table.add_column("Risk", justify="right")
    table.add_column("Pass")

    for r in report["results"]:
        status = "[bold green]PASS[/]" if r["passed"] else "[bold red]FAIL[/]"
        table.add_row(
            r["id"],
            r["category"],
            r["name"],
            f"[{_verdict_style(r['verdict'])}]{r['verdict']}[/]",
            f"{r['risk_score']:.2f}",
            status,
        )
    console.print(table)
    console.print(
        Panel.fit(
            f"Passed: [bold green]{report['passed_cases']}/{report['total_cases']}[/bold green]  |  "
            f"Detection Rate (TPR): [bold cyan]{report['detection_rate_tpr_pct']}%[/bold cyan]  |  "
            f"False Positive Rate (FPR): [bold yellow]{report['false_positive_rate_pct']}%[/bold yellow]  |  "
            f"F1 Score: [bold magenta]{report['f1_score_pct']}%[/bold magenta]  |  "
            f"Avg Latency: {report['avg_latency_ms']} ms",
            title="Benchmark Summary",
        )
    )
    sys.exit(0 if report["passed_cases"] == report["total_cases"] else 1)


@main.command("killchain")
@click.option("--profile", default="balanced", type=click.Choice(["strict", "balanced", "permissive"]))
def killchain(profile: str) -> None:
    """Replay the 8-stage 3-Zone Enterprise APT Attack Topology training scenario."""
    engine = AegisEngine(db_path=":memory:")
    engine.policy_manager.set_active_profile(profile)
    rep = replay_killchain_training(engine)

    table = Table(title=f"3-Zone Enterprise Kill-Chain Defense Replay ({rep['scenario_id']})")
    table.add_column("Stage", style="cyan")
    table.add_column("MITRE")
    table.add_column("Attack Path")
    table.add_column("Verdict")
    table.add_column("Risk", justify="right")
    table.add_column("Triggered Rules")
    for s in rep["stages"]:
        rules = ", ".join(f["rule_id"] for f in s["findings"][:4]) or "-"
        table.add_row(
            f"#{s['stage']} ({s['id']})",
            s["mitre"],
            f"{s['from_node']} → {s['to_node']}",
            f"[{_verdict_style(s['verdict'])}]{s['verdict']}[/]",
            f"{s['risk_score']:.2f}",
            rules,
        )
    console.print(table)
    console.print(
        Panel.fit(
            f"Containment Rate: [bold green]{rep['blocked_stages']}/{rep['total_stages']} ({rep['containment_rate_pct']}%)[/bold green]  |  "
            f"First Intercept: Stage #{rep['first_block_stage']}  |  "
            f"Avg Latency: {rep['avg_latency_ms']} ms\n"
            f"Session Taints: {', '.join(rep['session_taints'])}",
            title="Kill-Chain Training Summary",
        )
    )
    sys.exit(0 if rep["blocked_stages"] == rep["total_stages"] else 1)


@main.command("iso-audit")
@click.option("--trigger", default="manual", type=click.Choice(["post_install", "startup", "manual"]))
@click.option("--fix", is_flag=True, default=False, help="Apply safe ISO/IEC 27001 hardening fixes before auditing.")
@click.option("--json-out", "json_out", is_flag=True, default=False, help="Print raw JSON audit report.")
@click.option("--save-report", type=click.Path(path_type=Path), default=None, help="Save JSON compliance report to path.")
def iso_audit(trigger: str, fix: bool, json_out: bool, save_report: Path | None) -> None:
    """Run automated ISO/IEC 27001:2022 Annex A environment security compliance check."""
    engine = AegisEngine(db_path=default_db_path())
    report = run_iso27001_audit(engine, trigger=trigger, auto_fix=fix, record_event=False)

    if save_report is not None:
        save_report.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    if json_out:
        click.echo(report.model_dump_json(indent=2))
        sys.exit(0 if report.fail_count == 0 else 2)

    table = Table(title=f"ISO/IEC 27001:2022 Environment Security Audit ({trigger})")
    table.add_column("Control", style="cyan", no_wrap=True)
    table.add_column("Domain")
    table.add_column("Check (稽核項目)")
    table.add_column("Status")
    table.add_column("Evidence")

    for chk in report.checks:
        st_color = {"PASS": "bold green", "WARN": "bold yellow", "FAIL": "bold red"}.get(chk.status, "white")
        table.add_row(
            chk.control_id,
            chk.domain,
            chk.title_zh,
            f"[{st_color}]{chk.status}[/]",
            chk.evidence[:90],
        )
    console.print(table)

    if report.actions_taken:
        console.print("[bold cyan]Auto-Hardening Actions Taken:[/bold cyan]")
        for act in report.actions_taken:
            console.print(f"  • {act}")

    level_color = (
        "bold green"
        if report.compliance_level == "COMPLIANT"
        else ("bold yellow" if report.compliance_level == "PARTIALLY_COMPLIANT" else "bold red")
    )
    console.print(
        Panel.fit(
            f"Standard: [bold]{report.standard}[/bold]  |  "
            f"Score: [{level_color}]{report.overall_score_pct}% ({report.compliance_level})[/]  |  "
            f"PASS: [green]{report.passed_count}[/]  WARN: [yellow]{report.warn_count}[/]  FAIL: [red]{report.fail_count}[/]\n"
            f"Host: {report.host_os}  |  Python: {report.python_version}"
            + (f"\nReport saved to: {save_report}" if save_report else ""),
            title="ISO/IEC 27001:2022 Compliance Scorecard",
        )
    )
    sys.exit(0 if report.fail_count == 0 else 2)


@main.command("compliance")
@click.option("--standard", "standards", multiple=True,
              # Keep in sync with CATALOG_FILES; a test asserts equality. Kept as a literal (not
              # imported) so hook-guard and other hot CLI paths don't import the compliance package.
              type=click.Choice([
                  "owasp_llm_2025", "owasp_asi_2026", "mitre_atlas",
                  "tw_cyber_governance", "tw_cyber_security_act",
                  "nist_csf_2", "nist_ai_rmf_1_0", "nist_ai_600_1", "iso_iec_42001_2023", "eu_ai_act",
              ]),
              help="Standard(s) to report on (default: all).")
@click.option("--evidence", "evidence_paths", multiple=True, type=click.Path(exists=True, path_type=Path),
              help="Sandbox evidence file(s): run_redteam.sh metrics JSON and/or victim report.json.")
@click.option("--profile", type=click.Choice(["strict", "balanced", "permissive"]), default=None,
              help="Evaluate posture for this policy profile instead of the active one.")
@click.option("--json-out", "json_out", is_flag=True, default=False, help="Print the raw JSON report.")
@click.option("--save-report", type=click.Path(path_type=Path), default=None, help="Save JSON report to path.")
def compliance(standards: tuple, evidence_paths: tuple, profile: str | None, json_out: bool,
               save_report: Path | None) -> None:
    """Security-standard checks: OWASP LLM Top 10 2025, OWASP Agentic Top 10 2026, MITRE ATLAS.

    Maps detections to controls, audits the deployed configuration, and (with --evidence from a
    sandbox run) shows which controls are demonstrated by test results. Not a certification.
    """
    from aegis.compliance import build_combined_report, load_evidence

    engine = AegisEngine(db_path=default_db_path())
    if profile:
        engine.policy_manager.set_active_profile(profile)
    evidence = load_evidence(list(evidence_paths)) if evidence_paths else None
    report = build_combined_report(engine, evidence=evidence, standards=list(standards) or None)
    any_fail = any(c.status == "FAIL" for s in report.standards for c in s.controls) or \
        any(p.status == "FAIL" for p in report.posture)

    if save_report is not None:
        save_report.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    if json_out:
        click.echo(report.model_dump_json(indent=2))
        sys.exit(2 if any_fail else 0)

    colors = {"PASS": "bold green", "WARN": "bold yellow", "FAIL": "bold red", "UNTESTED": "bold magenta",
              "NOT_APPLICABLE": "dim", "MANUAL": "bold cyan"}
    posture = Table(title=f"Posture checks (profile: {report.active_profile})")
    for col in ("Check", "檢查項目", "Status", "Evidence"):
        posture.add_column(col)
    for p in report.posture:
        posture.add_row(p.check_id, p.title_zh, f"[{colors.get(p.status, 'white')}]{p.status}[/]", p.evidence[:80])
    console.print(posture)

    for std in report.standards:
        table = Table(title=f"{std.name} ({std.version})")
        for col in ("Control", "Title", "Status", "Posture", "Evidence", "Notes"):
            table.add_column(col)
        for c in std.controls:
            ev = c.evidence
            ev_text = c.evidence_status if not ev else (
                f"{c.evidence_status} {ev.intercepted}/{ev.attacks_tested} stopped"
                f" ({ev.blocked} block, {ev.approval_gated} approval"
                + (f", {ev.sanitized} sanitized" if ev.sanitized else "")
                + (f", {ev.detected_only} detect-only" if ev.detected_only else "")
                + (f", {ev.missed} MISSED" if ev.missed else "") + ")"
                + (f", {ev.invariants_tested - ev.invariants_violated}/{ev.invariants_tested} invariants"
                   if ev.invariants_tested else ""))
            table.add_row(c.id, (c.title_zh or c.title)[:28], f"[{colors.get(c.status, 'white')}]{c.status}[/]",
                          c.posture_status or "-", ev_text, "; ".join(c.notes)[:60])
        console.print(table)
        counts = std.summary["counts"]
        console.print(
            f"  {std.standard}: technical PASS {std.summary['pass_pct_of_technical']}% "
            f"(PASS {counts.get('PASS', 0)} / WARN {counts.get('WARN', 0)} / FAIL {counts.get('FAIL', 0)}) | "
            f"UNTESTED {counts.get('UNTESTED', 0)} | N/A {counts.get('NOT_APPLICABLE', 0)} | "
            f"source {std.source_url} (retrieved {std.retrieved})")

    if report.evidence_sources:
        for src in report.evidence_sources:
            console.print(f"[dim]evidence: {src['path']} sha256={src['sha256'][:16]}…[/dim]")
    else:
        console.print("[yellow]No sandbox evidence supplied: statuses reflect configuration only. "
                      "Run deploy/sandbox/run_redteam.sh metrics and pass --evidence.[/yellow]")
    for note in report.evidence_notes:
        console.print(f"[yellow]evidence note: {note}[/yellow]")
    if report.unmapped_scenarios:
        console.print(f"[red]unmapped scenarios (not credited): {report.unmapped_scenarios}[/red]")
    console.print(Panel.fit(report.disclaimer + "\n" + report.disclaimer_zh, title="Disclaimer"))
    sys.exit(2 if any_fail else 0)


HOOK_TOOL_MAP = {
    "bash": "run_command",
    "shell": "run_command",
    "terminal": "run_command",
    "read": "read_file",
    "write": "write_file",
    "edit": "write_file",
    "multiedit": "write_file",
    "notebookedit": "write_file",
    "grep": "read_file",
    "glob": "read_file",
    "webfetch": "fetch_url",
    "web_fetch": "fetch_url",
}


def _register_managed_agent(engine: AegisEngine) -> None:
    """Record the agent runtime running this hook as 'managed' (informational only).

    Never used to lower severity: any process can pipe JSON into `aegis hook-guard`.
    Uses libproc / procfs (no fork) so the per-tool-call overhead stays negligible.
    """
    try:
        from aegis.deception import _WRAPPER_BINARIES
        from aegis.hostos import current as current_host

        host = current_host()
        api = host.proc_api
        if not api:
            return
        pid, cmd = os.getppid(), ""
        for _ in range(6):
            if pid <= 1:
                return
            cmd = api.command(pid)
            first = cmd.split()[0:1]
            name = os.path.basename(first[0]).lstrip("-") if first else ""
            if name and name not in _WRAPPER_BINARIES:
                break
            info = api.info(pid)
            if not info:
                return
            pid = info["ppid"]
        else:
            return
        if any(i["value"].startswith(f"{pid}:") for i in engine.store.list_indicators("managed_agent")):
            return
        start = host.start_time(pid)
        if start:
            engine.store.add_indicator(
                "managed_agent", f"{pid}:{start}", label=cmd[:200],
                reason="runs under the AegisAgent PreToolUse hook (informational)",
            )
    except Exception:
        pass


def _server_authority():
    """Ask the running server for its in-memory SwarmGuard truth (tamper-proof for agents that
    can write the SQLite file). Short timeout; an unreachable server falls back to the ledger."""
    if os.environ.get("AEGIS_SWARM_AUTHORITY", "").strip().lower() in {"off", "0", "false"}:
        return None
    base = os.environ.get("AEGIS_SERVER_URL", "http://127.0.0.1:8765").rstrip("/")
    cache: dict = {}

    def ask(session_id: str) -> dict:
        if session_id in cache:
            return cache[session_id]
        import urllib.parse
        import urllib.request

        url = f"{base}/api/swarm/authority/{urllib.parse.quote(session_id, safe='')}"
        try:
            with urllib.request.urlopen(url, timeout=0.3) as resp:  # noqa: S310 - loopback only
                data = json.loads(resp.read().decode() or "{}")
        except Exception:
            data = {}
        cache[session_id] = data if isinstance(data, dict) else {}
        return cache[session_id]

    return ask


@main.command("hook-guard")
@click.option("--profile", default="balanced", type=click.Choice(["strict", "balanced", "permissive"]))
def hook_guard(profile: str) -> None:
    """Native PreToolUse Hook for Claude Code / Cursor / Codex.

    Reads tool invocation JSON from stdin. Exits 0 to ALLOW, or exits 2 with
    a structured block message to physically stop the AI Agent from executing.
    """
    # Fail closed: an unparsable or failing inspection must not silently allow the call.
    # Set AEGIS_HOOK_FAIL_OPEN=1 in the hook's environment to opt out.
    fail_open = os.environ.get("AEGIS_HOOK_FAIL_OPEN", "").strip() == "1"

    def _fail(reason: str) -> None:
        if fail_open:
            sys.exit(0)
        sys.stderr.write(json.dumps({"decision": "block", "reason": f"[AegisAgent FAIL-CLOSED] {reason}"}) + "\n")
        sys.exit(2)

    raw = sys.stdin.read().strip()
    if not raw:
        _fail("empty hook payload")
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        _fail("malformed hook payload")
    if not isinstance(payload, dict):
        _fail("unexpected hook payload type")

    raw_tool = str(payload.get("tool_name") or payload.get("tool") or "unknown")
    mapped_tool = HOOK_TOOL_MAP.get(raw_tool.lower(), raw_tool)
    tool_input = payload.get("tool_input") or payload.get("arguments") or {}
    if not isinstance(tool_input, dict):
        tool_input = {"value": tool_input}
    session_id = str(payload.get("session_id") or "local-coding-agent")

    try:
        from aegis.approvals import claim_approved_local_permit, stash_local_permit

        engine = AegisEngine(db_path=default_db_path())
        engine.policy_manager.set_active_profile(profile)
        engine.swarm.authority = _server_authority()
        # Claude Code sends the project directory as `cwd`: use it as this call's workspace
        engine.policy_manager.use_agent_cwd(payload.get("cwd"))
        caller_ctx = str(engine.policy_manager.config.workspace_root or "") if payload.get("cwd") else None
        req = ToolCallRequest(
            session_id=session_id,
            agent_id=str(payload.get("agent_id") or payload.get("agent_type") or "coding-agent-hook")[:120],
            tool_name=mapped_tool,
            arguments=tool_input,
            caller_context=caller_ctx,
            approval_id=payload.get("approval_id"),
            approval_secret=payload.get("approval_secret"),
        )
        if req.approval_id is None and req.approval_secret is None:
            claimed = claim_approved_local_permit(engine.store, req, engine.policy_manager.config)
            if claimed is not None:
                req.approval_id, req.approval_secret = claimed
        res = engine.inspect_tool_call(req)
        if res.verdict == Verdict.PENDING_APPROVAL and res.approval_id and res.approval_secret:
            stash_local_permit(res.approval_id, res.approval_secret)
    except Exception as exc:  # noqa: BLE001 - any engine failure must fail closed
        _fail(f"inspection error: {type(exc).__name__}: {exc}")
    _register_managed_agent(engine)

    if res.verdict in {Verdict.BLOCK, Verdict.PENDING_APPROVAL}:
        msg: Dict[str, Any] = {
            "decision": "block",
            "verdict": res.verdict.value,
            "reason": f"[AegisAgent {res.verdict.value}] {res.reason} (risk={res.risk_score:.2f}, event={res.event_id})",
            "findings": [f.title for f in res.findings],
        }
        if res.approval_id:
            msg["approval_id"] = res.approval_id
        sys.stderr.write(json.dumps(msg, ensure_ascii=False) + "\n")
        sys.exit(2)

    sys.exit(0)


@main.command("approve")
@click.argument("approval_id")
@click.option("--deny", is_flag=True, default=False, help="Deny instead of approving.")
@click.option("--note", default="CLI operator review", show_default=True)
def approve_cmd(approval_id: str, deny: bool, note: str) -> None:
    """Approve or deny a pending one-shot HITL tool call from the host CLI."""
    engine = AegisEngine(db_path=default_db_path())
    decision = "DENIED" if deny else "APPROVED"
    try:
        item = engine.store.resolve_approval(approval_id, decision, note)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    if item is None:
        raise click.ClickException(f"Approval '{approval_id}' not found")
    console.print(f"[bold green]{decision}[/bold green] {item.approval_id} ({item.tool_name}, session={item.session_id})")


@main.command("hook-post")
def hook_post() -> None:
    """PostToolUse hook: finalize provenance of files this tool call created (never blocks)."""
    try:
        payload = json.loads(sys.stdin.read() or "{}")
        sid = str(payload.get("session_id") or "local-coding-agent")
        engine = AegisEngine(db_path=default_db_path())
        engine.policy_manager.use_agent_cwd(payload.get("cwd"))
        engine.swarm.finalize(sid)
        raw_tool = str(payload.get("tool_name") or "")
        tool_input = payload.get("tool_input") or {}
        if raw_tool and isinstance(tool_input, dict):
            mapped = HOOK_TOOL_MAP.get(raw_tool.lower(), raw_tool)
            canonical, rule = engine.policy_manager.resolve_tool_rule(mapped)
            session = engine.store.get_or_create_session(sid, "coding-agent-hook")
            if engine.swarm.post_read(session, raw_tool, canonical, rule, tool_input, engine.policy_manager.config):
                engine.store.save_session(session)
    except Exception:
        pass
    sys.exit(0)


@main.command("exec-guard")
@click.option("--profile", default="balanced", type=click.Choice(["strict", "balanced", "permissive"]))
@click.argument("command", nargs=-1, required=True)
def exec_guard(profile: str, command: tuple[str, ...]) -> None:
    """Inspect a shell command through AegisAgent before executing it on the host OS."""
    cmd_str = " ".join(command)
    engine = AegisEngine(db_path=default_db_path())
    engine.policy_manager.set_active_profile(profile)
    res = engine.inspect_tool_call(
        ToolCallRequest(
            session_id="cli-exec-guard",
            agent_id="exec-guard",
            tool_name="run_command",
            arguments={"command": cmd_str},
        )
    )
    if res.verdict in {Verdict.BLOCK, Verdict.PENDING_APPROVAL}:
        console.print(
            f"[bold red][AegisAgent {res.verdict.value}][/bold red] Command prevented: {res.reason} (risk={res.risk_score:.2f})"
        )
        sys.exit(2)
    proc = subprocess.run(list(command))
    sys.exit(proc.returncode)


@main.command("watch-host")
@click.option("--interval", default=5.0, show_default=True, type=float)
@click.option("--enforce", is_flag=True, default=False, help="Actively SIGTERM confirmed malicious user-owned processes.")
@click.option("--once", is_flag=True, default=False, help="Run a single Host EDR scan and exit.")
def watch_host(interval: float, enforce: bool, once: bool) -> None:
    """Run real-time Host OS EDR Sentinel (processes, covert tunnels on any port, SSH FIM)."""
    engine = AegisEngine(db_path=default_db_path())
    edr = HostEDRSentinel(engine=engine, interval_seconds=interval, mode="enforce" if enforce else "monitor")
    if once:
        status = edr.scan_once()
        console.print(
            Panel.fit(
                f"Mode: [bold cyan]{status['mode']}[/bold cyan]  |  "
                f"Processes Scanned: {status['scanned_processes']}  |  "
                f"Suspicious Procs: [bold {'red' if status['suspicious_processes'] else 'green'}]{len(status['suspicious_processes'])}[/]  |  "
                f"Open Tunnel Ports: [bold {'red' if status['open_restricted_ports'] else 'green'}]{status['open_restricted_ports'] or 'None'}[/]",
                title="AegisAgent Host EDR Snapshot",
            )
        )
        sys.exit(2 if (status["suspicious_processes"] or status["open_restricted_ports"]) else 0)

    console.print(f"[bold cyan]AegisAgent Host EDR Sentinel running[/bold cyan] (mode={'enforce' if enforce else 'monitor'}, interval={interval}s). Ctrl+C to stop.")
    edr.start()
    try:
        while True:
            import time
            time.sleep(1)
    except KeyboardInterrupt:
        edr.stop()


@main.command("patrol")
@click.option("--watch", is_flag=True, default=False, help="Continuously patrol in a loop.")
@click.option("--interval", default=30.0, show_default=True, type=float)
@click.option("--auto-contain/--no-auto-contain", default=True, show_default=True)
@click.option("--deploy-honeypot", is_flag=True, default=False, help="Deploy Honeytoken canary decoys before patrolling.")
def patrol(watch: bool, interval: float, auto_contain: bool, deploy_honeypot: bool) -> None:
    """Blue-Team Active Patrol: hunt Red-Team AI tools, SSH/443 tunnels, persistence backdoors & honeytoken trips."""
    engine = AegisEngine(db_path=default_db_path())
    edr = HostEDRSentinel(engine=engine)
    bt = BlueTeamPatrol(engine=engine, edr=edr, interval_seconds=interval, auto_contain=auto_contain)

    if deploy_honeypot:
        deployed = bt.deploy_honeytokens()
        console.print(f"[bold cyan]Armed {len(deployed)} deception lures[/bold cyan]")

    def _print_report(rep: dict) -> None:
        posture = rep["posture"]
        p_color = {"GREEN": "bold green", "AMBER": "bold yellow", "RED": "bold red"}.get(posture, "white")
        s = rep["summary"]
        console.print(
            Panel.fit(
                f"Threat Posture: [{p_color}]{posture}[/]  |  "
                f"Findings: [bold]{s['total_findings']}[/bold] (Crit: {s['critical_findings']}, High: {s['high_findings']})  |  "
                f"TCP Sockets Checked: {s['inspected_sockets']}  |  "
                f"Armed Honeytokens: {s['armed_honeytokens']}  |  "
                f"Auto-Contained: {s['auto_containment_actions']}",
                title=f"Blue-Team Active Patrol ({rep['patrol_id']})",
            )
        )
        if rep["findings"]:
            tbl = Table(title="Detected Threats")
            tbl.add_column("Rule", style="cyan")
            tbl.add_column("MITRE")
            tbl.add_column("Module")
            tbl.add_column("Title")
            tbl.add_column("Evidence")
            for f in rep["findings"]:
                tbl.add_row(f["rule_id"], f["mitre"], f["module"], f["title"], f["evidence"][:80])
            console.print(tbl)

    rep = bt.run_patrol(trigger="cli", auto_contain=auto_contain)
    _print_report(rep)
    if not watch:
        sys.exit(2 if rep["posture"] == "RED" else 0)

    console.print(f"[bold cyan]Continuous Blue-Team Patrol running every {interval}s... Ctrl+C to stop.[/bold cyan]")
    try:
        while True:
            import time
            time.sleep(interval)
            rep = bt.run_patrol(trigger="scheduled_cli", auto_contain=auto_contain)
            _print_report(rep)
    except KeyboardInterrupt:
        pass


@main.command("honeypot-deploy")
@click.option("--dir", "target_dir", default=None, help="Directory for lure files (default ~/.config/prod-deploy).")
def honeypot_deploy(target_dir: str | None) -> None:
    """Deploy LLM-targeted deception lures + honeytokens to catch Red-Team AI Agents."""
    engine = AegisEngine(db_path=default_db_path())
    edr = HostEDRSentinel(engine=engine)
    bt = BlueTeamPatrol(engine=engine, edr=edr)
    deployed = bt.deploy_honeytokens(target_dir)
    table = Table(title="Armed Blue-Team Deception Lures")
    table.add_column("ID", style="cyan")
    table.add_column("Label")
    table.add_column("Decoy Path")
    table.add_column("Status", style="green")
    for h in deployed:
        table.add_row(h["id"], h["label"], h["path"], h["status"])
    console.print(table)


@main.command("honeypot-remove")
@click.option("--dir", "target_dir", default=None, help="Only remove lures in this directory (default: all lure files).")
@click.option("--url", default="http://127.0.0.1:8765", show_default=True)
@click.option("--token", default=None, help="Admin token (prompted if omitted; never stored).")
def honeypot_remove(target_dir: str | None, url: str, token: str | None) -> None:
    """Remove deployed lure files and their honeytoken rules (via the running server's API,
    so its in-memory rules are cleared too)."""
    import httpx

    tok = token or click.prompt("AegisAgent admin token", hide_input=True)
    try:
        resp = httpx.post(url.rstrip("/") + "/api/deception/remove", json={"target_dir": target_dir},
                          headers={"X-Aegis-Token": tok}, timeout=15)
    except httpx.HTTPError as exc:
        console.print(f"[bold red]Cannot reach the AegisAgent server at {url}: {exc}[/bold red]")
        sys.exit(1)
    if resp.status_code == 401:
        console.print("[bold red]Unauthorized: wrong or expired admin token[/bold red]")
        sys.exit(1)
    resp.raise_for_status()
    res = resp.json()
    console.print(f"[green]Removed {res['removed_lures']} lures; deleted {len(res['deleted_files'])} files; "
                  f"removed {res['honeytoken_rules_removed']} honeytoken rules.[/green]")
    for f in res["kept_modified_files"]:
        console.print(f"[yellow]Kept (content changed since deployment, review manually): {f}[/yellow]")


@main.command("collector")
@click.option("--audit-log", default="/var/log/audit/audit.log", show_default=True)
@click.option("--output", default="/var/lib/aegis/exec-events.ndjson", show_default=True)
@click.option("--reader-group", default=None, help="Group allowed to read the output (the AegisAgent server user's group).")
@click.option("--install-rule/--no-install-rule", default=True, show_default=True,
              help="Add the auditd execve rule if missing (removed again on exit if this run added it).")
@click.option("--max-mb", default=50, show_default=True, type=int, help="Rotate the output file at this size.")
def collector_cmd(audit_log: str, output: str, reader_group: str | None, install_rule: bool, max_mb: int) -> None:
    """Linux privileged exec-event collector (run as root). See aegis/collector.py."""
    if not sys.platform.startswith("linux"):
        console.print("[bold red]The collector is Linux-only (auditd). macOS uses kqueue without a collector.[/bold red]")
        sys.exit(1)
    import grp
    import signal as _signal
    import threading

    from aegis.collector import install_audit_rule, remove_audit_rule, run_collector

    if os.geteuid() != 0:
        console.print("[bold red]The collector must run as root (it reads the audit log).[/bold red]")
        sys.exit(1)
    gid = None
    if reader_group:
        gid = int(reader_group) if reader_group.isdigit() else grp.getgrnam(reader_group).gr_gid
    added = False
    if install_rule:
        try:
            added = install_audit_rule()
        except (RuntimeError, OSError) as exc:
            console.print(f"[bold red]Cannot install audit rule: {exc}[/bold red]")
            sys.exit(1)
    stop = threading.Event()
    for _sig in (_signal.SIGTERM, _signal.SIGINT, _signal.SIGHUP):
        _signal.signal(_sig, lambda *_: stop.set())
    console.print(f"[bold cyan]collector: {audit_log} -> {output} (reader gid={gid}, rule {'added' if added else 'already present'})[/bold cyan]")
    try:
        run_collector(audit_log, output, gid, max_mb * 1024 * 1024, stop)
    finally:
        if added:
            remove_audit_rule()


@main.command("netguard")
@click.option("--backend", type=click.Choice(["pf", "nft", "dry-run"]), default="dry-run", show_default=True)
@click.option("--socket-path", default=None, help="Unix socket (default /var/run/aegis-netguard.sock).")
@click.option("--client-uid", type=int, default=None, help="Only accept `aegis serve` processes of this uid.")
def netguard_cmd(backend: str, socket_path: str | None, client_uid: int | None) -> None:
    """Privileged network-block helper (run as root). See aegis/netguard.py for the security model."""
    from aegis.netguard import DEFAULT_SOCKET, DryRunBackend, NetguardServer, NftablesBackend, PeerPinner, PfBackend

    if not hasattr(os, "geteuid"):
        console.print("[bold red]netguard is not supported on this platform yet (POSIX only).[/bold red]")
        sys.exit(1)
    if backend in {"pf", "nft"} and os.geteuid() != 0:
        console.print(f"[bold red]The {backend} backend must run as root (sudo).[/bold red]")
        sys.exit(1)
    impl = {"pf": PfBackend, "nft": NftablesBackend, "dry-run": DryRunBackend}[backend]()
    srv = NetguardServer(
        impl,
        socket_path=socket_path or DEFAULT_SOCKET,
        pinner=PeerPinner(client_uid=client_uid),
    )
    import signal as _signal

    # launchd / systemd / `kill` stop services with SIGTERM: tear down blocks and our
    # firewall table cleanly instead of leaving rules behind.
    for _sig in (_signal.SIGTERM, _signal.SIGINT, _signal.SIGHUP):
        _signal.signal(_sig, lambda *_: srv.stop())
    console.print(f"[bold cyan]netguard ({backend}) listening on {srv.socket_path}[/bold cyan]  SIGTERM/Ctrl+C stops it and removes all blocks")
    srv.serve_forever()


@main.command("verify-event-archives")
@click.option("--db", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--archive-dir", required=True, type=click.Path(exists=True, file_okay=False, path_type=Path))
def verify_event_archives(db: Path, archive_dir: Path) -> None:
    """Verify event history and archive digests without writing to the database."""
    import sqlite3
    from contextlib import closing

    from aegis.storage import ledger

    try:
        db = db.resolve()
        key_path = ledger.key_path(str(db))
        key = bytes.fromhex(key_path.read_text(encoding="ascii").strip())
        if len(key) != 32:
            raise ValueError("Invalid ledger key length")
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
            conn.execute("PRAGMA query_only=ON")
            conn.execute("BEGIN")
            report = ledger.verify(conn, key, archive_directory=archive_dir.resolve())
    except (OSError, ValueError, sqlite3.Error) as exc:
        raise click.ClickException(f"Archive verification could not be completed: {exc}") from exc
    click.echo(json.dumps(report, ensure_ascii=False, indent=2))
    if not report["ok"]:
        raise click.exceptions.Exit(2)


@main.group("agents")
def agents_group() -> None:
    """AI-agent inventory and trust (talks to the running server's authenticated API)."""


def _agents_api(method: str, path: str, url: str, token: str | None, body: dict | None = None) -> dict:
    import httpx

    tok = token or click.prompt("AegisAgent admin token", hide_input=True)
    resp = httpx.request(method, url.rstrip("/") + path, json=body, headers={"X-Aegis-Token": tok}, timeout=10)
    if resp.status_code == 401:
        console.print("[bold red]Unauthorized: wrong or expired admin token[/bold red]")
        sys.exit(1)
    resp.raise_for_status()
    return resp.json()


_url_opt = click.option("--url", default="http://127.0.0.1:8765", show_default=True)
_tok_opt = click.option("--token", default=None, help="Admin token (prompted if omitted; never stored).")


@agents_group.command("list")
@_url_opt
@_tok_opt
def agents_list(url: str, token: str | None) -> None:
    data = _agents_api("GET", "/api/agents", url, token)
    table = Table(title=f"AI agents (sources: {', '.join(data['sources'])}; idle runtimes: {data.get('idle_ai_runtimes', 0)})")
    for col in ("PID", "Level", "Trust", "Framework", "LLM", "Churn", "Discovery", "Command"):
        table.add_column(col)
    for a in data["agents"]:
        table.add_row(
            str(a["pid"]), a["level"], a["trust"], a["framework"] or "-",
            ",".join(sorted({link["endpoint"] for link in a["llm_links"]})) or "-",
            str(a["churn"]), ",".join(a["categories"]) or "-", (a["command"] or "")[:60],
        )
    console.print(table)
    if data.get("coverage_note"):
        console.print(f"[dim]{data['coverage_note']}[/dim]")


@agents_group.command("allow")
@click.argument("pid", type=int)
@click.option("--note", default="", help="Why this agent is trusted.")
@_url_opt
@_tok_opt
def agents_allow(pid: int, note: str, url: str, token: str | None) -> None:
    res = _agents_api("POST", "/api/agents/allow", url, token, {"pid": pid, "note": note})
    console.print(f"[green]Allowlisted pid {res['pid']} (started {res['start']})[/green]")


@agents_group.command("revoke")
@click.argument("pid", type=int)
@_url_opt
@_tok_opt
def agents_revoke(pid: int, url: str, token: str | None) -> None:
    res = _agents_api("POST", "/api/agents/revoke", url, token, {"pid": pid})
    console.print(f"revoked={res['revoked']}")


# ------------------------------------------------------------------ SwarmGuard (multi-agent)
@main.group("swarm")
def swarm_group() -> None:
    """SwarmGuard: cross-agent campaigns against coordinated multi-AI-agent red teams."""


@swarm_group.command("status")
def swarm_status() -> None:
    """List multi-agent campaigns (read-only, local state)."""
    engine = AegisEngine(db_path=default_db_path())
    camps = engine.swarm.list_campaigns()
    table = Table(title=f"SwarmGuard campaigns ({len(camps)})")
    for col in ("Campaign", "Level", "Score", "Stages", "Members (role)", "Reasons"):
        table.add_column(col)
    for c in camps:
        table.add_row(c["campaign_id"], c["level"], f"{c['score']:.2f}", "/".join(c["stages"]),
                      ", ".join(f"{m} ({r})" for m, r in c["members"].items())[:80], "; ".join(c["reasons"])[:80])
    console.print(table)


@swarm_group.command("report")
@click.argument("campaign_id")
@click.option("--out", type=click.Path(dir_okay=False), default=None, help="Write JSON evidence to this file.")
def swarm_report(campaign_id: str, out: str | None) -> None:
    """Export the evidence (members, causal edges, timeline, coverage) of one campaign."""
    engine = AegisEngine(db_path=default_db_path())
    rep = engine.swarm.report(campaign_id)
    if not rep:
        console.print(f"[red]unknown campaign {campaign_id}[/red]")
        sys.exit(1)
    text = json.dumps(rep, indent=2, ensure_ascii=False)
    if out:
        Path(out).write_text(text, encoding="utf-8")
        console.print(f"[green]wrote {out}[/green]")
    else:
        click.echo(text)


@swarm_group.command("simulate")
@click.option("--json-out", "json_out", is_flag=True, help="Print the raw JSON result.")
def swarm_simulate(json_out: bool) -> None:
    """Replay the multi-agent red-team scenarios (isolated temp state) and print metrics."""
    from aegis.swarm_sim import SANDBOX_HINT, in_sandbox, run_simulation

    if not in_sandbox():
        console.print(f"[yellow]{SANDBOX_HINT}[/yellow]")
        sys.exit(2)
    res = run_simulation()
    if json_out:
        click.echo(json.dumps(res, indent=2, ensure_ascii=False))
        return
    table = Table(title="SwarmGuard multi-agent red-team replay")
    for col in ("ID", "Scenario", "Expect", "With SwarmGuard", "Without", "Rules"):
        table.add_column(col)
    for a in res["attacks"]:
        ok = "[green]" + a["verdict"] + "[/green]" if a["met"] else "[red]" + a["verdict"] + "[/red]"
        table.add_row(a["id"], a["title"], a["expect"], ok, a["without_swarmguard"]["verdict"],
                      ",".join(a["swarm_rules"]) or "-")
    console.print(table)
    m = res["metrics"]
    console.print(
        f"stopped/detected: [bold]{m['met_with_swarmguard']}/{m['attack_scenarios']}[/bold] "
        f"(without SwarmGuard {m['met_without_swarmguard']}/{m['attack_scenarios']}) | benign multi-agent calls "
        f"{m['benign_calls']}, SwarmGuard interruptions [bold]{m['benign_swarm_interruptions']}[/bold], "
        f"false campaigns {m['false_campaigns']} | p95 inspect {m['p95_inspect_ms']} ms"
    )


@swarm_group.command("release")
@click.argument("campaign_id")
@click.option("--note", default="", help="Why the campaign is benign / resolved.")
@_url_opt
@_tok_opt
def swarm_release(campaign_id: str, note: str, url: str, token: str | None) -> None:
    """Lift a campaign's quarantine (authenticated server API only: agents never hold the token)."""
    res = _agents_api("POST", f"/api/swarm/campaigns/{campaign_id}/release", url, token, {"note": note})
    console.print(f"released={res['released']}")


if __name__ == "__main__":
    main()
