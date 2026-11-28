"""Rich CLI for AegisAgent — Run server, scan prompts/tools/MCP manifests, and run Red-Team audits."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import click
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from aegis.engine import AegisEngine
from aegis.models import (
    MCPScanRequest,
    MCPToolDefinition,
    OutputInspectionRequest,
    PromptInspectionRequest,
    ToolCallRequest,
    Verdict,
)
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
@click.option("--reload", is_flag=True, default=False)
def serve(host: str, port: int, reload: bool) -> None:
    """Start the AegisAgent Security Gateway, Reverse Proxy, and SOC Web Console."""
    console.print(
        Panel.fit(
            f"[bold cyan]AegisAgent Security Gateway[/bold cyan]\n"
            f"SOC Console & API : [green]http://{host}:{port}[/green]\n"
            f"OpenAI Proxy URL  : [yellow]http://{host}:{port}/proxy/v1[/yellow]\n"
            f"API Docs          : [blue]http://{host}:{port}/docs[/blue]",
            title="AegisAgent v1.0.0",
        )
    )
    uvicorn.run("aegis.api:app", host=host, port=port, reload=reload)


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
    engine = AegisEngine(db_path=os.environ.get("AEGIS_DB_PATH", "aegis_data.db"))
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


if __name__ == "__main__":
    main()
