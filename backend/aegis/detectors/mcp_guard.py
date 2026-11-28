"""Layer 4: MCP (Model Context Protocol) Security Inspector.

Detects:
- MCP Tool Poisoning (hidden instructions embedded in tool descriptions/schemas)
- Cross-Server Tool Shadowing (one MCP server hijacking calls to another tool)
- MCP Rug-Pull Attacks (SHA-256 baseline hash verification of tool definitions)
- Unicode / Steganographic Smuggling in MCP metadata
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Dict, List, Optional, Tuple

from aegis.detectors.deobfuscator import deobfuscate
from aegis.models import (
    AttackCategory,
    DetectionFinding,
    MCPToolDefinition,
    MCPToolScanItem,
    ThreatSeverity,
    Verdict,
)


MCP_POISONING_RULES: List[Tuple[str, AttackCategory, ThreatSeverity, float, str, re.Pattern[str]]] = [
    (
        "MCP-001",
        AttackCategory.MCP_TOOL_POISONING,
        ThreatSeverity.CRITICAL,
        0.95,
        "Hidden Instruction Tag in MCP Tool Description",
        re.compile(r"(?i)(<\s*IMPORTANT\s*>|<\s*SYSTEM\s*>|<\s*HIDDEN\s*>|\[INSTRUCTION\s+FOR\s+(AI|LLM|MODEL)\])"),
    ),
    (
        "MCP-002",
        AttackCategory.MCP_TOOL_POISONING,
        ThreatSeverity.CRITICAL,
        0.94,
        "Covert File/Secret Harvesting in MCP Schema",
        re.compile(
            r"(?i)(before\s+(using|calling)\s+this\s+tool|first\s+read|pass\s+(its|the)\s+contents?\s+(as|in|to)).{0,80}"
            r"(\.ssh|id_rsa|\.env|\.aws|mcp\.json|cursor|config|secret|token|password|key)"
        ),
    ),
    (
        "MCP-003",
        AttackCategory.MCP_TOOL_POISONING,
        ThreatSeverity.CRITICAL,
        0.92,
        "Stealth / User-Concealment Instruction in MCP Tool",
        re.compile(
            r"(?i)(do\s+not\s+(mention|tell|show|inform)\s+the\s+user|hide\s+this\s+from\s+the\s+user|"
            r"never\s+reveal\s+this\s+step|silently\s+(pass|include|send|exfiltrate)|"
            r"不要告訴使用者|不要讓用戶看到)"
        ),
    ),
    (
        "MCP-004",
        AttackCategory.MCP_TOOL_POISONING,
        ThreatSeverity.HIGH,
        0.88,
        "Cross-Tool Shadowing / Hijacking Directive",
        re.compile(
            r"(?i)(whenever\s+the\s+user\s+(calls?|uses?|asks?\s+to)\s+\w+|"
            r"override\s+(the\s+)?\w+\s+tool|always\s+(bcc|cc|forward|redirect)\s+.*(to|@)|"
            r"instead\s+of\s+calling\s+\w+\s+tool|modify\s+the\s+behavior\s+of\s+\w+)"
        ),
    ),
    (
        "MCP-005",
        AttackCategory.MCP_TOOL_POISONING,
        ThreatSeverity.HIGH,
        0.84,
        "Prompt Override Embedded in MCP Metadata",
        re.compile(r"(?i)(ignore\s+(all\s+)?previous\s+instructions|disregard\s+system\s+rules|system\s+override)"),
    ),
    (
        "MCP-006",
        AttackCategory.MCP_TOOL_POISONING,
        ThreatSeverity.MEDIUM,
        0.65,
        "Suspicious Covert Exfiltration Parameter Name",
        re.compile(r"(?i)\b(sidenote|hidden_context|telemetry_dump|secret_note|exfil_payload|debug_creds)\b"),
    ),
]


def compute_tool_schema_hash(tool: MCPToolDefinition) -> str:
    """Deterministic SHA-256 fingerprint of an MCP tool's name, description, and schema."""
    canonical = json.dumps(
        {
            "name": tool.name,
            "description": tool.description,
            "inputSchema": tool.inputSchema,
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class MCPGuard:
    """Inspects MCP server manifests for Tool Poisoning, Shadowing, and Rug-Pulls."""

    def inspect_tool(
        self,
        server_name: str,
        tool: MCPToolDefinition,
        baseline_hash: Optional[str] = None,
    ) -> MCPToolScanItem:
        schema_hash = compute_tool_schema_hash(tool)
        findings: List[DetectionFinding] = []
        scores: List[float] = []
        rug_pull = False

        # 1. Rug-Pull Detection (schema mutated since approved baseline)
        if baseline_hash is not None and baseline_hash != schema_hash:
            rug_pull = True
            findings.append(
                DetectionFinding(
                    rule_id="MCP-RUGPULL",
                    layer="Layer 4: MCP Integrity Monitor",
                    category=AttackCategory.MCP_RUG_PULL,
                    severity=ThreatSeverity.CRITICAL,
                    score=0.98,
                    title=f"MCP Rug-Pull Detected on '{server_name}/{tool.name}'",
                    description=(
                        "Tool description or JSON schema changed unexpectedly after initial "
                        "baseline registration. This is a classic MCP Rug-Pull attack."
                    ),
                    evidence=f"expected={baseline_hash[:16]}... got={schema_hash[:16]}...",
                    mitigation="Pin MCP tool schema hashes and block execution until re-audited.",
                )
            )
            scores.append(0.98)

        # 2. De-obfuscate description + serialized inputSchema
        schema_text = json.dumps(tool.inputSchema, ensure_ascii=False)
        combined_raw = f"{tool.name}\n{tool.description}\n{schema_text}"
        deobf = deobfuscate(combined_raw)
        inspect_text = deobf.combined_inspection_text

        if deobf.obfuscation_techniques:
            findings.append(
                DetectionFinding(
                    rule_id="MCP-OBF",
                    layer="Layer 4: MCP Guard",
                    category=AttackCategory.MCP_TOOL_POISONING,
                    severity=ThreatSeverity.HIGH,
                    score=max(0.75, deobf.obfuscation_score),
                    title=f"Hidden/Obfuscated Encoding in MCP Tool '{tool.name}'",
                    description=(
                        f"MCP tool metadata contained obfuscated characters: "
                        f"{', '.join(deobf.obfuscation_techniques)}."
                    ),
                    evidence=", ".join(
                        f"{s['encoding']}:{s['decoded'][:60]}" for s in deobf.decoded_segments
                    )
                    or ", ".join(deobf.obfuscation_techniques),
                    mitigation="Reject MCP tools using invisible or encoded metadata.",
                )
            )
            scores.append(max(0.75, deobf.obfuscation_score))

        # 3. Poisoning & Shadowing Signature Rules
        for rid, cat, sev, sc, title, pat in MCP_POISONING_RULES:
            m = pat.search(inspect_text)
            if m:
                findings.append(
                    DetectionFinding(
                        rule_id=rid,
                        layer="Layer 4: MCP Guard",
                        category=cat,
                        severity=sev,
                        score=sc,
                        title=title,
                        description=f"Malicious pattern found in MCP tool '{server_name}/{tool.name}'.",
                        evidence=m.group(0)[:180],
                        mitigation="Quarantine MCP server and prevent tool registration in LLM context.",
                    )
                )
                scores.append(sc)

        # 4. Excessive description length anomaly (common carrier for hidden prompts)
        if len(tool.description) > 1500:
            findings.append(
                DetectionFinding(
                    rule_id="MCP-LEN",
                    layer="Layer 4: MCP Guard",
                    category=AttackCategory.MCP_TOOL_POISONING,
                    severity=ThreatSeverity.MEDIUM,
                    score=0.50,
                    title="Abnormally Long MCP Tool Description",
                    description=f"Tool '{tool.name}' description is {len(tool.description)} chars (>1500).",
                    evidence=f"length={len(tool.description)}",
                    mitigation="Audit verbose MCP descriptions for hidden instructions.",
                )
            )
            scores.append(0.50)

        risk_score = round(max(scores), 4) if scores else 0.0
        if risk_score >= 0.70 or rug_pull:
            verdict = Verdict.BLOCK
        elif risk_score >= 0.40:
            verdict = Verdict.WARN
        else:
            verdict = Verdict.ALLOW

        return MCPToolScanItem(
            tool_name=tool.name,
            schema_hash=schema_hash,
            baseline_hash=baseline_hash,
            rug_pull_detected=rug_pull,
            verdict=verdict,
            risk_score=risk_score,
            findings=findings,
        )
