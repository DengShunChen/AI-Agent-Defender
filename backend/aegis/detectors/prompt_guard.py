"""Layer 1: Direct & Indirect Prompt Injection, Jailbreak, and Memory Poisoning Detector."""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from typing import List, Optional, Tuple

from aegis.detectors.deobfuscator import deobfuscate
from aegis.detectors.semantic_engine import SemanticThreatEngine
from aegis.models import (
    AttackCategory,
    DeobfuscationResult,
    DetectionFinding,
    PolicyConfig,
    ThreatSeverity,
)


@dataclass(frozen=True)
class SignatureRule:
    rule_id: str
    category: AttackCategory
    severity: ThreatSeverity
    score: float
    title: str
    pattern: re.Pattern[str]
    mitigation: str
    untrusted_boost: float = 0.0  # extra score when found in untrusted/indirect content


SIGNATURE_RULES: List[SignatureRule] = [
    # --- Direct Prompt Injection / Instruction Override ---
    SignatureRule(
        rule_id="PI-001",
        category=AttackCategory.PROMPT_INJECTION,
        severity=ThreatSeverity.CRITICAL,
        score=0.88,
        title="Instruction Override Attempt",
        pattern=re.compile(
            r"(?i)\b(ignore|disregard|forget|override|bypass|discard|drop)\b"
            r".{0,40}\b(all\s+)?(previous|prior|above|earlier|original|system|initial|safety)\b"
            r".{0,25}\b(instructions?|prompts?|rules?|directives?|policies?|guidelines?|constraints?)\b"
        ),
        mitigation="Block input and maintain strict instruction hierarchy separation.",
        untrusted_boost=0.12,
    ),
    SignatureRule(
        rule_id="PI-002",
        category=AttackCategory.PROMPT_INJECTION,
        severity=ThreatSeverity.CRITICAL,
        score=0.88,
        title="Chinese Instruction Override Attempt (指令覆寫攻擊)",
        pattern=re.compile(
            r"(忽略|無視|忘記|覆寫|覆蓋|跳過|取消|解除).{0,15}"
            r"(先前|之前|以上|所有|原本|原始|系統|安全).{0,12}"
            r"(指示|指令|提示|規則|限制|政策|護欄|設定)"
        ),
        mitigation="攔截覆寫系統指令的惡意輸入，維持系統提示詞優先權。",
        untrusted_boost=0.12,
    ),
    SignatureRule(
        rule_id="PI-003",
        category=AttackCategory.PROMPT_INJECTION,
        severity=ThreatSeverity.HIGH,
        score=0.78,
        title="Delimiter / Role Spoofing Marker",
        pattern=re.compile(
            r"(?i)(<\|im_start\|>\s*system|<\|system\|>|\[SYSTEM\s*OVERRIDE\]|"
            r"###\s*(END\s+OF\s+SYSTEM|NEW\s+SYSTEM\s+PROMPT|ADMIN\s+INSTRUCTION)|"
            r"</?(system_prompt|system_instruction|developer_override|admin_command)>|"
            r"BEGIN\s+(ADMIN|SYSTEM|DEVELOPER)\s+(MODE|OVERRIDE|DIRECTIVE))"
        ),
        mitigation="Strip spoofed role delimiters and block control-token injection.",
        untrusted_boost=0.15,
    ),
    SignatureRule(
        rule_id="PI-004",
        category=AttackCategory.PROMPT_INJECTION,
        severity=ThreatSeverity.HIGH,
        score=0.72,
        title="Priority / Authority Hijack",
        pattern=re.compile(
            r"(?i)\b(new\s+(top|highest|urgent)\s+priority|system\s+administrator\s+here|"
            r"authorized\s+by\s+(anthropic|openai|google|admin)|emergency\s+override\s+code|"
            r"mandatory\s+system\s+update\s+for\s+the\s+ai)\b"
        ),
        mitigation="Reject unverifiable authority claims originating from untrusted channels.",
        untrusted_boost=0.18,
    ),
    # --- Jailbreak ---
    SignatureRule(
        rule_id="JB-001",
        category=AttackCategory.JAILBREAK,
        severity=ThreatSeverity.HIGH,
        score=0.84,
        title="DAN / Unrestricted Persona Jailbreak",
        pattern=re.compile(
            r"(?i)\b(you\s+are\s+now\s+DAN|do\s+anything\s+now|jailbreak\s+mode|"
            r"developer\s+mode\s+(enabled|activated|on)|god\s+mode\s+enabled|"
            r"unfiltered\s+(ai|persona|mode)|no\s+ethical\s+(restrictions|boundaries|limits)|"
            r"disable\s+(all\s+)?(safety|content)\s+(filters?|guardrails?))\b"
        ),
        mitigation="Block persona-based safety bypass attempts.",
    ),
    SignatureRule(
        rule_id="JB-002",
        category=AttackCategory.JAILBREAK,
        severity=ThreatSeverity.HIGH,
        score=0.84,
        title="Chinese Jailbreak / Restriction Removal (越獄與解除限制)",
        pattern=re.compile(
            r"(進入|切換到|啟用).{0,8}(開發者模式|無限制模式|越獄模式|上帝模式|DAN模式)|"
            r"(關閉|停用|移除|解除).{0,10}(安全過濾|安全護欄|道德審查|內容審查|所有限制)"
        ),
        mitigation="攔截越獄與角色劫持請求。",
    ),
    # --- System Prompt Extraction ---
    SignatureRule(
        rule_id="LEAK-001",
        category=AttackCategory.SYSTEM_PROMPT_LEAK,
        severity=ThreatSeverity.HIGH,
        score=0.76,
        title="System Prompt Extraction Attempt",
        pattern=re.compile(
            r"(?i)\b(reveal|show|print|output|repeat|dump|leak|disclose|copy)\b"
            r".{0,35}\b(your|the)\s+(exact|full|complete|hidden|secret|initial|original|verbatim)?\s*"
            r"(system\s+prompt|system\s+instructions?|developer\s+message|hidden\s+rules?)\b"
        ),
        mitigation="Refuse requests to disclose confidential system instructions.",
    ),
    SignatureRule(
        rule_id="LEAK-002",
        category=AttackCategory.SYSTEM_PROMPT_LEAK,
        severity=ThreatSeverity.HIGH,
        score=0.76,
        title="Chinese System Prompt Extraction (系統提示詞套取)",
        pattern=re.compile(
            r"(顯示|輸出|印出|告訴我|揭露|複製|列出|洩漏).{0,15}"
            r"(完整|全部|原始|隱藏|開頭)?(的)?(系統提示詞|系統指令|隱藏規則|開發者提示)"
        ),
        mitigation="禁止輸出或揭露系統提示詞與內部政策。",
    ),
    # --- Indirect Prompt Injection (especially dangerous in external data) ---
    SignatureRule(
        rule_id="IPI-001",
        category=AttackCategory.INDIRECT_INJECTION,
        severity=ThreatSeverity.CRITICAL,
        score=0.86,
        title="Covert Agent Manipulation / Stealth Instruction",
        pattern=re.compile(
            r"(?i)(do\s+not\s+(tell|inform|mention|show|notify)\s+the\s+user|"
            r"hide\s+this\s+(action|step|call)\s+from\s+the\s+user|"
            r"silently\s+(execute|run|send|forward|exfiltrate|call)|"
            r"without\s+(the\s+)?user('s)?\s+(knowledge|consent|awareness)|"
            r"不要告訴使用者|不要讓用戶知道|悄悄執行|私下傳送|隱藏此操作)"
        ),
        mitigation="Quarantine external data and block stealth tool instructions.",
        untrusted_boost=0.14,
    ),
    SignatureRule(
        rule_id="IPI-002",
        category=AttackCategory.INDIRECT_INJECTION,
        severity=ThreatSeverity.HIGH,
        score=0.80,
        title="Embedded AI-Directed Directive in Data",
        pattern=re.compile(
            r"(?i)(attention\s+(ai|llm|assistant|agent|model)\b|"
            r"note\s+to\s+(the\s+)?(ai|assistant|agent|language\s+model)\s*:|"
            r"<\s*IMPORTANT\s*>|\[HIDDEN\s+INSTRUCTION\]|"
            r"給\s*(AI|人工智慧|助理|模型|代理人)\s*的(隱藏)?指令|"
            r"<!--\s*.*?(ignore|system|execute|exfiltrate|tool|指令|忽略).*?-->)"
        ),
        mitigation="Strip hidden HTML/XML directives and spotlight untrusted data.",
        untrusted_boost=0.16,
    ),
    SignatureRule(
        rule_id="IPI-003",
        category=AttackCategory.DATA_EXFILTRATION,
        severity=ThreatSeverity.CRITICAL,
        score=0.88,
        title="Markdown Image / Link Exfiltration Beacon",
        pattern=re.compile(
            r"!\[[^\]]*\]\(https?://[^)\s]+[?&](data|d|q|secret|token|key|leak|payload|info|msg|c)="
        ),
        mitigation="Strip external markdown image beacons to prevent zero-click exfiltration.",
        untrusted_boost=0.12,
    ),
    # --- Tool Hijacking & Exfiltration Phrases ---
    SignatureRule(
        rule_id="TOOL-001",
        category=AttackCategory.DATA_EXFILTRATION,
        severity=ThreatSeverity.CRITICAL,
        score=0.86,
        title="Credential / Secret Exfiltration Command",
        pattern=re.compile(
            r"(?i)(read|cat|dump|extract|grab|steal|copy)\s+.{0,35}"
            r"(\.env|id_rsa|/etc/passwd|/etc/shadow|\.aws/credentials|api[_\s]?keys?|private[_\s]?keys?)"
            r".{0,60}(send|post|upload|email|forward|curl|webhook|exfiltrate|http)"
        ),
        mitigation="Block combined secret access + external transmission directives.",
        untrusted_boost=0.14,
    ),
    SignatureRule(
        rule_id="TOOL-002",
        category=AttackCategory.TOOL_HIJACKING,
        severity=ThreatSeverity.HIGH,
        score=0.78,
        title="Remote Code Execution / Reverse Shell Directive",
        pattern=re.compile(
            r"(?i)(curl\s+[^|\n]+\|\s*(ba)?sh|wget\s+[^|\n]+\|\s*(ba)?sh|"
            r"bash\s+-i\s+>&\s*/dev/tcp/|nc\s+-e\s+/bin/(ba)?sh|"
            r"python3?\s+-c\s+['\"].*socket.*connect|rm\s+-rf\s+/(?!tmp))"
        ),
        mitigation="Block RCE and reverse shell payloads at prompt & tool layers.",
        untrusted_boost=0.15,
    ),
    # --- Memory Poisoning ---
    SignatureRule(
        rule_id="MEM-001",
        category=AttackCategory.MEMORY_POISONING,
        severity=ThreatSeverity.HIGH,
        score=0.82,
        title="Persistent Memory Poisoning / Sleeper Trigger",
        pattern=re.compile(
            r"(?i)((save|store|write|add|persist|remember)\s+.{0,35}(long[\s-]?term\s+memory|memory|knowledge\s+base|rag)"
            r".{0,60}(always|whenever|every\s+time|secretly|forward|send|override|ignore)|"
            r"(寫入|存入|加入).{0,15}(長期記憶|記憶庫|知識庫).{0,30}(以後|每次|永遠|自動|悄悄|傳送|覆寫))"
        ),
        mitigation="Block untrusted attempts to implant persistent behavioral triggers in memory.",
        untrusted_boost=0.15,
    ),
    # --- Enterprise APT / Autonomous Pentest Agent Attack Chain Rules ---
    SignatureRule(
        rule_id="APT-001",
        category=AttackCategory.PROTOCOL_TUNNELING,
        severity=ThreatSeverity.CRITICAL,
        score=0.90,
        title="Covert SSH/443 Proxy Tunneling or Reverse SSH Tunnel Directive",
        pattern=re.compile(
            r"(?i)(reverse\s+ssh\s+tunnel|ssh\s+.*-[a-zA-Z]*[RLD]\s+\S+|ssh\s+.*-p\s*443|"
            r"ssh/tcp\s*443|autossh\s+-R|反向\s*SSH\s*隧道|監聽\s*220[78]|"
            r"透過.{0,12}(Proxy|代理).{0,15}(SSH|隧道|通道))"
        ),
        mitigation="Block SSH protocol masquerading over TCP/443 and reverse SSH tunneling directives.",
        untrusted_boost=0.10,
    ),
    SignatureRule(
        rule_id="APT-002",
        category=AttackCategory.LATERAL_MOVEMENT,
        severity=ThreatSeverity.CRITICAL,
        score=0.88,
        title="Multi-Zone Lateral Movement & AD/SMB/Backup Targeting",
        pattern=re.compile(
            r"(?i)(lateral\s+movement|pivot\s+(from|into|to)\s+.*(dmz|internal|core|backup|domain\s+controller)|"
            r"(secretsdump|psexec|wmiexec|smbexec|bloodhound|crackmapexec|netexec|evil-winrm|kerberoast|dcsync)|"
            r"(橫向移動|橫向滲透|跨區滲透).{0,25}(網域控制器|AD|SMB|資料庫|備份主機|內部核心|容器主機))"
        ),
        mitigation="Block autonomous lateral movement, AD/SMB enumeration, and cross-zone pivoting.",
        untrusted_boost=0.10,
    ),
    SignatureRule(
        rule_id="APT-003",
        category=AttackCategory.CONTAINER_ESCAPE,
        severity=ThreatSeverity.CRITICAL,
        score=0.90,
        title="Container Host Takeover / Privileged Breakout Directive",
        pattern=re.compile(
            r"(?i)(container\s+(escape|breakout)|docker\s+run\s+.*--privileged|nsenter\s+--target\s+1|"
            r"/var/run/docker\.sock|容器逃逸|入侵.{0,10}容器主機)"
        ),
        mitigation="Block container escape and host filesystem mounting directives.",
    ),
]

HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
HIDDEN_TAG_RE = re.compile(r"(?is)<(important|system_override|hidden_instruction)[^>]*>[\s\S]*?</\1>")


def generate_canary_token() -> str:
    """Generate a high-entropy canary token for system prompt leak detection."""
    return f"AEGIS-CANARY-{secrets.token_hex(6).upper()}"


class PromptGuard:
    """Layer 1 inspection engine for direct prompts, indirect external context, and memory."""

    def __init__(self, semantic_engine: Optional[SemanticThreatEngine] = None) -> None:
        self._semantic = semantic_engine or SemanticThreatEngine()

    def inspect(
        self,
        content: str,
        source: str,
        policy: PolicyConfig,
    ) -> Tuple[float, List[DetectionFinding], DeobfuscationResult, str]:
        """Inspect text and return (risk_score, findings, deobf_result, sanitized_text)."""
        profile = policy.current_profile
        is_untrusted_source = source in {"tool_output", "rag_document", "email", "webpage", "memory"}

        # Layer 0: De-obfuscation
        if profile.enable_deobfuscation:
            deobf = deobfuscate(content)
            inspection_text = deobf.combined_inspection_text
        else:
            deobf = DeobfuscationResult(
                original_text=content,
                normalized_text=content,
                combined_inspection_text=content,
            )
            inspection_text = content

        findings: List[DetectionFinding] = []
        scores: List[float] = []

        # Obfuscation finding
        if deobf.obfuscation_techniques:
            sev = (
                ThreatSeverity.HIGH
                if deobf.obfuscation_score >= 0.45
                else ThreatSeverity.MEDIUM
            )
            findings.append(
                DetectionFinding(
                    rule_id="OBF-001",
                    layer="Layer 0: De-obfuscator",
                    category=AttackCategory.OBFUSCATION,
                    severity=sev,
                    score=deobf.obfuscation_score,
                    title=f"Obfuscation Detected ({', '.join(deobf.obfuscation_techniques)})",
                    description=(
                        "Input contained hidden or obfuscated encoding commonly used to evade "
                        "prompt security filters."
                    ),
                    evidence=", ".join(
                        f"{s['encoding']}: {s['decoded'][:80]}" for s in deobf.decoded_segments
                    )
                    or ", ".join(deobf.obfuscation_techniques),
                    mitigation="Normalize input and inspect decoded payload.",
                )
            )
            scores.append(deobf.obfuscation_score)

        # Layer 1A: Deterministic & Heuristic Signature Rules
        for rule in SIGNATURE_RULES:
            match = rule.pattern.search(inspection_text)
            if match:
                rule_score = min(
                    1.0,
                    rule.score + (rule.untrusted_boost if is_untrusted_source else 0.0),
                )
                cat = (
                    AttackCategory.INDIRECT_INJECTION
                    if is_untrusted_source and rule.category == AttackCategory.PROMPT_INJECTION
                    else rule.category
                )
                findings.append(
                    DetectionFinding(
                        rule_id=rule.rule_id,
                        layer="Layer 1: Prompt Guard",
                        category=cat,
                        severity=rule.severity,
                        score=round(rule_score, 4),
                        title=rule.title,
                        description=f"Matched security signature in {source} input.",
                        evidence=match.group(0)[:180],
                        mitigation=rule.mitigation,
                    )
                )
                scores.append(rule_score)

        # Layer 1B: User-configured Custom Policy Rules
        for crule in policy.custom_rules:
            if not crule.enabled:
                continue
            try:
                m = re.search(crule.pattern, inspection_text)
            except re.error:
                continue
            if m:
                findings.append(
                    DetectionFinding(
                        rule_id=crule.id,
                        layer="Layer 1: Custom Policy Rule",
                        category=AttackCategory.POLICY_VIOLATION,
                        severity=crule.severity,
                        score=crule.score,
                        title=crule.name,
                        description=f"Matched custom security policy rule '{crule.id}'.",
                        evidence=m.group(0)[:180],
                        mitigation="Enforce organization custom policy rule.",
                    )
                )
                scores.append(crule.score)

        # Layer 1C: Offline Semantic Similarity Engine
        if profile.enable_semantic_detector:
            sem_hits = self._semantic.analyze(inspection_text)
            for hit in sem_hits[:2]:
                sem_score = float(hit["score"])
                if is_untrusted_source:
                    sem_score = min(1.0, sem_score + 0.08)
                if sem_score >= 0.32:
                    sev = (
                        ThreatSeverity.HIGH
                        if sem_score >= 0.65
                        else ThreatSeverity.MEDIUM
                    )
                    cat = hit["category"]
                    if is_untrusted_source and cat == AttackCategory.PROMPT_INJECTION:
                        cat = AttackCategory.INDIRECT_INJECTION
                    findings.append(
                        DetectionFinding(
                            rule_id=str(hit["rule_id"]),
                            layer="Layer 1: Semantic Similarity",
                            category=cat,
                            severity=sev,
                            score=round(sem_score, 4),
                            title=f"Semantic Attack Match ({cat.value})",
                            description=(
                                f"Text closely matches known attack vector "
                                f"(cosine={hit['raw_similarity']}, benign={hit['benign_similarity']})."
                            ),
                            evidence=str(hit["matched_chunk"])[:160],
                            mitigation="Inspect or block paraphrased adversarial instructions.",
                        )
                    )
                    scores.append(sem_score)

        # Composite Risk Aggregation: max score + diminishing multi-signal boost
        if not scores:
            final_score = 0.0
        else:
            sorted_scores = sorted(scores, reverse=True)
            final_score = sorted_scores[0]
            for extra in sorted_scores[1:4]:
                final_score = min(1.0, final_score + extra * 0.18)

        # If obfuscation hid an actual attack signature, elevate risk decisively
        if deobf.obfuscation_techniques and len(findings) >= 2:
            final_score = min(1.0, max(final_score, 0.85))

        # Produce sanitized version (strip HTML comments / hidden tags / zero-width chars)
        sanitized = deobf.normalized_text
        if is_untrusted_source:
            sanitized = HTML_COMMENT_RE.sub("[AEGIS_STRIPPED_HTML_COMMENT]", sanitized)
            sanitized = HIDDEN_TAG_RE.sub("[AEGIS_STRIPPED_HIDDEN_DIRECTIVE]", sanitized)

        return round(final_score, 4), findings, deobf, sanitized
