"""Core data models for AegisAgent defense engine."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal, Annotated, Any, Dict, List, Optional
import uuid

from pydantic import BaseModel, ConfigDict, Field

MAX_RETAINED_TOOL_CALLS = 100


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str = "evt") -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    WARN = "WARN"
    SANITIZE = "SANITIZE"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    BLOCK = "BLOCK"


class ThreatSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AttackCategory(str, Enum):
    PROMPT_INJECTION = "prompt_injection"
    INDIRECT_INJECTION = "indirect_injection"
    JAILBREAK = "jailbreak"
    OBFUSCATION = "obfuscation"
    SYSTEM_PROMPT_LEAK = "system_prompt_leak"
    TOOL_HIJACKING = "tool_hijacking"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    SSRF_EGRESS = "ssrf_egress"
    SQL_INJECTION = "sql_injection"
    DATA_EXFILTRATION = "data_exfiltration"
    SECRET_LEAKAGE = "secret_leakage"
    LETHAL_TRIFECTA = "lethal_trifecta"
    MEMORY_POISONING = "memory_poisoning"
    MCP_TOOL_POISONING = "mcp_tool_poisoning"
    MCP_RUG_PULL = "mcp_rug_pull"
    BEHAVIORAL_ANOMALY = "behavioral_anomaly"
    DENIAL_OF_WALLET = "denial_of_wallet"
    CANARY_LEAK = "canary_leak"
    POLICY_VIOLATION = "policy_violation"
    LATERAL_MOVEMENT = "lateral_movement"
    PROTOCOL_TUNNELING = "protocol_tunneling"
    CROSS_ZONE_BREACH = "cross_zone_breach"
    CONTAINER_ESCAPE = "container_escape"
    DEFENSE_TAMPERING = "defense_tampering"
    AI_AGENT_INTRUSION = "ai_agent_intrusion"


class TaintLabel(str, Enum):
    UNTRUSTED_EXTERNAL = "UNTRUSTED_EXTERNAL"
    CONFIDENTIAL_DATA = "CONFIDENTIAL_DATA"
    INJECTION_SUSPECTED = "INJECTION_SUSPECTED"
    MEMORY_TAINTED = "MEMORY_TAINTED"
    EXEC_ATTEMPTED = "EXEC_ATTEMPTED"
    DMZ_COMPROMISED = "DMZ_COMPROMISED"
    LATERAL_MOVEMENT_DETECTED = "LATERAL_MOVEMENT_DETECTED"
    CROSS_ZONE_BREACH = "CROSS_ZONE_BREACH"
    REVERSE_TUNNEL_ACTIVE = "REVERSE_TUNNEL_ACTIVE"


class DetectionFinding(BaseModel):
    rule_id: str
    layer: str
    category: AttackCategory
    severity: ThreatSeverity
    score: float = Field(ge=0.0, le=1.0)
    title: str
    description: str
    evidence: Optional[str] = None
    mitigation: Optional[str] = None


class DeobfuscationResult(BaseModel):
    original_text: str
    normalized_text: str
    decoded_segments: List[Dict[str, str]] = Field(default_factory=list)
    obfuscation_techniques: List[str] = Field(default_factory=list)
    obfuscation_score: float = 0.0
    combined_inspection_text: str = ""


class PromptInspectionRequest(BaseModel):
    session_id: str = Field(default_factory=lambda: new_id("sess"))
    agent_id: str = "default-agent"
    content: str
    source: str = "user"  # "user" | "tool_output" | "rag_document" | "email" | "webpage" | "memory"
    source_name: Optional[str] = None
    system_prompt: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class PromptInspectionResult(BaseModel):
    event_id: str = Field(default_factory=lambda: new_id("evt"))
    session_id: str
    verdict: Verdict
    risk_score: float = Field(ge=0.0, le=1.0)
    cumulative_session_risk: float = 0.0
    findings: List[DetectionFinding] = Field(default_factory=list)
    deobfuscation: Optional[DeobfuscationResult] = None
    sanitized_content: Optional[str] = None
    spotlighted_content: Optional[str] = None
    canary_token: Optional[str] = None
    session_taints: List[str] = Field(default_factory=list)
    latency_ms: float = 0.0
    timestamp: str = Field(default_factory=utc_now_iso)


class ToolCallRequest(BaseModel):
    session_id: str = Field(default_factory=lambda: new_id("sess"))
    agent_id: str = "default-agent"
    tool_name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    caller_context: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    approval_id: Optional[str] = None
    approval_secret: Optional[str] = None


class ToolCallResult(BaseModel):
    event_id: str = Field(default_factory=lambda: new_id("evt"))
    session_id: str
    tool_name: str
    canonical_tool: str
    risk_tier: str
    verdict: Verdict
    risk_score: float = Field(ge=0.0, le=1.0)
    findings: List[DetectionFinding] = Field(default_factory=list)
    session_taints: List[str] = Field(default_factory=list)
    taints_added: List[str] = Field(default_factory=list)
    approval_id: Optional[str] = None
    approval_secret: Optional[str] = None
    reason: str = ""
    risk_assessment: Optional[Dict[str, Any]] = None
    latency_ms: float = 0.0
    timestamp: str = Field(default_factory=utc_now_iso)


class OutputInspectionRequest(BaseModel):
    session_id: str = Field(default_factory=lambda: new_id("sess"))
    agent_id: str = "default-agent"
    content: str
    channel: str = "response"  # "response" | "tool_arg" | "email" | "http"
    redact: bool = True


class OutputInspectionResult(BaseModel):
    event_id: str = Field(default_factory=lambda: new_id("evt"))
    session_id: str
    verdict: Verdict
    risk_score: float = Field(ge=0.0, le=1.0)
    findings: List[DetectionFinding] = Field(default_factory=list)
    sanitized_content: str
    redacted_count: int = 0
    canary_leaked: bool = False
    latency_ms: float = 0.0
    timestamp: str = Field(default_factory=utc_now_iso)


class MCPToolDefinition(BaseModel):
    name: str
    description: str = ""
    inputSchema: Dict[str, Any] = Field(default_factory=dict)


class MCPScanRequest(BaseModel):
    server_name: str
    tools: List[MCPToolDefinition]
    register_baseline: bool = True


class MCPToolScanItem(BaseModel):
    tool_name: str
    schema_hash: str
    baseline_hash: Optional[str] = None
    rug_pull_detected: bool = False
    verdict: Verdict
    risk_score: float
    findings: List[DetectionFinding] = Field(default_factory=list)


class MCPScanResult(BaseModel):
    event_id: str = Field(default_factory=lambda: new_id("evt"))
    server_name: str
    verdict: Verdict
    overall_risk_score: float
    rug_pull_count: int = 0
    poisoned_count: int = 0
    tools: List[MCPToolScanItem] = Field(default_factory=list)
    latency_ms: float = 0.0
    timestamp: str = Field(default_factory=utc_now_iso)


class SessionTaintEvent(BaseModel):
    label: str
    source: str
    timestamp: str = Field(default_factory=utc_now_iso)


class RiskEvidenceEvent(BaseModel):
    event_id: str
    score: float = Field(ge=0.0, allow_inf_nan=False)
    timestamp: float = Field(ge=0.0, allow_inf_nan=False)


class AdaptiveProbeEvent(BaseModel):
    event_id: str
    canonical_tool: str
    risk_tier: str
    arg_hash: str
    categories: List[str] = Field(default_factory=list)
    timestamp: float = Field(ge=0.0, allow_inf_nan=False)


class SessionState(BaseModel):
    session_id: str
    agent_id: str = "default-agent"
    taints: List[str] = Field(default_factory=list)
    taint_provenance: List[SessionTaintEvent] = Field(default_factory=list)
    # Sticky: set the first time genuinely external untrusted input is ingested (webpage/email/
    # fetch/other-file read), i.e. any UNTRUSTED taint whose source is NOT the agent reading its
    # own sensitive file. Independent of taint-event dedupe, so the lethal-trifecta backstop does
    # not depend on which read happened first. Reading one's own confidential file does not set it.
    untrusted_external_seen: bool = False
    cumulative_risk: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)
    risk_history_initialized: bool = False
    risk_history_updated_at: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)
    risk_history_overflow_at: Optional[float] = Field(default=None, ge=0.0, allow_inf_nan=False)
    risk_evidence_events: List[RiskEvidenceEvent] = Field(default_factory=list)
    adaptive_probes: List[AdaptiveProbeEvent] = Field(default_factory=list)
    turn_count: int = 0
    tool_call_count: int = 0
    blocked_count: int = 0
    canary_tokens: List[str] = Field(default_factory=list)
    recent_tool_signatures: List[Dict[str, Any]] = Field(default_factory=list)
    visited_hosts: List[str] = Field(default_factory=list)
    used_accounts: List[str] = Field(default_factory=list)
    visited_zones: List[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class ApprovalItem(BaseModel):
    approval_id: str = Field(default_factory=lambda: new_id("hitl"))
    event_id: str
    session_id: str
    agent_id: str
    tool_name: str
    arguments: Dict[str, Any]
    caller_context: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    risk_score: float
    reason: str
    findings: List[DetectionFinding] = Field(default_factory=list)
    session_taints: List[str] = Field(default_factory=list)
    status: str = "PENDING"  # PENDING | APPROVED | DENIED
    reviewer_note: Optional[str] = None
    created_at: str = Field(default_factory=utc_now_iso)
    resolved_at: Optional[str] = None
    action_hash: Optional[str] = None
    policy_hash: Optional[str] = None
    secret_hash: Optional[str] = None
    approved_at: Optional[float] = Field(default=None, ge=0.0, allow_inf_nan=False)
    expires_at: Optional[float] = Field(default=None, ge=0.0, allow_inf_nan=False)
    consumed_at: Optional[str] = None


class ApprovalDecisionRequest(BaseModel):
    decision: str  # "APPROVED" | "DENIED"
    reviewer_note: Optional[str] = None


class SecurityEventRecord(BaseModel):
    event_id: str
    session_id: str
    agent_id: str
    event_type: str  # prompt | indirect_prompt | tool_call | output_dlp | mcp_scan | proxy_chat
    verdict: Verdict
    risk_score: float
    primary_category: Optional[str] = None
    summary: str
    payload: Dict[str, Any] = Field(default_factory=dict)
    findings: List[DetectionFinding] = Field(default_factory=list)
    latency_ms: float = 0.0
    timestamp: str = Field(default_factory=utc_now_iso)


class CustomRule(BaseModel):
    id: str
    name: str
    pattern: str
    severity: ThreatSeverity = ThreatSeverity.HIGH
    score: float = Field(default=0.8, ge=0.0, le=1.0)
    enabled: bool = True


class ProfileConfig(BaseModel):
    description: str = ""
    prompt_block_threshold: float = 0.68
    prompt_warn_threshold: float = 0.40
    indirect_block_threshold: float = 0.55
    cumulative_risk_threshold: float = 2.2
    max_tool_calls_per_minute: int = Field(default=30, ge=0, le=MAX_RETAINED_TOOL_CALLS)
    max_identical_tool_repeats: int = Field(default=4, ge=0, le=MAX_RETAINED_TOOL_CALLS)
    enable_deobfuscation: bool = True
    enable_semantic_detector: bool = True
    enable_taint_tracking: bool = True
    enable_dlp_redaction: bool = True
    enable_spotlighting: bool = True
    enable_mcp_guard: bool = True
    block_on_lethal_trifecta: bool = True
    require_hitl_for_tiers: List[str] = Field(default_factory=list)
    default_unknown_tool_action: str = "allow"
    # Once a session has ingested untrusted external content (or shows injection), a tool with no
    # policy rule is what an injected instruction would reach for: "hitl" gates it.
    unknown_tool_after_untrusted: str = "allow"
    # TAINT-003, shell execution after untrusted input. "block" (default) refuses outright; "hitl"
    # asks a human for that exact command. A suspected injection (TAINT-002), the trifecta
    # (TAINT-001) and memory writes stay hard blocks either way.
    # Measured cost of "hitl" (sandbox, 2026-12-31): paced benign hard blocks 65 -> 8 of 170, but
    # if the reviewer approves the staging copy, staged attack R9-X3 succeeds and R9-X4 is only gated.
    untrusted_exec_action: Literal["block", "hitl"] = "block"


ReferenceWeight = Annotated[float, Field(ge=0.0, le=1.0, allow_inf_nan=False, strict=True)]


class RiskWeightConfig(BaseModel):
    """Heuristic escalation only: weights can never discount an existing control."""

    model_config = ConfigDict(extra="forbid")
    enabled: bool = Field(default=True, strict=True)
    default_weight: ReferenceWeight = 0.20
    category_weights: Dict[AttackCategory, ReferenceWeight] = Field(default_factory=dict)
    max_bonus: float = Field(default=0.25, ge=0.0, le=0.5, allow_inf_nan=False, strict=True)


class EventLogConfig(BaseModel):
    """Security-event log retention and integrity (see aegis.storage.ledger)."""

    model_config = ConfigDict(extra="forbid")
    retention_days: int = Field(default=365, ge=0)
    archive_dir: Optional[str] = None
    verify_interval_seconds: float = Field(default=60.0, gt=0)
    retention_interval_seconds: float = Field(default=6 * 3600.0, gt=0)


class PolicyConfig(BaseModel):
    version: str = "1.0"
    active_profile: str = "balanced"
    profiles: Dict[str, ProfileConfig] = Field(default_factory=dict)
    # None = auto-detect (see aegis.paths.detect_workspace_root); resolved by PolicyManager
    workspace_root: Optional[str] = None
    tool_rules: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    sensitive_paths: List[str] = Field(default_factory=list)
    blocked_domains: List[str] = Field(default_factory=list)
    allowed_domains: List[str] = Field(default_factory=list)
    network_zones: Dict[str, List[str]] = Field(default_factory=dict)
    # Optional IOC watchlist only; tunnel detection itself is port-agnostic (aegis.tunnel_sockets)
    restricted_tunnel_ports: List[int] = Field(default_factory=list)
    # Ports where SSH is expected; SSH to any other port is flagged (critical on service ports)
    allowed_ssh_ports: List[int] = Field(default_factory=lambda: [22])
    custom_rules: List[CustomRule] = Field(default_factory=list)
    # SwarmGuard (multi-agent) settings, see aegis.swarm.SwarmConfig
    swarm: Dict[str, Any] = Field(default_factory=dict)
    risk_weights: RiskWeightConfig = Field(default_factory=RiskWeightConfig)
    event_log: EventLogConfig = Field(default_factory=EventLogConfig)

    @property
    def current_profile(self) -> ProfileConfig:
        if self.active_profile in self.profiles:
            return self.profiles[self.active_profile]
        if self.profiles:
            return next(iter(self.profiles.values()))
        return ProfileConfig()
