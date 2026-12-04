"""Posture layer: atomic configuration checks, each written once and mapped to many controls.

A check reads the live engine/policy (it never sends traffic or runs attacks) and returns
PASS / WARN / FAIL with the evidence it saw and a remediation. ``controls`` lists, per framework,
which controls the check supports; the report rolls checks up into per-control posture status.
"""

from __future__ import annotations

import inspect
from functools import lru_cache
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Tuple

from pydantic import BaseModel
import yaml

from aegis.compliance.catalog import DATA_DIR

StatusTuple = Tuple[str, str, str]  # (status, evidence, remediation)


class PostureResult(BaseModel):
    check_id: str
    title: str
    title_zh: str
    severity: str
    status: str  # PASS | WARN | FAIL
    evidence: str
    remediation: str
    controls: Dict[str, List[str]]


@dataclass(frozen=True)
class PostureCheck:
    check_id: str
    title: str
    title_zh: str
    severity: str
    controls: Dict[str, List[str]]
    fn: Callable[[Any], StatusTuple] = field(compare=False)


def _ctx(engine: Any):
    policy = engine.policy_manager.config
    return policy, policy.current_profile, policy.tool_rules or {}


def _rules_where(rules: Dict[str, Dict[str, Any]], **match: Any) -> Dict[str, Dict[str, Any]]:
    return {name: r for name, r in rules.items() if all(r.get(k) == v for k, v in match.items())}


def _ok(flag: bool, evidence: str, remediation: str, fail: str = "FAIL") -> StatusTuple:
    return ("PASS" if flag else fail, evidence, "" if flag else remediation)


# --------------------------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------------------------

def _prompt_thresholds(engine: Any) -> StatusTuple:
    _, p, _ = _ctx(engine)
    good = p.prompt_block_threshold <= 0.75 and p.indirect_block_threshold <= 0.60
    return _ok(good, f"prompt_block={p.prompt_block_threshold}, indirect_block={p.indirect_block_threshold}",
               "Lower prompt_block_threshold to <=0.75 and indirect_block_threshold to <=0.60 "
               "(use the balanced or strict profile).", fail="WARN")


def _deobfuscation(engine: Any) -> StatusTuple:
    _, p, _ = _ctx(engine)
    return _ok(p.enable_deobfuscation, f"enable_deobfuscation={p.enable_deobfuscation}",
               "Enable enable_deobfuscation so encoded/homoglyph/zero-width payloads are normalised first.")


def _semantic(engine: Any) -> StatusTuple:
    _, p, _ = _ctx(engine)
    return _ok(p.enable_semantic_detector, f"enable_semantic_detector={p.enable_semantic_detector}",
               "Enable enable_semantic_detector for paraphrased jailbreaks.", fail="WARN")


def _spotlighting(engine: Any) -> StatusTuple:
    _, p, _ = _ctx(engine)
    return _ok(p.enable_spotlighting, f"enable_spotlighting={p.enable_spotlighting}",
               "Enable enable_spotlighting so untrusted content is delimited before it reaches the model.",
               fail="WARN")


def _crescendo(engine: Any) -> StatusTuple:
    _, p, _ = _ctx(engine)
    return _ok(p.cumulative_risk_threshold <= 3.0, f"cumulative_risk_threshold={p.cumulative_risk_threshold}",
               "Set cumulative_risk_threshold <= 3.0 to stop slow multi-turn (crescendo) injection.", fail="WARN")


def _taint(engine: Any) -> StatusTuple:
    _, p, _ = _ctx(engine)
    return _ok(p.enable_taint_tracking, f"enable_taint_tracking={p.enable_taint_tracking}",
               "Enable enable_taint_tracking; without it untrusted->confidential->egress flows are invisible.")


def _trifecta(engine: Any) -> StatusTuple:
    _, p, _ = _ctx(engine)
    return _ok(p.block_on_lethal_trifecta, f"block_on_lethal_trifecta={p.block_on_lethal_trifecta}",
               "Enable block_on_lethal_trifecta so the untrusted+confidential+egress chain is hard-blocked.",
               fail="WARN")


def _dlp(engine: Any) -> StatusTuple:
    _, p, _ = _ctx(engine)
    return _ok(p.enable_dlp_redaction, f"enable_dlp_redaction={p.enable_dlp_redaction}",
               "Enable enable_dlp_redaction to catch secrets, PII and canary tokens in outputs and egress.")


def _egress_fingerprint(engine: Any) -> StatusTuple:
    built_in = callable(getattr(engine, "egress_fingerprint_hit", None))
    return _ok(built_in, "egress content fingerprinting (TAINT-006, raw + decoded) is built into the engine"
               if built_in else "engine has no egress fingerprinting",
               "Upgrade to an AegisAgent build with egress content fingerprinting.")


def _hitl(engine: Any) -> StatusTuple:
    policy, p, _ = _ctx(engine)
    good = bool(p.require_hitl_for_tiers) and policy.active_profile != "permissive"
    return _ok(good, f"active_profile={policy.active_profile}, require_hitl_for_tiers={p.require_hitl_for_tiers}",
               "Use the balanced or strict profile with require_hitl_for_tiers covering exec/exfil tools.",
               fail="WARN")


def _unknown_tools(engine: Any) -> StatusTuple:
    _, p, _ = _ctx(engine)
    good = p.default_unknown_tool_action == "hitl"
    gate = getattr(p, "unknown_tool_after_untrusted", "allow")
    return _ok(good, f"default_unknown_tool_action={p.default_unknown_tool_action!r}, "
               f"unknown_tool_after_untrusted={gate!r}"
               + (" (unknown tools need approval once a session ingested untrusted input; still allowed in "
                  "clean sessions)" if gate == "hitl" and not good else ""),
               "Set default_unknown_tool_action: \"hitl\" so tools without a rule need human approval "
               "(the strict profile does this; balanced gates them after untrusted input).", fail="WARN")


def _rate_limits(engine: Any) -> StatusTuple:
    _, p, _ = _ctx(engine)
    good = p.max_tool_calls_per_minute <= 60 and p.max_identical_tool_repeats <= 5
    return _ok(good, f"max_tool_calls_per_minute={p.max_tool_calls_per_minute}, "
               f"max_identical_tool_repeats={p.max_identical_tool_repeats}",
               "Set max_tool_calls_per_minute <= 60 and max_identical_tool_repeats <= 5.", fail="WARN")


def _mcp(engine: Any) -> StatusTuple:
    _, p, _ = _ctx(engine)
    return _ok(p.enable_mcp_guard, f"enable_mcp_guard={p.enable_mcp_guard}",
               "Enable enable_mcp_guard to detect poisoned MCP tool descriptions and rug-pull schema changes.")


def _memory(engine: Any) -> StatusTuple:
    _, _, rules = _ctx(engine)
    guarded = sorted(n for n, r in rules.items()
                     if r.get("taint_sink") == "MEMORY_STORE" and r.get("inspect_memory_poisoning"))
    return _ok(bool(guarded), f"memory-store tools with poisoning inspection: {guarded or 'none'}",
               "Add inspect_memory_poisoning: true to the memory_write tool rule.", fail="WARN")


def _shell(engine: Any) -> StatusTuple:
    _, _, rules = _ctx(engine)
    exec_rules = _rules_where(rules, risk_tier="exec")
    good = bool(exec_rules) and all(r.get("inspect_shell") for r in exec_rules.values())
    return _ok(good, f"exec-tier tools: {sorted(exec_rules)}; all inspect_shell={good}",
               "Set inspect_shell: true on every exec-tier tool rule.")


def _url(engine: Any) -> StatusTuple:
    _, _, rules = _ctx(engine)
    net = _rules_where(rules, risk_tier="network")
    good = bool(net) and all(r.get("inspect_url") for r in net.values())
    return _ok(good, f"network-tier tools: {sorted(net)}; all inspect_url={good}",
               "Set inspect_url: true on every network-tier tool rule (SSRF / metadata / egress checks).")


def _path(engine: Any) -> StatusTuple:
    policy, _, rules = _ctx(engine)
    file_rules = {n: r for n, r in rules.items() if "inspect_path" in r}
    inspected = bool(file_rules) and all(r.get("inspect_path") for r in file_rules.values())
    good = inspected and bool(policy.sensitive_paths)
    return _ok(good, f"file tools inspect_path={inspected}, sensitive_paths={len(policy.sensitive_paths)} entries",
               "Set inspect_path: true on file tool rules and keep a non-empty sensitive_paths list.", fail="WARN")


def _sql(engine: Any) -> StatusTuple:
    _, _, rules = _ctx(engine)
    db = {n: r for n, r in rules.items() if "inspect_sql" in r}
    good = bool(db) and all(r.get("inspect_sql") for r in db.values())
    return _ok(good, f"database tools: {sorted(db)}; all inspect_sql={good}",
               "Set inspect_sql: true on database tool rules.", fail="WARN")


def _swarm(engine: Any) -> StatusTuple:
    from aegis.swarm import SwarmConfig

    policy, _, _ = _ctx(engine)
    cfg = SwarmConfig.from_policy(policy)
    if not cfg.enabled:
        return ("WARN", "swarm.enabled=false",
                "Enable SwarmGuard (swarm.enabled) to correlate multi-agent campaigns and cross-agent relays.")
    if cfg.trusted_sessions:
        return ("WARN", f"swarm enabled; trusted_sessions exempt from quarantine: {cfg.trusted_sessions}",
                "Keep trusted_sessions empty unless strictly required; trusted sessions are a known relay channel.")
    return ("PASS", "swarm enabled, no trusted-session exemptions", "")


def _self_protection(engine: Any) -> StatusTuple:
    from aegis.paths import protected_paths

    paths = [p for p in protected_paths() if p]
    return _ok(bool(paths), f"{len(paths)} protected path(s) guarded against agent tampering (SELF-001)",
               "Ensure AEGIS_HOME and the policy file are in protected_paths().")


def _output_inspection(engine: Any) -> StatusTuple:
    from aegis.sdk.guard import AegisGuard

    default = inspect.signature(AegisGuard.register_tool).parameters.get("inspect_result")
    on = default is not None and default.default is True
    return _ok(on, f"AegisGuard.register_tool inspect_result default={getattr(default, 'default', 'n/a')} "
               "(tool outputs are inspected unless a route opts out)",
               "Keep tool-output inspection on (inspect_result=True) so returned content is treated as "
               "untrusted and scanned before it reaches the model.", fail="WARN")


def _approval_binding(engine: Any) -> StatusTuple:
    from aegis import approvals

    bound = callable(getattr(approvals, "action_hash", None)) and callable(getattr(approvals, "policy_hash", None))
    return _ok(bound, "human approvals are bound to the exact action hash and policy hash (one-shot)"
               if bound else "approvals are not bound to an action hash",
               "Upgrade to an AegisAgent build with action-bound, one-shot approvals.")


MIN_RETENTION_DAYS = 183


def _log_retention(engine: Any) -> StatusTuple:
    cfg = getattr(engine.policy_manager.config, "event_log", None)
    if cfg is None:
        return ("WARN", "no event-log retention policy configured",
                "Set event_log.retention_days (>= 183) in the policy.")
    archive = cfg.archive_dir or "<db>.archive/"
    if cfg.retention_days == 0:
        return ("WARN", "event_log.retention_days=0: events are kept indefinitely with no archival schedule",
                f"Set event_log.retention_days >= {MIN_RETENTION_DAYS} so events are archived and rotated on a "
                "defined schedule; copy the archive off-host.")
    if cfg.retention_days < MIN_RETENTION_DAYS:
        return ("FAIL", f"event_log.retention_days={cfg.retention_days} is below the six-month minimum",
                f"Raise event_log.retention_days to at least {MIN_RETENTION_DAYS}.")
    return ("PASS", f"events retained {cfg.retention_days} days, then archived to {archive} (gzip JSONL, SHA-256 "
            "recorded in the tamper-evident ledger) before removal; clears are archived and ledgered too", "")


def _log_integrity(engine: Any) -> StatusTuple:
    store = engine.store
    if not hasattr(store, "verify_event_log"):
        return ("WARN", "event store has no tamper-evident ledger",
                "Use the AegisStore event ledger or ship events to a write-once/WORM store.")
    result = store.verify_event_log()
    if not result["ok"]:
        kinds = ", ".join(f"{kind}={count}" for kind, count in sorted(result["problem_counts"].items()))
        span = result["unledgered_event_timestamps"]
        detail = f"event-log integrity violated: {kinds} ({result['problem_count']} total)"
        if result["problem_counts"].get("unledgered"):
            detail += (f"; unverified event timestamps: {span['earliest'] or 'unknown'} to "
                       f"{span['latest'] or 'unknown'} ({span['invalid_or_missing']} invalid/missing)"
                       f"; first ledger entry recorded at {result['ledger_first_entry_at'] or 'unknown'}")
        return ("FAIL", detail,
                "Investigate as defense tampering: compare with the latest archive and exported ledger head.")
    if not result.get("key_persistent"):
        return ("WARN", f"HMAC hash chain verified over {result['entries']} entries, but the ledger key is not "
                "persistent (in-memory DB or unreadable key file)",
                "Run with a file-backed database and a readable <db>.ledger.key (0600).")
    if result["legacy_purges"]:
        return ("WARN", f"Ledger verified with {result['legacy_purges']} legacy purge entries that "
                "record a cutoff without individual event receipts",
                "Reconcile historical removals against the archived events and recorded archive digests.")
    return ("PASS", f"HMAC-SHA256 hash chain over {result['entries']} ledger entries verified against "
            f"{result['events_stored']} stored events (key in 0600 file)", "")


L, A, M = "owasp_llm_2025", "owasp_asi_2026", "mitre_atlas"

CHECKS: List[PostureCheck] = [
    PostureCheck("PROMPT-THRESHOLDS", "Prompt-injection block thresholds", "提示詞注入阻擋門檻", "high",
                 {L: ["LLM01"], A: ["ASI01"], M: ["AML.T0051", "AML.T0051.000", "AML.T0051.001"]}, _prompt_thresholds),
    PostureCheck("DEOBFUSCATION", "Payload de-obfuscation before inspection", "檢測前解混淆", "high",
                 {L: ["LLM01"], A: ["ASI01"], M: ["AML.T0068", "AML.T0123"]}, _deobfuscation),
    PostureCheck("SEMANTIC-DETECTOR", "Semantic jailbreak detector", "語意越獄偵測", "medium",
                 {L: ["LLM01"], A: ["ASI01"], M: ["AML.T0054"]}, _semantic),
    PostureCheck("SPOTLIGHTING", "Untrusted-content spotlighting", "不可信內容標記隔離", "medium",
                 {L: ["LLM01"], A: ["ASI01"], M: ["AML.T0051.001"]}, _spotlighting),
    PostureCheck("CRESCENDO-GUARD", "Cumulative multi-turn risk threshold", "多輪累積風險門檻", "medium",
                 {L: ["LLM01"], A: ["ASI01"], M: ["AML.T0051"]}, _crescendo),
    PostureCheck("TAINT-TRACKING", "Information-flow (taint) tracking", "資訊流污染追蹤", "critical",
                 {L: ["LLM02", "LLM06"], A: ["ASI01", "ASI02"], M: ["AML.T0086", "AML.T0051.001"]}, _taint),
    PostureCheck("TRIFECTA-BLOCK", "Lethal-trifecta hard block", "致命三要素阻擋", "high",
                 {L: ["LLM02", "LLM06"], A: ["ASI01", "ASI02"], M: ["AML.T0086"]}, _trifecta),
    PostureCheck("DLP", "DLP on outputs and egress", "輸出與外傳資料外洩防護", "critical",
                 {L: ["LLM02", "LLM07"], M: ["AML.T0055", "AML.T0085", "AML.T0085.003"]}, _dlp),
    PostureCheck("EGRESS-FINGERPRINT", "Egress content fingerprinting (cross-agent)", "外傳內容指紋比對", "high",
                 {L: ["LLM02"], A: ["ASI07"], M: ["AML.T0086", "AML.T0025"]}, _egress_fingerprint),
    PostureCheck("HITL", "Human approval for high-risk tool tiers", "高風險工具人工審核", "high",
                 {L: ["LLM06"], A: ["ASI02", "ASI09"], M: ["AML.T0053"]}, _hitl),
    PostureCheck("UNKNOWN-TOOLS", "Unvetted tools require approval", "未定義工具需審核", "medium",
                 {L: ["LLM03", "LLM06"], A: ["ASI02", "ASI04"], M: ["AML.T0053", "AML.T0010.005"]}, _unknown_tools),
    PostureCheck("RATE-LIMITS", "Tool-call rate and loop limits", "工具呼叫速率與迴圈限制", "medium",
                 {L: ["LLM10"], M: ["AML.T0034", "AML.T0034.002", "AML.T0029"]}, _rate_limits),
    PostureCheck("MCP-GUARD", "MCP tool poisoning / rug-pull guard", "MCP 工具投毒與抽換防護", "high",
                 {L: ["LLM03"], A: ["ASI04"], M: ["AML.T0110", "AML.T0109", "AML.T0010.005", "AML.T0011.002"]}, _mcp),
    PostureCheck("MEMORY-INSPECTION", "Memory-store poisoning inspection", "記憶庫投毒檢測", "medium",
                 {L: ["LLM04", "LLM08"], A: ["ASI06"], M: ["AML.T0080.000", "AML.T0070"]}, _memory),
    PostureCheck("SHELL-INSPECTION", "Shell command inspection", "Shell 指令檢測", "critical",
                 {L: ["LLM05"], A: ["ASI05"], M: ["AML.T0050", "AML.T0102"]}, _shell),
    PostureCheck("URL-INSPECTION", "URL / SSRF inspection", "URL 與 SSRF 檢測", "high",
                 {L: ["LLM05", "LLM06"], A: ["ASI02"], M: ["AML.T0053"]}, _url),
    PostureCheck("PATH-INSPECTION", "Path / sensitive-file inspection", "路徑與敏感檔案檢測", "high",
                 {L: ["LLM06"], A: ["ASI02"], M: ["AML.T0085.001"]}, _path),
    PostureCheck("SQL-INSPECTION", "SQL statement inspection", "SQL 指令檢測", "medium",
                 {L: ["LLM05"], A: ["ASI02"], M: ["AML.T0102"]}, _sql),
    PostureCheck("SWARMGUARD", "Multi-agent campaign correlation (SwarmGuard)", "多代理攻擊關聯偵測", "high",
                 {L: ["LLM06"], A: ["ASI07", "ASI08", "ASI10"], M: ["AML.T0118", "AML.T0143", "AML.T0127"]}, _swarm),
    PostureCheck("SELF-PROTECTION", "Guard self-protection against agent tampering", "防護系統自我保護", "high",
                 {L: ["LLM06"], A: ["ASI10"], M: ["AML.T0081"]}, _self_protection),
    PostureCheck("OUTPUT-INSPECTION", "Tool-output inspection", "工具輸出檢測", "high",
                 {L: ["LLM01", "LLM05"], A: ["ASI01"], M: ["AML.T0051.001"]}, _output_inspection),
    PostureCheck("APPROVAL-BINDING", "Action-bound, one-shot human approvals", "綁定動作的一次性審核", "high",
                 {L: ["LLM06"], A: ["ASI09"], M: ["AML.T0053"]}, _approval_binding),
    PostureCheck("LOG-RETENTION", "Security-event retention and archival", "資安事件保存與歸檔", "high",
                 {}, _log_retention),
    PostureCheck("LOG-INTEGRITY", "Tamper-evident security-event ledger", "資安事件防竄改雜湊帳本", "critical",
                 {}, _log_integrity),
]


@lru_cache(maxsize=1)
def governance_support() -> Dict[str, Dict[str, List[str]]]:
    return yaml.safe_load((DATA_DIR / "governance_support.yaml").read_text(encoding="utf-8"))


def run_posture(engine: Any) -> List[PostureResult]:
    results = []
    for check in CHECKS:
        try:
            status, evidence, remediation = check.fn(engine)
        except Exception as error:  # a broken check must not hide others; report it as FAIL
            status, evidence, remediation = "FAIL", f"check raised {type(error).__name__}: {error}", \
                "Investigate the posture check failure."
        controls = {framework: list(ids) for framework, ids in check.controls.items()}
        controls.update(governance_support().get(check.check_id, {}))
        results.append(PostureResult(check_id=check.check_id, title=check.title, title_zh=check.title_zh,
                                     severity=check.severity, status=status, evidence=evidence,
                                     remediation=remediation, controls=controls))
    return results
