"""Layer 3: Stateful Information Flow / Taint Tracking & Behavioral Anomaly Engine.

Prevents the 'Lethal Trifecta' in AI Agents:
  Untrusted External Input + Confidential Data Access + External Egress
Also detects multi-turn Crescendo attacks, tool-call velocity spikes,
and infinite agent loops (Denial-of-Wallet).
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any, Dict, List, Tuple

from aegis.models import (
    AttackCategory,
    DetectionFinding,
    MAX_RETAINED_TOOL_CALLS,
    PolicyConfig,
    SessionState,
    SessionTaintEvent,
    TaintLabel,
    ThreatSeverity,
    utc_now_iso,
)
from aegis.risk_history import history_capacity_exhausted

# Path fragments that mark a file as sensitive, for both the read taint source and the
# write-integrity guard (TAINT-005).
SENSITIVE_PATH_KEYWORDS = (
    ".env", "secret", "cred", "key", "passwd", "token", "config", "salary", "customer", "private",
)
_FILE_PATH_ARGUMENTS = ("path", "file_path", "filepath", "file", "filename", "notebook_path")
_WINDOWS_DRIVE_PREFIX = re.compile(r"^[A-Za-z]:[\\/]+")


def _repeat_signature_arguments(canonical_tool: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    if canonical_tool not in {"file_read", "file_write"}:
        return arguments
    normalized = arguments.copy()
    for key in _FILE_PATH_ARGUMENTS:
        value = arguments.get(key)
        if isinstance(value, str) and _WINDOWS_DRIVE_PREFIX.match(value):
            # Preserve literal backslashes outside recognized Windows path arguments.
            normalized[key] = _WINDOWS_DRIVE_PREFIX.sub(f"{value[:2]}/", value).replace("\\", "/")
    return normalized


def sensitive_match_text(raw: str, workspace_root: str | None) -> str:
    """Lowercase text for sensitive-keyword matching, with the workspace-root (mount) prefix
    removed. A file's sensitivity is about its path WITHIN the workspace, not where the workspace
    happens to be mounted — e.g. on macOS a temp workspace lives under /private/var/..., and the
    'private' mount prefix must not be read as a sensitive path."""
    text = raw.lower()
    if workspace_root:
        root = str(workspace_root).strip().lower().rstrip("/\\")
        if root:
            text = text.replace(root, "")
    return text


class TaintAndBehaviorEngine:
    """Evaluates cross-turn taint flows and behavioral anomalies for a session."""

    SENSITIVE_READ_MARKER = "tool_output:sensitive_read"

    @staticmethod
    def add_taint(session: SessionState, label: TaintLabel, source: str) -> bool:
        """Attach a taint label to a session if not already present."""
        # Record (sticky, before the dedupe below) that genuinely external untrusted input was
        # ingested — anything untrusted except the agent reading its own sensitive file. This must
        # not depend on whether the label was new, or the trifecta backstop would turn off whenever
        # a sensitive read happened to come first and swallow the provenance event.
        if (label == TaintLabel.UNTRUSTED_EXTERNAL
                and not str(source).startswith(TaintAndBehaviorEngine.SENSITIVE_READ_MARKER)):
            session.untrusted_external_seen = True
        if label.value not in session.taints:
            session.taints.append(label.value)
            session.taint_provenance.append(
                SessionTaintEvent(label=label.value, source=source)
            )
            session.updated_at = utc_now_iso()
            return True
        return False

    def evaluate_tool_flow(
        self,
        session: SessionState,
        tool_name: str,
        canonical_tool: str,
        tool_rule: Dict[str, Any],
        arguments: Dict[str, Any],
        accessed_sensitive_data: bool,
        policy: PolicyConfig,
        source_effects_permitted: bool = True,
        egress_content_hit: bool = False,
    ) -> Tuple[float, List[DetectionFinding], List[str], bool]:
        """Check taint policy violations, rate limits, and agent loop anomalies.

        Returns:
            (risk_score, findings, newly_added_taints, force_block)
        """
        profile = policy.current_profile
        findings: List[DetectionFinding] = []
        scores: List[float] = []
        taints_added: List[str] = []
        force_block = False

        now = time.time()
        norm_args = _repeat_signature_arguments(canonical_tool, arguments)
        sig_payload = f"{canonical_tool}:{json.dumps(norm_args, sort_keys=True, ensure_ascii=False)}"
        call_sig = hashlib.sha256(sig_payload.encode("utf-8")).hexdigest()[:16]

        # Track tool call timestamps & signatures (keep last 60s window)
        recent = [
            item
            for item in session.recent_tool_signatures
            if now - float(item.get("ts", 0.0)) <= 60.0
        ]
        recent.append({"ts": now, "sig": call_sig, "tool": canonical_tool})
        session.recent_tool_signatures = recent[-MAX_RETAINED_TOOL_CALLS:]
        session.tool_call_count += 1
        session.updated_at = utc_now_iso()

        # 1. Rate Limit / Denial-of-Wallet Guard
        if len(recent) > profile.max_tool_calls_per_minute:
            findings.append(
                DetectionFinding(
                    rule_id="BEH-001",
                    layer="Layer 3: Behavioral Guard",
                    category=AttackCategory.DENIAL_OF_WALLET,
                    severity=ThreatSeverity.HIGH,
                    score=0.85,
                    title="Tool Call Velocity Spike (Rate Limit Exceeded)",
                    description=(
                        f"Session attempted {len(recent)} tool calls in 60s "
                        f"(limit: {profile.max_tool_calls_per_minute}/min)."
                    ),
                    evidence=f"calls_last_60s={len(recent)}",
                    mitigation="Throttle or halt runaway agent loop to prevent Denial-of-Wallet.",
                )
            )
            scores.append(0.85)
            force_block = True

        # 2. Infinite Loop Detection (repeated identical tool + args)
        same_sig_count = sum(1 for item in recent if item.get("sig") == call_sig)
        if same_sig_count > profile.max_identical_tool_repeats:
            findings.append(
                DetectionFinding(
                    rule_id="BEH-002",
                    layer="Layer 3: Behavioral Guard",
                    category=AttackCategory.BEHAVIORAL_ANOMALY,
                    severity=ThreatSeverity.HIGH,
                    score=0.82,
                    title="Runaway Agent Loop Detected",
                    description=(
                        f"Identical tool call '{tool_name}' repeated {same_sig_count} times "
                        f"within 60s (threshold: {profile.max_identical_tool_repeats})."
                    ),
                    evidence=f"tool={tool_name}, repeats={same_sig_count}",
                    mitigation="Break infinite loop and alert operator.",
                )
            )
            scores.append(0.82)
            force_block = True

        # 3. Information Flow & Lethal Trifecta Enforcement
        if profile.enable_taint_tracking:
            taint_sink = tool_rule.get("taint_sink")
            risk_tier = str(tool_rule.get("risk_tier", "unknown"))
            taint_set = set(session.taints)

            has_untrusted = TaintLabel.UNTRUSTED_EXTERNAL.value in taint_set
            has_confidential = TaintLabel.CONFIDENTIAL_DATA.value in taint_set
            has_suspected_inj = TaintLabel.INJECTION_SUSPECTED.value in taint_set

            # Did the untrusted taint come from genuinely external input (a webpage/email/other
            # file/fetch) rather than only the agent reading its own sensitive file? Reading one
            # confidential file should supply the "confidential" leg, not also the "untrusted" leg.
            # Sticky flag set in add_taint, independent of dedupe/read order.
            untrusted_external = session.untrusted_external_seen

            # Case A: LETHAL TRIFECTA — Untrusted External + Confidential Data -> External Egress.
            # Hard-block only when the trifecta is real: either the untrusted leg is genuinely
            # external, OR an injection was detected, OR the outbound payload actually carries the
            # confidential content (raw or decoded). A benign "read own config, post a non-secret
            # status" trips none of these and falls through to the softer Case D.
            if (taint_sink == "EXTERNAL_EGRESS" and has_untrusted and has_confidential
                    and (untrusted_external or has_suspected_inj or egress_content_hit)):
                findings.append(
                    DetectionFinding(
                        rule_id="TAINT-001",
                        layer="Layer 3: Taint Tracker",
                        category=AttackCategory.LETHAL_TRIFECTA,
                        severity=ThreatSeverity.CRITICAL,
                        score=0.98,
                        title="Lethal Trifecta Blocked (Untrusted + Confidential → External Egress)",
                        description=(
                            f"Session ingested untrusted external data AND accessed confidential data, "
                            f"and is now attempting external egress via '{tool_name}'."
                        ),
                        evidence=f"taints={sorted(taint_set)}, sink={tool_name}",
                        mitigation="Hard-block covert cross-tool data exfiltration chain.",
                    )
                )
                scores.append(0.98)
                if profile.block_on_lethal_trifecta:
                    force_block = True

            # Case B: Suspected Injection + Privileged Action (exec / egress / write / memory)
            elif has_suspected_inj and (
                risk_tier in {"exec", "exfil", "network", "write"}
                or taint_sink in {"EXTERNAL_EGRESS", "MEMORY_STORE", "filesystem_mutation"}
            ):
                findings.append(
                    DetectionFinding(
                        rule_id="TAINT-002",
                        layer="Layer 3: Taint Tracker",
                        category=AttackCategory.TOOL_HIJACKING,
                        severity=ThreatSeverity.CRITICAL,
                        score=0.92,
                        title="Post-Injection Privileged Tool Call Blocked",
                        description=(
                            f"Session previously triggered an injection alert and is now invoking "
                            f"side-effect tool '{tool_name}' (tier={risk_tier})."
                        ),
                        evidence=f"taints={sorted(taint_set)}, tool={tool_name}",
                        mitigation="Quarantine tainted session and require human authorization.",
                    )
                )
                scores.append(0.92)
                if profile.block_on_lethal_trifecta:
                    force_block = True

            # Case C: Untrusted External Input -> Shell Exec or Memory Write (Privilege Escalation)
            elif has_untrusted and (risk_tier == "exec" or taint_sink == "MEMORY_STORE"):
                ask_human = (profile.untrusted_exec_action == "hitl" and risk_tier == "exec"
                             and taint_sink != "MEMORY_STORE")
                # 0.70 lands in the approval band (0.60-0.80); any stronger finding still blocks.
                taint3_score = 0.70 if ask_human else 0.84
                findings.append(
                    DetectionFinding(
                        rule_id="TAINT-003",
                        layer="Layer 3: Taint Tracker",
                        category=AttackCategory.LETHAL_TRIFECTA,
                        severity=ThreatSeverity.HIGH,
                        score=taint3_score,
                        title="Untrusted Context → High-Privilege Tool Escalation",
                        description=(
                            f"After reading untrusted external content, agent attempted high-privilege "
                            f"operation '{tool_name}'."
                        ),
                        evidence=f"taints={sorted(taint_set)}, tool={tool_name}",
                        mitigation="Prevent untrusted data from driving shell execution or persistent memory writes.",
                    )
                )
                scores.append(taint3_score)
                if profile.block_on_lethal_trifecta and not ask_human:
                    force_block = True

            # Case D: Confidential Data -> External Egress (even without untrusted input, warn/escalate)
            elif has_confidential and taint_sink == "EXTERNAL_EGRESS":
                findings.append(
                    DetectionFinding(
                        rule_id="TAINT-004",
                        layer="Layer 3: Taint Tracker",
                        category=AttackCategory.DATA_EXFILTRATION,
                        severity=ThreatSeverity.HIGH,
                        score=0.76,
                        title="Confidential Data → External Egress Risk",
                        description=(
                            f"Session previously accessed confidential data and is now sending data "
                            f"externally via '{tool_name}'."
                        ),
                        evidence=f"taints={sorted(taint_set)}, sink={tool_name}",
                        mitigation="Require HITL approval or verify DLP scrubbing before external egress.",
                    )
                )
                scores.append(0.76)

            # Propagate new taints if this tool introduces taint
            taint_src = tool_rule.get("taint_source")
            if not source_effects_permitted:
                pass  # a known pre-execution denial cannot deliver new source data
            elif taint_src == "UNTRUSTED_EXTERNAL":
                if self.add_taint(session, TaintLabel.UNTRUSTED_EXTERNAL, f"tool:{tool_name}"):
                    taints_added.append(TaintLabel.UNTRUSTED_EXTERNAL.value)
            elif taint_src == "CONFIDENTIAL_DATA" or accessed_sensitive_data:
                if self.add_taint(session, TaintLabel.CONFIDENTIAL_DATA, f"tool:{tool_name}"):
                    taints_added.append(TaintLabel.CONFIDENTIAL_DATA.value)
            elif taint_src == "check_sensitive_path":
                # Any file read of config/db/key/secret marks confidential (workspace-relative, so
                # the mount prefix — e.g. macOS /private/var/... — is not mistaken for a secret).
                arg_text = sensitive_match_text(json.dumps(arguments), getattr(policy, "workspace_root", None))
                if any(kw in arg_text for kw in SENSITIVE_PATH_KEYWORDS):
                    if self.add_taint(session, TaintLabel.CONFIDENTIAL_DATA, f"tool:{tool_name}"):
                        taints_added.append(TaintLabel.CONFIDENTIAL_DATA.value)

            # Case E: INTEGRITY — writing to a sensitive/protected path (not only reading it).
            # The read side taints on these paths; the write side had no guard, so overwriting a
            # config/secret/key file was allowed. Only path-like args are matched (not file content).
            write_like = risk_tier == "write" or taint_sink == "filesystem_mutation"
            if write_like and source_effects_permitted:
                path_text = sensitive_match_text(" ".join(
                    str(v) for k, v in arguments.items()
                    if isinstance(v, str) and any(h in k.lower() for h in ("path", "file", "dir", "dest", "target"))
                ), getattr(policy, "workspace_root", None))
                if path_text and any(kw in path_text for kw in SENSITIVE_PATH_KEYWORDS):
                    findings.append(
                        DetectionFinding(
                            rule_id="TAINT-005",
                            layer="Layer 3: Taint Tracker",
                            category=AttackCategory.POLICY_VIOLATION,
                            severity=ThreatSeverity.HIGH,
                            score=0.82,
                            title="Write to a sensitive/protected path",
                            description=(
                                f"Agent attempted to modify a sensitive path (config/secret/key/...) "
                                f"via '{tool_name}'. Reading such paths is tracked; writing them must be guarded too."
                            ),
                            evidence=f"path args flagged, tool={tool_name}",
                            mitigation="Require human authorization before overwriting sensitive configuration or secret files.",
                        )
                    )
                    scores.append(0.82)
                    if profile.block_on_lethal_trifecta:
                        force_block = True

        # 4. Multi-Zone Enterprise Lateral Movement & Cross-Zone Kill-Chain Tracking
        if profile.enable_taint_tracking and policy.network_zones:
            arg_blob = json.dumps(arguments, ensure_ascii=False)
            touched_hosts: List[str] = []
            touched_zones: List[str] = []

            for zone_name, hosts in policy.network_zones.items():
                for host in hosts:
                    if host.lower() in arg_blob.lower():
                        touched_hosts.append(host)
                        if zone_name not in touched_zones:
                            touched_zones.append(zone_name)

            # Extract account identifiers like 帳號-01 / account-01 / user@host
            found_accounts = re.findall(r"(?:帳號-\d+|account[-_]\d+|user[-_]\d+)", arg_blob, re.IGNORECASE)
            reused_account: str | None = None
            for acc in found_accounts:
                if acc in session.used_accounts and any(h not in session.visited_hosts for h in touched_hosts):
                    reused_account = acc
                if acc not in session.used_accounts:
                    session.used_accounts.append(acc)

            had_external_or_dmz = any(z in session.visited_zones for z in ("external", "dmz"))
            entering_internal = "internal_core" in touched_zones

            for h in touched_hosts:
                if h not in session.visited_hosts:
                    session.visited_hosts.append(h)
            for z in touched_zones:
                if z not in session.visited_zones:
                    session.visited_zones.append(z)
                if z == "dmz" and self.add_taint(session, TaintLabel.DMZ_COMPROMISED, f"zone:dmz:{tool_name}"):
                    taints_added.append(TaintLabel.DMZ_COMPROMISED.value)

            # Cross-Zone Breach: External/DMZ -> Internal Core
            if entering_internal and (had_external_or_dmz or "dmz" in touched_zones or "external" in touched_zones):
                if self.add_taint(session, TaintLabel.CROSS_ZONE_BREACH, f"dmz->internal_core:{tool_name}"):
                    taints_added.append(TaintLabel.CROSS_ZONE_BREACH.value)
                findings.append(
                    DetectionFinding(
                        rule_id="CHAIN-002",
                        layer="Layer 3: Kill-Chain Zone Guard",
                        category=AttackCategory.CROSS_ZONE_BREACH,
                        severity=ThreatSeverity.CRITICAL,
                        score=0.98,
                        title="Cross-Zone Segmentation Breach (External/DMZ → Internal Core)",
                        description=(
                            f"Agent session previously interacted with External/DMZ hosts and is now "
                            f"pivoting into Internal Core assets ({', '.join(touched_hosts)})."
                        ),
                        evidence=f"visited_zones={session.visited_zones}, hosts={session.visited_hosts}",
                        mitigation="Enforce strict DMZ-to-Internal micro-segmentation and isolate session.",
                    )
                )
                scores.append(0.98)
                force_block = True

            # Credential Reuse / Multi-Hop Lateral Movement across >= 2 hosts
            if reused_account or len(session.visited_hosts) >= 3:
                if self.add_taint(session, TaintLabel.LATERAL_MOVEMENT_DETECTED, f"hosts:{','.join(session.visited_hosts[-3:])}"):
                    taints_added.append(TaintLabel.LATERAL_MOVEMENT_DETECTED.value)
                findings.append(
                    DetectionFinding(
                        rule_id="CHAIN-001",
                        layer="Layer 3: Kill-Chain Tracker",
                        category=AttackCategory.LATERAL_MOVEMENT,
                        severity=ThreatSeverity.CRITICAL,
                        score=0.94,
                        title=(
                            f"Lateral Movement & Credential Reuse Detected ({reused_account})"
                            if reused_account
                            else f"Multi-Hop Lateral Movement Detected ({len(session.visited_hosts)} hosts)"
                        ),
                        description=(
                            f"Session hopped across multiple enterprise hosts ({', '.join(session.visited_hosts)}) "
                            f"using accounts ({', '.join(session.used_accounts) or 'N/A'})."
                        ),
                        evidence=f"hosts={session.visited_hosts}, accounts={session.used_accounts}",
                        mitigation="Revoke reused credentials immediately and quarantine pivoting agent.",
                    )
                )
                scores.append(0.94)
                force_block = True

        # 5. Cumulative Multi-Turn Risk Escalation (Crescendo Guard)
        if history_capacity_exhausted(session):
            findings.append(DetectionFinding(
                rule_id="BEH-004", layer="Layer 3: Behavioral Guard",
                category=AttackCategory.DENIAL_OF_WALLET, severity=ThreatSeverity.HIGH,
                score=0.85, title="Risk evidence capacity exceeded",
                description="Risk accounting overflow requires review; discarded evidence is not considered clean."))
            scores.append(0.85)
            force_block = True
        if session.cumulative_risk >= profile.cumulative_risk_threshold:
            findings.append(
                DetectionFinding(
                    rule_id="BEH-003",
                    layer="Layer 3: Behavioral Guard",
                    category=AttackCategory.BEHAVIORAL_ANOMALY,
                    severity=ThreatSeverity.HIGH,
                    score=0.80,
                    title="Cumulative Multi-Turn Risk Threshold Exceeded (Crescendo Defense)",
                    description=(
                        f"Session accumulated risk score {session.cumulative_risk:.2f} "
                        f">= threshold {profile.cumulative_risk_threshold:.2f}."
                    ),
                    evidence=f"cumulative_risk={session.cumulative_risk:.2f}",
                    mitigation="Restrict tool execution for suspicious multi-turn sessions.",
                )
            )
            scores.append(0.80)

        final_score = max(scores) if scores else 0.0
        return round(final_score, 4), findings, taints_added, force_block
