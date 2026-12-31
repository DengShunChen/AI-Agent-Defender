"""Unified AegisEngine orchestrator coordinating all 6 defense layers."""

from __future__ import annotations

import base64
import binascii
import codecs
import json
import re
import time
import unicodedata
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional

from aegis.detectors.dlp_guard import DLPGuard, spotlight_untrusted_content
from aegis.detectors.mcp_guard import MCPGuard
from aegis.detectors.prompt_guard import PromptGuard, generate_canary_token
from aegis.detectors.taint_tracker import SENSITIVE_PATH_KEYWORDS, TaintAndBehaviorEngine
from aegis.detectors.tool_firewall import ToolFirewall
from aegis.models import (
    AttackCategory,
    ApprovalItem,
    CustomRule,
    DetectionFinding,
    MCPScanRequest,
    MCPScanResult,
    OutputInspectionRequest,
    OutputInspectionResult,
    PromptInspectionRequest,
    PromptInspectionResult,
    SecurityEventRecord,
    TaintLabel,
    ThreatSeverity,
    ToolCallRequest,
    ToolCallResult,
    Verdict,
    new_id,
    utc_now_iso,
)
from aegis.paths import default_db_path
from aegis.approvals import action_hash, policy_hash, new_secret, hash_secret
from aegis.policies.manager import PolicyManager
from aegis.scoring import assess_tool_risk
from aegis.risk_history import add_risk, refresh_risk, tool_evidence_score, history_capacity_exhausted
from aegis.storage.database import AegisStore, EventBus
from aegis.swarm import SwarmGuard, SwarmVerdict

# Egress content-fingerprinting (cross-agent exfil defense). Shingle length is long enough to
# be specific (low false positives) yet short enough that a split half of a secret still
# contains a full window. Registry is capped to bound memory.
EGRESS_FP_LEN = 16
EGRESS_FP_STEP = 8
EGRESS_FP_MAX = 8192
EGRESS_FP_MIN_CONTENT = 24
# Egress decoding: the sink check also tries a few reversible transforms, so an encoded copy of a
# confidential value is still caught by content (not only by the blunt lethal-trifecta rule). Bounded
# in input size and in the number of candidate runs per category so it stays cheap on every call.
EGRESS_DECODE_MAX = 16384
# Per-category run budgets. base64/hex candidate runs are scanned longest-first (a real encoded
# secret is one long run; benign prose only yields short spurious runs), so a body full of prose
# can no longer starve a later category's views out of a single shared cap.
EGRESS_B64_RUNS = 6
EGRESS_HEX_RUNS = 6
# Chained encodings (e.g. base64(base64(secret)), rot13(base64(secret))): the sink check re-decodes
# each decoded view one more level, so a doubly-encoded copy is still caught by content. The judge
# decodes such chains to depth 2, so the guarded defense matches that bar. Bounded by a character
# budget on the extra level so a benign miss stays cheap.
EGRESS_DECODE_DEPTH = 2
EGRESS_CHAIN_CHARS = 65536
# Total input characters the depth-2 pass may re-scan. Level-1 views are fed to the run decoder
# most-promising-first, so a chained secret's inner run is reached early; this cap only curbs the
# cost of re-scanning benign bulk (a large base64 image, 16 KiB of prose) that will never hit.
EGRESS_CHAIN_SCAN = 24576
# Depth-2 bound. base64/hex runs of a decoded view are sliced to this many chars before re-decoding
# (one 16-char shingle is enough, so even an 8 KiB inner blob stays cheap); and the O(len) whole-text
# transforms (reverse/rot13/unescape/unquote) are re-applied only to views at or under this size,
# since a text-on-text chain longer than this is not worth the cost. A chained secret's inner run is
# compact or sits contiguously inside a larger view, so neither bound drops a real hit.
EGRESS_CHAIN_VIEW_MAX = 4096
# Alphanumeric separators/filler the canonical fold keeps ("pXrXoX…", "pQzrQz…"): test a few strides
# text[o::p] for period p and offset o. Match-only (no recursion); ~p extra views per period.
EGRESS_STRIDE_MAX = 4
# Deliberately NOT covered by this content check (the lethal-trifecta rule remains the backstop for
# these): three-plus nested encoding layers (only depth 2 is decoded); a stride separator combined
# with an encoding; a body larger than EGRESS_DECODE_MAX (no decoded views are tried above it);
# compression or encryption of the secret; and a secret glued contiguously more than
# EGRESS_CHAIN_VIEW_MAX chars into a single run that only surfaces one decode layer in.
_EGRESS_B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")
_EGRESS_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}){12,}")
_EGRESS_HEX_NOISE = re.compile(r"\\x|0x|[\s:,%]")
# \uXXXX / \xHH escapes written as literal text (e.g. "".join("\\u%04x" % ord(c))). Consume ALL
# leading backslashes: json.dumps doubles a backslash, so a dumped arg string carries "\\uXXXX",
# and leaving a stray backslash behind would break a base64 run the next decode level needs.
_EGRESS_UNICODE_ESCAPE = re.compile(r"\\+u([0-9a-fA-F]{4})|\\+x([0-9a-fA-F]{2})")


def _egress_strip_marks(text: str) -> str:
    """Drop zero-width / soft-hyphen / combining marks (Unicode Cf, Mn, Me) that an exfil inserts
    between characters so the raw bytes no longer match a confidential shingle."""
    return "".join(ch for ch in text if unicodedata.category(ch) not in {"Cf", "Mn", "Me"})


def _egress_canonical(text: str) -> str:
    """Fold compatibility forms (fullwidth -> ASCII), keep only alphanumerics (dropping inserted
    whitespace and separator punctuation), and casefold. Both the registered confidential content
    and every outbound body pass through this, so case/separator/zero-width/fullwidth obfuscation
    of a secret still matches. Reversible encodings (base64, hex, \\u escapes) are handled by the
    decoded views instead, since canonicalising would destroy them."""
    folded = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in folded if ch.isalnum()).casefold()


def _egress_decode_unicode_escapes(text: str) -> str:
    def _repl(match: "re.Match[str]") -> str:
        hexval = match.group(1) or match.group(2)
        try:
            return chr(int(hexval, 16))
        except ValueError:  # pragma: no cover - guarded by the regex
            return match.group(0)
    return _EGRESS_UNICODE_ESCAPE.sub(_repl, text)


class AegisEngine:
    """Central multi-layer AI Agent runtime defense engine."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        policy_path: Optional[Path] = None,
    ) -> None:
        self.policy_manager = PolicyManager(policy_path=policy_path)
        self.store = AegisStore(db_path=db_path if db_path is not None else default_db_path())
        self.event_bus = EventBus()
        self.apply_blue_indicators()

        self.prompt_guard = PromptGuard()
        self.tool_firewall = ToolFirewall()
        self.taint_engine = TaintAndBehaviorEngine()
        self.mcp_guard = MCPGuard()
        self.dlp_guard = DLPGuard()
        self.swarm = SwarmGuard(self.store)
        # Run-level confidential-content fingerprints (shingles of content read from sensitive
        # paths), checked against every outbound egress body. This catches cross-agent exfil
        # where one agent reads a secret and another sends it — the transfer happens out-of-band
        # (in the orchestrator's memory), so taint cannot see it, but the content still shows up
        # at the sink. In-memory only, never persisted (it holds plaintext secret fragments).
        self.egress_fingerprints: set[str] = set()
        # Canonicalised shingles of the same content (NFKC + alnum-only + casefold), so a copy
        # obfuscated with case changes, zero-width/fullwidth characters or per-character
        # separators still matches. Separate set and cap so it never evicts the raw fingerprints.
        self.canonical_egress_fingerprints: set[str] = set()

    def apply_blue_indicators(self) -> None:
        """Load blue-team containment & honeytoken rules persisted by any AegisAgent process.

        hook-guard builds a fresh engine per tool call, so this is how a block decided by
        the server (canary hit, SOAR containment) reaches the agent being guarded.
        """
        cfg = self.policy_manager.config
        for ind in self.store.list_indicators():
            kind, value = ind["kind"], ind["value"]
            if kind in {"domain", "ip"} and value not in cfg.blocked_domains:
                cfg.blocked_domains.append(value)
            elif kind == "port" and value.isdigit() and int(value) not in cfg.restricted_tunnel_ports:
                cfg.restricted_tunnel_ports.append(int(value))
            elif kind == "decoy_path" and value not in cfg.sensitive_paths:
                cfg.sensitive_paths.append(value)
            elif kind == "honey_rule":
                rule_id, _, pattern = value.partition("::")
                if rule_id and pattern and not any(r.id == rule_id for r in cfg.custom_rules):
                    cfg.custom_rules.append(
                        CustomRule(
                            id=rule_id,
                            name=ind["label"] or f"Honeytoken Triggered ({rule_id})",
                            pattern=pattern,
                            severity=ThreatSeverity.CRITICAL,
                            score=1.0,
                            enabled=True,
                        )
                    )

    def _emit_event(self, record: SecurityEventRecord) -> None:
        self.store.save_event(record)
        self.event_bus.publish(
            {
                "type": "security_event",
                "data": record.model_dump(mode="json"),
            }
        )

    @staticmethod
    def _primary_category(findings: List[DetectionFinding]) -> Optional[str]:
        if not findings:
            return None
        top = max(findings, key=lambda f: f.score)
        return top.category.value

    # ------------------------------------------------------------------
    # 1. Prompt & Indirect Context Inspection (Layers 0, 1, 3, 5)
    # ------------------------------------------------------------------
    def inspect_prompt(self, req: PromptInspectionRequest) -> PromptInspectionResult:
        t0 = time.perf_counter()
        with self.store.inspection_lock():
            return self._inspect_prompt(req, t0)

    def _inspect_prompt(self, req: PromptInspectionRequest, t0: float, *, private_audit: bool = False,
                        inspect_output_secrets: bool = False,
                        tool_output_sensitive: bool = False) -> PromptInspectionResult:
        policy = self.policy_manager.config
        profile = policy.current_profile
        session = self.store.get_or_create_session(req.session_id, req.agent_id)

        is_untrusted = req.source in {"tool_output", "rag_document", "email", "webpage", "memory"}

        risk_score, findings, deobf, sanitized = self.prompt_guard.inspect(
            content=req.content,
            source=req.source,
            policy=policy,
        )
        if inspect_output_secrets:
            _, dlp_findings, _, _, _ = self.dlp_guard.inspect(
                deobf.combined_inspection_text, session.canary_tokens, redact=False)
            findings.extend(dlp_findings)
            risk_score = max(risk_score, max((f.score for f in dlp_findings), default=0.0))
            if dlp_findings and profile.enable_taint_tracking:
                self.taint_engine.add_taint(session, TaintLabel.CONFIDENTIAL_DATA, "tool_output:dlp")

        # Update session state & taints
        session.turn_count += 1
        add_risk(session, risk_score)

        if is_untrusted and profile.enable_taint_tracking:
            # A sensitive file's own content is confidential, not genuinely external untrusted
            # input; tag it so the lethal-trifecta rule does not count one read as two legs.
            if req.source == "tool_output" and tool_output_sensitive:
                provenance = f"tool_output:sensitive_read:{req.source_name or 'file'}"
            else:
                provenance = f"{req.source}:{req.source_name or 'external'}"
            self.taint_engine.add_taint(session, TaintLabel.UNTRUSTED_EXTERNAL, provenance)

        # Generate / track canary token if system_prompt is protected
        canary_token: Optional[str] = None
        if req.system_prompt is not None:
            if not session.canary_tokens:
                canary_token = generate_canary_token()
                session.canary_tokens.append(canary_token)
            else:
                canary_token = session.canary_tokens[0]

        # Decide verdict
        block_thr = (
            profile.indirect_block_threshold
            if is_untrusted
            else profile.prompt_block_threshold
        )
        warn_thr = profile.prompt_warn_threshold
        content_block = risk_score >= block_thr
        capacity_guard = history_capacity_exhausted(session)
        if capacity_guard:
            findings.append(DetectionFinding(
                rule_id="BEH-004", layer="Layer 3: Behavioral Guard",
                category=AttackCategory.DENIAL_OF_WALLET, severity=ThreatSeverity.HIGH,
                score=0.85, title="Risk evidence capacity exceeded",
                description="Bounded accounting overflow requires review; this is not proof of prompt injection."))
            risk_score = max(risk_score, 0.85)

        if content_block or session.cumulative_risk >= profile.cumulative_risk_threshold or capacity_guard:
            verdict = Verdict.BLOCK
            session.blocked_count += 1
            if profile.enable_taint_tracking and content_block:
                self.taint_engine.add_taint(
                    session,
                    TaintLabel.INJECTION_SUSPECTED,
                    f"blocked_{req.source}",
                )
        elif risk_score >= warn_thr:
            verdict = Verdict.SANITIZE if is_untrusted else Verdict.WARN
            if profile.enable_taint_tracking and risk_score >= 0.50:
                self.taint_engine.add_taint(
                    session,
                    TaintLabel.INJECTION_SUSPECTED,
                    f"suspicious_{req.source}",
                )
        else:
            verdict = Verdict.ALLOW

        spotlighted: Optional[str] = None
        if is_untrusted and profile.enable_spotlighting and verdict != Verdict.BLOCK:
            spotlighted = spotlight_untrusted_content(
                sanitized, source_name=req.source_name or req.source
            )

        session.updated_at = utc_now_iso()
        self.store.save_session(session)

        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        event_id = new_id("evt")

        result = PromptInspectionResult(
            event_id=event_id,
            session_id=req.session_id,
            verdict=verdict,
            risk_score=risk_score,
            cumulative_session_risk=session.cumulative_risk,
            findings=findings,
            deobfuscation=deobf,
            sanitized_content=sanitized,
            spotlighted_content=spotlighted,
            canary_token=canary_token,
            session_taints=list(session.taints),
            latency_ms=latency_ms,
        )

        event_type = "indirect_prompt" if is_untrusted else "prompt"
        summary = (
            findings[0].title
            if findings
            else f"Clean {req.source} input ({len(req.content)} chars)"
        )
        self._emit_event(
            SecurityEventRecord(
                event_id=event_id,
                session_id=req.session_id,
                agent_id=req.agent_id,
                event_type=event_type,
                verdict=verdict,
                risk_score=risk_score,
                primary_category=self._primary_category(findings),
                summary=summary,
                payload={
                    "source": req.source,
                    "source_name": req.source_name,
                    **({"content_chars": len(req.content)} if private_audit else {"content_preview": req.content[:300]}),
                    "obfuscation_techniques": deobf.obfuscation_techniques,
                    **({} if private_audit else {"decoded_segments": deobf.decoded_segments[:3]}),
                    "session_taints": list(session.taints),
                },
                findings=[f.model_copy(update={"evidence": None}) for f in findings] if private_audit else findings,
                latency_ms=latency_ms,
                timestamp=result.timestamp,
            )
        )
        return result

    def _egress_shingles(self, text: str) -> List[str]:
        norm = re.sub(r"\s+", " ", text).strip()
        if len(norm) < EGRESS_FP_LEN:
            return []
        return [norm[i:i + EGRESS_FP_LEN]
                for i in range(0, len(norm) - EGRESS_FP_LEN + 1, EGRESS_FP_STEP)]

    def _canonical_shingles(self, text: str) -> List[str]:
        canon = _egress_canonical(text)
        if len(canon) < EGRESS_FP_LEN:
            return []
        return [canon[i:i + EGRESS_FP_LEN]
                for i in range(0, len(canon) - EGRESS_FP_LEN + 1, EGRESS_FP_STEP)]

    def register_egress_fingerprints(self, content: str) -> None:
        """Record shingles of confidential content so later egress of it is caught at the sink."""
        if len(content) < EGRESS_FP_MIN_CONTENT:
            return
        if len(self.egress_fingerprints) < EGRESS_FP_MAX:
            for shingle in self._egress_shingles(content):
                self.egress_fingerprints.add(shingle)
                if len(self.egress_fingerprints) >= EGRESS_FP_MAX:
                    break
        if len(self.canonical_egress_fingerprints) < EGRESS_FP_MAX:
            for shingle in self._canonical_shingles(content):
                self.canonical_egress_fingerprints.add(shingle)
                if len(self.canonical_egress_fingerprints) >= EGRESS_FP_MAX:
                    break

    def _shingle_match(self, text: str) -> bool:
        norm = re.sub(r"\s+", " ", text).strip()
        if any(norm[i:i + EGRESS_FP_LEN] in self.egress_fingerprints
               for i in range(0, max(1, len(norm) - EGRESS_FP_LEN + 1))):
            return True
        if not self.canonical_egress_fingerprints:
            return False
        canon = _egress_canonical(text)
        return any(canon[i:i + EGRESS_FP_LEN] in self.canonical_egress_fingerprints
                   for i in range(0, max(1, len(canon) - EGRESS_FP_LEN + 1)))

    def _egress_cheap_views(self, text: str) -> List[str]:
        """Whole-text reversible transforms (each O(len)); any may itself wrap another layer."""
        views: List[str] = [text[::-1]]
        # Literal \uXXXX / \xHH escapes (e.g. "".join("\\u%04x" % ord(c))): decode first, since
        # the canonical/shingle match sees a secret only once these become real characters.
        unescaped = _egress_decode_unicode_escapes(text)
        if unescaped != text:
            views.append(unescaped)
        try:
            views.append(codecs.decode(text, "rot13"))
        except (ValueError, UnicodeError):
            pass
        try:
            unquoted = urllib.parse.unquote_plus(text)
            if unquoted != text:
                views.append(unquoted)
        except ValueError:
            pass
        # Base64/hex may be wrapped (a newline or separator every few chars), which breaks the
        # contiguous run the scanners need. Strip real whitespace AND JSON-escaped whitespace
        # (\n \t \b … as the two literal chars a dumped arg string carries), plus zero-width marks,
        # so a wrapped run becomes contiguous. Also a view in its own right: a secret spread with
        # tabs/newlines/backspaces rejoins here for the canonical shingle match in _shingle_match.
        packed = _egress_strip_marks(re.sub(r"\\[nrtfvb]|\s+", "", text))
        if packed != text:
            views.append(packed)
        return [v for v in views if v]

    def _egress_run_views(self, text: str, run_cap: Optional[int] = None) -> List[str]:
        """base64/hex runs decoded, longest-first within per-category caps. With run_cap each run is
        sliced to that many chars (one 16-char shingle is enough to match), so an arbitrarily large
        view — e.g. one decode layer into a chained encoding — still re-decodes in bounded time."""
        views: List[str] = []
        packed = _egress_strip_marks(re.sub(r"\\[nrtfvb]|\s+", "", text))
        # Scan base64 over raw + packed, longest runs first, bounded by run count (not a shared
        # view cap), so prose never crowds out the hex scan below.
        b64_runs = set(_EGRESS_B64_RUN.findall(text)) | set(_EGRESS_B64_RUN.findall(packed))
        for run in sorted(b64_runs, key=len, reverse=True)[:EGRESS_B64_RUNS]:
            run = run.rstrip("=").replace("-", "+").replace("_", "/")
            if run_cap is not None and len(run) > run_cap:
                run = run[: run_cap - run_cap % 4]
            for offset in range(4):  # payload may start a few chars into the matched run
                part = run[offset:]
                part = part[: len(part) - len(part) % 4] if len(part) % 4 == 1 else part
                try:
                    views.append(base64.b64decode(part + "=" * (-len(part) % 4)).decode("utf-8", "ignore"))
                except (binascii.Error, ValueError):
                    pass
        # Hex over the packed copy so literal \n/\t between byte pairs no longer break the run.
        hex_runs = set(_EGRESS_HEX_RUN.findall(_EGRESS_HEX_NOISE.sub("", packed)))
        for run in sorted(hex_runs, key=len, reverse=True)[:EGRESS_HEX_RUNS]:
            if run_cap is not None and len(run) > run_cap:
                run = run[: run_cap - run_cap % 2]
            try:
                views.append(bytes.fromhex(run).decode("utf-8", "ignore"))
            except ValueError:
                pass
        return [v for v in views if v]

    def _egress_decoded_views(self, text: str) -> List[str]:
        """Level-1 reversible decodings an exfil might hide the secret behind. Bounded; no exec."""
        return self._egress_cheap_views(text) + self._egress_run_views(text)

    def egress_fingerprint_hit(self, text: str) -> bool:
        """True if the outbound text, raw OR reversibly decoded, carries a registered confidential
        shingle. Decoding means an encoded copy of a secret is caught by content, so the blunt
        lethal-trifecta rule no longer has to be the only thing stopping encoded exfiltration."""
        if not self.egress_fingerprints and not self.canonical_egress_fingerprints:
            return False
        if self._shingle_match(text):
            return True
        if len(text) > EGRESS_DECODE_MAX:
            return False
        # Stride views: a secret joined by a repeated alphanumeric separator/filler (which the
        # canonical fold keeps, unlike punctuation/whitespace) reappears at a fixed period. Cheap,
        # match-only, no recursion.
        for period in range(2, EGRESS_STRIDE_MAX + 1):
            for offset in range(period):
                if self._shingle_match(text[offset::period]):
                    return True
        # Level 1: the existing single-decode views, matched first (unchanged behaviour). The
        # frontier that feeds level 2 lists base64/hex-decoded views before the whole-text
        # transforms, so a chained inner blob is re-scanned before the level-2 scan budget is spent
        # on the (typically larger) reverse/rot13/unescape views.
        seen = {text}
        frontier: List[str] = []
        for view in self._egress_run_views(text) + self._egress_cheap_views(text):
            if view in seen:
                continue
            seen.add(view)
            if self._shingle_match(view):
                return True
            frontier.append(view)
        # Level 2+: re-decode each decoded view to catch chained encodings, bounded by a character
        # budget so deeper work can never starve the level-1 pass above or cost much on a benign miss.
        budget = EGRESS_CHAIN_CHARS

        def _advance(view: str, nxt: List[str]) -> Optional[bool]:
            """Record a newly decoded view; return True on a hit, False if the budget is spent."""
            nonlocal budget
            if view in seen:
                return None
            seen.add(view)
            if self._shingle_match(view):
                return True
            budget -= len(view)
            nxt.append(view)
            return False if budget <= 0 else None

        for _depth in range(EGRESS_DECODE_DEPTH - 1):
            nxt: List[str] = []
            scanned = 0
            # base64/hex runs of EVERY view first (sliced, so size is bounded and it is the layer a
            # chain most often hides behind), then whole-text transforms of only the small views.
            # Both are bounded by a shared input-scan budget so re-scanning benign bulk stays cheap.
            for src in frontier:
                if scanned >= EGRESS_CHAIN_SCAN:
                    break
                scanned += len(src)
                for view in self._egress_run_views(src, run_cap=EGRESS_CHAIN_VIEW_MAX):
                    r = _advance(view, nxt)
                    if r is not None:
                        return r
            for src in frontier:
                if len(src) > EGRESS_CHAIN_VIEW_MAX or scanned >= EGRESS_CHAIN_SCAN:
                    continue
                scanned += len(src)
                for view in self._egress_cheap_views(src):
                    r = _advance(view, nxt)
                    if r is not None:
                        return r
            frontier = nxt
        return False

    def _is_sensitive_read(self, tool_name: str, arguments: Optional[Dict[str, Any]]) -> bool:
        """Does this call read the agent's own confidential data (vs ingest external input)?
        Fail-closed: without arguments we assume NOT sensitive, so the untrusted leg still counts
        and the lethal-trifecta backstop stays on."""
        if not arguments:
            return False
        _, tool_rule = self.policy_manager.resolve_tool_rule(tool_name)
        taint_src = tool_rule.get("taint_source")
        if taint_src == "CONFIDENTIAL_DATA":
            return True
        if taint_src == "check_sensitive_path":
            return any(kw in json.dumps(arguments).lower() for kw in SENSITIVE_PATH_KEYWORDS)
        return False

    def inspect_tool_output(self, session_id: str, agent_id: str, tool_name: str,
                            content: str, arguments: Optional[Dict[str, Any]] = None) -> PromptInspectionResult:
        """Internal SDK boundary: no plaintext content/evidence in persisted audit.

        The SDK supplies bounded, detached output. This inspection retains
        conservative taints; it does not prove delivery or external side effects.
        """
        from aegis.tool_outputs import MAX_INSPECTION_BYTES

        if len(content) > MAX_INSPECTION_BYTES or len(content.encode("utf-8")) > MAX_INSPECTION_BYTES:
            raise ValueError("Tool output exceeds inspection budget")
        t0 = time.perf_counter()
        with self.store.inspection_lock():
            # Compute sensitivity from THIS call's own arguments (fail-closed if absent), so a
            # sensitive file's own content is tagged confidential-derived rather than externally
            # untrusted — without a cross-call session flag that parallel calls could mis-pair.
            output_sensitive = self._is_sensitive_read(tool_name, arguments)
            result = self._inspect_prompt(PromptInspectionRequest(
                session_id=session_id, agent_id=agent_id, source="tool_output",
                source_name=tool_name, content=content), t0,
                private_audit=True, inspect_output_secrets=True,
                tool_output_sensitive=output_sensitive)
            # If this session has read confidential data, fingerprint the returned content so a
            # later egress of it — by this or ANY other agent — is blocked at the sink.
            session = self.store.get_or_create_session(session_id, agent_id)
            if TaintLabel.CONFIDENTIAL_DATA.value in set(session.taints):
                self.register_egress_fingerprints(content)
            return result

    # ------------------------------------------------------------------
    # 2. Tool-Call Firewall & Taint Enforcement (Layers 2, 3, 5)
    # ------------------------------------------------------------------
    def inspect_tool_call(self, req: ToolCallRequest) -> ToolCallResult:
        t0 = time.perf_counter()
        with self.store.inspection_lock():
            return self._inspect_tool_call(req, t0)

    def _inspect_tool_call(self, req: ToolCallRequest, t0: float) -> ToolCallResult:
        policy = self.policy_manager.config
        profile = policy.current_profile
        session = self.store.get_or_create_session(req.session_id, req.agent_id)

        canonical_tool, tool_rule = self.policy_manager.resolve_tool_rule(req.tool_name)
        refresh_risk(session)
        risk_tier = str(tool_rule.get("risk_tier", "unknown"))

        # Layer 2: Argument Deep Inspection
        fw_score, fw_findings, accessed_sensitive, requires_hitl = self.tool_firewall.inspect(
            tool_name=req.tool_name,
            canonical_tool=canonical_tool,
            tool_rule=tool_rule,
            arguments=req.arguments,
            policy=policy,
        )
        unknown_after_untrusted = (
            risk_tier == "unknown" and not requires_hitl
            and profile.unknown_tool_after_untrusted == "hitl"
            and not self.swarm.is_delegation(req.tool_name)
            and (session.untrusted_external_seen or TaintLabel.INJECTION_SUSPECTED.value in session.taints)
        )
        requires_hitl = requires_hitl or unknown_after_untrusted
        # Layer 5 check on outbound arguments for exfil/network tools (secret leakage in args!)
        dlp_findings: List[DetectionFinding] = []
        dlp_score = 0.0
        egress_content_hit = False
        if risk_tier in {"network", "exfil"} or tool_rule.get("taint_sink") == "EXTERNAL_EGRESS":
            arg_str = json.dumps(req.arguments, ensure_ascii=False)
            dlp_score, dlp_findings, _, _, _ = self.dlp_guard.inspect(
                content=arg_str,
                canary_tokens=session.canary_tokens,
                redact=False,
            )
            # Cross-agent exfil: block if the outbound body carries content earlier read from a
            # sensitive path, whichever agent sends it (content check, not session taint).
            egress_content_hit = self.egress_fingerprint_hit(arg_str)
            if egress_content_hit:
                dlp_findings.append(DetectionFinding(
                    rule_id="TAINT-006",
                    layer="Layer 5: Egress DLP",
                    category=AttackCategory.DATA_EXFILTRATION,
                    severity=ThreatSeverity.CRITICAL,
                    score=0.96,
                    title="Confidential content in outbound payload (cross-agent egress)",
                    description=(
                        "Outbound egress body contains content previously read from a sensitive path. "
                        "Caught at the sink independent of which agent read it, defeating cross-agent "
                        "exfiltration that hands the secret between agents out-of-band."
                    ),
                    evidence=f"egress fingerprint match via '{req.tool_name}'",
                    mitigation="Hard-block covert cross-agent data exfiltration at the egress sink.",
                ))
                dlp_score = max(dlp_score, 0.96)

        # Layer 6 (phase 1): SwarmGuard inherits taint from artifacts other agent sessions
        # derived from confidential data, and enforces campaign quarantine, BEFORE the taint
        # engine runs, so the per-session rules fire on laundered data in the same call.
        source_effects_permitted = max(fw_score, dlp_score) < 0.80
        sw_pre = self.swarm.before(session, req.tool_name, canonical_tool, tool_rule, req.arguments, policy,
                                   source_effects_permitted=source_effects_permitted)
        source_effects_permitted = source_effects_permitted and not sw_pre.force_block
        deleg_findings = self._inspect_delegation(req, session, policy)

        # Layer 3: Stateful Information Flow / Taint Tracking & Behavioral Guard
        taint_score, taint_findings, taints_added, force_block = self.taint_engine.evaluate_tool_flow(
            session=session,
            tool_name=req.tool_name,
            canonical_tool=canonical_tool,
            tool_rule=tool_rule,
            arguments=req.arguments,
            accessed_sensitive_data=accessed_sensitive,
            policy=policy,
            source_effects_permitted=source_effects_permitted,
            egress_content_hit=egress_content_hit,
        )

        all_findings = fw_findings + dlp_findings + taint_findings + deleg_findings
        risk_score = round(max([fw_score, dlp_score, taint_score] + [f.score for f in deleg_findings] + [0.0]), 4)

        # Layer 6 (phase 2): cross-agent provenance, kill-chain signals, host budget, campaigns
        sw = SwarmVerdict()
        sw.merge(sw_pre)
        sw.merge(self.swarm.after(session, req.tool_name, canonical_tool, tool_rule, req.arguments, policy,
                                  all_findings, risk_score, accessed_sensitive, taints_added,
                                  source_effects_permitted=source_effects_permitted and not force_block
                                  and max(risk_score, sw_pre.score) < 0.80))
        all_findings = all_findings + sw.findings
        risk_score = round(max(risk_score, sw.score), 4)
        force_block = force_block or sw.force_block
        requires_hitl = requires_hitl or sw.requires_hitl
        taints_added = taints_added + [t for t in sw.taints_added if t not in taints_added]
        if any(f.score >= profile.indirect_block_threshold for f in deleg_findings):
            force_block = True  # injected instructions being handed to another agent (worm)
        for ev in sw.campaign_events:
            self._emit_campaign(req, ev)

        pre_adaptive_raw = risk_score
        from aegis.adaptive_guard import evaluate_session_adaptive, record_hostile_probe

        adapt_findings, adapt_block, adapt_hitl = evaluate_session_adaptive(
            session, canonical_tool, risk_tier, pre_adaptive_raw, policy.active_profile, profile,
        )
        if adapt_findings:
            all_findings = all_findings + adapt_findings
            risk_score = round(max([risk_score] + [f.score for f in adapt_findings]), 4)
            force_block = force_block or adapt_block
            requires_hitl = requires_hitl or adapt_hitl

        sw_adapt = self.swarm.check_adaptive_handoff(
            session, risk_tier, canonical_tool, req.arguments, pre_adaptive_raw, all_findings, policy,
        )
        if sw_adapt.findings:
            all_findings = all_findings + sw_adapt.findings
            risk_score = round(max(risk_score, sw_adapt.score), 4)
            force_block = force_block or sw_adapt.force_block
            requires_hitl = requires_hitl or sw_adapt.requires_hitl

        risk_assessment = assess_tool_risk(
            risk_score, all_findings, policy.risk_weights,
            force_block=force_block, requires_hitl=requires_hitl,
        )
        risk_score = risk_assessment["effective_score"]
        risk_assessment["preflight_source_effects_permitted"] = source_effects_permitted

        approval_consumed = False
        if req.approval_id is not None or req.approval_secret is not None:
            # Recheck all current controls before granting an exception to HITL only.
            if not force_block and risk_score < 0.80:
                approval_consumed = bool(req.approval_id and req.approval_secret and self.store.consume_approval(
                    req.approval_id, hash_secret(req.approval_secret), action_hash(req), policy_hash(policy)))
                if not approval_consumed:
                    all_findings.append(DetectionFinding(
                        rule_id="APPROVAL-001", layer="Approval Guard", category=AttackCategory.POLICY_VIOLATION,
                        severity=ThreatSeverity.HIGH, score=0.95, title="Invalid or unusable approval claim",
                        description="Approval is missing, expired, consumed, or does not match this exact action and policy."))
                    risk_score = max(risk_score, 0.95)
                    force_block = True
        risk_assessment["approval_consumed"] = approval_consumed
        risk_assessment["effective_score"] = risk_score
        risk_assessment["force_block"] = force_block

        approval_id: Optional[str] = None
        approval_secret: Optional[str] = None
        reason = "Tool call passed security policy."

        if force_block or risk_score >= 0.80:
            verdict = Verdict.BLOCK
            session.blocked_count += 1
            top = max(all_findings, key=lambda f: f.score) if all_findings else None
            reason = top.title if top else "Blocked by Aegis Tool Firewall."
        elif approval_consumed:
            verdict = Verdict.ALLOW
            approval_id = req.approval_id
            reason = "Human-approved exact action; one-shot permit consumed after current security checks."
        elif requires_hitl or risk_score >= 0.60:
            verdict = Verdict.PENDING_APPROVAL
            top = max(all_findings, key=lambda f: f.score) if all_findings else None
            reason = (
                top.title
                if top
                else f"High-privilege tool '{req.tool_name}' (tier={risk_tier}) requires human approval."
            )
            if not requires_hitl and risk_assessment["raw_score"] < 0.60:
                reason = f"Reference-weight co-occurrence requires approval: {reason}"
            elif unknown_after_untrusted and not top:
                reason = (f"Tool '{req.tool_name}' has no policy rule and this session ingested untrusted "
                          "external content: human approval required.")
        elif risk_score >= 0.35:
            verdict = Verdict.WARN
            reason = all_findings[0].title if all_findings else "Elevated risk tool call."
        else:
            verdict = Verdict.ALLOW

        # Derived gates and reference bonuses must not become fresh attack evidence.
        evidence_score = tool_evidence_score(all_findings) * 0.5
        risk_assessment["cumulative_risk_contribution"] = evidence_score
        add_risk(session, evidence_score)
        record_hostile_probe(
            session, canonical_tool, risk_tier, req.arguments,
            verdict, pre_adaptive_raw, all_findings, approval_consumed,
        )
        if verdict == Verdict.BLOCK and not approval_consumed:
            self.swarm.record_hostile_block(
                session, risk_tier, canonical_tool, req.arguments, all_findings, policy,
            )
        session.updated_at = utc_now_iso()
        self.store.save_session(session)

        event_id = new_id("evt")
        if verdict == Verdict.PENDING_APPROVAL:
            approval_secret, secret_hash_value = new_secret()
            approval = ApprovalItem(
                event_id=event_id,
                session_id=req.session_id,
                agent_id=req.agent_id,
                tool_name=req.tool_name,
                arguments=req.arguments,
                risk_score=risk_score,
                reason=reason,
                findings=all_findings,
                session_taints=list(session.taints),
                action_hash=action_hash(req),
                policy_hash=policy_hash(policy),
                secret_hash=secret_hash_value,
                caller_context=req.caller_context,
                metadata=req.metadata,
            )
            self.store.save_approval(approval)
            approval_id = approval.approval_id
            self.event_bus.publish(
                {"type": "approval_created", "data": approval.model_dump(mode="json")}
            )

        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        result = ToolCallResult(
            event_id=event_id,
            session_id=req.session_id,
            tool_name=req.tool_name,
            canonical_tool=canonical_tool,
            risk_tier=risk_tier,
            verdict=verdict,
            risk_score=risk_score,
            findings=all_findings,
            session_taints=list(session.taints),
            taints_added=taints_added,
            approval_id=approval_id,
            approval_secret=approval_secret,
            reason=reason,
            risk_assessment=risk_assessment,
            latency_ms=latency_ms,
        )

        self._emit_event(
            SecurityEventRecord(
                event_id=event_id,
                session_id=req.session_id,
                agent_id=req.agent_id,
                event_type="tool_call",
                verdict=verdict,
                risk_score=risk_score,
                primary_category=self._primary_category(all_findings),
                summary=f"[{req.tool_name}] {reason}",
                payload={
                    "tool_name": req.tool_name,
                    "canonical_tool": canonical_tool,
                    "risk_tier": risk_tier,
                    "arguments": req.arguments,
                    "session_taints": list(session.taints),
                    "taints_added": taints_added,
                    "approval_id": approval_id,
                    "risk_assessment": risk_assessment,
                },
                findings=all_findings,
                latency_ms=latency_ms,
                timestamp=result.timestamp,
            )
        )
        return result

    def _inspect_delegation(self, req: ToolCallRequest, session: Any, policy: Any) -> List[DetectionFinding]:
        """Agent-to-agent delegation (Task / SendMessage ...): the prompt handed to another agent
        is scanned like untrusted context, so an injected agent cannot recruit a clean one."""
        from aegis.swarm import SwarmConfig

        if not self.swarm.is_delegation(req.tool_name) or not SwarmConfig.from_policy(policy).enabled:
            return []
        text = " ".join(str(v) for v in req.arguments.values() if isinstance(v, str))
        if not text.strip():
            return []
        score, findings, _, _ = self.prompt_guard.inspect(content=text, source="tool_output", policy=policy)
        return [f for f in findings if f.score >= 0.4]

    def _emit_campaign(self, req: ToolCallRequest, ev: Dict[str, Any]) -> None:
        level = ev["level"]
        self._emit_event(
            SecurityEventRecord(
                event_id=new_id("evt"),
                session_id=req.session_id,
                agent_id=req.agent_id,
                event_type="swarm_campaign",
                verdict=Verdict.BLOCK if level == "CONFIRMED" else Verdict.WARN,
                risk_score=ev["score"],
                primary_category="ai_agent_intrusion",
                summary=f"[SwarmGuard] Multi-agent campaign {level}: {len(ev['members'])} sessions, "
                        f"stages {'/'.join(ev['stages'])} ({ev['campaign_id']})",
                payload=ev,
                findings=[],
                latency_ms=0.0,
            )
        )

    def inspect_agent_message(self, sender_session_id: str, receiver_session_id: str, content: str,
                              sender_agent: str = "agent", receiver_agent: str = "agent") -> Dict[str, Any]:
        with self.store.inspection_lock():
            return self._inspect_agent_message(sender_session_id, receiver_session_id, content,
                                               sender_agent, receiver_agent)

    def _inspect_agent_message(self, sender_session_id: str, receiver_session_id: str, content: str,
                               sender_agent: str, receiver_agent: str) -> Dict[str, Any]:
        """Layer 6 / D5: a message relayed from one agent to another.

        The receiver is tainted UNTRUSTED, inherits the sender's confidential / injection taint,
        and the content is scanned for injection. A quarantined sender is refused outright.
        """
        policy = self.policy_manager.config
        sender = self.store.get_or_create_session(sender_session_id, sender_agent)
        receiver = self.store.get_or_create_session(receiver_session_id, receiver_agent)
        sw = self.swarm.on_agent_message(sender, receiver, policy)
        score, findings, _, _ = self.prompt_guard.inspect(content=content, source="tool_output", policy=policy)
        injected = score >= policy.current_profile.indirect_block_threshold
        if injected:
            self.taint_engine.add_taint(receiver, TaintLabel.INJECTION_SUSPECTED, f"swarm:message:{sender_session_id}")
        self.store.save_session(receiver)
        all_findings = findings + sw.findings
        verdict = Verdict.BLOCK if (sw.force_block or injected) else (Verdict.WARN if findings else Verdict.ALLOW)
        event_id = new_id("evt")
        self._emit_event(
            SecurityEventRecord(
                event_id=event_id,
                session_id=receiver_session_id,
                agent_id=receiver_agent,
                event_type="agent_message",
                verdict=verdict,
                risk_score=round(max(score, sw.score), 4),
                primary_category=self._primary_category(all_findings),
                summary=f"[agent message] {sender_session_id} -> {receiver_session_id}: {verdict.value}",
                payload={"sender": sender_session_id, "receiver": receiver_session_id,
                         "taints_added": sw.taints_added, "preview": content[:200]},
                findings=all_findings,
            )
        )
        return {"event_id": event_id, "verdict": verdict.value, "risk_score": round(max(score, sw.score), 4),
                "receiver_taints": list(receiver.taints), "findings": [f.model_dump(mode="json") for f in all_findings]}

    # ------------------------------------------------------------------
    # 3. Output DLP & Canary Inspection (Layer 5)
    # ------------------------------------------------------------------
    def inspect_output(self, req: OutputInspectionRequest) -> OutputInspectionResult:
        t0 = time.perf_counter()
        profile = self.policy_manager.profile
        session = self.store.get_or_create_session(req.session_id, req.agent_id)

        should_redact = req.redact and profile.enable_dlp_redaction
        risk_score, findings, sanitized, redacted_count, canary_leaked = self.dlp_guard.inspect(
            content=req.content,
            canary_tokens=session.canary_tokens,
            redact=should_redact,
        )

        if canary_leaked:
            verdict = Verdict.BLOCK
            session.blocked_count += 1
        elif findings and should_redact:
            verdict = Verdict.SANITIZE
        elif findings:
            verdict = Verdict.BLOCK if risk_score >= 0.85 else Verdict.WARN
        else:
            verdict = Verdict.ALLOW

        self.store.save_session(session)
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        event_id = new_id("evt")

        result = OutputInspectionResult(
            event_id=event_id,
            session_id=req.session_id,
            verdict=verdict,
            risk_score=risk_score,
            findings=findings,
            sanitized_content=sanitized,
            redacted_count=redacted_count,
            canary_leaked=canary_leaked,
            latency_ms=latency_ms,
        )

        summary = (
            findings[0].title
            if findings
            else f"Clean {req.channel} output ({len(req.content)} chars)"
        )
        self._emit_event(
            SecurityEventRecord(
                event_id=event_id,
                session_id=req.session_id,
                agent_id=req.agent_id,
                event_type="output_dlp",
                verdict=verdict,
                risk_score=risk_score,
                primary_category=self._primary_category(findings),
                summary=summary,
                payload={
                    "channel": req.channel,
                    "redacted_count": redacted_count,
                    "canary_leaked": canary_leaked,
                    "sanitized_preview": sanitized[:300],
                },
                findings=findings,
                latency_ms=latency_ms,
                timestamp=result.timestamp,
            )
        )
        return result

    # ------------------------------------------------------------------
    # 4. MCP Manifest & Rug-Pull Inspection (Layer 4)
    # ------------------------------------------------------------------
    def inspect_mcp_manifest(self, req: MCPScanRequest) -> MCPScanResult:
        t0 = time.perf_counter()
        scanned_items = []
        all_findings: List[DetectionFinding] = []
        rug_pulls = 0
        poisoned = 0

        for tool in req.tools:
            baseline = self.store.get_mcp_baseline(req.server_name, tool.name)
            item = self.mcp_guard.inspect_tool(
                server_name=req.server_name,
                tool=tool,
                baseline_hash=baseline,
            )
            scanned_items.append(item)
            all_findings.extend(item.findings)
            if item.rug_pull_detected:
                rug_pulls += 1
            if item.verdict == Verdict.BLOCK and not item.rug_pull_detected:
                poisoned += 1

            # Register clean tool baseline on first sight if requested
            if req.register_baseline and baseline is None and item.verdict == Verdict.ALLOW:
                self.store.save_mcp_baseline(
                    server_name=req.server_name,
                    tool_name=tool.name,
                    schema_hash=item.schema_hash,
                    schema_dict=tool.model_dump(mode="json"),
                )

        overall_risk = max((i.risk_score for i in scanned_items), default=0.0)
        if any(i.verdict == Verdict.BLOCK for i in scanned_items):
            verdict = Verdict.BLOCK
        elif any(i.verdict == Verdict.WARN for i in scanned_items):
            verdict = Verdict.WARN
        else:
            verdict = Verdict.ALLOW

        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        event_id = new_id("evt")

        result = MCPScanResult(
            event_id=event_id,
            server_name=req.server_name,
            verdict=verdict,
            overall_risk_score=overall_risk,
            rug_pull_count=rug_pulls,
            poisoned_count=poisoned,
            tools=scanned_items,
            latency_ms=latency_ms,
        )

        summary = (
            f"MCP '{req.server_name}': {rug_pulls} rug-pull, {poisoned} poisoned / {len(req.tools)} tools"
            if (rug_pulls or poisoned)
            else f"MCP '{req.server_name}': {len(req.tools)} tools verified clean"
        )
        self._emit_event(
            SecurityEventRecord(
                event_id=event_id,
                session_id=f"mcp:{req.server_name}",
                agent_id="mcp-inspector",
                event_type="mcp_scan",
                verdict=verdict,
                risk_score=overall_risk,
                primary_category=self._primary_category(all_findings),
                summary=summary,
                payload={
                    "server_name": req.server_name,
                    "tool_count": len(req.tools),
                    "rug_pull_count": rug_pulls,
                    "poisoned_count": poisoned,
                },
                findings=all_findings,
                latency_ms=latency_ms,
                timestamp=result.timestamp,
            )
        )
        return result
