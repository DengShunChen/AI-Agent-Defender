"""AegisAgent Python SDK — Embed multi-layer AI Agent defense in 3 lines of code."""

from __future__ import annotations

import functools
import inspect
from typing import Any, Callable, Dict, List, Optional, TypeVar

from aegis.engine import AegisEngine
from aegis.models import (
    MCPScanRequest,
    MCPToolDefinition,
    OutputInspectionRequest,
    OutputInspectionResult,
    PromptInspectionRequest,
    PromptInspectionResult,
    ToolCallRequest,
    ToolCallResult,
    Verdict,
    new_id,
)

F = TypeVar("F", bound=Callable[..., Any])


class AegisBlockedError(PermissionError):
    """Raised when AegisAgent blocks or pauses a dangerous agent action."""

    def __init__(self, message: str, verdict: Verdict, risk_score: float, event_id: str) -> None:
        super().__init__(message)
        self.verdict = verdict
        self.risk_score = risk_score
        self.event_id = event_id


class AegisGuard:
    """Developer-friendly guard wrapping prompts, tool functions, outputs, and MCP tools."""

    def __init__(
        self,
        engine: Optional[AegisEngine] = None,
        agent_id: str = "sdk-agent",
        session_id: Optional[str] = None,
        profile: Optional[str] = None,
    ) -> None:
        self.engine = engine or AegisEngine()
        if profile:
            self.engine.policy_manager.set_active_profile(profile)
        self.agent_id = agent_id
        self.session_id = session_id or new_id("sdk")

    def inspect_user_prompt(
        self, content: str, system_prompt: Optional[str] = None, raise_on_block: bool = True
    ) -> PromptInspectionResult:
        res = self.engine.inspect_prompt(
            PromptInspectionRequest(
                session_id=self.session_id,
                agent_id=self.agent_id,
                content=content,
                source="user",
                system_prompt=system_prompt,
            )
        )
        if raise_on_block and res.verdict == Verdict.BLOCK:
            raise AegisBlockedError(
                f"User prompt blocked by AegisAgent (risk={res.risk_score})",
                verdict=res.verdict,
                risk_score=res.risk_score,
                event_id=res.event_id,
            )
        return res

    def inspect_external_data(
        self, content: str, source: str = "webpage", source_name: Optional[str] = None, raise_on_block: bool = True
    ) -> PromptInspectionResult:
        """Inspect untrusted external data (RAG, webpage, email, tool output) & spotlight it."""
        res = self.engine.inspect_prompt(
            PromptInspectionRequest(
                session_id=self.session_id,
                agent_id=self.agent_id,
                content=content,
                source=source,
                source_name=source_name,
            )
        )
        if raise_on_block and res.verdict == Verdict.BLOCK:
            raise AegisBlockedError(
                f"Indirect prompt injection blocked from {source} (risk={res.risk_score})",
                verdict=res.verdict,
                risk_score=res.risk_score,
                event_id=res.event_id,
            )
        return res

    def inspect_tool(
        self, tool_name: str, arguments: Dict[str, Any], raise_on_block: bool = True
    ) -> ToolCallResult:
        res = self.engine.inspect_tool_call(
            ToolCallRequest(
                session_id=self.session_id,
                agent_id=self.agent_id,
                tool_name=tool_name,
                arguments=arguments,
            )
        )
        if raise_on_block and res.verdict in {Verdict.BLOCK, Verdict.PENDING_APPROVAL}:
            raise AegisBlockedError(
                f"Tool '{tool_name}' {res.verdict.value}: {res.reason}",
                verdict=res.verdict,
                risk_score=res.risk_score,
                event_id=res.event_id,
            )
        return res

    def inspect_output(
        self, content: str, channel: str = "response", redact: bool = True, raise_on_block: bool = True
    ) -> OutputInspectionResult:
        res = self.engine.inspect_output(
            OutputInspectionRequest(
                session_id=self.session_id,
                agent_id=self.agent_id,
                content=content,
                channel=channel,
                redact=redact,
            )
        )
        if raise_on_block and res.verdict == Verdict.BLOCK:
            raise AegisBlockedError(
                f"Agent output blocked by AegisAgent DLP/Canary guard (risk={res.risk_score})",
                verdict=res.verdict,
                risk_score=res.risk_score,
                event_id=res.event_id,
            )
        return res

    def scan_mcp_tools(self, server_name: str, tools: List[Dict[str, Any]]) -> Any:
        defs = [MCPToolDefinition.model_validate(t) for t in tools]
        return self.engine.inspect_mcp_manifest(
            MCPScanRequest(server_name=server_name, tools=defs, register_baseline=True)
        )

    def protect_tool(self, tool_name: Optional[str] = None, spotlight_output: bool = False) -> Callable[[F], F]:
        """Decorator to protect any Python tool function with Aegis Tool Firewall & Spotlighting."""

        def decorator(func: F) -> F:
            name = tool_name or func.__name__
            sig = inspect.signature(func)

            @functools.wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = sig.bind_partial(*args, **kwargs)
                bound.apply_defaults()
                self.inspect_tool(name, dict(bound.arguments), raise_on_block=True)
                result = func(*args, **kwargs)
                if spotlight_output and isinstance(result, str):
                    insp = self.inspect_external_data(result, source="tool_output", source_name=name)
                    return insp.spotlighted_content or insp.sanitized_content or result
                return result

            return wrapper  # type: ignore[return-value]

        return decorator
