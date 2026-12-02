"""AegisAgent Python SDK — Embed multi-layer AI Agent defense in 3 lines of code."""

from __future__ import annotations

import functools
import inspect
import json
import threading
import time
import types
from typing import Any, Callable, Dict, List, Optional, TypeVar

from aegis.engine import AegisEngine
from aegis.tool_outputs import snapshot_tool_output
from aegis.models import (
    MCPScanRequest,
    MCPToolDefinition,
    OutputInspectionRequest,
    OutputInspectionResult,
    PromptInspectionRequest,
    PromptInspectionResult,
    SecurityEventRecord,
    ToolCallRequest,
    ToolCallResult,
    Verdict,
    new_id,
)

F = TypeVar("F", bound=Callable[..., Any])


class AegisOutputRejectedError(PermissionError):
    """A trusted output validator or the output inspector withheld a tool's return value."""

    def __init__(self, message: str, rules: Optional[list] = None) -> None:
        super().__init__(message)
        self.rules = list(rules or [])


class AegisBlockedError(PermissionError):
    """Raised when AegisAgent blocks or pauses a dangerous agent action."""

    def __init__(self, message: str, verdict: Verdict, risk_score: float, event_id: str,
                 approval_id: Optional[str] = None, approval_secret: Optional[str] = None,
                 rules: Optional[list] = None) -> None:
        super().__init__(message)
        self.verdict = verdict
        self.risk_score = risk_score
        self.event_id = event_id
        self.approval_id = approval_id
        self.approval_secret = approval_secret
        self.rules = list(rules or [])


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
        self._tool_registry: Dict[str, tuple[Callable[..., Any], str, Optional[Callable[[Any], bool]], bool]] = {}
        self._registry_lock = threading.Lock()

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
        self, tool_name: str, arguments: Dict[str, Any], raise_on_block: bool = True,
        *, approval_id: Optional[str] = None, approval_secret: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> ToolCallResult:
        res = self.engine.inspect_tool_call(
            ToolCallRequest(
                session_id=self.session_id,
                agent_id=self.agent_id,
                tool_name=tool_name,
                arguments=arguments,
                approval_id=approval_id,
                approval_secret=approval_secret,
                metadata=metadata or {},
            )
        )
        if raise_on_block and res.verdict in {Verdict.BLOCK, Verdict.PENDING_APPROVAL}:
            raise AegisBlockedError(
                f"Tool '{tool_name}' {res.verdict.value}: {res.reason}",
                verdict=res.verdict,
                risk_score=res.risk_score,
                event_id=res.event_id,
                approval_id=res.approval_id,
                approval_secret=res.approval_secret,
                rules=[f.rule_id for f in res.findings],
            )
        return res

    def register_tool(self, tool_name: str, function: Callable[..., Any],
                      *, output_validator: Optional[Callable[[Any], bool]] = None,
                      inspect_result: bool = True) -> None:
        """Trusted startup only; immutable synchronous routes and optional output gate.

        The validator must return exactly True to deliver output. It runs after the
        tool and cannot undo side effects. Neither callable may be model supplied.
        """
        if not callable(function) or (output_validator is not None and not callable(output_validator)):
            raise TypeError("Tool and output validator must be callable")
        if inspect.iscoroutinefunction(function) or inspect.iscoroutinefunction(output_validator):
            raise TypeError("This executor requires synchronous callables")
        if type(inspect_result) is not bool:
            raise TypeError("inspect_result must be a trusted startup boolean")
        with self._registry_lock:
            if tool_name in self._tool_registry:
                raise ValueError("Tool route is already registered; create a new executor to change it")
            self._tool_registry[tool_name] = (function, new_id("route"), output_validator, inspect_result)

    def _execution_event(self, execution_id: str, admission: ToolCallResult, tool_name: str,
                         route_id: str, state: str, started: float, **details: Any) -> None:
        # No tool return values, exception messages, arguments or proof secrets.
        self.engine._emit_event(SecurityEventRecord(
            event_id=new_id("evt"), session_id=self.session_id, agent_id=self.agent_id,
            event_type="tool_execution", verdict=Verdict.BLOCK if state == "output_blocked" else admission.verdict,
            risk_score=admission.risk_score,
            summary=f"SDK execution {state}", latency_ms=round((time.perf_counter() - started) * 1000, 2),
            payload={"execution_id": execution_id, "admission_event_id": admission.event_id,
                     "admission_verdict": admission.verdict.value,
                     "tool_name": tool_name, "executor_route": route_id, "state": state, **details},
        ))

    def call_tool(self, tool_name: str, arguments: Dict[str, Any],
                  *, approval_id: Optional[str] = None, approval_secret: Optional[str] = None) -> Any:
        """Inspect a frozen JSON action, redeem an optional permit, then invoke the tool.

        Execution occurs outside the inspection lock. A consumed permit is not retried
        after execution fails; at-most-once admission does not promise exactly-once I/O.
        Keep approval secrets in the trusted executor, outside model prompts and logs.
        """
        with self._registry_lock:
            function, route_id, validator, inspect_result = self._tool_registry[tool_name]
        frozen = json.loads(json.dumps(arguments, allow_nan=False))
        admission = self.inspect_tool(tool_name, frozen, approval_id=approval_id, approval_secret=approval_secret,
                                      metadata={"executor_route": route_id})
        execution_id, started = new_id("exec"), time.perf_counter()
        self._execution_event(execution_id, admission, tool_name, route_id, "started", started)
        try:
            result = function(**frozen)
        except BaseException as error:
            self._execution_event(execution_id, admission, tool_name, route_id, "raised", started,
                                  output_delivery="withheld", error_type=type(error).__name__,
                                  external_effects="unknown")
            raise
        kind = type(result)
        if (kind is types.CoroutineType or kind is types.GeneratorType or kind is types.AsyncGeneratorType
                or (not inspect_result and inspect.isawaitable(result))):
            self._execution_event(execution_id, admission, tool_name, route_id, "deferred", started,
                                  output_delivery="withheld", external_effects="unknown")
            if kind is types.CoroutineType or kind is types.GeneratorType:
                try:
                    result.close()
                except BaseException as error:
                    self._execution_event(execution_id, admission, tool_name, route_id, "deferred", started,
                                          output_delivery="withheld", external_effects="unknown",
                                          reason="cleanup_raised", error_type=type(error).__name__)
                    raise
            raise TypeError("Deferred tool results require a separate asynchronous executor")
        # No content fingerprint: even a digest can expose a low-entropy secret.
        self._execution_event(execution_id, admission, tool_name, route_id, "returned", started,
                              output_delivery="pending", external_effects="unverified")
        if validator is not None:
            try:
                accepted = validator(result) is True
            except BaseException as error:
                self._execution_event(execution_id, admission, tool_name, route_id, "output_blocked", started,
                                      output_delivery="withheld", reason="validator_raised", error_type=type(error).__name__)
                raise
            if not accepted:
                self._execution_event(execution_id, admission, tool_name, route_id, "output_blocked", started,
                                      output_delivery="withheld")
                raise AegisOutputRejectedError("Trusted output validator withheld the tool result")
        output_event_id = None
        if inspect_result:
            try:
                result, text = snapshot_tool_output(result)
                output_check = self.engine.inspect_tool_output(
                    self.session_id, self.agent_id, tool_name, text, arguments=frozen)
            except Exception as error:
                self._execution_event(execution_id, admission, tool_name, route_id, "output_blocked", started,
                                      output_delivery="withheld", reason="output_inspection_failed",
                                      error_type=type(error).__name__)
                raise AegisOutputRejectedError("Tool result could not be inspected") from None
            output_event_id = output_check.event_id
            if output_check.verdict != Verdict.ALLOW:
                self._execution_event(execution_id, admission, tool_name, route_id, "output_blocked", started,
                                      output_delivery="withheld", reason="output_policy",
                                      output_inspection_event_id=output_event_id)
                raise AegisOutputRejectedError("Tool result withheld by prompt/DLP inspection",
                                               rules=[f.rule_id for f in output_check.findings])
        self._execution_event(execution_id, admission, tool_name, route_id, "delivery_authorized", started,
                              output_delivery="inspected" if inspect_result else "validated" if validator is not None else "unchecked",
                              output_inspection_event_id=output_event_id)
        return result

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
