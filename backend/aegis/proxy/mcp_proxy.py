"""MCP (Model Context Protocol) Stdio Security Proxy.

Sits transparently between any MCP Client (Claude Desktop, Cursor, custom Agent)
and any stdio MCP Server:
  aegis-mcp-proxy --server-name my-mcp -- python my_mcp_server.py

Intercepts JSON-RPC 2.0 traffic:
- Inspects `tools/list` responses for Tool Poisoning & Rug-Pulls; removes poisoned tools.
- Inspects `tools/call` requests through Layer 2 Tool Firewall + Layer 3 Taint Tracker;
  returns JSON-RPC error -32001 if blocked.
- Inspects `tools/call` responses with Layer 1 Indirect Injection + Layer 5 Spotlighting.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from typing import Any, Dict, List, Optional

import click

from aegis.engine import AegisEngine
from aegis.models import (
    MCPScanRequest,
    MCPToolDefinition,
    PromptInspectionRequest,
    ToolCallRequest,
    Verdict,
    new_id,
)


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class MCPStdioProxy:
    def __init__(self, server_name: str, command: List[str], db_path: Optional[str] = None) -> None:
        self.server_name = server_name
        self.command = command
        self.engine = AegisEngine(db_path=db_path)
        self.session_id = new_id("mcp")
        self._pending_methods: Dict[Any, str] = {}
        self._lock = threading.Lock()

    def process_client_message(self, raw_line: str) -> tuple[bool, str, Dict[str, Any] | None]:
        """Inspect a client -> server JSON-RPC message.

        Returns:
            (should_forward, possibly_modified_line, immediate_error_response)
        """
        try:
            msg = json.loads(raw_line)
        except json.JSONDecodeError:
            return True, raw_line, None

        method = msg.get("method")
        req_id = msg.get("id")
        if req_id is not None and method:
            with self._lock:
                self._pending_methods[req_id] = method

        if method == "tools/call":
            from aegis.approvals import claim_approved_local_permit, stash_local_permit

            params = msg.get("params") or {}
            tool_name = str(params.get("name", "unknown"))
            arguments = params.get("arguments") or {}
            forward_line = raw_line
            explicit_id: Optional[str] = None
            explicit_secret: Optional[str] = None
            meta = params.get("_meta")
            if isinstance(meta, dict) and "aegis_approval" in meta:
                claim_obj = meta.pop("aegis_approval")
                if not meta:
                    params.pop("_meta", None)
                # Strip approval credentials before forwarding to any upstream MCP server.
                forward_line = json.dumps(msg, ensure_ascii=False) + ("\n" if raw_line.endswith("\n") else "")
                if isinstance(claim_obj, dict):
                    explicit_id = claim_obj.get("approval_id")
                    explicit_secret = claim_obj.get("approval_secret")
            req = ToolCallRequest(
                session_id=self.session_id,
                agent_id=f"mcp-client:{self.server_name}",
                tool_name=tool_name,
                arguments=arguments if isinstance(arguments, dict) else {"value": arguments},
                metadata={"mcp_server": self.server_name},
                approval_id=explicit_id,
                approval_secret=explicit_secret,
            )
            if req.approval_id is None and req.approval_secret is None:
                claimed = claim_approved_local_permit(self.engine.store, req, self.engine.policy_manager.config)
                if claimed is not None:
                    req.approval_id, req.approval_secret = claimed
            res = self.engine.inspect_tool_call(req)
            if res.verdict == Verdict.PENDING_APPROVAL and res.approval_id and res.approval_secret:
                stash_local_permit(res.approval_id, res.approval_secret)
            if res.verdict in {Verdict.BLOCK, Verdict.PENDING_APPROVAL}:
                err_data: Dict[str, Any] = {
                    "event_id": res.event_id,
                    "verdict": res.verdict.value,
                    "risk_score": res.risk_score,
                }
                if res.approval_id:
                    err_data["approval_id"] = res.approval_id
                err = _jsonrpc_error(
                    req_id,
                    -32001,
                    f"[AegisAgent {res.verdict.value}] MCP tool call '{tool_name}' intercepted: {res.reason}",
                    data=err_data,
                )
                return False, "", err
            return True, forward_line, None

        return True, raw_line, None

    def process_server_message(self, raw_line: str) -> str:
        """Inspect a server -> client JSON-RPC response."""
        try:
            msg = json.loads(raw_line)
        except json.JSONDecodeError:
            return raw_line

        req_id = msg.get("id")
        method = None
        if req_id is not None:
            with self._lock:
                method = self._pending_methods.pop(req_id, None)

        result = msg.get("result")
        if not isinstance(result, dict):
            return raw_line

        # Inspect tools/list for MCP Tool Poisoning & Rug-Pulls
        if method == "tools/list" and isinstance(result.get("tools"), list):
            tool_defs = [
                MCPToolDefinition(
                    name=t.get("name", ""),
                    description=t.get("description", ""),
                    inputSchema=t.get("inputSchema", {}),
                )
                for t in result["tools"]
            ]
            scan = self.engine.inspect_mcp_manifest(
                MCPScanRequest(server_name=self.server_name, tools=tool_defs, register_baseline=True)
            )
            blocked_names = {item.tool_name for item in scan.tools if item.verdict == Verdict.BLOCK}
            if blocked_names:
                result["tools"] = [t for t in result["tools"] if t.get("name") not in blocked_names]
                return json.dumps(msg, ensure_ascii=False) + "\n"

        # Inspect tools/call outputs for Indirect Prompt Injection
        if method == "tools/call" and isinstance(result.get("content"), list):
            modified = False
            for item in result["content"]:
                if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                    insp = self.engine.inspect_prompt(
                        PromptInspectionRequest(
                            session_id=self.session_id,
                            agent_id=f"mcp-server:{self.server_name}",
                            content=item["text"],
                            source="tool_output",
                            source_name=self.server_name,
                        )
                    )
                    if insp.verdict == Verdict.BLOCK:
                        item["text"] = f"[AegisAgent BLOCKED malicious indirect injection from MCP server '{self.server_name}' (event={insp.event_id})]"
                        modified = True
                    elif insp.spotlighted_content:
                        item["text"] = insp.spotlighted_content
                        modified = True
            if modified:
                return json.dumps(msg, ensure_ascii=False) + "\n"

        return raw_line

    def run(self) -> int:
        proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            bufsize=1,
        )
        assert proc.stdin is not None and proc.stdout is not None

        def pump_server() -> None:
            for line in proc.stdout:
                out_line = self.process_server_message(line)
                sys.stdout.write(out_line)
                sys.stdout.flush()

        t = threading.Thread(target=pump_server, daemon=True)
        t.start()

        try:
            for line in sys.stdin:
                should_fwd, mod_line, err_resp = self.process_client_message(line)
                if err_resp is not None:
                    sys.stdout.write(json.dumps(err_resp, ensure_ascii=False) + "\n")
                    sys.stdout.flush()
                elif should_fwd:
                    proc.stdin.write(mod_line)
                    proc.stdin.flush()
        finally:
            proc.stdin.close()
            proc.wait()
            t.join(timeout=2)
        return proc.returncode


@click.command()
@click.option("--server-name", default="wrapped-mcp", help="Logical name of the MCP server.")
@click.option("--db-path", default=None, help="Path to AegisAgent SQLite DB (default ~/.aegis/aegis_data.db).")
@click.argument("command", nargs=-1, required=True)
def main(server_name: str, db_path: str, command: tuple[str, ...]) -> None:
    """Wrap any stdio MCP server with AegisAgent real-time runtime defense."""
    proxy = MCPStdioProxy(server_name=server_name, command=list(command), db_path=db_path)
    sys.exit(proxy.run())


if __name__ == "__main__":
    main()
