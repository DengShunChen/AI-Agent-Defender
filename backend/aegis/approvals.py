"""Exact-action approval bindings. A permit is admission, never proof of execution."""

import hashlib
import json
import secrets

from aegis.models import PolicyConfig, ToolCallRequest


def digest(value, *, sort_keys: bool = True) -> str:
    encoded = json.dumps(value, sort_keys=sort_keys, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def action_hash(request: ToolCallRequest) -> str:
    return digest({"session": request.session_id, "agent": request.agent_id,
                   "tool": request.tool_name, "arguments": request.arguments,
                   "caller_context": request.caller_context, "metadata": request.metadata}, sort_keys=False)


def policy_hash(policy: PolicyConfig) -> str:
    return digest(policy.model_dump(mode="json"))


def new_secret() -> tuple[str, str]:
    secret = secrets.token_urlsafe(32)
    return secret, hash_secret(secret)


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()
