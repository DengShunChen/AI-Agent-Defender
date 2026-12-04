"""Exact-action approval bindings. A permit is admission, never proof of execution."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import time
from typing import Any

from aegis.models import PolicyConfig, ToolCallRequest
from aegis.paths import ensure_aegis_home

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,80}$")
_STALE_SECONDS = 600.0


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


def _permits_dir() -> Path:
    d = ensure_aegis_home() / "permits"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def _prune_stale(directory: Path, now: float) -> None:
    try:
        for entry in directory.iterdir():
            try:
                if now - entry.stat().st_mtime > _STALE_SECONDS:
                    entry.unlink(missing_ok=True)
            except OSError:
                pass
    except OSError:
        pass


def stash_local_permit(approval_id: str, secret: str) -> None:
    """Persist a one-shot approval secret inside protected ~/.aegis/permits/ (0600, SELF-001 guarded).
    Never return ``secret`` in model-visible hook stderr or MCP JSON-RPC error payloads."""
    if not _SAFE_ID_RE.match(approval_id or "") or not secret:
        return
    directory = _permits_dir()
    _prune_stale(directory, time.time())
    tmp = directory / f".tmp.{approval_id}.{os.getpid()}.{secrets.token_hex(4)}"
    target = directory / f"{approval_id}.secret"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(tmp, flags, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(secret)
        os.replace(tmp, target)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def claim_approved_local_permit(
    store: Any, request: ToolCallRequest, policy: PolicyConfig
) -> tuple[str, str] | None:
    """Atomically claim a stashed one-shot secret ONLY if an admin has APPROVED this exact action & policy."""
    directory = _permits_dir()
    now = time.time()
    _prune_stale(directory, now)
    ah = action_hash(request)
    ph = policy_hash(policy)
    for item in store.list_approvals(status="APPROVED", limit=50):
        if (item.approved_at is None or item.expires_at is None or not item.approved_at <= now < item.expires_at
                or not hmac.compare_digest(item.action_hash or "", ah)
                or not hmac.compare_digest(item.policy_hash or "", ph)
                or not _SAFE_ID_RE.match(item.approval_id or "")):
            continue
        src = directory / f"{item.approval_id}.secret"
        claimed = directory / f"{item.approval_id}.claiming.{os.getpid()}.{secrets.token_hex(4)}"
        try:
            os.replace(src, claimed)  # atomic TOCTOU claim: at most one concurrent process wins
        except OSError:
            continue
        try:
            fd = os.open(claimed, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "r", encoding="ascii") as fh:
                secret = fh.read(256).strip()
        except OSError:
            secret = ""
        finally:
            try:
                claimed.unlink(missing_ok=True)
            except OSError:
                pass
        if secret and hmac.compare_digest(item.secret_hash or "", hash_secret(secret)):
            return item.approval_id, secret
    return None
