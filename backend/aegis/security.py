"""Admin authentication for the AegisAgent control plane.

Threat model: a red-team AI agent running on the same host (often as the same OS user)
must not be able to reconfigure, silence, or enumerate the blue-team defenses through
the HTTP API. Therefore:

* The admin token lives only in server memory. ``aegis serve`` generates it and passes it
  straight into ``create_app`` — never via environment variables (readable through
  ``ps eww`` / ``/proc/<pid>/environ``) and never on disk.
* Only the data-plane endpoints that guarded agents legitimately call stay open:
  health, ``/api/inspect/*`` and the OpenAI-compatible ``/proxy/*``.
* Everything else under ``/api``, plus the OpenAPI docs, requires the token.
"""

from __future__ import annotations

import hmac
import os
import secrets
from typing import Optional

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

OPEN_API_PREFIXES = ("/api/inspect/",)
# Read-only, always open: hook-guard processes (which never hold the admin token) ask the
# server for its tamper-proof, in-memory SwarmGuard state.
ALWAYS_OPEN_PREFIXES = ("/api/swarm/authority/",)
OPEN_EXACT_PATHS = {"/api/health"}
PROTECTED_DOC_PATHS = {"/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"}

AUTH_HEADER = "x-aegis-token"


def generate_admin_token() -> str:
    return secrets.token_urlsafe(24)


def token_matches(expected: str, supplied: Optional[str]) -> bool:
    if not expected or not supplied:
        return False
    return hmac.compare_digest(expected.encode(), supplied.encode())


def extract_token(request: Request) -> Optional[str]:
    tok = request.headers.get(AUTH_HEADER)
    if tok:
        return tok.strip()
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return None


def path_requires_auth(path: str) -> bool:
    # AEGIS_REQUIRE_INSPECT_AUTH=1: the inspection API also needs the admin token, so local
    # processes cannot forge session identities (round 4: budget poisoning via spoofed sessions)
    strict = os.environ.get("AEGIS_REQUIRE_INSPECT_AUTH", "").strip() == "1"
    if path in OPEN_EXACT_PATHS or path.startswith(ALWAYS_OPEN_PREFIXES) or (path.startswith(OPEN_API_PREFIXES) and not strict):
        return False
    if path.startswith("/proxy/"):
        return False
    if path.startswith("/api/") or path == "/api" or path in PROTECTED_DOC_PATHS:
        return True
    return False  # SPA static assets; websocket auth is handled in-band


class AdminAuthMiddleware:
    """Pure ASGI middleware (HTTP only — the websocket handler authenticates in-band)."""

    def __init__(self, app: ASGIApp, token: str) -> None:
        self.app = app
        self.token = token

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and path_requires_auth(scope.get("path", "")):
            request = Request(scope)
            if not token_matches(self.token, extract_token(request)):
                resp = JSONResponse(
                    {"detail": "AegisAgent admin token required"},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
                await resp(scope, receive, send)
                return
        await self.app(scope, receive, send)
