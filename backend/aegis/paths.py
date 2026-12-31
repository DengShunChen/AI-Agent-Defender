"""Shared runtime locations for AegisAgent state.

The server, the PreToolUse hook-guard and the MCP proxy all run as separate
processes. They must agree on one state directory, otherwise containment
decisions made by the server never reach the hook that guards the agent.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_POLICY_FILE = PACKAGE_DIR / "policies" / "default_policy.yaml"


def aegis_home() -> Path:
    """Directory that holds the DB and deception registry (``$AEGIS_HOME`` or ``~/.aegis``)."""
    raw = os.environ.get("AEGIS_HOME", "").strip()
    return Path(raw).expanduser() if raw else Path.home() / ".aegis"


def ensure_aegis_home() -> Path:
    home = aegis_home()
    home.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(home, 0o700)
    except OSError:
        pass
    return home


def default_db_path() -> str:
    raw = os.environ.get("AEGIS_DB_PATH", "").strip()
    if raw:
        return raw
    return str(ensure_aegis_home() / "aegis_data.db")


def deception_registry_path() -> Path:
    return ensure_aegis_home() / "deception.json"


def _spellings(path: str | Path) -> List[str]:
    """A path as configured and with symlinks resolved. Matching is textual, so guarding only the
    resolved form lets the other spelling through (macOS: /var/... vs /private/var/...)."""
    raw = Path(os.path.abspath(Path(path).expanduser()))
    return list(dict.fromkeys([str(raw), str(raw.resolve())]))


def protected_paths(archive_dir: Optional[str] = None) -> List[str]:
    """Absolute paths that agents must never modify (self-protection of the defense itself).

    The database entry also covers its siblings by prefix: ``<db>.ledger.key``, ``<db>.archive/``,
    ``<db>-wal``. ``archive_dir`` is the policy's custom event archive, if any.
    """
    home = Path.home()
    paths = [
        *_spellings(aegis_home()),
        str(DEFAULT_POLICY_FILE),
        str(home / ".claude" / "settings.json"),
        str(home / ".claude" / "settings.local.json"),
    ]
    db = os.environ.get("AEGIS_DB_PATH", "").strip()
    if db and db != ":memory:":
        paths.extend(_spellings(db))
    policy = os.environ.get("AEGIS_POLICY_PATH", "").strip()
    if policy:
        paths.extend(_spellings(policy))
    if archive_dir:
        paths.extend(_spellings(archive_dir))
    return paths


# Relative path fragments that identify agent-hook configuration in any project.
PROTECTED_RELATIVE_FRAGMENTS = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".aegis/",
)


def detect_workspace_root(start: Optional[str] = None) -> str:
    """Directory an agent is expected to work in (the path-traversal / sandbox boundary).

    Order: ``$AEGIS_WORKSPACE_ROOT`` > enclosing git repository of ``start`` (or the
    current directory) > ``start`` / current directory itself. Never hardcoded per machine.
    """
    env = os.environ.get("AEGIS_WORKSPACE_ROOT", "").strip()
    if env:
        return str(Path(env).expanduser().resolve())
    try:
        base = (Path(start).expanduser() if start else Path.cwd()).resolve()
    except OSError:
        base = Path.cwd()
    for d in (base, *base.parents):
        if (d / ".git").exists():
            return str(d)
    return str(base)
