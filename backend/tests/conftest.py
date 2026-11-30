"""Test isolation: never touch the real ~/.aegis state directory."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def isolated_aegis_home(tmp_path, monkeypatch):
    home = tmp_path / "aegis_home"
    monkeypatch.setenv("AEGIS_HOME", str(home))
    monkeypatch.setenv("AEGIS_LURE_DIR", str(tmp_path / "lures"))
    monkeypatch.delenv("AEGIS_DB_PATH", raising=False)
    # never consult a real running server's SwarmGuard authority from tests
    monkeypatch.setenv("AEGIS_SWARM_AUTHORITY", "off")
    return home
