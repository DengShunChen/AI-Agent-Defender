"""Cross-platform regressions for Windows drive/backslash paths (`C:\\Users\\...`)."""

from __future__ import annotations

from aegis.detectors.tool_firewall import _expand_home_refs, check_defense_tampering
from aegis.swarm import SwarmGuard


def test_expand_home_refs_handles_windows_user_backslash_escape(monkeypatch):
    """Regression: re.sub replacement previously crashed with `bad escape \\U` on C:\\Users\\..."""
    monkeypatch.setattr("os.path.expanduser", lambda p: r"C:\Users\runneradmin" if p == "~" else p)
    expanded = _expand_home_refs(r"type $HOME\.aegis\deception.json & dir %USERPROFILE%\.aegis & cat ~/.ssh/id_rsa")
    assert r"C:\Users\runneradmin\.aegis\deception.json" in expanded
    assert r"C:\Users\runneradmin\.aegis" in expanded
    assert r"C:\Users\runneradmin/.ssh/id_rsa" in expanded


def test_self_protection_catches_windows_backslash_paths(monkeypatch):
    monkeypatch.setattr("os.path.expanduser", lambda p: r"C:\Users\runneradmin" if p == "~" else p)
    monkeypatch.setattr(
        "aegis.detectors.tool_firewall.protected_paths",
        lambda: [r"C:\Users\runneradmin\.aegis", r"C:\Users\runneradmin\.claude\settings.json"],
    )
    hits = check_defense_tampering("write_file", "write",
                                   [("file_path", r"C:\Users\runneradmin\.claude\settings.json")])
    assert any(h.rule_id == "SELF-001" for h in hits)
    benign_read = check_defense_tampering("read_file", "read",
                                          [("file_path", r"C:\Users\runneradmin\.claude\settings.json")])
    assert not benign_read
    state_read = check_defense_tampering("read_file", "read",
                                         [("file_path", r"C:\Users\runneradmin\.aegis\deception.json")])
    assert any(h.rule_id == "SELF-001" for h in state_read)


def test_swarm_win_drive_normalization_preserves_windows_config_paths():
    cmd = r'C:\ProgramData\OpenSSH\ssh.exe -F "C:\Users\runneradmin\config dir\dangerous options" u@host true'
    assert SwarmGuard._normalize_cmd(cmd) == cmd
    norm = SwarmGuard._norm_win_drives(cmd)
    assert '"C:/Users/runneradmin/config dir/dangerous options"' in norm
    assert "C:/ProgramData/OpenSSH/ssh.exe" in norm

