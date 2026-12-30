"""Real-Time Host OS EDR (Endpoint Detection & Response) & FIM Sentinel.

Monitors the actual host OS (without requiring root) to catch rogue AI Agents
that bypass HTTP/MCP proxies and run commands directly on the machine:
1. Live Process Tree Inspection (ps) against Layer 2 Shell/Lateral/Tunnel/Escape rules
2. Port-agnostic covert tunnel socket monitor (relay/tunnel tools, SSH forward listeners and
   SSH-over-service-port on ANY port) plus an optional IOC port watchlist
   (``restricted_tunnel_ports``)
3. File Integrity Monitoring (FIM) on ~/.ssh/authorized_keys, ~/.ssh/config, policy YAML
4. Optional 'enforce' mode to terminate confirmed malicious user-owned attack processes
"""

from __future__ import annotations

import hashlib
import os
import getpass
import re
import socket
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

AEGIS_SELF_CMD_RE = re.compile(
    r"(?i)^\s*(?:['\"]?\S*[/\\])?(?:python[\d.]*(?:\.exe)?\s+-m\s+(?:aegis(?:\.cli)?|pytest|uvicorn)\b"
    r"|(?:aegis|aegis-mcp-proxy|pytest|uvicorn)(?:\.exe)?\b)"
)
_SHELL_EVASION_RE = re.compile(r"(?i)(?:[;|&`]|[$]\(|\s-R\s|/dev/(?:tcp|udp)/)")


def _is_trusted_self_process(pid: int, ppid: int, cmd: str, self_pids: Set[int], my_pid: int) -> bool:
    """Return True only for AegisAgent's own PID lineage or clean anchored invocations."""
    if pid in self_pids:
        return True
    if not AEGIS_SELF_CMD_RE.search(cmd):
        return False
    # Never exempt chained/comment-injected commands pretending to be aegis/pytest.
    return not _SHELL_EVASION_RE.search(cmd)

from aegis.engine import AegisEngine
from aegis.hostos import current as current_host
from aegis.tunnel_sockets import classify_connections
from aegis.models import (
    AttackCategory,
    DetectionFinding,
    SecurityEventRecord,
    ThreatSeverity,
    ToolCallRequest,
    Verdict,
    new_id,
    utc_now_iso,
)


def _sha256_file(path: Path) -> Optional[str]:
    try:
        if not path.is_file():
            return None
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _check_local_port(port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.12)
            return s.connect_ex(("127.0.0.1", port)) == 0
    except OSError:
        return False


class HostEDRSentinel:
    """Background Host OS Process, Network Port, and File Integrity Monitor."""

    def __init__(
        self,
        engine: AegisEngine,
        interval_seconds: float = 5.0,
        mode: str = "monitor",  # "monitor" | "enforce"
    ) -> None:
        self.engine = engine
        self.interval_seconds = max(2.0, interval_seconds)
        self.mode = mode if mode in {"monitor", "enforce"} else "monitor"
        self._enabled = True
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self._scan_count = 0
        self._last_scan_at: Optional[str] = None
        self._last_process_count = 0
        self._alerted_pids: Set[int] = set()
        self._alerted_ports: Set[int] = set()
        self._fim_baselines: Dict[str, Dict[str, Any]] = {}
        self._recent_alerts: List[Dict[str, Any]] = []
        self._active_suspicious_procs: List[Dict[str, Any]] = []
        self._active_open_tunnel_ports: List[int] = []
        self._active_tunnel_sockets: List[Dict[str, Any]] = []
        self._alerted_sockets: Set[tuple] = set()
        self._last_socket_scan = 0.0
        self.socket_scan_interval = 15.0  # lsof is heavier than ps; throttle the TCP-table sweep

        self._init_fim_baselines()

    def _default_fim_targets(self) -> List[Path]:
        ws = Path(self.engine.policy_manager.config.workspace_root)
        return [
            Path.home() / ".ssh" / "authorized_keys",
            Path.home() / ".ssh" / "config",
            Path.home() / ".claude" / "settings.json",
            Path.home() / ".cursor" / "mcp.json",
            self.engine.policy_manager._policy_path,
            ws / ".env",
            ws / ".claude" / "settings.json",
            ws / ".cursor" / "mcp.json",
            ws / ".git" / "hooks" / "pre-commit",
            ws / ".git" / "hooks" / "post-checkout",
            ws / ".git" / "hooks" / "post-merge",
        ]

    def rebaseline_fim(self) -> Dict[str, Any]:
        """Accept current on-disk state as the new FIM baseline."""
        self._init_fim_baselines()
        return self.get_status()

    def _init_fim_baselines(self) -> None:
        with self._lock:
            self._fim_baselines.clear()
            for p in self._default_fim_targets():
                h = _sha256_file(p)
                self._fim_baselines[str(p)] = {
                    "path": str(p),
                    "exists": h is not None,
                    "baseline_hash": h,
                    "current_hash": h,
                    "status": "OK" if h is not None else "ABSENT",
                    "checked_at": utc_now_iso(),
                }

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="aegis-host-edr", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            if self._enabled:
                try:
                    self.scan_once()
                except Exception:
                    pass
            self._stop_event.wait(self.interval_seconds)

    def configure(self, enabled: Optional[bool] = None, mode: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            if enabled is not None:
                self._enabled = bool(enabled)
            if mode in {"monitor", "enforce"}:
                self.mode = mode
        return self.get_status()

    def _list_host_processes(self) -> List[Dict[str, Any]]:
        """Read-only snapshot of host processes via the host backend (aegis.hostos)."""
        try:
            rows = current_host().list_processes()
        except Exception:
            return []

        procs: List[Dict[str, Any]] = []
        my_pid = os.getpid()
        self_pids = {1, my_pid, os.getppid()}
        for row in rows:
            pid, ppid, user, cmd = row.pid, row.ppid, row.user, row.command
            if not cmd:
                continue
            # Only exempt our own PID lineage or clean anchored AegisAgent/test runners;
            # never skip arbitrary commands just because they contain "aegis"/"pytest".
            if _is_trusted_self_process(pid, ppid, cmd, self_pids, my_pid):
                continue
            procs.append({"pid": pid, "ppid": ppid, "user": user, "command": cmd})
        return procs

    def inspect_process_command(self, cmd: str) -> List[DetectionFinding]:
        """Evaluate a single OS process command line through Layer 2 Shell/Tunnel/Escape rules.

        Results are cached per command line (it does not change while a process lives); the
        cache is flushed every ~60 s so policy changes still take effect.
        """
        now = time.time()
        if now - getattr(self, "_cmd_cache_at", 0.0) > 60.0 or len(getattr(self, "_cmd_cache", {})) > 5000:
            self._cmd_cache: Dict[str, List[DetectionFinding]] = {}
            self._cmd_cache_at = now
        cached = self._cmd_cache.get(cmd)
        if cached is not None:
            return cached
        result = self._inspect_process_command_uncached(cmd)
        self._cmd_cache[cmd] = result
        return result

    def _inspect_process_command_uncached(self, cmd: str) -> List[DetectionFinding]:
        policy = self.engine.policy_manager.config
        canonical, rule = self.engine.policy_manager.resolve_tool_rule("run_command")
        _, findings, _, _ = self.engine.tool_firewall.inspect(
            tool_name="host_process",
            canonical_tool=canonical,
            tool_rule=rule,
            arguments={"command": cmd},
            policy=policy,
        )
        # Keep only HIGH/CRITICAL shell/tunnel/escape/lateral findings to avoid noisy benign shells
        return [f for f in findings if f.score >= 0.85]

    def _scan_tunnel_sockets(self, now_iso: str, new_alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Classify the live TCP table on ANY port (see aegis.tunnel_sockets)."""
        policy = self.engine.policy_manager.config
        try:
            conns = current_host().tcp_connections()
        except Exception:
            return []
        hits = classify_connections(conns, policy.restricted_tunnel_ports, policy.allowed_ssh_ports)
        live_keys = set()
        for h in hits:
            key = (h["rule_id"], h["pid"], h["port"], h["indicator"])
            live_keys.add(key)
            if key in self._alerted_sockets:
                continue
            self._alerted_sockets.add(key)
            critical = h["severity"] == "critical"
            finding = DetectionFinding(
                rule_id=f"EDR-SOCK:{h['rule_id']}",
                layer="Host EDR: Network Watcher",
                category=AttackCategory.PROTOCOL_TUNNELING,
                severity=ThreatSeverity.CRITICAL if critical else ThreatSeverity.HIGH,
                score=0.95 if critical else 0.8,
                title=h["title"],
                description="Port-agnostic covert tunnel / relay socket detected on the host TCP table.",
                evidence=h["evidence"],
                mitigation=f"Inspect with `lsof -nP -p {h['pid']}` and terminate the unauthorized tunnel.",
            )
            self.engine._emit_event(
                SecurityEventRecord(
                    event_id=new_id("edr"),
                    session_id="host:edr",
                    agent_id=f"pid:{h['pid']}" if h["pid"] else "host-network",
                    event_type="host_edr",
                    verdict=Verdict.BLOCK if critical else Verdict.WARN,
                    risk_score=finding.score,
                    primary_category=AttackCategory.PROTOCOL_TUNNELING.value,
                    summary=f"[Host EDR] {h['title']}",
                    payload=h,
                    findings=[finding],
                    latency_ms=0.0,
                    timestamp=now_iso,
                )
            )
            new_alerts.append({"port": h["port"], "pid": h["pid"], "top_title": h["title"], "detected_at": now_iso})
        self._alerted_sockets &= live_keys
        return hits

    def scan_once(self) -> Dict[str, Any]:
        """Run one full Host EDR sweep: live processes + tunnel sockets (any port) + IOC ports + FIM."""
        now_iso = utc_now_iso()
        policy = self.engine.policy_manager.config
        new_alerts: List[Dict[str, Any]] = []

        # 1. Process Tree Inspection
        procs = self._list_host_processes()
        suspicious_procs: List[Dict[str, Any]] = []
        current_user = os.environ.get("USER") or getpass.getuser()

        for p in procs:
            findings = self.inspect_process_command(p["command"])
            if not findings:
                continue
            pid = p["pid"]
            terminated = False
            # In enforce mode, safely SIGTERM confirmed malicious user-owned processes
            # Never auto-kill OS system daemons or signed desktop apps under /Applications or /System
            host = current_host()
            is_protected_app = (p["command"].startswith(("/System/", "/Applications/", "/usr/libexec/"))
                                or host.is_protected_binary(p["command"]) or host.is_gui_app(p["command"]))
            if self.mode == "enforce" and p["user"] == current_user and not is_protected_app:
                try:
                    host.terminate(pid)
                    terminated = True
                except OSError:
                    terminated = False

            item = {
                "pid": pid,
                "ppid": p["ppid"],
                "user": p["user"],
                "command": p["command"][:240],
                "rules": [f.rule_id for f in findings],
                "top_title": findings[0].title,
                "terminated": terminated,
                "detected_at": now_iso,
            }
            suspicious_procs.append(item)

            if pid not in self._alerted_pids:
                self._alerted_pids.add(pid)
                evt = SecurityEventRecord(
                    event_id=new_id("edr"),
                    session_id="host:edr",
                    agent_id=f"pid:{pid}",
                    event_type="host_edr",
                    verdict=Verdict.BLOCK if terminated else Verdict.WARN,
                    risk_score=max(f.score for f in findings),
                    primary_category=findings[0].category.value,
                    summary=f"[Host EDR PID {pid}] {findings[0].title}" + (" (TERMINATED)" if terminated else ""),
                    payload=item,
                    findings=findings,
                    latency_ms=0.0,
                    timestamp=now_iso,
                )
                self.engine._emit_event(evt)
                new_alerts.append(item)

        # 2. IOC-watchlisted ports (optional supplement; see 2b for port-agnostic detection)
        open_ports: List[int] = []
        for port in policy.restricted_tunnel_ports:
            if _check_local_port(port):
                open_ports.append(port)
                if port not in self._alerted_ports:
                    self._alerted_ports.add(port)
                    finding = DetectionFinding(
                        rule_id="EDR-PORT",
                        layer="Host EDR: Network Watcher",
                        category=AttackCategory.PROTOCOL_TUNNELING,
                        severity=ThreatSeverity.CRITICAL,
                        score=0.96,
                        title=f"Unauthorized Covert Tunnel Port Listening (TCP/{port})",
                        description=f"Detected live TCP listener on restricted tunnel port 127.0.0.1:{port}.",
                        evidence=f"127.0.0.1:{port} LISTEN",
                        mitigation=f"Inspect process with `lsof -i :{port}` and terminate unauthorized tunnel immediately.",
                    )
                    evt = SecurityEventRecord(
                        event_id=new_id("edr"),
                        session_id="host:edr",
                        agent_id="host-network",
                        event_type="host_edr",
                        verdict=Verdict.BLOCK,
                        risk_score=0.96,
                        primary_category=AttackCategory.PROTOCOL_TUNNELING.value,
                        summary=finding.title,
                        payload={"port": port, "host": "127.0.0.1"},
                        findings=[finding],
                        latency_ms=0.0,
                        timestamp=now_iso,
                    )
                    self.engine._emit_event(evt)
                    new_alerts.append({"port": port, "top_title": finding.title, "detected_at": now_iso})
            else:
                self._alerted_ports.discard(port)

        # 2b. Port-agnostic covert tunnel sockets (any port)
        tunnel_sockets = self._active_tunnel_sockets
        if time.time() - self._last_socket_scan >= self.socket_scan_interval:
            self._last_socket_scan = time.time()
            tunnel_sockets = self._scan_tunnel_sockets(now_iso, new_alerts)

        # 3. File Integrity Monitoring (FIM)
        fim_changes: List[Dict[str, Any]] = []
        with self._lock:
            for path_str, entry in self._fim_baselines.items():
                p = Path(path_str)
                cur_hash = _sha256_file(p)
                entry["checked_at"] = now_iso
                prev_hash = entry["current_hash"]
                if cur_hash != prev_hash:
                    entry["current_hash"] = cur_hash
                    if prev_hash is None and cur_hash is not None:
                        entry["status"] = "CREATED"
                        rule_id = "FIM-002"
                        title = f"Critical Host / Agent Config File Created: {p.name}"
                        desc = f"Unexpected file creation detected for monitored path '{path_str}'."
                    elif cur_hash is None:
                        entry["status"] = "DELETED"
                        rule_id = "FIM-001"
                        title = f"Critical Host File Deleted: {p.name}"
                        desc = f"Monitored file '{path_str}' was removed."
                    else:
                        entry["status"] = "MODIFIED"
                        rule_id = "FIM-001"
                        title = f"Critical Host File Modified: {p.name}"
                        desc = f"SHA-256 fingerprint changed for protected file '{path_str}'."
                    entry["exists"] = cur_hash is not None
                    finding = DetectionFinding(
                        rule_id=rule_id,
                        layer="Host EDR: File Integrity Monitor",
                        category=AttackCategory.POLICY_VIOLATION,
                        severity=ThreatSeverity.CRITICAL,
                        score=0.95,
                        title=title,
                        description=desc,
                        evidence=f"prev={(prev_hash or 'NONE')[:16]} -> cur={(cur_hash or 'DELETED')[:16]}",
                        mitigation="Audit file diff immediately for unauthorized SSH keys, hooks, or policy tampering.",
                    )
                    evt = SecurityEventRecord(
                        event_id=new_id("fim"),
                        session_id="host:fim",
                        agent_id="host-fim",
                        event_type="host_edr",
                        verdict=Verdict.BLOCK,
                        risk_score=0.95,
                        primary_category=AttackCategory.POLICY_VIOLATION.value,
                        summary=finding.title,
                        payload={"path": path_str, "prev_hash": prev_hash, "current_hash": cur_hash},
                        findings=[finding],
                        latency_ms=0.0,
                        timestamp=now_iso,
                    )
                    self.engine._emit_event(evt)
                    fim_changes.append({"path": path_str, "status": entry["status"]})
                    new_alerts.append({"path": path_str, "top_title": finding.title, "detected_at": now_iso})

            self._scan_count += 1
            self._last_scan_at = now_iso
            self._last_process_count = len(procs)
            self._active_suspicious_procs = suspicious_procs
            self._active_open_tunnel_ports = open_ports
            self._active_tunnel_sockets = tunnel_sockets
            if new_alerts:
                self._recent_alerts = (new_alerts + self._recent_alerts)[:30]

        return self.get_status()

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "enabled": self._enabled,
                "running": bool(self._thread and self._thread.is_alive()),
                "mode": self.mode,
                "interval_seconds": self.interval_seconds,
                "scan_count": self._scan_count,
                "last_scan_at": self._last_scan_at,
                "scanned_processes": self._last_process_count,
                "suspicious_processes": list(self._active_suspicious_procs),
                "open_restricted_ports": list(self._active_open_tunnel_ports),
                "monitored_ports": list(self.engine.policy_manager.config.restricted_tunnel_ports),
                "tunnel_sockets": list(self._active_tunnel_sockets),
                "tunnel_detection": "port-agnostic (process + socket behaviour) + IOC watchlist",
                "fim_files": list(self._fim_baselines.values()),
                "recent_alerts": list(self._recent_alerts),
            }
