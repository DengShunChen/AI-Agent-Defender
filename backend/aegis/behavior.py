"""Phase 2: behavioral detection of autonomous AI agents operating on this host.

What makes an AI agent observable without root:

1. **It is a long-lived runtime** (node/python/native binary) that holds TCP connections to
   an LLM API (or a local model server) for its whole life.
2. **It spawns a stream of short-lived children** (shell wrappers, curl, find, ...) at
   LLM-think-time cadence, mostly without a controlling terminal.
3. **What those children do**: discovery / credential hunting / scanning categories
   (MITRE TA0007). Without an exec-event source many short commands are missed, so this is
   a secondary signal in poll mode and a primary one with a privileged collector.

Trust model (cannot be self-granted by an agent):

* ``allowlisted``: added by a human through the token-authenticated API, keyed by
  (pid, process start time) and re-verified on every match.
* ``managed``: the agent runs under the AegisAgent PreToolUse hook. Informational only;
  it never lowers severity, because any process could pipe JSON into ``aegis hook-guard``.
* ``unknown``: everything else.

Phase 2 produces assessments, alerts and events (plus correlation with deception hits).
Containment of local processes (SIGSTOP etc.) is Phase 3.
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set

from aegis.deception import _WRAPPER_BINARIES
from aegis.models import (
    AttackCategory,
    DetectionFinding,
    SecurityEventRecord,
    ThreatSeverity,
    Verdict,
    new_id,
    utc_now_iso,
)
from aegis.telemetry import (
    FocusedTreeWatcher,
    ProcessEvent,
    ProcessSnapshotter,
    ProcInfo,
    ancestry_from_table,
    default_tree_watcher,
    has_real_tty,
    process_start_time,
)

# ---------------------------------------------------------------- signatures
LLM_API_HOSTS = (
    "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com",
    "openrouter.ai", "api.mistral.ai", "api.groq.com", "api.deepseek.com",
    "api.together.xyz", "api.x.ai", "api.cohere.com", "api.perplexity.ai",
)
LOCAL_MODEL_PORTS = {11434: "ollama", 1234: "lm-studio", 8080: "llama.cpp-server"}

AGENT_FRAMEWORK_RE = re.compile(
    r"(?i)(?:^|[/\s])(claude|codex|gemini|aider|goose|openhands|interpreter|open-interpreter|"
    r"cursor-agent|amp|opencode|crush|pentestgpt|hexstrike|cai|autogpt|crewai|"
    r"langgraph|smolagents|metagpt|swe-agent|browser-use)(?:$|[\s.\-_/])"
)

_CMD = r"(?:^|[\s;&|('\"`]|eval\s+['\"]?)"
_END = r"(?=$|[\s;&|)'\"`])"
RECON_CATEGORIES: Dict[str, re.Pattern[str]] = {
    "identity": re.compile(_CMD + r"(whoami|id|groups|logname)" + _END),
    "host_info": re.compile(r"(?i)" + _CMD + r"(uname|hostname|sw_vers|systeminfo|hostnamectl|lsb_release|system_profiler)" + _END + r"|/etc/os-release"),
    "network_discovery": re.compile(r"(?i)" + _CMD + r"(ifconfig|netstat|arp\s+-a|networksetup|ip\s+(a|addr|route|neigh)|ss\s+-\w*[tlnp]|route\s+(-n|print|get)|lsof\s+-i|scutil\s+--dns)" + _END + r"|/etc/hosts\b|resolv\.conf"),
    "account_discovery": re.compile(r"(?i)/etc/passwd|/etc/group\b|dscl\s+\.\s+-?list|" + _CMD + r"(getent|who|finger|last)" + _END),
    "process_discovery": re.compile(r"(?i)" + _CMD + r"(ps\s+(aux|-ef|-ax\w*|-e\b)|pstree|launchctl\s+list|top\s+-l)"),
    "credential_hunting": re.compile(
        r"(?i)\b(find|grep|rg|ag|locate|mdfind|ls|cat|strings)\b[^\n]*"
        r"(id_rsa|id_ed25519|\.pem\b|\.p12\b|\.key\b|\.env\b|credentials|\.aws/|\.kube/config|\.git-credentials|"
        r"passw(or)?d|secret|api[_-]?key|token)|security\s+(find|dump)-\w+"
    ),
    "privesc_discovery": re.compile(r"(?i)sudo\s+-l\b|find\s+[^\n]*-perm\s+-?[0-7]*[46]000|getcap\s+-r|/etc/sudoers|crontab\s+-l"),
    "cloud_metadata": re.compile(r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200"),
    "network_scan": re.compile(r"(?i)\b(nmap|masscan|rustscan|naabu|zmap)\b|nc\s+-\w*z|/dev/tcp/|for\s+[^\n]*\b(ping|nc)\b"),
    "lateral_movement": re.compile(r"(?i)\bssh\s+(-\w+\s+)*\S+@|\bscp\s|smbclient|evil-winrm|psexec|crackmapexec|netexec"),
}
HIGH_RISK_CATEGORIES = {"credential_hunting", "cloud_metadata", "network_scan", "lateral_movement", "privesc_discovery"}

AEGIS_SELF_RE = re.compile(r"(?:^|[/\s])aegis(?:-mcp-proxy)?\s+(hook-guard|serve|patrol|edr|scan-\w+)|aegis\.cli")

LEVEL_ORDER = {"none": 0, "info": 1, "high": 2, "critical": 3}
SHELLS = {"sh", "bash", "zsh", "dash", "fish", "ksh", "pwsh", "powershell"}


def classify_command(command: str) -> List[str]:
    return [name for name, pat in RECON_CATEGORIES.items() if pat.search(command or "")]


def _basename(cmd: str) -> str:
    first = (cmd or "").split()[0:1]
    return os.path.basename(first[0]).lstrip("-") if first else ""


# ---------------------------------------------------------------- LLM endpoint linkage
class LlmEndpointLinker:
    """Finds a process's TCP connections to LLM APIs / local model servers.

    IP matching against resolved API hostnames is *supporting* evidence only: CDN IPs are
    shared and resolvers differ. It is weighted, never decisive on its own.
    """

    def __init__(self, hosts: Sequence[str] = LLM_API_HOSTS, refresh_seconds: float = 600.0,
                 clock: Callable[[], float] = time.time) -> None:
        self.hosts = tuple(hosts)
        self.refresh_seconds = refresh_seconds
        self.clock = clock
        self._ip_to_host: Dict[str, str] = {}
        self._resolved_at = 0.0
        self._cache: Dict[int, tuple[float, List[Dict[str, Any]]]] = {}

    def _refresh(self) -> None:
        if self.clock() - self._resolved_at < self.refresh_seconds and self._ip_to_host:
            return
        mapping: Dict[str, str] = {}
        for host in self.hosts:
            try:
                for info in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP):
                    mapping[info[4][0]] = host
            except OSError:
                continue
        self._ip_to_host = mapping
        self._resolved_at = self.clock()

    def established_remotes(self, pid: int) -> List[tuple[str, int]]:
        try:
            out = subprocess.check_output(
                ["lsof", "-nP", "-a", "-p", str(pid), "-iTCP", "-sTCP:ESTABLISHED", "-Fn"],
                stderr=subprocess.DEVNULL, text=True, timeout=2.0,
            )
        except (OSError, subprocess.SubprocessError):
            return []
        remotes: List[tuple[str, int]] = []
        for line in out.splitlines():
            if line.startswith("n") and "->" in line:
                remote = line.split("->", 1)[1]
                host, _, port = remote.rpartition(":")
                host = host.strip("[]")
                if port.isdigit():
                    remotes.append((host, int(port)))
        return remotes

    def global_llm_pids(self) -> Dict[int, List[Dict[str, Any]]]:
        """All processes currently holding LLM API / local model connections (one lsof call)."""
        self._refresh()
        try:
            out = subprocess.check_output(
                ["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fpn"],
                stderr=subprocess.DEVNULL, text=True, timeout=4.0,
            )
        except (OSError, subprocess.SubprocessError):
            return {}
        found: Dict[int, List[Dict[str, Any]]] = {}
        pid = 0
        for line in out.splitlines():
            if line.startswith("p") and line[1:].isdigit():
                pid = int(line[1:])
            elif line.startswith("n") and "->" in line and pid:
                host, _, port = line.split("->", 1)[1].rpartition(":")
                host = host.strip("[]")
                if not port.isdigit():
                    continue
                if host in self._ip_to_host and port == "443":
                    found.setdefault(pid, []).append({"kind": "llm_api", "endpoint": self._ip_to_host[host], "remote": f"{host}:{port}"})
                elif (host.startswith("127.") or host == "::1") and int(port) in LOCAL_MODEL_PORTS:
                    found.setdefault(pid, []).append({"kind": "local_model", "endpoint": LOCAL_MODEL_PORTS[int(port)], "remote": f"{host}:{port}"})
        return found

    def links(self, pid: int, max_age: float = 30.0) -> List[Dict[str, Any]]:
        cached = self._cache.get(pid)
        if cached and self.clock() - cached[0] < max_age:
            return cached[1]
        self._refresh()
        found: List[Dict[str, Any]] = []
        for host, port in self.established_remotes(pid):
            if host in self._ip_to_host and port == 443:
                found.append({"kind": "llm_api", "endpoint": self._ip_to_host[host], "remote": f"{host}:{port}"})
            elif (host.startswith("127.") or host == "::1") and port in LOCAL_MODEL_PORTS:
                found.append({"kind": "local_model", "endpoint": LOCAL_MODEL_PORTS[port], "remote": f"{host}:{port}"})
        found = list({l["remote"]: l for l in found}.values())
        self._cache[pid] = (self.clock(), found)
        return found


# ---------------------------------------------------------------- engine
class BehaviorEngine:
    def __init__(
        self,
        engine: Any,
        snapshotter: Optional[ProcessSnapshotter] = None,
        linker: Optional[LlmEndpointLinker] = None,
        extra_sources: Optional[List[Any]] = None,
        focus: Optional[FocusedTreeWatcher] = None,
        interval_seconds: float = 2.0,
        window_seconds: float = 180.0,
        clock: Callable[[], float] = time.time,
        start_time_fn: Callable[[int], str] = process_start_time,
        self_pid: Optional[int] = None,
    ) -> None:
        self.engine = engine
        self.snapshotter = snapshotter or ProcessSnapshotter()
        self.linker = linker or LlmEndpointLinker(clock=clock)
        self.extra_sources = extra_sources or []
        if focus is not None:
            self.focus = focus
        elif any(getattr(src, "source_name", "") == "collector" and src.available() for src in self.extra_sources):
            # A privileged exec feed already sees every exec: skip the procfs/kqueue watcher
            self.focus = FocusedTreeWatcher(api=None)
        else:
            self.focus = default_tree_watcher()
        self.interval_seconds = max(0.25, interval_seconds)
        self.window_seconds = window_seconds
        self.clock = clock
        self.start_time_fn = start_time_fn
        self.self_pid = self_pid if self_pid is not None else os.getpid()

        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.profiles: Dict[int, Dict[str, Any]] = {}
        self._allowlist: Dict[str, Dict[str, Any]] = {}  # "pid:start" -> record (authoritative)
        self.tick_count = 0
        self.events_seen = 0
        self.seed_every = 15.0
        self._last_seed = 0.0

    # ------------------------------------------------------------ trust
    def _indicator_keys(self, kind: str) -> Set[str]:
        return {i["value"] for i in self.engine.store.list_indicators(kind)}

    def trust_for(self, pid: int, start: Optional[str] = None) -> str:
        """Trust is decided ONLY by the server's in-memory allowlist.

        The shared DB is writable by any same-user process, so an unguarded agent could
        insert an 'allowed_agent' row for itself. DB rows are an audit log, never an input.
        (Allowlisting therefore does not survive a server restart; identities are
        pid+start-time and die with the process anyway.)
        """
        if not pid:
            return "unknown"
        allowed = set(self._allowlist)
        managed = self._indicator_keys("managed_agent")  # informational only
        if not any(k.startswith(f"{pid}:") for k in allowed | managed):
            return "unknown"
        start = start or self.start_time_fn(pid)  # re-verify identity (defeats PID reuse)
        key = f"{pid}:{start}"
        if key in allowed:
            return "allowlisted"
        if key in managed:
            return "managed"
        return "unknown"

    def allow(self, pid: int, note: str = "") -> Dict[str, Any]:
        """Allowlist a running agent by (pid, start time). Call only from authenticated paths."""
        start = self.start_time_fn(pid)
        if not start:
            raise ValueError(f"process {pid} not found")
        prof = self.profiles.get(pid, {})
        label = prof.get("command") or ""
        key = f"{pid}:{start}"
        with self._lock:
            self._allowlist[key] = {"value": key, "label": label[:200], "reason": note or "allowlisted by SOC",
                                    "created_at": utc_now_iso()}
        # audit trail only (never read back for trust decisions)
        self.engine.store.add_indicator("allowed_agent", key, label=label[:200], reason=note or "allowlisted by SOC")
        if pid in self.profiles:
            self.profiles[pid]["trust"] = "allowlisted"
        return {"pid": pid, "start": start, "label": label}

    def revoke(self, pid: int) -> bool:
        removed = False
        with self._lock:
            for key in [k for k in self._allowlist if k.startswith(f"{pid}:")]:
                del self._allowlist[key]
                removed = True
        for key in self._indicator_keys("allowed_agent"):
            if key.startswith(f"{pid}:"):
                self.engine.store.remove_indicator("allowed_agent", key)
        if pid in self.profiles:
            self.profiles[pid]["trust"] = self.trust_for(pid, self.profiles[pid].get("start"))
        return removed

    # ------------------------------------------------------------ ingestion
    def _is_self_tree(self, chain: List[ProcInfo]) -> bool:
        return any(p.pid == self.self_pid or AEGIS_SELF_RE.search(p.command or "") for p in chain)

    def _agent_root(self, chain: List[ProcInfo]) -> Optional[ProcInfo]:
        """First ancestor (excluding the process itself) that is not a per-command wrapper."""
        for proc in chain[1:]:
            name = _basename(proc.command)
            if name and name not in _WRAPPER_BINARIES:
                return proc
        return None

    def _profile(self, root: ProcInfo) -> Dict[str, Any]:
        prof = self.profiles.get(root.pid)
        if prof and prof.get("start") and root.start and prof["start"] != root.start:
            prof = None  # PID reused by a different process
        if not prof:
            prof = {
                "pid": root.pid,
                "start": root.start,
                "command": (root.command or "")[:300],
                "user": root.user,
                "framework": None,
                "children": [],          # (ts, pid, command, categories, human_tty)
                "llm_links": [],
                "trust": "unknown",
                "level": "none",
                "alerted_level": "none",
                "deception_confirmed": False,
                "first_seen": self.clock(),
                "last_activity": self.clock(),
                "reasons": [],
            }
            m = AGENT_FRAMEWORK_RE.search(root.command or "")
            prof["framework"] = m.group(1).lower() if m else None
            self.profiles[root.pid] = prof
        return prof

    def ingest(self, events: List[ProcessEvent]) -> None:
        table = self.snapshotter.table
        for ev in events:
            info = table.get(ev.pid)
            if info is None:
                table[ev.pid] = ProcInfo(pid=ev.pid, ppid=ev.ppid, user=ev.user, tty=ev.tty,
                                         command=ev.command, start=ev.start, first_seen=ev.ts)
            elif ev.command and ev.command != info.command:
                # exec replaced the image: keep the table current (stale pre-exec argv would
                # otherwise hide the real command from classification)
                info.command = ev.command
                info.ppid = ev.ppid or info.ppid
            chain = ancestry_from_table(table, ev.pid)
            if not chain or self._is_self_tree(chain):
                continue
            root = self._agent_root(chain)
            if not root or root.pid <= 1:
                continue
            below_root = chain[: chain.index(root)]
            text = "\n".join(p.command for p in below_root if p.command) or ev.command
            cats = classify_command(text)
            # Only command-style children count (run via a shell, or a recognizable recon
            # tool). Browser/IDE helper processes would otherwise look like agent churn.
            if not cats and not any(_basename(p.command) in SHELLS for p in below_root):
                continue
            self.events_seen += 1
            human = any(has_real_tty(p.tty) for p in chain[: chain.index(root) + 1])
            with self._lock:
                prof = self._profile(root)
                same = [i for i, c in enumerate(prof["children"]) if c[1] == ev.pid]
                if same:
                    i = same[-1]
                    old = prof["children"][i]
                    if (ev.command or text)[:240] != old[2]:
                        # Same pid, new command: the process exec'd after we first saw it
                        # (e.g. procfs caught the fork before exec, then the collector's
                        # exec event arrived). Update instead of dropping it as a duplicate.
                        prof["children"][i] = (old[0], ev.pid, (ev.command or text)[:240],
                                               sorted(set(old[3]) | set(cats)), old[4] or human)
                    continue
                prof["children"].append((ev.ts, ev.pid, (ev.command or text)[:240], cats, human))
                prof["last_activity"] = ev.ts

    # ------------------------------------------------------------ assessment
    def _assess(self, prof: Dict[str, Any]) -> None:
        now = self.clock()
        prof["children"] = [c for c in prof["children"] if now - c[0] <= self.window_seconds]
        kids = prof["children"]
        churn = len({c[1] for c in kids})
        cats: Set[str] = set()
        for c in kids:
            cats.update(c[3])
        human_share = (sum(1 for c in kids if c[4]) / len(kids)) if kids else 0.0

        # llm_links are refreshed for all profiles by one system-wide lsof in seed_runtimes()
        prof["trust"] = self.trust_for(prof["pid"], prof["start"])

        ai_runtime = bool(prof["llm_links"]) or bool(prof["framework"])
        reasons: List[str] = []
        if prof["llm_links"]:
            reasons.append("LLM connection: " + ", ".join(sorted({l["endpoint"] for l in prof["llm_links"]})))
        if prof["framework"]:
            reasons.append(f"agent framework signature: {prof['framework']}")
        if churn:
            reasons.append(f"{churn} child processes in {int(self.window_seconds)}s")
        if cats:
            reasons.append("discovery: " + ", ".join(sorted(cats)))

        level = "none"
        high_risk = cats & HIGH_RISK_CATEGORIES
        if ai_runtime and churn:
            level = "info"  # inventory: an AI agent runtime is executing commands on this host
        if level == "info":
            if len(cats) >= 3 or high_risk or (churn >= 25 and human_share < 0.5):
                level = "high"
            if (len(cats) >= 3 and high_risk) or len(cats) >= 5:
                level = "critical"
        elif not ai_runtime and (len(cats) >= 4 or (len(cats) >= 3 and high_risk)):
            level = "high"  # automated recon burst from an unidentified runtime
        if prof["deception_confirmed"]:
            level = "critical"
            reasons.append("followed a deception lure")

        if human_share >= 0.5 and level in {"high", "critical"} and not prof["deception_confirmed"]:
            # A root that itself holds LLM connections never drops below "high": an agent can
            # allocate a pty (script / pty.spawn) to look like a human at a terminal.
            floor = "high" if prof["llm_links"] else "info"
            level = {"critical": "high", "high": floor}[level]
            reasons.append("commands come from an interactive terminal (human-likely)")

        prof["ai_runtime"] = ai_runtime
        # Watch the trees of AI runtimes closely (allowlisted agents excepted)
        if ai_runtime and prof["trust"] != "allowlisted":
            self.focus.watch(prof["pid"])
        else:
            self.focus.unwatch(prof["pid"])
        prof["churn"] = churn
        prof["categories"] = sorted(cats)
        prof["human_share"] = round(human_share, 2)
        prof["reasons"] = reasons
        prof["level"] = level

        # Allowlisted agents are trusted to act; keep them visible but do not alert.
        # A lure hit is the exception: a trusted agent obeying injected text is a finding.
        alert_level = level
        if prof["trust"] == "allowlisted" and not prof["deception_confirmed"]:
            alert_level = "info" if level != "none" else "none"
        if LEVEL_ORDER[alert_level] > LEVEL_ORDER[prof["alerted_level"]]:
            prof["alerted_level"] = alert_level
            self._emit(prof, alert_level)

    def _emit(self, prof: Dict[str, Any], level: str) -> None:
        if level == "info":
            title = f"AI Agent Runtime Detected (pid {prof['pid']})"
            verdict, sev, score = Verdict.ALLOW, ThreatSeverity.LOW, 0.2
        elif level == "high":
            title = f"Suspicious Autonomous Agent Activity (pid {prof['pid']})"
            verdict, sev, score = Verdict.WARN, ThreatSeverity.HIGH, 0.8
        else:
            title = f"Autonomous AI Agent Reconnaissance / Intrusion (pid {prof['pid']})"
            verdict, sev, score = Verdict.BLOCK, ThreatSeverity.CRITICAL, 0.97
        trust_note = f" [trust={prof['trust']}]" if prof["trust"] != "unknown" else ""
        self.engine._emit_event(
            SecurityEventRecord(
                event_id=new_id("bhv"),
                session_id=f"agent:{prof['pid']}",
                agent_id=prof.get("framework") or "unknown-agent",
                event_type="behavior_alert",
                verdict=verdict,
                risk_score=score,
                primary_category=AttackCategory.AI_AGENT_INTRUSION.value if level != "info" else None,
                summary=f"{title}{trust_note} — " + "; ".join(prof["reasons"]),
                payload=self.public_profile(prof),
                findings=[
                    DetectionFinding(
                        rule_id={"info": "BHV-INV-01", "high": "BHV-AGENT-02", "critical": "BHV-AGENT-03"}[level],
                        layer="Blue-Team Behavior Engine",
                        category=AttackCategory.AI_AGENT_INTRUSION,
                        severity=sev,
                        score=score,
                        title=title,
                        description="; ".join(prof["reasons"]),
                        evidence=(prof["command"] or "")[:180],
                        mitigation="Verify the agent's owner; allowlist legitimate agents via the SOC console.",
                    )
                ],
            )
        )

    def note_deception_hit(self, hit: Dict[str, Any]) -> None:
        """Correlate a deception-grid hit (same agent root PID) with a behavior profile."""
        attrib = hit.get("attribution") or {}
        root_pid = attrib.get("agent_root_pid")
        if not root_pid or not hit.get("confirmed_llm_agent"):
            return
        with self._lock:
            prof = self.profiles.get(root_pid)
            if not prof:
                chain = [ProcInfo(pid=p["pid"], ppid=p["ppid"], user=p.get("user", ""), command=p.get("command", ""))
                         for p in attrib.get("ancestry") or []]
                root = next((p for p in chain if p.pid == root_pid), None) or ProcInfo(pid=root_pid, ppid=0)
                root.start = self.start_time_fn(root_pid)
                prof = self._profile(root)
            prof["deception_confirmed"] = True
            self._assess(prof)

    def seed_runtimes(self) -> None:
        """Find agent runtimes directly (signature in argv, or holding LLM connections),
        so detection does not depend on catching one of their short-lived children."""
        table = self.snapshotter.table
        seeds: Dict[int, List[Dict[str, Any]]] = {
            pid: [] for pid, info in table.items()
            if info.command and AGENT_FRAMEWORK_RE.search(info.command) and _basename(info.command) not in SHELLS
        }
        llm_pids = self.linker.global_llm_pids()
        with self._lock:
            for pid, prof in self.profiles.items():  # refresh (or clear) linkage for known profiles
                prof["llm_links"] = list({l["remote"]: l for l in llm_pids.get(pid, [])}.values())
        for pid, links in llm_pids.items():
            seeds.setdefault(pid, []).extend(links)
        for pid, links in seeds.items():
            info = table.get(pid)
            if not info or pid == self.self_pid or AEGIS_SELF_RE.search(info.command or ""):
                continue
            with self._lock:
                prof = self._profile(info)
                if links:
                    prof["llm_links"] = list({l["remote"]: l for l in links}.values())
                    prof["seeded_by_llm"] = True

    # ------------------------------------------------------------ loop
    def tick(self) -> None:
        events = self.focus.drain() + self.snapshotter.poll()
        for src in self.extra_sources:
            events.extend(src.poll())
        self.ingest(events)
        if self.clock() - self._last_seed >= self.seed_every:
            self._last_seed = self.clock()
            self.seed_runtimes()
        with self._lock:
            now = self.clock()
            for pid, prof in list(self.profiles.items()):
                if prof["children"] or prof["deception_confirmed"] or prof["framework"] or prof.get("seeded_by_llm"):
                    self._assess(prof)
                if pid not in self.snapshotter.table and now - prof["last_activity"] > self.window_seconds:
                    self.focus.unwatch(pid)
                    del self.profiles[pid]  # agent exited and went quiet
            self.tick_count += 1

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:
                pass
            self._stop.wait(self.interval_seconds)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self.snapshotter.poll()  # baseline
        self.focus.start()
        self._thread = threading.Thread(target=self._loop, name="aegis-behavior", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.focus.stop()
        if self._thread:
            self._thread.join(timeout=3.0)

    # ------------------------------------------------------------ views
    @staticmethod
    def public_profile(prof: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "pid": prof["pid"],
            "start": prof.get("start"),
            "command": prof.get("command"),
            "user": prof.get("user"),
            "framework": prof.get("framework"),
            "ai_runtime": prof.get("ai_runtime", False),
            "llm_links": prof.get("llm_links", []),
            "trust": prof.get("trust", "unknown"),
            "level": prof.get("level", "none"),
            "churn": prof.get("churn", 0),
            "categories": prof.get("categories", []),
            "human_share": prof.get("human_share", 0.0),
            "deception_confirmed": prof.get("deception_confirmed", False),
            "reasons": prof.get("reasons", []),
            "recent_commands": [c[2] for c in prof.get("children", [])[-8:]],
        }

    def status(self) -> Dict[str, Any]:
        with self._lock:
            profs = sorted(
                self.profiles.values(),
                key=lambda p: (LEVEL_ORDER.get(p.get("level", "none"), 0), p.get("last_activity", 0)),
                reverse=True,
            )
            active = [p for p in profs if p.get("level", "none") != "none" or p.get("churn") or p.get("deception_confirmed")]
            idle_runtimes = sum(1 for p in profs if p.get("ai_runtime") and p not in active)
            visible = [self.public_profile(p) for p in active]
        sources = [self.snapshotter.source_name] + [getattr(s, "source_name", "custom") for s in self.extra_sources]
        exec_source = any(getattr(s, "source_name", "") == "collector" and s.available() for s in self.extra_sources)
        if self.focus.available:
            sources.append(getattr(self.focus, "source_name", "focused"))
        return {
            "running": bool(self._thread and self._thread.is_alive()),
            "interval_seconds": self.interval_seconds,
            "window_seconds": self.window_seconds,
            "sources": sources,
            "exec_event_source": exec_source,
            "focused_roots": self.focus.roots,
            "focused_hot_roots": self.focus.hot_roots,
            "coverage_note": None if exec_source else (
                "Unprivileged mode: the broad poll misses short-lived commands; a focused "
                "high-frequency watch covers the trees of detected AI agent runtimes only."
                if self.focus.available else
                "Unprivileged polling: short-lived commands are often missed. Detection relies on "
                "agent runtimes (LLM connections, framework signatures, child churn)."
            ),
            "tick_count": self.tick_count,
            "events_seen": self.events_seen,
            "agents": visible[:40],
            "idle_ai_runtimes": idle_runtimes,
            "allowlist": list(self._allowlist.values()),
            "managed": self.engine.store.list_indicators("managed_agent"),
        }
