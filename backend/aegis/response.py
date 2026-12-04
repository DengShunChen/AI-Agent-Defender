"""Phase 3: graduated, reversible containment of AI agents on this host.

Actions (in escalating order):
    suspend  - SIGSTOP the agent's whole process tree. Reversible, keeps forensic state,
               and also stops its network traffic.
    resume   - SIGCONT the tree (undo).
    kill     - SIGTERM + SIGCONT (a pending TERM on a stopped process only lands after
               CONT), grace period, then SIGKILL survivors.
    block_ip - network block via the optional privileged netguard helper (aegis.netguard).

Process control goes through the host backend (:mod:`aegis.hostos`): POSIX signals on
macOS/Linux, NtSuspendProcess/TerminateProcess on Windows (experimental). On a platform
without a backend every action is refused.

Safety rails (all actions):
* Never this server, its ancestors or its subtree; never pid <= 1; never other users'
  processes; never system binaries (/System, /usr/libexec, /sbin, /usr/sbin); never
  AegisAgent processes.
* Identity re-verified as (pid, process start time) before every signal (PID reuse).
* ``auto`` mode is opt-in (default ``manual``) and held in memory only - like the agent
  allowlist, a same-user agent must not be able to flip it by editing a file or DB row.
  Auto only acts on deception-confirmed agents with *unknown* trust, never on GUI app
  bundles, and is rate-limited by a circuit breaker.
* A watchdog re-stops suspended trees that something SIGCONTs, and raises an alert.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set

from aegis.models import (
    AttackCategory,
    DetectionFinding,
    SecurityEventRecord,
    ThreatSeverity,
    Verdict,
    new_id,
    utc_now_iso,
)
from aegis.behavior import AEGIS_SELF_RE
from aegis.hostos import HostOS, current as current_host

MODES = ("off", "manual", "auto")


class _SignalControl:
    """Containment verbs on top of an injected ``send_signal(pid, signum)`` (POSIX; tests)."""

    def __init__(self, send_signal: Callable[[int, int], None]) -> None:
        self.send_signal = send_signal

    def _send(self, pid: int, name: str) -> None:
        import signal

        self.send_signal(pid, getattr(signal, name))

    def suspend(self, pid: int) -> None:
        self._send(pid, "SIGSTOP")

    def resume(self, pid: int) -> None:
        self._send(pid, "SIGCONT")

    def terminate(self, pid: int) -> None:
        self._send(pid, "SIGTERM")

    def kill(self, pid: int) -> None:
        self._send(pid, "SIGKILL")


class ContainmentRefused(Exception):
    pass


class ResponseEngine:
    def __init__(
        self,
        engine: Any,
        mode: Optional[str] = None,
        api: Optional[Any] = None,
        send_signal: Optional[Callable[[int, int], None]] = None,
        start_time_fn: Optional[Callable[[int], str]] = None,
        trust_fn: Optional[Callable[[int], str]] = None,
        extra_tree_fn: Optional[Callable[[int], List[int]]] = None,
        netguard: Optional[Any] = None,
        self_pid: Optional[int] = None,
        clock: Callable[[], float] = time.time,
        kill_grace_seconds: float = 2.0,
        auto_limit_per_hour: int = 5,
        host: Optional[HostOS] = None,
    ) -> None:
        self.engine = engine
        self.host = host if host is not None else current_host()
        # The environment may only choose off/manual: the agent allowlist is in-memory and
        # empty after every restart, so starting in "auto" would contain the operator's own
        # agents on their first lure touch. "auto" is enabled via the token API only.
        raw_mode = (mode or os.environ.get("AEGIS_RESPONSE_MODE", "manual")).lower()
        if mode is None and raw_mode == "auto":
            raw_mode = "manual"
        self.mode = raw_mode if raw_mode in MODES else "manual"
        self.api = api if api is not None else self.host.proc_api
        # Containment verbs: the host backend (signals / NtSuspendProcess ...), or an
        # injected POSIX send_signal (tests, and callers that want to observe signals).
        self.control: Any = _SignalControl(send_signal) if send_signal is not None else self.host
        self.supports_containment = send_signal is not None or self.host.supports_containment
        self.start_time_fn = start_time_fn or self.host.start_time
        self.trust_fn = trust_fn
        self.extra_tree_fn = extra_tree_fn
        self.netguard = netguard
        self.self_pid = self_pid if self_pid is not None else os.getpid()
        self.clock = clock
        self.kill_grace_seconds = kill_grace_seconds
        self.auto_limit_per_hour = auto_limit_per_hour
        self._auto_times: List[float] = []
        self._lock = threading.RLock()
        self.actions: Dict[str, Dict[str, Any]] = {}
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        # Actions left active by a previous server run: never auto-resumed, admin decides.
        self.recovered: List[Dict[str, Any]] = [
            a for a in engine.store.list_response_actions(status="active")
        ]

    # ------------------------------------------------------------ mode
    def set_mode(self, mode: str) -> str:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self.mode = mode
        self._event("response_mode", Verdict.ALLOW, 0.0, f"Response mode set to '{mode}'", {"mode": mode})
        return mode

    # ------------------------------------------------------------ guards
    def _self_lineage(self) -> Set[int]:
        """This server's ancestors (signalling them could stop the server's parent chain)."""
        lineage: Set[int] = set()
        pid = self.self_pid
        for _ in range(32):
            if pid <= 1 or pid in lineage:
                break
            lineage.add(pid)
            info = self.api.info(pid) if self.api else None
            if not info:
                break
            pid = info["ppid"]
        return lineage

    def _self_subtree(self) -> Set[int]:
        out: Set[int] = set()
        frontier = [self.self_pid]
        while frontier and self.api:
            for kid in self.api.children(frontier.pop()):
                if kid not in out:
                    out.add(kid)
                    frontier.append(kid)
        return out

    def check_target(self, pid: int, expected_start: Optional[str] = None, auto: bool = False,
                     force: bool = False, requester_lineage: Optional[Set[int]] = None) -> Dict[str, Any]:
        """Validate a containment target; raises ContainmentRefused with the reason.

        ``requester_lineage``: pids of the process that sent the request and its ancestors.
        Containing one of them would freeze the caller itself (e.g. an operator's own agent
        session calling the API) - refused unless ``force``.
        """
        if self.mode == "off":
            raise ContainmentRefused("response mode is 'off'")
        if not self.supports_containment:
            raise ContainmentRefused(f"process containment is not supported on this platform ({self.host.name})")
        if pid <= 1:
            raise ContainmentRefused("refusing to signal pid <= 1")
        if pid in self._self_lineage() or pid in self._self_subtree():
            raise ContainmentRefused("target is this AegisAgent server, its ancestor, or its child")
        if not self.api:
            raise ContainmentRefused("process API unavailable on this platform")
        info = self.api.info(pid)
        if not info:
            raise ContainmentRefused(f"process {pid} not found (or not inspectable)")
        if not self.host.same_user(info):
            raise ContainmentRefused("process belongs to another user (would need root)")
        command = self.api.command(pid)
        if not command:
            raise ContainmentRefused("cannot read process command (privileged process)")
        if self.host.is_protected_binary(command):
            raise ContainmentRefused("system process")
        if AEGIS_SELF_RE.search(command):
            raise ContainmentRefused("AegisAgent process")
        start = self.start_time_fn(pid)
        if not start:
            raise ContainmentRefused(f"process {pid} vanished")
        if expected_start and start != expected_start:
            raise ContainmentRefused("pid was reused by a different process")
        trust = self.trust_fn(pid) if self.trust_fn else "unknown"
        if not auto and not force:
            if requester_lineage and pid in requester_lineage:
                raise ContainmentRefused(
                    "target is the process sending this request (or its ancestor); "
                    "containing it would freeze the caller - pass force to override"
                )
            if trust == "allowlisted":
                raise ContainmentRefused("target is an allowlisted (trusted) agent - pass force to override")
        if auto:
            if self.mode != "auto":
                raise ContainmentRefused("auto response disabled (mode is not 'auto')")
            if trust != "unknown":
                raise ContainmentRefused(f"auto response never targets {trust} agents")
            if self.host.is_gui_app(command):
                raise ContainmentRefused("auto response never targets GUI app bundles (manual only)")
            now = self.clock()
            self._auto_times = [t for t in self._auto_times if now - t < 3600]
            if len(self._auto_times) >= self.auto_limit_per_hour:
                raise ContainmentRefused("auto-response circuit breaker open (hourly limit reached)")
        return {"pid": pid, "start": start, "command": command[:300], "trust": trust}

    # ------------------------------------------------------------ tree
    def collect_tree(self, root: int) -> List[int]:
        """Descendants of root (BFS), minus this server's own lineage/subtree, plus pids the
        kqueue watcher attributed to root (catches double-forked / reparented orphans)."""
        excluded = self._self_lineage() | self._self_subtree()
        seen: List[int] = []
        frontier = [root]
        while frontier and self.api:
            for kid in self.api.children(frontier.pop()):
                if kid not in seen and kid not in excluded and kid != root:
                    seen.append(kid)
                    frontier.append(kid)
        if self.extra_tree_fn:
            for pid in self.extra_tree_fn(root):
                if pid not in seen and pid not in excluded and pid != root and pid > 1:
                    info = self.api.info(pid) if self.api else None
                    # only genuine reparented orphans (double-fork / setsid escapes)
                    if info and self.host.same_user(info) and info["ppid"] == 1 and not info.get("zombie"):
                        seen.append(pid)
        return seen

    def _member_start(self, pid: int) -> Optional[str]:
        info = self.api.info(pid) if self.api else None
        return info.get("start") if info and not info.get("zombie") else None

    def _verified_members(self, action: Dict[str, Any]) -> List[int]:
        """Tree members whose identity (pid + start) still matches what was suspended.
        A child that died and whose pid got reused must never be signalled."""
        starts = action.get("member_starts") or {}
        return [p for p in action.get("tree", []) if starts.get(str(p)) and self._member_start(p) == starts[str(p)]]

    def _signal(self, pid: int, verb: str) -> bool:
        """verb: suspend | resume | terminate | kill. False if the process is gone/denied."""
        try:
            getattr(self.control, verb)(pid)
            return True
        except (ProcessLookupError, PermissionError, OSError):
            return False

    # ------------------------------------------------------------ actions
    def suspend(self, pid: int, reason: str = "manual containment", auto: bool = False,
                expected_start: Optional[str] = None, force: bool = False,
                requester_lineage: Optional[Set[int]] = None) -> Dict[str, Any]:
        target = self.check_target(pid, expected_start=expected_start, auto=auto, force=force,
                                   requester_lineage=requester_lineage)
        # Do not touch descendants or advertise containment if the root request failed.
        if not self._signal(pid, "suspend"):
            self._event("response_action", Verdict.WARN, 0.0,
                        f"Could not suspend the target process (pid {pid})",
                        {"kind": "suspend", "pid": pid, "status": "failed", "auto": auto},
                        rule="RESP-SUSPEND")
            raise ContainmentRefused("target process could not be suspended")
        stopped: List[int] = []
        for _ in range(5):  # repeat until the tree stops growing
            new = [p for p in self.collect_tree(pid) if p not in stopped]
            if not new:
                break
            for p in new:
                if self._signal(p, "suspend"):
                    stopped.append(p)
        action = {
            "action_id": new_id("resp"),
            "kind": "suspend",
            "pid": pid,
            "start": target["start"],
            "command": target["command"],
            "trust": target["trust"],
            "tree": stopped,
            "member_starts": {str(p): st for p in stopped if (st := self._member_start(p))},
            "reason": reason,
            "auto": auto,
            "status": "active",
            "evasions": 0,
            "created_at": utc_now_iso(),
        }
        if auto:
            self._auto_times.append(self.clock())
        self._record(action)
        self._event("response_action", Verdict.BLOCK, 0.95,
                    f"[{'AUTO' if auto else 'MANUAL'}] Agent process tree suspended (pid {pid}, {len(stopped)} children) — {reason}",
                    action, rule="RESP-SUSPEND")
        return action

    def resume(self, action_id: str) -> Dict[str, Any]:
        action = self._get_action(action_id)
        if action["kind"] != "suspend" or action["status"] not in {"active", "recovered"}:
            raise ContainmentRefused(f"action is {action['status']}, nothing to resume")
        pid = action["pid"]
        if self.start_time_fn(pid) != action["start"]:
            action["status"] = "exited"
            self._record(action)
            raise ContainmentRefused("process exited or pid was reused; nothing resumed")
        if action["status"] == "recovered":
            # Recovered entries come from the DB (writable by any same-user process):
            # ignore the stored tree, rebuild it from the verified root, and only continue
            # processes that are actually stopped.
            members = [p for p in self.collect_tree(pid)
                       if (info := self.api.info(p) if self.api else None) and info.get("stopped")]
        else:
            members = self._verified_members(action)
        failed_members = [p for p in reversed(members) if not self._signal(p, "resume")]
        # Keep the root paused if any known child could not be resumed.
        if failed_members or not self._signal(pid, "resume"):
            self._event("response_action", Verdict.WARN, 0.0,
                        f"Could not complete process tree resume (pid {pid})",
                        {"kind": "resume", "pid": pid, "action_id": action_id,
                         "status": "failed", "failed_members": failed_members},
                        rule="RESP-RESUME")
            raise ContainmentRefused("process tree could not be fully resumed")
        action["status"] = "released"
        action["released_at"] = utc_now_iso()
        self._record(action)
        self._event("response_action", Verdict.ALLOW, 0.1, f"Agent process tree resumed (pid {pid})", action,
                    rule="RESP-RESUME")
        return action

    def kill(self, pid: int, reason: str = "manual termination", expected_start: Optional[str] = None,
             force: bool = False, requester_lineage: Optional[Set[int]] = None) -> Dict[str, Any]:
        target = self.check_target(pid, expected_start=expected_start, force=force,
                                   requester_lineage=requester_lineage)
        tree = self.collect_tree(pid)
        members = [pid] + tree
        starts = {p: self._member_start(p) for p in tree}
        root_start = self._member_start(pid)
        starts[pid] = root_start if self.start_time_fn(pid) == target["start"] else None

        def same_live_process(p: int) -> bool:
            return bool(starts[p] and self._member_start(p) == starts[p])

        requested = [p for p in members if same_live_process(p) and self._signal(p, "terminate")]
        for p in requested:  # deliver the pending TERM to stopped processes
            if same_live_process(p):
                self._signal(p, "resume")
        deadline = self.clock() + self.kill_grace_seconds
        while self.clock() < deadline and any(same_live_process(p) for p in members):
            time.sleep(0.1)
        forced = [p for p in members if same_live_process(p) and self._signal(p, "kill")]
        deadline = time.monotonic() + 0.5
        while forced and time.monotonic() < deadline and any(same_live_process(p) for p in forced):
            time.sleep(0.05)

        remaining, unverified = [], []
        for p in members:
            info = self.api.info(p) if self.api else None
            if info is None:
                # Detail lookup may fail because the process is inaccessible rather than gone.
                if self.host.pid_exists(p) is not False:
                    unverified.append(p)
            elif not info.get("zombie"):
                start = info.get("start")
                if not start or not starts[p]:
                    unverified.append(p)
                elif start == starts[p]:
                    remaining.append(p)
        done = not (remaining or unverified)
        with self._lock:
            for a in self.actions.values():
                if (done and a["kind"] == "suspend" and a["pid"] == pid
                        and a["start"] == target["start"] and a["status"] == "active"):
                    a["status"] = "superseded"
                    self.engine.store.save_response_action(a)
        action = {
            "action_id": new_id("resp"),
            "kind": "kill",
            "pid": pid,
            "start": target["start"],
            "command": target["command"],
            "trust": target["trust"],
            "tree": tree,
            "forced_kill": forced,
            "remaining_pids": remaining,
            "unverified_pids": unverified,
            "reason": reason,
            "auto": False,
            "status": "done" if done else "failed",
            "created_at": utc_now_iso(),
        }
        self._record(action)
        summary = (f"Agent process tree terminated (pid {pid})" if done
                   else f"Could not confirm process tree termination (pid {pid})")
        self._event("response_action", Verdict.BLOCK if done else Verdict.WARN, 0.98 if done else 0.0,
                    f"{summary} — {reason}",
                    action, rule="RESP-KILL")
        return action

    def block_ip(self, ip: str, ttl_seconds: int = 3600, reason: str = "SOAR containment") -> Dict[str, Any]:
        """Network-level block through the privileged netguard helper, if installed."""
        if self.mode == "off":
            raise ContainmentRefused("response mode is 'off'")
        if not self.netguard or not self.netguard.available():
            return {"enforced": False, "reason": "netguard helper not installed/running"}
        res = self.netguard.block(ip, ttl_seconds)
        action = {
            "action_id": new_id("resp"), "kind": "block_ip", "ip": ip, "ttl_seconds": ttl_seconds,
            "reason": reason, "auto": False, "status": "active" if res.get("ok") else "failed",
            "helper": res, "created_at": utc_now_iso(),
        }
        self._record(action)
        return {"enforced": bool(res.get("ok")), "helper": res, "action_id": action["action_id"]}

    # ------------------------------------------------------------ auto hooks
    def on_deception_hit(self, hit: Dict[str, Any]) -> None:
        """Auto mode: suspend a local agent that followed a lure (unknown trust only)."""
        if self.mode != "auto" or not hit.get("confirmed_llm_agent") or not hit.get("local_peer"):
            return
        root = (hit.get("attribution") or {}).get("agent_root_pid")
        if not root:
            return
        try:
            self.suspend(int(root), reason=f"followed deception lure ({hit.get('lure_label')})", auto=True)
        except ContainmentRefused as exc:
            self._event("response_action", Verdict.WARN, 0.5,
                        f"Auto-containment skipped for pid {root}: {exc}", {"pid": root, "reason": str(exc)},
                        rule="RESP-SKIP")

    # ------------------------------------------------------------ watchdog
    def _watchdog_member(self, action: Dict[str, Any], pid: int) -> Optional[Dict[str, Any]]:
        info = self.api.info(pid) if self.api else None
        if not info or info.get("zombie"):
            return None
        if pid == action["pid"]:
            matches = self.start_time_fn(pid) == action["start"]
        else:
            expected = (action.get("member_starts") or {}).get(str(pid))
            matches = bool(expected and info.get("start") == expected)
        return info if matches else None

    def watchdog_tick(self) -> None:
        with self._lock:
            active = [a for a in self.actions.values() if a["kind"] == "suspend" and a["status"] == "active"]
        for a in active:
            current_start = self.start_time_fn(a["pid"])
            if not current_start and self.host.pid_exists(a["pid"]) is not False:
                continue  # a permission/telemetry failure does not prove the root exited
            if current_start != a["start"]:
                a["status"] = "exited"
                self._record(a)
                continue
            members = [a["pid"], *a.get("tree", [])]
            resumed = [p for p in members
                       if (info := self._watchdog_member(a, p)) and info.get("stopped") is False]
            if resumed:
                accepted, confirmed, uncertain = [], [], []
                for p in resumed:
                    if a["status"] != "active":
                        break
                    info = self._watchdog_member(a, p)
                    if info and info.get("stopped") is False and self._signal(p, "suspend"):
                        accepted.append(p)
                    if (info := self._watchdog_member(a, p)) and info.get("stopped") is True:
                        confirmed.append(p)
                    else:
                        uncertain.append(p)
                if a["status"] != "active":
                    continue
                a["evasions"] = a.get("evasions", 0) + 1
                self._record(a)
                outcome = "suspension verified" if not uncertain else "suspension not fully verified"
                self._event("response_action", Verdict.WARN if uncertain else Verdict.BLOCK, 0.99,
                            f"Containment watchdog detected running members (pid {a['pid']}); {outcome}",
                            {"action_id": a["action_id"], "pid": a["pid"], "resumed_pids": resumed,
                             "suspend_requests_accepted": accepted, "confirmed_stopped": confirmed,
                             "unverified_pids": uncertain}, rule="RESP-EVASION")

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.watchdog_tick()
            except Exception:
                pass
            self._stop.wait(2.0)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="aegis-response-watchdog", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3.0)

    # ------------------------------------------------------------ ledger / events
    def _get_action(self, action_id: str) -> Dict[str, Any]:
        with self._lock:
            if action_id in self.actions:
                return self.actions[action_id]
        for a in self.recovered:
            if a["action_id"] == action_id:
                a["status"] = "recovered" if a["status"] == "active" else a["status"]
                with self._lock:
                    self.actions[action_id] = a
                return a
        raise ContainmentRefused("unknown action id")

    def _record(self, action: Dict[str, Any]) -> None:
        with self._lock:
            self.actions[action["action_id"]] = action
        self.engine.store.save_response_action(action)

    def _event(self, event_type: str, verdict: Verdict, score: float, summary: str,
               payload: Dict[str, Any], rule: str = "RESP-MODE") -> None:
        self.engine._emit_event(
            SecurityEventRecord(
                event_id=new_id("resp"),
                session_id=f"agent:{payload.get('pid', '-')}",
                agent_id="blueteam-response",
                event_type=event_type,
                verdict=verdict,
                risk_score=score,
                primary_category=AttackCategory.AI_AGENT_INTRUSION.value if verdict == Verdict.BLOCK else None,
                summary=summary,
                payload=payload,
                findings=[
                    DetectionFinding(
                        rule_id=rule,
                        layer="Blue-Team Response Engine",
                        category=AttackCategory.AI_AGENT_INTRUSION,
                        severity=ThreatSeverity.CRITICAL if verdict == Verdict.BLOCK else ThreatSeverity.LOW,
                        score=score,
                        title=summary[:120],
                        description=payload.get("reason", "") if isinstance(payload.get("reason"), str) else "",
                        evidence=str(payload.get("command", ""))[:180],
                        mitigation="Review in the SOC console; resume or terminate.",
                    )
                ] if verdict != Verdict.ALLOW else [],
            )
        )

    def status(self) -> Dict[str, Any]:
        with self._lock:
            acts = sorted(self.actions.values(), key=lambda a: a.get("created_at", ""), reverse=True)
        return {
            "mode": self.mode,
            "watchdog_running": bool(self._thread and self._thread.is_alive()),
            "netguard": self.netguard.status() if self.netguard else {"available": False, "reason": "not configured"},
            "auto_actions_last_hour": len([t for t in self._auto_times if self.clock() - t < 3600]),
            "auto_limit_per_hour": self.auto_limit_per_hour,
            "platform": {**self.host.capabilities(), "containment": self.supports_containment},
            "actions": acts[:50],
            "recovered": [a for a in self.recovered if a.get("status") in {"active", "recovered"}],
        }
