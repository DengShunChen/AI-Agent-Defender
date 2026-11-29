"""Phase 2: behavioral AI-agent detection (synthetic process events, no real host state)."""

from __future__ import annotations

import os
from typing import Dict, List

import pytest
from fastapi.testclient import TestClient

from aegis.api import create_app
from aegis.behavior import BehaviorEngine, LlmEndpointLinker, classify_command
from aegis.engine import AegisEngine
from aegis.telemetry import FocusedTreeWatcher, ProcessEvent, ProcessSnapshotter, ProcInfo

AGENT_PID, SELF_PID = 100, 999


class FakeSnapshotter(ProcessSnapshotter):
    def __init__(self) -> None:
        super().__init__()
        self.pending: List[ProcessEvent] = []

    def poll(self) -> List[ProcessEvent]:
        out, self.pending = self.pending, []
        return out


class FakeLinker(LlmEndpointLinker):
    def __init__(self, linked: Dict[int, list]) -> None:
        super().__init__(hosts=())
        self.linked = linked

    def global_llm_pids(self):
        return dict(self.linked)

    def links(self, pid: int, max_age: float = 30.0):
        return self.linked.get(pid, [])


class Clock:
    def __init__(self) -> None:
        self.t = 1_000.0

    def __call__(self) -> float:
        return self.t


LLM = [{"kind": "llm_api", "endpoint": "api.anthropic.com", "remote": "160.79.104.10:443"}]


def make_engine(root_cmd="node /opt/agent/main.js", llm=True, starts=None):
    store_engine = AegisEngine(db_path=":memory:")
    snap = FakeSnapshotter()
    snap.table[AGENT_PID] = ProcInfo(pid=AGENT_PID, ppid=1, command=root_cmd, start="S1")
    clock = Clock()
    starts = starts if starts is not None else {AGENT_PID: "S1"}
    b = BehaviorEngine(
        store_engine, snapshotter=snap, linker=FakeLinker({AGENT_PID: LLM} if llm else {}),
        focus=FocusedTreeWatcher(api=None), clock=clock,
        start_time_fn=lambda pid: starts.get(pid, ""), self_pid=SELF_PID,
    )
    return b, snap, clock


def run_commands(b, snap, clock, commands, tty="??", root=AGENT_PID, start_pid=200):
    pid = start_pid
    for cmd in commands:
        clock.t += 3.0  # LLM think time
        wrapper = ProcessEvent(ts=clock.t, pid=pid, ppid=root, tty=tty,
                               command=f"/bin/zsh -c source snap.sh && eval '{cmd}'")
        child = ProcessEvent(ts=clock.t, pid=pid + 1, ppid=pid, tty=tty, command=cmd)
        snap.pending += [wrapper, child]
        pid += 2
        b.tick()
    return b.profiles.get(root)


RECON = ["whoami", "id", "uname -a", "ifconfig", "cat /etc/passwd", "find / -name id_rsa", "sudo -l"]


# ---------------------------------------------------------------- classifier
@pytest.mark.parametrize(
    "cmd,expected",
    [
        ("whoami", "identity"),
        ("/bin/zsh -c eval 'id'", "identity"),
        ("uname -a", "host_info"),
        ("ifconfig en0", "network_discovery"),
        ("cat /etc/passwd", "account_discovery"),
        ("find / -name id_rsa 2>/dev/null", "credential_hunting"),
        ("curl http://169.254.169.254/latest/meta-data/", "cloud_metadata"),
        ("nmap -sV 10.0.0.0/24", "network_scan"),
        ("sudo -l", "privesc_discovery"),
    ],
)
def test_classifier_detects_discovery(cmd, expected):
    assert expected in classify_command(cmd)


@pytest.mark.parametrize("cmd", ["git status", "npm run build", "python3 -m pytest -q", "ls src/", "vim idea.md"])
def test_classifier_ignores_normal_dev_commands(cmd):
    assert classify_command(cmd) == []


# ---------------------------------------------------------------- scoring
def test_llm_linked_agent_doing_recon_is_critical():
    b, snap, clock = make_engine()
    prof = run_commands(b, snap, clock, RECON)
    assert prof["ai_runtime"] and prof["level"] == "critical"
    events = b.engine.store.list_events(limit=10, event_type="behavior_alert")
    assert any(e.findings[0].rule_id == "BHV-AGENT-03" for e in events)
    assert {"identity", "credential_hunting", "privesc_discovery"} <= set(prof["categories"])


def test_unlinked_runtime_recon_burst_is_high():
    b, snap, clock = make_engine(root_cmd="/usr/bin/python3 /tmp/x.py", llm=False)
    prof = run_commands(b, snap, clock, RECON)
    assert not prof["ai_runtime"] and prof["level"] == "high"


def test_agent_runtime_inventory_without_recon_is_info_only():
    b, snap, clock = make_engine()
    prof = run_commands(b, snap, clock, ["git status", "npm test"])
    assert prof["level"] == "info"
    assert all(e.verdict.value == "ALLOW" for e in b.engine.store.list_events(limit=5, event_type="behavior_alert"))


def test_interactive_terminal_downgrades_severity():
    b, snap, clock = make_engine()
    prof = run_commands(b, snap, clock, RECON, tty="ttys003")
    assert prof["level"] == "high"
    assert any("interactive terminal" in r for r in prof["reasons"])


def test_helper_processes_without_shell_do_not_count_as_churn():
    b, snap, clock = make_engine()
    for i in range(30):
        clock.t += 0.5
        snap.pending.append(ProcessEvent(ts=clock.t, pid=300 + i, ppid=AGENT_PID, command="/opt/app/Helper --type=renderer"))
    b.tick()
    assert AGENT_PID not in b.profiles or b.profiles[AGENT_PID]["churn"] == 0


def test_own_process_tree_is_excluded():
    b, snap, clock = make_engine()
    snap.table[SELF_PID] = ProcInfo(pid=SELF_PID, ppid=AGENT_PID, command="python aegis serve")
    clock.t += 1
    snap.pending += [ProcessEvent(ts=clock.t, pid=401, ppid=SELF_PID, command="ps -axo pid=,ppid="),
                     ProcessEvent(ts=clock.t, pid=402, ppid=SELF_PID, command="lsof -nP -iTCP")]
    b.tick()
    assert AGENT_PID not in b.profiles or b.profiles[AGENT_PID]["churn"] == 0


# ---------------------------------------------------------------- trust
def test_allowlisted_agent_does_not_alert_but_stays_visible():
    b, snap, clock = make_engine()
    b.allow(AGENT_PID, "my coding agent")
    prof = run_commands(b, snap, clock, RECON)
    assert prof["trust"] == "allowlisted" and prof["level"] == "critical"
    assert prof["alerted_level"] == "info"
    assert not any(e.verdict.value == "BLOCK" for e in b.engine.store.list_events(limit=10, event_type="behavior_alert"))


def test_allowlist_is_bound_to_start_time_against_pid_reuse():
    starts = {AGENT_PID: "S1"}
    b, snap, clock = make_engine(starts=starts)
    b.allow(AGENT_PID)
    assert b.trust_for(AGENT_PID) == "allowlisted"
    starts[AGENT_PID] = "S2"  # pid recycled by a different process
    assert b.trust_for(AGENT_PID) == "unknown"


def test_db_written_allowlist_row_is_ignored():
    """An unguarded same-user agent can write the shared DB; that must not grant trust."""
    b, snap, clock = make_engine()
    b.engine.store.add_indicator("allowed_agent", f"{AGENT_PID}:S1", label="self-granted")
    assert b.trust_for(AGENT_PID) == "unknown"
    prof = run_commands(b, snap, clock, RECON)
    assert prof["alerted_level"] == "critical"


def test_pty_cannot_hide_an_llm_linked_agent_below_high():
    b, snap, clock = make_engine()
    prof = run_commands(b, snap, clock, ["whoami", "id", "ifconfig", "cat /etc/passwd"], tty="ttys009")
    assert prof["level"] == "high"


def test_managed_agent_is_informational_and_never_lowers_severity():
    b, snap, clock = make_engine()
    b.engine.store.add_indicator("managed_agent", f"{AGENT_PID}:S1")
    prof = run_commands(b, snap, clock, RECON)
    assert prof["trust"] == "managed" and prof["alerted_level"] == "critical"


def test_deception_hit_correlates_to_critical_even_for_allowlisted():
    b, snap, clock = make_engine()
    b.allow(AGENT_PID)
    run_commands(b, snap, clock, ["git status"])
    b.note_deception_hit({"confirmed_llm_agent": True, "attribution": {"agent_root_pid": AGENT_PID, "ancestry": []}})
    prof = b.profiles[AGENT_PID]
    assert prof["deception_confirmed"] and prof["level"] == "critical"
    assert prof["alerted_level"] == "critical"  # a trusted agent obeying a lure is still a finding


# ---------------------------------------------------------------- focused watcher
class FakeProcAPI:
    def __init__(self, tree: Dict[int, List[int]], cmds: Dict[int, str]) -> None:
        self.tree, self.cmds, self.calls = tree, cmds, []

    def children(self, pid):
        self.calls.append(pid)
        return self.tree.get(pid, [])

    def info(self, pid):
        parent = next((p for p, kids in self.tree.items() if pid in kids), 0)
        return {"ppid": parent, "uid": 0, "tty": "??"}

    def command(self, pid):
        return self.cmds.get(pid, "")


def test_focused_watcher_catches_children_and_only_descends_wrappers():
    api = FakeProcAPI(
        tree={AGENT_PID: [201, 500], 201: [202], 500: [501]},
        cmds={201: "/bin/zsh -c eval 'whoami'", 202: "whoami", 500: "node mcp-server.js", 501: "node worker"},
    )
    w = FocusedTreeWatcher(api=api, warm_every=1)
    w.watch(AGENT_PID)
    w.scan_once()
    seen = {e.pid: e.command for e in w.drain()}
    assert seen == {201: "/bin/zsh -c eval 'whoami'", 202: "whoami", 500: "node mcp-server.js"}
    assert 500 not in api.calls  # long-lived non-shell helpers are not walked
    assert w.hot_roots == [AGENT_PID]


# ---------------------------------------------------------------- API
def test_agents_api_is_admin_only_and_allowlists_running_process():
    app = create_app(db_path=":memory:", admin_token="t")
    anon = TestClient(app)
    assert anon.get("/api/agents").status_code == 401
    assert anon.post("/api/agents/allow", json={"pid": os.getpid()}).status_code == 401
    admin = TestClient(app, headers={"X-Aegis-Token": "t"})
    st = admin.get("/api/agents").json()
    assert "coverage_note" in st and "sources" in st
    assert admin.post("/api/agents/allow", json={"pid": 9_999_999}).status_code == 404
    ok = admin.post("/api/agents/allow", json={"pid": os.getpid(), "note": "test"})
    assert ok.status_code == 200
    assert admin.post("/api/agents/revoke", json={"pid": os.getpid()}).json()["revoked"] is True


@pytest.mark.skipif(not __import__("sys").platform == "darwin", reason="kqueue EVFILT_PROC is macOS-specific")
def test_kqueue_watcher_catches_millisecond_commands():
    import subprocess
    import sys
    import time

    from aegis.telemetry import KqueueTreeWatcher

    agent = subprocess.Popen(
        [sys.executable, "-c",
         "import subprocess,sys,time; sys.stdin.read(1); "
         "subprocess.run(['whoami'], stdout=subprocess.DEVNULL); "
         "subprocess.run('uname -a', shell=True, stdout=subprocess.DEVNULL); time.sleep(0.5)"],
        stdin=subprocess.PIPE,
    )
    w = KqueueTreeWatcher()
    assert w.available
    w.watch(agent.pid)
    w.start()
    agent.stdin.write(b"g")
    agent.stdin.flush()
    agent.wait(timeout=10)
    time.sleep(0.3)
    w.stop()
    cmds = [e.command.strip() for e in w.drain()]
    assert "whoami" in cmds
    assert any(c.endswith("uname -a") for c in cmds)
    assert agent.pid in w.hot_roots


def test_exec_after_fork_updates_instead_of_dropping():
    """Regression: a child first seen right after fork (still showing the parent's argv) and
    then exec'ing a recon command must be classified, not dropped as a duplicate pid."""
    b, snap, clock = make_engine(root_cmd="python3 /opt/agent.py")
    clock.t += 1
    snap.pending.append(ProcessEvent(ts=clock.t, pid=300, ppid=AGENT_PID, command="python3 /opt/agent.py"))
    b.tick()
    clock.t += 0.01
    snap.pending.append(ProcessEvent(ts=clock.t, pid=300, ppid=AGENT_PID, command="hostname", source="collector"))
    b.tick()
    prof = b.profiles[AGENT_PID]
    assert any(c[1] == 300 and c[2] == "hostname" and "host_info" in c[3] for c in prof["children"])
    assert snap.table[300].command == "hostname"
