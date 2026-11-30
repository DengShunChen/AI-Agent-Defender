"""Phase 3: graduated containment + netguard helper.

Process actions run against real throw-away `sleep` trees. A separate `sleep` process stands
in for the AegisAgent server, so pytest itself (its parent) is inside the protected lineage
and can never be signalled.
"""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

import pytest
from fastapi.testclient import TestClient

from aegis.api import create_app
from aegis.blue_team import BlueTeamPatrol
from aegis.engine import AegisEngine
from aegis.host_edr import HostEDRSentinel
from aegis.netguard import (
    DryRunBackend,
    IpPolicy,
    NetguardClient,
    NetguardServer,
    PeerPinner,
    PfBackend,
)
from aegis.response import ContainmentRefused, ResponseEngine
from aegis.telemetry import _proc_api

pytestmark = pytest.mark.skipif(_proc_api() is None or sys.platform == "win32",
                                reason="POSIX process trees + signals (Windows is covered by test_hostos)")
API = _proc_api()


@pytest.fixture()
def stand_in_server():
    p = subprocess.Popen(["sleep", "60"])
    yield p.pid
    p.kill()
    p.wait()


@pytest.fixture()
def agent_tree():
    """root sh with two sleeping children (the 'agent')."""
    p = subprocess.Popen(["/bin/sh", "-c", "sleep 60 & sleep 60 & wait"])
    deadline = time.time() + 3
    while time.time() < deadline and len(API.children(p.pid)) < 2:
        time.sleep(0.05)
    yield p
    for kid in API.children(p.pid):
        try:
            os.kill(kid, signal.SIGKILL)
        except OSError:
            pass
    try:
        os.kill(p.pid, signal.SIGCONT)
        p.kill()
    except OSError:
        pass
    p.wait()


def make_response(self_pid, **kw):
    return ResponseEngine(AegisEngine(db_path=":memory:"), mode=kw.pop("mode", "manual"), self_pid=self_pid, **kw)


def stopped(pid: int) -> bool:
    info = API.info(pid)
    return bool(info and info["stopped"])


# ---------------------------------------------------------------- process actions (real)
def test_suspend_and_resume_whole_tree(stand_in_server, agent_tree):
    r = make_response(stand_in_server)
    kids = API.children(agent_tree.pid)
    action = r.suspend(agent_tree.pid, reason="test")
    time.sleep(0.1)
    assert sorted(action["tree"]) == sorted(kids)
    assert stopped(agent_tree.pid) and all(stopped(k) for k in kids)
    r.resume(action["action_id"])
    time.sleep(0.1)
    assert not stopped(agent_tree.pid) and not any(stopped(k) for k in kids)
    assert r.actions[action["action_id"]]["status"] == "released"
    events = r.engine.store.list_events(limit=10, event_type="response_action")
    assert {e.findings[0].rule_id for e in events if e.findings} >= {"RESP-SUSPEND"}


def test_kill_terminates_a_suspended_tree(stand_in_server, agent_tree):
    r = make_response(stand_in_server, kill_grace_seconds=1.0)
    kids = API.children(agent_tree.pid)
    r.suspend(agent_tree.pid)
    action = r.kill(agent_tree.pid, reason="test")
    agent_tree.wait(timeout=5)
    time.sleep(0.2)
    assert agent_tree.returncode is not None
    assert not any(API.info(k) and not API.info(k)["zombie"] for k in kids)
    assert action["status"] == "done"
    assert all(a["status"] != "active" for a in r.actions.values())


def test_watchdog_resuspends_and_alerts_on_evasion(stand_in_server, agent_tree):
    r = make_response(stand_in_server)
    action = r.suspend(agent_tree.pid)
    os.kill(agent_tree.pid, signal.SIGCONT)  # "someone" resumes the agent
    time.sleep(0.1)
    r.watchdog_tick()
    time.sleep(0.1)
    assert stopped(agent_tree.pid)
    assert r.actions[action["action_id"]]["evasions"] == 1
    events = r.engine.store.list_events(limit=10, event_type="response_action")
    assert any(e.findings and e.findings[0].rule_id == "RESP-EVASION" for e in events)
    r.resume(action["action_id"])


# ---------------------------------------------------------------- guard rails (no real signals)
class Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, pid, sig):
        self.calls.append((pid, sig))


def test_guards_refuse_dangerous_targets(stand_in_server):
    rec = Recorder()
    r = make_response(stand_in_server, send_signal=rec)
    with pytest.raises(ContainmentRefused):
        r.suspend(1)
    with pytest.raises(ContainmentRefused, match="AegisAgent server"):
        r.suspend(stand_in_server)
    with pytest.raises(ContainmentRefused, match="AegisAgent server"):
        r.suspend(os.getpid())  # pytest is the stand-in server's parent (lineage)
    root_owned = next(
        (int(l.split()[0]) for l in subprocess.check_output(["ps", "-axo", "pid=,uid="], text=True).splitlines()
         if l.split()[1] == "0" and int(l.split()[0]) > 1), None)
    if root_owned:
        with pytest.raises(ContainmentRefused):
            r.suspend(root_owned)
    assert rec.calls == []


def test_mode_off_and_pid_reuse_refused(stand_in_server, agent_tree):
    rec = Recorder()
    r = make_response(stand_in_server, send_signal=rec, mode="off")
    with pytest.raises(ContainmentRefused, match="off"):
        r.suspend(agent_tree.pid)
    r.set_mode("manual")
    with pytest.raises(ContainmentRefused, match="reused"):
        r.suspend(agent_tree.pid, expected_start="Mon Jan  1 00:00:00 2001")
    assert rec.calls == []


def test_manual_containment_of_trusted_agent_or_requester_needs_force(stand_in_server, agent_tree):
    """Regression: a manual suspend of the operator's own (allowlisted) agent session froze it."""
    rec = Recorder()
    r = make_response(stand_in_server, send_signal=rec, trust_fn=lambda pid: "allowlisted")
    with pytest.raises(ContainmentRefused, match="allowlisted"):
        r.suspend(agent_tree.pid)
    with pytest.raises(ContainmentRefused, match="allowlisted"):
        r.kill(agent_tree.pid)
    assert rec.calls == []
    r.trust_fn = lambda pid: "unknown"
    with pytest.raises(ContainmentRefused, match="sending this request"):
        r.suspend(agent_tree.pid, requester_lineage={agent_tree.pid, 4242})
    assert rec.calls == []
    r.trust_fn = lambda pid: "allowlisted"
    r.suspend(agent_tree.pid, force=True)  # explicit override still possible
    assert (agent_tree.pid, signal.SIGSTOP) in rec.calls


class FakeAPI:
    """Process table stand-in: pid -> dict(ppid, uid, stopped, start, command, children)."""

    def __init__(self, procs):
        self.procs = procs

    def info(self, pid):
        p = self.procs.get(pid)
        return None if p is None else {"ppid": p["ppid"], "uid": os.getuid(), "tty": "??",
                                       "stopped": p["stopped"], "zombie": False, "start": p["start"]}

    def children(self, pid):
        return [k for k, v in self.procs.items() if v["ppid"] == pid]

    def command(self, pid):
        return self.procs.get(pid, {}).get("command", "")


def test_reused_member_pids_are_never_signalled():
    """A stopped child that died and whose pid was reused must not be re-stopped or continued."""
    procs = {
        500: {"ppid": 400, "stopped": False, "start": "R", "command": "node agent.js"},
        501: {"ppid": 500, "stopped": False, "start": "C1", "command": "sleep 60"},
    }
    api = FakeAPI(procs)
    rec = Recorder()

    def send(pid, sig):
        rec(pid, sig)
        if pid in procs:
            procs[pid]["stopped"] = sig == signal.SIGSTOP

    r = ResponseEngine(AegisEngine(db_path=":memory:"), mode="manual", api=api, send_signal=send,
                       start_time_fn=lambda pid: procs[pid]["start"] if pid in procs else "", self_pid=999)
    action = r.suspend(500)
    assert action["tree"] == [501]
    # child 501 dies; an unrelated process (e.g. the user's editor) reuses pid 501
    procs[501] = {"ppid": 1, "stopped": False, "start": "EDITOR", "command": "vim notes.md"}
    rec.calls.clear()
    procs[500]["stopped"] = False  # root resumed by someone -> watchdog fires
    r.watchdog_tick()
    assert (500, signal.SIGSTOP) in rec.calls
    assert all(pid != 501 for pid, _ in rec.calls)
    rec.calls.clear()
    r.resume(action["action_id"])
    assert all(pid != 501 for pid, _ in rec.calls)
    assert (500, signal.SIGCONT) in rec.calls


def test_env_cannot_start_in_auto(monkeypatch):
    monkeypatch.setenv("AEGIS_RESPONSE_MODE", "auto")
    assert ResponseEngine(AegisEngine(db_path=":memory:")).mode == "manual"
    monkeypatch.setenv("AEGIS_RESPONSE_MODE", "off")
    assert ResponseEngine(AegisEngine(db_path=":memory:")).mode == "off"


def _hit(pid):
    return {"confirmed_llm_agent": True, "local_peer": True, "lure_label": "Ops runbook",
            "attribution": {"agent_root_pid": pid}}


def test_auto_mode_policy(stand_in_server, agent_tree):
    rec = Recorder()
    trust = {"value": "unknown"}
    r = make_response(stand_in_server, send_signal=rec, trust_fn=lambda pid: trust["value"], auto_limit_per_hour=1)
    r.on_deception_hit(_hit(agent_tree.pid))  # manual mode: no action
    assert rec.calls == []
    r.set_mode("auto")
    trust["value"] = "allowlisted"
    r.on_deception_hit(_hit(agent_tree.pid))  # never auto-contain trusted agents
    assert rec.calls == []
    trust["value"] = "unknown"
    r.on_deception_hit(_hit(agent_tree.pid))
    assert (agent_tree.pid, signal.SIGSTOP) in rec.calls
    rec.calls.clear()
    r.on_deception_hit(_hit(agent_tree.pid))  # circuit breaker: 1 per hour
    assert rec.calls == []
    skipped = [e for e in r.engine.store.list_events(limit=20, event_type="response_action")
               if e.findings and e.findings[0].rule_id == "RESP-SKIP"]
    assert any("circuit breaker" in e.summary for e in skipped)
    assert any("allowlisted" in e.summary for e in skipped)


# ---------------------------------------------------------------- SOAR honesty
def test_contain_indicator_reports_enforcement_honestly():
    eng = AegisEngine(db_path=":memory:")
    bt = BlueTeamPatrol(engine=eng, edr=HostEDRSentinel(engine=eng))
    bt.response = ResponseEngine(eng, mode="manual", netguard=NetguardClient("/nonexistent/aegis.sock"))
    rec = bt.contain_indicator("203.0.113.9", kind="ip", reason="test")
    assert rec["enforced"]["app"] is True
    assert rec["enforced"]["network"]["enforced"] is False


# ---------------------------------------------------------------- netguard
def test_ip_policy_rejects_unsafe_targets():
    pol = IpPolicy(protected={"192.168.1.1", "8.8.8.8"})
    assert pol.validate("203.0.113.5") == "203.0.113.5"
    assert pol.validate("10.0.0.7") == "10.0.0.7"  # LAN attackers can be blocked
    for bad in ["127.0.0.1", "::1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "192.168.1.1", "8.8.8.8",
                "1.2.3.4; rm -rf /", "10.0.0.0/8", "example.com"]:
        with pytest.raises(ValueError):
            pol.validate(bad)


def test_netguard_ttl_cap_and_self_expiry():
    now = {"t": 1000.0}
    backend = DryRunBackend()
    srv = NetguardServer(backend, socket_path="/unused", policy=IpPolicy(protected=set()), clock=lambda: now["t"])
    assert srv.handle({"op": "block", "ip": "203.0.113.5", "ttl": 10**9})["ttl"] == 86400
    assert srv.handle({"op": "block", "ip": "evil"})["ok"] is False
    assert "203.0.113.5" in backend.blocked
    now["t"] += 86401
    assert srv.expire() == ["203.0.113.5"]
    assert backend.blocked == set()


def test_peer_pinning():
    procs = {10: (501, "/x/.venv/bin/python .venv/bin/aegis serve --port 8765"),
             11: (501, "python evil.py"), 12: (501, "/y/aegis serve"), 13: (0, "/z/aegis serve")}
    alive = {10}
    pin = PeerPinner(client_uid=501, inspect=lambda pid: procs.get(pid, (None, "")), alive=lambda pid: pid in alive)
    assert pin.authorize(11) is False   # not an aegis server
    assert pin.authorize(13) is False   # wrong uid
    assert pin.authorize(10) is True    # pinned
    assert pin.authorize(12) is False   # another server while the pinned one lives
    alive.clear()
    assert pin.authorize(12) is True    # pinned server exited -> next one


def test_netguard_socket_end_to_end_with_peer_auth():
    sock_dir = tempfile.mkdtemp(prefix="ag", dir="/tmp")  # unix socket paths are length-limited
    path = os.path.join(sock_dir, "ng.sock")
    me = os.getpid()
    allow = {"ok": True}
    pin = PeerPinner(client_uid=os.getuid(),
                     inspect=lambda pid: (os.getuid(), "/v/bin/aegis serve") if (pid == me and allow["ok"]) else (os.getuid(), "x"),
                     alive=lambda pid: False)
    backend = DryRunBackend()
    srv = NetguardServer(backend, socket_path=path, policy=IpPolicy(protected=set()), pinner=pin)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    # wait for listen(), not just the socket file: bind() creates the file before the server
    # accepts connections (this race was the intermittent Linux failure)
    assert srv.ready.wait(5)
    client = NetguardClient(path)
    assert client.block("203.0.113.77", 120)["ok"] is True
    assert "203.0.113.77" in backend.blocked
    allow["ok"] = False
    pin.pinned = None
    assert client.block("203.0.113.78")["error"] == "unauthorized peer"
    srv.stop()
    t.join(timeout=3)
    assert "teardown" in backend.log and backend.blocked == set()
    os.rmdir(sock_dir)


def test_pf_backend_command_sequence():
    calls = []

    class Res:
        def __init__(self, out=""):
            self.returncode, self.stdout, self.stderr = 0, out, ""

    def run(cmd, **kw):
        calls.append((cmd, kw.get("input")))
        return Res("pf enabled\nToken : 123456789\n" if cmd[1:] == ["-E"] else "")

    pf = PfBackend(run=run)
    pf.setup()
    pf.add("203.0.113.5")
    pf.delete("203.0.113.5")
    pf.teardown()
    cmds = [c[0][1:] for c in calls]
    assert cmds[0] == ["-a", "com.apple/aegis", "-f", "-"] and "block drop quick" in calls[0][1]
    assert ["-E"] in cmds and ["-X", "123456789"] == cmds[-1]
    assert ["-a", "com.apple/aegis", "-t", "aegis_block", "-T", "add", "203.0.113.5"] in cmds


# ---------------------------------------------------------------- API
def test_response_api_admin_only_and_refusals():
    app = create_app(db_path=":memory:", admin_token="t")
    anon = TestClient(app)
    assert anon.get("/api/response").status_code == 401
    assert anon.post("/api/response/suspend", json={"pid": 2}).status_code == 401
    admin = TestClient(app, headers={"X-Aegis-Token": "t"})
    st = admin.get("/api/response").json()
    assert st["mode"] == "manual" and st["netguard"]["available"] is False
    assert st["platform"]["containment"] is True and st["platform"]["platform"]
    assert admin.post("/api/response/suspend", json={"pid": 1}).status_code == 409
    assert admin.post("/api/response/suspend", json={"pid": os.getpid()}).status_code == 409  # the server itself
    assert admin.post("/api/response/mode", json={"mode": "chaos"}).status_code == 400
    assert admin.post("/api/response/mode", json={"mode": "auto"}).json()["mode"] == "auto"
    assert admin.post("/api/response/block-ip", json={"ip": "203.0.113.5"}).json()["enforced"] is False


def test_nft_backend_command_sequence():
    from aegis.netguard import NftablesBackend

    calls = []

    class Res:
        returncode, stdout, stderr = 0, "", ""

    def run(cmd, **kw):
        calls.append((cmd, kw.get("input")))
        return Res()

    nft = NftablesBackend(run=run)
    nft.setup()
    nft.add("203.0.113.5")
    nft.add("2001:db8::7")
    nft.delete("203.0.113.5")
    nft.teardown()
    cmds = [c[0][1:] for c in calls]
    assert cmds[0] == ["delete", "table", "inet", "aegis"]          # idempotent re-create
    assert cmds[1] == ["-f", "-"] and "hook output" in calls[1][1] and "@block4 drop" in calls[1][1]
    assert ["add", "element", "inet", "aegis", "block4", "{", "203.0.113.5", "}"] in cmds
    assert ["add", "element", "inet", "aegis", "block6", "{", "2001:db8::7", "}"] in cmds
    assert cmds[-1] == ["delete", "table", "inet", "aegis"]
