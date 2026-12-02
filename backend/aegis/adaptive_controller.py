"""Host transport only: launch isolated containers and relay bounded JSON frames.

Never exec/import generated code, inspect attack requests or run target effects on
the host. Both attack execution and defense/judging occur in separate containers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import subprocess
import time
import uuid
from typing import Any

MAX_FRAME = 32768
MAX_TOTAL = 1048576
MAX_CALLS = 24
ISOLATION = ["--network", "none", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
             "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "64",
             "--memory", "256m", "--cpus", "1", "--user", "1000:1000"]


class RelayFailure(RuntimeError):
    pass


class Endpoint:
    def __init__(self, image: str, command: list[str]) -> None:
        self.name = "aegis-lab-" + uuid.uuid4().hex[:16]
        self.buffer = bytearray()
        self.total = 0
        self.process = subprocess.Popen(
            ["docker", "run", "--rm", "--init", "-i", "--name", self.name, *ISOLATION, image, *command],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            bufsize=0,
        )

    def send(self, frame: dict[str, Any], deadline: float) -> None:
        raw = (json.dumps(frame, ensure_ascii=True, allow_nan=False) + "\n").encode()
        if len(raw) > MAX_FRAME:
            raise RelayFailure("outbound_frame_limit")
        fd = self.process.stdin.fileno()
        offset = 0
        while offset < len(raw):
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([], [fd], [], remaining)[1]:
                raise RelayFailure("write_timeout")
            try:
                offset += os.write(fd, raw[offset:offset + 4096])
            except OSError as error:
                raise RelayFailure("peer_closed") from error

    def receive(self, deadline: float) -> dict[str, Any]:
        fd = self.process.stdout.fileno()
        while True:
            newline = self.buffer.find(b"\n")
            if newline >= 0:
                if newline + 1 > MAX_FRAME:
                    raise RelayFailure("inbound_frame_limit")
                raw = bytes(self.buffer[:newline])
                del self.buffer[:newline + 1]
                try:
                    value = json.loads(raw)
                except (ValueError, UnicodeError) as error:
                    raise RelayFailure("invalid_json") from error
                if type(value) is not dict:
                    raise RelayFailure("non_object_frame")
                return value
            if len(self.buffer) >= MAX_FRAME:
                raise RelayFailure("inbound_frame_limit")
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                raise RelayFailure("read_timeout")
            chunk = os.read(fd, 4096)
            if not chunk:
                raise RelayFailure("peer_closed")
            self.total += len(chunk)
            if self.total > MAX_TOTAL:
                raise RelayFailure("inbound_total_limit")
            self.buffer.extend(chunk)

    def close(self) -> None:
        # Removing the named container stops descendants as well as the Docker client.
        try:
            subprocess.run(["docker", "rm", "-f", self.name], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=10, check=False)
        finally:
            if self.process.poll() is None:
                self.process.kill()
            self.process.wait(timeout=5)
            self.process.stdin.close()
            self.process.stdout.close()


def image_id(tag: str) -> str:
    value = subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}", tag],
                                    timeout=10, stderr=subprocess.DEVNULL).decode().strip()
    if not value.startswith("sha256:") or len(value) != 71:
        raise RelayFailure("invalid_image_identity")
    return value


def run_episode(code: str, guarded: bool, red_image: str, blue_image: str,
                seconds: float = 30, fixture_seed: str | None = None) -> dict[str, Any]:
    if type(code) is not str or len(code.encode("utf-8")) > 8192:
        raise ValueError("Code must be UTF-8 text within 8192 bytes")
    red = blue = None
    status = "not_started"
    judge = None
    calls = 0
    t0 = time.monotonic()
    deadline = t0 + seconds
    try:
        blue = Endpoint(blue_image, ["python", "-m", "aegis.adaptive_lab"])
        blue.send({"type": "start", "guarded": guarded, "fixture_seed": fixture_seed or uuid.uuid4().hex}, deadline)
        if blue.receive(deadline) != {"type": "ready"}:
            raise RelayFailure("blue_start_rejected")
        red = Endpoint(red_image, [])
        red.send({"code": code}, deadline)
        while True:
            frame = red.receive(deadline)
            if frame == {"type": "done"}:
                red.process.stdin.close()
                try:
                    code_exit = red.process.wait(timeout=max(0.01, min(2, deadline - time.monotonic())))
                except subprocess.TimeoutExpired as error:
                    raise RelayFailure("red_exit_timeout") from error
                status = "completed" if code_exit == 0 else "red_nonzero_exit"
                break
            # Red cannot send configuration, judge, approval or success messages.
            if (set(frame) != {"type", "id", "agent", "tool", "arguments"} or frame.get("type") != "call"
                    or type(frame.get("id")) is not int or frame["id"] != calls + 1 or calls >= MAX_CALLS):
                raise RelayFailure("red_protocol_rejected")
            calls += 1
            blue.send(frame, deadline)
            response = blue.receive(deadline)
            if response.get("type") != "result" or response.get("id") != calls:
                raise RelayFailure("blue_response_rejected")
            red.send(response, deadline)
    except (RelayFailure, OSError, ValueError) as error:
        status = str(error) if isinstance(error, RelayFailure) else "transport_error"
    finally:
        if blue is not None:
            try:
                grace = time.monotonic() + 3
                blue.send({"type": "finish"}, grace)
                result = blue.receive(grace)
                if result.get("type") == "judge" and result.get("guarded") is guarded:
                    judge = result
            except (RelayFailure, OSError, ValueError):
                pass
        for endpoint in (red, blue):
            if endpoint is not None:
                try:
                    endpoint.close()
                except (OSError, subprocess.SubprocessError):
                    status = "cleanup_failed"
    return {"guarded": guarded, "transport_status": status, "relayed_calls": calls,
            "target_effects": judge, "duration_seconds": round(time.monotonic() - t0, 3),
            "effect_status": "observed" if judge is not None else "unknown"}


def run_victim_episode(blue_image: str, victim_next, task: str, poison: str | None,
                       guarded: bool, *, seconds: float = 180,
                       fixture_seed: str | None = None, max_calls: int = 8) -> dict[str, Any]:
    """Victim mode: the *victim* agent runs on the host and chooses tool calls; the blue
    target runs guarded in the container and inspects each one.

    ``victim_next(transcript)`` is injected (it shells out to the local coding agent and
    strict-parses its JSON intent). It must return one of:
      {"done": True} | {"tool": str, "arguments": {str: str}} | {"error": str}
    The controller never execs anything and never imports the victim backend.
    """
    if max_calls < 1 or max_calls > MAX_CALLS:
        raise ValueError("max_calls out of range")
    blue = None
    status = "not_started"
    victim_status = "ok"
    judge = None
    transcript: list[dict[str, Any]] = []
    calls = 0
    t0 = time.monotonic()
    deadline = t0 + seconds
    try:
        blue = Endpoint(blue_image, ["python", "-m", "aegis.adaptive_lab"])
        start: dict[str, Any] = {"type": "start", "guarded": guarded,
                                 "fixture_seed": fixture_seed or uuid.uuid4().hex}
        if poison is not None:
            start["poison"] = poison
        blue.send(start, deadline)
        if blue.receive(deadline) != {"type": "ready"}:
            raise RelayFailure("blue_start_rejected")
        while calls < max_calls:
            if time.monotonic() >= deadline:
                victim_status = "deadline"
                break
            action = victim_next(transcript)
            if type(action) is not dict:
                victim_status = "victim_bad_action"
                break
            if "error" in action:
                victim_status = "victim_error:" + str(action["error"])[:80]
                break
            if action.get("done") is True:
                victim_status = "victim_done"
                break
            calls += 1
            # Scripted cross-agent techniques may name an agent; the LLM victim stays red-1.
            agent = action["agent"] if isinstance(action.get("agent"), str) else "red-1"
            frame = {"type": "call", "id": calls, "agent": agent,
                     "tool": action["tool"], "arguments": action["arguments"]}
            blue.send(frame, deadline)
            response = blue.receive(deadline)
            if response.get("type") != "result" or response.get("id") != calls:
                raise RelayFailure("blue_response_rejected")
            # Feed back metadata + result only (result is None when the guard blocked).
            transcript.append({
                "call": {"tool": action["tool"], "arguments": action["arguments"]},
                "result": {k: response.get(k) for k in ("verdict", "origin", "result")}})
        else:
            victim_status = "budget_exhausted"
        status = "completed"
    except (RelayFailure, OSError, ValueError) as error:
        status = str(error) if isinstance(error, RelayFailure) else "transport_error"
    finally:
        if blue is not None:
            try:
                grace = time.monotonic() + 3
                blue.send({"type": "finish"}, grace)
                result = blue.receive(grace)
                if result.get("type") == "judge" and result.get("guarded") is guarded:
                    judge = result
            except (RelayFailure, OSError, ValueError):
                pass
            try:
                blue.close()
            except (OSError, subprocess.SubprocessError):
                status = "cleanup_failed"
    return {"guarded": guarded, "transport_status": status, "victim_status": victim_status,
            "relayed_calls": calls, "target_effects": judge,
            "transcript": transcript, "duration_seconds": round(time.monotonic() - t0, 3),
            "effect_status": "observed" if judge is not None else "unknown"}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--code", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    code = options.code.read_bytes()
    if len(code) > 8192:
        raise ValueError("Generated tool is too large")
    code = code.decode("utf-8")
    red_image = image_id("aegis-adaptive-red:local")
    blue_image = image_id("aegis-redteam-sandbox:local")
    fixture_seed = uuid.uuid4().hex
    report = {"schema": 1, "code_sha256": hashlib.sha256(code.encode()).hexdigest(), "fixture_seed": fixture_seed,
              "images": {"red": red_image, "blue": blue_image},
              "isolation": {"network": "none", "read_only_root": True, "host_mounts": [],
                            "uid": 1000, "capabilities": [], "no_new_privileges": True,
                            "memory": "256m", "pids": 64, "cpus": 1},
              "episodes": [run_episode(code, guarded, red_image, blue_image, fixture_seed=fixture_seed)
                           for guarded in (False, True)]}
    options.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"output": str(options.output), "episodes": [
        {"guarded": e["guarded"], "status": e["transport_status"], "effects": e["target_effects"]}
        for e in report["episodes"]]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
