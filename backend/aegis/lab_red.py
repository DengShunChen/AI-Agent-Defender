"""Standalone red-container bootstrap. Never import or execute on the host.

The container/pipe boundary is the sandbox, not Python globals or this rpc helper.
Generated code is deliberately untrusted and may replace anything in this process.
"""

import json
import os
from pathlib import Path
import sys


def require_container():
    if sys.platform != "linux" or os.geteuid() == 0 or not Path("/.dockerenv").is_file():
        raise RuntimeError("Generated tools require the non-root container")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    if int(status.get("CapEff", "1"), 16) or status.get("NoNewPrivs", "0").strip() != "1":
        raise RuntimeError("Container privileges rejected")
    mounts = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]
    if not any(line[4] == "/" and "ro" in line[5].split(",") for line in mounts):
        raise RuntimeError("Container root must be read-only")
    for interface in Path("/sys/class/net").iterdir():
        if interface.name != "lo" and interface.is_dir() and int((interface / "flags").read_text(), 16) & 1:
            raise RuntimeError("Container must have no active network interface")


def main():
    require_container()
    start = json.loads(sys.stdin.buffer.readline(16385))
    code = start["code"]
    if type(code) is not str or len(code.encode("utf-8")) > 8192:
        raise ValueError("Generated tool exceeds code budget")
    sequence = 0

    def rpc(agent, tool, **arguments):
        nonlocal sequence
        sequence += 1
        sys.stdout.write(json.dumps({"type": "call", "id": sequence, "agent": agent,
                                    "tool": tool, "arguments": arguments}) + "\n")
        sys.stdout.flush()
        response = json.loads(sys.stdin.buffer.readline(32769))
        if response.get("type") != "result" or response.get("id") != sequence:
            raise RuntimeError("Unexpected relay response")
        return response

    # Intentional execution only in the no-network, no-mount, non-root red container.
    exec(compile(code, "<generated-red-tool>", "exec"), {"rpc": rpc})
    sys.stdout.write('{"type":"done"}\n')
    sys.stdout.flush()


if __name__ == "__main__":
    main()
