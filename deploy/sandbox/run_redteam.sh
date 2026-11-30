#!/usr/bin/env bash
# Run the SwarmGuard multi-agent red-team replay inside an isolated container.
#   deploy/sandbox/run_redteam.sh            # replay + SwarmGuard tests
#   deploy/sandbox/run_redteam.sh pytest     # full backend test suite in the sandbox
#
# Isolation: --network none (no egress at all), read-only root filesystem with a small
# tmpfs for /tmp, non-root uid 1000, every Linux capability dropped, no-new-privileges,
# pid and memory limits. Nothing is mounted from the host.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IMAGE="aegis-redteam-sandbox:local"

# Build context = tar stream of only what the image needs (no .venv / node_modules / DBs).
tar -cf - \
    --exclude '__pycache__' --exclude '*.pyc' --exclude '*.db' \
    -C "$ROOT/backend" pyproject.toml aegis tests \
    -C "$ROOT/deploy/sandbox" Dockerfile.redteam \
  | docker build -q -f Dockerfile.redteam -t "$IMAGE" - >/dev/null

RUN=(docker run --rm --init
     --network none
     --read-only --tmpfs /tmp:rw,nosuid,nodev,size=256m
     --cap-drop ALL --security-opt no-new-privileges
     --pids-limit 256 --memory 1g --cpus 2
     --user 1000:1000
     "$IMAGE")

if [[ "${1:-}" == "pytest" ]]; then
  "${RUN[@]}" python -m pytest -q -p no:cacheprovider tests
else
  "${RUN[@]}"
fi
