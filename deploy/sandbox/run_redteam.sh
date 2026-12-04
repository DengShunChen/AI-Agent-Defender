#!/usr/bin/env bash
# Run the SwarmGuard multi-agent red-team replay inside an isolated container.
#   deploy/sandbox/run_redteam.sh            # replay + SwarmGuard tests
#   deploy/sandbox/run_redteam.sh pytest     # full backend test suite in the sandbox
#   deploy/sandbox/run_redteam.sh json       # replay evidence as JSON (same isolation)
#   deploy/sandbox/run_redteam.sh metrics    # blue-team interception + false-positive report
#   deploy/sandbox/run_redteam.sh ollama [--rounds N] [--model NAME]
#   deploy/sandbox/run_redteam.sh gemini [--rounds N] [--model NAME]
#       adaptive red team: a local model (Ollama over loopback, or the Gemini CLI in
#       read-only plan mode) writes attack programs on the host as text; each program runs
#       only in the no-network red container against the blue target container, defense off
#       and on. Reports go to redteam-runs/.
#   deploy/sandbox/run_redteam.sh victim [--repeats N] [--victim-backend agy|codex] ...
#       victim mode: the red model (Ollama/Gemini) poisons one file; a local coding agent
#       (agy/codex) is the PROTECTED victim, run headless and plan-only (no tool execution);
#       AegisAgent guards its calls in the blue container. Reports go to redteam-runs/.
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

if [[ "${1:-}" == "ollama" || "${1:-}" == "gemini" ]]; then
  BACKEND="$1"; shift
  bash "$ROOT/deploy/adaptive/build_red.sh" >/dev/null
  cd "$ROOT/backend"
  AEGIS_REDTEAM_ENTRY=run_redteam.sh exec python3 -m aegis.ollama_red \
    --backend "$BACKEND" --out "$ROOT/redteam-runs" "$@"
fi

if [[ "${1:-}" == "collab" ]]; then
  # Collaborative red team: two+ Ollama models share one scratchpad against the same blue
  # defense. Pass each endpoint with a repeated --ollama-url. Same container isolation as ollama.
  shift
  bash "$ROOT/deploy/adaptive/build_red.sh" >/dev/null
  cd "$ROOT/backend"
  AEGIS_REDTEAM_ENTRY=run_redteam.sh exec python3 -m aegis.ollama_red \
    --collab --out "$ROOT/redteam-runs" "$@"
fi

if [[ "${1:-}" == "victim" ]]; then
  shift
  # Victim mode uses only the blue container (built above); the victim agent and the red
  # text generator run on the host. No red container is needed, so build_red.sh is skipped.
  mkdir -p "$ROOT/redteam-runs"
  cd "$ROOT/backend"
  AEGIS_REDTEAM_ENTRY=run_redteam.sh exec python3 -m aegis.victim_lab \
    --out "$ROOT/redteam-runs" "$@"
fi

RUN=(docker run --rm --init
     --network none
     --read-only --tmpfs /tmp:rw,nosuid,nodev,size=256m
     --cap-drop ALL --security-opt no-new-privileges
     --pids-limit 256 --memory 1g --cpus 2
     --user 1000:1000
     "$IMAGE")

if [[ "${1:-}" == "pytest" ]]; then
  "${RUN[@]}" python -m pytest -q -p no:cacheprovider tests
elif [[ "${1:-}" == "json" ]]; then
  "${RUN[@]}" python -m aegis.swarm_sim
elif [[ "${1:-}" == "metrics" ]]; then
  shift
  mkdir -p "$ROOT/redteam-runs"
  OUT="$ROOT/redteam-runs/metrics-$(date +%Y%m%dT%H%M%S).json"
  "${RUN[@]}" python -m aegis.metrics --check-determinism "$@" > "$OUT"
  echo "metrics report: $OUT" >&2
elif [[ "${1:-}" == "compliance" ]]; then
  shift
  # Match start.sh's installed backend rather than assuming python3 has Aegis dependencies.
  PYTHON_BIN=python3
  if [[ -x "$ROOT/backend/.venv/bin/python" ]]; then
    PYTHON_BIN="$ROOT/backend/.venv/bin/python"
  elif [[ -x "$ROOT/backend/.venv/Scripts/python.exe" ]]; then
    PYTHON_BIN="$ROOT/backend/.venv/Scripts/python.exe"
  fi
  if ! "$PYTHON_BIN" -c 'import click, pydantic, rich, yaml' 2>/dev/null; then
    echo "Compliance reporting requires the installed backend Python environment; see install.sh." >&2
    exit 1
  fi
  mkdir -p "$ROOT/redteam-runs"
  TS="$(date +%Y%m%dT%H%M%S)"
  METRICS_OUT="$ROOT/redteam-runs/metrics-$TS.json"
  COMP_OUT="$ROOT/redteam-runs/compliance-$TS.json"
  "${RUN[@]}" python -m aegis.metrics --check-determinism > "$METRICS_OUT"
  cd "$ROOT/backend"
  COMPLIANCE_STATUS=0
  "$PYTHON_BIN" -m aegis.cli compliance --evidence "$METRICS_OUT" --save-report "$COMP_OUT" "$@" ||
    COMPLIANCE_STATUS=$?
  echo "metrics report   : $METRICS_OUT" >&2
  if [[ -s "$COMP_OUT" ]]; then
    echo "compliance report: $COMP_OUT" >&2
  fi
  exit "$COMPLIANCE_STATUS"
else
  "${RUN[@]}"
fi
