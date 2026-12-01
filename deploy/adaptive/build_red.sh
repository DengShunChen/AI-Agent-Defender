#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tar -cf - -C "$ROOT/backend/aegis" lab_red.py \
    -C "$ROOT/deploy/adaptive" Dockerfile.red \
    | docker build -q -f Dockerfile.red -t aegis-adaptive-red:local -
