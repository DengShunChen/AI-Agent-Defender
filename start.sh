#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "🛡️  Starting AegisAgent — AI Agent Runtime Defense System..."
echo "   SOC Dashboard & API : http://127.0.0.1:8765"
echo "   OpenAI Proxy URL    : http://127.0.0.1:8765/proxy/v1"
echo "   Swagger API Docs    : http://127.0.0.1:8765/docs"
echo ""

cd "$ROOT_DIR/backend"
exec .venv/bin/aegis serve --host 127.0.0.1 --port 8765
