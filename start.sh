#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "🛡️  AegisAgent — AI Agent Runtime Defense System"
echo "🔍 Running ISO/IEC 27001:2022 Startup Security Environment Check..."
cd "$ROOT_DIR/backend"
.venv/bin/aegis iso-audit --trigger startup || true

echo ""
echo "🚀 Starting AegisAgent Security Gateway & SOC Console..."
echo "   SOC 主控台網址（含一次性管理 Token）會在下方顯示，請勿貼給任何 AI Agent。"
echo "   OpenAI Proxy URL    : http://127.0.0.1:8765/proxy/v1"
echo ""

exec .venv/bin/aegis serve --host 127.0.0.1 --port 8765
