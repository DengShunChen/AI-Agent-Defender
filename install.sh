#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "================================================================"
echo "🛡️  AegisAgent 安裝程式（含 ISO/IEC 27001:2022 安裝後自動資安稽核）"
echo "================================================================"

echo ""
echo "[1/3] 安裝 Python 防禦引擎與獨立虛擬環境 (.venv)..."
cd "$ROOT_DIR/backend"
if command -v uv >/dev/null 2>&1; then
  uv venv .venv
  uv pip install --python .venv/bin/python -e ".[dev]"
else
  python3 -m venv .venv
  .venv/bin/pip install --upgrade pip
  .venv/bin/pip install -e ".[dev]"
fi

echo ""
echo "[2/3] 建置 React SOC 戰情控制台前端..."
cd "$ROOT_DIR/frontend"
npm install --no-audit --no-fund
npm run build

echo ""
echo "[3/3] 執行安裝後 ISO/IEC 27001:2022 資安環境自動稽核與安全強化..."
cd "$ROOT_DIR/backend"
.venv/bin/aegis iso-audit --trigger post_install --fix --save-report "$ROOT_DIR/iso27001_post_install_report.json"

echo ""
echo "✅ AegisAgent 安裝與 ISO/IEC 27001:2022 環境合規檢查完成！"
echo "   執行 ./start.sh 啟動即時防禦閘道與 SOC 戰情控制台 (http://127.0.0.1:8765)"
