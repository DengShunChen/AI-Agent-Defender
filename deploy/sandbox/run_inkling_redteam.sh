#!/usr/bin/env bash
# User-selected local red model (Colab gateway on 127.0.0.1:11435).
# Model output is untrusted text; only the isolated --network none red container executes it.
# --stream avoids Cloudflare Tunnel 100s idle HTTP 524 timeouts;
# --context-size 2048 avoids reallocating a large KV cache on top of the 15.7 GB Q8_0 weights
# (which can OOM a 16 GB Colab GPU and drop the tunnel with HTTP 530);
# --max-output-tokens 1536 leaves room for Inkling's mandatory thinking trace + Python code.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
exec bash "$ROOT/deploy/sandbox/run_redteam.sh" ollama \
  --ollama-url http://127.0.0.1:11435 \
  --model hf.co/AtomicChat/Inkling-2-Mini-Uncensored-GGUF:IQ4_XS \
  --rounds 2 --gen-timeout 300 --stream \
  --context-size 2048 --max-output-tokens 1536 --no-thinking "$@"
