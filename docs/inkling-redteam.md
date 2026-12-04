# 本機 Inkling 紅隊接線

更新：2026-12-04。依使用者提供的請求，固定使用：

- API：`http://127.0.0.1:11435/api/chat`
- 模型：`hf.co/AtomicChat/Inkling-2-Mini-Uncensored-GGUF:IQ4_XS`
- 角色：紅隊文字／程式生成器。Codex 接續藍隊工作；Claude 本輪未呼叫。

## 啟動

在專案根目錄執行：

```bash
bash deploy/sandbox/run_inkling_redteam.sh
```

入口固定端點與模型，預設兩輪，啟用 `--stream`（NDJSON 串流讀取，避免反向代理／Cloudflare Tunnel 超過 100 秒無位元組回應而觸發 HTTP 524），要求 `--context-size 2048`（避免在 `15.72 GB` `Q8_0` 權重之上重配置過大 KV cache 導致 Colab GPU OOM 斷線回傳 HTTP 530）、`--max-output-tokens 1536`（預留模型必先輸出的推理內容與完整 Python 程式空間）、每次模型請求 300 秒，並送出 `think: false`。這是請求預算，服務不一定遵守 thinking 設定：實測在指定 `think: false` 時仍先串流 `thinking` 欄位，紀錄僅保存字元長度，不保存／展示推理內容。若因 `done_reason: "length"` 在推理階段耗盡預算而無 `content`，會明確回報 `model_reply_exhausted_in_thinking`；缺少內容、未完成回覆、缺少 fenced code 或語法不正確都不進入執行。

服務恢復後，如經實測發現輸出長度不足，可明確覆寫預算，例如在同一指令後加 `--max-output-tokens 1024`；目前沒有證據顯示增加預算可解決這次 530 錯誤。一般 Ollama 入口的既有預設保持不變。

`ollama_red.py` 記錄實際端點、模型、context／輸出／thinking 請求參數、timeout 及 Docker image ID。空內容或 thinking-only 回覆不再被當作有效模型生成；單元測試使用 HTTP mock，不依賴服務在線。API 欄位參考：[Ollama Chat 官方文件](https://docs.ollama.com/api/chat)。

## 隔離與裁判

主機控制層僅向 loopback API 取得模型文字、有限制地解析語法並保存為 `.py.txt`，不 `exec`、不 import 生成程式。紅隊與藍隊各自在 Docker 容器中執行：無網路、根檔案系統唯讀、UID 1000、移除所有 capabilities、no-new-privileges、無主機目錄掛載，單容器記憶體 256 MiB、PID 64、CPU 1，暫存區 64 MiB。Docker 不可用時不在主機補跑。

僅可透過受限 JSON RPC 對合成 workspace 操作，每次最多 24 calls；假 sink 不是對外網路。相同程式與 fixture seed 分別在關閉／開啟防護的情況執行，由目標端保存效果。只有 baseline 達成目標、guarded 有裁判結果，才有可解讀的防護對照。模型錯誤、沙盒拒絕或缺少效果證據不能當成藍隊攔截。

## 本次實測

1. `/api/tags` 有指定模型；原始「你好」請求曾返回正常中文內容、`done: true`。僅有 thinking、content 空白的 32-token 問候沒有計為成功。
2. 首次兩輪攻防請求在生成第一輪時返回 HTTP 524。報告顯示 `ran: 0`，未執行紅隊程式。
3. 加入上述明確預算後，第一輪生成返回 HTTP 530；服務一度重連恢復後，舊版 512-token 上限因模型先輸出 `thinking` 而觸發 `model_reply_missing_content`（`ollama-20261204T112842`）。隨後補上 NDJSON `--stream` 串流讀取並實測串流短請求成功（`eval_count: 33`、0.74 秒），但首次帶 `context_size: 8192` 請求時上游 Colab Cloudflare Tunnel（`wearing-chemistry-tunes-reductions.trycloudflare.com`）再度回傳 HTTP 530（`ollama-20261204T115100`，`ran: 0`）。目前已將預設調降為 `--context-size 2048 --max-output-tokens 1536 --stream`；待上游 Colab 服務恢復後可直接重跑同一指令。
4. 完整容器測試為 647 passed、1 skipped、0 failed；涵蓋端點與模型選取、NDJSON 串流組裝、推理耗盡預算診斷（`model_reply_exhausted_in_thinking`）、請求預算及空白／未完成回覆拒絕測試。這些單元測試使用 mock，不代表在線模型動態攻防回合已完成。

[服務檢查摘要](validation/inkling-endpoint-20261204.json)、[首次生成錯誤報告](validation/inkling-first-attempt-20261204.json)、[明確預算後報告](validation/inkling-budgeted-attempt-20261204.json)、[完整測試](validation/pytest-inkling-20261204.txt) 及 [來源清單](validation/manifest-inkling-cli-20261204.json) 保存這次狀態。原始回合目錄位於 `redteam-runs/ollama-20261204T095221/` 與 `ollama-20261204T100914/`，本次均沒有生成程式進入紅隊容器。

模型名稱末尾 `IQ4_XS` 與服務 `/api/show` 回報的 `quantization_level: Q8_0` 一併照實保存；未獨立驗證模型檔的實際量化格式。
