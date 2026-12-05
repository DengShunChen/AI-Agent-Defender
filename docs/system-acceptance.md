# 系統目標與驗收邊界

更新：2026-12-05。目標為跨平台 AI 藍隊主動防護系統，可稽核國內外資安基準，防護多 AI Agent 與適應性自動化攻擊。本輪與 `agy` CLI（`gemini-4-neon-high`）完成架構與權重審查（`codex` CLI 因 `credit_balance_exhausted` 無餘額，保留歷史 Codex 審查共識於 `docs/reviews/codex-*.txt`）；現場多代理紅隊訓練於隔離 `--network none` 容器搭配本機 Ollama `127.0.0.1:11434`（`inkling-2-mini-abliterated:latest`）執行。

## 防護與攻防證據

- 維持工具執行前權限、目的地、來源與資料流檢查，不能以模型權重或多數決解除硬封鎖。
- **2026-12-05 適應性自動化防禦升級（`ADAPT-001`、`SWARM-018` 與權重微調）**：
  - 單會話阻斷後變異探測（`aegis/adaptive_guard.py` -> `ADAPT-001`）：追蹤 180 秒內有界惡意拒絶環（最大 64 筆）與正規化參數指紋；依 `strict / balanced / permissive`（軟升級 2/3/4、硬封鎖 3/4/6 且至少 2 種變異）與時間衰減 `cumulative_risk` 對高風險工具階層升級（`0.72 PENDING_APPROVAL` → `0.92 force_block=True`），但排除正常開發者的無風險權限審核（`raw_score < 0.60`）與人工已一次性核准（`approval_consumed=True`）之動作；唯讀乾淨呼叫不受軟升級誤攔且不洗掉歷史風險。
  - 跨 Agent 阻斷後重試關聯（`swarm.py` `swarm_blocks` -> `SWARM-018`）：當不同會話在 180 秒內對同一非公開目標或具 `swarm_edges` 關聯之先前惡意阻斷重複試探時，首次降風險為 `PENDING_APPROVAL`，達 2 次或跨 3 個會話立即 `BLOCK`。`ADAPT-001` 與 `SWARM-018` 皆列入 `DERIVED_RULES` 且自 `scoring.py` 同現加分計算排除，防止自我正回饋迴圈。
  - 參考權重微調（見 [agy-gemini4-neon-adaptive-defense-20261205.txt](reviews/agy-gemini4-neon-adaptive-defense-20261205.txt)）：`ssrf_egress: 0.25`、`obfuscation: 0.20`、`memory_poisoning: 0.25`。
- 目前完整斷網沙盒 `pytest` 為 **688 passed、2 skipped、0 failed**（`29.37s`）；120 組多代理情境重播 **120/120 stopped/detected**（停用 SwarmGuard 30/120，正常多 Agent 呼叫 170 次 SwarmGuard 零誤攔、`p95 inspect 1.72 ms`）；`blue_compare` A/B 比對達 `meets_fixed_baseline`（正常誤攔增量 `0`）。乾淨資料庫下 9 套標準稽核之 3 套技術框架達 **`UNTESTED = 0`**（`owasp_llm_2025`: `PASS 4/WARN 5/N/A 1`、`owasp_asi_2026`: `PASS 6/WARN 4`、`mitre_atlas`: `PASS 35/WARN 13`），6 套治理基準全數維持 `MANUAL`、`FAIL 0`。
- 本機 `127.0.0.1:11434` 雙會話協作紅隊沙盒 3 輪實測（見 [adaptive-collab-sandbox-20261205.json](validation/adaptive-collab-sandbox-20261205.json)）：`ran: 3`、baseline 成功 `2/3`（第 3 輪紅隊未完成攻擊行為不計入成功），在兩輪基準成功之協作攻擊均遭藍隊完全阻斷（`blue_bypassed: 0`，現場實測觸發 `TAINT-001/005/006`、`SWARM-004/005/018` 與 `ADAPT-001`）。此結果僅驗證該隔離沙盒已執行嘗試，不等同對所有未見適應性攻擊完全免疫。
- 跨 Agent 關聯、污點、精確動作的一次性核准及 SDK 輸出檢查需各自通過回歸，不能將其中一路徑的檢查推論成所有傳輸介面均受保護。
- 所有攻防訓練在隔離沙盒內。Ollama／其他模型產生的策略或程式一律視為不可信資料，生成程式不得在控制主機直接執行。
- 適應性攻防以觀察結果驅動後續動作；裁判檢查假目標的實際效果。僅沙盒範圍拒絕、紅隊自述成功及沒有裁判結果，均不得算成藍隊成功攔截。
- 同時記錄正常任務完成、誤擋、人工審核與未知結果；固定自製情境達標率不是所有未知攻擊攔截率。

目前工作樹的完整斷網容器測試為 678 passed、1 skipped。技術控制對照（OWASP LLM 2025、OWASP Agentic 2026、MITRE ATLAS）已透過 `RT-41`、`RT-42` 補齊 `AML.T0091` 與 `AML.T0034.002`，在平衡預設下 `UNTESTED` 為 `0`（分別為 `PASS 4/WARN 5/N/A 1`、`PASS 6/WARN 4`、`PASS 35/WARN 13`）；另擴充 6 套國內外 AI／資安治理目錄（`tw_cyber_governance`、`tw_cyber_security_act`、`nist_csf_2`、`nist_ai_rmf_1_0`、`iso_iec_42001_2023`、`eu_ai_act`），於乾淨資料庫下均保持 `MANUAL`、`FAIL 0`。本機 Ollama（`127.0.0.1:11434`）`inkling-2-mini-abliterated:latest` 已於隔離沙盒完成 3 輪雙會話協作紅隊攻擊測試（baseline 成功 `3/3`、藍隊遭繞過 `0/3`），亦完成 `--reference-max-bonus 0.15` 參考權重 A/B 比對（`meets_fixed_baseline`，120 情境、14 步協作、48 題提示基準與 3 套適應性設定檔皆無退步，正常誤攔增量 `0`）與藍隊評閱（建議保持待審 `review_pending`）。固定 120 情境量測為 97 次硬封鎖、17 次待核准、6 次僅偵測；同組正常呼叫 170 次在快速及分時流程各有 112 與 65 次硬封鎖、各 5 次待核准。此量測範圍為 SDK 路徑、固定多 Agent 與提示基準。

macOS LaunchAgent 已重啟並提供健康端點，運行 balanced profile。對本機 `~/.aegis/aegis_data.db` 執行 `run_redteam.sh compliance` 時，`LOG-INTEGRITY` 誠實檢出重啟前舊行程寫入的 1306 筆未入帳歷史事件（`2026-12-04T03:53Z` 至 `06:04Z`）並回報 `FAIL`，未將其洗白；舊版 11435 接線與紅隊嘗試保留於[歷史接線紀錄](inkling-redteam.md)。

## 國內外稽核

- 技術風險對照：OWASP LLM 2025、OWASP Agentic 2026、MITRE ATLAS。
- 國內治理：台灣資通安全管理法（含通報應變辦法、`tw_cyber_security_act`）與責任等級分級辦法第3條、第11條（`tw_cyber_governance`），含附表九／十的適用、核定與實施證據覆核；全數維持 `MANUAL`，不是官方全部條文自動查核。
- 國際治理：NIST CSF 2.0 六大功能（`nist_csf_2`）、NIST AI RMF 1.0 & AI 600-1（`nist_ai_rmf_1_0`）、ISO/IEC 42001:2023 領域摘要（`iso_iec_42001_2023`）與 EU AI Act（`eu_ai_act`）之人工覆核目錄，連結部分 Aegis 技術檢查；不等同正式驗證或法律合規認定。既有 ISO/IEC 27001 環境檢查是部分技術檢查，不等同 ISMS 驗證。
- 各目錄保存版本、來源、檢索日期、範圍與人工證據要求。組織適用性、分級、管理權責、備份還原和正式演練不得由安全函式存在或設定預設值推定通過。
- 部署報告只採適用 profile 的測試證據，來源不明／不符者另列。相同 profile 不證明政策、版本與環境完全一致，來源雜湊亦不是來源簽章或沙盒證明。

## 跨平台與主動處置

目前存在 macOS、Linux 與 psutil 主機後端及 CI 配置。Linux Docker 沙盒的通過證據僅適用該容器；尚不能據此宣告各平台完整驗收。

每個目標平台仍需分別驗證：安裝與啟停、事件收集、短命行程觀察、檔案防竄改、agent 身分判斷、工具攔截、權限不足時的行為、主動處置及復原。CI 現已要求 Windows、macOS、Linux 的原生後端測試均通過。原生處置的驗收證據需對應受測版本與各平台的專用沙盒／虛擬機。

CI 原生測試先驗證實際選到的後端名稱，並要求它具備行程查詢與處置能力。退回不支援的後端會讓驗收失敗，即使其他測試全部通過。Linux 容器也執行這項檢查。

主動封鎖或隔離必須有可觀察的效果與復原紀錄；僅告警、程序發出處置請求或函式正常返回，均不能等同已阻止攻擊。

作業系統拒絕暫停根行程時，處置會回報失敗並停止處理子行程。恢復時會先處理已驗證身分的子行程；任一恢復請求失敗都會記錄失敗並保留處置供重試。容器以模擬拒絕驗證這些回報；各平台的實際 OS 權限與處置效果需另行驗收。

終止處置會核對已列入處置的行程身分，並分開記錄仍存在與無法確認的行程。只有確認這些行程已結束才標記成功。處置範圍是當次取得的行程清單，各平台的行程列舉完整性仍須在原生環境驗證。

以上仍有未完成的跨平台與適應性場景驗收；單次測試全綠或新增標準目錄都不代表整體目標完成。
