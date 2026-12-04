# 技術控制報告與證據邊界

2026-12-04 接手修正：報告對照 OWASP LLM 2025、OWASP Agentic 2026 與 MITRE ATLAS 的專案控制項，不等同認證或全部未知攻擊防護。

## 判定

- 設定檢查的 PASS 只保存在 `posture_status`。沒有適用行為證據時，控制項不會因此成為 PASS；仍保留 WARN／FAIL 設定問題。
- 攔截、人工核准、脫敏後交付、僅偵測和漏失分開計算。脫敏／僅偵測不等同阻止工具執行。
- 適用證據顯示漏失或必要不變條件失敗時，控制項 FAIL；已知正常操作遭硬封鎖則至少 WARN，不再只寫備註。
- 尚未測試、不適用和設定問題分開呈現；通過比例的分母仍僅包含報告中的 PASS／WARN／FAIL，不能當作全標準完成率。

## 政策範圍

整合報告先以目前 `active_profile` 篩選每一套測試的結果，不借用輸入檔的預設 profile。adaptive sweep 保留各 profile 的原始成績；同一情境的重複執行取最差結果，不把多個 profile 的通過次數累加。直接建立未指定 profile 的歷史標準報告也採最差結果，不能當成某一部署 profile 的驗證。

目前 metrics 會記錄 swarm、prompt 及 adaptive 的測試 profile。未記錄 profile 的舊報告，在部署整合報告中列為來源不明、排除歸屬；原檔不修改，也不推定它使用 balanced。尚無 profile 標記的舊 victim 報告亦如此。

來源列出 `tested_profiles`，各標準報告列出 `evidence_profile`，排除數量寫入 `evidence_notes`。即使 profile 同名，仍不證明目前部署與測試時的政策內容、軟體版本、工具路由及隔離設定相同；目前沒有這些部署等價性證明。

## 來源與精準度

每份輸入只讀取一次，解析與 SHA-256 使用同一份 bytes；相同內容的重複檔案不重複計算。雜湊只識別輸入內容，不是簽章，也不證明檔案確實由沙盒產生。提供者仍須保存執行日誌、映像識別和適用設定。

誤擋依同份報告中實際記錄的規則／類別歸屬；無法對應的誤擋按框架列在 `evidence_notes`，不能無聲消失。新解析器只接受真正的布林 True 表示測試達標，不會把字串 `"false"` 當成成功。

## 使用

先透過原有斷網容器 runner 取得最新記錄：

```bash
deploy/sandbox/run_redteam.sh metrics
```

使用 `aegis compliance --profile balanced --evidence <metrics.json> --json-out` 可建立指定 profile 報告。其他 profile 也只採各自的適用測試結果；目前 API 的報告重跑僅檢查設定，不自行啟動攻擊或匯入本機任意檔案。

本輪回歸涵蓋未驗證 PASS、profile 混用／缺失、重複證據、誤擋、未知規則、布林型別，以及 API／CLI 接線。所有相關測試與指標重播都在斷網、唯讀根目錄、非 root、無主機掛載的 Docker 容器內進行。

## 國內外治理稽核目錄

新增 `tw_cyber_governance`，以[數位發展部公布的分級辦法](https://law.moda.gov.tw/LawContent.aspx?id=FL089966)作為第3條／第11條的治理覆核來源；版本為該頁所列 2026-01-07 修正，2026-12-04 檢索。五項 TW 識別碼是本專案的覆核項目，不是官方控制編號，亦不是附表十全部措施清單。法定適用性、責任等級與系統防護需求等級仍須權責人員依正式文件確認。

新增 `nist_csf_2`，以 [NIST CSWP 29](https://doi.org/10.6028/NIST.CSWP.29) 的六大功能建立治理覆核，包含人工應提供的資料，不聲稱完成所有 CSF Core 子類別。來源版本為 2.0，2024-02-26 發布，2026-12-04 檢索。ISO/IEC 27001 的既有環境檢查仍使用原有介面，不能用此報告代替完整 ISMS 稽核。

這兩類治理項目保持 `MANUAL`，連結的部分技術設定即使正常也不會自動變成 PASS；已知技術失敗仍顯示 FAIL。每項 `manual_requirements` 同時放入報告 notes，供現有 SOC 控制表檢視。可用 `aegis compliance --standard tw_cyber_governance --json-out` 或 `--standard nist_csf_2` 取得個別報告。

稽核過程不即時連線下載法規或標準；目錄是可追溯的本機版本。法規、標準或適用環境變更後應重新核對來源並保留版本紀錄。完整系統驗收範圍見 [system-acceptance.md](system-acceptance.md)。
