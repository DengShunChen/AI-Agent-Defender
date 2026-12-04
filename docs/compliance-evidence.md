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

來源列出 `tested_profiles`，各標準報告列出 `evidence_profile`，排除數量寫入 `evidence_notes`。新 metrics 另記錄套件版本、套件內 Python 源碼清單的 SHA-256，以及隨附預設政策檔的 SHA-256。報告保留這些測試來源指紋，舊資料仍可讀取。指紋供比較測試快照，沒有包含部署當下的政策覆寫、工具路由與隔離設定。

事件帳本的 `LOG-INTEGRITY` 檢查會列出完整異常數與各類數量。遇到未入帳事件時，另外列出原始事件中的 UTC 時間範圍、無法解析的時間筆數及首筆帳本時間。未入帳事件的時間只供對照部署和服務紀錄，仍需獨立證據確認寫入來源。

事件清除與到期封存在同一筆資料庫寫入交易內，先檢查帳本完整性。驗證失敗會保留事件、會話與核准紀錄，也不建立新的封存檔或刪除紀錄。管理 API 會回傳 HTTP 409。

新封存紀錄會在 HMAC 帳本內保存實際移除的事件序號。只有截止序號的歷史封存紀錄仍可讀取，但整體稽核會提示其無法逐筆確認。管理員可對本機或已還原的封存目錄執行 `aegis verify-event-archives --db <資料庫> --archive-dir <封存目錄>`。指令唯讀驗證帳本，並以已驗證紀錄中的檔名與 SHA-256 核對指定目錄，個別回報缺失、無法讀取或摘要不符。自動帳本監看維持原有的資料庫檢查頻率。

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
## 國內外資安標準稽核入口

目前標準目錄包含台灣分級辦法第3／11條治理檢核、NIST CSF 2.0 六大功能，以及 OWASP LLM 2025、OWASP Agentic 2026、MITRE ATLAS 技術風險對照。ISO/IEC 27001 的既有環境檢查使用獨立稽核入口。

SOC 主控台的「AI 資安標準」可檢視檢查項目與重跑部署設定稽核。完整沙盒證據與報告使用：

```bash
bash deploy/sandbox/run_redteam.sh compliance --json-out
```

只查看特定框架可加上 `--standard tw_cyber_governance` 或 `--standard nist_csf_2`。API 提供 `GET /api/compliance/standards`、`GET /api/compliance/report` 與 `POST /api/compliance/report/run`，沿用管理員驗證。標準目錄列出來源、版本、檢索日期、範圍及需人工證據的控制數。

2026-12-04 本機完整稽核保存於 `redteam-runs/compliance-20261204T144339.json`。台灣 5 項中有 4 項待人工覆核、1 項技術失敗；NIST 6 項中有 4 項待人工覆核、2 項技術失敗。失敗來自事件帳本的 1,306 筆歷史未入帳事件。此範圍涵蓋部分技術控制與治理證據要求，完整附表十措施、全部 CSF 子類別及組織認證仍需進一步評估。
