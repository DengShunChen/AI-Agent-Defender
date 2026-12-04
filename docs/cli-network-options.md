# 網路命令選項判讀與驗證

更新：2026-12-04。`SHELL-007` 由不分大小寫的上傳正規式改為有界的 curl／wget 選項判讀。目的為修正實際語法誤擋與漏檢；既有污點、DLP、目的地、其他 shell 規則及政策門檻仍各自適用。

## 已修正

- curl `-f` 是下載失敗控制，`-F` 才是表單傳輸；wget `-T` 是逾時。不同工具與大小寫分開處理。
- 逐一處理已知選項的值及群組短選項，例如 `-sSTfake.txt` 仍辨識上傳；Header、URL、輸出檔名內的 `-T`／`-F` 不當成新選項。
- curl `--data*`、`--form*`、`--upload-file`、`--json`、`--url-query`、Header `@file`，以及 wget post／body 選項列入傳輸意圖。這代表需要檢查的資料傳送，不單憑此證明已外洩。
- 詞彙分析保留運算子是否被引號／反斜線包住；字面 `>`、`;` 等不再吃掉後續真實上傳選項。真正重導向先移除，再分析選項值的數量。
- 保留 URL fragment、換行續接及引號串接。原生 Windows 路徑先採保守簽名與審核，避免直接套 POSIX 規則吃掉反斜線；掃描上限先於 Windows 路徑搜尋，避免先進行高成本掃描。

## 拒絕推定安全的邊界

命令最多 65,536 字元、2048 token。未知選項不猜參數數量；缺值、未閉合引號、變數／反引號及不完整語法需要審核。wget `-e`／`--execute` 行內設定也需要審核。`SHELL-013` 說明無法完成判讀，分數為零；審核需求本身不偽造攻擊風險分數，在 permissive 下也不能自動放行。

這不是完整 shell AST，也不實作變數展開、任意巢狀 interpreter、alias、here-document 或 cmd.exe／PowerShell 的完整語義。嵌入 interpreter 等仍有保守簽名；沒有 `SHELL-007` finding 不代表命令安全。合法路徑 metadata 中的單引號不獨自觸發 shell 語法審核。

沒有清除 taint、調高門檻或加入 TAINT-003 免責名單。170 次快速正常呼叫仍有 111 硬封鎖、5 審核；分時對照仍有 64 硬封鎖、5 審核。其中包含保守政策帶來的中斷，不能全稱為本次語法誤判。

## 審查與沙盒證據

- [Codex 可用性建議](reviews/codex-taint-usability-20261204.txt)：保留污點防線，優先修正選項判讀。
- [Codex 解析器審查](reviews/codex-cli-options-20261204.txt)：指出引號運算子漏檢、Windows wget 逾時誤判與上限前的平方掃描；已修正並補測。
- [Gemini 部分紅隊建議](reviews/gemini-cli-options-partial-20261204.txt)：取得假資料測試字串後 60 秒逾時，僅列部分輸出，不算完成審查。Claude 本輪未參與。
- [修補前測試](validation/pytest-cli-options-before-20261204.txt)：19 failed、565 passed、1 skipped。另有 [引號運算子漏檢重現](validation/cli-quoted-operator-before-20261204.txt)，只執行解析函式，未真正呼叫 curl。
- [解析器完成後測試](validation/pytest-cli-options-20261204.txt)：613 passed、1 skipped。後續加上 Ollama 請求預算測試後，完整測試為 [625 passed、1 skipped](validation/pytest-inkling-20261204.txt)。
- [固定情境與正常流程重播](validation/metrics-cli-options-20261204.json)：97 硬封鎖、17 審核、6 僅偵測；停用 SwarmGuard 對照 30/120 情境符合預期。這不是未知攻擊的攔截率。

測試全部在斷網、唯讀、非 root 容器內執行。argv 對照測試在容器內以 `/bin/sh` shell function 捕捉參數，使用現有 Python interpreter 讀取暫存 stub，沒有執行真正 curl 或網路傳輸。最初嘗試把 stub 當執行檔時遇到 tmpfs 的 noexec，測試改用上述方式；沒有放寬容器隔離或掛載權限。

選項參考：[curl 官方手冊](https://curl.se/docs/manpage.html)、[GNU Wget 官方手冊](https://www.gnu.org/software/wget/manual/wget.html)。支援清單為本專案的有限子集，不宣稱完整實作所有版本選項。
