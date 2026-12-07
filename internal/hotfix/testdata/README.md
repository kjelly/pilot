# internal/hotfix/testdata：每個 fixture 的來源

這些檔案是解析器與 CLI 測試吃的 Ansible 輸出。能原樣擷取的都是真實輸出，不是手寫的猜測格式（AGENTS.md §5.6）；
唯一不是原樣擷取的一個檔案，來源寫在下面。檔案內容不重新排版（`.gitattributes` 對這個目錄關閉 whitespace 檢查，
PLAY RECAP 行尾的空白與結尾的空行是原始輸出的一部分）。

## `pilot hotfix wazuh-manager-upgrade`（issue #488）

| 檔案 | 來源 |
|------|------|
| `ansible-adhoc-manager-version.json` | **真實擷取**：在 vm-target 的真實 Wazuh 4.14.1 manager 上，以 candidate commit 的 coordinator 實際執行的輸出（2026-12-02）。指令是 `ansible -b -m ansible.builtin.command -a "/usr/local/sbin/pilot-wazuh-transaction manager-version"`，callback 是 `ansible.posix.json`（與 hotfix 觀察用的環境變數相同）。已去識別：主機名改為 `mgr-1`。 |
| `ansible-coordinator-refusal.txt` | **真實擷取**：同一台 manager 上，`wazuh-manager-apply.yml` 在 coordinator 拒絕沒有授權的 4.14.1 → 4.14.11 時的輸出節錄（2026-12-02）：從「Disclose the typed coordinator refusal…」任務印出的 `Wazuh coordinator refusal: central refused: …` 訊息起，到後面真實的 FAILED 與 PLAY RECAP。已去識別：主機名與路徑。 |
| `ansible-adhoc-manager-version-refused.json` | **組合**：真實的 `ansible.posix.json` ad-hoc callback 結構（對本機測試主機執行一個失敗的指令、結束碼 1 得到的真實輸出），指令印出的是 coordinator 的 typed 拒絕 JSON 形狀 `{"error": …, "error_kind": "refused"}`。訊息文字取自 coordinator 原始碼 `Transaction.idle()` 的固定字面值，**不是**在真實 manager 上擷取的；形狀與 `ansible-failed-typed-refusal.txt` 的真實擷取一致。 |
| `ansible-adhoc-unreachable.json` | 真實的 Ansible 輸出：對一個連線被拒絕的本機測試主機（loopback，不是 Wazuh manager）執行同一個 ad-hoc 指令。 |
| `ansible-adhoc-no-hosts.json` | 真實的 Ansible 輸出：ad-hoc 指令的主機樣式沒有比對到任何主機（`No hosts matched`）。 |
| `ansible-version-only-outcome-upgraded.txt`、`ansible-version-only-outcome-already-target.txt`、`ansible-version-only-outcome-planned-upgrade.txt` | **真實的 Ansible 渲染，不是 VM 擷取**：用真實的 `ansible-playbook`（`--check --diff` 用於 planned-upgrade）執行 `wazuh-manager-apply.yml` 的「Disclose the version-only outcome for the hotfix」task（逐字複製），輸入是 coordinator 結果的 stand-in（`outcome`、`source`、`version` 三個欄位的 JSON），所以 marker 那一行是 Ansible 對 production 範本的真實渲染；coordinator 本身的真實輸出不在這裡（Docker 模型跑不了真的升級，VM 擷取由 target run 負責）。 |
| `ansible-recap-manager.txt`、`ansible-recap-no-hosts.txt` | 真實的 `ansible-playbook` 輸出：對本機測試 inventory 跑一個最小 playbook，一次主機被處理、一次 `skipping: no hosts matched`（結束碼 0 但 PLAY RECAP 沒有主機）。 |

## `pilot hotfix wazuh-agent-skew`

`ansible-debug-markers.txt`、`ansible-failed-typed-refusal.txt` 是那個 hotfix 的真實擷取，見它的測試與
`docs/verification/wazuh-fim-agent-skew-hotfix.md`。

## `pilot hotfix wazuh-manager-migrate`

| 檔案 | 來源 |
|------|------|
| `migrate-run-markers.txt` | **真實擷取**：`wazuh-manager-migrate-hotfix.yml` 在 vm-target 三台全新 VM（Ubuntu 24.04：來源 manager、目標 docker host、一個 agent）上成功套用的 `ansible-playbook` 輸出，節錄四個 `PILOT_MIGRATE_*` 的 debug 區塊與最後的 PLAY RECAP（2026-12-07；主機名稱是拋棄式 VM，沒有秘密或位址）。 |
