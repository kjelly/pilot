# Runbook — `pilot hotfix wazuh-manager-upgrade`：Wazuh manager 受控升級到 4.14.11

## 0. 一句話目標

Wazuh authd 在 4.14.1–4.14.8 並行註冊多個 agent 時，會把 wazuh-db 的 agent 資料列插錯對象（`client.keys` 有、資料表沒有，
#476）；4.14.9 起上游已修正。pilot 的預設 manager 版本是 4.14.1，所以根因修正是把 manager 升級。這個指令把 manager
從 4.14.1 受控升級到 4.14.11，授權與目標版本都由 pilot 的程式決定，不是操作者輸入（沒有旗標；操作者的 vars 檔仍會被載入，但 pilot 固定的值排在最後、優先序最高）。
驗收契約：[wazuh-manager.md](../verification/wazuh-manager.md)（§2「版本與受控升級驗收契約」與 §7）。

## 0.5 目前有效的事實快照

> ⏳ **待 candidate 實機證據（未驗證，不是 PASS）。** 這個變更的 candidate 尚未在 target 實跑；下表的每一格都要等 candidate 綁定的
> `vm-target` 驗收完成後，才可以改寫成真實的 candidate／tree、target 與 verdict 摘要。在那之前，本文件只有契約說明，
> 沒有任何一條操作步驟被宣稱為「已實跑」。

| 項目 | 內容 |
|------|------|
| 目標環境 | ⏳ 待 candidate 實機證據 |
| inventory 當下 host 集合 | ⏳ 待 candidate 實機證據（要用 `ansible-inventory --graph` 讀實際的 `wazuh-manager` group；必須恰好一台） |
| vault／外部 state | ⏳ 待 candidate 實機證據 |
| 對齊決定（spec §2.1 的 A 或 B） | ⏳ 待 candidate 實機證據 |
| 驗收證據 | ⏳ 待 candidate 實機證據（這個變更目前沒有 evidence record） |

## 1. 支援的轉換

| 來源 | 目標 | 入口 |
|------|------|------|
| 4.14.1 | 4.14.9 | 直接以 `ansible-playbook` 帶單次 `-e wazuh_upgrade=true`（既有入口，已有 candidate evidence） |
| 4.14.1 | 4.14.11 | `pilot hotfix wazuh-manager-upgrade`（目標與授權由 pilot 固定帶入） |

這張表與 coordinator 的 `CENTRAL_TRANSITIONS`、spec §2 的表、`group_vars/wazuh-manager.example.yml` 的註解以及 hotfix 的目標常數
必須相同，由 `internal/spec` 的 `TestRegression_WazuhManagerUpgradeTransitionsAgree` 鎖住。表外的組合（4.14.1 到 4.14.10、
4.14.6 或 4.14.9 到 4.14.11、降級）在停機前被 coordinator typed 拒絕，不改動任何東西。agent 側不變：manager 4.14.11 搭配
4.14.1 的 agent 符合「agent 不高於 manager」，不需要同時升級 agent；agent 的升級目標仍只有 4.14.9。

## 2. 它做什麼

1. **唯讀偵測**：以 coordinator 的唯讀動作 `manager-version` 讀 manager 目前的原生版本。已是 4.14.11 就說明「已是目標版本，沒有要做的事」
   並結束（不是錯誤，也不會再跑任何 playbook）；不是 4.14.1 就整次拒絕。讀不到（連不上、coordinator 未安裝、有未完成的 Wazuh 交易、
   回報不是 4.14.x）一律整次拒絕，不做部分動作。
2. **預覽**：對 `playbooks/apply/wazuh-manager-apply.yml` 以 `--check --diff` 帶 pilot 固定的 `-e`（單次升級授權、目標版本
   `wazuh_docker_version=4.14.11`、rsyslog 重送確認）與 stage 跑一次，由 coordinator 做它在預覽階段的判斷（轉換表、登記表、
   reader 資格、容量、Compose 版本一致性），不改動任何東西；canary、image 下載與 provenance 檢查、停機之後的步驟要到套用時才執行，
   仍可能失敗（失敗時 coordinator 會回復）。`--preview-only` 到此為止。
3. **確認**（預設 No；`--force` 略過）後才套用：停止 manager、indexer、dashboard，冷備份全部 persistent volume，只把三個官方 image
   換成 4.14.11，驗證原生版本與資料；任何一步失敗就回復舊版本與舊資料並回報。
4. **事後讀回**：再讀一次 manager 的原生版本，必須是 4.14.11 才算完成；playbook 結束碼 0 但讀回不是 4.14.11 是失敗。

目標版本、單次授權與重送確認三個值寫死在 `internal/hotfix`，沒有任何旗標或答案可以改變。操作者的 vars 檔
（`--force` 會自動採用 `<inventory 目錄>/.vault/main.yaml`）仍會被載入，但 pilot 固定的值（這三個加上 stage 與 `confirm_*`）排在最後、
優先序最高，Ansible 以最後一個 `-e` 為準：vars 檔裡同名的變數改不了它們，`-e` 也高於 inventory 的 group_vars／host_vars。
`wazuh_upgrade` 不在任何 contract 的 `groupVars`、也不在任何 `group_vars` 範例或 playbook 的變數裡
（`TestRegression_WazuhUpgradeAuthorizationIsNeverPersisted`）；vars 檔裡也不該放它。
旗標與 `pilot deploy` 同語意：`--dir`、`-i/--inventory`、`--timeout`、`--limit`（只限縮偵測範圍，必須選中唯一的 manager；
playbook 一律只對那一台跑）、`--stage`、`--staging-attested-within-hours`、`--force`、`--preview-only`。stage 的提示（或 `--stage`）在
第一個 Ansible 偵測呼叫之前決定，被拒絕或取消時什麼都不會執行；指令不會從 manager 的環境 group 推導 stage（與 `wazuh-agent-skew`
相同），所以 staging／prod 主機搭配 `--force` 卻沒帶 `--stage` 時 stage 是 sandbox：唯讀偵測會先跑，接著由 playbook 預覽的 stage
cross-check 在沒有任何 mutation 的情況下拒絕。

### 停機與重送

升級期間中央停止接收與查詢事件。manager 已有主機 rsyslog reader（已啟用，或已停用但保留 queue）時，升級會暫停共用的 rsyslog，
回復後可能重送最近的告警造成重複事件；執行本指令即表示確認這個影響。從未有 reader、只用 legacy container `<syslog_output>` 的 manager
只做版本升級，不會動轉送設定。本指令絕不遷移或變更轉送設定。要改目的地、TLS 或 profile，先完成版本升級，再另跑一般 apply。
指令無法得知 manager 屬於哪一種，所以計畫畫面兩種情況都寫明。

### 逾時（`--timeout`，預設 2h）

`--timeout` 是每次 ansible 呼叫（唯讀偵測、預覽、套用、事後讀回各自計時）的**上限**，不是預期時間。vm-target 上的一次升級約 7 分鐘
（manager 約 8.7 GiB 的 docker volume，冷備份與換 image 在內）；偵測與預覽只要幾秒。正式環境的資料量遠大於此，備份時間隨資料量成長。
逾時會讓 ansible-playbook 被殺，把 coordinator 留在交易中途，之後要依本文 §5 的 break-glass 程序回復，所以預設寧可寬鬆。
資料量特別大時用 `--timeout` 再調高，不要調低。

### 備份不會自動清除

每次升級嘗試（含失敗後回復）在 `/var/backups/pilot/wazuh/central-<owner>` 留下一份完整冷備份，約 9–11 GiB（4.14.1 → 4.14.9 的測試
資料集上的觀察值；4.14.11 尚未量測）。重複嘗試會累積，最終讓停機前的容量檢查拒絕下一次升級；清理規則見 spec §2 的已知限制。

## 3. 前置條件與拒絕

任何一項不成立都在停機前拒絕、不改動任何東西：

- manager 的原生版本是 4.14.1（或已是 4.14.11）。
- manager 登記表沒有版本為 `(null)` 的 agent（從未連線，`unknown retained agent version in manager registry (agent ID <ID>)`）、
  pre-4.14 的 agent，或版本高於目標的 agent。這是被接受的 fail-closed 行為：#476 缺列的 agent 正是這種狀態。移除用
  `docker exec single-node-wazuh.manager-1 /var/ossec/bin/manage_agents -r <ID>`（spec「版本契約細節」，已有原生驗證）。
  「重啟 `wazuh-modulesd` 補回缺列」目前只是開發 VM 上的觀察，尚未以 candidate 在 target 驗證，因此不是這份 runbook 的處理程序。
- 沒有未完成的中央 journal 或 host writer。
- inventory 的 `wazuh-manager` group 恰好一台主機。
- `wazuh_version`（與 wazuh-fim 共用的 release）若在 inventory 設了不同於目標的值，playbook 的版本輸入一致性檢查會拒絕。

## 4. 升級完成後

1. 用設定變更把 `wazuh_docker_version: "4.14.11"` 補進 manager group 的 inventory。沒補的話，之後的一般部署會因降級保護在
   wazuh-manager 被 typed 拒絕（coordinator 看到 4.14.11 對 4.14.1 的組合不在轉換表）。這是設定 PR，不是這個指令的一部分。
2. 驗收看外部行為：manager 的原生版本、三個 image 的版本、`agent_control -i` 回報的 agent 版本（agent 維持 4.14.1）；
   `pilot verify docs/verification/wazuh-manager.md` 的 C1–C3 與 C12。
3. 升級後以並行註冊（例如 20 個同時）確認 wazuh-db 的 agent 資料列不再缺少。

## 5. 被中斷的升級（break-glass）

process 被殺或 runner 被取消會留下 journal，阻止任何一般 run 與這個指令；它們在偵測階段就拒絕並指向這一節。回復只能在部署主機上用
spec 定義的 break-glass 參數（`wazuh_writer_resume_owner`、`wazuh_confirm_previous_operation_stopped=true`、`wazuh_recover=true`）
直接執行 `ansible-playbook`；這些參數不能由 `pilot hotfix` 或 Deploy workflow 傳遞，也不在任何 inventory。回復完成後再重跑一次本指令。

> ⏳ **待 candidate 實機證據。** 回復的實際指令與輸出必須在 candidate 上實跑過才寫進來；在那之前，這一節只有契約，沒有可照做的步驟。

## 6. 驗收計畫（待 candidate 實機證據）

以下每一項都要在 candidate 綁定的 `vm-target`（全新的 4.14.1 manager）上實跑並記錄真實輸出；沒跑過的項目不得寫成 PASS：

- 未帶授權的 4.14.1 → 4.14.11 被 typed 拒絕且不改動任何東西；表外的組合被拒絕；登記表有 `(null)` 版本的 agent 時被拒絕
  （要能觸發的案例）。
- `--preview-only` 不改動任何東西（沒有中央交易 journal 與備份目錄、容器或 Compose 變更；預覽可建立並釋放 writer／lock 與
  `/run` 暫存，這不算改動）。
- 操作者的 vars 檔含敵意值時，實際生效的仍是 pilot 固定的值（以真實 `ansible-playbook` 讀回有效值；這一項在本機測試已有真實
  Ansible 的 oracle，仍要在 candidate 上以 `--force` 自動採用的 `.vault/main.yaml` 再驗一次）。
- 真正的升級（含 `--check --diff`、套用、驗收、冪等第二次 `changed=0`）；以固定參數重跑 hotfix 得到「已是目標版本」；
  `agent_control -i` 確認 agent 與 manager 版本。
- 並行註冊 20 個，資料列不缺。
- 失敗回復與被中斷的升級（本節 5）。

尚未涵蓋、之後才有證據的限制：4.14.11 的冷備份大小、真實環境（非 vm-target）的 rsyslog reader 組合、Deploy workflow 的實際入口
（`operation=hotfix` 對這個子指令名稱的 preview 與 staging gate，在部署設定 repo 端）。
