# Runbook — `pilot hotfix wazuh-manager-migrate`：把 Wazuh manager 從 A 主機搬到 B 主機

## 0. 一句話目標

把單節點 Docker 的 Wazuh（manager、indexer、dashboard 三個容器與它們全部的 persistent volume）從主機 A 搬到主機 B。服務會中斷，
但 A 在停機那一刻持有的資料在 B 上逐位元組等價，A 上的原始資料全程不被修改、搬完後保留。agent 沿用原本的 `client.keys`，不重新註冊。
驗收契約：[wazuh-manager-migrate-hotfix.md](../verification/wazuh-manager-migrate-hotfix.md)。

## 0.5 目前有效的事實快照

| 項目 | 內容 |
|------|------|
| 目標環境 | `pilot vm-target topology`，[wazuh-manager-migrate-topology.yaml](../topologies/wazuh-manager-migrate-topology.yaml)：來源 manager（Ubuntu 24.04，9216 MiB）、目標 docker 主機（Ubuntu 24.04，9216 MiB）、一個 `wazuh-fim` agent |
| inventory 當下 host 集合 | `wazuh-manager` group 必須**恰好一台**且就是 `--from`；`--to` 必須在 `docker` group、不在 `wazuh-manager` group。以 `ansible-inventory -i <inventory> --graph` 讀到的事實為準，指令不猜哪一台是哪一台 |
| vault／外部 state | 沒有秘密：暫時的 ssh 金鑰在本次 run 內才產生、結束就刪除，不進任何檔案或紀錄 |
| 對齊決定（spec §2.1 的 A 或 B） | A：使用 spec 提到的 group 都存在的拓樸，不改 spec |
| 驗收證據 | 目前有效的 candidate、tested tree、各步驟與驗收結果、各失敗路徑與未涵蓋範圍，以 [docs/evidence/wazuh-manager-migrate-hotfix/LATEST.md](../evidence/wazuh-manager-migrate-hotfix/LATEST.md) 為準（本頁 §6 是摘要） |

## 1. 指令

```bash
pilot hotfix wazuh-manager-migrate --from <A 的 inventory 名稱> --to <B 的 inventory 名稱>
```

旗標與 `pilot deploy` 相同語意：`--dir`、`-i/--inventory`、`--timeout`、`--stage`、`--staging-attested-within-hours`、`--force`、`--preview-only`。
`--from`、`--to` 必填。**沒有 `--limit`**：來源與目標由 `--from`／`--to` 指定。`--timeout` 預設 3h（每次 ansible 呼叫各自獨立計時），這是上限不是預期時間：
冷備份、傳輸與還原隨資料量成長；實測一個剛部署完的 stack 就有約 7.4 GB（`wazuh_queue` volume），正式環境更大。逾時會殺掉 ansible-playbook 並留下
writer marker 與暫時金鑰（見 §5.3），所以預設寧可寬鬆。

流程：唯讀偵測 → 印計畫（含「停機期間 agent 的事件不在保證內」） → 確認（預設 No） → 套用 → 驗收 C1–C13（缺列、skip、not_applicable 都不算通過）。

## 2. 它做什麼（套用的順序就是保證）

1. **Play A（A 與 B，唯讀，`any_errors_fatal`）**：在任何變更之前做完所有拒絕：來源沒有搬走過、inventory 形狀、平台、版本、三個容器、writer、主機 rsyslog reader、
   B 全新且有空間且連接埠空閒、stage／confirm、環境 group cross-check、prod attestation、確認過的版本。任何一台失敗，整次在 Play B 之前結束。
2. **Play B（順序即保證）**：
   ① 兩台各取得 host-wide Wazuh writer；② A 產生本次 run 才存在的 ed25519 金鑰，B 的 `authorized_keys` 加一行
   `restrict,from="<A 位址>",command="tar -xpf - -C <staging> --no-same-owner"`，並用「空封存」探測 A 連得到 B（B 的 host key 由 controller 讀出來釘進 A 的暫時
   known_hosts，沒有 first-use trust）；③ B 先 pull 三個 image 並要求 image ID 與 A 相同（A 還在跑，沒有停機）；
   ④ `stop-source` 在 writer 之下、**第一個變更之前**重讀操作者確認過的 A 的狀態並逐項比對（原生版本、三個容器各自的 image 身分、沒有主機 rsyslog reader、沒有 `migrated-away.json`，再加上冷備份容量），任何一項不同就以 `its state changed after the plan was shown`（reader 與 `migrated-away.json` 用既有的拒絕文字）拒絕，A 完全沒有被動；通過之後才記錄 restart policy 到 journal、改成 `no`，**依序**停 A 的 manager、dashboard，等 indexer 的 `wazuh-alerts-*` 文件數穩定，記錄文件數與 agent 清單，再停 indexer；
   ⑤ 在 A 做冷備份：每個 volume 與 `/opt/pilot/wazuh-docker` 一個 tar（`--acls --xattrs --numeric-owner --sparse`）加一份逐檔清單（型態、大小、mode、uid、gid、sha256）；
   ⑥ 傳到 B，B 驗證每個檔案的 sha256；⑦ B 還原並逐檔與 A 的清單比對（不符一筆就失敗），啟動三個容器；
   ⑧ B 驗證：原生版本等於 A 的、`central-verify`、`client.keys` sha256、agent 登記數、文件數不小於停機時的數字；
   ⑨ **切換點**：寫下 `migrated-away.json`（A 的三個容器的 `restart=no` 在停機當下 ④ 就已經設好並讀回確認，這裡只驗證它）；這個檔案是「切換發生了」唯一的事實，在它之後任何失敗都**不會**再啟動 A。
3. **Play C（agent）**：對 `wazuh-fim` group 中 `/etc/hosts` 的 `wazuh-manager` 別名指向 A 位址的 agent，把別名改指 B 並重啟 `wazuh-agent`；等切換前在 A 上為
   Active 的 agent 在 B 變成 Active。別名改不動、重啟失敗或連不上的 agent，整次 run 會失敗（即使它自己讀了新的 `/etc/hosts` 重新連上 B）。
   重啟之前，每台被切換的 agent 先取得自己的 host-wide writer claim（`component=agent`），經 `wazuh-transaction.py agent-start-budget-ensure` 裝好 `wazuh-agent.service` 的啟動預算 drop-in（wazuh-fim spec C12、Issue #475），重啟後釋放這個 claim：在 #475 之前部署的 agent 沒有這個 drop-in，重啟會落在 upstream 的 `TimeoutSec=45`，啟動較慢的 agent 就會被記成「搬移失敗」。取不到 claim（這台 agent 上另一個 Wazuh 作業正在進行）或裝不了預算的 agent，**不會被重啟**，結果標為 failed，整次 run 失敗並指名它；資料已在 B，A 維持停止。drop-in 不會在 rollback 或之後的 decommission 移除（與 wazuh-fim 相同）。

失敗處理是**順序與證明的承諾，不是 rollback**。停機當下 A 的三個容器的 restart policy 先記進 journal 再全部改成 `no`（官方 compose 是 `always`，不改的話冷備份期間
docker 重啟會把停掉的 A 帶回來）。run 失敗時 rescue 在當下重新讀 A 上的 `migrated-away.json` 決定切換有沒有發生（讀不到就是「不知道」，什麼都不做）：

- 沒有這個檔案：先移除 B 的容器並證明一個都不剩 → 再重新啟動 A 並證明三個容器都在 running、manager 回應、indexer 至少 yellow、restart policy 依 journal 還原（`resume-source`，證明之後才刪
  A 上這次的冷備份與 journal）→ 最後清除 B 上這次建立的東西（連同 B 的 journal，`cleanup-target`），並釋放兩台的 writer。任何一步沒被證明（回傳碼加 helper 自己的回答），後面的步驟都不做，
  兩台的 writer claim 保留；journal 只在它對應的步驟被證明時才會被刪（A 的在 `resume-source`、B 的在 `cleanup-target`），所以沒被證明的步驟留下的 journal 還在，
  而 A 的 journal 是三個容器**原本 restart policy 的唯一記錄**（`stop-source` 先把原值寫進去才改成 `no`）；
- 有這個檔案：A 維持停止，B 是資料持有者，輸出指名哪些 agent 沒切換；不做任何切換前的回復。

rescue 只印一行 `PILOT_MIGRATE_RESCUE cutover=… target_stopped=… source_resumed=… target_cleaned=… claims_kept=…`，指令據此說明兩台主機的狀態（見 §5.4）。

## 3. 前置條件與拒絕

全部在停機之前拒絕並指名原因：

- `wazuh-manager` group 不是恰好一台、或那一台不是 `--from`；`--to` 不在 `docker` group、已在 `wazuh-manager` group、或與 `--from` 相同；
- A 已有 `migrated-away.json`（已經搬走過）；原生版本讀不到或不是 `4.14.x`；有 writer 或未完成 journal；三個容器不齊；有主機 rsyslog reader（v1 不支援）；
  A 沒有足夠的空間放冷備份（大小 × 1.2 + 1 GiB，在 Play A 判斷，停機前在 writer 之下再判斷一次，不夠就在任何變更之前拒絕）；
  登記表有版本 `(null)` 的 agent；
- B 有任何 Wazuh 中央元件的痕跡（容器、volume、`/opt/pilot/wazuh-docker`、journal、staging）；OS family 或架構與 A 不同；容量不足（大小 × 1.2 + 1 GiB）；
  連接埠 1514、1515、55000 已被占用；B 的 sshd 不允許 root 以金鑰登入；
- stage 與環境 group 不一致、缺 staging／prod 確認或 attestation。
- 來源的版本在計畫顯示之後變了：Play A 以 `its state changed after the plan was shown` 拒絕（操作者確認的版本由指令以 `-e pilot_migrate_confirmed_version=<版本>` 排在 vars 檔之後帶入，vars 檔取代不了它），沒有變更任何東西，重新執行 `pilot hotfix wazuh-manager-migrate` 重新計畫與確認。
- 來源的狀態在 Play A 之後、**writer claim 之後**才變了（例如受支援的 manager 升級剛好在這段時間完成，或三個容器之一的 image 被換掉，或新出現主機 rsyslog reader）：`stop-source` 在持有 claim 的 helper 裡、第一個變更之前重讀並比對，同一句 typed 文字 `its state changed after the plan was shown` 加上現在的值與確認的值，後面接 `Nothing on the source was changed`；A 沒有被停、沒有寫 journal、沒有改 restart policy，rescue 走 §5.1 的順序（見 §5.4「A 從未停止的 rescue」）。重新執行 `pilot hotfix wazuh-manager-migrate`。這個比對是 Play A 那一道的第二道，不是它的替代：兩者讀的是同一份確認過的值。B 端的版本比對（Play B 的 ⑧）保留，是最後一道，只在停機與還原之後才拒絕。

**image 身分是在 Play B 的步驟 ③ 比對 B 實際 pull 後的 ID**，不是 Play A 的唯讀判定；不同時整次在停止 A 之前結束，A 沒有被停過。同一組身分（Play A 記錄的 `ref=image_id` 字串，`pull-images` 與 `stop-source` 讀同一個字串）也在 `stop-source` 拿來與 A 此刻三個容器實際跑的 `Config.Image` 與 `Image` 比對：A 的 image 在 Play A 之後被換掉，B 拉到的就不是 A 現在跑的。

## 4. 搬完之後（操作者要做的）

1. **把 inventory 的 `wazuh-manager` group 從 A 換成 B。** 指令不修改 inventory。換之前**不要**對 A 跑 `pilot deploy`：`wazuh-manager-apply.yml` 看到 A 上的
   `migrated-away.json` 會直接拒絕（split-brain gate），訊息指向這一節。若 A 真的又要當 manager，手動刪掉那個檔案。
2. 不在 `wazuh-fim` group 的消費者（直連 A 位址的 dashboard 書籤、外部整合、log forwarder）不會被這個指令改動，要自行檢查。
3. A 的資料與冷備份（`/var/backups/pilot/wazuh/migrate-out-*`）保留作為回復點；確認 B 穩定後再自行清除。
4. 驗收看外部行為：`pilot verify docs/verification/wazuh-manager-migrate-hotfix.md -l <B>` 與 `-l <A>`（每一列依自己主機 marker 的 `role` 判斷是否適用，見 spec §2）。

## 5. 被中斷或失敗時

### 5.1 切換點之前失敗（Play A 拒絕、或 Play B 前段失敗）

A 的資料從未被修改。rescue 先移除 B 的容器並證明已無，再重新啟動 A 並證明回復，之後才清除 B（見 §2 與 §5.4）。下表是在拋棄式 VM 上製造過並讀回狀態的失敗案例；前三列是先前 candidate 的 dev-level 觀察（image ID 那一列在目前 candidate 也實跑過），最後一列在目前 candidate 上實跑。現行 rescue 的順序與逐步證明由 §2、§5.4 說明，並由本機的真實 `ansible-playbook` 測試鎖住；
每個 candidate 在 VM 上實際涵蓋了哪些失敗路徑、哪些只是推論，只以 [evidence](../evidence/wazuh-manager-migrate-hotfix/LATEST.md) 為準：

| 製造的狀態 | 結果 |
|------|------|
| B 已有 `single-node` 的 volume | Play A 拒絕：`the target already has Wazuh central volumes`；A 的 3 個容器沒被動 |
| A 有 writer marker | Play A 拒絕：`active Wazuh writer prevents a stable external read`；`Stop the source stack` 任務從沒執行 |
| B 取得的 image ID 與 A 不同（在 B 的 PATH 前面放一個改寫 `docker image inspect` 的 wrapper） | 步驟 ③ 拒絕：`the image the target obtains is not the image the source runs`；A 沒被停，B、金鑰、journal 都清乾淨 |
| B 收到的檔案被改一個 byte（B 的 PATH 前面放一個 `tar` wrapper：真實 `tar` 收完之後，翻轉最小的 `vol-*.tar` 中間的一個 byte） | `stage-verify` 拒絕：`a staged file does not match its checksum (vol-single-node_wazuh_var_multigroups.tar)`（要從 Ansible 的輸出讀，指令的摘要不顯示原因）；B 沒有執行 `restore`，rescue 全部 `yes`：A 重新啟動、restart policy 讀回原值，A 上沒有留下冷備份與 journal，B 的 staging、金鑰、journal 與 writer claim 都收乾淨，agent 不變。這是「在 B 上被改動的檔案」，不是傳輸途中的錯誤（途中的錯誤會被 ssh 自己的完整性檢查在 `tar` 之前擋下） |

### 5.2 切換點之後失敗（agent 切換）

A 維持停止、B 是資料持有者。開發階段在全新 VM 上觀察過（dev-level，先前的 candidate，不是目前 candidate 的驗收）：把 agent 的 `wazuh-agent` unit 設為 masked，alias 已改但重啟失敗：run 結束碼 2，
訊息 `The data is on wmg-b and wmg-a stays stopped.  The manager alias of wmg-agent could not be moved to wmg-b`，A 的容器沒有被啟動。這個案例修正前會讓 run 回報成功（agent 自己重連到 B，見 §7 第 4 點）。
修好那台 agent 後，因為 inventory 之後會指向 B，用一般的 `pilot deploy`（`wazuh-fim`）就會把別名收斂到 B。

切換點之後的善後（清 journal、移除暫時金鑰、釋放 writer claim）是 bookkeeping，**不會改變一次已完成搬移的結果**：這三件事任何一件失敗或那台主機連不上，都不會讓 run 進入 rescue、
也不會阻止 agent 切換；agent 的那一段（Play C）只在「Play B 證明搬移已完成（切換點之後）」時才會動 agent，Play B 提前結束或被截斷時它拒絕並指名原因（連不上的主機不會讓下一段在沒有搬移的情況下改 agent 的別名）。
善後沒做完的項目由 `PILOT_MIGRATE_CLEANUP` 一行如實回報（見 §5.4），最後的失敗訊息指名那台主機與要手動做的事：那台主機的 claim 還在，會拒絕其他 Wazuh writer，直到釋放為止。
**不要**因為這個失敗重跑整個指令：搬移已完成，重跑會被 Play A 拒絕（來源已有 `migrated-away.json`）。

### 5.3 手動收尾：controller 被殺或逾時，或回復沒有全部證實

ansible-playbook 被殺時，`always` 區段不會執行：writer marker、B 上的暫時金鑰（`authorized_keys` 裡含 `pilot-wazuh-migrate` 的那一行與 `/var/backups/pilot/wazuh/migrate-key-*`）與 journal
（`migration-active.json`）會留著，之後的偵測會拒絕。rescue 沒有證實回復（§5.4）時也是同一份殘留：claim 保留，沒被證明的步驟對應的 journal 也還在。回復步驟（在 A 與 B 上以 root）：

1. **先確認 B 沒有在執行 manager**，再看 A：B 上 `docker ps -a` 看 compose project `single-node` 有沒有容器（有就**不要**啟動 A）；A 上 `docker ps -a` 看三個容器。
   若 A 的 `migrated-away.json` 存在，切換點已過，**不要**啟動 A、A 維持 restart policy `no`（跳過步驟 2–4，只做步驟 5、6 處理 `left` 的項目）；否則 A 的資料沒被改過，可以回來。
   切換點之前（A 沒有 `migrated-away.json`）而 B 上還有 `single-node` 的容器（rescue 沒能移除它們）：B 是沒有完成的半成品，A 的資料才是權威，先在 B 上 `docker rm -f single-node-wazuh.manager-1 single-node-wazuh.indexer-1 single-node-wazuh.dashboard-1`，
   再用 `docker ps -aq | wc -l` 證明 B 上一個容器都不剩（0），之後才往下做；容器還在時既不能啟動 A，步驟 5 也移除不了 B 的 volume。
2. **啟動 A 之前先讀 A 的 journal，記下三個容器原本的 restart policy。** `stop-source` 把它們改成 `no`，原值只存在 A 的 `/var/backups/pilot/wazuh/migration-active.json` 的 `policies`：
   ```bash
   python3 -c 'import json; j = json.load(open("/var/backups/pilot/wazuh/migration-active.json")); print(j.get("role"), j.get("owner")); print(json.dumps(j.get("policies"), indent=1, sort_keys=True))'
   ```
   `role` 要是 `source`，`policies` 要剛好有 `manager`、`indexer`、`dashboard` 三個 key（缺任何一個就依步驟 4 處理，不要只還原記得到的那幾個），值是 `docker update --restart=` 接受的字串（`always`、`unless-stopped`、`on-failure:3`……）。
3. **啟動 A（依 indexer → manager → dashboard 的順序）並還原 restart policy，讀回確認：**
   ```bash
   docker start single-node-wazuh.indexer-1     # 等 indexer 的 _cluster/health 至少是 yellow 後再啟動下一個
   docker start single-node-wazuh.manager-1
   docker start single-node-wazuh.dashboard-1
   docker update --restart=<manager 的原值> single-node-wazuh.manager-1
   docker update --restart=<indexer 的原值> single-node-wazuh.indexer-1
   docker update --restart=<dashboard 的原值> single-node-wazuh.dashboard-1
   docker inspect -f '{{.Name}} {{.HostConfig.RestartPolicy.Name}} {{.State.Running}}' single-node-wazuh.manager-1 single-node-wazuh.indexer-1 single-node-wazuh.dashboard-1
   ```
   讀回的 policy 要等於記下的原值（`on-failure:3` 讀回的名稱是 `on-failure`，次數在 `.HostConfig.RestartPolicy.MaximumRetryCount`）、三個都是 `true`。**policy 沒有還原並讀回確認之前不要刪 journal**：
   容器被啟動但 policy 還是 `no` 時，A 在 docker 或主機重啟之後不會自己回來。
4. **journal 損毀、讀不到或記得不完整**（步驟 2 的指令報錯、JSON 壞掉、不是物件、`policies` 缺任何一個容器的原值）：journal 讀不到、不是合法 JSON 或不是物件時，`resume-source`、`stop-target`、`clear-journal` 一律拒絕；來源的 journal 少了任何一個容器的 policy 時，`resume-source` 在啟動任何容器之前拒絕（journal 與冷備份都保留）。寧可停著，也不在沒有原值時猜，所以只能手動：
   先保留一份 `cp -p /var/backups/pilot/wazuh/migration-active.json /root/migration-active.json.bak`，原值改從 A 上沒被修改過的 compose 宣告取得（A 的 compose root 全程不被修改）：
   ```bash
   grep -n 'restart:' /opt/pilot/wazuh-docker/wazuh-docker-4.14.*/single-node/*.yml
   ```
   每個 service 宣告什麼就是什麼；沒有宣告 `restart:` 的 service，docker 的預設就是 `no`。這條指令已在 vm-target 上對 A 的 compose 實跑（三個 service 都宣告 `restart: always`）；看不到宣告、
   或對不上時，**不要猜**：把容器留在 `no`（A 重開機後要手動 `docker start`），記下這件事，之後再決定原值。
5. 刪掉含 `pilot-wazuh-migrate` 的 `authorized_keys` 行與 `migrate-key-*` 檔案；對 B 的半成品（切換點之前）移除 `single-node_*` volume、`/opt/pilot/wazuh-docker`、`migrate-staging`。
6. 釋放 writer：用 `migration-active.json` 或 `writer-active.json` 裡的 `owner` 執行 `pilot-wazuh-transaction writer-release --owner <owner>`（journal 損毀時 owner 取自 `writer-active.json`），
   **最後**才刪掉 `migration-active.json`（步驟 3 讀回確認之後）；A 上這次的冷備份 `migrate-out-<owner>` 是 A 的回復點，確認 A 穩定後再自行處理。
   兩台各取自己的 writer claim；取 claim 失敗（run 在 `The Wazuh writer claim could not be taken on <主機>` 結束）時，兩台的狀態要分開檢查：每台主機看 `/var/backups/pilot/wazuh/writer-active.json` 是否存在，
   存在才表示那台持有 claim（沒有這個檔案就沒有東西要釋放，**不要**對沒有 claim 的主機執行 `writer-release`）；取得 claim 的那台通常已由 `always` 區段釋放（以 `PILOT_MIGRATE_CLEANUP` 的 `*_claim` 為準：`released` 已釋放、`kept` 或 `left` 還在），
   還在的才依本步驟用該檔案裡的 `owner` 手動釋放。

這一段已在 vm-target 上實跑：目前 candidate 一次（A 的 journal 缺一個容器的 policy，依序做步驟 1、2、4、3、5、6，A 的三個容器讀回 `always` 且在跑，之後的 `--preview-only` 偵測 A 與 B 回到原狀）；先前 candidate 三次（B 的 `docker rm` 被拒、A 的 `docker update --restart=<原值>` 被拒、其中兩次把 journal 弄壞再走步驟 4）。結果與各自的 candidate 見 [evidence](../evidence/wazuh-manager-migrate-hotfix/LATEST.md)；沒有實跑的是 controller 被殺（`always` 區段不執行）後的殘留。

### 5.4 rescue 的回報與沒有被證明的回復

失敗的 run 在 rescue 印一行 `PILOT_MIGRATE_RESCUE`，指令把它翻成一段話。欄位：`cutover`（`yes` 切換已發生、`no` 沒有、`unknown` 讀不到 A 的標記）、`target_stopped`
（B 的容器已移除且證明沒有剩）、`source_resumed`（A 已啟動並證明回復）、`target_cleaned`（B 上這次建立的東西已清除），三個步驟欄位是 `yes`／`no`／`na`（不適用），
`claims_kept` 是 `yes` 表示有一步沒被證明、rescue 因此決定不釋放兩台的 writer claim（這是**決定**，不是釋放的結果；journal 有沒有留下看下面的 `PILOT_MIGRATE_CLEANUP`）。

另一行 `PILOT_MIGRATE_CLEANUP` 是善後的**結果**（`always` 區段的最後一步，成功與失敗的 run 都會印）：`source_key`／`target_key`（暫時金鑰）、`source_claim`／`target_claim`（writer claim）、
`source_journal`／`target_journal`（journal），值是 `removed`／`released`／`cleared`（只憑回傳碼 0 才算做完；journal 也可以是一個被證明的 rescue 步驟刪掉的：A 的由 `resume-source`、B 的由
`cleanup-target`）、`kept`（claim 或 journal 依 rescue 的決定保留，**還在**；A 的 journal 記著 restart policy 原值）、`na`（不適用：那台主機沒有這個項目要處理）或 `left`
（失敗、連不上、沒有結果，或搬移已切換卻沒有任何步驟刪掉它：還留在那台主機上，要手動處理）。journal 的步驟沒有執行時，從不回報 `na`。指令只用這一行說 claim 與 journal 有沒有釋放，不由 `claims_kept` 推論。

| 指令的說法 | 意思與下一步 |
|------|------|
| 切換沒有發生，已回復 | A 回來了並已證明，B 清乾淨，rescue 判定 claim 可以釋放；claim 是否真的釋放看 `PILOT_MIGRATE_CLEANUP`（有 `left` 就要先手動處理那台）；可以重新偵測再跑一次 |
| 回復沒有全部證實 | 哪一步 `no` 就從那一步查起：B 的容器還在（`docker ps -a` 看 compose project `single-node`）時**不要**啟動 A；A 沒回來才去查 A；claim 保留，journal 看 `PILOT_MIGRATE_CLEANUP` 的 `source_journal`／`target_journal`（`kept` 就是還在，A 的那份記著 restart policy 原值），確認兩台的狀態後依 §5.3 手動收尾（含還原 restart policy） |
| 切換已經發生 | 不要啟動 A；agent 切換依 §5.2；善後（金鑰、claim、journal）有 `left` 時依 §5.3 第 5、6 點只處理那一項（不要做步驟 2–4：A 維持停止），不要重跑 |
| 搬移已完成，失敗的是搬移之後的步驟（沒有 rescue 回報，但有 `PILOT_MIGRATE_RESULT` 且 `outcome=migrated`） | B 是資料持有者、A 維持停止，沒有自動回復；指令說明 agent 切換的結果與善後哪些項目還留著；不要重跑。只有 `PILOT_MIGRATE_CLEANUP`、沒有 `outcome=migrated` 的 RESULT 時，指令不判定搬移已完成（下一列） |
| B 在切換之後連不上（沒有 rescue 回報、沒有 RESULT） | 保守的結果：agent 照常切換，但 RESULT 與最後的失敗訊息不會印（結束碼 4），`PILOT_MIGRATE_CLEANUP` 對 B 回報 `target_*=left`；指令走「沒有看到 rescue 的回報，不知道」。這時搬移有沒有完成要看 A 的 `migrated-away.json` 與 B 的容器，不要重跑，B 回來後依 §5.3 只處理 `left` 的項目 |
| 讀不到標記，不知道切換有沒有發生 | rescue 什麼都沒動：兩台各自檢查 A 的 `migrated-away.json`、兩邊的容器，A 與 B 不可同時執行 manager |
| 沒有看到 rescue 的回報、或回報讀不到（含被 ansible-core 2.22 遮蔽） | 指令不知道狀態，等同「不知道」；不要重跑，依 §5.3 檢查 |

**A 從未停止的 rescue（`stop-source` 在 claim 之下拒絕）。** 當 `stop-source` 因為 A 的狀態與確認的不同而拒絕時（§3），它還沒有寫 journal、改 restart policy 或停任何東西，但 run 仍然失敗，所以 rescue 照常執行同一條順序：B 的容器移除（B 上本來就沒有，證明為 `yes`）→ `resume-source` → `cleanup-target` → 移除暫時金鑰並釋放兩台的 claim。這時 `resume-source` 對一個**從未被停過**的 A 是「沒有這次 run 的 journal，所以不啟動任何東西、不改任何 restart policy」，只證明三個容器在跑、manager 回應、indexer 至少 yellow。所以：

- `PILOT_MIGRATE_RESCUE … source_resumed=yes` 的意思是「A 的三個容器在跑、manager 回應、indexer 至少 yellow、restart policy 沒被改過或已還原」，**不是**「A 被重新啟動過」；指令的說法是「A 的三個容器在跑、manager 與 indexer 回應：已證實」，其中 indexer 回應指 `_cluster/health` 回 HTTP 200 且 status 至少是 yellow（red 或讀不到 status 都不算），不是只要 HTTP 200。
- `PILOT_MIGRATE_CLEANUP … source_journal=cleared` 在 A 根本沒有 journal 時仍可能出現：`cleared` 只代表**負責刪它的那一步（`resume-source`）被證實**，不代表曾經有一份 journal 被刪掉。
- 完整的預期輸出是 `PILOT_MIGRATE_RESCUE cutover=no target_stopped=yes source_resumed=yes target_cleaned=yes claims_kept=no`，兩台的 claim 都已釋放，run 失敗並印出 typed 文字。

**取 writer claim 失敗的 run。** 兩台主機在同一個 task 各取一個 host-wide writer claim（`component=central`）。其中一台取不到（例如那台上另一個 Wazuh 作業正在進行）時，run 在那台以
`The Wazuh writer claim could not be taken on <主機>` 加上 coordinator 的原因結束，此時還沒有任何容器被停止或啟動；**已經取得 claim 的另一台**不會被留在原地：它的 claim 在這次 run 一取得就被記錄下來（
不論另一台是否成功），rescue 之後由 `always` 區段釋放，`PILOT_MIGRATE_CLEANUP` 對它回報 `released`，對沒有取得 claim 的那台回報 `na`（那台從沒持有、也不會被釋放）。兩台都取不到時兩台都是 `na`，兩台各自印出失敗。
這時 `PILOT_MIGRATE_RESCUE` 的三個步驟欄位只有取得 claim 的那台對應的步驟會是 `yes`，沒有 claim 的那台對應的步驟是 `na`（例如只有 B 取得 claim：`target_stopped=yes source_resumed=na target_cleaned=yes`；兩台都取不到：三個都 `na`），
指令對這種全部 `na` 的回報仍會說「切換沒有發生，已回復」，意思只是沒有任何東西需要回復。連不上的主機也不算取得 claim：rescue 讀不到 A 的標記而什麼都不做時，另一台的 claim 依規則保留，回報 `kept`，依 §5.3 檢查並手動釋放。
這些行為由 `internal/spec/wazuh_manager_migrate_claim_failure_test.go` 以真實 `ansible-playbook`（假的 coordinator 為每台主機各留一個 claim 檔）鎖住；在 vm-target 上實際演練了哪些情形，只以 [evidence](../evidence/wazuh-manager-migrate-hotfix/LATEST.md) 為準。

**B 在這類 rescue 之後留下的東西**（B 還沒有 journal 時 `cleanup-target` 只清 staging 目錄，不是把 B 還原成從沒碰過）：已 pull 的三個 image、`vm.max_map_count=262144` 的 sysctl 設定、`/etc/hosts` 裡的 `siem-log-server` 那一行（這兩項在 claim 之前寫入）、`/usr/local/sbin/pilot-wazuh-transaction` 與 `coordinator.lock`。這些都是 B 為了成為 manager 主機而準備的，沒有資料；要乾淨移除請自行處理，不要把這一行 rescue 輸出讀成「B 被清乾淨」。

**已知的限制（M4，後續工作）。** B 的「全新」、port 與容量只在 Play A 判斷一次，`stop-source` 的重讀只涵蓋 A；視窗內被人為改動 B（A 的升級不會改變 B）時：B 多出 `single-node` volume 或容量不夠，`restore` 才拒絕，A 已經停機、白白停機，rescue 之後回復；B 多出 project 容器則 `stop-target` 拒絕，A 維持停止、claim 保留，依 §5.3 手動收尾。

**剩下的視窗。** `stop-source` 的比對與它的第一個變更（`docker update`）之間仍有數秒：docker 沒有鎖，非 pilot 的手動 `docker compose` 或 `docker pull` 若恰好落在這段，不會被偵測。持有 Wazuh writer claim 擋得住的是其他 pilot 的 Wazuh 作業，擋不住人直接下 docker 指令。

這些行為（rescue 的順序、每一步的判斷、claim 的保留與釋放、切換之後釋放失敗的回報）由 `internal/spec/wazuh_manager_migrate_rescue_test.go` 以真實 `ansible-playbook`
（兩台 local 主機、假的 helper 與 coordinator）鎖住；切換點之後的善後與跨 play 的行為（連不上的主機、善後某一步失敗、搬移沒完成時不改 agent、釋放決定不讀沒被 rescue 到的主機、agent 主機連不上、
容量 gate）由 `internal/spec/wazuh_manager_migrate_bookkeeping_test.go` 以同樣的方式（連不上的主機用 ssh 連到關閉的連接埠）鎖住；helper 的每個動作由 `internal/spec/testdata/wazuh_manager_migrate_test.py` 鎖住。這些路徑中，下列已在 vm-target 實跑並記在 [evidence](../evidence/wazuh-manager-migrate-hotfix/LATEST.md)（每一項是在目前 candidate 還是在先前 candidate 上跑的，以 evidence 的兩張表為準，沒有重跑的項目寫明了沿用的理由與限制）：A 容量不足（Play A 與停機當下各一次）、B 收到的檔案被改一個 byte、B 啟動後失敗的 rescue 順序與 A 的 restart policy 讀回、
B 停不下來、journal 損毀、journal 缺一個容器的 policy（`resume-source` 在啟動任何容器之前拒絕）、policy 還原失敗、回復已證實但釋放 claim 失敗、切換之後來源或目標連不上、空的 `active_agent_ids`、冷備份期間重啟 docker daemon。
**尚未實跑**：controller 被殺或逾時（`always` 區段不執行）後的殘留、`rescue` 在連不上的主機上的行為、EL 目標。

### 5.5 等待 indexer、manager 與還原後的 stack（kjelly/pilot#579）

這個 helper 有四處在等剛啟動的 stack 恢復：`resume-source`（rescue 重新啟動 A 之後）等 indexer 與 manager、啟動 restart policy 還原之後再讀一次 indexer，
以及 `start-target`（在 B 還原冷備份之後啟動 B 的 stack）。它們和 `pilot hotfix wazuh-manager-upgrade` 的 coordinator 用**同一段**等待程式
（`playbooks/apply/files/wazuh-manager-migrate.py` 與 `wazuh-transaction.py` 裡逐字相同的區塊，細節見 [hotfix-wazuh-manager-upgrade.md](hotfix-wazuh-manager-upgrade.md) 的「等待 stack 恢復健康」）：

- 「indexer 就緒」是 `GET /_cluster/health` 回 HTTP 200 **且** status 是 `yellow` 或 `green`；`red`、讀不到 status 或欄位格式不對都不算（以前只要 HTTP 200 就算，red 的 cluster 也會被當成就緒）。
- 截止時間跟著 shard 進展走：`initializing_shards`、`relocating_shards`、`unassigned_shards` 變少或 `active_shards_percent_as_number` 變高就把截止時間順延成「進展時間 + 1200 秒」，
  沒有進展滿 1200 秒就放棄，不論有沒有進展最多 3600 秒。`start-target` 原本固定 900 秒、`resume-source` 原本固定 600 秒，現在都是這個規則。
- manager 沒有 shard 可看（`agent_control -l` 回得來就算就緒），所以它的等待只受 1200 秒的無進展上限限制。
- 失敗的拒絕文字例如 `indexer readiness wait timed out after 1200 seconds (stalled); shards red 75.0% init=0 reloc=0 unassigned=3; last probe: the indexer is not at least yellow`，
  `resume-source` 失敗時 journal 與冷備份照舊保留（這是上面 §5.3 的手動收尾的起點）。
- 預設 `--timeout` 3h 是同一次 ansible 呼叫的上限，冷備份、傳輸與還原也在這一次呼叫之內：最壞的失敗路徑上，`start-target` 最多等 3600 秒、接著 rescue 的 indexer 等待最多 3600 秒、manager 等待最多 1200 秒，合計 8400 秒。
  所以兩個等待都撞到上限時，只剩約 40 分鐘給冷備份、傳輸與還原（以及這條路徑上的其他步驟）；資料量大的主機可能不夠，要先加大 `--timeout`。
  這個預設沒有改，`internal/spec` 的 `TestRegression_HealthWaitCeilingFitsTheHotfixTimeouts` 只鎖住「8400 秒加上 30 分鐘不超過它」。
  冷備份、傳輸與還原本身的時間隨資料量成長，沒有在這裡量過，仍然是操作者要自己評估的部分。
- **限制**：沒有用真正在恢復中的 indexer 驗證；測試用模擬時鐘與 OpenSearch 文件形狀的 `_cluster/health`。red cluster 實際回的 HTTP 狀態碼沒有擷取，若不是 200，樣本讀不到、不算進展，
  等待以沒有進展結束（fail closed）。

## 6. 驗收結果

實跑的結果、candidate 與逐步數字以 [evidence](../evidence/wazuh-manager-migrate-hotfix/LATEST.md) 為準；這裡是摘要：

| 項目 | 結果 |
|------|------|
| 全新三台 VM 的 `topology test --ephemeral`（L1 語法檢查、L3 `--check --diff`、L4 套用、L5 驗收、L6） | 見 evidence |
| C1–C13 | 對 A 與 B 各 13/0/0；每一列另外各製造過一次會讓它失敗的狀態，確認會 FAIL（見 §7 第 1 點） |
| 資料保留：B 端逐檔比對（`manifest_mismatches`）與 seed 探測文件／探測檔的 nonce；A 端的 volume 檔案在搬移後與 A 冷下來時逐檔相同 | 通過（B 端見主鏈的驗收，A 端見 evidence 失敗路徑表的 N1-A）；A 的三個容器停止、restart policy `no` |
| 搬完後對 A 跑 `wazuh-manager-apply.yml`（plain、`--check`、`--tags C3`） | 三種都被 `migrated-away.json` 擋下（結束碼 2、changed=0），容器維持停止 |
| 搬完後再跑一次同一個指令 | Play A 的 gate 拒絕並指名 `migrated-away.json` 與下一步（結束碼 2、兩台 changed=0），沒有任何變更 |
| agent 切換失敗 | 見 evidence 失敗路徑表的 C6：run 以非 0 結束碼失敗、指名該 agent，搬移已完成，A 維持停止，資料在 B |

L6 的語意：搬移本身不可重複（來源已退役，不會再被套用），所以 `topology test` 的冪等階段重跑的是 chain 的**可重跑部分**：chain 在第二輪看到 `migrated-away.json` 就
跳過會碰到已退役來源或已搬走 agent 的步驟，只斷言 `changed=0`。「搬移不能做兩次」的保證由 §5.1 與上表的重跑案例負責，不由 L6。

## 7. 踩過的雷

每一條都是實跑才現形，而且當時所有單元測試都綠燈。

1. **spec 的 matcher 一開始四列是錯的，只有逐列 probe 才抓得到。** `pilot verify` 對真實 VM 跑 C1–C13 的第一次結果是 B 9/4、A 11/2：
   - C1、C8 的 `docker inspect -f "{{.State.Running}}"`：Ansible ad-hoc 會把指令字串當 Jinja 展開，`{{.` 直接是模板語法錯誤（`module_error`，rc=-1），**不是** matcher 不符。改用 `docker ps --filter` 與 `docker inspect | grep`；Command 裡不能有 `{{ }}`。
   - C2 拿 coordinator 的 `{"version": "4.14.1"}` 整段 JSON 與純版本字串比，永遠不等；要先取出 `version` 欄位。
   - C13 的 `grep -q "Status: Active"`：真實 `agent_control -i` 輸出是 `Status:     Active`（多個空白），永遠比對不到，agent 明明 Active 也失敗。
   修正後每一列都另外各製造一次 FAIL 狀態（改 marker 的值、停容器、塞一行殘留金鑰、`docker update --restart=always`、移走 `migrated-away.json`、對從沒搬過的主機跑）確認它真的會失敗。
2. **coordinator 在 writer 啟用時拒絕所有外部讀取，包括本次 run 自己持有 writer 時。** 步驟 ⑧ 用 `manager-version` 讀 B 的原生版本得到
   `active Wazuh writer prevents a stable external read`。`central-verify` 要帶 `--owner <本次的 owner>`；`manager-version` 沒有 owner 參數，所以 helper 自己以相同的樣式
   （`^WAZUH_VERSION="v?(4\.14\.[0-9]+)"$`）讀，並由 regression test 鎖成與 coordinator 相同。
3. **失敗後 rescue 把服務救回來了，卻留下 7 GB 的冷備份與 journal。** 第一次真實失敗後 A 的三個容器都回來、B 也乾淨，但兩台各有一個 `migration-active.json`，A 還有一個
   `migrate-out-<owner>`（7.0 GB）；下一次偵測會因為殘留 journal 拒絕。`resume-source` 現在刪掉本次的冷備份與 journal、`cleanup-target` 刪掉 B 的 journal，成功的 run 在切換點之後清掉兩邊的 journal。
4. **能自己重連的 agent 會把「別名沒改成」藏起來。** 把 agent 的 unit masked 後，alias 已改但重啟失敗，agent 自己讀了新的 `/etc/hosts` 重新連到 B，所以「切換前 Active 的 agent 在 B 沒有 Active」的檢查通過，
   run 以結束碼 0 結束，結果卻是 `agents_switched=0`。最後的 gate 現在也對「別名沒改成或連不上」的 agent 失敗。
5. **`vol-single-node_wazuh_queue` 就占了 7.4 GB。** 全新部署完的 stack 就是這個大小（`bytes=7371624448`），不是測試資料；容量規則（大小 × 1.2 + 1 GiB）與 3h 的預設逾時都以這個為基準。
6. **冪等階段（L6）對一個不可重複的操作沒有意義，chain 要自己處理。** 第二輪 chain 會對已退役的 A 重跑 `wazuh-manager-apply.yml`，被 split-brain gate 擋下（這正是 gate 的設計）；`wazuh-fim-apply.yml` 會把已搬走的 agent
   別名改回 A。chain 在最前面讀 `migrated-away.json`，之後每個 `import_playbook` 以 `when:` 跳過，見 `playbooks/test/wazuh-manager-migrate-chain.yml`。
7. **`topology test` 的語法檢查階段（L1）不會帶 `--` 之後的 `-e`**，而產品 playbook 的 `hosts:` 來自 `-e pilot_migrate_source/target`。
   `hosts:` 現在以 `default('!all')` 讀它們（不匹配任何主機的 pattern），所以 L1 與 `make playbook-lint` 的 `--syntax-check` 不帶 `-e` 也能通過，chain 不再需要 `--skip-lint`；
   缺少或寫錯 `-e` 時，第一個 play（只在 controller 上、唯讀）的 assert 以結束碼 2 拒絕，不會變成 `skipping: no hosts matched` 加結束碼 0。
8. **`import_playbook` 的 `when:` 會被複製到每個 task**，不是在 play 層級先評估；所以被跳過的 play 仍會 gather facts（唯讀），只是所有任務被跳過。
