# Runbook — `pilot hotfix wazuh-manager-upgrade`：Wazuh manager 受控升級到 4.14.11

## 0. 一句話目標

Wazuh authd 在 4.14.1–4.14.8 並行註冊多個 agent 時，會把 wazuh-db 的 agent 資料列插錯對象（`client.keys` 有、資料表沒有，
#476）；4.14.9 起上游已修正。pilot 的預設 manager 版本是 4.14.1，所以根因修正是把 manager 升級。這個指令把 manager
從 4.14.1 受控升級到 4.14.11，授權與目標版本都由 pilot 的程式決定，不是操作者輸入（沒有旗標；操作者的 vars 檔仍會被載入，但 pilot 固定的值排在最後、優先序最高）。
驗收契約：[wazuh-manager.md](../verification/wazuh-manager.md)（§2「版本與受控升級驗收契約」與 §7）。

## 0.5 目前有效的事實快照

| 項目 | 內容 |
|------|------|
| 目標環境 | `pilot vm-target topology`，[wazuh-version-topology.yaml](../topologies/wazuh-version-topology.yaml)：manager 兼 wazuh-fim agent（Ubuntu 24.04，9216 MiB）、Ubuntu 24.04 agent 兼 log-server receiver、AlmaLinux 9 agent；另用一台單節點 Ubuntu 24.04 manager 做「從未有主機 reader、只有舊式 `<syslog_output>`」的對照 |
| inventory 當下 host 集合 | 以 `ansible-inventory -i <inventory> --graph` 讀到的事實：`wazuh-manager` 與 `docker` 各一台（manager），`wazuh-fim` 三台（含 manager 自己），`log-server` 與 `audit-log-forwarding` 在第二台。`wazuh-manager` group 必須恰好一台，hotfix 才會執行 |
| vault／外部 state | 沒有秘密。驗證操作者 vars 檔不能覆寫固定值時，用的 `.vault/main.yaml` 只含三個非秘密的變數（`wazuh_docker_version`、`wazuh_upgrade`、`wazuh_ack_rsyslog_downtime_and_replay`） |
| 對齊決定（spec §2.1 的 A 或 B） | A：使用 spec 提到的 group 都存在的拓樸，不改 spec |
| 驗收證據 | 目前有效的 candidate、tested tree、各步驟與驗收結果、各失敗路徑與未涵蓋範圍，以 [docs/evidence/wazuh-manager/LATEST.md](../evidence/wazuh-manager/LATEST.md) 為準（本頁 §6 是摘要） |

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
   回報不是 4.14.x）一律整次拒絕，不做部分動作。從這一步起，每次執行都在 pilot 的執行紀錄（history.db）留下一筆 run（見下面第 7 點）。
2. **預覽**：對 `playbooks/apply/wazuh-manager-apply.yml` 以 `--check --diff` 帶 pilot 固定的 `-e`（單次升級授權、目標版本
   `wazuh_docker_version=4.14.11`、rsyslog 重送確認、偵測到的來源版本 `wazuh_upgrade_only_from`）與 stage 跑一次，由 coordinator 做它在預覽階段的判斷（轉換表、登記表、
   reader 資格、容量、Compose 版本一致性），不改動任何東西；canary、image 下載與 provenance 檢查、停機之後的步驟要到套用時才執行，
   仍可能失敗（失敗時 coordinator 會嘗試回復）。playbook 印出 `PILOT_WAZUH_CENTRAL outcome=… source=… target=…` 一行（只有版本），預覽必須回報
   `planned-upgrade` 且來源等於偵測到的版本；回報 `already-target` 代表偵測之後別的執行已完成升級，這次什麼都不套用（已取消的紀錄，不是錯誤）。
   沒有這一行（即使結束碼是 0）整次拒絕。`--preview-only` 到此為止。
3. **確認**（預設 No；`--force` 略過）後才套用：coordinator 在 host writer lock 之內**重新**比對 manager 的原生版本（見 §5.4），
   然後停止 manager、indexer、dashboard（同機有 log-shipping 的 `pilot-promtail` 時，先停止它、每個終態再重啟同一個容器，見下面「同機的 log-shipping」），冷備份全部 persistent volume，只把三個官方 image
   換成 4.14.11，驗證原生版本與資料；任何一步失敗就嘗試回復舊版本與舊資料並回報（回復本身也可能失敗，見 §5.3 與 §5.6）。套用必須回報 `upgraded`（來源等於偵測到的版本）或 `already-target`
   （確認之後別的執行已完成升級，這次沒有做升級，輸出不會說「已升級」）。
4. **事後讀回與驗收**：再讀一次 manager 的原生版本，必須是 4.14.11；接著執行 [wazuh-manager.md](../verification/wazuh-manager.md) 的 **C1、C2、C3、C12**
   （三個容器 running；原生版本、沒有未完成交易、agent 版本不超過 manager、daemon 與 indexer API 健康），四列都要 pass：缺列、skip、not_applicable 不算通過。
   playbook 結束碼 0 但讀回不是 4.14.11、或任何一列沒過，都是失敗，而且**不會自動回復**（升級已經完成，回復要依 §5 的程序判斷）。
   驗收是唯讀的，只對 manager 做觀察與 probe，不會寫入任何主機的任何檔案，即使操作者的環境設了 `KEYCLOAK_ISSUER` 也一樣。
   這四列都要 `become`。如果這次執行選了「手動輸入 sudo 密碼」（`--ask-become-pass`），偵測與套用由 Ansible 自己提示；驗收的 probe 有逾時、沒有 stdin，
   不能在 probe 裡提示，所以驗收開始時指令**再問一次**密碼（不回顯），先用唯讀的版本偵測確認 manager 的 `sudo` 收這個密碼（最多三次，輸錯在任何 probe 之前就被發現），
   之後只經那幾個 probe 行程的環境變數 `ANSIBLE_BECOME_PASS` 交給 Ansible：不在任何 argv、檔案或執行紀錄裡（它存在那幾個 ansible 行程的環境裡，同一個帳號可從 `/proc/<pid>/environ` 讀到）。沒選的話行為與以前相同（sudo 要密碼的 manager 上這四列會失敗）。
   密碼連續輸錯三次（或讀不到輸入）時驗收沒有執行，升級已經完成、沒有自動回復；再執行 hotfix 會走「已是 4.14.11」而不重跑驗收，`pilot verify` 也沒有 sudo 密碼選項，所以要手動對 manager 補跑這四列（例如 `ansible <manager> -i <inventory> -b --ask-become-pass -m shell -a '<該列的指令>'`，指令見 spec）。RHEL 系的 manager 若設了 `pam_faillock`，三次輸錯可能鎖住帳號。
5. **相同參數重跑**：以完全相同的 `-e` 與 stage 再套用一次，必須結束碼 0、PLAY RECAP 有 manager、`changed=0`，而且 coordinator 回報 `already-target`
   （此時 manager 已在 4.14.11，所以只走 version-only 路徑）。重跑失敗也是失敗（升級與驗收已完成，沒有自動回復）。
6. **只有全部通過才印「已升級」**：偵測、預覽、套用的回報、讀回、C1/C2/C3/C12 與重跑任何一項沒過，指令都以非零結束，訊息指出是哪一步。
7. **執行紀錄**：整條鏈是一個 `delivery.Transaction`，與 `pilot deploy` 寫進同一份 history.db（`pilot` 資料目錄下）：run 的 stage、manager、版本、
   metadata（指令、模式、目標、固定變數的名稱，不含任何值），每個步驟（preview、apply、verify、idempotency）的成功或失敗，以及 coordinator 在
   預覽、套用、重跑時回報的 outcome 與版本。被拒絕、`--preview-only`、在確認時選 No、已是目標版本與失敗的執行也各留下一筆（結果分別是
   failed、cancelled、cancelled、success、failed）。C1、C2、C3、C12 的逐列觀察寫進同一個 run 的 verify evidence。

目標版本、單次授權與重送確認三個值寫死在 `internal/hotfix`，沒有任何旗標或答案可以改變；唯一隨偵測而變的是來源版本 `wazuh_upgrade_only_from`（只接受轉換表列出的來源），break-glass 的 `wazuh_writer_resume_owner`（空值）與 `wazuh_confirm_previous_operation_stopped=false` 也固定，vars 檔不能把這個指令變成 writer 接管。操作者的 vars 檔
（`--force` 會自動採用 `<inventory 目錄>/.vault/main.yaml`）仍會被載入，但 pilot 固定的值（上述六個加上 stage 與 `confirm_*`）排在最後、
優先序最高，Ansible 以最後一個 `-e` 為準：vars 檔裡同名的變數改不了它們，`-e` 也高於 inventory 的 group_vars／host_vars。
實測：`.vault/main.yaml` 寫 `wazuh_docker_version: "4.14.9"`、`wazuh_upgrade: "false"`、ack 為 `"false"`，以 `--force` 執行，manager 仍升到 4.14.11
（不是 4.14.9）。`wazuh_upgrade` 與 `wazuh_upgrade_only_from` 都不在任何 contract 的 `groupVars`、也不在任何 `group_vars` 範例或 playbook 的變數裡
（`TestRegression_WazuhUpgradeAuthorizationIsNeverPersisted`）；vars 檔裡也不該放它們。
旗標與 `pilot deploy` 同語意：`--dir`、`-i/--inventory`、`--timeout`、`--limit`（只限縮偵測範圍，必須選中唯一的 manager；
playbook 一律只對那一台跑）、`--stage`、`--staging-attested-within-hours`、`--force`、`--preview-only`。stage 的提示（或 `--stage`）在
第一個 `ansible` 或 `ansible-playbook` 呼叫之前決定，被拒絕或取消時什麼都不會執行；指令不會從 manager 的環境 group 推導 stage（與
`wazuh-agent-skew` 相同），所以 staging／prod 主機搭配 `--force` 卻沒帶 `--stage` 時 stage 是 sandbox：唯讀偵測會先跑，接著由 playbook
預覽的 stage cross-check（`Gate: stage must match this host's inventory environment group`）在沒有任何 mutation 的情況下拒絕；
帶 `--stage staging` 則通過（兩者都已實測，manager 放在 `staging` group）。

### 停機與重送

升級期間中央停止接收與查詢事件。manager 已有主機 rsyslog reader（已啟用，或已停用但保留 queue）時，升級會暫停共用的 rsyslog，
回復後可能重送最近的告警造成重複事件；執行本指令即表示確認這個影響（實測：reader 已啟用的 manager 升級後，rsyslog 行程重新啟動、imfile 仍載入，
升級後 `wazuh-alert-delivery` 的 fresh nonce 檢查 1/0/0）。從未有 reader、只用 legacy container `<syslog_output>` 的 manager
只做版本升級，不會動轉送設定（實測：[console 觀察](../evidence/wazuh-manager/issue-488-console-observations.md)：rsyslog 行程不變，舊式 `<syslog_output>` 與 `wazuh-csyslogd` 升級後仍在）。本指令絕不遷移或變更轉送設定。
要改目的地、TLS 或 profile，先完成版本升級，再另跑一般 apply。指令無法得知 manager 屬於哪一種，所以計畫畫面兩種情況都寫明。

### 同機的 log-shipping（`pilot-promtail`，kjelly/pilot#559）

log-shipping 與 Wazuh manager 在同一台主機時，`pilot-promtail` 容器以唯讀 bind mount 把 manager 的 logs volume（`_data`，容器內外路徑相同）掛進去並 tail
`alerts/alerts.json`。coordinator 內建一個已知唯讀觀察者登記 `KNOWN_OBSERVERS`（目前只有這個容器；不是 inventory 輸入，沒有旗標、vars 檔或答案可以改變）：

- 預覽與套用的 admission 每次都重新、嚴格地驗證它的身分：容器名稱固定、image 倉庫是 `grafana/promtail`、不是 privileged、與 stack 路徑重疊的 mount 恰好一個，而且是
  logs `_data` 的唯讀同路徑 bind、只認容器的 init process（同一個 cgroup 的其他 process，例如 `docker exec` 起的 shell，不被接納）、它持有的每個 source FD 都是唯讀、
  不是 `O_PATH`、所在 mount 是唯讀。通過驗證才不被當成「未授權的 source FD 持有者」；預覽只做這項接納，不停止也不啟動任何東西。沒有這個容器、容器沒有掛載 stack 的任何路徑，或容器沒在執行（只記錄，絕不由交易啟動），行為都與沒有 log-shipping 的主機相同。
- 套用時，coordinator 先把「停止意圖」寫進 journal，再 `docker stop` 這個容器，然後才停止 manager、indexer、dashboard。**所以升級期間 `pilot-promtail` 是停止的，不讀取 Wazuh alerts**；
  這段期間它不讀取 alerts；重啟後是否補讀停止期間寫入的 alerts、Loki 是否完整收到沒有驗證（見本節最後的限制與 evidence 的 Not covered）。
- 升級完成、失敗回復（coordinator 自己的回復）與 break-glass 回復的每個終態，都由同一個步驟重新啟動**同一個容器**（已經在執行就不再 `docker start`），並確認它看到的是主機上目前的 `_data`
  （回復會換掉目錄；仍指向舊目錄的容器讀的是過期資料），之後才移除 journal。重啟失敗時升級的結果不變，但指令以非 0 結束、journal 與 host writer 保留，見 §5.5。
- 升級期間不要對這台主機執行 log-shipping 的 `pilot deploy`（它會重建容器）。
- **沒有驗證**：停機期間的 alerts 是否完整送到 Loki、重啟後追趕時 Loki 是否回 429（rate limit），都沒有驗證。驗證用的拓樸
  （[wazuh-observer-topology.yaml](../topologies/wazuh-observer-topology.yaml)）沒有部署 Loki，promtail 的 Loki 目標是 `127.0.0.1`，只能證明容器能啟動並接上 logs volume；重啟後是否讀取 `alerts.json` 只由手動演練觀察（見 evidence），不是這個拓樸的檢查。
  不要把「重啟後續讀」當成「Loki 一定完整」；停機期間的告警在 Loki 端是否完整，要自己確認。

驗收契約見 [wazuh-manager.md](../verification/wazuh-manager.md) 的「已知唯讀觀察者」段與 [log-shipping.md](../verification/log-shipping.md) §1.5。

### 逾時（`--timeout`，預設 3h）

`--timeout` 是每次 ansible 呼叫（唯讀偵測、預覽、套用、事後讀回各自計時）的**上限**，不是預期時間。vm-target 上實測（manager 約 8.7 GiB 的 docker volume，console 觀察見 [issue-488-console-observations.md](../evidence/wazuh-manager/issue-488-console-observations.md)；
冷備份與換 image 在內）：主鏈的升級步驟 6 分 53 秒；真實 CLI 的升級 6 分 44 秒到 7 分 38 秒；切換中途失敗並回復的一次嘗試共 16 分 34 秒。
偵測與預覽只要幾秒。正式環境的資料量可能更大，備份時間隨資料量成長。逾時會讓 ansible-playbook 被殺，把 coordinator 留在交易中途，
之後要依本文 §5 的 break-glass 程序回復，所以預設寧可寬鬆。資料量特別大時用 `--timeout` 再調高，不要調低。

預設 3h 是推導出來的，不是挑的數字（kjelly/pilot#579）：一次套用呼叫最多會等 stack 恢復健康兩次（切換之後、以及切換失敗後的回復之後），
每次的硬上限是 `HEALTH_CEILING_SECONDS` = 3600 秒（見下一節），所以 2 × 3600 秒，再加上其餘工作約 490 秒（#576 演練的小資料量：兩次完整的 1200 秒等待共花 2890 秒），
合計 7690 秒，已經超過先前的 2h（7200 秒）；3h（10800 秒）在這之上留 3110 秒（約 52 分鐘）給正式環境更大的冷備份、image 載入與還原。
這個關係由 `internal/spec` 的 `TestRegression_HealthWaitCeilingFitsTheHotfixTimeouts` 對 coordinator 的常數鎖住：改高上限而不調高預設會讓測試失敗。
這 490 秒與 3110 秒是小資料量上的一個量測點加上推導，不是正式環境的保證。

### 等待 stack 恢復健康（依 shard 進展延長，kjelly/pilot#579）

升級切換之後、以及回復還原之後，coordinator 各自等三個容器通過健康檢查（manager 原生 daemon、indexer 的 `_cluster/health`、版本與 canary）。
indexer 重啟後要先恢復 shard 才會回應，shard 數量多的主機會慢：現場一台 stack 的恢復花了約 414 秒，舊的 420 秒固定上限只剩 6 秒餘裕，
把健康的升級判成失敗再回復（#576，修成固定 1200 秒）；shard 更多的主機 1200 秒仍可能不夠，所以等待改成**跟著 shard 進展走**：

- 每一輪檢查沒有通過時，coordinator 另外對 indexer 讀一次 `GET /_cluster/health`（不帶 `wait_for_status`、不加 `--fail`，所以 503 與 408 也讀得到狀態碼）。
  `initializing_shards`、`relocating_shards`、`unassigned_shards` 任何一個比「到目前為止最少的值」更少，或 `active_shards_percent_as_number` 比「到目前為止最高的值」更高，就是**進展**，
  截止時間順延成「這次進展的時間 + 1200 秒」。第一次讀到的值只當基準，不算進展；數字來回（5、6、5、6）不算進展，因為比的是到目前為止的最佳值，不是上一次的值。
- 讀不到、不是 HTTP 200、不是 JSON 物件、欄位缺少、型別不對（bool、負數、不在 0–100 的百分比、status 不是 `green`/`yellow`/`red`）的結果**不算進展**，也不改基準；
  indexer 回的其他欄位（例如 `cluster_name`）一律不讀、不進訊息。
- **沒有進展**滿 `HEALTH_STALL_SECONDS` = 1200 秒就放棄：這正是 #576 之後的固定時間，所以一個 shard 完全沒有動的等待，和以前一樣在 20 分鐘結束，不會比以前早。
- **不論有沒有進展**，整個等待最多 `HEALTH_CEILING_SECONDS` = 3600 秒；每 `HEALTH_POLL_SECONDS` = 5 秒檢查一次。
- 這三個是 coordinator 的常數（`playbooks/apply/files/wazuh-transaction.py`），不是 `--timeout`，也不是 inventory 變數；`wazuh-manager-migrate.py` 用同一段程式（兩份逐字相同，由 `internal/spec` 的測試鎖住）。
  健康時（第一次檢查就通過）不讀 shard。`Central.canary`（等一筆 alert 被索引）不是 shard 的等待，仍是固定的 120 秒。

逾時時的拒絕文字寫明等了多久、為什麼停（`stalled` 是沒有進展、`ceiling` 是一直有進展但到了上限）、最後一次讀到的 shard 狀態與最後一次檢查失敗的原因：
`central health wait timed out after 1200 seconds (stalled); shards red 29.4% init=0 reloc=0 unassigned=24; last probe: <原因>`
（讀不到 shard 時是 `shards unknown`；`red`/`yellow`/`green` 後面依序是 `active_shards_percent_as_number`、初始化中、搬移中與未配置的 shard 數）。
切換後與回復後各等一次，所以一次套用呼叫最壞情況會等兩個上限，這就是上一節 `--timeout` 預設 3h 的來源。
等滿上限仍沒有恢復時，這個指令不會自己等更久：先確認 indexer 為什麼還沒恢復（`docker logs`、`curl` 它的 `_cluster/health`），不要重跑。

這個規則的**限制**：`_cluster/health` 的欄位形狀取自 OpenSearch 文件，測試用的是模擬時鐘與文件形狀的回應，**沒有用真正在恢復中的 indexer 驗證過**；
RED cluster 的 `_cluster/health` 實際回的 HTTP 狀態碼沒有擷取（若不是 200，讀不到的樣本不算進展，等待就以沒有進展結束，是 fail closed）；
重啟時間與資料量的關係只有 #576 的一個量測點（414 秒）。`Central.wait` 也被不是 hotfix 的升級路徑（`wazuh-manager-apply.yml`）共用。

### 資料目錄一直在變動（coordinator 的 live layout 檢查，kjelly/pilot#578）

升級開始前、`docker stop` 之前、切換之後、以及回復時，coordinator 會檢查 stack 的 Compose 目錄與資料 volume 的目錄結構（live layout：只看有哪些檔案與目錄，
不鎖住也不複製正在寫入的 log）。stack 還在執行時，alerts、archives、indexer 的目錄隨時有新檔案、輪替與刪除，所以這個檢查**以每個目錄為單位**判斷一致：
一個目錄先列出內容、讀取每個直接的子項、再列一次內容並確認這個目錄本身還是同一個 inode，兩次列出的結果不同、剛列出的項目已經不在，或列出之後被換成別種東西
（目錄被換成檔案、symlink 被換成一般檔案），就只重讀這個目錄（最多 6 輪，輪與輪之間等 0.05、0.1、0.2、0.4、0.8 秒，一個目錄最多多等 1.55 秒；與 `ReaderSource` 對 process 的 FD 表用同一組常數）。
這幾種「東西被換掉或移走」是變動；說「這個項目讀不了」的錯誤（權限不足、I/O 錯誤等）不是變動，不重讀、立即拒絕。
目錄之間的關係（hardlink 別名、symlink 指向的檔案）與「讀過的目錄被換成另一個 inode」則在整棵樹走完之後檢查，不一致時整棵樹最多重走 3 次。
**停機後的冷備份（`ClosedCapture.take`）一個 byte 也沒有放寬**：stack 停止後只要有任何 metadata 變動，仍然以 `capture metadata changed` 拒絕。

這不是 §3 那種「前置條件不成立」：目錄只在真的一直在變動時才被當成變動拒絕。coordinator 檢查拒絕的每一種文字都是固定的一句話，後面一律接 `[<目的>]`（哪一個檢查放棄了），
知道是哪個目錄時再接根目錄與目錄，一直沒穩定的目錄最後接輪數：

`<固定文字> [<目的>] <根目錄>:<目錄> rounds=<輪數>`（沒有 `根目錄:目錄` 或沒有 `rounds=` 的種類見下表）

- 目錄一直沒穩定（已重讀到上限才拒絕；有 `rounds=`）：`live layout directory membership changed during inspection`（兩次列出不同）、`live layout namespace changed during inspection`（目錄本身被換成另一個 inode）、
  `complete live layout namespace is unreadable or changed`（列出的項目讀取時已不存在，或被換成別種東西）。`rounds=` 的單位：`membership changed` 與 `unreadable or changed` 一律是該目錄重讀的輪數（至多 6）；`namespace changed` 有兩種單位：目錄內重讀時是該目錄的輪數（至多 6），整棵樹走完後發現已讀過的目錄被換掉時是整棵樹重走的次數（至多 3，所以 `rounds=3` 是整棵樹重走 3 次仍然如此）。
- 立即拒絕（不是變動，不重讀、不等待；沒有 `rounds=`）：

  | 文字 | 後面接 | 意思 |
  |------|--------|------|
  | `complete live layout namespace is unreadable or changed` | `[<目的>] <根目錄>:<目錄>` | 這個目錄或它的某個項目讀不了（權限不足、I/O 錯誤等），或根目錄本身已消失。與上面有 `rounds=` 的同一句話不同：那一種重讀過、這一種沒有 |
  | `complete live layout namespace is unreadable or changed` | 只有 `[<目的>]` | 沒有辦法歸屬到某個目錄的 OS 錯誤 |
  | `layout contains an unsupported special file` | `[<目的>] <根目錄>:<目錄>` | 目錄內有 FIFO、裝置檔之類不支援的特殊檔案（只印它所在的目錄） |
  | `live layout absent source appeared during inspection` | `[<目的>] <根目錄>:/` | 走訪開始時不存在的來源，走訪期間出現了 |
  | `transaction source contains an unsupported mount or nested mount`、`transaction source or backup has a physical filesystem alias`、`required transaction source is absent` 等 mount／實體別名／來源檢查 | 只有 `[<目的>]` | 沒有目錄可指 |
  | `capture has an uncaptured external hardlink alias`、`capture symlink escapes or has an unrecorded target`、`capture contains a dangling symlink` 等 closure 檢查 | 只有 `[<目的>]` | 整棵樹重走 3 次仍然如此才拒絕（不等待）；項目名稱不印 |
- 目的：`central-admission`（預覽與升級前的接納）、`central-pre-stop`（停止之前）、`central-post-switch`（切換之後）、`central-recovery-scope`、`central-pre-switch`、`central-restored`、`central-finalized`（回復與收尾）、
  `reader-source`、`reader-spool`、`preview-tools`（reader 與預覽）、`agent-capture`、`agent-managed`（agent 交易）。出現在回復的失敗原因裡時，用它判斷是升級的哪一步、還是回復的哪一步被拒絕。
- 根目錄：Docker volume 名稱（`single-node_<名稱>`）、`compose-dir`（Compose 目錄）或路徑的最後一段；目錄是相對於根目錄的路徑（太長時保留尾端）。**只印目錄，不印裡面的檔案名稱**；會出現的是目錄名稱（不是項目名稱），字元限於 `ReaderSource.label` 的字元集並截成 60 字元（保留尾端）。

怎麼處置：有 `rounds=` 的先確認是哪個目錄在變（哪個目錄在變目前沒有證據，staging 主機上被拒絕的目錄尚未確認，以拒絕文字 `[<目的>] <根目錄>:<目錄>` 指名的目錄為準）；上表的立即拒絕不是變動、等也不會自己好，
依文字指名的檢查（`[<目的>]`）與目錄找出原因（權限、特殊檔案、mount、別名）修正後再重跑。這個拒絕發生在停機前（`central-admission`、`central-pre-stop`）時沒有改動任何東西，
稍後重跑 `--preview-only` 再升級即可，不要為此改 coordinator。發生在回復階段（`central-recovery-scope`、`central-pre-switch`、`central-restored`）時，
指令會說回復也失敗，journal 與 host writer 保留，依 §5.6 處理；重跑回復時若 journal 證明還原已完成，只會啟動並重新驗證，不會再還原一次。

升級失敗、回復也失敗，而且兩個原因都是 live layout 拒絕時，失敗鏈（外層、回復的原因、升級的原因，格式見 §5.6）三段共用 300 字元，每個 layout 原因約 100 字元：
每一段的 `[<目的>]` 一定保留（它排在目錄之前），但目錄與 `rounds=` 可能被縮成 `...`，所以**完整的目錄不在這串文字裡**，journal 也只記 phase、不記拒絕文字。
要知道是哪個目錄：先用兩個 `[<目的>]` 判斷升級與回復各是哪一步放棄，再到主機上看該 volume 的 `_data` 下近期有變動的目錄（哪個目錄在變目前沒有證據，staging 主機上被拒絕的目錄尚未確認；變動也可能是 apply 自己造成的，不是只有一般的資料寫入）；
依 §5.6 判斷可以重跑回復時，同一個檢查再度拒絕的那一次沒有外層文字，目錄是完整的。

**限制**：走訪期間在樹外新建、指向樹內檔案的 hardlink 別名，從尚未讀的目錄 rename 進已讀過的目錄的檔案或子樹，以及被掃描之後換成新 inode 的檔案，不會被「那一次」走訪發現（舊的檢查會拒絕它們，這是放寬的代價）：由下一次 live inspection（停機前一定有一次）與停機後的冷備份兜底；檢查過的讀取者中，`admission_capture` 沒有讀取者，agent 的受管檔案以嚴格 identity 重驗，reader 的 FD 分類在使用時以 inode 重新證明；但 reader 的來源檔案集合（`ReaderSource.groups`、`ReaderNamespace` 的 inode 集合）與 agent 的 socket 閘門會把 layout 當成「哪些檔案或 socket 存在」的集合使用：被漏掉的檔案在來源內的路徑上仍然 fail-closed，只有「來源外的 hardlink 別名」與「走訪期間在已讀目錄新建的 socket」會在那一次走訪被略過，同樣由下一次 live inspection 與停機後的冷備份兜底（這是從程式讀出的結論，沒有端到端重現）。
另一個已知的限制，記的是現狀、不是宣稱它安全：樹內檔案有一個**持續存在**的外部 hardlink 別名（link count 2），而這個檔案在 `central-admission` 那次走訪中剛好被跨目錄 rename（從已讀過的目錄到還沒讀的目錄），
走訪會把同一個 inode 記成兩個名字，成員數等於 link count，別名因此不被那一次走訪看到，admission 接受（舊的檢查會因為目錄列表變動而拒絕）。
`central-pre-stop` 在 `docker stop` 之前再走一次，面對靜止的樹時以 `capture has an uncaptured external hardlink alias [central-pre-stop]` 拒絕，那時什麼都還沒動；
兩次走訪都碰到同樣的 rename 才會到停機後：冷備份（嚴格）以 `capture has an uncaptured external hardlink alias` 拒絕，但回復的 scope 檢查（`central-recovery-scope`）對同一個別名同樣拒絕，
結果是 `central upgrade failed AND recovery failed; persistent journal retained`、stack 停止、journal 與 host writer 保留，依 §5.6 處理，不會自動重啟舊 stack（由程式推得，走到停機後的整條路徑沒有端到端重現；各層的拒絕由本機的 Python harness 鎖住）。
reader 的 FD link count 比對不是這個情況的獨立兜底（它比的是同一份 layout 的成員數，過期的名字也算在內）。
整棵樹的總等待時間沒有固定上限（每個目錄至多 1.55 秒，乘以真的一直在變的目錄數與最多 3 次重走）；apply 進行中的走訪時間與目錄變動速度沒有量測（Issue 作者只在 staging 主機閒置穩態量過約 0.1 秒、沒有變動），
這一段的行為由本機的 Python harness 對真實檔案系統（含背景執行緒持續變動）鎖住，**沒有在 VM 或真實 Docker stack 上驗證**，target 上的結果以
[docs/evidence/wazuh-manager/LATEST.md](../evidence/wazuh-manager/LATEST.md) 為準。

### process 的 FD 表一直在變：無關的 process 不再讓 admission 被隨機拒絕（kjelly/pilot#604）

coordinator 在 admission、預覽、停機後的檢查與套用時，對主機上每個 process 的 `/proc/<pid>/fd` 做同一件事：確認沒有不明的 process 握著 Wazuh 的 alerts 檔。舊版有兩個缺陷，
都讓**與 Wazuh 完全無關**的忙碌 process（Prometheus、`wazuh-modulesd` 這類一直開關 socket 的 process）隨機拒絕整次 admission，重跑一次可能就過：

1. 判斷「這張表穩定了」是把整個 `/proc/<pid>/fd` 的列表前後各讀一次，比較兩份**名單**。socket、pipe、匿名 inode 與不相干的檔案也在名單裡，任何一個在兩次讀取之間出現、消失或換了號碼，就是「沒穩定」；
   六輪都沒穩定就拒絕 `source FD set changed during bounded classification`（Issue #604 的量測：同一個 process 以 0.25 秒間隔取樣 120 次，有 60 次的名單與前一次不同）。
2. 同一個 FD 項目的兩次讀取（先 stat、再讀 fdinfo）不一致時立即拒絕：process 在兩次讀取之間把那個號碼關掉、重開成另一個檔案，就是這個樣子，但舊版把它當成異常
   （`source FD inode/offset metadata differs`、`source FD mount identity is unknown`、`source FD mount device differs from fstat`、`source FD changed during classification`），而且沒有說是哪個 process。

現在：

- **只有「可能與 source 是同一個檔案」的 FD 會讓一輪成為「變動的一輪」**。一輪分兩段：第一段把名單上的每個 FD 分類，第二段重新列出名單，只對可能與 source 有關的 FD（source 的 inode 群組裡的檔案、
  與 source 在同一個檔案系統上的一般檔案、名字在 source 路徑之下的檔案）與第一段無法分類的 FD 再分類一次；其餘的 FD（socket、pipe、匿名 inode、裝置、其他檔案系統的檔案）
  只重新 stat 一次，確認那個號碼仍是同一個檔案。比較的是**分類後的記錄**（device、inode、flags、mount），不是名單：socket 與 pipe 的出現、消失、號碼被重用，**不是變動**，
  一輪就通過、不等待。一個原本無關的號碼被換成指到 source 的檔案（`dup2`、關掉再重開）會被第二段的 stat 發現。
- 與 source 有關的 FD 在兩段之間變了（記錄消失、新增、換成別的檔案、flags 或 mount 不同，或分類途中消失）才是變動的一輪，等待 0.05、0.1、0.2、0.4、0.8 秒後再來，共六輪（一個 process 最多多等 1.55 秒，與以前相同）。
  六輪都沒穩定仍然拒絕，文字格式不變：`central refused: source FD set changed during bounded classification: pid=<pid> comm=[<名稱>] exe=[<路徑>] rounds=6 fds=<號碼…> total=<N>`；
  差別是 `fds=` 只會列出可能與 source 有關的 FD 的號碼（以前會把 socket 的號碼也列進去）。看到這一句，表示那個 process 一直在開關**source 的檔案**（例如一直重開 `alerts.json` 的 `tail`），先結束它或等它穩定，再重跑 `--preview-only`。
- 同一個項目的兩次讀取不一致時，coordinator 會再 stat 一次那個項目：變成另一個檔案或不見了，是變動的一輪（上面那一條）；**仍是同一個檔案**才是真的異常，立即拒絕，
  而且現在**指名 process 與 FD**：`central refused: <原本的文字>: pid=<pid> comm=[<名稱>] exe=[<路徑>] fd=<號碼>`（原本的文字是前綴，後面多了 process 與 FD 號碼，整串不超過 300 個字元）。
  適用的原本文字：`unknown source FD metadata`、`unknown source FD flags`、`source FD inode/offset metadata differs`、`source FD mount identity is unknown`、`source FD mount device differs from fstat`、
  `orphan or unknown protected source FD`、`source FD has an outside hardlink alias`、`native reader has a writable or opaque source FD`、`source FD mount does not expose a closed source alias`、
  `source descriptor has no closed inode group`、`unknown non-alert native reader source group`、`unknown source FD entry`。處置：`ls -l /proc/<pid>/fd/<號碼>` 與 `cat /proc/<pid>/fdinfo/<號碼>` 看那個 process 握著什麼，再依該文字的意思處理。在 admission 或預覽（還沒停機）時被拒絕，沒有改動任何東西，處理後重跑 `--preview-only` 即可；
  同一個掃描在停機之後（`pause`、`cold_ready`、`resume`，回復路徑的 `rollback` 也會經過）也會執行，那種拒絕發生在停機之後，依 §5.6 處理（與下一節 #589 的說法相同）。
  `orphan or unknown protected source FD`（已被輪替刪除的 alerts 檔仍被握著，#592）刻意沒有放寬，只是現在看得出是誰。
- mount id 被重用（核心會把最小的空 id 再發出去）、使得這一輪讀到的 mount table 與 FD 的 device 對不上時，coordinator 會重讀那個 process 的 mount table 一次再判斷；靠過期資料列做的判斷讓那一輪成為變動的一輪，不是拒絕；重讀之後仍對不上才是真的異常（`source FD mount device differs from fstat`，指名 process 與 FD）。
- 「需要 fdinfo 與 mount 資料的 FD 數」的上限（下一節的 `FD_EXPENSIVE_BOUND`）現在是**每一段**各算一次：第二段新出現的 FD 不會讓一張剛好在上限的表超過上限。`FD_ROUNDS`、等待的排程與兩個上限都沒有改。
  第二段對每個無關的 FD 多一次 stat：本機量測約 0.005 ms（20,003 個 FD 共 0.106 秒），所以 262,144 個項目的表第二段約多 1.4 秒。

**沒有改變、仍然是快照**：整個生命週期都落在同一段之內的 FD（開了又關）不會被看見，舊版也看不見；在第一次 stat 之前就消失的項目不處理；一個 process 在第二段進行中被換成另一個 process（pid 重用）
只在兩段之間檢查一次。這個變更沒有放寬任何「同一個檔案、同一組讀取每次都一樣」的拒絕，也沒有動 `source_users()` 對 zombie 與無法讀取 `exe` 的 process 的處理（另案）。

**限制**（記的是現狀）：這一段的行為由本機的 Python harness（合成的 /proc，以及真實 /proc 上的 child process：以 socketpair 高速開關、同檔案系統無關檔案的開關、source 的檔案反覆開關、號碼在 stat 與 fdinfo 之間被重用）與 Go 的 fixture 測試鎖住；
production 主機上 FD 的實際變動速度、shard 規模的 Indexer 與 mount id 被重用的實際頻率沒有量測，target 上的結果以 [docs/evidence/wazuh-manager/LATEST.md](../evidence/wazuh-manager/LATEST.md) 為準。

### process 的 FD 表太大（coordinator 的 source FD 上限，kjelly/pilot#589）

coordinator 在 admission、預覽與套用時，逐一檢查主機上每個 process 打開的檔案（`/proc/<pid>/fd`），確認沒有不明的 process 握著 Wazuh 的 alerts 檔（§3 的「不明 process」）。
資料量大的 stack 裡，Indexer 一個 process 就開了數千個 FD（每個開啟的 shard 約 9.5 個，一台量過的 production stack 約 4,550 個，index 與 shard 越多越多），
舊版對**每個** process 一律在 FD 超過 4096 時拒絕，所以健康的 Indexer 也讓升級在 preview 就被拒絕（只有 `source FD count exceeds bound` 一句，看不出是誰）。現在：

- **歸類的上限**：一個 process 每一輪「通過便宜的前置篩選、需要再讀 fdinfo 與 mount 資料」的 FD 超過 **16384** 個就拒絕（`FD_EXPENSIVE_BOUND`）。
  目錄、socket、不同檔案系統的一般檔案這類一看就與 source 無關的 FD 不計入，所以大部分的 FD 不佔這個額度；Indexer 的 shard 檔案在 Docker volume 與 source 同一個檔案系統時會計入。
  這個上限的時間估算只適用於**每個 process、每一輪、與 source 無關的 FD**：本機量測每個約 0.07–0.1 ms，16,384 個一輪約 1.2–1.7 秒。
  與 source 相關的 FD（alerts 檔的別名）走另一條較貴的路徑，本機量測每個約 0.9 ms（舊版約 1.6 ms），不同 process 的成本會加總，**沒有總量上限，這個上限也不涵蓋它**；
  握著大量相關 FD 的 process 反正會在分類之後被 `unowned process…` 或 `orphan…` 拒絕，所以這個成本只會花在本來就要被拒絕的 stack 上。
- **表的上限**：`/proc/<pid>/fd` 本身超過 **262144** 個項目就拒絕（`FD_TABLE_BOUND`）。coordinator 逐項讀取這個目錄（`os.scandir`），一看到超過就停，不會把整張表讀完；
  停下來時核心已經讀進緩衝的那一批項目不算（`/proc/<pid>/fd` 約 1,365 個、一次 32 KiB），所以**最多多讀一批**。本機以 strace 量過（Python 的 `os.scandir`，上限 100）：50,000 個項目的一般目錄與 20,000 個 FD 的 `/proc/<pid>/fd` 都只發出 1 次 `getdents64`，整張讀完則分別是 48 次與 19 次。
- 兩個都是 coordinator 的常數，不是 `--timeout`，也不是 inventory 變數，沒有任何旗標可以調整。超過時**一律拒絕，不會略過那個 process**：沒有分類的 FD 無法證明與 source 無關。
- 與 source 相關的 FD（握著現行 alerts 檔的主機 process、已被刪除而沒有名字的檔案、producer 持有的非 alert 的已刪除 log）不論在表中的哪個位置，分類都與以前相同，
  拒絕的原因也相同（`unowned process retains a Wazuh producer source FD`、`orphan or unknown protected source FD`；後者從 #604 起指名 process 與 FD，見上一節）。

超過上限時的拒絕文字：

`central refused: source FD count exceeds bound: pid=<pid> comm=[<名稱>] exe=[<路徑>] count=<N> bound=<B> kind=classified|table`

- `pid`、`comm`、`exe` 是被拒絕的那個 process（comm 與 exe 經過字元縮減，讀不到時是 `?`）。`kind=classified` 是歸類的上限（`bound=16384`），`kind=table` 是表的上限（`bound=262144`）。
- `count` 是掃描**停下來**的值，一律是上限加一，**不是**那個 process 真正的 FD 數：coordinator 一超過上限就停，不再數下去。
- 常見原因是 Indexer 的開啟 shard 數遠超過預期（歸類的 16384 約等於 1,700 個 shard 的量；留有餘裕的估算，推導在 `ReaderSource.FD_EXPENSIVE_BOUND` 的註解）。預覽清理 helper 不再有自己的 FD 上限（#593，見下面的限制 (1)），所以端到端的上限就是這個歸類上限與表的上限；#593 之前 8193 到 16384 這一段被預覽清理 helper 的 8192 擋下，沒有在 target 上演練過。
  先確認那個 process 是不是 Indexer、它為什麼開了這麼多檔案（shard 數、保留政策）；**不需要為了舊的 4096 而改 Indexer 的保留設定**，計入歸類額度的 FD 在 16384 個以內就不會被這個上限拒絕。
  **確實超過 16384 時，唯一的出路是讓那個 process 開著的 shard 變少**（原則：減少 Indexer 同時開啟的 shard，例如關閉或依保留策略刪除舊的 index；這是 Indexer 的維運，pilot 不替你做，本文也沒有演練過任何一種做法），之後重跑 `--preview-only`。
  這個上限是固定常數，沒有旗標或變數可以調整：更大的 stack 仍然會被拒絕並指名 process，請把拒絕文字回報（kjelly/pilot#589）。
  在 admission 與預覽（還沒停機）時被拒絕，沒有改動任何東西，預覽用的 scope 與 host writer 由預覽清理 helper 移除（見下面的限制 (1)）。同一個掃描在 pause、cold_ready 與 resume 時也會執行，那時是套用階段、Indexer 已經停止；
  admission 通過之後才有某個 process 長到超過上限的情況沒有演練過，那種拒絕發生在停機之後，依 §5.6 處理。
- 同一個 process 的 FD 在掃描期間一直新增或關閉、整輪都沒穩定時，拒絕的是另一句 `source FD set changed during bounded classification`（#326；#604 起只算可能與 source 有關的 FD，見上一節），不是這一句。

**限制**（記的是現狀）：(1) 預覽用的 helper（`playbooks/files/pilot-wazuh-delivery` 的預覽清理 `PreviewTools.remove`）原本有自己另一組固定的上限（8192 個 process、一個 process 8192 個 FD、一個 cmdline 65536 位元組），
從 #593 起移除：`/proc`、每個 cmdline 與每個 FD 表都逐項串流讀取，沒有任何數量或長度會讓清理拒絕，所以沒有 holder 的主機不再因為 process 或 FD 很多，而留下 host writer 與預覽 scope（修正前，一台有 17,000 個 FD 的 process 就會這樣，target 上觀察到）。
讀取時間隨 process 與 FD 的總數線性成長，沒有上限：process 很多的主機上清理會比以前久，而不是被拒絕（這一段時間在 target 上沒有量測）。清理仍然拒絕真正的 holder（名稱或工作目錄在預覽 scope 內、或開著 scope 的成員）、讀不到的 process 與 foreign replacement，
拒絕時保留預覽 scope 與 host writer（不確定就保留，設計如此），文字是 `preview child has not exited`、`preview child retains its scope`、`preview child retains an open member` 或 `preview process is unreadable`，後面接 `: pid=<pid> [fd=<n>] processes=<已讀的 process 數>`
（只有整數，不含 command line、路徑或 comm）；只有讀取途中消失的 process 才被略過。被這樣拒絕之後，host writer 與預覽 scope 仍在，之後的 hotfix 在唯讀偵測會被 `active Wazuh writer prevents a stable external read` 拒絕，CLI 說「沒有變更任何東西」的那一句在這種情況不成立；
文字裡的 pid 指出是哪個 process。清除這個狀態沒有設計過的做法，也不建議手動刪除 `writer-active.json` 或預覽 scope。在 target 上觀察過一次（Issue #593 的 evidence，單次、單一狀態）：先結束持有預覽 scope 的 process，再用 §5.1 的 break-glass 指令（`wazuh_writer_resume_owner` 是 `writer-active.json` 裡的 `owner`，`wazuh_confirm_previous_operation_stopped=true`、`wazuh_recover=true`）執行一次：指令以 `central refused: no active central transaction to recover` 結束（退出碼 2），但它的收尾步驟釋放了 host writer，之後的 `--preview-only` 恢復通過；預覽 scope 目錄仍留在 `/run` 底下（沒有 process 持有它，沒有擋住之後的預覽）。這是對一個狀態的觀察，不是保證；持有者仍在執行時執行這個指令的結果沒有試過。
這段拒絕文字（含 pid）目前只出現在 Ansible 輸出的 `Preview cleanup retained … reason=…` 那一行；CLI 不顯示它（CLI 的呈現不在 #593 的範圍）。
**跨版本方向**：舊版 pilot 寫下、釘住舊 delivery helper digest 的 journal 與 replay receipt，由這一版接受（coordinator 的 `HELPER_SUCCESSORS` 宣告「舊 digest 對應目前 digest」的一對一 successor，原 fingerprints 不被改寫）；
反過來，這一版寫下的 journal 若用**舊版 pilot 的 checkout** 做 break-glass 回復，舊版 coordinator 逐位元比對 digest，會（journal 帶 reader 時）以 `reader proof tool differs from tracked source` 拒絕，所以 break-glass 一律用寫下那份 journal 的同一版或更新版的 checkout。這個方向是讀舊版原始碼得出的，沒有在舊版 checkout 或 target 上實跑；正向（舊 journal、新 checkout）在 target 上實跑過：BASE 的升級在 `switching` 被殺，journal 釘舊 digest，用這一版的 checkout 以 §5.1 的指令回復，退出碼 0、stack 回到 4.14.1、已安裝的 helper 換成新 digest；同一份 journal 配「第三種位元組」的 helper 則以 `reader proof tool differs from tracked source` 拒絕並保留 journal 與 writer；這一版自己對「已部署的 helper 與 journal 釘住的 digest 不符」的拒絕有本機測試鎖住。
(2) 已被輪替刪除的 alerts 檔仍被 `wazuh-csyslogd` 握著時，由 `orphan or unknown protected source FD` 拒絕，這是刻意不放寬的規則，不在這次範圍（追蹤：kjelly/pilot#592）。
Issue #589 的回報者在這個上限之外還遇到這第二個拒絕：被輪替刪除的 alerts 檔被落後的 producer（例如 `wazuh-csyslogd`）持有時，admission 拒絕；
回報者的主機是重啟 manager container，讓 csyslogd 改持有現行檔案之後通過。這是 pilot **沒有驗證過**的人工處置，而且重啟可能讓 csyslogd 對舊檔尚未轉送的尾段遺失，所以本文不把它當成建議做法。
(3) 這一段的文字與行為由本機的 Python harness（合成的 /proc 與真實 /proc 上的 child process）與 Go 的 fixture 測試鎖住，這個拒絕文字**沒有在 production 主機上被觸發過**；它在 vm-target 上以一個 17,000 個 FD 的 process 觸發過一次（見 LATEST.md 指向的紀錄）；
production 主機上 FD 的實際變動速度沒有量測，target 上的結果以 [docs/evidence/wazuh-manager/LATEST.md](../evidence/wazuh-manager/LATEST.md) 為準。

### 備份不會自動清除

每次升級嘗試（含失敗後回復）在 `/var/backups/pilot/wazuh/central-<owner>` 留下一份完整冷備份：4.14.1 → 4.14.11 在上述測試資料集上量到約 9.1 GB
（4.14.1 → 4.14.9 的觀察值是 8.9–10.6 GiB）；隨資料量成長。重複嘗試會累積，最終讓停機前的容量檢查拒絕下一次升級；清理規則見 spec §2 的已知限制。追蹤：kjelly/pilot#583。

## 3. 前置條件與拒絕

任何一項不成立都在停機前拒絕、不改動任何東西。下列訊息都是在 candidate 上實際觸發並確認「沒有任何改動」（升級前後的容器、image、compose 雜湊與 journal 完全相同；登記表有 `(null)` 版本 agent 的案例，登記表只差測試用的那一筆登記）的：

| 情況 | coordinator 的 typed 拒絕 |
|------|---------------------------|
| 沒有授權的 4.14.1 → 4.14.11，或表外的版本（例如 4.14.10），或升級後再套預設的 4.14.1／降級到 4.14.9 | `central refused: only explicit central 4.14.1 -> 4.14.9 and 4.14.1 -> 4.14.11 upgrades are supported` |
| manager 已有主機 reader、帶授權但沒有重送確認（hotfix 一律帶確認，只有直接用 `ansible-playbook` 才會碰到） | `central refused: configured version upgrade requires rsyslog downtime and replay acknowledgement` |
| 登記表有從未連線（版本 `(null)`）的 agent | `central refused: unknown retained agent version in manager registry (agent ID <ID>)` |
| 有被中斷、尚未回復的交易（一般 apply） | `another Wazuh writer owns this host; inspect and explicitly resume if interrupted` |
| 版本組合不是轉換表列出的 `wazuh_upgrade_only_from` 來源，或 `--upgrade-only-from` 搭配 `--recover` 或沒有 `--upgrade`（只有直接用 `ansible-playbook` 手動帶 `wazuh_upgrade_only_from` 才會碰到） | `upgrade-only source is not a listed central transition source of the target`、`upgrade-only cannot be combined with recovery`、`upgrade-only requires the explicit upgrade authorization` |
| 有被中斷、尚未回復的交易（hotfix 的偵測階段） | `active Wazuh writer prevents a stable external read`，並指向本文 §5 |

同機有 log-shipping 的 `pilot-promtail`（§2「同機的 log-shipping」）時，另有下列拒絕與處置。這些文字取自 coordinator 的原始碼與它的原生測試（以真實擷取建出的 Docker 模型）。已在 target 上觸發過的有：不明 process（容器內 `docker exec` 起的 `tail`、主機上的 `tail -F`、另一個以可寫 bind 掛載的容器）被拒絕、升級已提交後觀察者無法重啟（COMMITTED 文字，journal 與 writer 保留，`wazuh_recover=true` 在修好後完成）、admission 之後 `docker stop` 之前觀察者被改動（RECOVERED 文字，stack 沒被動過，同樣要 break-glass）、被重建的同名容器在回復時被接受；其餘的列（例如 `docker stop` 後仍在執行、回復之後重啟失敗）**還沒有在 target 上逐一觸發**；
target 上實際跑過什麼，以 [docs/evidence/wazuh-manager/LATEST.md](../evidence/wazuh-manager/LATEST.md) 為準。前面的「不明 process」類都在 admission 階段拒絕（preview 也會），沒有改動任何東西；最後兩列是套用階段的失敗，其中「`docker stop` 之前被改動」那一列會留下 journal 與 host writer：

| 情況 | 操作者看到的 typed 文字 | 狀態與處置 |
|------|------------------------|------------|
| 有不明的 process 持有 `alerts.json`：主機上的 `tail -F`，或 `docker exec` 進 `pilot-promtail` 起的 shell（同一個 cgroup、但不是容器的 init process，不被接納） | `central refused: unowned process retains a Wazuh producer source FD` | 沒有改動。結束那個 process（或等它結束）後重跑 `--preview-only` |
| 登記的容器身分或形狀不符：image 倉庫不同、privileged、logs 掛載不是唯讀同路徑 bind 或有多個與 stack 重疊的 mount、init process 的 FD 可寫、不透明或在可寫 mount 上、admission 之後容器被改動、名稱查詢回傳多個容器 | `central refused: known source observer does not match its registered identity`、`central refused: known source observer holds a writable or opaque source FD or one on a writable mount`、`central refused: known source observer changed during source exclusion`、`central refused: known source observer name is ambiguous` | 沒有改動。用 `docker inspect pilot-promtail` 對照 §2 的條件；不符的容器先用 log-shipping 的一般部署重建成登記的形狀，或自行移除該容器（升級後再部署 log-shipping），再重跑 `--preview-only` |
| 剛過 UTC 00:00 的 Wazuh alerts 輪替之後，持有檔案的 process（含 `pilot-promtail`）還握著已被輪替掉、沒有名字的舊檔案（短暫，預期會發生；持續多久沒有量測） | `central refused: orphan or unknown protected source FD: pid=<pid> comm=[<名稱>] exe=[<路徑>] fd=<號碼>` | 沒有改動。稍後重跑 `--preview-only`。orphan 的判斷刻意不為觀察者放寬，不要為此改 coordinator；任何其他 process 持有不明或已無名字的 alerts 檔也是這個訊息 |
| 套用已經開始、`docker stop` 之前，觀察者被改動（`known source observer changed since it was admitted`：例如被改名、換 image、加 privileged、logs 掛載不見，或被重建成不符登記形狀的容器；admission 之後可能隔了數個 image 下載的時間。若被重建成符合登記形狀、正在執行且接在目前 `_data` 的容器，coordinator 會自行回復並接受它，是下一列的 FAILED 文字，不需要 break-glass） | `central refused: central upgrade failed and was recovered, but a known source observer it stopped did not restart; journal retained`（文字說它「停止過」，實際上這種情況它**沒有被停止也沒有被啟動**；內層原因接在後面的 ` \| caused by: ` 之後，內層若不是 coordinator 自己的 typed 拒絕〔例如 `docker` 指令失敗〕只顯示 `non-refusal error`，內容刻意不印，要自己看容器） | stack 沒有被動過（回到 4.14.1，沒有留下新容器），但 journal 與 host writer 保留，一般 apply 與 hotfix 都被拒絕，**需要 §5.5 的 break-glass**（`wazuh_recover=true`）：先用 `docker inspect pilot-promtail` 找出被改動的地方並修好或用 log-shipping 的一般部署重建，再跑回復指令 |
| 套用已經開始、停止 stack 之前，`docker stop` 後觀察者仍在執行（`known source observer did not stop`），或停止後它的 process 仍持有 alerts 檔 | `central refused: central upgrade failed; previous images, data and availability recovered \| caused by: <失敗的原因>` | coordinator 自己回復舊 stack；觀察者若已停止就重啟，若根本沒停就確認它仍在執行並接在目前的 `_data`（不需要 break-glass）。回復後重跑前，先檢查 `pilot-promtail` 為什麼停不下來。回復時重啟失敗則是 §5.5 的情形 |

另外：

- manager 的原生版本必須是 4.14.1（或已是 4.14.11）。
- 登記表不得有 pre-4.14 的 agent，或版本高於目標的 agent。#476 缺列的 agent 正是版本 `(null)` 的狀態，所以升級前必須先處理；移除用
  `docker exec single-node-wazuh.manager-1 /var/ossec/bin/manage_agents -r <ID>`（spec「版本契約細節」，已有原生驗證）。
  「重啟 `wazuh-modulesd` 補回缺列」目前只是開發 VM 上的觀察，尚未以 candidate 在 target 驗證，因此不是這份 runbook 的處理程序。
- inventory 的 `wazuh-manager` group 恰好一台主機（否則 hotfix 在任何呼叫前拒絕）。
- `wazuh_version`（與 wazuh-fim 共用的 release）若在 inventory 設了不同於目標的值，playbook 的版本輸入一致性檢查會拒絕。
- 偵測階段讀不到 manager 版本的三種情形都已用真實輸出確認，整次拒絕、沒有變更任何東西：coordinator 未安裝（訊息指向先用 `pilot deploy` 部署一次
  wazuh-manager）、連不上 manager、`--limit` 選不中 manager。

## 4. 升級完成後

1. 用設定變更把 `wazuh_docker_version: "4.14.11"` 補進 manager group 的 inventory。沒補的話，之後的一般部署會因降級保護在
   wazuh-manager 被 typed 拒絕（實測：回到預設的 4.14.1 時被拒絕、沒有改動；`-e wazuh_docker_version=4.14.11` 的一般 apply `--check --diff` 與
   真實 apply 都是 `changed=0`）。這是設定 PR，不是這個指令的一部分。
2. 驗收看外部行為。C1、C2、C3、C12 與原生版本已由指令在升級後自動執行（§2 第 4 點），不需要手動再跑；其餘仍要手動：三個 image 的版本、`agent_control -i` 回報的 agent 版本（agent 維持 4.14.1，狀態 Active；[console 觀察](../evidence/wazuh-manager/issue-488-console-observations.md)）；
   整份 `pilot verify docs/verification/wazuh-manager.md`（升級後實測 12/0/0；其中 C10、C11 指令不跑）與 `docs/verification/wazuh-fim.md`（33/0/0）。若這台 manager
   沒有轉送目的地（沒有 `siem-log-server` 別名、沒有主機 reader），C10 與 C11 本來就不適用而失敗：回滾到升級前的快照後驗證，4.14.1 在同樣狀態下也是 10 通過、2 失敗（[console 觀察](../evidence/wazuh-manager/issue-488-console-observations.md)）。
3. **升級後第一次一般的 wazuh-manager 部署會把轉送收斂到 inventory 的設定。**指令自己的相同參數重跑（§2 第 5 點）只走 version-only 路徑，**不會**移除舊式區塊，也不會重建 manager 容器；下面描述的移除與重建只發生在之後一般的 `pilot deploy`。 實測：舊式 `<syslog_output>` 的 manager，升級後第一次一般 apply
   （inventory 沒有轉送目的地）移除了舊式區塊並重建 manager 容器（`changed=2`），`wazuh-csyslogd` 停止。inventory 有設轉送目的地時，同一個動作會改為嘗試
   啟用主機 rsyslog reader（本次未實測）；那需要主機的 rsyslog 通過 #491 的資格化（系列、套件完整性與行為，見 [wazuh-manager runbook §4](wazuh-manager.md)），否則會在改動前被 typed 拒絕。正式環境若仍是舊式轉送，
   升級前先確認這一點，並把「升級」與「轉送遷移」當成兩個分開的變更。
4. 升級後以並行註冊（例如 20 個同時）確認 wazuh-db 的 agent 資料列不再缺少。實測：manager 4.14.11 上共 175 次並行註冊（協定模擬 30 個×3、5 個×5、
   真實 `agent-auth` 20 個×3）缺 0 筆；同樣的測試在 4.14.1 上缺 62 筆（模擬與真實各佔一部分），所以這個測試分辨得出差異。
   測試註冊的 agent 沒有版本，會讓之後的升級被拒絕，量測完要用 `manage_agents -r` 移除。

## 5. 被中斷的升級（break-glass）

process 被殺或 runner 被取消不一定會停掉遠端的 coordinator：它是 manager 主機上獨立的行程，只殺 controller 端時它照常跑完（實測三次）；直接對 coordinator 行程送 SIGKILL 才會停在交易中途（實測）。
無論哪一種，host writer 標記或中央 journal 會留下，阻止任何一般 run 與這個指令；它們在偵測階段就拒絕並指向這一節。回復只能在部署主機上用
spec 定義的 break-glass 參數直接執行 `ansible-playbook`；`pilot hotfix` 沒有任何旗標傳遞這些參數，它們也不該放在 vars 檔或 inventory
（`wazuh_recover=true` 在 `--check` 預覽會被 playbook 拒絕，所以 vars 檔帶入也到不了 hotfix 的套用）。

### 5.1 coordinator 在交易中途被殺（journal 停在 `switching`，stack 是停止的）

實測的做法是在 `switching` 階段用 `SIGSTOP` 凍結、再 `SIGKILL` coordinator 與 controller 端的 hotfix 與 ansible-playbook（注意：coordinator 的行程名稱是
`/usr/local/sbin/pilot-wazuh-transaction` 與 Ansible 暫存目錄裡的 `wazuh-transaction.py`，用 `pkill -f 'wazuh-[t]ransaction'` 才會兩者都比對到）。此時：

- 三個容器是 exited，`/var/backups/pilot/wazuh/central-active.json` 的 phase 是 `switching`，`writer-active.json` 存在。同機有 log-shipping 的 `pilot-promtail` 時，它在這個狀態也是停止的
  （journal `observers` 的 `state` 是 `stopped`）；下面的回復指令在 stack 還原之後的終態重啟它，失敗時見 §5.5。
- 一般 apply（帶或不帶升級變數）被拒絕：`another Wazuh writer owns this host; inspect and explicitly resume if interrupted`；`pilot hotfix --preview-only`
  在偵測階段被拒絕：`active Wazuh writer prevents a stable external read`。
- 錯的 resume owner 被拒絕（`interrupted writer owner or component does not match`），缺確認旗標被拒絕
  （`resume requires confirmation that the previous operation has stopped`）；這些被拒絕的嘗試都沒有動到 journal。

回復（在部署主機上；owner 是 `/var/backups/pilot/wazuh/central-active.json` 裡 `owner` 欄位的 32 位十六進位字串，在 manager 上以 root 讀取）：

```bash
# 一次性準備（部署主機）：<workspace> 是放 hosts.yml 的目錄；這一步由 hosts.yml 產生 <workspace>/inventory.yml 與 group_vars
pilot inventory generate --dir <workspace>
# ansible.cfg 的 ssh_args 指定 ControlPath=~/.ansible/cp/pilot-%C：這個目錄不存在時手動執行的 ssh 連線會失敗
# （pilot 自己的 run 使用它另建的目錄，所以不會碰到；手動執行要自己建）
mkdir -p ~/.ansible/cp

ansible-playbook -i <workspace>/inventory.yml playbooks/apply/wazuh-manager-apply.yml -l <manager> -e stage=<stage> \
  -e wazuh_writer_resume_owner=<owner> -e wazuh_confirm_previous_operation_stopped=true -e wazuh_recover=true
```

`<stage>` 是 `sandbox`、`staging` 或 `prod`，必須等於這台 manager 在 inventory 的環境 group（沒有被歸進 `staging`／`prod` 就是 `sandbox`）；
`staging` 另外要加 `-e confirm_staging=true`，`prod` 要加 `-e confirm_prod=true`（`staging_attested_within_hours` 預設 168，不必另帶；與一般 apply 的 stage gate 相同，
缺了或不一致會在任何變更之前被擋下）。這個指令沒有列出 vault 或其他 vars 檔：你平常部署 wazuh-manager 用的 `-e @<檔案>` 照樣加上。實測：退出碼 0（`ok=32 changed=1`），三個容器回到 4.14.1 並運作、compose 雜湊還原、journal 與 writer
標記清空、manager 12/0/0 與 wazuh-fim 33/0/0；冷備份（約 9.1 GB）與提取到本機的 4.14.11 image 仍留著，rsyslog 行程因暫停而重新啟動。之後再用
`pilot hotfix wazuh-manager-upgrade --preview-only` 確認狀態，需要時重跑一次本指令。

交易期間 rsyslog 被交易之外重啟或停止（交易尚未暫停 reader 之前，journal 的 `reader.phase` 是 `admitted`、`producer-stop-intent` 或 `producers-stopped`）時，同一個回復指令的行為取決於 rsyslog 當時是否在運作：在運作時，回復採用新的 invocation 並還原 4.14.1；沒有在運作時，回復先還原 4.14.1 stack，再以 `reader stopped outside the transaction before any reader effect; producers restored, start the reader and rerun recovery` 拒絕並保留 journal 與 writer 標記，不替 reader 啟動。先自己啟動 rsyslog（`systemctl start rsyslog.service`，確認它與 `syslog.socket` 都是 active），再以同一組參數重跑回復指令。細節與其他拒絕訊息見 [wazuh-manager runbook](wazuh-manager.md) 的 4.3 與 4.5。

### 5.2 controller 被殺，但遠端的 coordinator 已經跑完

觀察到（三次，回復都得到退出碼 2，訊息逐字見 [console 觀察](../evidence/wazuh-manager/issue-488-console-observations.md)；其中一次用監控確認機制）：hotfix 與 ansible-playbook 被殺後，coordinator 繼續走完 `validating`、`committed`，中央 journal 被收掉，stack 停在 4.14.11，但 `writer-active.json` 留著，
所以一般 apply 與 hotfix 仍被拒絕。此時上面的回復指令會得到退出碼 2、`central refused: no active central transaction to recover`（因為已經沒有交易可回復），
但 playbook 的收尾會清除 writer 標記，之後 manager 在 4.14.11、journal 與 writer 都是空的。這種結果的判斷方式：`--preview-only` 應該印「已是目標版本」，
並用 spec 驗收。先看 `central-active.json` 是否還在、phase 是什麼，再決定是哪一種；不確定時不要直接重跑 hotfix。

### 5.3 切換中途失敗（不是被殺）

這種情況 coordinator **嘗試**自己回復，回復成功時不需要 break-glass：實測在 indexer 切換到 4.14.11 時被停掉，hotfix 結束碼 1，原因 `central upgrade failed; previous images, data and availability recovered | caused by: <失敗的原因>`，
容器、image id 與 compose 雜湊回到升級前、沒有留下 journal，manager 12/0/0 與 wazuh-fim 33/0/0，冷備份保留；回復後重跑同一個指令成功（6 分 44 秒）。
同機有 log-shipping 的 `pilot-promtail` 時，coordinator 自己的回復也會在資料還原之後重啟同一個容器（`docs/evidence/wazuh-manager/LATEST.md` 的手動演練 F5 在升級中途失敗後驗證了這一點：回復後重啟同一個容器並接上目前的 `_data`；上面 §5.3 的其餘回復案例那次實跑的拓樸沒有 `pilot-promtail`）；重啟失敗時見 §5.5。

升級失敗、回復成功，但回復期間有 agent 註冊進來且版本讀不到（或比還原後的 manager 新）時，指令仍照上面的文字說「已回復」；
`fleet_compatible=false` 的降級結果（`restored_baseline_with_unverified_agent` 或 `restored_baseline_with_newer_agent`）只記在 coordinator 的結果與 manifest 的 `new_agents`。
下一次升級會在 admission 以 `unknown retained agent version in manager registry (agent ID <N>)` 拒絕，所以不會在沒有處理那個 agent 的情況下繼續（依 §3 處理後再升級）。

### 5.4 偵測之後 manager 的版本變了（確認之後的競態）

偵測、預覽、確認與套用之間有時間差：這段期間別的執行（另一個人跑同一個 hotfix、一般 apply 帶授權）可能已改變 manager。coordinator 在 host writer lock
之內、任何變更與 #491 的 reader 資格化之前，用 `--upgrade-only-from <偵測到的版本>` 重新比對，結果只有三種：

| 在 lock 之內看到的版本 | 結果 |
|------|------|
| 等於偵測到的來源 | 照常升級，回報 `upgraded` |
| 已是 4.14.11 | 什麼都不做，回報 `already-target`，這台主機的 play 在此結束（一般任務，包括移除舊式轉送區塊，也不會執行）；指令印「在套用時已是 4.14.11 … 這次執行沒有做升級」，繼續驗收與重跑 |
| 其他版本、全新（沒有 stack）、有 `--recover` | typed 拒絕，沒有任何變更：`manager release changed since it was confirmed`、`upgrade-only found no central stack; a fresh install is not a version-only operation`、`upgrade-only cannot be combined with recovery` |

typed 拒絕時重新跑 `--preview-only` 讀取 manager 現在的版本，再決定下一步；不要直接重跑 `--force`。

### 5.5 同機 `pilot-promtail` 重啟失敗（stack 的結果成立，journal 與 writer 保留）

只在同機有 log-shipping 的 `pilot-promtail`（§2「同機的 log-shipping」）時才會碰到。coordinator 在寫完終態 phase 之後、移除 journal 之前重啟它停止過的容器；重啟沒成功時，
指令**不回報成功**，也**不回復已經 commit 的升級**，而是以非 0 結束，並印出下列兩種 typed 文字之一：

| 重啟失敗時交易的終態 | typed 文字 |
|----------------------|------------|
| 升級已 commit（stack 在 4.14.11） | `central refused: central upgrade committed but a known source observer it stopped did not restart; journal retained` |
| 升級失敗並已回復（stack 回到 4.14.1），或停止 stack 之前就回復 | `central refused: central upgrade failed and was recovered, but a known source observer it stopped did not restart; journal retained` |

此時的狀態：

- stack 的結果成立：第一種是 4.14.11、第二種是 4.14.1（兩者的資料與容器都已完成各自的驗證）。指令不印「已升級」，執行紀錄是 `failed`。
- `/var/backups/pilot/wazuh/central-active.json` 還在，phase 是 `committed`、`recovered` 或 `recovered-before-switch`，`writer-active.json` 也還在，所以一般 apply 與 hotfix 都被拒絕（同 §5.2）。
  journal 的 `observers` 欄位記錄它停止的容器；`state` 是 `stop-intent` 或 `stopped` 就是還欠一次重啟。
- `pilot-promtail` 通常是停止的（也可能是在執行、但接在已被換掉的舊 `_data` 上）。內層原因（容器不見了或被換掉、`docker start` 失敗、啟動後沒有 pid、接在舊的目錄上）：coordinator 自己的 typed 拒絕會接在 ` | caused by: ` 之後印出；`docker` 指令這類非 typed 的失敗只顯示 `non-refusal error`，要自己看容器。
  第二種文字也會出現在「admission 之後、`docker stop` 之前觀察者被改動」的情況（§3 第二張表第一列）：那時容器其實沒有被停止過，stack 也沒有被動過，但 journal 與 writer 同樣保留，處置相同。

先檢查（在 manager 主機上以 root）：

```bash
docker ps -a --filter 'name=^/?pilot-promtail$' --no-trunc --format '{{.ID}} {{.Names}} {{.Status}}'
docker inspect pilot-promtail --format '{{.Id}} running={{.State.Running}} pid={{.State.Pid}}'
docker logs --tail 50 pilot-promtail
python3 -c "import json;d=json.load(open('/var/backups/pilot/wazuh/central-active.json'));print(d['phase'],[(o['name'],o['id'],o['state']) for o in d.get('observers',[])])"
```

重試：用 §5.1 同一個 break-glass 回復指令（`wazuh_recover=true`，owner 是上面 `central-active.json` 的 `owner` 欄位；staging／prod 要帶與一般 apply 相同的 stage 與確認變數）。
phase 已是終態，所以回復只會確認 stack 的有效狀態仍與 journal 相符，然後重啟同一個容器（已經在執行就不再 `docker start`）、確認它看到目前的 `_data`，成功才移除 journal 並放掉 writer；
再失敗會是同一種 typed 文字，journal 與 writer 繼續保留，修好容器後再重跑。

容器被刪除或重建時：journal 記錄的容器 Id 若已不存在，只有「名稱是 `pilot-promtail` 的容器恰好一個、通過與 admission 相同的身分檢查、正在執行、並且已經接在主機上目前的 `_data`」才被接受
（journal 記為 `replaced`，交易不會替它 `start` 或 `stop`）。所以要先讓這樣一個容器存在：用 log-shipping 的一般部署重建（`pilot deploy --component log-shipping`），確認 `docker inspect` 顯示它在執行，再重跑回復指令。
任何一項不符（沒有容器、有兩個、image 或掛載與登記的形狀不同、沒在執行、接在舊的目錄上）都會再次拒絕，不會替你啟動或改動它。要手動確認它接在目前的 `_data`（volume 名稱以 `docker inspect pilot-promtail` 的 Mounts 為準，單節點 stack 是 `single-node_wazuh_logs`）：

```bash
pid=$(docker inspect -f '{{.State.Pid}}' pilot-promtail)
d=/var/lib/docker/volumes/single-node_wazuh_logs/_data
stat -c '%d:%i' "/proc/$pid/root$d" "$d"   # 兩個輸出必須相同
```

限制：這一節的 break-glass 重試（改名還回去後的 `wazuh_recover=true`、容器被重建後的重試）已在 target 上實跑（evidence 的 D4／M-D4、D8、D6／M-D6）；尚未在 target 實跑的是重啟再失敗後的再次重試、coordinator 被 SIGKILL 後以 `stopped` 狀態回復，這兩項只有 coordinator 的原生測試（以真實擷取建出的 Docker 模型）覆蓋；`pilot-promtail` 停止期間的 alerts 在 Loki 端是否完整、追趕時 Loki 是否回 429，仍然沒有驗證。

### 5.6 自動回復也失敗（`central upgrade failed AND recovery failed; persistent journal retained`）

升級失敗之後，coordinator 的自動回復（還原冷備份、換回舊 image、等舊 stack 恢復健康、核對 agent 登記表）本身也可能失敗。這時指令以非 0 結束，
**不說已回復**，輸出的「原因」依序列出外層訊息與內層原因，格式是 `central upgrade failed AND recovery failed; persistent journal retained | caused by: <回復失敗的原因> | caused by: <一開始升級失敗的原因>`
（兩個 ` | caused by: ` 各是一個 typed 拒絕；超過 300 字元時每一段等比例縮短並以 `...` 結尾，先看前面的段落；內層文字與前一段已引用的文字相同時不重複印，所以回復與原本的升級因為同一個原因失敗時只會看到兩段，實測見下）。三段都很長時，扣掉分隔文字後的字元數由各段依長度公平分配，超過的段從結尾切掉，每段約剩 90 到 100 字元：
只有 `last probe:` 的原因很長時，被切掉的是那個原因，shard 狀態完整；`last probe:` 的原因與最內層的原因都很長時，等待那一段只剩約 100 字元，shard 狀態的最後幾個欄位可能被切掉（例如 `unass...`）。
這個文字只印這一次，被切掉的部分沒有在別處留存；要知道真正的原因就到 manager 上看 `docker logs` 與 indexer 的 `_cluster/health`。manager 可能停在升級中途（容器停止、版本或資料不確定）：
`/var/backups/pilot/wazuh/central-active.json` 的 phase 通常是 `recovering`（以檔案內容為準），`writer-active.json` 保留，所以一般 apply 與 hotfix 都被拒絕（同 §5.2）。

**重跑回復之前先讀這一段**：回復指令（§5.1 的 `wazuh_recover=true`）對停在 `recovering` 的 journal 怎麼做，取決於 journal 是否**證明冷備份還原已經完成**
（`central-active.json` 的 `reader` 欄位：`data_epoch` 等於 `restore_plan.epoch`，啟用 reader 時另外要求 `restore_intent.state` 是 `restored`；兩者由還原本身在同一次寫入記下，只有還原做完才會成立）：

- **還原已完成**（還原之後才失敗：等健康逾時、agent 登記表的判斷拒絕、`compose up` 失敗；對應下表前四列，`compose up` 失敗歸在最後的「其他」列）：回復**不再**停止 stack、移除容器、載入 image 或還原冷備份，
  只啟動還原後的 stack（容器已在執行就不動它），並重做與第一次相同的驗證（compose 雜湊與 persisted graph、image tag、等健康、資料、canary、layout、reader 與 agent 登記表），
  全部通過才完成並放掉 owner。第一次還原之後才寫進去的東西（新的 alerts、剛註冊的 agent）因此保留，新的 agent 記錄在結果的 `new_agents`。
  某一項驗證失敗時，指令以 typed 拒絕結束，沒有任何破壞性動作（只有 `compose up` 與 image tag 這兩個冪等的動作可能已經做過）：journal 與 `writer-active.json` 保留（`writer-active.json` 的 `mode` 會由 `apply` 變成 `recover`：回復接手了 writer，仍然持有），journal 只會前進到第一次嘗試本來就會寫的 phase（reader 從 `reader-active` 到 `producers-start-intent`、從 `active` 到 `final`），不會倒退，
  先修好原因再重跑同一個指令。有 rsyslog reader 時，reader 的狀態依 journal 的 `reader.phase` 接續：已經對外啟動（`reader-active`、`producers-start-intent`、`active`、`final`）的 reader 不會再被停止或重啟，
  只重新驗證它仍在運作；還沒啟動的（`cursor-*`、`queue-sealed`）依原本的程序（retire cursor、resume）接續，reader 只啟動一次。
- **還原未完成**（還原做到一半被打斷、journal 沒有 `reader` 欄位的舊 journal）：與以前相同，會再做一次完整的冷備份還原，把資料目錄再蓋回升級前的備份；
  第一次還原之後才寫進去的東西會被清掉。

先判斷是哪一種原因，再決定要不要重跑：

| 內層原因（`caused by:` 之後的文字） | 意思 | 怎麼做 |
|----------------------------------|------|--------|
| `central health wait timed out after <秒> seconds (stalled\|ceiling); shards <狀態> <百分比>% init=<n> reloc=<n> unassigned=<n>; last probe: <原因>` | 還原後的 stack 沒有恢復健康：`stalled` 是 20 分鐘內 shard 沒有任何進展，`ceiling` 是一直有進展但 1 小時的上限到了（見上面「等待 stack 恢復健康」）；中間是最後一次讀到的 shard 狀態（讀不到時是 `shards unknown`），最後一次檢查失敗的原因接在後面 | 先在 manager 上看容器與 indexer（`docker ps -a`、`docker logs`、`_cluster/health`）。indexer 只是還在恢復 shard 時，等它變 green 之後再跑回復指令（還原已完成，所以只會啟動並重新驗證，不會再還原；indexer 還沒恢復時重跑會拒絕、什麼都不破壞，等它恢復再重跑；拒絕的文字取決於哪一步先失敗：容器起不來時是 `operation failed: docker rc=1`（`compose up` 失敗，例如容器被 `docker pause` 而無法啟動，vm-target 實測），容器起來但一直不健康時才是上面的逾時訊息（只有原生測試涵蓋）；兩者都沒有破壞性動作）；不是這個原因就先修好它 |
| `restored registry differs from the captured native version baseline (agent ID <N>)` | 這個 agent 在還原之後回報的版本與升級前記錄的不同 | 用 `docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_control -i <N>` 看它現在的版本，確認是 agent 自己升級或降級了還是還原不完整，再決定 |
| `restored registry lacks an agent of the captured native version baseline (agent ID <N>)` | 升級前就在登記表的這個 agent，還原之後不見了 | 還原的登記表（`client.keys`）不完整或被改過；這個判斷刻意保持嚴格，重跑會以同一個原因拒絕（不會破壞資料），所以先確認備份與目前的 `client.keys`，補回那個 agent 之後才重跑 |
| `unknown retained agent version in manager registry (agent ID <N>)` | 升級前就登記的 agent 現在讀不到版本（`(null)`、沒連線過或 pre-4.14） | 同 §3 的前置條件：先處理那個 agent，再回復 |
| 重跑 §5.1 的回復指令被 `central refused: new cursor generation changed before qualified activation` 拒絕，而且 journal 的 `reader.restore_intent.state` 是 `prepared`、`reader.phase` 是 `queue-sealed`、`data_epoch` 不等於 `restore_plan.epoch`（rsyslog reader 啟用） | **只發生在這個修正之前的 coordinator 已經跑過那一次被拒絕的重跑**：它在還原已完成的 journal 上又做了一次完整還原（停止 stack、移除容器、停止 rsyslog、再還原冷備份），才被 reader custody 拒絕（在 coordinator 的原生測試重現，並在 vm-target 的修正前對照組實測：三個容器被移除、rsyslog 停止、第二次還原之後才寫入的檔案與晚到的 agent 都消失，見 evidence），所以那次「被拒絕的重跑」並不是沒有改動：stack 與 rsyslog 此時是停止的，第二次還原後寫入的東西已經不在。現在的 coordinator 對還原已完成的 journal 不會再走到這裡（上面的第一種） | **本 runbook 沒有已驗證的出路**：這個修正不放寬 reader custody，也不替已經被舊版拒絕過一次的 journal 補救。不要手動改 journal 或 reader 的 cursor 目錄，也不要手動刪除 `writer-active.json`；保留現場（journal、`writer-active.json`、冷備份、`central-active.json`）並停止，交給能讀 `wazuh-transaction.py` reader custody 的人（kjelly/pilot#577 的限制） |
| 其他（回復的某一步失敗） | 內層是 coordinator 回報的那一步 | 以內層原因為準；看不到內層（`non-refusal error`）時，到 manager 上依 `central-active.json` 的 phase 與各容器狀態判斷，必要時停止並詢問，不要猜是哪一步 |

限制（kjelly/pilot#577）：

- 只有 journal 證明還原已完成時才不再還原；還原做到一半被打斷（`reader.data_epoch` 還不是 `restore_plan.epoch`）仍是舊行為（再還原一次），沒有 `reader` 欄位的舊 journal 也是。
- 啟用 reader、journal 的 `reader.phase` 是 `exposure-intent`、而 reader 的 unit 已經被啟動（控制端在啟動 reader 與寫入 `reader-active` 之間被打斷）時，回復以 `reader cold authority requires the original stopped invocation` 拒絕，
  在任何變更之前（journal、容器、rsyslog 都不動）；這種狀態沒有自動接續的路徑，保留現場並交給能讀 `wazuh-transaction.py` 的人。
- 啟用 reader、journal 的 `reader.phase` 已是對外啟動之後的 phase（`reader-active`、`producers-start-intent`、`active`、`final`），但 rsyslog 在兩次嘗試之間死掉或被停止時：重跑**不會**替你啟動 reader，`compose up`（冪等）之後由 native C11／boundary 證明拒絕（在 coordinator 的原生測試模型中發生在 `compose up` 之後，真實的 reader boundary 也可能更早拒絕），stack 可能已在執行也可能沒有（以 `docker ps` 為準）、沒有任何破壞性動作、沒有資料遺失，journal 保留；先啟動 rsyslog（`systemctl start rsyslog.service`，確認它與 `syslog.socket` 都是 active），再重跑同一個指令。停用或從未設定的 reader 沒有這個條件，rsyslog 沒在運作也照常完成。
- 重跑之間 volume 上多了這個 stack 以外的 container（`recovery volume has a foreign consumer`）、備份封存被改動（`recovery archive checksum mismatch`）、或 host writer 標記不見／屬於別的 owner／不是回復用的 mode（`operation requires the exact host-wide Wazuh writer owner`、`cold recovery journal and host writer authority differ`）時，重跑在任何動作之前（連 `compose up` 都不做）拒絕，journal 與 manifest 不變；排除原因後重跑同一個指令。
- 升級前登記表裡的 agent 在還原之後不見，仍然拒絕（上表第三列），這是刻意的（#576）；回復期間 agent 登記的行為見下一段。
- agent 交易的 `restore_state`（`AGENT_RECOVERY` 的 `recovering`）重跑原本也會再還原一次，是同一個 class、另一個交易，這個修正不處理；kjelly/pilot#581 已另外修正（還原完成之後 journal 記錄 `restored_archives`，重跑不再重新安裝舊套件或再還原，見 [wazuh-fim runbook](wazuh-fim.md) §7）。這份 runbook 的其餘描述只涵蓋 central 交易。
- 不要對同一份 journal 混用修正前與修正後的 coordinator：修正前的 coordinator 對還原已完成的 journal 重跑，會開始第二次實體還原；若 controller 在還原中途被殺，之後再用修正後的 coordinator 重跑，在 reader 為 `never` 的模式下 journal 仍留著第一次還原的「已完成」證明（`data_epoch` 等於 `restore_plan.epoch`），修正後的重跑可能在被打斷、只還原一半的資料目錄上啟動 stack（`disabled` 與 `enabled` 模式不會，它們的證明會失效，改為再還原一次）。這個前提是已經違反本條開頭的指示（不要混用修正前與修正後的 coordinator），只在 coordinator 的原生模型推演過，沒有測試也沒有 target 實跑。
- target 實跑範圍只有 [evidence](../evidence/wazuh-manager/LATEST.md) 記錄的那些：還原已完成之後失敗（`docker pause` 注入的 indexer）、重跑時 `compose up` 因容器被暫停而失敗（拒絕、什麼都沒破壞），以及 unpause 之後重跑（啟動並重新驗證、沒有第二次還原、marker 與晚到的 agent 保留、journal 與 writer 釋放）；只跑了啟用 rsyslog reader 的 mode（`disabled` 與 `never` 只有原生測試），首次自動回復的 `start_restored` 尾段只演練到失敗的等健康、跑到完成只透過重跑；其餘分支（自然變慢的 indexer、`compose up` 成功之後才失敗的驗證、還原做到一半被打斷、舊 journal、`exposure-intent`、rsyslog 在兩次嘗試之間死掉、reader 在 `producers-start-intent` 以外的 phase）只有 coordinator 的原生測試（以真實擷取建出的模型）覆蓋，沒有記錄就是沒有實跑。

舊版 coordinator（kjelly/pilot#576 修正之前）在第二列的狀況之外還有一個變形：**還原之後才註冊進來的 agent** 會讓回復被拒絕（`restored registry differs from the captured native version baseline`，沒有 agent ID），
journal 永遠停在 `recovering`。現在升級前登記表裡的每個 agent 仍必須原樣在登記表裡（否則照上表拒絕），**升級前不存在、還原之後才出現的 agent** 則記錄在回復結果的 `new_agents`，
不會擋住回復：版本讀得到且不比還原後的 manager 新就算相容；比還原後的 manager 新則回復完成但 `fleet_compatible` 為 false
（結果名稱 `restored_baseline_with_newer_agent`）；讀不到（尚未連線、pre-4.14）記為 `unknown`，同樣不算相容（C12 的 `Central.verify()` 會拒絕這份登記表）：
回復完成並釋放 owner，但結果是 `restored_baseline_with_unverified_agent`，`fleet_compatible`、`overall_success`、`c12_pass` 都是 false，指令以非 0 結束
（vm-target 實測：重跑回復的 ansible 結束碼 2，容器與還原之後寫入的資料都保留，journal 與 writer 已釋放，C12 因該 agent 失敗；之後的 `--preview-only` 會以 `unknown retained agent version in manager registry` 拒絕，先處理那個 agent）。這些 agent 的處理（尤其 `(null)` 版本、#476）仍依 §3 前置條件，不由回復處理。

## 6. 驗收結果

下列是在 candidate 的乾淨隔離 checkout、vm-target 拋棄式 VM 上實跑的結果摘要（candidate、tree 與逐步數字見 [evidence](../evidence/wazuh-manager/LATEST.md)；兩者不一致時以 evidence 為準）。下表各列標明它實跑的 candidate，標明「沿用」的列沒有在較新的 candidate 重跑。修正前的 binary（review 退回的 `66828498`）在同一個基線上跑同樣的步驟，當作負向對照。

| 項目 | 結果 |
|------|------|
| 主鏈 L1 語法／L3 `--check --diff`／L4 升級／L5 驗收／L6 第二次 apply | `fcb206b7` 全部通過（全新 stack，一次通過）：L3 ok=66 changed=0、L4 ok=46 changed=1（約 5 分鐘）、L6 `changed=0`；manager 12/0/0、wazuh-fim 33/0/0、log-server 13/0/0。`fc14f1bd` 的第一次嘗試曾在剛 rewind 的 stack 上被 coordinator 的 layout 一致性檢查拒絕、自動回復，安定後重跑通過；在 `fcb206b7`，緊接著 rewind 後直接跑的第一次 `--force`（A4）也出現同一個拒絕（`live layout directory membership changed during inspection`、沒有改動），等 2.5 分鐘安定後的兩次升級都沒有再出現 |
| 預覽之後別人先升級完（§5.4 的競態）（沿用 `fc14f1bd`） | `fc14f1bd`：第二個 session 套用時回報已是 4.14.11（coordinator `already-target`）、`changed=0`，manager 容器 id、legacy 轉送區塊、`csyslogd` 都不變。修正前的 binary：同樣步驟 `changed=2`，移除舊式轉送區塊、重建 manager 容器、`csyslogd` 停止，還印出「已升級」 |
| 預覽之後 manager 被移到第三個版本（4.14.9）（沿用 `fc14f1bd`） | `central refused: manager release changed since it was confirmed`，`changed=0`，oracle 不變 |
| `--force` 的完整鏈（套用、驗收 C1/C2/C3/C12、相同參數重跑 `already-target`）（`fcb206b7` 與 `fc14f1bd`） | `fcb206b7`：全新 stack 上成功（369 秒），訊息「已升級 4.14.1 → 4.14.11」、manager 12/0/0 與 wazuh-fim 33/0/0，run 紀錄 `success`，再執行一次回報已是目標版本、沒有任何東西被執行。`fc14f1bd`：成功（約 5.5 分鐘），執行紀錄有 observe／preview／apply／version-after／verify／idempotency 各一筆與 `success` |
| 驗收失敗（升級後立刻殺掉 dashboard）（沿用 `fc14f1bd`） | 結束碼 1，訊息指名 C3 與 C12 失敗、不當成功、升級已完成且沒有自動回復；執行紀錄 `failed`，沒有進冪等步驟 |
| 確認時答 No、`--preview-only`（沿用 `fc14f1bd`） | 各結束碼 0、沒有任何改動；各留一筆 `cancelled` 的執行紀錄 |
| `--force` 加含敵意值的 `.vault/main.yaml`（沿用 `fc14f1bd`） | 升到 4.14.11，不是 vars 檔要求的 4.14.9 |
| 升級後第一次一般部署（舊式轉送環境） | `changed=2`（移除舊式區塊、重建 manager 容器），第二次 `changed=0`；沒有 receiver 的單節點環境 C10、C11 不會通過（spec 註明），C1–C3、C12 通過 |
| 未帶授權、表外版本、轉送啟用但沒有重送確認、登記表有 `(null)` agent | 全部被 typed 拒絕，oracle 與基線相同（前三項在 `fcb206b7` 重跑，`(null)` agent 沿用 `fc14f1bd`）；`(null)` agent 的案例只差測試用的那一筆登記 |
| stage 與環境 group（沿用 `fc14f1bd`） | manager 在 `staging` group：預設 stage 被拒絕、`--stage staging` 通過 |
| 切換中途失敗、被中斷後 break-glass | §5.3（`fcb206b7` 重跑：升級中途停掉 indexer，結束碼 1、版本回復 4.14.1、manager 12/0/0；與基線的 oracle 差異只有拉下來的 4.14.11 image 與冷備份目錄）、§5.1（沿用 `fc14f1bd`） |
| 自動回復失敗後的 break-glass 重跑（#577；`aa0e6752`，兩個 indexer 都被 `docker pause`，journal 停在 `recovering`） | 還原已完成的 journal：重跑**不再**停止或移除容器、不再還原；indexer 仍被暫停時以 `central refused: operation failed: docker rc=1` 拒絕（`compose up` 失敗），容器 ID 與建立時間、marker 檔、晚到的 agent、journal 都不變（docker events 只有 image tag）；`docker unpause` 之後重跑啟動並重新驗證，沒有第二次還原，marker 與晚到 agent 保留，journal 與 writer 釋放，rsyslog 與 `pilot-promtail` 正常，晚到的假 agent 是 `unknown`，所以結果是 `restored_baseline_with_unverified_agent`、結束碼 2、C12 失敗（移除該 agent 後 C1–C3、C12 通過）。同樣的步驟在修正前的 binary（`cf4c1451`）得到 Issue 的拒絕，而且之前三個容器被移除、rsyslog 停止、marker 與 agent 消失 |
| 偵測階段失敗形態（coordinator 未安裝、連不上、`--limit` 選不中）、升級後降級保護、已是目標版本時重跑 | 沿用較早 candidate 的紀錄（這些路徑不經過新增的 `--upgrade-only-from` 分支） |
| 升級後的告警轉送、並行註冊（#476 的根因） | 沿用較早 candidate 的紀錄；並行註冊：4.14.11 175 次缺 0，4.14.1（負向對照）缺 62 |

尚未涵蓋、沒有證據的限制：`4.14.9 → 4.14.11`（不在轉換表）、已停用但保留 queue 的 reader 模式的升級、AlmaLinux 等其他作業系統上的 manager、
資料量大於測試資料集時的時長與備份大小、每個失敗與回復路徑只各注入一次，以及正式環境實際的 rsyslog build 與 reader 組合（本次沒有碰正式環境）。
同機有 log-shipping 的 `pilot-promtail` 時的升級（§2「同機的 log-shipping」、§3 的第二張表、§5.5）不在上表任何一列的涵蓋範圍內，那些列都是沒有 `pilot-promtail` 的拓樸；它的 target 結果只以 evidence 為準，Loki 端完整性仍未驗證。
`wazuh-agent-skew` 有同型的「偵測與套用之間」缺口，另案追蹤。
Deploy workflow（部署設定 repo）對這個子指令名稱（`operation=hotfix`）的 preview 與 staging gate 也沒有驗證，在部署設定 repo 端。
