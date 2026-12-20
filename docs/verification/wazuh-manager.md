# Verification Spec — wazuh-manager（Wazuh 中央伺服器：FIM/who-data 告警引擎 + CVE 弱點掃描 + 選填轉送 SIEM，Docker 部署）

> 版本：v2.3（Issue #211、Issue #244 A 與 B、Issue #491、Issue #488、Issue #505）
> 對齊規範：pilot 通用 config-only 服務規範；為 `wazuh-fim.md`（agent 端 FIM +
> auditd who-data）提供中央分析/告警引擎，轉送目標為 `docs/verification/log-server.md`
> （rsyslog 中央接收端）。三份 spec 搭配構成一組 Shape 3（agent → manager →
> SIEM）鏈路。
> 維護者：sre

## 1. 目標系統

| 項目 | 值 |
|------|----|
| Hostname / Inventory group | wazuh-manager |
| OS / version | Ubuntu 24.04 LTS |
| 角色 | Wazuh **single-node**（manager + indexer + dashboard，同一台主機、三個 Docker 容器）：接收 agent 送來的 FIM(syscheck)/who-data 事件、跑規則引擎產生告警、跑 CVE 弱點掃描（vulnerability-detection），選填把告警轉送至中央 SIEM(`log-server`) |
| 套用範圍 | `/opt/pilot/wazuh-docker/`（官方 wazuh-docker 發行包 + 憑證 + `wazuh_manager.conf`）、官方 single-node compose 專案（`single-node-wazuh.manager-1`/`single-node-wazuh.indexer-1`/`single-node-wazuh.dashboard-1` 三容器與其 named volumes）、`vm.max_map_count` sysctl、`/etc/hosts`（`siem-log-server` 別名） |
| 前置依賴 | `docs/verification/docker.md` 8/8 PASS（`docker.io` + `docker.service` + compose v2 plugin，由 `playbooks/apply/docker-apply.yml` 佈署，2026-07-17 起獨立 playbook） |
| 風險等級 | High（對外開 1514/1515 收 agent 連線、443 供 dashboard；告警規則/轉送設定錯誤會導致資安事件漏判或漏送） |
| **資源需求（v1.0 實測踩過的雷，見 §5）** | 官方建議 1–25 agents：**4 vCPU / 8 GiB RAM / 50 GB 磁碟**。CVE feed 解壓後常駐磁碟用量 ~7–9 GB（Docker 部署下位於 `wazuh_queue` named volume 內，磁碟壓力不變）；磁碟不足會讓 `wazuh-db`/`wazuh-analysisd` 寫入失敗，**所有告警（含 FIM）都會靜默停止產生**，且不會有明顯的服務關閉徵兆（容器仍顯示 running）。本 spec 的 vm-target SOP（§7）用 60GB 磁碟、8192MB 記憶體、4 vCPU，不要沿用 `log-server`/`audit-log-forwarding`（20GB/2048MB/2vCPU）的規格。官方 single-node bundle 把 indexer 的 JVM heap 寫死為 `-Xms1g -Xmx1g`（Issue #505）；heap 要隨資料量調整時，用 §1.5 的 `wazuh_indexer_heap_mb`，容量規劃與給其他服務、filesystem cache 的餘裕見 §5 |

> 為何選 Wazuh manager 而非只用 auditd+rsyslog（`audit-log-forwarding.md`）：
> 那份 spec 只做「轉送原始 audit/auth 日誌」，沒有規則引擎、沒有 FIM 專屬的
> who-data 關聯分析、也沒有 CVE 弱點掃描能力。此 spec 是同一個 SIEM 收斂
> 鏈路上「多一層本地端分析」的角色，兩者可以並存於同一台主機（不互斥）。
>
> 為何改用 Docker（v2.0，取代 v1.0 的 `wazuh-install.sh -a` 原生安裝）：
> 本 repo 的網路服務型角色（`prometheus.md`/`thanos-query.md`/`dashboard.md`/
> `log-shipping.md`/`seaweedfs-s3.md`）已收斂到 Docker 部署——升級/回滾是換
> image tag、不污染主機套件、狀態集中在可列舉的 named volumes。Wazuh 官方
> 維護 `wazuh-docker` 發行包（manager/indexer/dashboard 三個官方 image +
> 驗證過的 compose 拓撲），是新增角色中唯一適合遷移的：純網路服務、不碰
> 主機核心（對照 `wazuh-fim.md`/`audit-log-forwarding.md` 的 agent/auditd
> 必須留在主機上）。
>
> 為何用官方 `wazuh-docker` single-node 發行包（compose + 官方憑證產生容器）
> 而非手刻三個 `docker_container` task：CVE 弱點掃描在 Wazuh 4.8+ 架構下
> **需要 Wazuh indexer**（OpenSearch 基礎）才能真正儲存/關聯掃描結果；
> indexer 的憑證鏈（root CA、indexer 憑證、filebeat 憑證、dashboard 憑證）
> 手動產生極度容易做錯且沒有回頭路——這正是 v1.0 選官方 `wazuh-install.sh`
> 而非手刻 apt 安裝的同一個理由，Docker 化不改變這個取捨。官方
> `generate-indexer-certs.yml`（`wazuh/wazuh-certs-generator` 容器）+
> `docker-compose.yml`（三服務、TLS 佈線、`/wazuh-config-mount` 設定注入機制）
> 是官方驗證過的整包流程；本 playbook 只疊加我們自己要的「選填轉送到
> log-server」設定，不重造官方已經做好的部分。

## 1.5 依賴變數契約

在套用或驗證此主機時，Playbook 與變數參數必須嚴格遵守以下命名，禁止擅自縮寫或發明新變數：

| 變數名稱 | 說明/用途 | 是否必填 | 預設值 |
|---------|----------|---------|--------|
| `siem_forward_host` | 中央 SIEM（`log-server`）的 IP 或 FQDN；host rsyslog 使用 `/etc/hosts` 的 `siem-log-server` 別名；inventory 有 log-server 時自動選用第一台 | 否 | 空字串（不轉送） |
| `siem_forward_port` | rsyslog TCP 轉送目的埠；必須與 receiver TCP 埠一致 | 否 | `514` |
| `siem_forward_transport` | `tcp` 或 `relp`；RELP 強制 mTLS，沿用 audit-log-forwarding 的輸入契約 | 否 | `tcp` |
| `siem_relp_port` | RELP receiver 目的埠 | 否 | `20514` |
| `siem_relp_server_name` | 明確 TLS server DNS identity | RELP 必填 | 無 |
| `siem_relp_ca_pem` | CA PEM private deployment input | RELP 必填 | 無 |
| `siem_relp_cert_pem` | Client certificate PEM private deployment input | RELP 必填 | 無 |
| `siem_relp_key_pem` | Client private-key PEM from vault | RELP 必填 | 無 |
| `wazuh_docker_version` | 官方 `wazuh-docker` 發行包版本（GitHub tag `v<版本>`，同時決定三個官方 image 的 tag） | 否 | `4.14.1`（本 spec 實測版本；見 §7） |
| `wazuh_version` | 選填的共同 release（與 wazuh-fim agent 共用）；與明示且不同的 `wazuh_docker_version` 衝突時拒絕。新安裝固定該版本；對既有 stack 變更版本需單次 `wazuh_upgrade=true`（只支援 §2「版本與受控升級驗收契約」的轉換表），否則 typed 拒絕且不改動任何東西 | 否 | 未設定（沿用 `wazuh_docker_version`） |
| `wazuh_indexer_heap_mb` | Wazuh Indexer（OpenSearch）JVM heap，單位 MiB 的十進位整數，同時是初始（`-Xms`）與最大（`-Xmx`）值，渲染進**作用中**的官方 Compose 檔的 indexer `OPENSEARCH_JAVA_OPTS`；範圍 1024–31744（31 GiB 是 JVM compressed oops 的上限邊界）且必須是 16 的倍數（JVM 會把 `-Xms`/`-Xmx` 向上對齊到 heap region 大小，這個範圍內最大 16 MiB；不對齊的值實際跑出另一個 heap，見下方說明）；不可寫成 `4g`、`4096m`、小數、前導 0、布林或 0。未設定（或空字串、null）時 pilot **完全不管理**這個值：Compose 檔不改、indexer 不重建，沿用官方的 `1g`（既有主機行為不變）。需 `ansible_memtotal_mb` 事實：heap 超過主機 MemTotal 的 75% 時拒絕，超過 50% 時警告（見 §5） | 否 | 未設定（不管理，官方 `-Xms1g -Xmx1g`） |

`wazuh_indexer_heap_mb`（Issue #505）：官方 single-node bundle 的 indexer 寫死 `OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g`，三個服務都沒有 `mem_limit`，
資料量成長後 1 GiB heap 的 parent circuit breaker（約 973 MiB，即 heap 的 95%）會拒絕 vulnerability index 的 bulk request。設定這個變數後，
pilot 把它渲染進**作用中**的 Compose 檔（`<project>/docker-compose.yml`；不用 `docker-compose.override.yml`：中央 coordinator 遇到多個 config
檔會 fail closed，`compose_graph` 也只讀主檔）的 indexer `OPENSEARCH_JAVA_OPTS`：N 能被 1024 整除時是 `-Xms<N/1024>g -Xmx<N/1024>g`
（1024 渲染成與上游原文逐字相同的 `1g`，4096 是 `4g`），否則是 `-Xms<N>m -Xmx<N>m`；初始與最大值永遠相同。輸入必須是 1024–31744、且是 16 的倍數的十進位整數
（整數或純數字字串），其餘（`4g`、`4096m`、小數、前導 0、負數、0、布林，以及不是 16 的倍數的整數）在任何變更前、含任何 docker 指令前被拒絕。
拒絕訊息說明規則，並對範圍內的整數給出往下與往上最近的合法值（5001 → 4992 或 5008）。為什麼是 16 的倍數：JVM（G1）把 `-Xms`/`-Xmx` 向上對齊到 heap
region 大小的倍數，不對齊的請求實際跑出較大的 heap。在 wazuh-indexer 4.14.1 實測：請求 5001 MiB，JVM 的 `heap_init_in_bytes`
與 `heap_max_in_bytes` 都是 5247074304（5004 MiB）；請求 4096 與 5008 則分別剛好是 4294967296 與 5251268608。Step 11d 與 C13 要求 JVM 的生效值
與渲染值逐位元組相等（這個比較不放寬），所以不對齊的值若放行，會在 indexer 已被重建之後才被生效值 gate 擋下並觸發 rescue 再重建一次。
在入口擋掉不花任何代價。這個 gate 以觀察為準：一組 JDK 21 的對齊量測（1025→1026、4097→4100、8500→8504、10500→10504、17000→17008、
25000→25008、31743→31744，而 4096、6000、8192、10000、16384、20000、24576、31744 完全相等）與 wazuh-indexer 4.14.1 的實測一致，16 的倍數在這些樣本裡永遠對齊。
YAML 的 `0x1000` 或 `010` 在 Ansible 讀到時已是另一個數字，請寫十進位。

- 改寫只作用在 indexer service 內「恰好一行」可辨識格式的 `OPENSEARCH_JAVA_OPTS=-Xms<n><g|m> -Xmx<n><g|m>`；該行缺少、重複、寫成 map 語法、
  帶其他 JVM 選項、出現在 indexer 以外的 service，或格式無法辨識，一律 fail closed，不覆寫操作者的內容、檔案不變。改寫後以
  `docker compose config` 讀回 indexer 生效值並要求等於期望值（compose 檔含帳密，只讀回 heap 欄位）。
- 值改變時，Step 8 的 compose up 依 config hash 只重建 indexer：named volume（`single-node_wazuh-indexer-data`）與既有資料保留，manager 與
  dashboard 不動；重建後以有上限的重試等待 cluster health 至少 yellow，並要求 JVM 的 `heap_init` 與 `heap_max` 等於設定值（C13 的同一組欄位）。
  同一個 apply 其後失敗時，rescue 把 Compose 檔還原成這次 run 之前的內容；只有這次 run 已改寫 heap 且 Step 8 的 compose up 已動過（changed 或
  failed）時才重建 indexer 並等它回 401，改寫之後、Step 8 之前失敗（indexer 沒被動過）或 heap 沒變的 run 不重建。manager 只在這次 run 動過 Manager
  設定（Step 7／7a 改了設定檔，或 Step 9a 重建過 manager）時才在 rescue 重建；只改 heap 的 run 失敗不會中斷 manager 的收件與分析。Step 11b 的 yellow
  等待只在這次 run 的 Step 8 有變更（重建過 indexer）時執行；Step 11c／11d 每次管理 heap 的完整 apply 都執行。相同輸入的第二次 apply 為 `changed=0`。
- 輸入驗證與 headroom 檢查（見 §5）在任何 mutation 之前執行，`--check` 照常執行；`--check` 只回報「heap X → Y，indexer 會重建」。
- 受控升級（上一節）只改寫三個 image selector，並要求目前渲染的 Compose 與執行中的容器一致：heap 在升級後原樣保留。先改了 heap 卻還沒重建
  indexer 時，升級會以 `rendered Compose control differs from the running container` 拒絕（先以一般 apply 套用 heap）。
- 同機的一般 apply 與版本交易互斥的規則不變：版本交易與 version-only run 不碰 heap。

`wazuh_upgrade`（單次升級授權）**不應是任何持久的輸入**：它不得出現在 contract `groupVars`、任何
`group_vars/*.example.yml`（含被註解掉、看起來像 key 的 `# wazuh_upgrade: true`）或 operator 維護的 inventory，否則
單次授權會變成每次部署都生效的永久設定（playbook 讀得到 inventory 的值，所以這是規則，不是機制擋得住的）。`pilot deploy`
沒有專屬的授權入口，但它仍會把操作者的 `-e` 與 vars 檔原樣交給 Ansible，所以 vars 檔裡也不該放它。中央 4.14.1 → 4.14.11 的受控入口是
`pilot hotfix wazuh-manager-upgrade`：升級目標版本與授權（`wazuh_upgrade`、
`wazuh_ack_rsyslog_downtime_and_replay`）與 stage 決定由 pilot 的程式固定帶入，沒有任何旗標或答案可以改變。操作者的 vars 檔
（`--force` 會自動採用 `<inventory 目錄>/.vault/main.yaml`）仍會被載入，但 pilot 固定的值排在最後、優先序最高（Ansible 以最後一個
`-e` 為準）：vars 檔裡同名的變數（不同的 `wazuh_docker_version`、`wazuh_upgrade`、`stage`、`confirm_*`）改不了它們，`-e` 的優先序也高於
inventory 的 group_vars／host_vars。升級完成後，
用設定變更把 `wazuh_docker_version: "4.14.11"` 補進 manager group 的 inventory；沒補的話，之後的一般部署會因降級保護在
wazuh-manager 被 typed 拒絕（見 runbook [hotfix-wazuh-manager-upgrade](../runbooks/hotfix-wazuh-manager-upgrade.md)）。

`siem_forward_host` 與 `siem_forward_port` 沿用 audit-log-forwarding 的契約。
manager 本地告警與 CVE 功能可獨立運作；未指定目的地且 inventory 無 log-server
時停用管理的 imfile reader。啟用轉送目前支援 Ubuntu；SELinux 主機須停在
fail-closed gate，不會重新標記 Docker volume 或放寬系統 policy。

轉送路徑是 **Docker-inspected logs mount Source → host rsyslog imfile → TCP /
RELP mTLS → log-server `<siem_log_root>/<manager hostname>/wazuh-alerts.log`**。
reader 用獨立 local5/tag/ruleset、state files 與 256MiB disk-assisted queue，
不進 audit/auth 預設 forwarding ruleset。首次 reader 安裝會讀目前 alerts.json；
不清除既有 state/queue。Wazuh 在日期目錄建立新 inode 再 hardlink 成 current；reader 對現有實體
year/month 目錄依序補 default ACL，未來子目錄繼承，避免只保護 alerts 根目錄而漏掉
既有 month。只補目前 JSON 的 access ACL，不遞迴改歷史檔案。TCP 沒有接收端
落盤確認且 reconnect 可能重複最後一筆；需要 authenticated acknowledged transport
時選 RELP。log-server 的同一份 retention policy 涵蓋獨立 wazuh-alerts.log。

啟用 RELP 時，固定五秒的 native immark 只進同一個 `pilotWazuhForward` /
`wazuh_alerts` action、client、queue；不產生第二個 Wazuh engine alert，也不建立額外
transport。這是稀疏輸出在 receiver 重啟後仍自主處理回應、重連與重送的必要條件。
保留字 `PILOT-WAZUH-TRANSPORT-HEARTBEAT-v1` 的 syslog/rsyslogd 整筆 marker
在 receiver 寫檔前丟棄；JSON `full_log` 內包含相同字串仍須照常保存。TCP 與停用
轉送不啟用這個 input。每分鐘 12 筆 marker 共用既有 queue 上限；不承諾任意長時間
停機或 queue 已滿時仍有相同延遲。不得刪除 backlog 來恢復進度。

immark 是 singleton；角色在 Wazuh/TLS mutation 前拒絕 foreign、重複、loaded-only
或無法判定 ownership 的 module/include 設定，並以 native parser 驗證精確能力。
只能重用本角色的固定設定，不能接管 operator 的 immark。C11 同時要求已載入的
RELP heartbeat module/thread；active 或磁碟設定正確本身不代表 runtime 已更新。
失敗時還原本次 snapshot，native validation 後重新載入原設定；不刪 queue/state。

遷移或停用時會移除本 playbook 過去管理的 `<syslog_output>`，並 recreate manager
讓 live config 同步；不改 operator 自行建立的其他輸出。C11 只證明本機有效 reader /
transport 設定，**不證明 delivery**。啟用轉送必須同時通過
[wazuh-alert-delivery.md](wazuh-alert-delivery.md) 的 fresh nonce cross-host row。
該 fixture 使用 controller 原本的 inventory 連線，不建立 receiver→manager SSH trust。
目前 actual-run 結果見 [evidence](../evidence/wazuh-manager/LATEST.md)。

## 2. Checklist

### 版本與受控升級驗收契約（Issue #244）

manager、indexer、dashboard 的 Wazuh release 必須完全一致（包含 patch）。
manager 讀取 control info、dashboard 讀取 Wazuh plugin package.json、indexer
讀取原生 `/usr/share/wazuh-indexer/VERSION.json`；同時檢查官方 image 的不可變
identity 與發行 provenance，不能拿底層 OpenSearch 版本代替 Wazuh release。
running 或可變 image tag 不足以證明版本與資料健康。
既有 `wazuh_docker_version` 預設 4.14.1 不變；共同目標 `wazuh_version` 選填，
同時指定兩者必須一致。升級另需單次 `wazuh_upgrade=true` 授權。支援的中央轉換只有下表
（coordinator 的 `CENTRAL_TRANSITIONS` 是唯一來源；`pilot hotfix wazuh-manager-upgrade` 的目標版本常數與
文件列出的轉換，由一致性測試鎖住與它相等）；表外的轉換與降級（例如 4.14.1 到 4.14.10、4.14.6 或
4.14.9 到 4.14.11）在停機前 typed 拒絕，不改動任何東西：

| 來源 | 目標 | 入口 |
|------|------|------|
| 4.14.1 | 4.14.9 | 直接以 `ansible-playbook` 帶單次 `-e wazuh_upgrade=true`（既有入口，已有 candidate evidence） |
| 4.14.1 | 4.14.11 | `pilot hotfix wazuh-manager-upgrade`（目標與授權由 pilot 固定帶入） |

升級沿用來源版本的 Compose 目錄名，所以升到 4.14.11 的 stack 仍可位於 `wazuh-docker-4.14.1/single-node`。
已經在目標版本時，active Compose 目錄只接受目標版本自己的目錄，或轉換表中能到達該目標的來源版本的目錄，其餘
（例如 4.14.11 位於 `wazuh-docker-4.14.6`）在任何變更前拒絕。Compose 改寫只替換「實際觀察到的來源版本」的三個
官方 image selector，每個元件必須恰好一個。

升級的前置條件，任何一項不成立都在停機前 typed 拒絕、不改動任何東西：

- manager 目前的原生版本是轉換表的來源版本；
- manager 登記表沒有版本為 `(null)` 的 agent（從未連線，`unknown retained agent version in manager registry`）、
  pre-4.14 的 agent，或版本高於目標的 agent。處理方式見下方「版本契約細節」（以 `manage_agents -r <ID>` 移除）；
  「重啟 `wazuh-modulesd` 補回缺列」目前只是開發 VM 上的觀察，尚未以 candidate 在 target 驗證，因此不是本 spec 的處理程序；
- 沒有未完成的中央 journal 或 host writer（`incomplete Wazuh transaction`）；
- 磁碟容量足夠容納冷備份（見下方已知限制）。

被中斷的升級（process 被殺、runner 被取消）會留下 journal，阻止任何一般 run 與 hotfix；回復只能在部署主機上
下節的 break-glass 參數（`wazuh_writer_resume_owner`、`wazuh_confirm_previous_operation_stopped=true`、
`wazuh_recover=true`）執行。`pilot hotfix` 沒有任何旗標傳遞它們，它們是操作者在部署主機上對 `ansible-playbook` 的明示參數，
不該放在 vars 檔或 inventory（hotfix 會載入 vars 檔；`wazuh_recover=true` 在 `--check` 預覽會被 playbook 的 pre_task 拒絕，所以即使 vars 檔帶入，
也到不了 hotfix 的套用）。回復完成後再重跑 hotfix。

交易獨占 inspect、quiesce、backup、switch、verify、rollback 全程。
停機前先檢查舊版本、目標 images、資料與備份容量。停止三個元件後，
冷備份全部實際 project persistent volumes、bind mount 設定、憑證、Compose
設定及原 image identities；驗證備份後才同時切換。保留操作者設定、
credentials、憑證及 enrollment identity。成功需驗證有效版本、可用性及既有資料。
失敗時停止新版，恢復原資料與設定，以原 image identities 啟動，並驗證
舊版可用性及代表性資料。只改回舊 tag 不算恢復，恢復失敗必須明確回報。
未完成的持久交易阻止一般套用，只能進入明確的同交易 recovery 流程。
root-only 備份保留於 `/var/backups/pilot/wazuh`，不自動清除。
`pilot hotfix wazuh-manager-upgrade` 的 `--timeout` 預設是 3h（kjelly/pilot#579：一次套用最多等 stack 恢復健康兩次、每次上限 3600 秒，2 × 3600 + 約 490 秒 = 7690 秒），是每次 ansible 呼叫的上限而不是預期時間：vm-target 上（約 8.7 GiB 的 docker volume，
冷備份與換 image 在內）實測，主鏈的升級步驟 6 分 53 秒，真實 CLI 的升級 6 分 44 秒到 7 分 38 秒（evidence 見下方 §7 的連結）；正式環境的資料量更大、
備份時間隨資料量成長。逾時會殺掉 ansible-playbook、把中央交易留在中途（需要上述 break-glass 回復），所以上限寧可寬鬆。
已知限制：每次中央升級嘗試（含失敗後回復）在 `/var/backups/pilot/wazuh/central-<owner>` 留下一份
完整冷備份，每次嘗試約 9–11 GiB（4.14.1 → 4.14.9 single-node 測試資料集上的觀察值：備份根目錄增加 8.9–10.6 GiB；
4.14.1 → 4.14.11 在同一個測試資料集上量到約 9.1 GB；隨資料量成長），重複嘗試會累積並
最終使停機前的備份容量檢查拒絕下一次升級。只有 `writer-inspect` 顯示沒有 journal 與 writer 時，才可以
**以 owner 目錄為單位**手動刪除已結束嘗試的 `central-<owner>`；不得刪除 `*.lock`、`image-provenance.json`
或仍被 journal 引用的目錄。納入 restic（見 `group_vars/restic-backup.example.yml`，該範例已建議納入
`/var/backups/pilot/wazuh`）時，這些冷備份會讓備份體積成倍增加，應先清理或另行評估。
中央 project 與所有選取的 volume data source 必須是真實目錄且祖先沒有 symlink；
來源本身或子樹有 mount（包含同裝置 bind mount）時，在授予 reserve／停機權限前
拒絕。此交易不支援刪除、重建 mount root。backup store 可位於一般獨立 filesystem，
但不得有 subtree/bind ancestry、子 mount、或與來源互為實體 alias。discovery、
停機前與回復前共用相同 layout 檢查；留存 archives 限於原 transaction 的 private directory。
整個 project 與每個 persistent source 的所有 lstat entry 都須形成封閉 capture set：
內部 symlink 完整解析後仍在此集合，regular-file inode 的所有 hardlink 名稱都已
捕捉。同 volume 的完整 hardlink group 可以保留；未知外部名稱、外部資料 symlink
或未支援的 special file 在授予停機權限前拒絕。冷資料另封存內容 hash、ownership、
mode、ACL/xattrs 與 link groups，恢復後須先驗證完整集合再啟動與提交。
這是停止整個 single-node stack 的操作；期間中央停止接收與查詢事件。
交易驗收必須有 candidate-bound target evidence；原 C1–C11 不代表交易已驗證。

一般設定、新安裝、升級、回復與明示的 canary 都必須先取得同一個 host-wide
writer owner，包含共享 coordinator copy 與 `/etc/hosts`；同主機 agent 也使用
此 owner 協調，不能只各鎖自己的 upgrade helper。所有 native planning 必須
在 claim 後重讀。穩定的 manager readers 使用共享鎖，可同時服務多個 agent，
中央 writer 或未完成中央 journal 則拒絕外部讀取。

controller 中斷後 marker 不自動失效。writer-inspect 動作提供 owner/phase；
操作者須確認前次 controller 及所有遠端工作都已停止，再以單次
`wazuh_writer_resume_owner` 指定相同 owner，並明示
`wazuh_confirm_previous_operation_stopped=true`。有中央 journal 時再選擇
`wazuh_recover=true`，journal owner 必須相同。沒有 TTL、PID 猜測或自動接管；
任何未完成 journal 都阻止一般 release。正常的 early exit 必須先完成 durable
writer release，不能用 end_host 跳過 cleanup。此協調只涵蓋本版 Wazuh
entrypoints，其他角色、舊版 controller 或外部 root 修改仍須獨占維護時段。

版本升級 run 保留現有設定，只完成版本交易；欲改 forwarding 等設定，必須另跑
一般 apply。升級完成後以相同參數重跑，第一次重跑即須 changed=0：官方 Docker bundle 只在
作用中的 project 目錄缺少 compose 檔時才下載，不因請求的版本字串與保留的 project 目錄不同而下載。
這句話的「相同參數重跑」是指 `pilot hotfix wazuh-manager-upgrade` 自己的 upgrade-only 重跑（帶
`wazuh_upgrade_only_from`，只走 version-only 路徑，coordinator 回報 `already-target` 後這台主機的 play 即結束，
指令要求 `changed=0`）；不帶它的一般 apply 重跑會收斂其餘設定，對仍有舊式 `<syslog_output>` 區塊的 manager，
第一次一般重跑會移除該區塊並重建容器（實測 `changed=2`，見 runbook §4.3），不在這個條件之內。
C12 是不注入事件的目前狀態原生 oracle，不把「曾產生 backup 檔」
當作回復已成功的證明。首次開發 probe 已在 4.14.1 disposable manager 真跑；正式
candidate 驗收須涵蓋 fresh、upgrade、故障回復與 idempotency。canary 以唯一
synthetic nonce 從原生 analysis socket 注入，必須以 agent `000`、精確 rule
`5760`（上游 `5716` 的 Failed password 子規則）進入 indexer；不發出真實登入。
canary 只在明確授權的版本交易與 opt-in fixture 執行，普通 C12 不注入事件。
canary 涵蓋 analysis → Filebeat → indexer，agent transport 另由 topology 實測。

#### Host reader、current queue 與回復後 replay

啟用 host forwarding 的中央版本交易，另需單次明示
`wazuh_ack_rsyslog_downtime_and_replay=true`；此 boolean 預設為 false。
它確認 shared rsyslog／socket 停機及 restored current file 的 replay／duplicates，
並確認操作者已排除同機 audit-log-forwarding、log-server、其他 rsyslog mutator、
套件／policy 維護及外部 service/socket 操作，涵蓋整個交易、中斷及 recovery 時段。
這是合作式獨占維護假設；Wazuh writer 只序列化參與本協定的 Wazuh entrypoints，
沒有跨角色 global lock。boundary fingerprints 可偵測漂移，不能取代此假設。
ack 不取代 upgrade、exact owner 或 stopped-operation confirmation；同 owner
journal recovery 沿用原授權。no-op／check 不停 reader，也不要求未使用的 pause 授權。

`pilot hotfix wazuh-manager-upgrade` 固定帶這個 ack：執行該子指令本身（互動確認或 `--force`）即表示確認停機與重送的
影響，沒有任何旗標可以改變 ack 或目標版本，操作者的 vars 檔與 inventory 也改不了（固定值排在最後，優先序最高）。ack 只對已有 host reader 的 manager 有意義（reader 已啟用，或已停用但保留
cursor／queue）；從未有 host reader、只用 legacy container `<syslog_output>` 的 manager 只做版本 repair、保留原轉送
設定，不停 rsyslog。hotfix 絕不遷移或變更轉送設定，preview 要明說這個影響範圍（會停共用 rsyslog 與可能重送，或不會動轉送
設定）。

preview 可建立已授權 writer／lock 與 Ansible 執行 metadata，及單次 invocation 的 root-private
/run 工具暫存；不得建立部署目錄、覆寫 installed coordinator／helpers，或改 configuration、
packages／pins、service 與 reader data。configured preview 仍以 desired code 做真實唯讀
觀察：三個工具須綁定 owner／operation、scope identity、完整 member set 與 desired hashes，
連 local C11 的 nested child tools 也使用同一驗證 closure。此 capability 僅供 central preview
及 ordinary enable-admit preview，不授予 apply、recovery、exposure 或 durable receipt 權限。
retained receipt 的原 fingerprints 不可改成 desired hashes；不相容必須明確拒絕。唯一例外（kjelly/pilot#593）：
coordinator 的 `HELPER_SUCCESSORS` 宣告的一對一 successor——舊版 pilot 釘住的 `pilot-wazuh-delivery`
digest 與目前 tracked helper 的 digest 視為同一個工具，preview 以 desired digest 接受；
journal／receipt 仍保留原 fingerprints、不被改寫。其他 helper、其他 digest、反方向、鏈式與缺漏或
格式錯誤的 pin 一律照舊拒絕，新寫入的 reader journal 也不得釘住已被取代的 digest。
暫存須在 outer always、writer release 前，驗明仍屬本 invocation 且 children 已結束後清理；
foreign replacement 或不確定狀態保留證據並回報，不刪除未知內容，亦不掩蓋原失敗。
「children 已結束」指沒有 tool child 仍在執行：coordinator 只經 `subprocess.run` 啟動 child，
它在成功、失敗與逾時時都會回收直接 child，所以 preview 自己的 in-process 拒絕（例如版本 gate）
或已回收的失敗 child 都不是 in-flight，仍須發出清理憑證並釋放 writer、不留 scope／marker。
只有名稱或持有暫存 scope 的存活 descendant（cleanup 的 `/proc` census 判定）、缺少／非 true／
foreign 的回應與 foreign replacement 才保留 scope 與 writer，並以 typed reason 揭露原因。
census 不因 process 數量、單一 command line 長度或單一 process 的 descriptor 數量而拒絕（逐項串流
讀取、不收集成清單，也沒有寫死的上限，kjelly/pilot#593）；讀不到的 process 不略過，保留 scope 與
writer 並以 pid（與 fd、已讀 process 數，只含整數）揭露，只有讀取途中消失的 process 才略過。
coordinator 與 cleanup 的 task 因 `no_log` 隱藏失敗原因；只揭露 typed、有界（可列印 ASCII、
不含引號、反斜線與大括號，至多 300 字元）且無秘密的 `error_kind`（refused／native）與固定訊息，
不輸出 tool stdout／stderr／argv。每個 `Refused()` 訊息必須是固定字面值，唯一例外是 Runner 的
`operation … rc=N`、delivery 固定 ValueError 的轉述，以及 preview cleanup census 的固定字面值加上
pid、fd、process 數（`PreviewTools.named`，只含整數），由測試逐一列出並鎖住。

停機前以唯讀 admission 資格化同 effective version 的目前 owned forwarding baseline：
profile、transport／TLS、input／ruleset／action、exclusive cursor namespace、queue 與
loaded runtime 一致，啟用時本機 C11 健康；不要求舊版 ordinary apply 或整體 C12 曾成功。
原 manager 4.14.1／registered agents 4.14.9 的 repair 仍以目標 4.14.9 對所有 retained
agents 作版本上界檢查，未知版本仍拒絕。須資格化實際選定的 native engine 與 queue file family，
包含選用的 diskQueueType=disk 或 LinkedList，不能從其中一種的實驗推論另一種，
也不能悄改 transport／engine。版本交易不兼做 legacy UDP 遷移或目的地／TLS／profile
變更；已知不支援的 layout、activation、ownership、engine 或混合轉換在停機前拒絕。
符合 baseline、owner 與 ack 的 configured upgrade 須有 reader lifecycle 支援。
真正 version-only selection 保留目前實際設定：從未有 host reader、僅 legacy container UDP
者可先完成版本 repair，不在交易內遷移 host forwarding；既有健康 reader 則保留其目前
profile。欲改目的地／TLS／profile 的 mixed request 必須拒絕，先以 current profile 作版本
交易，再另以新版 ordinary apply 收斂，不能靜默忽略或混入設定變更。

**rsyslog build 的資格化（Issue #491）**：保留的 cursor／queue 由 native rsyslog 日後重播，所以決定「這個 build
能不能重播」的是**系列、套件完整性與行為**，不是某一個 build 的 SHA-256 或完整版本字串。舊的精確 hash 表
（`READER_ENGINES`、`ReaderPrestart.PINS`）已移除；Ubuntu 的安全更新（`8.2312.0-3ubuntu9.2` →
`3ubuntu9.5` 這類）不再使資格化失敗，也不再需要先擷取新 build 的 hash。只有下列條件全部成立才算已資格化；
admission 時任何一項不成立，一律在停機或 mutation 之前以固定字面值的 typed `Refused` 拒絕（交易途中的變化見最後一項）：

- **系列與平台**：套件 `rsyslog` 的版本符合 Ubuntu `8.2312.0-3ubuntu<N>`（可帶 `.<M>` 的 SRU 後綴）、
  架構 amd64、`rsyslogd -v` 的 banner 為 8.2312.0；queue 引擎為 classic linked-list、transport 為 tcp，
  仍拒絕 `queue.diskqueuetype`。不是「任何 rsyslog」：新系列（例如 Adiscon 8.2610，cursor schema 與 queue 檔案都已改變）
  必須先以同一個 probe 對該系列取得真實擷取並修改合格範圍，不能放寬這個 pattern。
- **套件完整性**：被治理的檔案（rsyslogd、`imfile.so`、`lmnet.so`、`lmnetstrms.so`、`lmtcpclt.so`、`lmnsd_ptcp.so`；
  reader prestart 的 `rsyslog.service`、`reload-apparmor-profile`、`dash`、`aa-status`、`apparmor_parser`、
  `parser.conf`）必須就是其 Ubuntu 套件出貨的檔案：套件狀態為 installed（或 hold）、`dpkg-query -S` 證明由該套件擁有
  且沒有被其他套件 divert、檔案為 root 擁有的一般檔案、不可被他人寫入、只有單一 hard link、內容 md5 與套件的
  `md5sums`／Conffiles 相符，且 `dpkg --verify` 沒有回報這些檔案。套件出貨的檔案看 `<package>.md5sums`；conffile（例如
  `/etc/apparmor/parser.conf`）不在 md5sums 裡，看 `dpkg-query -W -f='${Conffiles}'` 的 ` <路徑> <md5>` 行，帶 `obsolete` 或
  `newconffile` 旗標的行不算已安裝版本的 checksum。一個沒有 checksum 的檔案無法判斷，會被拒絕而不是被略過。
  套件完整性先判斷，通過之後才執行 `rsyslogd -v`：被判定不是套件檔案的 `rsyslogd` 不會被執行。
- **行為 probe**：admission 啟動一個私有的 rsyslogd（transient systemd unit，自己的設定（在 root 控制的 `/etc/rsyslog.d/pilot-wazuh-probe-<id>/`）與 spool 目錄，只載入
  production 的 imfile input 與 tcp omfwd action、相同的 queue 屬性），讀六行 nonce 後以 SIGTERM 停止，再啟動並開 listener，
  要求：cursor 是 coordinator 讀得懂的 native 格式且到達 EOF、queue 為 classic 檔案家族、每個 nonce 在重啟後**恰好**送達
  一次、重啟前後 cursor 不變、重播後 queue 為空、只載入經套件檢查的模組、AppArmor profile 為 enforce、
  unit 與兩個目錄（spool 與設定）皆已清除。權限邊界：`/var/spool/rsyslog` 與交出之後的 probe 私有目錄屬於 rsyslogd 降權後的
  `syslog` 帳號，那個帳號能改名、替換或刪除其中任何名稱，所以 root 的 coordinator 只在自己建立、驗證並以 descriptor 持有的物件上寫入：
  私有目錄以 `O_NOFOLLOW` 開啟並確認擁有者、權限、link 數與空目錄後才建立內容，建好之後才把它交給 `syslog`（交出是最後一次寫入），
  來源檔只在寫入當下量測一次；交出之後 root 只讀與移除，每一層都從已開啟的 descriptor 以 `O_NOFOLLOW|O_NONBLOCK` 開啟
  （不跟隨 symlink、不等待 FIFO、在 descriptor 上判斷是一般檔案、有讀取與列舉上限），其他型別一律當作未通過；內容也是外來輸入，
  無法解析（含巢狀深度超過 JSON parser 上限）的 cursor 與其他不是 cursor 的內容一樣被拒絕。probe 自己的接收端有資料總量與連線數上限
  （由 probe 送出的內容推導），超過就以固定字面值拒絕並關閉所有 thread 與 socket。root 的 rsyslogd
  （`-N1` 與兩次啟動，降權之前）只讀 root 控制的設定目錄，該目錄與每層上層目錄在執行時確認由 root 擁有、群組與其他人不可寫、不是 symlink
  （例外只有 sticky 且路徑下一層也由 root 擁有的上層目錄，如 `/tmp`；設定目錄本身沒有例外），否則在任何指令之前拒絕。清理（含上次被中斷留下的）的每一步都會嘗試，兩個目錄都在 descriptor 之下移除，失敗後才一併回報。
  已知限制：被入侵的 `syslog` 帳號仍能偽造私有 rsyslogd 回報的內容，probe 的判定不是對抗它的證據，只保證它無法經由 probe 讓
  root 在 probe 自己的物件之外產生效果。
  probe 不碰 production reader 的 process、spool 與 port；unit 帶 `RuntimeMaxSec`，
  coordinator 被中斷時不會留下執行中的 rsyslogd，下一次 probe 在 coordinator lock 內清掉殘留。
- **何時資格化**：只有「已停用且保留 cursor／queue」與「已啟用」的 reader 有 identity 需要資格化；從未設定與
  已停用且沒有保留資料者維持不資格化，一般 enable／migration 路徑不變。preview／check 只做靜態檢查（系列與套件完整性），
  不啟動 probe（check 不改變任何東西，也不起 daemon）；probe 只在真正非 preview 的 admission 執行一次，並且在來源 process
  closure 檢查之後。
- **交易內**：admission 記錄 build identity（schema 2：系列、套件版本、`rsyslogd`、`imfile.so` 與各模組的 SHA-256）；
  之後每個 boundary 與兩個 recovery 入口只重算這份便宜的 identity 並與記錄比對，不重跑 `dpkg --verify` 與 probe。交易途中
  build 改變（例如 unattended-upgrades 安裝了安全更新）在 boundary fail closed，不自動重新資格化；還原 admission 時的
  build 後可續行 recovery（runbook 要求版本交易期間 hold rsyslog、apparmor、dash 並暫停 unattended-upgrades）。
  先前版本寫下的 v1 journal（精確 package／imfile／engine digest）仍以那些欄位比對，不放寬。

已知限制：套件資料庫看不到「檔案與其 md5sums 清單被一起改掉」的情況（`dpkg --verify` 也看不到）；靜態判斷不能證明它，
行為 probe 只限縮這個風險，不能保證。目標主機上真實 rsyslogd 通過 probe 與真實 SRU 交易仍須 target evidence。

原先已有 manager／agent skew 的故障回復可恢復精確舊資料、images、設定與 native availability，
但不能宣稱 fleet 健康。相同已觀察到的原始 skew 須持久標記
`restored_preexisting_incompatible_baseline`、`overall_success=false`、`c12_pass=false`；
所有實體恢復與 reader custody 證明完成後可 finalize／release exact owner，不因已知舊 skew
永久留鎖。還原後的 registry 以交易開始時記錄的 baseline 為準：baseline 內的每個 agent 必須仍在且版本相同
（不見或不同即拒絕並指名 agent ID，journal 保留）；baseline 之外、還原期間才註冊的 agent 不阻擋回復，
記錄在結果的 `new_agents`（讀得到的版本，或 `unknown`），版本讀得到且高於還原後 manager 的以
`restored_baseline_with_newer_agent`、`fleet_compatible=false` 回報；版本讀不到（`unknown`：尚未連線、pre-4.14）的同樣不能算相容
（C12 的 `Central.verify()` 會拒絕這份登記表），以 `restored_baseline_with_unverified_agent`、`fleet_compatible=false`、
`overall_success=false`、`c12_pass=false` 回報，回復仍完成並釋放 exact owner。
真正 restore／reader／identity 失敗，或 baseline 內的 agent 還原後不見／版本不同，仍留存 journal；還原期間才註冊的 agent 不屬於這一類（見上）。
停在 `recovering` 的 journal 被明示 recovery 重跑時（kjelly/pilot#577），冷備份還原只做一次：journal 證明還原已完成
（`reader.data_epoch` 等於 `reader.restore_plan.epoch`，啟用 reader 時另要求 `reader.restore_intent.state` 為 `restored`，
這兩個事實由還原本身一次寫入；`Reader.restore_completed` 是唯一的判斷）時，重跑不再停止 stack、移除容器、載入 image 或還原，
只啟動還原後的 stack 並重做同樣的驗證，驗證失敗在任何破壞性動作之前以 typed 拒絕，journal 留存供修好後重跑；
還原做到一半被打斷、沒有 `reader` 欄位的舊 journal，則仍再還原一次。明示 recovery
須回報 degraded 非零結果，完成後另以新 owner 明示重試 upgrade；recover 不自動升級中央
或降級 agents。C12 永遠驗目前實際版本相容性，不因回復完成而變成 PASS。

- **從未設定**：須證明 Wazuh-owned profile/input、相關 FD/activation、cursor、queue 均不存在，
  才可走無 reader pause/replay 的 standalone 路徑；不能把未知狀態當作未設定。
- **已停用且收斂**：證明 owned input／heartbeat／FD 已卸載，保留 queue/cursor 且不自動
  啟用。成功 switch、未 cold restore 時原樣保留，不另停 shared service 或建立 replay receipt。
  cold restore 可能失效的 retained cursor 須在交易停機前取得 ack，並在無 owned 存取的
  offline 狀態 archive／retire／發布空 generation。cursor 與 queue 皆不存在時記錄確切 absence；
  cursor 缺少但 queue 非空仍須保留 queue，不人工 drain。另一輪 cold restore 記錄另一個 generation。
- **已啟用**：完整執行下列 pause/resume/recovery 與 receiver 驗收，不以停用替代。

上文「loaded runtime 一致」的釐清（不是新增條件）：它依 mode 判斷，且 admission、每個 boundary（pause／resume／
final／retire／recovery／rollback）與明示 recovery 使用同一個判斷，不得在 admission 通過後於後續 boundary
改用較嚴的條件：

- 從未設定與已停用：以 live rsyslogd 為權威。process 沒有映射 `imfile.so`，即證明 owned input
  從未被這個 process 載入（`31-pilot-wazuh.conf` 一律載入 imfile），此時 profile／include 的 mtime 晚於
  rsyslog 啟動時間不構成拒絕：在沒有先前 Wazuh reader 設定的主機上，保持 forwarding 關閉的一般 apply 不重啟 rsyslog（啟用轉為停用的轉換則會重啟）。imfile 已映射
  （例如操作者自己的 imfile input）時，仍須證明 include／profile 已載入，並以 FD 排除證明 owned input
  已卸載。
- retained engine 資格化（`rsyslogd`、套件與 `imfile.so` 等模組的系列、套件完整性與 on-disk identity，它們決定日後
  重播保留的 cursor／queue 的軟體；不是精確 build hash，見上）在資格化執行的地方一律比對 on-disk identity：已啟用的 reader 一律執行；
  已停用的 reader 只在有保留的 cursor 或 queue 時執行；從未設定不執行資格化。live process 映射的
  `imfile.so` 與 on-disk identity 一致，只對已啟用且正在執行的 reader 另行要求。停用 reader 的 live process
  沒有映射 imfile 是正常狀態，不是 identity 漂移。

停用狀態 cold restore 後仍有 retained cursor/queue 者，須在中央 finalize 前持久保存 root-owned
replay-pending receipt，綁定 source/profile、current cursor generation 與 queued-resource
identities；它不授予自動啟用權限。之後 ordinary apply 真正要求 re-enable 時，是新的操作：
須再次明示同一 boolean，並在任何 config／restart mutation 前驗 receipt 與目前 layout。
此 receipt 只記錄本機 replay ACK／cursor generation／queue custody，不是遠端 delivery
certificate。新 ACK 且本次 selected local mutation 已提交、原生 enabled convergence／C11
成功後，持久保留 acknowledged history，再解除 pending admission；不刪 queue，receiver
outage 本身不阻止本機 ACK 完成。selected mutation/rescue 尚未完成時不得清除 pending；
失敗保留 receipt 與本次 recovery authority，不靜默覆寫未知 receipt。其後獨立 C12 或遠端
challenge 失敗仍如實回報，不重設已 exposed generation。candidate 的 target-only queued nonce
及 fresh event 實際 receiver 驗收仍是必要且獨立的證據，不能以此 local receipt 代替。

需要 shared pause 的 unit 支援範圍限 Ubuntu 24.04 的實際 canonical `rsyslog.service` 與
`syslog.socket` 關係：default-config ExecStart、無額外 drop-in／activation，
service enabled/active，socket STATIC/active，Datagram `/run/systemd/journal/syslog`、
RemoveOnStop=no；每次 admission 重讀 unit fragments、依賴／aliases、engine、
有效 include graph、loaded MAC/profile 與 prior states。未知 override 或 graph 停機前拒絕。
先凍結 producer，再持久記錄 pause intent，以同一組 owned systemd jobs 請求停止 socket
與 service；Requires 關係可能連帶停止 service，不能假設兩次 stop 中間它仍運作。
不 enable/disable STATIC socket、不改 unit policy；依原 active 狀態與 native dependency
順序恢復，並驗原 enablement 未變。RemoveOnStop=no 可留下 socket pathname：
驗收須有 jobs 完成、原 invocation/process/cgroup 與 reader/queue FDs 消失、kernel socket
不再被持有／接收／觸發 activation；pathname 消失既非必要亦非充分條件。

source admission、外部 FD exclusion、pause、rollback 與 post-start watch 共用實際 Docker
volume、封閉 inode/hardlink 集合及 mount projection。proc FD 的 `(deleted)` 是舊 dentry
標籤，不等於資料 inode 已消失；仍由全部內部 alias 覆蓋的同一 inode 可接受。下列情形必須
拒絕：外部 alias／mount、未知 reader/writer、PID 或 FD-slot reuse；位於 `alerts/` 之下
（最後 dentry 標籤或任一封閉 alias 在 alerts）的 nlink=0 orphan 或未知 inode——這是 reader
custody，不論由誰持有（含所選 stack 的 container）；以及 reader（rsyslog）、主機 process、
非所選 stack container 持有的**任何** nlink=0 orphan 或未知 inode。唯一不拒絕的是所選 stack
自己的 producer container（cgroup 與 Docker inspect 的 container id 精確相符、且不是 reader）
持有、位於同一 volume 但 `alerts/` 之外的 nlink=0 orphan 或 layout 之後新建的 inode：例如
Wazuh 每日 00:00 UTC 輪替後 Wazuh API process 仍持有 `logs/api.log.<date> (deleted)`
（nlink=0）。它們不是 rsyslog imfile 輸入集合，不承載 reader 要接手的 alert 資料；若一併
拒絕，每次輪替後 admission 都會被 container 內部自己的行為擋下，且操作者只能重啟 Wazuh
container 才能放掉 FD。這只忽略該 FD，不授權它：非 orphan 的 container FD 仍要完整通過封閉
group／mount／flags 檢查，其餘路徑（含 reader 自己的 FD）不變。不能用去掉 suffix、特定 FD
編號或 512 offset 豁免。watch 證明不是 drain 證明。

上述「主機 process」規則只有一個例外：coordinator 內建常數 `KNOWN_OBSERVERS` 登記的「已知唯讀觀察者」（不是 inventory 輸入，
也不能由旗標、vars 檔或答案改變；目前只有 log-shipping 的 `pilot-promtail`，kjelly/pilot#559）。同機的 log-shipping 以唯讀
bind mount 把 Wazuh logs volume 的 `_data` 掛進 `pilot-promtail` 並 tail `alerts/alerts.json`，不經這個例外時 admission
與 preview 都因 `unowned process retains a Wazuh producer source FD` 被拒絕，`pilot hotfix wazuh-manager-upgrade`
無法進行。例外只在每一項都成立時成立，每次都重新驗證，任何疑慮都在第一個變更之前拒絕：

- 容器身分：以固定名稱（錨定的 `^/?pilot-promtail$`，不是子字串，`pilot-promtail2` 之類的同名前綴不算）找到恰好一個容器；`Name`
  是 `/pilot-promtail`、`Id` 是 64 位十六進位、`Config.Image` 去掉 tag 與 digest 後是 `grafana/promtail`（並記錄 image id）、
  不是 privileged；與所選 stack 的任何路徑重疊的 mount 恰好一個，而且必須是 bind、`Source` 與 `Destination` 都等於這次
  Docker 解析出的 owned logs `_data`、`RW` 為 false 且 `Mode` 為 `ro`；沒有其他 mount 與 stack 路徑或 Docker volumes
  根目錄重疊。同名但沒有重疊 mount 的容器被忽略（它若仍持有 source FD，原本的拒絕照舊成立）。
- process 身分：只接受該容器的 init process（`State.Pid`），其 cgroup 含 `docker-<Id>.scope`、`/proc/<pid>/exe` 等於登記的
  `/usr/bin/promtail`；同一個 cgroup 的其他 process（例如 `docker exec` 起的 `tail`）不被接受，仍以原本的訊息拒絕。它持有的
  每一個 source FD 都必須是 `O_RDONLY`、不是 `O_PATH`，且所在 mount 在該 process 的 mountinfo 是 per-mount `ro`；
  orphan（nlink=0）與未知 inode 的規則不放寬。FD 掃描前後各重新 inspect 一次（Id、image、`State.Pid`、`StartedAt`、
  `Running`、mounts、`Privileged`），任何一項改變就拒絕。
- 只有 admission 與 preview 接納它，preview 不停止、不啟動、不改動任何東西；pause、cold_ready、resume 與其他所有檢查維持嚴格：
  觀察者在那些時點仍在執行，仍是 `unowned`，不放寬。
- 套用時：journal 在 `stopping` 的同一次寫入記下「停止意圖」（先於任何停止），producer 停止意圖之後、compose stop 之前
  以 `docker stop` 停止同一個 Id 並確認已停止；admission 時就沒有在執行的觀察者只記錄、永不啟動。
- 每一個終態都重新啟動「這次交易停止的同一個容器」，而且只有一個共用步驟：commit、rollback、兩個 `--recover` 入口都在寫入
  終態 phase 之後、移除 journal 之前執行它。已在執行就不再呼叫 `docker start`；啟動後要有界等待 `Running` 與 pid，且
  `/proc/<pid>/root/<Destination>` 的 `(st_dev, st_ino)` 必須等於主機上目前 `_data` 的（還原會換掉目錄，仍指向舊 inode 的
  觀察者讀的是過期的資料）。Id 已不存在時，只有「同名容器恰好一個、通過同樣的身分檢查、正在執行、並已接到目前的
  `_data`」才算履行；其餘一律拒絕。
- 重啟失敗時 journal 與 host writer 保留，結果不得是成功：commit 之後的失敗回報 `central upgrade committed but a known source
  observer it stopped did not restart; journal retained`，recovery 之後的失敗回報 `central upgrade failed and was recovered, but a
  known source observer it stopped did not restart; journal retained`；`pilot hotfix` 以非 0 結束、不印 upgraded，之後以
  `wazuh_recover=true` 重跑 recovery 會補完（runbook 的 break-glass）。已 commit 的升級不會因此被回復。

資格化 native build（系列、套件完整性與行為 probe，不是精確 build hash）與完整 canonical single-line input/module attrs；額外 multiline、
regex、trim、rate、delay 等 record-processing 選項不得繼承此證明。先停止三個 producer
並排除外部存取，凍結 current 與所有相關 retained inode groups 的 identity、封閉 aliases、
長度、時間及完整紀錄邊界。cursor basename 須以 inode 與精確 native
SipHash-2-4(first512,key00..0f,little-endian hex) 綁定集合；小於 512 bytes 沒有 hash suffix，
filename JSON 欄僅為資訊，不能以路徑 stat 選取 rotated inode。空檔／缺 state 或未資格化
rotation 必須在可辨識的 admission 階段拒絕；不能把缺 state 當作讀完。

pre-stop barrier 須有界讀取 coherent native cursor，嚴格驗 schema、唯一 keys、整數型別、
source/fingerprint、namespace 與全部相關 groups；每組邏輯 curr_offs、strt_offs 均達凍結 EOF，
且沒有 pending line/message segment。prev_was_nl=0 可是正常結果。native writer 是
O_TRUNC 原地更新，live 空白／部分 JSON 或變動可有界重讀，不能假設 atomic rename。
任何／全部 kernel FD 到 EOF 都不能替代此邏輯 barrier；它亦不代表資料已 durable enqueue。

持久記錄原 invocation 的 stop intent，再驗真正 StopProof：Result、ExecMainCode／Status、
確切 exit、cgroup／FD／job 與 activation socket 均符合；timeout、forced kill 或 survivor 不算
save。停止後必須重驗同一凍結 source 及最終 native cursor，再 fsync/seal 完整 CURRENT
cursor 與 queue，持久發布綁定 owner/cycle/data epoch、build（admission 記錄的 engine identity）／profile、StopProof、source、
cursor 與 queue checkpoint 的 handoff certificate，之後才可 queue-sealed／成功返回 pause。
舊 drain boolean、pre-stop sample 或 stopped-but-uncertified 狀態均不授予 capture、restore、
remove 或 cursor retire/reset；資料回復開始前另持久記錄由該 certificate 派生的 restore intent。
部分回復 retry 依此 intent／CURRENT custody 完成，不能把舊 cursor 重新綁到已換掉的 source。

失敗後僅在安全時取消：相同 owner、原 static unit／真實 StopProof、未變 source/data epoch、
結構有效且 source-bound native cursor，以及冷 fsync 的 CURRENT cursor/queue，可形成
獨立 SAME_EPOCH_RESUME_ONLY custody，僅重新啟動原 reader/input；offset 可落後 EOF，
但不能 restore、retire/reset/reconcile generation 或冒充 handoff。malformed／foreign cursor
仍保留停止狀態與 owner。recovering 中、任何 restore intent 之前，同 owner 可作一次有界
重新 drain；不因缺完整 certificate 盲目遞迴 pause，也不以晚期失敗授予冷回復權限。

交易尚未對 reader 做任何事時，取消不需要上面的 StopProof、handoff certificate 或 frozen source，因為它們根本還不存在：
reader phase 只有 `admitted`、`producer-stop-intent`、`producers-stopped`（coordinator 的 `NO_EFFECT_PHASES`，
由 `READER_TRANSITIONS` 推導，不是第二份清單），而且 journal 沒有任何停止、handoff、preliminary、resume、restore、
generation 或 checkpoint 記錄。此時 reader 被交易之外重啟（例如 `systemctl restart rsyslog`）：前進的 pause 仍以
`reader invocation changed outside a recorded exposure` 拒絕，不放寬；取消則先等兩個 reader unit 沒有進行中的 job 與
transitional state（最多 30 秒），再判斷：兩個 unit 都 active 時，以同一個 static unit policy 重新 admission，新 invocation
的 executable、argv、executable hash、uid／gid、MAC 與 boot 必須與記錄相同，持久記錄新 invocation（`external_invocations`，
含前後 pid／啟動時間／invocation id）之後才驗 engine boundary，不停止、不啟動 reader，queue 與 cursor 不動；
reader 不在運作（inactive、failed、轉換未結束）時不採用也不啟動，先還原舊 stack 與 producer，再以
`reader stopped outside the transaction before any reader effect; producers restored, start the reader and rerun recovery`
拒絕並保留 journal 與 writer，操作者啟動 reader 後以同一個 owner 重跑 recovery。已有任何 reader effect 的 phase、
已記錄任何 effect、以及 disabled／never，行為不變。

冷備份／回復仍驗既有 15-root 與全部實際 persistent sources、原 images、內容、
ownership、ACL/xattrs 及 link closure；ordinary ACL journal 不跨新舊 inode 重播。
rollback 先再次凍結 producer、graceful-stop reader，seal 此時 **CURRENT durable queue**：
fsync/hash 並在 Docker 舊資料 restore 前後維持相同 bytes/identities，直到 reader restart。
不以初始 checkpoint 覆蓋、不刪除／人工 drain／改名 queue。停機前須預留容量，
保留 CURRENT queue 的 private sealed evidence-only copy 供外部 nonce/hash oracle 使用；
此 copy 永遠不是 restore authority，不得 replay 到 live queue。payload 留在目標 root-only
private store，僅輸出 typed nonce/hash booleans；不公開 queue、設定或 key 的原文。

正常成功升級保留 native cursor。cold restore 後，對 quiescent/exclusive 的 owned cursor
先 archive/checksum/fsync，再以同 filesystem 原子 rename 保留舊 generation、發布空新 generation。
每個 reader boundary 在 effect 前持久記錄 typed intent，effect 後 fsync proof，包含
old/prepared/retired/new identities、queue custody、unit/invocation 與 producer 狀態。
在請求任何會 activation reader 的 socket/service start **之前**標記 generation 可能已 exposed；
retry 不 reset 可能已讀取的
generation，不在 activation 後還原 retired cursor。若 exposed 後必須再次 restore data，
須重新 quiesce、seal 當時 CURRENT queue，另建 recorded generation，不重用初始 queue proof。
恢復有效 config／transport／heartbeat、ACL/current-file watchability 的 reader，再啟動 producer；
驗 rotation、原 unit/socket states、適用的 C11/C12 與 boundary fingerprints。
未知 identities、alias/mount、namespace drift 或保存失敗保留 custody，不猜測或接管 foreign state。
版本／資料／identity 與 reader 最終 proof、必要的 replay receipt 全部 durable 後，才 finalize、
移除 journal 並 exact-owner release；完成／unlink 中斷可冪等銜接，不刪未知 owner。

回復允許 restored current file 至少一次重讀及 duplicates，沒有 exactly-once 或整體排序承諾。
保存範圍是最後成功 graceful checkpoint 中 **仍在 CURRENT durable queue 的完整紀錄**，
加上可重讀的 restored current file；不承諾 unread/not-yet-queued、partial/uncommitted、
noncurrent 歷史、shared-input 停機期間未保留的流量，或 TCP 已出 queue 但 receiver 尚未
確認落盤的 network window。queue cap、突發主機損失與 receiver 故障仍適用原 transport 邊界。

candidate-bound 故障驗收須在 backup 完成且 target runtime 真正運作後，以獨立 fixture
產生 target-only real-engine nonce；它不在舊 source/archive，卻在 rollback 的 CURRENT
sealed queue evidence，且 hashes 對應 restore 前後的 live queue。receiver 在 checkpoint／
restore 時不可接收；恢復 transport 後，target nonce 必須先抵達實際 receiver，再產生並驗證
另一個 fresh old-runtime nonce，同驗 C11/C12、舊資料／設定／identity、安全 metadata 與 replay counts。
每次 delivery challenge 獨立且不可重用；資格化所選 TCP/RELP 與 native engine（系列、套件完整性與行為 probe，見上），不悄改選擇。
本機 C11、isolated engine prototype、停用／從未設定情境都不替代 enabled recovery delivery。
不新增在任意 operator monitored directory 寫測試資料的 runtime hook；既有 retained-agent
版本 bound、native package protection、agent audit/enrollment、host owner 與 sealed cold recovery
保證均不得減弱。整條不可變 candidate/native chain 與相關故障驗收完成前，不宣稱本契約通過。

### 版本契約細節（Issue #244，A 部分；與上節的受控升級並存）

manager、indexer、dashboard 的 Wazuh release 必須完全一致（包含 patch）。manager 讀取
`wazuh-control info`，dashboard 讀取 Wazuh plugin `package.json`，indexer 讀取原生
`/usr/share/wazuh-indexer/VERSION.json`；同時檢查 image 的不可變官方 repository digest，不能以
可變 tag 或底層 OpenSearch 版本代替 Wazuh release。running 本身不證明版本與資料健康。

- 既有 `wazuh_docker_version` 預設 `4.14.1` 不變；共同目標 `wazuh_version` 選填，兩者同時
  指定必須一致，且只接受 exact stable `4.14.x`。
- 新安裝（沒有任何 `single-node` Compose project）固定所要求的 release。
- 既有 stack 在任何 Compose／bundle 變更之前先被原生觀察：release 必須與要求完全相同，
  否則 typed 拒絕（升級須帶單次 `wazuh_upgrade=true`，見上節；降級一律拒絕）；缺件、停止、版本混合、
  無官方 digest、native daemon 或 indexer 不健康的 stack 也 fail closed，不被當成「不存在」。
  已註冊 agent 的版本若高於 manager（欄位 fleet 的 skew）同樣拒絕，直到 manager 以其他方式
  升到不低於所有 agent 的版本。這個 gate 唯讀，且被拒絕時 Compose 設定、image 與資料都不變。
- 已註冊但**從未連線**的 agent（原生 `agent_control -i` rc 0，`Client version: (null)`）、或回報 pre-4.14
  版本的 agent，沒有可比較的 4.14.x 版本，因此同樣讓 manager 的套用閘門與 C12 fail closed，typed 原因帶出
  該 agent 的數字 ID（只有 ID，不含名稱或 IP）：`unknown retained agent version in manager registry
  (agent ID <ID>)`。這是被接受的 skew fail-closed 行為（使用者決定 A4），不是 bug；要解除，在 manager
  容器內以 `manage_agents -r <ID>` 移除該 agent（`docker exec single-node-wazuh.manager-1
  /var/ossec/bin/manage_agents -r <ID>`）。已連線但較舊、或已斷線（Disconnected）但仍回報版本的 agent
  不受影響。
- dashboard 與 indexer 的 release 各自獨立讀取：dashboard 讀 Wazuh plugin 的 `package.json`（不是
  OpenSearch Dashboards 的根 `package.json`，其頂層 `version` 是 OpenSearch 版本），indexer 讀
  `VERSION.json`；任何一個與 manager 不同都 fail closed。
- 因為 manager 的有效版本是 agent 的相容性上限，wazuh-fim 在動 agent 之前會讀取同一個 native
  值（見 `wazuh-fim.md`）。
- C12 是不注入事件的目前狀態原生 oracle：三個 release 相同、所有已註冊 agent 版本不超過
  manager、native daemon 與 indexer API 健康。它在 apply 的設定區塊之外執行，驗證失敗不會觸發
  設定 rollback。Compose 設定或 image 的版本變更、備份與回復見上節的受控交易。

| ID  | Category  | Check                                                              | Expected | Command |
|-----|-----------|------------------------------------------------------------------------|----------|---------|
| C1  | container | manager 容器（`single-node-wazuh.manager-1`）為 running                | 0        | sh -c 'docker ps --filter name=wazuh.manager --filter status=running -q | grep -q . && echo 0 || echo 1' |
| C2  | container | indexer 容器（`single-node-wazuh.indexer-1`，CVE 掃描結果的儲存/關聯引擎）為 running | 0 | sh -c 'docker ps --filter name=wazuh.indexer --filter status=running -q | grep -q . && echo 0 || echo 1' |
| C3  | container | dashboard 容器（`single-node-wazuh.dashboard-1`，443 Web UI）為 running | 0        | sh -c 'docker ps --filter name=wazuh.dashboard --filter status=running -q | grep -q . && echo 0 || echo 1' |
| C4  | functional| indexer HTTPS API 已就緒（未帶憑證回 401，證明 OpenSearch + security plugin 已完成啟動，不只是容器活著） | 0 | sh -c '[ "$(curl -sk -o /dev/null -w "%{http_code}" https://127.0.0.1:9200)" = "401" ] && echo 0 || echo 1' |
| C5  | network   | agent 連線埠 1514/tcp 確實在監聽（`wazuh-remoted`，compose port mapping） | 0        | sh -c 'ss -lnt | grep -q ":1514" && echo 0 || echo 1' |
| C6  | network   | 註冊埠 1515/tcp 確實在監聽（`wazuh-authd`，agent 自動註冊用）          | 0        | sh -c 'ss -lnt | grep -q ":1515" && echo 0 || echo 1' |
| C7  | config    | CVE 弱點掃描（`vulnerability-detection`）在容器內生效中的 `ossec.conf` 已啟用（證明 `/wazuh-config-mount` 注入確實發生） | 0 | sh -c 'docker exec single-node-wazuh.manager-1 grep -A1 "<vulnerability-detection>" /var/ossec/etc/ossec.conf | grep -q "<enabled>yes</enabled>" && echo 0 || echo 1' |
| C8  | disk      | 磁碟可用空間 ≥ 5GB（CVE feed 常駐用量的安全邊界，避免 §5 的靜默寫入失敗） | 0        | sh -c '[ "$(df --output=avail -B1G / | tail -1 | tr -d " ")" -ge 5 ] && echo 0 || echo 1' |
| C9  | functional| 規則引擎可比對出一筆已知規則並判定為需告警（`wazuh-logtest` 灌入一行完整的 sshd 失敗登入 syslog 訊息，不需要真實 agent） | 0 | sh -c 'printf "%s\n" "Jul  6 00:00:00 wazuh-fim sshd[12345]: Failed password for invalid user test from 10.0.0.9 port 12345 ssh2" | docker exec -i single-node-wazuh.manager-1 timeout 15 /var/ossec/bin/wazuh-logtest 2>&1 | grep -qF "Alert to be generated." && echo 0 || echo 1' |
| C10 | forward   | `/etc/hosts` 已 pin `siem-log-server` 別名                            | 0        | getent hosts siem-log-server >/dev/null 2>&1; echo $? |
| C11 | forward | Host rsyslog has loaded the dedicated imfile/transport pipeline and can read the current real alert file (local check only; delivery requires wazuh-alert-delivery.md) | 0 | sh -c 'TZ=UTC /usr/local/libexec/pilot-wazuh-delivery local && echo 0 || echo 1' |
| C12 | functional | 三個原生 Wazuh release 相同、沒有未完成交易、所有 retained agent 版本不超過 manager，且 native daemon / indexer API 健康 | 0 | sh -c '/usr/local/sbin/pilot-wazuh-transaction central-verify >/dev/null && echo 0 || echo 1' |
| C13 | functional | indexer 執行中的 JVM heap 與作用中 Compose 檔渲染一致：JVM 的 `heap_init` 等於 `heap_max`、等於 Compose 生效的 `-Xms` 與 `-Xmx`（初始與最大值相同），且 compressed oops 為 true（由容器的 compose label 找到作用中的 project，經 `docker compose config` 讀生效值，經 admin client cert 讀 `_nodes/_local/jvm`） | 0 | sh -c 'python3 -c "import json,re,subprocess as s;r=lambda *a:s.run(a,check=True,capture_output=True,text=True).stdout;i=\"single-node-wazuh.indexer-1\";l=json.loads(r(\"docker\",\"inspect\",i))[0][\"Config\"][\"Labels\"];c=json.loads(r(\"docker\",\"compose\",\"--project-name\",\"single-node\",\"--project-directory\",l[\"com.docker.compose.project.working_dir\"],\"-f\",l[\"com.docker.compose.project.config_files\"],\"config\",\"--format\",\"json\"));m=re.fullmatch(\"-Xms([1-9][0-9]*)([gm]) -Xmx([1-9][0-9]*)([gm])\",c[\"services\"][\"wazuh.indexer\"][\"environment\"][\"OPENSEARCH_JAVA_OPTS\"]);u=lambda n,k:int(n)*(1024 if k==\"g\" else 1)*1048576;x=u(m[1],m[2]);d=\"/usr/share/wazuh-indexer/config/certs/\";j=json.loads(r(\"docker\",\"exec\",i,\"curl\",\"--fail\",\"--silent\",\"--max-time\",\"30\",\"--cacert\",d+\"root-ca.pem\",\"--cert\",d+\"admin.pem\",\"--key\",d+\"admin-key.pem\",\"https://wazuh.indexer:9200/_nodes/_local/jvm\"))[\"nodes\"];v=list(j.values())[0][\"jvm\"];raise SystemExit(0 if len(j)==1 and x==u(m[3],m[4]) and v[\"mem\"][\"heap_init_in_bytes\"]==v[\"mem\"][\"heap_max_in_bytes\"]==x and v[\"using_compressed_ordinary_object_pointers\"]==\"true\" else 1)" 2>/dev/null && echo 0 || echo 1' |

C1–C9 and C12 establish the local Wazuh stack and its native version/health contract. C10 establishes the host destination alias;
C11 establishes the loaded local ingestion and transport state. C13 establishes the Indexer's effective JVM heap (Issue #505). Their numeric
positive-logic verdict wrappers always return shell rc 0 and print 0/1.

C13 讀的是外部可觀察的生效狀態，不是 playbook 剛寫入的檔案：它從執行中的 indexer 以 admin client cert 讀 `_nodes/_local/jvm` 的
`heap_init_in_bytes`、`heap_max_in_bytes` 與 `using_compressed_ordinary_object_pointers`，再與 `docker compose config`
對**作用中** project 解析出的 `OPENSEARCH_JAVA_OPTS` 比較（project 目錄與 config 檔由容器的 compose label 取得，升級後仍留在舊版目錄的
stack 也找得到）。要求 Compose 的 `-Xms` 與 `-Xmx` 相同，且 JVM 的 `heap_init` 與 `heap_max` 都等於它，compressed oops 為 true；執行中的 indexer
不存在、API 不通、Compose 的行不是單一可辨識格式，一律回 1。row 看不到 inventory 的期望值，所以它證明的是「JVM 與作用中的 Compose 一致」，
同時抓得到「Compose 改了、容器沒重建」（版本交易會因此拒絕）；沒設定 `wazuh_indexer_heap_mb` 的主機也適用（比對官方的 `1g`）。
「等於 inventory 設定值」由 playbook 在重建後的 gate 以同一組欄位斷言。

C13 與 playbook 的生效值 gate 讀的欄位名稱與位元組值（`heap_init_in_bytes`、`heap_max_in_bytes`、`using_compressed_ordinary_object_pointers`
是字串 `"true"`）已在 wazuh-indexer 4.14.1 實測確認，包含 JVM 會把不是 16 的倍數的請求向上對齊（5001 MiB 實際跑 5004 MiB），這是 §1.5 要求
`wazuh_indexer_heap_mb` 為 16 的倍數的原因；目前有效的實跑結果見 [current evidence](../evidence/wazuh-manager/LATEST.md)。

## 3. Evidence

Actual-run revisions, targets, verdicts and failure-path coverage are recorded in
[current evidence](../evidence/wazuh-manager/LATEST.md). The immutable candidate
must run fresh check/apply/verify/idempotency and the real-alert cross-host challenge.

## 4. PASS / FAIL

When forwarding is configured, require C1–C13 **and** the receiver row in
[wazuh-alert-delivery.md](wazuh-alert-delivery.md). Blocking the selected transport
must fail the receiver row even when the manager's C11 still passes. C11 must
never be reported alone as proof of delivery. Each receiver verification consumes
its challenge and needs a newly emitted real alert on the next invocation.

Standalone deployments without a destination verify C1–C9, C12 and C13; C10/C11 and the
delivery cross-check are inapplicable. A receiver in inventory enables forwarding
automatically unless that inventory omits the optional dependency.

## 5. Operational boundaries

- Indexer heap and headroom (Issue #505): the official bundle fixes the Indexer at `-Xms1g -Xmx1g` and sets no container memory limit, so the
  JVM heap is the only memory knob this role manages. The parent circuit breaker is 95% of the heap: a 1 GiB heap rejects at about 973 MiB, the
  value observed in Issue #505, where 79 breaker rejections in 24 minutes (66 for the vulnerability index, about 149 MiB reserved per bulk attempt)
  left vulnerability state stale. `wazuh_indexer_heap_mb` raises the heap per host. Memory outside the heap is not
  optional: Lucene reads segments through the filesystem cache, the manager (analysisd, wazuh-db, vulnerability detection), the dashboard, Docker
  and any co-located role also need RAM, and a heap that takes the host's memory turns breaker rejections into swapping or OOM kills. Budget
  `MemTotal >= heap + manager + dashboard + OS/Docker + co-located roles + filesystem cache`, and measure the other terms on the actual host
  (runbook section 5). pilot enforces only two guard rails on `MemTotal` (`ansible_memtotal_mb`, slightly below the nominal size, #257): it
  refuses a heap above 75% of it and warns above 50%. They are limits, not recommendations; a dedicated Indexer host should stay near or below
  50%, and a heap above 31744 MiB is refused because the JVM loses compressed object pointers there. A heap that is not a multiple of 16 MiB is
  refused too: the JVM rounds it up to a multiple of its region size and would run a different heap than the one rendered (5001 MiB ran as
  5004 MiB on wazuh-indexer 4.14.1). A heap change recreates the Indexer, which interrupts indexing and queries for that restart; the data
  volume is kept.
- Official Wazuh single-node 4.14.1 images include default credentials. Production
  operators must rotate those under the official Wazuh procedure.
- Keep at least 50GB disk / 8GB RAM / 4 vCPU; a full Docker data filesystem can
  silently stop real alert generation despite running containers.
- The official host 514/UDP mapping is Wazuh's own input, unused by this outbound
  pipeline. log-server uses TCP/RELP, so colocation does not collide with it.
- Config injection uses `/wazuh-config-mount/etc/ossec.conf`; manager **recreation**
  is required because a plain restart can fail the official initialization path.
- Reader permissions are scoped to volume traversal, alerts directory listing,
  current JSON file read, and parent-first default ACLs on existing physical date
  directories and future descendants. Shared-mask conflicts fail closed; existing
  reader/other-principal effective rights are preserved. Docker parent
  directories never become world-readable. SELinux forwarding is fail-closed.
- Queued delivery is bounded by the queue's disk cap. Abrupt host loss and queue
  exhaustion are outside the graceful-restart guarantee; operator monitoring is
  still required. First installation can replay the current alert file.

## 6. Traceability

Docker bundle/cert generation/compose covers C1–C3; indexer readiness covers C4;
manager port waits cover C5/C6; C7/C8/C9 are derived or verify-only. Host destination
resolution and pin cover C10. `tasks/wazuh-alert-forward.yml`, legacy output
migration and live-config convergence cover C11. The cross-host fixture and
receiver helper independently verify real-engine delivery. C12 uses the root-only
read-only native coordinator; ordinary verification never injects a canary.
The Indexer heap input gates, the single-line Compose rewrite (Step 7b), the Indexer-only recreate in Step 8, the bounded health wait and the effective
JVM heap gate (Steps 11b–11d) cover C13; C13 itself is the verify-time form of the same invariant.

## 7. Target verification plan

Use `playbooks/test/wazuh-alert-delivery.yml` for the integrated fresh topology
chain. It imports Docker, log-server, manager and the controller diagnostic fixture.
Verify manager and log-server specs on their actual groups and the delivery spec
on the receiver. The fixture produces an ephemeral challenge/alert on each apply;
these diagnostic emissions are excluded from configuration change counts.
Do not reuse a challenge for negative or recovery trials.

The current procedure and evidence link are in [wazuh-manager](../runbooks/wazuh-manager.md).

Issue #244 版本契約的 target chain 用 `docs/topologies/wazuh-version-topology.yaml`（三台：manager 兼
agent、Ubuntu 24.04 agent 兼 log-server receiver、AlmaLinux 9 agent）與
`playbooks/test/fixtures/wazuh-version-topology.yml`（docker、receiver、manager、agents 依序）。receiver 在
inventory 內，manager 才會轉送（`siem_forward_host` 由 log-server group 推導），C10 與 C11 才適用；
沒有 receiver 時 forwarding 保持關閉，C10 與 C11 無法通過，而 `topology test --verify` 沒有 row 篩選，鏈路因此驗不到全 PASS。該 run 只驗
manager 與 wazuh-fim 的列；receiver 的 self-forwarding 與 real-alert delivery（上面的 fresh nonce 檢查）
不在其範圍。

Issue #488（4.14.1 → 4.14.11，入口 `pilot hotfix wazuh-manager-upgrade`）的驗收要看外部行為與目前有效狀態，不重讀
playbook 剛寫入的檔案；沒有新增 checklist row，沿用 C1–C3 與 C12。candidate 在全新的 4.14.1 manager 上依序要證明：

- 未帶授權的 4.14.1 → 4.14.11 變更被 typed 拒絕且不改動任何東西；表外的轉換（4.14.1 → 4.14.10、4.14.9 → 4.14.11、降級）
  也被拒絕；登記表有 `(null)` 版本 agent 時被拒絕（要能觸發的案例，不是只看到通過）。
- hotfix 的 `--preview-only` 不改動任何東西（`--check --diff`，沒有中央交易 journal 與備份目錄、容器或 compose 變更；預覽可建立並釋放
  writer／lock 與單次 invocation 的 `/run` 暫存，這不算改動）。預覽只涵蓋 coordinator 在預覽階段的判斷（轉換表、登記表、reader 資格、
  容量、compose 版本一致性），canary、image 下載與 provenance 檢查、停機之後的步驟要到套用時才執行。
- 操作者的 vars 檔含敵意值（不同的 `wazuh_docker_version`、`wazuh_upgrade` 為 false、另一個 `stage` 與 `confirm_*`）時，實際生效的仍是
  pilot 固定的值（以真實 `ansible-playbook` 讀回有效值）。
- 真正的升級：manager 原生版本、三個 image 與 `agent_control -i` 回報的 agent 版本（agent 維持 4.14.1）都符合；
  C1–C3、C12 PASS（指令在升級後自己執行這四列，缺列、skip、not_applicable 都算失敗）；hotfix 自己以相同參數再套用一次，必須 `changed=0` 且 coordinator 回報 `already-target`
  （upgrade-only 重跑，見上面的說明；一般 apply 的重跑不在這個條件內）；之後再次執行 hotfix，說明已是目標版本、沒有動作。
- 升級後以並行註冊（例如 20 個同時）驗證 wazuh-db 的 agent 資料列不再缺少（#476 的根因）。
- 失敗回復（切換中途停掉 indexer）與被中斷的升級（coordinator 在 `switching` 被殺後依 break-glass 參數回復）。

Issue #505（`wazuh_indexer_heap_mb`）新增 C13；驗收一樣看外部行為與目前有效狀態。candidate 在代表性的 target（單機 Docker single-node，
8 GiB 以上的 Ubuntu 24.04）上依序要證明：

- 沒設定時完全不管理：Compose 檔 byte 不變、indexer 不重建、第二次 apply `changed=0`；C13 對官方的 `1g` PASS。
- 設定 4096：`--check --diff` 只回報 heap 變化、不改任何東西；apply 後 Compose 渲染 `-Xms4g -Xmx4g`、indexer 重建而 manager 與 dashboard 的
  容器 id 不變、named volume 與既有索引（以一筆代表性文件的 hash）保留；JVM 實際 `heap_init`=`heap_max`=4 GiB，C4（401）、C12 與 C13 PASS；
  相同輸入第二次 apply `changed=0`（indexer 不再重建）。
- 要能觸發的案例：輸入非法值（`4g`、0、1023、31745、布林，以及不是 16 的倍數的 5001、1025、31743）在任何 docker 指令之前被拒絕；heap 超過 MemTotal 的 75% 被拒絕；Compose 的 heap
  那行缺少、重複或帶額外 JVM 選項時 fail closed 且檔案不變；Compose 改了卻沒重建 indexer 時 C13 為 FAIL。
- 與受控升級的銜接：設定 heap 後，以 `pilot hotfix wazuh-manager-upgrade`（4.14.1 → 4.14.11）與既有的 4.14.1 → 4.14.9 入口升級，三個 image
  更新後 heap 仍是設定值（C13 PASS）；失敗回復後 heap 仍是升級前的值。
- 失敗回復：在拋棄式 target 上於 heap 重建之後注入失敗（例如讓 indexer 的 401 等待逾時）時，rescue 還原 Compose 檔並重建 indexer，
  回到原 heap，data volume 不變；這是一次性 fault injection，不是觀察到的自然故障。
- 量測（Issue #505 AC3，與上面的 PASS/FAIL 分開記錄，不是 spec row）：生效的 JVM heap 與 parent breaker 上限、vulnerability index 的
  indexing 進度（breaker 拒絕數在觀察窗內不再增加）、manager 的 vulnerability queue 與 guest 磁碟 I/O（寫入 wait）。操作者指令在 target 實跑後才寫進
  runbook（見 runbook 第 5 節）；hypervisor 儲存層的貢獻不在 guest 內可驗證的範圍。

最近一次 candidate 綁定的實跑與各失敗路徑的結果見 [`docs/evidence/wazuh-manager/LATEST.md`](../evidence/wazuh-manager/LATEST.md)；
操作步驟與已實跑的指令見 [runbook](../runbooks/hotfix-wazuh-manager-upgrade.md)。

## 變更紀錄

| 日期 | PR | 驗收語意變更 |
|------|----|-------------|
| 2026-11-03 | Issue #211 | Replace UDP syslog_output with host imfile over TCP/RELP; distinguish local C11 health from a fresh real-alert receiver delivery oracle. |
| 2026-11-05 | Issue #244 | Preview 不部署控制工具；單次 root-private desired-code closure 保持 installed assets／reader data 不變，retained provenance 不遷移。 |
| 2026-11-05 | Issue #244 | 封閉 inode FD 身分區分 deleted dentry 與 orphan；精確 native logical cursor barrier 加 StopProof 後 CURRENT handoff，取消時 resume-only custody 不授予冷回復。 |
| 2026-11-05 | Issue #244 | Source admission 只忽略所選 stack producer container 持有、`alerts/` 之外的 nlink=0／新建 inode（Wazuh 每日輪替留下的 `api.log.<date> (deleted)`）；reader、主機 process、非所選 container 持有的 orphan，以及任何 `alerts/` 內的 orphan／未知 inode 仍拒絕。原因：舊規則在每次 00:00 UTC 輪替後把 Wazuh 自己的 API process 當成未授權 source user 拒絕 admission；未放寬任何 custody 相關 Expected。 |
| 2026-11-05 | Issue #244 | Preview 清理語意：in-process 拒絕或已回收的失敗 child 不再造成「未 settled」（原本任何拒絕都讓 host-wide writer 與 `/run` scope 留住，連版本 gate 也是）；仍保留存活 scope descendant、未知／偽造回應與 foreign replacement。被 `no_log` 隱藏的 coordinator／cleanup 失敗改以 typed、無秘密的 `error_kind` 與固定訊息揭露。未放寬任何 Expected。 |
| 2026-11-04 | Issue #244 | 原生中央版本一致與 retained-agent 上界；明示版本交易保留完整冷資料/images，回復區分原始 skew；host reader 採 CURRENT queue custody、cursor generation 及本機 replay ACK，實際 receiver delivery 另驗。 |
| 2026-11-05 | Issue #244 (A) | 新增 `wazuh_version` 與 C12：manager、indexer、dashboard 的原生 release 一致且所有已註冊 agent 不高於 manager；既有 stack 的任何 release 變更與 agent 新於 manager 一律在變更前 typed 拒絕。升級、備份與回復不在本版範圍。未放寬任何既有 Expected。 |
| 2026-11-06 | Issue #244 (A) | 原生實跑後修正：從未連線或 pre-4.14 agent 的 fail closed 帶出 agent ID 並記載 `manage_agents -r` 解除方式；target chain 加入 log receiver 使 C10/C11 適用；dashboard/indexer 各自獨立讀取 release。未放寬任何 Expected。 |
| 2026-11-09 | Issue #244 (B) | 以已合併的 A（#271）為基底重新整合受控升級（B）：版本契約由 A 負責、B 只加 writer／transaction／reader／preview；未帶 `wazuh_upgrade=true` 的版本變更仍 typed 拒絕；版本標示加上 B。未放寬任何 Expected。 |
| 2026-11-10 | Issue #244 (B) | 原生實跑發現：從已停用且收斂的 reader 升級在 pause 之後被拒絕而無法回復（要求 live rsyslogd 映射 `imfile.so`，停用狀態本來就沒有），從未設定的全新 manager 在一般 apply 後無法升級（要求 include／profile 不晚於 rsyslog 啟動，而在沒有先前 reader 設定的主機上，保持 forwarding 關閉的一般 apply 不重啟 rsyslog）。釐清「loaded runtime 一致」依 mode 判斷（既有 reader mode 條文的說明，不是新增或收緊的條件）：停用與從未設定以 live rsyslogd 未映射 imfile 作為 owned input 未載入的證明；engine identity 在資格化執行的地方比對 on-disk identity（已啟用一律、已停用僅在有保留 cursor／queue 時、從未設定不執行），live imfile 映射只對已啟用且執行中的 reader 要求；admission、boundary 與 recovery 共用同一判斷。升級後以相同參數重跑時，官方 Docker bundle 只在作用中的 project 缺少 compose 檔時才下載，第一次重跑即 changed=0（先前第一次重跑會再下載一次不會被使用的 bundle 並回報 changed）。補記備份不自動清除的已知限制。未放寬任何 Expected。 |
| 2026-12-02 | Issue #491 | 以系列、套件完整性與行為資格化保留 reader 資料的 native rsyslog，取代精確 build hash 表（`READER_ENGINES` 與 `ReaderPrestart.PINS`）：Ubuntu 的 SRU（`8.2312.0-3ubuntu9.x`）與 apparmor／dash 的套件更新不再拒絕交易，系列外、非 Ubuntu 修訂、非 amd64、非 classic linked-list、非 tcp 與任何與套件資料庫不符的檔案仍在停機前以固定字面值拒絕。只有「已停用且保留 cursor／queue」與「已啟用」的 reader 資格化，從未設定與無保留資料者維持不資格化；preview 只做靜態檢查，行為 probe 只在真正的 admission 執行一次；交易途中 build 改變在 boundary fail closed。原因：舊 hash 表在 Ubuntu 3ubuntu9.2 之後的每個 SRU 都使所有交易被拒，只能靠新增 hash 追趕。checklist 的 Command／Expected 不變，未放寬任何 Expected。 |
| 2026-12-02 | Issue #488 | 新增中央轉換 4.14.1 → 4.14.11（轉換表集中為 coordinator 的 `CENTRAL_TRANSITIONS`，既有 4.14.1 → 4.14.9 維持；Compose 目錄與 image selector 由來源版本推導，不再寫死）；入口為 `pilot hotfix wazuh-manager-upgrade`，目標版本與單次授權（`wazuh_upgrade`、rsyslog 重送確認）由 pilot 固定帶入，`wazuh_upgrade` 不得持久化進 inventory／contract／範例；補記前置條件（`(null)` 版本 agent、未完成 journal）、break-glass 與升級後以設定變更補 `wazuh_docker_version`。agent 側升級目標維持 4.14.9。未新增或放寬任何 Expected。同日 review 後補：hotfix 帶偵測到的來源版本（`wazuh_upgrade_only_from`，`-e` 專用、不得持久化），coordinator 在 writer lock 內重新比對（關閉偵測到套用之間的 TOCTOU，版本已是目標時回報 `already-target` 並結束這台主機）；hotfix 在升級後自動執行 C1–C3、C12 並以相同參數重跑（`changed=0`、`already-target`），整條鏈寫進 pilot 的執行紀錄。更正「相同參數重跑 `changed=0`」的適用範圍：只適用於 hotfix 的 upgrade-only 重跑，不適用於有舊式轉送區塊的 manager 上的一般 apply 重跑。 |
| 2026-12-06 | Issue #505 | 新增 `wazuh_indexer_heap_mb`（選填，單位 MiB，1024–31744 且為 16 的倍數的十進位整數）與 C13：官方 single-node bundle 把 indexer 寫死 `-Xms1g -Xmx1g` 且 contract／spec／playbook 沒有任何 heap 輸入，資料量成長後 parent circuit breaker（heap 的 95%，1 GiB 時約 973 MiB）拒絕 vulnerability index 的 bulk request（kjelly/pilot#505）。設定後 pilot 把值渲染進作用中 Compose 檔 indexer 的 `OPENSEARCH_JAVA_OPTS`（只改寫「恰好一行」可辨識格式，缺少、重複、map 語法、額外 JVM 選項一律 fail closed 不改檔），Step 8 依 config hash 只重建 indexer（named volume 保留），重建後有上限地等 cluster health 並斷言 JVM 實際 heap；未設定時完全不管理（既有主機行為不變）。headroom：heap 超過 `ansible_memtotal_mb` 的 75% 拒絕、超過 50% 警告。受控升級只改 image selector，heap 隨 Compose 保留，升級不改 coordinator。C13 以 JVM 的 `heap_init`/`heap_max` 對照作用中 Compose 的生效值（外部生效狀態，不重讀 playbook 寫的檔案）；其欄位與位元組值已在 wazuh-indexer 4.14.1 實測確認。輸入必須是 16 的倍數：JVM 把 `-Xms`/`-Xmx` 向上對齊到 heap region 大小，實測請求 5001 MiB 時生效 heap 是 5004 MiB（`heap_init_in_bytes`＝`heap_max_in_bytes`＝5247074304），不對齊的值會通過入口驗證、indexer 被重建之後才被生效值 gate 擋下並 rescue 再重建一次；入口 gate 因此收緊成 16 的倍數（拒絕訊息給出最近的合法值），Step 11d 與 C13 的逐位元組相等比較不變、也沒有放寬。row C1–C12 的 Command 與 Expected 不變，未放寬任何 Expected。 |
| 2026-12-06 | Issue #505 | rescue 範圍修正（自動審查 P2）：rescue 原本在 Step 9 讀過 live 設定後的任何失敗都重建 manager 並等 1514（Step 9 只讀、`changed_when: false`，register 一跑過就不是 skipped），Indexer heap 新增的 Step 11b–11d 失敗點讓「只改 heap」的 run 在失敗時中斷 manager 的收件與分析；indexer 的重建只看改寫（檔案）而不看 Step 8（process），改寫之後、Step 8 之前失敗也會重啟沒被動過的 indexer；Step 11b 在每次管理 heap 的 run 都等 yellow，沒重建 indexer 的 run 在 cluster 因無關原因變紅時也會失敗並進 rescue。現在：manager 只在原條件成立且這次 run 動過 Manager 設定（Step 7／7a changed，或 Step 9a changed／failed）時重建並等 1514；indexer 只在這次 run 改寫了 heap（changed）且 Step 8 changed 或 failed 時重建並等 401；Step 11b 只在 Step 8 changed 時等 yellow。這些結果在 `always` 的重設任務歸為 skipped，Step 7 的 register 改名避免與 audit-log-forwarding 的同名結果混用。C13 的 Command 與 Expected、Step 11c／11d 的斷言、所有 row 的 Expected 都不變，未放寬任何 Expected。 |
| 2026-12-07 | Issue #503 | 交易尚未對 reader 做任何事（reader phase 為 `admitted`／`producer-stop-intent`／`producers-stopped` 且沒有任何 effect 記錄）時，reader 在 admission 與第一個 boundary 之間被交易之外重啟，前進的 pause 照舊拒絕，但 recovery 原本沒有「交易從未動過 reader」的路徑，落到需要 handoff／frozen source 證明的冷回復，那些證明在此時不可能存在，結果是 journal 與 host writer 永久卡住。現在取消這個狀態時：等 unit 穩定（最多 30 秒），兩個 unit 都 active 就以同一個 static policy 重新 admission、要求 executable／argv／hash／uid／gid／MAC／boot 與記錄相同並先持久記錄新 invocation 才驗 boundary，不停止也不啟動 reader；reader 不在運作則不採用、不啟動，還原舊 stack 與 producer 後以 typed 拒絕保留 journal，操作者啟動 reader 後重跑 recovery。前進的 pause、boundary 拒絕、reader effect 之後的 phase 與 disabled／never 不變，未放寬任何 Expected，C1–C13 的 Command 與 Expected 都不變。 |
| 2026-12-08 | Issue #534 | C11 的指令改成以 `TZ=UTC` 開頭執行 `sh -c` 內的 helper（只改指令，Expected、row 數與其他 row 都不變，沒有放寬或收緊任何檢查）：被固定位元組（SHA-256 寫進 Wazuh 交易 journal，#502）的 delivery 與 heartbeat 兩個 helper（delivery 的 local 模式還會再執行 relp-check 的 wazuh-sender 檢查）用 systemd 回報的 ActiveEnterTimestamp 文字加 `date -d` 讀 rsyslog 的啟動時間；沒有 `TZ=UTC` 時那段文字以當地時區縮寫結尾，uutils `date`（Ubuntu 25.10 以後的預設）從自己的美國時區表讀它（`CST` 讀成 US Central，在 Asia/Taipei 差 14 小時），比 rsyslog 晚的設定被判成已載入。helper 的位元組不能改，所以由呼叫端以 `TZ=UTC` 執行：這一列，以及 coordinator（`wazuh-transaction.py`）啟動這兩個 helper 的三個地方，只對那一次呼叫加上 `TZ=UTC`（其他指令維持原本的時區）。helper 自己讀到空的啟動時間時會把它讀成今天午夜（`date -d ""`），這在固定的位元組裡無法修正，只由呼叫端把關；根本修正在 #502 |
| 2026-12-10 | Issue #559 | `pilot hotfix wazuh-manager-upgrade`（coordinator 的 source admission 與 preview）在 log-shipping 與 Wazuh 同機時被拒絕：`pilot-promtail` 以唯讀 bind mount 持有 Wazuh logs volume 的 `alerts/alerts.json` FD，被當成 `unowned process retains a Wazuh producer source FD`，連 preview 都過不了（kjelly/pilot#559）。新增唯一例外：內建常數 `KNOWN_OBSERVERS`（不是 inventory 輸入）登記的已知唯讀觀察者，每次嚴格驗證容器與 process 身分（固定名稱、Id、image 倉庫、非 privileged、唯一重疊 mount 是 owned `_data` 的唯讀 bind、只認 init pid 與 exe、FD 為 `O_RDONLY` 且在 per-mount `ro` 上），preview 只接納不改動，套用時 journal 先記停止意圖再 `docker stop`，commit、rollback 與兩個 recovery 入口都經同一個步驟重啟同一個容器並驗證它接到目前的 `_data`，重啟失敗保留 journal 與 writer 並誠實回報。pause、cold_ready、resume 的嚴格檢查不放寬；C1–C13 的 Command 與 Expected 都不變，未放寬任何 Expected。 |
| 2026-12-11 | Issue #576 | `pilot hotfix wazuh-manager-upgrade` 的升級與回復的 coordinator 行為修正，三個根因：(1) 等 central stack 恢復健康的上限由 420 秒（現場一台 stack 需要 414 秒）改為常數 `CENTRAL_HEALTH_WAIT_SECONDS = 1200`，升級切換後、回復還原後、切換前回復三處共用，逾時以 `central health wait timed out after 1200 seconds; last probe: <原因>` 拒絕（原本只重丟最後一次檢查的原因，沒有任何逾時字樣）；(2) coordinator 的 typed 失敗只印外層訊息，`central upgrade failed AND recovery failed; persistent journal retained` 之後沒有任何原因：現在依 `__cause__`／`__context__` 把鏈上的 coordinator typed 拒絕以 ` \| caused by: ` 接在後面（最多 4 段、300 字元內等比例縮短、非 typed 的例外只印 `non-refusal error`、不印內容），輸出的欄位與格式（`error`、`error_kind`）不變；`pilot hotfix` 因此只在 coordinator 回報 `previous images, data and availability recovered` 時說已回復，回報 `AND recovery failed` 時指向 runbook §5，其餘不下結論，說明文字由「會回復」改為「會嘗試回復」；(3) 回復後對 registry 的核對要求還原後與 baseline 完全相同，還原期間才註冊的 agent 讓回復永遠被拒絕、journal 停在 `recovering`：baseline 內的 agent 仍須原樣存在（否則拒絕並指名 agent ID），baseline 之外的 agent 記錄在 `new_agents` 而不阻擋。只改上方「版本不相容的故障回復」段的敘述；C1–C13 的 Command 與 Expected 都不變，未放寬任何 Expected。未處理：以進度而非固定時間判斷健康等待、對停在 `recovering` 的 journal 重跑回復仍會再做一次冷備份還原（runbook §5.6 警告）、agent 在還原期間重新註冊的根因（#476）。 |
| 2026-12-12 | Issue #577 | `pilot hotfix wazuh-manager-upgrade` 的 break-glass 回復（`wazuh_recover=true`）修正：對停在 `recovering`、而冷備份還原已經完成的 journal（還原之後才失敗：等健康逾時、agent 登記表拒絕、`compose up` 失敗），重跑原本會再停止 stack、移除容器、載入 image 並再還原一次冷備份（第一次還原之後寫入的資料被清掉），有 rsyslog reader 時再被 reader custody 以 `new cursor generation changed before qualified activation` 拒絕，主機永久卡住（回復已經破壞性地做了兩次，被拒絕之後 stack 與 rsyslog 是停止的）。現在 `Reader.restore_completed`（唯一的判斷：`reader.data_epoch` 等於 `reader.restore_plan.epoch`，啟用 reader 時另要求 `reader.restore_intent.state` 為 `restored`）證明還原已完成時，重跑只啟動還原後的 stack 並重做與第一次相同的驗證（compose 雜湊、persisted graph、image tag、等健康、資料、canary、layout、reader 與 agent 登記表），已對外啟動的 reader 不再停止或重啟；某項驗證失敗時在任何破壞性動作之前以 typed 拒絕，journal 留存供修好後重跑。還原做到一半被打斷與沒有 `reader` 欄位的舊 journal 維持再還原一次。只改上方「版本不相容的故障回復」段的敘述；C1–C13 的 Command 與 Expected 都不變，未放寬任何 Expected，也未放寬 reader custody。未處理：已被舊版 coordinator 拒絕過一次的 journal（reader 在 `queue-sealed`、`restore_intent.state` 為 `prepared`）仍卡住，沒有已驗證的出路；`exposure-intent` 而 reader unit 已被啟動的 journal 以 typed 文字拒絕、沒有自動接續；baseline 內的 agent 還原後不見的嚴格判斷維持（#576 刻意）；target 實跑只涵蓋 `docker pause` 注入的失敗之後的 break-glass（重跑拒絕且什麼都沒破壞、unpause 後重跑完成且沒有第二次還原，以及修正前對照組），其餘分支只在原生測試驗證，範圍以 `docs/evidence/wazuh-manager/LATEST.md` 為準。 |
| 2026-12-15 | Issue #579 | `pilot hotfix wazuh-manager-upgrade`（coordinator 的 `Central.wait`，升級切換後、回復還原後、切換前回復三處共用）等 central stack 恢復健康的方式改成跟著 indexer 的 shard 進展走，不改任何 checklist row、Expected 或變數契約：#576 的固定 1200 秒對 shard 更多的主機仍可能不夠。每一輪檢查沒有通過時另讀一次 indexer 的 `GET /_cluster/health`（不帶 `wait_for_status`、不加 `--fail`）：`initializing_shards`、`relocating_shards`、`unassigned_shards` 任一個比到目前為止最少的值更少、或 `active_shards_percent_as_number` 比到目前為止最高的值更高才算進展（第一次讀到的值只當基準，數字來回不算進展，讀不到或格式不對的樣本不算進展），進展會把截止時間順延成「進展時間 + `HEALTH_STALL_SECONDS` = 1200 秒」，不論有沒有進展最多 `HEALTH_CEILING_SECONDS` = 3600 秒，輪詢間隔 `HEALTH_POLL_SECONDS` = 5 秒；沒有進展的等待與 #576 一樣在 1200 秒結束。拒絕文字改為 `central health wait timed out after <秒> seconds (stalled|ceiling); shards <狀態> <百分比>% init=<n> reloc=<n> unassigned=<n>; last probe: <原因>`（讀不到 shard 時是 `shards unknown`；固定前綴 `central health wait timed out after ` 不變，playbook rescue 的 regex 與 `internal/hotfix.CoordinatorRefusals` 讀整串，只有狀態字與整數與百分比來自 indexer，其餘欄位不讀）。`Central.canary`（120 秒，等一筆 alert 被索引）不是 shard 的等待，沒有改。同一段程式（逐字相同，AST 比對）也是 `wazuh-manager-migrate.py` 的 indexer、manager 與 restored stack 等待的規則。`pilot hotfix wazuh-manager-upgrade` 的 `--timeout` 預設由 2h 改為 3h（兩次最壞等待 2 × 3600 秒 + 約 490 秒 = 7690 秒；上限與預設的關係由 `TestRegression_HealthWaitCeilingFitsTheHotfixTimeouts` 鎖住）。**未涵蓋**：沒有用真正在恢復中的 indexer 驗證（測試用模擬時鐘與 OpenSearch 文件形狀的 `_cluster/health`，不是 target 擷取）；RED cluster 的 `_cluster/health` 實際 HTTP 狀態碼沒有擷取（若不是 200，樣本讀不到、不算進展，等待以沒有進展結束，fail closed）；重啟時間與資料量的關係只有 #576 的一個量測點（414 秒）；`Central.wait` 與非 hotfix 的升級路徑（`wazuh-manager-apply.yml`）共用；`wazuh-manager-apply.yml` Step 11b（`retries 60 × delay 10` 等 yellow）是同一類的另一個缺陷，沒有修，追蹤在 #595；target 實跑只有觀察者拓樸的全新安裝鏈（改過的 coordinator 仍能安裝、驗證、冪等），`Central.wait` 的升級、回復與 rollback 路徑沒有在 target 上跑過，涵蓋範圍以 `docs/evidence/wazuh-manager/LATEST.md` 指向的紀錄為準。 |
| 2026-12-18 | Issue #593 | Preview scope cleanup 的 `/proc` census（`pilot-wazuh-delivery` 的 `PreviewTools.remove`）不再因 process 數、單一 command line 長度或單一 process 的 descriptor 數而拒絕（原本寫死 8192、65536、8192，沒有 holder 的健康主機因此讓 always-cleanup 失敗並留下 host writer）；改為逐項串流讀取，讀不到的 process 以 pid 拒絕，真正的 holder 仍保留 scope 與 writer。不改任何 checklist row、command、Expected、row 數或變數契約，也沒有放寬任何檢查。因 delivery helper 的位元組改變，coordinator 以 `HELPER_SUCCESSORS` 宣告「舊 digest 對應目前 digest」的一對一 successor：舊版 pilot 的 journal 與 receipt 仍保留原 fingerprints（不改寫），preview 與 recovery 接受該 successor；其他 helper、其他 digest、反方向、鏈式與缺漏的 pin 照舊拒絕，新寫入的 reader journal 不得釘住已被取代的 digest。 |
