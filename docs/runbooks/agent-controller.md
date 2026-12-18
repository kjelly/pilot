# Runbook — Agent Controller（Agent Monitoring Phase 1，observe-only incident controller）

## 0. 目標與資料流

見 `docs/architecture/agent-monitoring.md` 的完整資料流圖與設計決策；完整規格
`docs/superpowers/specs/2026-09-01-agent-monitoring-phase-1-observe-only-controller-spec.md`。

一句話：`pilot-agent-controller` 接收 Alertmanager webhook、正規化成
incident、派送唯讀診斷請求給外部 Agent Runtime(Phase 1 尚未接任何真實
Runtime,只有 fake/HTTP 兩個 dispatcher adapter)。零 mutation 權限,不吃
SSH 憑證。

## 1. 事實快照(2026-09-01,vm-target 拋棄式單機實跑)

- Tested tree:此 runbook 與 Phase 1 全部程式碼/文件同一個 commit(見本檔
  §8 變更紀錄的 commit hash——依 AGENTS.md v1.16「先凍結候選 commit,再用
  該 commit 的內容驗證,evidence-only commit 引用 tested revision」的慣例,
  這份 evidence 是對「即將成為該 commit 的 dirty worktree」實跑,不是另開
  乾淨 checkout——屬於 AGENTS.md 允許的日常驗證級別)。
- Target:單一 disposable `pilot vm-target`(`ubuntu-24.04`,2 vCPU/2GiB/15GiB),
  疊 `host-monitoring` → `docker` → `alertmanager` → `agent-controller` 四層。
- `pilot verify docs/verification/agent-controller.md`:**13/13 PASS**(見 §5)。
- 冪等重跑:`changed=0`(見 §3.2)。
- 真實 Alertmanager v0.27 → agent-controller 的 webhook 全鏈路成功遞送(見 §4)。
- #195(升級備份與 rollback)另在 vm-target 上以拋棄式單機實跑:全新主機的 L1–L6、升級、不選 Step 6 的
  tag 選擇、check mode、Step 6 前後的失敗、空快照、沒有 `state.db` 的升級,以及 main 的對照組;tested
  revision、verdict、各情境結果與未涵蓋範圍見[最新 evidence](../evidence/agent-controller/LATEST.md)。

## 1.1 全站部署會套用它(2026-12 起,issue #362 剩下的範圍)

`playbooks/site.yml` 現在依主機角色套用 agent-controller:inventory 的 `agent-controller` group 有機器,
`pilot deploy` 的全站流程(以及直接跑 `ansible-playbook playbooks/site.yml`)就會安裝它;group 是空的,
這個 play 自動跳過,行為與以前完全相同。這是一個行為變更:**已經把 `agent-controller` 角色指定給主機的既有
inventory,下一次全站部署就會在那台主機套用它**(以前全站部署會靜默略過它,只在部署結果前後列出
「site.yml 不會執行的主機角色」,見 AGENTS.md §4.3.1)。

- **不需要 `--show-experimental`**。契約仍是 `experimental: true`,但「inventory 把角色指定給某台主機」就是
  操作者的明確核准;那個旗標只管單一元件路徑 `pilot deploy --component agent-controller`,那條路徑照舊在沒有旗標時拒絕。
- 位置:`site.yml` 在 `host-monitoring` 之後(它的 gate 要求 host-monitoring 的 textfile 目錄,同一次 `--check` 預覽
  靠 host-monitoring 留下的紀錄才能在全新主機通過)、`log-shipping` 之後、`os-patch-sla` 之前。Alertmanager 的
  webhook route 仍是操作者手動設定(§6),不是 apply 期依賴。
- 前置條件不滿足時在任何變更之前明確失敗,不會裝到一半、也不會回報成功:`agent_controller_artifact_path`、
  `agent_controller_webhook_secret` 沒給;controller 端 `dist/` 的 binary 不存在;沒有設
  `agent_controller_artifact_sha256` 而二進位檔旁邊也沒有可讀的 `<binary>.sha256` sidecar;明確設定的值或 sidecar
  的值不是 64 個小寫十六進位字元,或與 binary 的 SHA256 不符(訊息印出兩個 SHA256);這台沒有 host-monitoring 的
  textfile 目錄;不是 Ubuntu 24.04 amd64。
- **`agent_controller_artifact_sha256` 是選填,預設讀 sidecar**(比照 detection-engine 與 login-probe):沒設(或設成空字串)
  時,play 讀 `<artifact 路徑>.sha256` 開頭的 64 個小寫十六進位字元(`scripts/build-agent-controller.sh` 與 pilot-cli
  image 都會附上,`sha256sum` 格式)當作要比對的值。原因:pilot-cli image 內的 binary 以 image 自己的 git sha 建置
  (`-X main.commit=...`),每次 image build 的 SHA256 都不同,靜態 pin 會在 image 升級後失效,例行全站部署就會在
  這個 play 失敗。**明確設定的 pin 仍受支援**:它不會被 sidecar 取代,仍與 binary 嚴格比對,不符就在任何變更之前
  失敗(要釘住特定 build 時用它)。重建 `dist/pilot-agent-controller-linux-amd64` 時用 `scripts/build-agent-controller.sh`
  一併重寫 sidecar;只覆蓋 binary、不更新 sidecar 時,sidecar 與 binary 不符,同樣在 gate 失敗。不要用 `-e` 傳空的
  `agent_controller_artifact_sha256`:`-e` 的優先序高於 play 內的解析,sidecar 取代不了它,gate 會失敗並說明。
- **always gate 對任何涵蓋被指定主機的全站 run 都會執行**:它們標 `always`,所以任何涵蓋那台主機的全站 run(包含任何
  `--tags`——`--tags` 避不開 always gate,以及 `--limit` 或其他元件的依賴展開剛好涵蓋它的 run)都會在那台主機檢查:缺必填值、
  明確設定的 pin 與 binary 不符、沒有 pin 又沒有可用的 sidecar、沒有 host-monitoring 的 textfile 目錄,都會讓那台主機在
  這個 play 失敗(帶 row tag 的變更 task 則只在選到的 run 執行)。detection-engine 有同樣的行為。
- contract 沒有宣告 `host-monitoring` 的 `sameHosts` 依賴(detection-engine 有),所以 `--limit` 只框一台有 agent-controller
  但沒有 host-monitoring 的主機時沒有依賴展開,會在 textfile 目錄的 gate 明確失敗;追蹤:kjelly/pilot#616。
- 每次全站部署都會選到 Step 6(複製並驗證 binary,tag `agent-controller-C4`):binary 沒變時它不回報 changed、
  不重啟服務(第二次 apply 是 `changed=0`),但這代表已知限制 #395(§5 最後一段)每次全站部署都適用,
  不只是特地選它的部署。
- `/var/backups/pilot-agent-controller/apply-*` 在每次真正升級(binary 內容改變)時新增一個目錄,**不會自動清除**
  (失敗的升級也會留一個,且在 restic 備份範圍內);經常重建 binary 的環境要自己定期清舊目錄。

## 2. 部署鏈(實際指令 + 真實輸出摘要)

```bash
pilot vm-target up --name agentctl --base-image ubuntu-24.04 --vcpus 2 --memory 2048 --disk 15

pilot vm-target run --name agentctl playbooks/apply/host-monitoring-apply.yml \
    -e target_group=agentctl -e node_exporter_basic_auth_password=<vault>
# PLAY RECAP: ok=28 changed=12 failed=0

pilot vm-target run --name agentctl playbooks/apply/docker-apply.yml -e target_group=agentctl
# PLAY RECAP: ok=5 changed=2 failed=0

pilot vm-target run --name agentctl playbooks/apply/alertmanager-apply.yml -e target_group=agentctl
# PLAY RECAP: ok=9 changed=3 failed=0   (先用預設 null receiver 佔位,§4 再換真的 webhook route)

pilot vm-target run --name agentctl playbooks/apply/agent-controller-apply.yml \
    -e target_group=agentctl \
    -e agent_controller_artifact_path=dist/pilot-agent-controller-linux-amd64 \
    -e agent_controller_artifact_sha256=<sha256> \
    -e agent_controller_webhook_secret=<vault>
# PLAY RECAP: ok=36 changed=10 failed=0
```

`host-monitoring` 第一次沒帶 `node_exporter_basic_auth_password` 直接被
`pre_tasks` 的 assert 擋下(spec §1.5 硬規則,非 bug)——帶了密碼後乾淨過。
`alertmanager` 第一次因為這台 VM 還沒裝 docker 而失敗(`docker-apply.yml`
是獨立元件,不是 `alertmanager-apply.yml` 的依賴,得自己先套用)——裝完
docker 後乾淨過。

## 3. 實跑中發現並修好的 3 個真 bug

### 3.1 HMAC 簽章跟真實 Alertmanager 的 webhook_configs 不相容(最關鍵)

Phase 1 設計文件寫「Authenticate with mTLS or an HMAC/shared-secret
mechanism」,`internal/agentcontroller/http.go` 第一版真的實作成
HMAC-SHA256(對整個 request body 算簽章,`X-Pilot-Agent-Signature-256`
header)。部署到真實 Alertmanager v0.27 才發現:**Alertmanager 自己的
webhook_configs sender 完全沒有「對 outgoing body 算 HMAC」這個功能**——
它只能透過 `http_config.authorization`(Bearer)或 `http_config.basic_auth`
附一個固定憑證。HMAC-of-body 只有「送信方是自己可控的程式」才能用(例如
未來自製的 forwarder),對 stock Alertmanager 這個假設從一開始就不成立。

修法:`http.go` 改成 bearer token 常數時間比對(`verifyBearerToken`),
`docs/verification/agent-controller.md`、`docs/architecture/agent-monitoring.md`、
`group_vars/agent-controller.example.yml`、`contracts/agent-controller.yaml`
同步改用語言一致的「bearer token」而非「HMAC」。真實 Alertmanager
webhook_configs 設定範例已寫進 `group_vars/agent-controller.example.yml`
的註解區塊(§4 就是照那份設定跑出來的)。

### 3.2 C3 驗證探針打錯位址

`docs/verification/agent-controller.md` C3 第一版探針打
`http://127.0.0.1:${port}`,但 agent-controller 的 listener 依 spec
§5.2「private/network-scoped」硬性規定綁在
`{{ ansible_default_ipv4.address }}`(這台 VM 是 `192.168.122.3`),**不是**
`0.0.0.0`,所以 loopback 連不到——`pilot verify` 對這行回 `rc=7`
(curl「無法連線」)。修法:探針改成從 `/etc/pilot/agent-controller/config.yaml`
的 `listenAddr` 欄位動態抓真正綁定的位址。

### 3.3 C8 驗證探針檢查了錯誤的主機/錯誤的期望值

C8 第一版探針檢查 `/usr/local/bin/pilot`(control-plane 用的主 pilot
二進位)是否存在,expect `present`——但這支 agent-controller apply
playbook 從來沒有、也不應該把主 `pilot` 二進位裝到自己的目標主機上
(觀測用 MCP session 是跑在 operator 的 control plane,不是這台主機)。
修法:改成驗證這台主機**沒有**主 `pilot` 二進位(expect `absent`)——
這才是這台主機上唯一能真實驗證、也真正有意義的斷言:agent-controller
自己的主機連「能開出 raw/write MCP session 的工具」都沒裝,足跡最小。

三個 bug 都在寫進這份 runbook 前修好、重新實跑驗證過(見 §5)。

## 4. 真實 Alertmanager 遞送鏈證據

把 alertmanager 重新套用成真實 webhook route(不是預設 null receiver):

```yaml
route:
  receiver: 'agent-controller'
  group_by: ['alertname']
  group_wait: 5s
  group_interval: 30s
receivers:
  - name: 'agent-controller'
    webhook_configs:
      - url: "http://192.168.122.3:8090/webhooks/alertmanager"
        send_resolved: true
        http_config:
          authorization: {type: Bearer, credentials: "<webhook secret>"}
```

```bash
# 對 Alertmanager 自己的 API v2 直接開一個真的 alert(不是直接打 agent-controller)
curl -X POST http://127.0.0.1:9093/api/v2/alerts --data '[{"labels":{"alertname":"EvidenceRunTestAlert","severity":"critical","pilot_host":"agentctl"}, ...}]'
# → 200

# group_wait 過後檢查 agent-controller 自己的 status
pilot-agent-controller status --json
# ingress.ingested_events: 1, ingress.auth_failures: 0, ingress.ingest_errors: 0
```

`ingested_events` 從 0 變 1 且沒有任何 auth/ingest 錯誤——證實真實
Alertmanager 確實能用 bearer token 認證,把 webhook 送到 agent-controller,
且 payload 被正確接受、正規化、派送給(fake)Agent Runtime。

### 4.1 直接對已部署 binary 的補充場景(繞過 Alertmanager 的 group_interval 等待)

- **Replay(C7)**:對同一個 fingerprint/status/severity 連續直接送 3 次
  簽好的 webhook,`ingress.ingested_events` 正常累加(每次都被接受並處理)
  且沒有 `ingest_errors`——重複判斷(不重複建立 incident/run)的邏輯本身由
  `internal/agentcontroller` 46 個 Go 單元測試逐項覆蓋
  (`TestIngestEvent_ReplayIsNoOp` 等),這裡只確認真實部署上的 HTTP 層行為
  跟單元測試一致、沒有整合面的落差。
- **Resolved(C7)**:直接送一個 `status:"resolved"` 的同 fingerprint webhook,
  `200` + `ingested_events` 正常累加,無錯誤。
- **Restart(C11)**:`systemctl restart pilot-agent-controller.service` 後
  `systemctl is-active` → `active`,`db check` → `ok`,`status --json` 正常——
  服務重啟後 SQLite state 完整、程序正常重新開始接受流量。

## 5. Spec v2 驗收結果(`pilot verify`)

第一輪(§3 兩個探針 bug 修好前):**FAIL**(11 pass / 2 fail,C3+C8)。

修好後重跑:

```
$ pilot verify docs/verification/agent-controller.md -i <vm-target inventory>
verdict: **PASS**  (pass=13 fail=0 skip=0)
```

| ID | Status |
|----|--------|
| C1-C13 | 全部 pass |

C3、C7-C11、C13 是 `verifyOnly`(contract 的 exemption 表有列原因)——§4.1
的場景證據補足它們的真實行為面,C1/C2/C4/C5/C6/C12 由 `pilot verify` 的
探針直接判定。

冪等重跑(§3.2 用同樣的 `-e` 值再跑一次):`PLAY RECAP: ok=34 changed=0
failed=0`。升級路徑(重建 binary 後帶新 sha256 重跑)也真的跑過一次——
`agent_controller_is_upgrade` 判斷正確觸發、backup/rollback 素材有寫入。
(以上是 #195 之前的實跑。)

#195 之後的升級備份與 rollback:備份只在這次 run 真的會換 binary(Step 6,
`agent-controller-C4`)時才做,不選到 Step 6 的 run(例如 `--tags` 只選別的 row)
不備份、也不回報 changed。每次升級在 `/var/backups/pilot-agent-controller/` 底下
建一個自己的 `apply-*` 目錄放 `pre-upgrade.db` 與 `pilot-agent-controller.prev`,
兩者都驗證過(SQLite `db check`、checksum)才授權 rescue 還原;rescue 只用這次
run 的目錄,不會拿舊 run 留下的檔案(包括舊版放在備份目錄最上層的
`pre-upgrade.db`/`pilot-agent-controller.prev`)。`apply-*` 目錄不會自動清除
(每次升級、包括失敗的升級都會留一個,而且在 restic 備份範圍內)。

失敗時 rescue 的行為:rescue 只在這次 run 已經開始換 binary(Step 5e 之後,選到 Step 6)時才停止服務。
在 Step 6 之前失敗(快照或驗證步驟拒絕)的 run 沒有改過 binary、config.yaml、unit 或
`webhook-secret.env`,也沒有啟動或重啟服務,服務維持原狀。沒選到 Step 6 的 run(例如
`--skip-tags agent-controller-C4`)rescue 同樣不停止服務,但這種 run 在失敗之前可能已經改寫了
config.yaml、unit 或 `webhook-secret.env`、重啟過服務;這些不會還原,最後的錯誤訊息會列出這次改了什麼。
換過 binary 之後失敗:先停止服務,還原這次的 binary 與 state.db,還原成功才重啟;還原失敗、或這次沒有快照
可還原(第一次安裝、binary 沒變)時,服務維持停止且停用。第一次安裝在 unit 建立之前失敗時,systemd 沒有這個
unit(`LoadState=not-found`),沒有服務可停,訊息會這樣說,不會寫成「無法停止」。最後的錯誤訊息只描述實際發生的事。

已知限制(kjelly/pilot#395,尚未修;自 site.yml 納入 agent-controller 起,每次全站部署都會選到 Step 6,所以每次全站部署都適用):run 選到 Step 6 但沒有真的換掉 binary(例如 binary 已是這個版本),
Step 6 之後才失敗時,rescue 仍會停止並停用一個健康的服務,沒有快照可還原就不會重啟;升級的 run 會還原
binary 與 state.db 並重啟,但 rescue 從不還原 config.yaml、unit 與 `webhook-secret.env`(detection-engine
有,這裡尚未移植),也不在重啟後檢查服務是否可用。細節見 #395。
這段行為由 real-ansible 測試(`cmd/pilot/cmd/agent_controller_backup_tags_test.go`)鎖住,並在 vm-target 上
實跑過(見 §1 與[最新 evidence](../evidence/agent-controller/LATEST.md))。

## 6. 已知限制 / 尚未完成

- 沒有接任何真實外部 Agent Runtime——只驗證了 `FakeDispatcher`
  (`dispatcher.kind: fake`,這次實跑用的設定)。`HTTPDispatcher` 有 Go
  單元測試(`httptest` 起假伺服器覆蓋成功/逾時/畸形回應),但沒有對一個
  真實 Runtime 產品實跑過。
- Alertmanager 端的 `webhook_configs` route 完全靠操作者手動設定(見
  `group_vars/agent-controller.example.yml` 的範例區塊),contract 沒有
  `bindings`/`AutoHostVars` 自動接線(資料流方向跟 detection-engine 相反,
  見 `docs/architecture/agent-monitoring.md` §5)。
- 沒有測「postmortem mode」(spec §13 提到的選配、Phase 1 未實作)。
- Phase 2-5(結構化診斷 MCP 工具、人工核准 R1 remediation、政策閘門自主
  remediation、受控 R2 reapply)都還沒實作。

## 7. Teardown

```bash
pilot vm-target down --name agentctl
```

已執行,VM 與其 qcow2 overlay/狀態已清除。

## 8. 變更紀錄

| 日期 | 版本 | 變更 |
|---|---|---|
| 2026-09-01 | v1.0 | Phase 1 初次實跑:vm-target 四層部署鏈全綠、13/13 Spec v2 PASS、冪等 changed=0、真實 Alertmanager v0.27 webhook 遞送鏈驗證通過;實跑中發現並修好 3 個真 bug(HMAC→bearer token、C3 探針位址、C8 探針期望值反了)。tested revision: `38d7ed7`(`feat(agent-monitoring): implement Phase 1 observe-only Incident Controller`)。 |
| 2026-11-19 | v1.1 | kjelly/pilot#195:升級備份與 rollback 改成只在 Step 6 會換 binary 時才備份,每次升級用自己的 `apply-*` 目錄,rescue 只還原這次驗證過的快照,Step 6 之前失敗不動服務(§5);已知限制見 #395。vm-target 實跑結果見 §1 的 evidence 連結。 |
| 2026-12-17 | v1.2 | kjelly/pilot#362 剩下的範圍:`playbooks/site.yml` 依主機角色套用 agent-controller(§1.1,不需要 `--show-experimental`;已指定角色的既有 inventory 下一次全站部署就會套用);`agent_controller_artifact_sha256` 改為選填、預設讀 `<binary>.sha256` sidecar(明確 pin 仍嚴格比對);always gate 對任何涵蓋被指定主機的全站 run 都會執行、#395 限制每次全站部署都適用、`apply-*` 備份目錄不會自動清除的磁碟成長都寫進 §1.1。尚未對凍結的 candidate 在 vm-target 上實跑全站部署,目前有效的實跑範圍以 `../evidence/agent-controller/LATEST.md` 為準。 |
