# Runbook — Metrics / Thanos / Alertmanager（跨機房指標彙總 + 中央告警）

> 撰寫日期：2026-07-06 (UTC)（`prometheus`/`thanos-query` 部分）；
> 2026-07-07（`alertmanager` 部分，原獨立文件 `docs/runbooks/alertmanager.md`）；
> v2.0（2026-07-17）文件整併：兩者合併成本檔，共用一次四主機環境重新實跑，
> 原 `alertmanager.md` 已歸檔。
> v2.1（2026-08-10）新增 §7a：`prometheus` 自動從 inventory 的
> `host-monitoring` group 展開 node_exporter scrape target（強制 HTTP
> Basic Auth），對應新元件 `docs/runbooks/host-monitoring.md`。
> 對齊規範：`docs/verification/prometheus.md`（v1.2）、
> `docs/verification/thanos-query.md`（v1.1）、
> `docs/verification/alertmanager.md`（v1.0）、
> `docs/verification/host-monitoring.md`（v1.1）
> 維護者：sre

---

## 0. 目標與資料流

每個機房/站台各跑一份 Prometheus + Thanos Sidecar（`prometheus` 角色），把
2 小時一個的 TSDB block 上傳到共用的 S3-compatible object storage（本專案
自建的 SeaweedFS）；中央跑一份 Thanos Query + Store Gateway + Compactor
（`thanos-query` 角色），**自動讀 Ansible inventory 的 `prometheus` group**
組出各站 Sidecar 的 StoreAPI 位址，不需要手動維護站台 IP 清單。全局查詢
（`/api/v1/query`）打中央的 Thanos Query 就能查到所有站台的資料，且每筆
結果帶有 `site` label 分辨來源站。

每個站台的 Prometheus 也各自 eval 自己的 alert rules（`Watchdog` +
`PrometheusDown` + `HostDown` 等 seed rules），推送到中央的 Alertmanager
（`alertmanager` 角色）：`prometheus-apply.yml` 套用時透過
`alertmanager_target_host` 變數把 `alertmanager-backend` 這個別名 pin 進
主機的 `/etc/hosts`，並以 `etc_hosts` 寫進 `pilot-prometheus` 容器（接在
`pilot-metrics` 網路上的容器用 Docker 內建 DNS，讀不到主機的 `/etc/hosts`；
同理 `thanos_s3_alias` 也寫進 Sidecar、Store Gateway 與 Compactor 容器），
`prometheus.yml` 的 `alerting.alertmanagers` 區塊據此指向中央。三者合起來就是「站台收集 → 中央彙總查詢 → 中央統一告警路由」完整
一條鏈路。

跟本專案其他 central+agent 角色對子（`wazuh-manager`/`wazuh-fim`、
`log-server`/`audit-log-forwarding`）方向相反：那些是「agent 端填一個
`-e central_host` 變數」，Thanos Query 這裡是「**中央主動探索站台**」——
`thanos-query` 角色完全不需要知道中央在哪裡，只需要 inventory 的
`prometheus` group 存在。Alertmanager 則跟既有慣例一致（站台填中央 IP）。
見三份 spec 開頭的架構說明。

`thanos-query` 與 `alertmanager` 典型部署是同一台主機同時屬於兩個
inventory group（共用 `pilot-metrics` docker network）；本次重測刻意拆成
兩台獨立主機（見 §1），驗證兩者互不依賴、可以分開伸縮。

`dashboard.md`（Grafana + Loki）**不併入本檔**，只更新連結——dashboard 同時
涵蓋 log-shipping，不只是純 metrics consumer，保留獨立角色文件。

---

## 1. §0.5 事實快照（2026-07-17T07:20–07:45 UTC，整併重測）

```
$ go run ./cmd/pilot vm-target list
NAME       STATUS   IP             VCPU  MEM(MiB)  DISK(GiB)
client-vm  running  192.168.122.6  2     2048      20
nexus      running  192.168.122.5  6     12288     80
pt-alert   running  192.168.122.2  2     2048      20
pt-s3      running  192.168.122.4  2     2048      20

$ go run ./cmd/pilot spec docs/verification/prometheus.md --lint
spec Verification Spec — prometheus (per-site Prometheus + Thanos Sidecar): 12 rows, 0 findings (0 errors)

$ go run ./cmd/pilot spec docs/verification/thanos-query.md --lint
spec Verification Spec — thanos-query (central Thanos Query + Store Gateway + Compactor): 10 rows, 0 findings (0 errors)

$ go run ./cmd/pilot spec docs/verification/alertmanager.md --lint
spec Verification Spec — alertmanager (central Alertmanager for all sites): 7 rows, 0 findings (0 errors)
```

四台 vm-target，各自角色（本次重測沿用既有 pool 中已存在、先 `vm-target
reset` 回 pristine 狀態的三台，另加一台新建；角色名稱由 `--name` 決定，跟
底層 target 名稱無直接綁定關係，任何名稱都可以）：

| 角色 | 本次重測 target 名稱 | Ubuntu 版本 | IP |
|---|---|---|---|
| `s3`（SeaweedFS S3 目的地） | `pt-s3` | 24.04 | 192.168.122.4 |
| `site-a`（Prometheus + Thanos Sidecar） | `client-vm` | 24.04 | 192.168.122.6 |
| `central`（Thanos Query/Store/Compactor） | `nexus` | 24.04 | 192.168.122.5 |
| `alert`（Alertmanager） | `pt-alert` | 24.04 | 192.168.122.2 |

**對齊決策**：四台都是 vm-target 單機 inventory（沒有 inventory
`children:` group），`prometheus`/`thanos-query` 這類讀 group 探索站台的
task 靠 `pilot vm-target run` 的 `--group <group>=<target1>,<target2>`
旗標動態組出 group（見 §5），不需要手寫合併過的 inventory YAML、也不需要
繞到 raw `ansible-playbook -i <file>` 這層——這是本次整併重測發現的重要
改進，取代了兩份來源文件原本各自「手動合併 inventory + 直接跑
`ansible-playbook`」的做法（見 §9 gotcha 表）。

**一個真實環境限制（跟本檔內容無關，記錄避免下次重踩）**：原本想讓
`s3` 角色沿用同一批既有 vm-target 池中恰好是 AlmaLinux 9 的一台，套用
`core-infra-provider-apply.yml -e infra_role=docker` 時在 `Docker —
install docker (RHEL family)` 這個 task 上真的失敗：
`No package docker-compose available`（AlmaLinux 9 預設倉庫沒有這個
套件，需要額外的 EPEL/docker-ce repo，playbook 目前沒處理這個依賴）。
繞過方式：`s3` 角色改用全新的 Ubuntu vm-target（本檔其餘三個角色也全部
用 Ubuntu，這是四份 spec 本來就假設的組合）。這是 `core-infra-provider-apply.yml`
本身的一個真實缺口，跟 metrics/alerting 無關，這裡不修；已在
`docs/runbooks/docker.md` §4 記錄成已知限制（目前無 EL 系實際需求，暫不
修復）。

---

## 2. 部署 SeaweedFS S3 目的地（簽章模式）

Thanos 一律送 AWS SigV4 簽章請求（跟 `restic-backup.md` 一樣），SeaweedFS
預設匿名模式不接受，需要 `-s3.config` identity 檔：

```bash
go run ./cmd/pilot vm-target run --name pt-s3 \
    playbooks/apply/docker-apply.yml \
    -e target_group=all
```

> 2026-07-17：docker preflight 改用獨立的 `playbooks/apply/docker-apply.yml`
> （原本是 `core-infra-provider-apply.yml -e infra_role=docker`），見
> `docs/runbooks/docker.md`；任務內容不變，下方 PLAY RECAP 的 skipped 數字
> 是舊 playbook（dns/ntp/docker 三選一）的截錄，改用新 playbook 後會變小
> （少了 dns/ntp 恆為 false 的 `when:` 分支），不影響部署結果本身。

```
PLAY RECAP *********************************************************************
pt-s3                      : ok=7    changed=2    unreachable=0    failed=0    skipped=13   rescued=0    ignored=0
```

```bash
go run ./cmd/pilot vm-target exec --name pt-s3 -- sudo mkdir -p /etc/pilot-s3
go run ./cmd/pilot vm-target exec --name pt-s3 -- sudo tee /etc/pilot-s3/s3.json <<'EOF'
{"identities":[{"name":"thanos","credentials":[{"accessKey":"thanos-sandbox-key","secretKey":"thanos-sandbox-secret-123"}],"actions":["Admin","Read","Write"]}]}
EOF

go run ./cmd/pilot vm-target run --name pt-s3 \
    playbooks/apply/seaweedfs-s3-apply.yml \
    -e target_group=all -e seaweedfs_s3_config_path=/etc/pilot-s3/s3.json \
    -e '{"seaweedfs_extra_buckets": ["pilot-thanos-metrics"]}'
```

真實輸出：

```
PLAY RECAP *********************************************************************
pt-s3                      : ok=12   changed=7    unreachable=0    failed=0    skipped=3    rescued=0    ignored=0
```

`seaweedfs-s3-apply.yml` 的 `seaweedfs_extra_buckets` 這次直接帶
`pilot-thanos-metrics`，apply 本身就自動建好 bucket（真實 recap：
`TASK [SeaweedFS — create extra S3 buckets (idempotent)] changed: [pt-s3] => (item=pilot-thanos-metrics)`）——
不需要再手動 `weed shell` 建 bucket；兩份來源文件原本各自記載的手動建
bucket 步驟現在是**歷史包袱**（SeaweedFS 仍然不會自動生出 bucket，只是
現在 apply 本身就會做這件事，不需要操作者另外一步）。

---

## 3. 部署 `alertmanager` 角色（中央）

```bash
go run ./cmd/pilot vm-target run --name pt-alert \
    playbooks/apply/alertmanager-apply.yml -e target_group=all
```

真實輸出：

```
PLAY RECAP *********************************************************************
pt-alert                   : ok=8    changed=4    unreachable=0    failed=0    skipped=1    rescued=0    ignored=0
```

驗證：

```bash
go run ./cmd/pilot vm-target verify --name pt-alert docs/verification/alertmanager.md --timeout 40
```

```
verdict: **PASS**  (pass=7 fail=0 skip=0)
```

冪等重跑：

```
PLAY RECAP *********************************************************************
pt-alert                   : ok=8    changed=0    unreachable=0    failed=0    skipped=1    rescued=0    ignored=0
```

---

## 4. 部署 `prometheus` 角色（站台 `site-a`，同時接上 S3 與 Alertmanager）

```bash
go run ./cmd/pilot vm-target run --name client-vm playbooks/apply/prometheus-apply.yml \
    -e target_group=all \
    -e prometheus_site_label=site-a \
    -e thanos_s3_target_host=192.168.122.4 \
    -e thanos_aws_access_key_id=thanos-sandbox-key \
    -e thanos_aws_secret_access_key=thanos-sandbox-secret-123 \
    -e alertmanager_target_host=192.168.122.2
```

真實輸出（沒有任何一個 task fail；官方 Prometheus image 跑 `nobody`
uid 65534，host data dir chown 成 65534:65534 這個防禦性設計一次到位）：

```
PLAY RECAP *********************************************************************
client-vm                  : ok=19   changed=10   unreachable=0    failed=0    skipped=5    rescued=0    ignored=0
```

驗證：

```bash
go run ./cmd/pilot vm-target verify --name client-vm docs/verification/prometheus.md --timeout 40
```

```
verdict: **PASS**  (pass=12 fail=0 skip=0)
```

冪等重跑：`changed=0`（`ok=18 skipped=5 failed=0`）。

---

## 5. 部署 `thanos-query` 角色（中央 `central`）—— 用 `--group` 動態組 inventory

**測試基礎設施的限制，不是 playbook 的限制**：`pilot vm-target run` 每次
只餵一個 VM 自己的單主機 inventory（`RenderInventory()` 只寫
`all.hosts.<name>`，沒有 `children:` group）。但 `thanos-query-apply.yml`
的核心設計就是**讀 inventory 的 `prometheus` group** 組出站台清單。

**2026-07-17 整併重測起改用 `vm-target run --group`**（`prometheus-thanos.md`
舊版是手動組一份合併 inventory 檔 + 直接 `ansible-playbook -i <file>` 跑，
違反「不直接執行 raw `ansible-playbook`」的通則——`--group` 旗標現在是
`vm-target run` 自己的功能，同一條指令內就能組出多台已存在 vm-target 的
inventory group，不需要跳出 `vm-target` 這層 CLI）：

```bash
go run ./cmd/pilot vm-target run --name nexus playbooks/apply/thanos-query-apply.yml \
    --group prometheus=client-vm --group thanos-query=nexus \
    -e target_group=thanos-query \
    -e thanos_s3_target_host=192.168.122.4 \
    -e thanos_aws_access_key_id=thanos-sandbox-key \
    -e thanos_aws_secret_access_key=thanos-sandbox-secret-123
```

真實輸出（`Announce discovered sites` 證明真的讀到 inventory 的
`prometheus` group，不是空清單）：

```
TASK [Announce discovered sites (debug)] ***************************************
ok: [nexus] => {
    "msg": "thanos_query_store_group=prometheus; discovered 1 site(s): ['client-vm']"
}

PLAY RECAP *********************************************************************
nexus                      : ok=14   changed=8    unreachable=0    failed=0    skipped=3    rescued=0    ignored=0
```

**驗證第一次真的 FAIL**（本次整併重測發現的真事故，非本檔操作失誤）：

```bash
go run ./cmd/pilot vm-target verify --name nexus docs/verification/thanos-query.md --timeout 40
```

```
- generated: 2026-07-17T07:37:37Z
- total:     10  pass: 6  fail: 4  skip: 0
- verdict:   **FAIL**

| C4 | fail | stdout="000", expected substring ~"200" |
| C5 | fail | stdout="000", expected substring ~"200" |
| C9 | fail | rc=2, ... |
| C10 | fail | rc=2, ... |
```

**根因**：`thanos-query-apply.yml` 的 `thanos_query_http_port` 早就預設
改成 `10912`（見 playbook 本身的註解：刻意避開跟站台 Thanos Sidecar 的
host port 10902 collide，讓「central 跟某個站台的 Prometheus 剛好同機」
這種常見情境不需要額外 override），但 `docs/verification/thanos-query.md`
的 C4/C5/C9/C10 從沒跟著改，一直寫死 10902——這是**規格落後於程式碼**的
真事故，不是這次部署本身的問題。

**修法**：把 `docs/verification/thanos-query.md` 的 C4/C5/C9/C10 全部改成
`http://127.0.0.1:10912/...`（規格已修，見該檔 v1.1 變更紀錄），修好後
乾淨重跑：

```
verdict: **PASS**  (pass=10 fail=0 skip=0)
```

冪等重跑：`changed=0`（`ok=14 skipped=3 failed=0`）。

---

## 6. 端到端證明：全局查詢真的彙總了跨站資料

```bash
go run ./cmd/pilot vm-target exec --name nexus -- curl -fsS 'http://127.0.0.1:10912/api/v1/query?query=up'
```

```json
{"status":"success","data":{"resultType":"vector","result":[
  {"metric":{"__name__":"up","instance":"localhost:9090","job":"prometheus","site":"site-a"},
   "value":[1784274022.105,"1"]}
],"analysis":{}}}
```

```bash
go run ./cmd/pilot vm-target exec --name nexus -- curl -fsS 'http://127.0.0.1:10912/api/v1/stores'
```

```json
{"status":"success","data":{
  "sidecar":[{"name":"192.168.122.6:10901","lastError":null,"labelSets":[{"site":"site-a"}],...}],
  "store":[{"name":"pilot-thanos-store:10903","lastError":null,"labelSets":[],...}]
}}
```

從中央的 Thanos Query 打 `/api/v1/query`，回傳的 series 帶
`site="site-a"` label，`/api/v1/stores` 顯示真的發現了 `client-vm`
（192.168.122.6）這個站台的 Sidecar——這就是「異地機房資料匯總、全局查詢」
的真實證明，不是靠猜或只是 HTTP 200 空結果。

---

## 7. 端到端證明：Prometheus → Alertmanager 告警推送

**持續性 Watchdog（seed rule，永遠 firing）**：

```bash
go run ./cmd/pilot vm-target exec --name pt-alert -- \
    sudo curl -fsS http://127.0.0.1:9093/api/v2/alerts
```

```json
[{"labels":{"alertname":"Watchdog","severity":"info","site":"site-a"},
  "status":{"state":"active"}, ...}]
```

**`site=site-a` 標籤從 Prometheus `external_labels` 成功傳到
Alertmanager**，證明 Prometheus 正確評估 seed rules、推送至
`alertmanager-backend:9093`、Alertmanager 接收並 group。

**有界測試告警（firing → resolved 的完整生命週期，本次整併重測新增的
證據）**：

```bash
NOW=$(date -u +%Y-%m-%dT%H:%M:%S.000Z)
END=$(date -u -d "+20 seconds" +%Y-%m-%dT%H:%M:%S.000Z)
go run ./cmd/pilot vm-target exec --name pt-alert -- sudo curl -fsS -X POST \
    http://127.0.0.1:9093/api/v2/alerts -H "Content-Type: application/json" \
    -d "[{\"labels\":{\"alertname\":\"pilot-consolidation-test-alert\",\"severity\":\"info\"},
         \"annotations\":{\"msg\":\"metrics-alerting consolidation firing/resolved evidence\"},
         \"startsAt\":\"$NOW\",\"endsAt\":\"$END\"}]"
```

立刻查詢（firing 中）：

```
Watchdog active
pilot-consolidation-test-alert active
```

TTL（20 秒）過後重查（含 `active=true&silenced=true&inhibited=true&
unprocessed=true` 全狀態一起查）：

```
Watchdog active
```

`pilot-consolidation-test-alert` 已完全從所有狀態（active/silenced/
inhibited/unprocessed）消失——確認它真的 resolved 並被清掉，不是卡在某個
中間狀態，也沒有殘留。

---

## 7a. 新增：`host-monitoring`（node_exporter）自動探索 + Basic Auth（2026-08-10）

### 背景

調查 Grafana 的 `Node Exporter Full` dashboard 為何沒資料，追到根因是這個
repo 從來沒有部署 node_exporter 的能力——`prometheus` 只 scrape 自己。新增
獨立元件 `host-monitoring`（`docs/verification/host-monitoring.md` +
`playbooks/apply/host-monitoring-apply.yml`），裝在被監控主機上；`prometheus`
這邊新增自動從 inventory 的 `host-monitoring` group 展開 scrape target 的
邏輯（`node_exporter_targets`，留空時自動探索），並要求強制 HTTP Basic
Auth（`node_exporter_basic_auth_user`/`password`，兩邊必須帶同一個值）。

### 事實快照（2026-08-10T07:40–07:55 UTC）

- `pilot vm-target list`（測試前）：既有 `client-vm`/`freeipa-server`/`nexus`
  三台（別的 workstream 保留中，未動）。
- 本次新建 3 台：`hm-ubuntu`（Ubuntu 24.04）、`hm-el9`（AlmaLinux 9，跨
  distro 驗證）、`prom-test`（Ubuntu 24.04，跑 `prometheus`）。
- Tested revision：本次 host-monitoring 相關變更的工作樹（`git status`
  當時為 host-monitoring 系列新檔 + prometheus 系列修改，未 commit）。

### 單機測試：`host-monitoring` on Ubuntu 24.04（`hm-ubuntu`）

```bash
go run ./cmd/pilot vm-target up --name hm-ubuntu --ssh-user ubuntu \
    --disk 20 --memory 2048 --vcpus 2 --ssh-timeout 8m --boot-timeout 8m --services local

go run ./cmd/pilot vm-target run --name hm-ubuntu --skip-lint \
    playbooks/apply/host-monitoring-apply.yml -e target_group=hm-ubuntu \
    -e node_exporter_basic_auth_password=<password>
# PLAY RECAP: ok=24 changed=11 failed=0 skipped=2

go run ./cmd/pilot vm-target verify --name hm-ubuntu docs/verification/host-monitoring.md
# verdict: PASS (pass=10 fail=0 skip=0)

# 冪等重跑（同一組密碼)
go run ./cmd/pilot vm-target run --name hm-ubuntu --skip-lint \
    playbooks/apply/host-monitoring-apply.yml -e target_group=hm-ubuntu \
    -e node_exporter_basic_auth_password=<password>
# PLAY RECAP: ok=16 changed=0 failed=0 skipped=10
```

### 單機測試：`host-monitoring` on AlmaLinux 9（`hm-el9`，跨 distro）

同一套 playbook、同一個密碼，對 `hm-el9`（`--base-image almalinux-9`）重跑
一次完整流程：apply（`ok=24 changed=11 failed=0`）→ verify
（`PASS pass=10 fail=0 skip=0`）→ 冪等重跑（`changed=0`）。EL9 走
`httpd-tools`（非 Debian 的 `apache2-utils`）取得 `htpasswd`，bcrypt hash
產生流程與 Ubuntu 完全一致，兩邊行為/版本一致（符合設計目標）。

### 多 VM cross-check：`prometheus` 自動探索 `host-monitoring`

```bash
go run ./cmd/pilot vm-target up --name prom-test --ssh-user ubuntu \
    --disk 20 --memory 3072 --vcpus 2 --ssh-timeout 8m --boot-timeout 8m --services local
go run ./cmd/pilot vm-target run --name prom-test --skip-lint \
    playbooks/apply/docker-apply.yml -e target_group=prom-test

# 用 --group 把 hm-ubuntu 標成 host-monitoring group、prom-test 標成
# prometheus group,組成同一份 inventory（沒有真的 seaweedfs-s3/alertmanager,
# 用假 S3 endpoint 只為了通過 gate,不影響 node-exporter 整合本身要驗證的東西)
go run ./cmd/pilot vm-target run \
    --group host-monitoring=hm-ubuntu --group prometheus=prom-test --skip-lint \
    playbooks/apply/prometheus-apply.yml -e target_group=prometheus \
    -e prometheus_site_label=test-site -e thanos_s3_endpoint=203.0.113.1:9000 \
    -e thanos_aws_access_key_id=fakekey -e thanos_aws_secret_access_key=fakesecret \
    -e node_exporter_basic_auth_password=<同一組password>
# PLAY RECAP: ok=21 changed=9 failed=0 skipped=8
```

實際渲染出來的 `/etc/pilot/prometheus/prometheus.yml`（節錄）：

```yaml
scrape_configs:
- job_name: prometheus
  static_configs:
    - targets: ["localhost:9090"]

- basic_auth:
    password_file: /etc/prometheus/node-exporter-basic-auth-password
    username: prometheus
  job_name: node
  static_configs:
  - targets:
    - 192.168.122.5:9100
```

端到端證明（直接對 Prometheus API 查詢，percent-encode `{`/`}` 避開 curl
自己的 URL globbing）：

```bash
$ curl -fsS 'http://127.0.0.1:9090/api/v1/query?query=up%7Bjob%3D%22node%22%7D'
{"status":"success","data":{"resultType":"vector","result":[{"metric":
{"__name__":"up","instance":"192.168.122.5:9100","job":"node"},
"value":[1786348255.670,"1"]}]}}
```

`up{job="node"}==1`——認證通過、真的抓到資料。同時在 `hm-ubuntu` 上直接
確認「未認證會被擋」與「認證後放行」兩條路徑都對：

```bash
$ curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9100/metrics
401
$ curl -sS -u prometheus:<password> -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9100/metrics
200
```

`docs/verification/prometheus.md -i <combined-inv> -l prometheus` 全 14
rows：`pass=12 fail=2`——fail 的只有 C9（假 S3 endpoint 連不到，timeout，
跟本次改動無關）跟 C11（沒接 alertmanager，§5 已知例外），本次改動直接
相關的 C13/C14 皆 pass。冪等重跑 `changed=0`。

### 完成後：teardown

```bash
go run ./cmd/pilot vm-target down --name prom-test
go run ./cmd/pilot vm-target down --name hm-el9
go run ./cmd/pilot vm-target down --name hm-ubuntu
```

---

## 7b. Detection Engine Stage A-0：`pilot_host` canonical identity 實測（2026-08-28）

### 背景

`docs/superpowers/specs/2026-08-28-detection-engine-spec.md`（Detection Engine
implementation-ready spec）§9 要求 `prometheus-apply.yml` 的 node-exporter
auto-discovery 改成逐 host render，每個 `host-monitoring` 主機各自一個
`static_configs` 項目並帶 `labels.pilot_host = inventory_hostname`——這是未來
Detection Engine 從 Thanos 端辨識 subject 身分的唯一依據。同時修正
`contracts/thanos-query.yaml` 的 `query` endpoint 一直宣告成 `10902`（應為
`10912`，跟 §7a/§9 已知的 port 事故是同一個根因，只是這次是 contract 檔沒跟
著改）。本節是這兩個改動的 Stage A-0 real-metrics-chain 證據：**inventory
hostname → Prometheus `pilot_host` label → 真實中央 Thanos Query `:10912`**。

### 事實快照（2026-08-28T02:27–02:33 UTC）

- `pilot vm-target list`（測試前）：空（前一個 workstream 已全部 teardown）。
- 本次新建 3 台，皆 Ubuntu 24.04：`hm-ubuntu`（host-monitoring）、
  `prom-test`（prometheus，`--group host-monitoring=hm-ubuntu` 自動探索）、
  `nexus`（thanos-query，`--group prometheus=prom-test` 自動探索站台）。
- Tested revision：本次 Stage A-0 工作樹（`git status` 當時為
  `playbooks/apply/prometheus-apply.yml`、`contracts/thanos-query.yaml`、
  `docs/verification/{prometheus,thanos-query}.md`、
  `internal/spec/{prometheus,thanos_query}_regression_test.go` 六個檔案修改，
  尚未 commit）。
- S3 endpoint 全程用假位址（`203.0.113.1:9000`，同 §7a 的模式）——本節目的
  是驗證 pilot_host/site 身分鏈路，不是 Thanos object storage 上傳鏈路，
  跟 §2/§5 的真 SeaweedFS 測試互補而非取代。

### 部署鏈

```bash
go run ./cmd/pilot vm-target up --name hm-ubuntu --ssh-user ubuntu \
    --disk 20 --memory 2048 --vcpus 2 --ssh-timeout 8m --boot-timeout 8m --services local
go run ./cmd/pilot vm-target run --name hm-ubuntu --skip-lint \
    playbooks/apply/host-monitoring-apply.yml -e target_group=hm-ubuntu \
    -e node_exporter_basic_auth_password=<password>
# PLAY RECAP: ok=28 changed=11 failed=0 skipped=3

go run ./cmd/pilot vm-target up --name prom-test --ssh-user ubuntu \
    --disk 20 --memory 3072 --vcpus 2 --ssh-timeout 8m --boot-timeout 8m --services local
go run ./cmd/pilot vm-target run --name prom-test --skip-lint \
    playbooks/apply/docker-apply.yml -e target_group=prom-test
go run ./cmd/pilot vm-target run \
    --group host-monitoring=hm-ubuntu --group prometheus=prom-test --skip-lint \
    playbooks/apply/prometheus-apply.yml -e target_group=prometheus \
    -e prometheus_site_label=test-site -e thanos_s3_endpoint=203.0.113.1:9000 \
    -e thanos_aws_access_key_id=fakekey -e thanos_aws_secret_access_key=fakesecret \
    -e node_exporter_basic_auth_password=<同一組password>
# PLAY RECAP: ok=34 changed=9 failed=0 skipped=21
# 冪等重跑：ok=34 changed=0 failed=0 skipped=21

go run ./cmd/pilot vm-target up --name nexus --ssh-user ubuntu \
    --disk 30 --memory 4096 --vcpus 2 --ssh-timeout 8m --boot-timeout 8m --services local
go run ./cmd/pilot vm-target run --name nexus --skip-lint \
    playbooks/apply/docker-apply.yml -e target_group=nexus
go run ./cmd/pilot vm-target run --name nexus \
    --group prometheus=prom-test --group thanos-query=nexus --skip-lint \
    playbooks/apply/thanos-query-apply.yml -e target_group=thanos-query \
    -e thanos_s3_target_host=203.0.113.1 -e thanos_s3_endpoint=203.0.113.1:9000 \
    -e thanos_aws_access_key_id=fakekey -e thanos_aws_secret_access_key=fakesecret
# ok: [nexus] => {"msg": "thanos_query_store_group=prometheus; discovered 1 site(s): ['prom-test']"}
# PLAY RECAP: ok=18 changed=5 failed=0 skipped=5
# 冪等重跑：ok=18 changed=0 failed=0 skipped=5
```

**第一次跑 `thanos-query-apply.yml` 真的 FAIL**（本次實測發現的操作性坑，
不是 playbook bug）：`nexus` 忘了先套 `docker-apply.yml`，`Ensure docker
network pilot-metrics exists` task 直接報
`Error connecting: ... FileNotFoundError(2, 'No such file or directory')`，
playbook 自己的 rollback 機制正確地清掉了 objstore secret 檔並 surface 原始
錯誤。補跑 `docker-apply.yml` 後乾淨重跑即通過，如上。

### 渲染結果：`prom-test` 上的 `prometheus.yml`（節錄）

```yaml
scrape_configs:
- job_name: prometheus
  static_configs:
    - targets: ["localhost:9090"]

- basic_auth:
    password_file: /etc/prometheus/node-exporter-basic-auth-password
    username: prometheus
  job_name: node
  static_configs:
  - labels:
      pilot_host: hm-ubuntu
    targets:
    - 192.168.122.2:9100
```

`192.168.122.2` 是 `hm-ubuntu` 的真實 IP（`hostvars.ansible_host`），
`pilot_host: hm-ubuntu` 是 `hm-ubuntu` 的真實 inventory hostname——不是猜的、
不是 IP 反查，符合 spec §9.2 的 canonical producer 規則。

### 端到端證明 1：`prom-test` 本機 Prometheus 已經帶著 label 抓到資料

```bash
$ curl -fsS 'http://127.0.0.1:9090/api/v1/query?query=up%7Bjob%3D%22node%22%7D'
{"status":"success","data":{"resultType":"vector","result":[{"metric":
{"__name__":"up","instance":"192.168.122.2:9100","job":"node","pilot_host":"hm-ubuntu"},
"value":[1787884115.904,"1"]}]}}
```

`docs/verification/prometheus.md` 新增的 C15
（`grep -qE "^[[:space:]]*pilot_host:" /etc/pilot/prometheus/prometheus.yml`）
直接對 `prom-test` 跑：`C15_PASS`。全 15 rows 用
`pilot verify docs/verification/prometheus.md -i <combined-inv> -l prometheus`
跑（`vm-target verify --name` 對單一 vm-target 無法解析 `prometheus` group，
是既有的 `pilot-verify-single-vm-targetgroup-gap`，跟本次改動無關，繞法跟
§7a 一致）：**`pass=13 fail=2`**——fail 的只有 C9（假 S3 endpoint 連不到）跟
C11（沒接 alertmanager），都是 §5 已知例外；`C13`/`C14`/`C15` 全 pass。

### 端到端證明 2：真實中央 Thanos Query `:10912` 帶著 `pilot_host`/`site` 兩個 label

這是 spec §51 real metrics chain 的 canonical acceptance——`inventory
hostname → Prometheus pilot_host label → real Thanos Query :10912`：

```bash
$ curl -fsS 'http://127.0.0.1:10912/api/v1/query?query=up'
{"status":"success","data":{"resultType":"vector","result":[
{"metric":{"__name__":"up","instance":"192.168.122.2:9100","job":"node","pilot_host":"hm-ubuntu","site":"test-site"},"value":[1787884345.379,"1"]},
{"metric":{"__name__":"up","instance":"localhost:9090","job":"prometheus","site":"test-site"},"value":[1787884345.379,"1"]}
],"analysis":{}}}
```

`pilot_host=hm-ubuntu`（真實 inventory hostname，經 Prometheus 逐一 scrape
label 傳遞）與 `site=test-site`（Thanos Sidecar 的 `external_labels`）同時
出現在**中央**查詢結果上——證明這條鏈路真的接起來了，不是只在站台本機看得到。
`docs/verification/thanos-query.md` 對 `nexus` 跑（同樣繞過
single-vm-targetgroup-gap）：**`pass=9 fail=1`**——fail 的只有 C8（Thanos
Store Gateway 讀假 S3 bucket，跟本次改動無關，§5 已知例外）；直接相關的
**C9**（發現 `sidecar` StoreAPI）與 **C10**（全局查詢帶 `site` label）皆
pass。

### 完成後：teardown

```bash
go run ./cmd/pilot vm-target down --name nexus
go run ./cmd/pilot vm-target down --name prom-test
go run ./cmd/pilot vm-target down --name hm-ubuntu
go run ./cmd/pilot vm-target list   # 確認為空
```

---

## 7c. `pilot-alertmanager-teams-proxy`：Adaptive Card 轉換 proxy（2026-09-08）

### 背景

正式環境 `alertmanager_receiver_mode=teams` 送測試訊息一直失敗，Power
Automate flow 回報：

```
AdaptiveCards.AdaptiveSerializationException: Property 'type' must be 'AdaptiveCard'
```

在 infra-deploy 的 `pilot-cli:latest` container 上對真實 it-core
（10.1.58.12）主機調查，確認根因：Alertmanager `webhook_configs` 一律送
自己固定的 JSON envelope（`version`/`groupKey`/`status`/`alerts`...），
從來不是 Adaptive Card；而這個 Power Automate flow 用的是「當收到 Teams
webhook 要求」（flowbot）觸發器，要求整個 POST body 本身就是合法 Adaptive
Card（頂層 `"type": "AdaptiveCard"`）。兩邊格式對不上,每次必現。原生
`msteams_configs`（v0.26+）也救不了——它送的是舊版 O365 Connector
`MessageCard`（`@type: MessageCard`），同樣不是 `AdaptiveCard`。

修法：新增 `pilot-alertmanager-teams-proxy`（stdlib-only Python，
`python:3.12-alpine`，不需要 build 步驟）夾在 Alertmanager 與真實 Power
Automate URL 之間，`webhook_configs.url` 改指向這個 proxy
（`http://pilot-alertmanager-teams-proxy:8095/webhook`），真正的
webhook URL 改成 proxy 的 `TEAMS_WEBHOOK_URL` 環境變數，不再直接寫進
`alertmanager.yml`。與 `alertmanager` role 同一支 apply playbook、同一個
`pilot-metrics` docker network 安裝，只在 `alertmanager_receiver_mode=teams`
時存在。spec 升到 v1.4，新增 C8（容器存在則需 running+`/healthz`
200，不存在也算過）與 C9（`/render` 自我測試轉換正確性，不真的送
Teams）。

### 事實快照（2026-09-08T08:10–08:16 UTC）

- 新建 1 台 vm-target：`am-teams-proxy`（Ubuntu 24.04，`--services local`）。
- Tested revision：本次工作樹（`playbooks/apply/alertmanager-apply.yml`、
  `playbooks/apply/files/alertmanager-teams-proxy.py`、
  `docs/verification/alertmanager.md`、
  `internal/spec/alertmanager_regression_test.go` 四個檔案，尚未 commit）。
- 真實 Teams webhook URL（含簽章的 Power Automate URL）不進測試——`TEAMS_WEBHOOK_URL`
  用 `https://httpbin.org/post`（公開 echo 端點）驗證「proxy 真的把轉換後的
  payload 送出去、且把下游 HTTP 狀態碼原樣傳回 Alertmanager」這條路徑，不
  依賴、也不觸碰正式環境的 signature 密鑰。

### 部署鏈

```bash
go run ./cmd/pilot vm-target up --name am-teams-proxy --ssh-user ubuntu \
    --disk 20 --memory 2048 --vcpus 2 --ssh-timeout 8m --boot-timeout 8m --services local
go run ./cmd/pilot vm-target run --name am-teams-proxy \
    playbooks/apply/docker-apply.yml -e target_group=am-teams-proxy
# PLAY RECAP: ok=6 changed=2 failed=0 skipped=2

# null 模式（預設）
go run ./cmd/pilot vm-target run --name am-teams-proxy \
    playbooks/apply/alertmanager-apply.yml -e target_group=am-teams-proxy
# PLAY RECAP: ok=14 changed=4 failed=0 skipped=10

# teams 模式
go run ./cmd/pilot vm-target run --name am-teams-proxy \
    playbooks/apply/alertmanager-apply.yml -e target_group=am-teams-proxy \
    -e alertmanager_receiver_mode=teams -e alertmanager_teams_webhook_url=https://httpbin.org/post
# PLAY RECAP: ok=16 changed=4 failed=0 skipped=8
# 冪等重跑：ok=16 changed=0 failed=0 skipped=8

# 切回 null 模式（驗證 proxy container 會被正確移除）
go run ./cmd/pilot vm-target run --name am-teams-proxy \
    playbooks/apply/alertmanager-apply.yml -e target_group=am-teams-proxy
# PLAY RECAP: ok=14 changed=3 failed=0 skipped=10
# 其中 "Teams proxy: ensure absent when not in teams mode" 為 changed
```

**第一次 `--check --diff` 就抓到一個真 bug**（跟這次新增的 proxy 無關，是
2026-09-08 稍早同一個工作樹裡加入的 receiver_mode 三態切換本身就沒測過）：
「Default Alertmanager receiver mode to null」這個 task 把
`alertmanager_receiver_mode_effective` `set_fact` 成 YAML/Jinja 的
`null`（Python `None`），但下游兩處判斷（`in ['null', 'teams', 'custom']`
gate、`Resolve the effective ... configuration` 的 `== 'null'`）比對的都是
**字串** `"null"`——`None` 永遠不等於字串 `"null"`，導致「不帶
`alertmanager_receiver_mode` 也沒有 legacy `alertmanager_config`」這個
**預設路徑本身**在全新主機上必然掛在 gate assert。修法：改成
`set_fact: alertmanager_receiver_mode_effective: "null"`（字串）。上面
null 模式的 apply 輸出就是修好後的結果。

### 端到端證明：proxy 真的轉換 + 真的轉發 + 狀態碼原樣傳回

推一筆合成告警進 Alertmanager，等 `group_wait`（30s）後看 proxy container
日誌：

```bash
$ curl -fsS -X POST http://127.0.0.1:9093/api/v2/alerts -H 'Content-Type: application/json' \
    -d '[{"labels":{"alertname":"pilot-teams-e2e-test","severity":"critical","instance":"am-teams-proxy"},"annotations":{"summary":"end-to-end proxy forwarding test"}}]'

$ docker logs pilot-alertmanager-teams-proxy
172.18.0.1 - "GET /healthz HTTP/1.1" 200 -
172.18.0.1 - "POST /render HTTP/1.1" 200 -
172.18.0.2 - "POST /webhook HTTP/1.1" 200 -
```

`172.18.0.2`（`pilot-alertmanager` 在 `pilot-metrics` network 上的位址）
真的呼叫了 proxy 的 `/webhook`，proxy 把轉換後的 Adaptive Card 轉發給
`https://httpbin.org/post` 並拿到 200，原樣回給 Alertmanager。另外直接對
proxy 補一次直呼證據：

```bash
$ curl -s -o /dev/null -w 'proxy /webhook -> %{http_code}\n' -X POST http://127.0.0.1:8095/webhook \
    -H 'Content-Type: application/json' \
    -d '{"status":"firing","groupLabels":{"alertname":"pilot-teams-e2e-direct"},"alerts":[{"status":"firing","labels":{"alertname":"pilot-teams-e2e-direct","severity":"critical"},"annotations":{"summary":"direct proxy call evidence"}}]}'
proxy /webhook -> 200
```

轉換函式本身（本機單元驗證，非 VM）對同樣輸入的實際輸出：

```json
{"type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "version": "1.4", "body": [...]}
```

`"type": "AdaptiveCard"` 是頂層欄位——這正是修好前送進 Power Automate 會被
拒絕的那個欄位。

### Verify（null / teams 兩種模式都測，`pilot-verify-single-vm-targetgroup-gap`
繞法同 §7a/§7b：把 `vm-target show-inventory` 的輸出補一段 `children:
alertmanager: hosts: <vm名>: {}` 再對 `pilot verify` 帶 `-i`）

| 模式 | verify | 冪等重跑 |
|---|---|---|
| null（proxy 不存在） | PASS pass=9 fail=0 skip=0 | changed=0 |
| teams（proxy 存在+healthy） | PASS pass=9 fail=0 skip=0 | changed=0 |
| 切回 null 後 | PASS pass=9 fail=0 skip=0（proxy container 確認已移除：`docker ps -a` 查無） | — |

### 完成後：teardown

```bash
go run ./cmd/pilot vm-target down --name am-teams-proxy
go run ./cmd/pilot vm-target list   # 確認為空
```

---

## 7d. `alertmanager_forward_to_agent_controller` mirror：手動字串拼接洩漏成無效 YAML（2026-09-08）

### 背景

§7c 之後、commit 前的 code review 對 `playbooks/apply/alertmanager-apply.yml`
的「Add Agent Controller mirror to the Teams configuration」task 提出質疑：
`alertmanager_agent_controller_webhook_url`/`agent_controller_webhook_secret`
是用手寫的 `"{{ ... }}"` 直接接進一段 YAML/Jinja 字串（同一類本檔 §9 已經踩過
兩次的「手動拼接 YAML」坑），沒有任何跳脫；secret 只要含 `"`、換行或反斜線就
會產生語法無效的 `alertmanager.yml`。§7c 的 vm-target 實測從未帶
`alertmanager_forward_to_agent_controller=true`，這條路徑完全沒被驗證過。

### 本機證明（Ansible 真實 Jinja engine，非 VM）

用一支獨立 `hosts: localhost` playbook 帶入原始（未修）task 的完全相同字串
樣板與一個刻意刁鑽的 secret（`sec"ret\nwith\backslash`，含雙引號/換行/反斜線）：
渲染結果餵給 `yaml.safe_load` 直接炸掉 `ParserError: while parsing a block
mapping ... expected <block end>, but found '<scalar>'`。改用
`| to_json`（JSON 字串一定是合法的 YAML flow scalar）取代手寫的
`\"{{ ... }}\"` 後,同一支測試 playbook 產生的內容可正確解析,且回收到的
`credentials` 值與輸入的 secret 逐字元相同（含雙引號/換行/反斜線）。

### VM 端到端證明（`am-mirror-test`，Ubuntu 24.04，`--services local`，事後已 teardown）

```bash
go run ./cmd/pilot vm-target up --name am-mirror-test --ssh-user ubuntu \
    --disk 20 --memory 2048 --vcpus 2 --ssh-timeout 8m --boot-timeout 8m --services local
go run ./cmd/pilot vm-target run --name am-mirror-test playbooks/apply/docker-apply.yml -e target_group=am-mirror-test

# -e @vars.json 帶 alertmanager_receiver_mode=teams、
# alertmanager_forward_to_agent_controller=true、
# agent_controller_webhook_secret="sec\"ret\nwith\\backslash"（JSON 跳脫後的真實值）
```

**修好前**（暫時把 task 改回手寫 `\"{{ ... }}\"` 樣板重跑同一組 vars）：
`Wait for Alertmanager to become ready` 逾時失敗（`Connection refused`），
playbook 自己的 rollback 觸發；`docker logs pilot-alertmanager` 顯示容器真
的因為設定檔語法錯誤反覆重啟：

```
level=error component=configuration msg="Loading configuration file failed" \
  file=/etc/alertmanager/alertmanager.yml err="yaml: line 19: did not find expected key"
```

**改回 `to_json` 修法後**重跑：`PLAY RECAP failed=0`，
`docker exec`/`vm-target exec` 進去讀 `/etc/pilot/alertmanager/alertmanager.yml`
確認渲染出的內容是逐字元正確跳脫的合法 YAML：

```yaml
      - url: "http://127.0.0.1:9999/webhooks/alertmanager"
        send_resolved: true
        http_config:
          authorization:
            type: Bearer
            credentials: "sec\"ret\nwith\\backslash"
```

`curl http://127.0.0.1:9093/-/ready` 回 200,`docker logs pilot-alertmanager`
顯示 `"Completed loading of configuration file"`。修法：把兩個直接內插的
`{{ alertmanager_agent_controller_webhook_url }}` / `{{
agent_controller_webhook_secret }}` 改成 `| to_json`。

一個操作性坑（非本次程式碼修改造成，屬既有 rescue 設計）：壞掉的 config 重
跑一次後,`docker rm -f pilot-alertmanager` 手動清掉當時卡在 crash-loop 的舊
container,下一次 apply 才順利重建——rescue 只刪設定檔、刻意保留 container
供事後檢查（見 task 註解），這跟 §9 既有「`docker_container` 模組不會自動
重建卡在無限重啟迴圈的舊 container」是同一類已知限制。

### Verify

`docs/verification/alertmanager.md` 目前沒有替這條 mirror 路徑另開檢查
row——C8/C9 只驗 Teams proxy 本身,不驗 agent-controller mirror receiver 是
否存在於 `alertmanager.yml`。本輪只做到「apply 成功 + 容器健康 + 檔案內容
逐字元正確」的端到端證明,尚未新增對應 spec row（留給下次動到這個功能時
補）。

---

## 7e. hosts.yml annotations → node/DCGM target labels（opt-in，2026-09-23）

### 背景

`hosts.yml` 的 `annotations`（`location`/`project`/`owner`...）已經以
`pilot_annotations` 進 generated inventory。`prometheus_host_annotation_labels`
讓 operator 以 **allowlist** 把其中穩定的欄位複製成 node/DCGM auto-discovery
target 的 Prometheus labels，Grafana/PromQL 就能直接依這些維度分群。設計見
`docs/superpowers/specs/2026-09-23-host-annotations-prometheus-labels-spec.md`，
驗收見 `docs/verification/prometheus-host-metadata.md`。

### 事實快照（2026-09-23，candidate `8fafdc6`）

- 目標：兩台 disposable vm-target（`meta-prom`：docker + prometheus +
  host-monitoring；`meta-node`：host-monitoring + dcgm-exporter group），
  inventory 由 `pilot inventory generate` 從 `hosts.yml` 產生，mapping 寫在
  generated `group_vars/prometheus.yml`。測完已 teardown。
- `pilot verify docs/verification/prometheus-host-metadata.md` →
  **PASS pass=10 fail=0 skip=0**；fresh apply `changed=11`、重跑 `changed=0`；
  invalid mapping 三種皆在任何 mutation 前 fail；移除 mapping 後 `prometheus.md`
  C13–C16/C18 PASS。
- 完整摘要：`docs/evidence/prometheus-host-metadata/2026-09-23-8fafdc6.md`。

### 啟用

1. 主機註解本身：`pilot edit` → `hosts.yml` → 選主機 → `註解 / 資產資訊`，存檔後
   `pilot inventory generate` 重新產生 inventory（`pilot_annotations` 由此而來）。
2. 要 promotion 哪些註解：`pilot edit` → `Prometheus 主機註解 labels`。清單會列出
   `hosts.yml` 已用到的註解 key，label 名稱預設 `pilot_<key>`；每次新增/修改/刪除都
   會用跟 playbook gate 相同的規則檢查後立即寫入 `group_vars/prometheus.yml`（只動
   這個 key 的區塊）。可腳本化：`pilot edit --actions`，action
   `set_prometheus_annotation_label`（`key`、`value`=label）/
   `delete_prometheus_annotation_label`（`key`）。

寫出的內容等同於在 `group_vars/prometheus.yml` 手寫（不要寫進 playbook、也不需要 `-e`）：

```yaml
prometheus_host_annotation_labels:
  location: pilot_location
  project: pilot_project
  owner: pilot_owner
```

照常 apply `playbooks/apply/prometheus-apply.yml`。rendered target（實測輸出節錄）：

```yaml
  - labels:
      pilot_host: meta-node
      pilot_location: DC1/Rack-A03/U18
      pilot_owner: ai-platform
      pilot_project: llm-training
    targets:
    - 192.168.122.3:9100
```

沒有該 annotation 的主機就沒有該 label（不會 render 空字串）；未列進 mapping 的
annotation（例如 `note`）不會進 metrics。明確填了 `node_exporter_targets`/
`dcgm_exporter_targets` 的 override 不會帶 metadata。

### Grafana / PromQL

```promql
label_values(up{job="node"}, pilot_project)
label_values(up{job="node", pilot_project=~"$project"}, pilot_location)
avg by (pilot_project) (rate(node_cpu_seconds_total{job="node", mode!="idle"}[5m]))
```

### 上線前必讀

- **Label churn**：改 mapping 或改某台的 annotation 值，會讓該 host 所有 series 換
  label set。實測（L9）：`project` 改成 `project-b` 後，舊 `llm-training` series
  停止收 sample、新 series 開始，兩者在 lookback/retention 內並存——這是
  Prometheus 語意，不是 bug。只 promotion 低變動欄位。
- **告警**：seed rule `HostDown`（`up != 1`）保留全部 target labels，所以啟用或改
  mapping 可能讓正在 firing 的告警換 Alertmanager fingerprint；promoted labels 也會
  出現在 Teams 通知內容。避開有重要告警 firing 的時段。
- **可見性**：被 promotion 的值會出現在 Prometheus/Thanos/Grafana/Alertmanager，
  不只存在本機 inventory。
- **錯誤 mapping**：source key 像 secret、destination 不是 `pilot_*`、用到
  `pilot_host` 等保留名、兩個 key 對到同一 label，apply 會在任何 mutation 前 fail，
  錯誤訊息只列 key/label 名稱。

### Rollback

從 `group_vars/prometheus.yml` 移除 `prometheus_host_annotation_labels`（或設成
`{}`）再 apply。實測：config 只剩 `pilot_host`、重跑 `changed=0`；舊 metadata series
依 TSDB retention 自然消退。不需要動 `hosts.yml` annotations、FreeIPA 或 exporter。

---

## 7f. 長期保存：Sidecar 上傳 + 保留 90 天（2026-10-12）

### 背景

正式環境發現站台的 Thanos Sidecar 以 `/prometheus:ro` 掛載 TSDB，每次上傳都在
建立 `thanos/upload/<ulid>` 時失敗，Store Gateway 載入 0 個 block。再加上
Prometheus 本機只保留 6h，全局查詢實際上只查得到最近 6 小時。這段期間
`thanos_shipper_upload_failures_total` 一直是 0，舊版 `thanos-query.md` 的 C1–C10
也全部 PASS，所以沒有任何檢查發現問題。

修正內容：

- Sidecar 改以 Prometheus 的 uid `65534:65534` 執行，TSDB 改成讀寫掛載。只拿掉
  `:ro` 還不夠：image 預設的 uid 是 1001，寫入 `65534:65534 0755` 的資料目錄
  一樣會 permission denied。
- Prometheus 本機保留 `prometheus_retention_time`，預設改為 `24h`，作為上傳前的
  緩衝。原本 play vars 寫死 6h，現在可以由 group_vars 覆寫。
- Compactor 保留期限：`thanos_compact_retention_raw`、`_5m`、`_1h` 都是 90d。raw 不能
  比降採樣資料短：Compactor 只把時間跨度至少 40 小時的 raw block 降採樣，只跑了幾
  小時的站台、停用或改 site label 的站台最後一段資料永遠只有 raw，raw 到期就整段
  刪除。PR #39 第一版用 raw 30d，review 時在同版本 image 重現了這個資料遺失；
  `make thanos-retention-test`（CI 每次都跑）用合成 block 實際跑 Compactor 檢查。
- Thanos Query 加上 `--query.auto-downsampling`，大時間範圍的查詢改讀 5m/1h block。
- `prometheus.yml` 的 `external_labels.site` 改用 JSON 字串（雙引號）渲染。
  `prometheus.md` C8/C22 只讀 `global.external_labels.site`：設了 `kind: snmp`
  profile 時，snmp-exporter 的 scrape job 也有 `site` label，舊的寫法會把兩個值
  串在一起，C22 的 `--selector` 被 Thanos 拒絕（PR #39 review）。

新增的 spec rows：`prometheus.md` C21（Sidecar 能寫 TSDB 目錄）與 C22（這一站
6 小時內有 block 進 bucket）；`thanos-query.md` C11（三個保留旗標）、C12
（auto-downsampling）與 C13（Store Gateway 已載入 block）。

### 查詢限制

90 天內的資料都有 raw，任何 step 的 range query 與 instant query 都查得到。下列
限制只在把 `thanos_compact_retention_raw` 調得比 90d 短之後出現：

- raw 刪除後的時段只剩 5m/1h 解析度。auto-downsampling 以 step/5 當作
  `max_source_resolution`，所以 range query 的 step 至少要 25m 才查得到這段資料；
  放大到小 step 時，這段時間是空白的。
- 在降採樣資料上，`rate(x[5m])` 這種 range 太短的查詢會是空的。實測
  `rate(x[3h])` 可以。
- Instant query（`/api/v1/query`、alert rule）只讀 raw，查不到 raw 刪除後的時間點。
- 從來沒被降採樣的 block（上面說的短命站台、停用站台最後一段）會直接消失。

### 事實快照（2026-10-12，candidate `f4d4db9` 全新安裝、`1660889` 升級）

- 目標：兩台 disposable vm-target。`rv-central`：docker + seaweedfs-s3 +
  thanos-query；`rv-site`：站台 `review-site`，設了一個 `kind: snmp` profile
  （snmp-exporter scrape job 也帶 `site` label，PR #39 review 的 C22 觸發條件）。
  測完已 teardown。
- 全新安裝（`vm-target topology test`，`f4d4db9`）：apply 後冪等重跑 `changed=0`。
  Prometheus 啟動約 3 小時後第一個 block 上傳，`prometheus.md` pass=14 fail=8
  （C8/C21/C22 PASS，C11/C13–C19 是拓樸例外）；同一狀態下 `c52884e` 的 C22 被
  Thanos 以 `unquote label value` 拒絕。中央 `thanos-query.md` PASS 13/13。
- 升級到 PR head（`1660889`，含 dashboard 的 Query network alias）：只有
  `pilot-thanos-query` 重建，兩份 spec 結果相同，重跑 `changed=0`。
- 保留期限：`make thanos-retention-test` 用同版本 image 實跑 Compactor，raw 30d 時
  短命、停用、改 label 的站台資料都被刪掉，90d 時全部保留。數十天的保留與降採樣
  沒有在 VM 上觀察。
- 完整摘要：`docs/evidence/thanos-long-term-retention/2026-10-12-1660889.md`；
  修正前（`d541aef`）的 Sidecar 上傳失敗重現、升級時卡住的 block 補上傳、經
  Store Gateway 查到不在 Query endpoint 清單上的站台資料，見
  `docs/evidence/thanos-long-term-retention/2026-10-12-0c2a8e2.md`。

### 正式環境上線

1. 先確認 group_vars 有沒有設 `prometheus_retention_time`。以前那個值會被 play
   vars 的 6h 蓋掉；re-apply 之後，它會取代新的 24h 預設值。
2. 每一個 `prometheus` 站台與 `thanos-query` 主機都要重新 apply。Prometheus 本機
   會多保留 18 小時的 block，S3 bucket 則會開始累積最多 90 天的 raw 資料（加上
   5m/1h 降採樣副本），上線前先確認兩邊的磁碟容量。站台的 `prometheus.yml` 會因為
   `site` 改成雙引號而變動，Prometheus 會重啟一次。
3. 站台 apply 後跑 `prometheus.md`：C21 會立刻 PASS；本機已經有 block 的站台，
   C22 也會立刻 PASS，全新站台要等大約 3 小時。中央跑 `thanos-query.md`：C13
   最多要等 Store Gateway 的 15 分鐘同步週期。
4. 已經被 6h 本機保留刪掉的資料無法找回，歷史資料從 re-apply 當下開始累積。

---

## 8. 各角色 Verify / Idempotency 總表

| 角色 | target | verify | 冪等重跑 |
|---|---|---|---|
| `alertmanager` | pt-alert | PASS pass=7 fail=0 skip=0 | changed=0 |
| `prometheus` | client-vm | PASS pass=12 fail=0 skip=0 | changed=0 |
| `thanos-query` | nexus | PASS pass=10 fail=0 skip=0（修正 port 後） | changed=0 |
| `host-monitoring`（Ubuntu 24.04） | hm-ubuntu | PASS pass=10 fail=0 skip=0 | changed=0 |
| `host-monitoring`（AlmaLinux 9） | hm-el9 | PASS pass=10 fail=0 skip=0 | changed=0 |
| `prometheus`（+ node-exporter 自動探索，§7a） | prom-test + hm-ubuntu | pass=12 fail=2（C9/C11，跟本次改動無關，見 §7a） | changed=0 |
| `prometheus`（+ `pilot_host` canonical identity，§7b） | prom-test + hm-ubuntu | pass=13 fail=2（C9/C11，跟本次改動無關；C13/C14/C15 全 pass，見 §7b） | changed=0 |
| `thanos-query`（+ `pilot_host`/`site` real chain，§7b） | nexus + prom-test | pass=9 fail=1（C8，跟本次改動無關；C9/C10 全 pass，見 §7b） | changed=0 |
| `alertmanager`（null 模式 + teams proxy 不存在，§7c） | am-teams-proxy | PASS pass=9 fail=0 skip=0 | changed=0 |
| `alertmanager`（teams 模式 + proxy running，§7c） | am-teams-proxy | PASS pass=9 fail=0 skip=0 | changed=0 |
| `prometheus`（+ host annotations → target labels，§7e） | meta-prom + meta-node | `prometheus-host-metadata.md` PASS pass=10 fail=0 skip=0；移除 mapping 後 `prometheus.md` pass=15 fail=4（C9/C11/C17/C19 拓樸例外） | changed=0 |
| `prometheus`（+ Sidecar 上傳、24h 本機保留，§7f） | mt-site（全新）、mt-siteb（升級） | 兩台皆 pass=14 fail=8（C21/C22 PASS；C11/C13–C19 拓樸例外） | changed=0 |
| `thanos-query`（+ 分層保留、auto-downsampling，§7f） | mt-central | PASS pass=13 fail=0 skip=0 | changed=0 |
| `prometheus`（+ SNMP profile，C8/C22 只讀 `external_labels.site`，§7f） | rv-site（`f4d4db9` 全新、`1660889` 升級） | 兩次皆 pass=14 fail=8（C8/C21/C22 PASS；C11/C13–C19 拓樸例外） | changed=0 |
| `thanos-query`（+ raw/5m/1h 皆 90d，§7f） | rv-central（`f4d4db9` 全新、`1660889` 升級） | 兩次皆 PASS pass=13 fail=0 skip=0 | changed=0 |

三份原始 spec 全數 PASS；`host-monitoring` 兩種 distro 皆 PASS；`prometheus`
的 node-exporter 整合相關 rows（C13/C14）皆 PASS。所有 apply 的第二次
執行皆 `changed=0`。

---

## 9. 已知坑 / 實測發現

| 坑 | 說明 | 解法 |
|----|------|------|
| Thanos 官方 image (`thanosio/thanos:v0.36.1`) 跑 uid 1001，Store/Compactor 對 root-owned host 目錄寫入被拒絕、無限重啟 | `mkdir /var/lib/thanos-store/meta-syncer: permission denied` | `thanos-query-apply.yml` 已內建把 data dir chown 成 `1001:1001`（本次重測未再踩到，playbook 已修好） |
| `docker_container` 模組修好 ownership 後不會自動重建卡在無限重啟迴圈的舊 container | 模組只比對自己宣告的參數 diff，host 目錄外部狀態變化不影響判斷 | 需要手動 `docker rm -f` 卡住的舊 container，下次 apply 才會用乾淨環境重建（本次全新環境未踩到） |
| `docs/verification/thanos-query.md` C4/C5/C9/C10 對 port 10902 curl 拿到 `000`/rc=2 | `thanos_query_http_port` 早就預設改成 `10912`（避免跟站台 Sidecar 的 10902 collide），spec 沒跟著更新——2026-07-17 整併重測發現的真事故 | 已修：spec 改用 10912（見 `docs/verification/thanos-query.md` v1.1）；若套用時有覆寫 `-e thanos_query_http_port=<值>`，checklist 也要跟著改 |
| `/api/v1/stores` 回應沒有 `"status"` 欄位 | v0.36.1 的欄位只有 `name`/`lastCheck`/`lastError`/`labelSets`，不是憑經驗猜的欄位 | spec 改成數 `"lastError":null` 出現次數 |
| 零站台時 `/api/v1/stores` 的判斷邏輯恆真 | 中央自己的 Store Gateway 永遠是一個 StoreAPI endpoint，跟「有沒有站台接上」是兩件事 | spec 改成專門檢查 `"sidecar":[` 這個 JSON key，只有真的有站台 Sidecar 連上才會出現 |
| `pilot vm-target run --name <某台> ... -e target_group=<角色 group 名>` 顯示 `skipping: no hosts matched` | apply playbook 的 `hosts:` 預設是角色 group 名，單機 vm-target inventory 沒有這個 group，只有同名 host | 對單一 VM 測試時用 `-e target_group=all` |
| Jinja vs Prometheus template：`prometheus_alert_rules` 是 inline YAML 字串時 `{{ $labels.X }}` 被 Ansible Jinja 二次解析失敗 | `"Syntax error: unexpected char '$'"` | 改用 `prometheus_alert_rules_file` 檔案路徑 + `copy: src:`，避開 Jinja 處理 |
| 舊版文件用「手動合併 inventory + raw `ansible-playbook -i <file>`」測 `thanos-query-apply.yml` 的站台探索 | 當時 `pilot vm-target run` 還沒有能組合多台 vm-target inventory 的旗標 | 現在改用 `vm-target run --group <group>=<target1,target2,...>`（見 §5），不再需要繞出 `vm-target` 這層 CLI、也不用手寫合併 inventory |
| AlmaLinux 9（RHEL family）套 `core-infra-provider-apply.yml -e infra_role=docker` 失敗：`No package docker-compose available` | RHEL family 的 docker 安裝沒處理 EPEL/docker-ce repo 依賴（本檔範圍外，未修，已記錄在 `docs/runbooks/docker.md` §4） | 本檔四個角色一律用 Ubuntu vm-target；若要在 EL 系上跑，需先手動解決 docker-compose 套件來源 |
| （2026-08-10，§7a）`host-monitoring-apply.yml` 在 `--check` 對從零開始的主機跑：`unarchive` 對一個只被 `get_url` 模擬下載（check mode 下沒真的下載）的來源檔案，直接 crash（不像 `copy`/`file` 能優雅模擬） | `Source '/tmp/node_exporter-....tar.gz' does not exist` | 在 `unarchive`/後續 `copy` 的 `when` 加 `and not ansible_check_mode`，延後到真正 apply 才做，跟本 repo既有的 check-mode-fresh-bootstrap 慣例一致 |
| （2026-08-10，§7a）同一類 check-mode 坑：`htpasswd` 這個 CLI 工具本身是**這支 playbook 自己**在同一次 apply 裡用 `apt`/`dnf` 裝的，在 `--check` 下只被模擬安裝，強制 `check_mode: false` 讓產生 bcrypt hash 的 task 真的執行,反而因為 binary 真的不存在而失敗 | `Error executing command: No such file or directory: 'htpasswd'` | 拿掉 `check_mode: false`，改成跟 `unarchive` 一樣加 `and not ansible_check_mode` 整段延後——`check_mode: false` 只適合「前提條件來自前一次 apply」的情境（例如既有 docker_container_exec 探測已存在的容器），不適合前提條件就是**同一次** check-mode run 裡才會建立的東西 |
| （2026-08-10，§7a）`prometheus-apply.yml` 新增的 node-exporter scrape job 用 Jinja `~ "\n"` 手動拼字串塞進 `>-` YAML folded scalar，結果 `\n` 沒被展開成真正換行,渲染出無效 YAML | 本機模擬測試就抓到，未上真機（見下一條真機才抓到的坑） | 改用原生 list/dict 資料結構 + `to_nice_yaml(indent=2)` 序列化，徹底避開手動處理換行字元 |
| （2026-08-10，§7a）改用 `to_nice_yaml` 後，spec C13 原本錨定 `^-\s*job_name:\s*node$`（假設 `job_name` 是這個 list item 的第一個 key），實測在真的 `prom-test` vm-target 上失敗 | `to_nice_yaml` 預設把 dict key 依字母序排列，真實輸出是 `- basic_auth:` 打頭，`job_name: node` 變成第二行 | C13 改成只錨 `^\s*job_name:\s*node$`（不管前面有沒有 `-`），對 key 順序無感 |
| （2026-09-08，§7c）Alertmanager `webhook_configs` 直接指向要求 Adaptive Card 的 Power Automate flowbot URL，Teams 端必現 `AdaptiveSerializationException: Property 'type' must be 'AdaptiveCard'` | `webhook_configs` 只會送 Alertmanager 自己固定的 JSON envelope，從來不是 Adaptive Card；原生 `msteams_configs` 送的是舊版 `MessageCard`，同樣不是 `AdaptiveCard`——沒有任何 stock 設定能直接滿足這個 flowbot 觸發器 | 新增 `pilot-alertmanager-teams-proxy`（stdlib-only Python，同一個 `pilot-metrics` network）做格式轉換，`webhook_configs.url` 改指向 proxy，真正的 URL 移到 proxy 的 `TEAMS_WEBHOOK_URL` 環境變數 |
| （2026-09-08，§7c）「Default Alertmanager receiver mode to null」`set_fact` 成 YAML `null`（Python `None`），下游 gate/resolve 兩處都比對字串 `"null"` | 全新主機不帶 `alertmanager_receiver_mode`（預設路徑）必掛在 `Gate: Alertmanager receiver mode is supported`——這個 receiver-mode 三態切換本身此前從未在乾淨主機上跑過 | `set_fact` 改成字串 `"null"` |
| （2026-10-12，§7f）Sidecar 以 `/prometheus:ro` 掛載 TSDB，沒有任何 block 上傳過，Store Gateway 載入 0 個 block，全局查詢只有本機的 6h | `create upload dir: mkdir /prometheus/thanos: read-only file system`；同時 `thanos_shipper_upload_failures_total` 仍是 0，舊版 `thanos-query.md` C1–C10 也全部 PASS | Sidecar 改 `user: 65534:65534` + 讀寫掛載；C21/C22/C13 直接檢查寫入權限、bucket 裡的 block 與 Store Gateway 載入數，不看 failure counter |
| （2026-10-12，§7f，PR #39 review）Compactor raw 保留 30d、5m/1h 90d，短命站台與停用／改 site label 的站台最後一段資料在 30 天後整段消失 | 45 天前只有 2 小時資料的 block 被標記刪除，bucket 裡沒有 5m/1h 副本；`make thanos-retention-test` 在 raw=30d 時 FAIL | Compactor 只降採樣跨度 ≥40h 的 raw block；raw 預設改為 90d，不要比 5m/1h 短 |
| （2026-10-12，§7f，PR #39 review）設了 `kind: snmp` profile 的站台，`prometheus.md` C22 永遠 FAIL | `pilot verify --probe` 的 C22 失敗；直接跑 bucket inspect 看到 `error parsing selector flag`、`unquote label value: invalid syntax` | snmp-exporter job 的 `site` label 也被抓進 selector；C8/C22 改為只讀 `global.external_labels.site`，該值以 JSON 字串渲染後原樣傳給 `--selector` |
| （2026-09-08，§7d）`alertmanager_forward_to_agent_controller` mirror 把 secret/URL 直接手寫內插進 YAML/Jinja 字串，沒有跳脫 | secret 含 `"`/換行/反斜線時 `alertmanager.yml` 變成無效 YAML，容器 crash-loop：`yaml: line 19: did not find expected key`（本機 Ansible 引擎與真 vm-target 皆重現） | 兩個內插值改用 `\| to_json`（JSON 字串必為合法 YAML flow scalar），vm-target 重跑確認可正確解析且逐字元還原 |

---

## 10. Teardown

```bash
go run ./cmd/pilot vm-target down --name nexus
go run ./cmd/pilot vm-target down --name client-vm
go run ./cmd/pilot vm-target down --name pt-alert
go run ./cmd/pilot vm-target down --name pt-s3
go run ./cmd/pilot vm-target list   # 確認為空
```

> 本次整併重測選擇**保留** `client-vm`/`nexus` 供同一次整併作業的其他
> workstream 沿用，未執行上方 teardown 的前兩行；`pt-alert`/`pt-s3` 是本
> workstream 專用建立的 VM，验收完成後應正常 teardown。

---

## 11. 變更紀錄

| 日期 | 版本 | 變更 | 變更者 |
|------|------|------|--------|
| 2026-07-06 | v1.0 | 初版：`prometheus`/`thanos-query` 設計、apply playbook、spec、regression test、vm-target 三台 VM 實測（3 個真事故修好），全局跨站查詢驗證成功 | sre |
| 2026-07-14 | v1.1 | 更正舊版 `vm-target up` state-file race 說明：不同名稱 VM 現可平行建立 | Codex |
| 2026-07-17 | v2.0 | 文件整併：`docs/runbooks/alertmanager.md` 併入本檔（該檔已歸檔），檔名由 `prometheus-thanos.md` 改為 `metrics-alerting.md`。用同一次四主機環境（`prometheus`/`thanos-query`/`alertmanager`/S3 目的地）重新實跑三個角色的 apply/verify/idempotency，新增 Prometheus→Alertmanager 端到端證明（含有界測試告警 firing→resolved 的完整生命週期）。改用 `vm-target run --group` 取代舊版手動合併 inventory + raw `ansible-playbook` 的探索測試方式。發現並修好 `docs/verification/thanos-query.md` 的 port 10902→10912 真事故（規格落後於 playbook 早先的預設值變更）。發現一個範圍外的真實環境限制：`core-infra-provider-apply.yml` 的 RHEL family docker 安裝缺 `docker-compose` 套件來源（AlmaLinux 9），未修 | sre |
| 2026-08-10 | v2.1 | 新增 §7a：`prometheus` 自動從 inventory 的 `host-monitoring` group 展開 node_exporter scrape target（新元件，見 `docs/runbooks/host-monitoring.md`），強制 HTTP Basic Auth。3 台新 vm-target（Ubuntu + AlmaLinux 9 + prometheus）實跑：`host-monitoring` 兩種 distro 各自 apply/verify（10/10 PASS）/冪等重跑（changed=0）；`prometheus` 用 `--group` 跟 `host-monitoring` 組合 inventory，端到端證明 `up{job="node"}==1`（認證通過）與未認證 401/認證後 200 兩條路徑。實跑中發現並修好 4 個真 bug：`unarchive`/`htpasswd` 在 check-mode 對「同一次 apply 裡才會建立的前提條件」處理不當（兩處）、`prometheus_scrape_configs` 手動拼 `\n` 在 `>-` YAML scalar 下沒被展開成真換行（改用 `to_nice_yaml`）、改用 `to_nice_yaml` 後 spec C13 原本錨定的 `^-\s*job_name:` 因為 key 依字母序排列而抓不到（改成不錨 `^-`）——後兩個是本機模擬/真機分別抓到的，見 §9 表格 | sre |
| 2026-08-28 | v2.2 | 新增 §7b：Detection Engine Stage A-0（`docs/superpowers/specs/2026-08-28-detection-engine-spec.md` §9/§51）——`prometheus-apply.yml` 的 node-exporter auto-discovery 改成逐 host render `labels.pilot_host = inventory_hostname`，並修正 `contracts/thanos-query.yaml` 的 `query` endpoint port（10902→10912，跟 §7a/§9 同一類、但這次是 contract 檔沒跟上）。3 台新 vm-target 實測全鏈路：`prom-test` 的 `prometheus.yml` 正確渲染 `pilot_host: hm-ubuntu`（新增 spec row C15 PASS），真實中央 Thanos Query `:10912` 的 `/api/v1/query?query=up` 回傳結果同時帶 `pilot_host=hm-ubuntu` 與 `site=test-site`（`thanos-query.md` C9/C10 PASS）。兩份 apply 冪等重跑皆 `changed=0`。實跑中踩到一個操作性坑（非 playbook bug）：`nexus` 忘了先套用 `docker-apply.yml` 就直接跑 `thanos-query-apply.yml`，`Ensure docker network pilot-metrics exists` 失敗，playbook 自己的 rollback 正確清掉 objstore secret 檔 | sre |
| 2026-09-08 | v2.3 | 新增 §7c：`pilot-alertmanager-teams-proxy`——正式環境 teams 測試訊息在 Power Automate flowbot 端必現 `Property 'type' must be 'AdaptiveCard'`，根因是 `webhook_configs` 只送 Alertmanager 自己固定的 JSON envelope，從來不是 Adaptive Card（`msteams_configs` 也不行，送的是舊版 `MessageCard`）。新增 stdlib-only Python 轉換 proxy，跟 `alertmanager` role 同一支 apply playbook、同一個 `pilot-metrics` network 安裝，只在 `alertmanager_receiver_mode=teams` 時存在；spec 升到 v1.4（新增 C8/C9）。1 台新 vm-target 實測 null/teams 兩種模式的 apply/verify/冪等重跑皆綠，並實際端到端證明 Alertmanager 真的呼叫 proxy、proxy 真的轉換+轉發+把下游狀態碼原樣傳回（`https://httpbin.org/post` 作為安全的假 Teams 端點，不觸碰正式簽章密鑰）。實跑中發現並修好一個真 bug：receiver-mode 三態切換的「預設 null 模式」`set_fact` 成 YAML `null` 而非字串 `"null"`，導致不帶任何 `-e` 的預設路徑在全新主機上必掛 gate assert | sre |
| 2026-09-08 | v2.4 | 新增 §7d：commit 前 review 抓到 `alertmanager_forward_to_agent_controller` mirror（§7c 從未實測過的路徑）把 secret/URL 手寫內插進 YAML 字串、沒有跳脫；本機 Ansible 引擎重現＋新建 1 台 vm-target（`am-mirror-test`，事後已 teardown）端到端重現：secret 含特殊字元時容器真的 crash-loop（`yaml: ... did not find expected key`），改用 `\| to_json` 修好後重跑 `PLAY RECAP failed=0`、容器健康、渲染內容逐字元正確。同批也修正 `cmd/pilot/cmd` 因新增 Alertmanager 頂層選單項而位移、被新增前 top-menu 索引悄悄弄壞的 14 個既有 teatest/PTY 測試（`git stash` 驗證：這些測試在 main 上全綠，在本次工作樹上因索引位移而逾時失敗），以及兩個過期的 action 數量 golden test（105→106） | sre |
| 2026-09-23 | v2.5 | 新增 §7e：`prometheus_host_annotation_labels`（hosts.yml annotations → node/DCGM target labels，opt-in），兩台 vm-target 實測（generated inventory 路徑、fail-closed、L9 churn、rollback）；順手修好 `delegate_to` 對「存在但為空」的 `seaweedfs-s3` group 直接崩潰的既有 bug（prometheus/restic-backup/thanos-query） | pilot |
| 2026-09-23 | v2.6 | §7e 啟用步驟改用 `pilot edit`「Prometheus 主機註解 labels」選單與 `set_/delete_prometheus_annotation_label` actions（不再需要手改 group_vars） | pilot |
| 2026-10-12 | v2.7 | 新增 §7f：Sidecar `/prometheus:ro` 讓站台 block 從未上傳，改以 uid 65534 讀寫掛載；Prometheus 本機保留預設 24h；Compactor raw 30d / 5m 90d / 1h 90d；Query 啟用 auto-downsampling。三台 vm-target 實測修正前、全新安裝與升級三條路徑（candidate `0c2a8e2`） | pilot |
| 2026-10-12 | v2.8 | §7f（PR #39 review）：Compactor raw 保留改為 90d（raw 30d 會把從未降採樣的短命、停用、改 label 站台資料整段刪掉，`make thanos-retention-test` 在 CI 實跑 Compactor 鎖住）；`external_labels.site` 改用 JSON 字串渲染，`prometheus.md` C8/C22 只讀它（設了 `kind: snmp` profile 時舊 C22 的 selector 被 Thanos 拒絕）；查詢限制與上線步驟改寫；新增兩列 §9 坑。兩台 vm-target 實測（candidate `f4d4db9` 全新安裝、`1660889` 升級） | pilot |
