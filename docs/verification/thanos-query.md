# Verification Spec — thanos-query (central Thanos Query + Store Gateway + Compactor)

> 版本：v1.6（2026-12-17：新增 `thanos_s3_insecure`、`thanos_s3_ca_file`，kjelly/pilot#575；見 §1.5）
> 前一版 v1.5（2026-12-04：S3 別名也寫進 Store Gateway 與 Compactor 容器的 `/etc/hosts`，新增 C14 檢查 Compactor 容器自己讀得到 S3，見 §1.5、§6）
> 對齊規範：pilot 通用 container-backed 服務規範（比照 `seaweedfs-s3.md`/
> `keycloak.md` 的 docker container 模式）
> 維護者：sre

> 跟 `prometheus.md` 是一對「站台 / 中央」關係——本檔是**中央**彙總查詢
> 角色（`thanos-query` group，類比 `wazuh-manager`/`log-server`），
> `prometheus.md` 是**每個機房/站台**各自跑一份的角色（類比 `wazuh-fim`）。
> 跟既有的「central 是固定單一目標，agent 端填一個 `-e central_host` 變數」
> 模式方向相反：這裡是**中央主動找站台**——`thanos-query-apply.yml` 套用時
> 直接讀 Ansible inventory 的 `prometheus` group，自動組出每一站 Thanos
> Sidecar 的 StoreAPI 位址（`--store=<host>:10901`），不需要手動維護一份
> IP 清單變數。這是本專案目前唯一「中央自動探索多個站台」的角色；其餘
> central+agent 對子仍是「agent 端填中央 IP」的既有慣例。

## 1. 目標系統

| Hostname | Group         | Address | User | Port | IdentityFile |
|----------|---------------|---------|------|------|--------------|
| central  | thanos-query  |         |      |      |              |

> `thanos-query` group 是本檔預設目標。設計上只需要一台（跟 `wazuh-manager`/
> `log-server` 一樣是單一中央角色）。

## 1.5 依賴變數契約

在套用或驗證此主機時，Playbook 與變數參數必須嚴格遵守以下命名，禁止擅自縮寫或發明新變數：

| 變數名稱 | 說明/用途 | 是否必填 | 預設值 |
|---------|----------|---------|--------|
| `thanos_s3_target_host` | SeaweedFS S3 gateway（或其他 S3 endpoint）的 IP/FQDN；**必須跟 `prometheus.md` 那幾站指到同一個 S3 服務、同一個 bucket**，否則 Store Gateway 讀不到站台上傳的資料。套用時解析成 IP，pin 進主機 `/etc/hosts` 的 `thanos_s3_alias`，並以 `etc_hosts` 寫進 Store Gateway 與 Compactor 容器（見下方「別名與容器」） | 否（見下方 escape hatch） | 空字串 |
| `thanos_s3_alias` | 上面那個 IP 對應的別名；主機的 `/etc/hosts` 與 Store Gateway、Compactor 兩個容器的 `/etc/hosts` 都有這一筆 | 否 | `thanos-s3-backend` |
| `thanos_s3_port` | S3 gateway port | 否 | `8333` |
| `thanos_s3_bucket` | 存放 metrics TSDB blocks 的 bucket 名稱；**必須跟 `prometheus.md` 各站用同一個值** | 否 | `pilot-thanos-metrics` |
| `thanos_s3_endpoint` | 完整覆寫 S3 endpoint（`host:port`）。`host` 部分不是 `thanos_s3_alias` 時視為外部 S3：容器不加別名對應，行為與以前相同（主機 `/etc/hosts` 的 pin 仍照 `thanos_s3_target_host` 有沒有填處理） | 否 | `"{{ thanos_s3_alias }}:{{ thanos_s3_port }}"` |
| `thanos_s3_insecure` | `false` 時 Thanos 以 TLS 連 S3（objstore.yml 的 `insecure: false`）；預設 `true` = 明文 HTTP，與以前相同（kjelly/pilot#575）。只接受 `true`/`false`/`yes`/`no`/`on`/`off`/`1`/`0` 或不設定：空字串、null、拼錯的值在任何變更之前被拒絕，不會被當成 `false`。與 Sidecar（prometheus 角色）及 Store／Compactor（thanos-query 角色）必須相同 | 否 | `true` |
| `thanos_s3_ca_file` | 這台主機上的 CA bundle 路徑。必須是非空、含 `-----BEGIN CERTIFICATE-----` 的 PEM 一般檔案（symlink 會被跟隨，EL9 的系統 bundle 是 symlink；多張憑證串在同一檔可以；DER、空檔、目錄、指向不存在檔案或目錄的 symlink 在任何變更之前失敗，訊息列出主機與路徑）。只能和 `thanos_s3_insecure: false` 一起用；留空則移除先前安裝的 CA。pilot 複製到 `{{ thanos_config_dir }}/s3-ca/ca.crt`，以唯讀**目錄**掛進 Thanos 容器的 `/etc/thanos/s3-ca`，並在 objstore.yml 寫 `http_config.tls_config.ca_file`。**這個檔「取代」系統信任而非附加**（要同時信任公開 CA 與私有 CA，串成同一個檔）；server 只送 leaf 憑證時 bundle 要含 intermediate（只放 root 會得到 `x509: certificate signed by unknown authority`）。憑證通常只有 DNS 名稱 SAN，所以 `thanos_s3_endpoint` 要用主機名稱；用 IP 時 Thanos 回 `x509: cannot validate certificate for <IP> because it doesn't contain any IP SANs`，objstore 設定沒有開放 `server_name`；走 `thanos_s3_alias` 模式時憑證 SAN 要含 alias 名稱。容器內必須解析得到端點的主機名稱（前提，真實 DNS 名稱靠 Docker 繼承主機的 resolver）；不想依賴 DNS 時用 `thanos_s3_alias=<SAN 名稱>`、`thanos_s3_endpoint=<SAN 名稱>:<port>`、`thanos_s3_target_host=<IP>`。Thanos **只在啟動時讀 CA 檔**，而目錄掛載不在 `tasks/container-file-mount-drift.yml` 的檢查範圍，所以 CA 的 sha256 寫成 objstore.yml 的第一行註解（`# pilot: thanos S3 CA sha256 <hex>`；objstore.yml 不能加欄位，Thanos 嚴格解析）：CA 內容一變，objstore.yml 就換新內容與 inode，單檔掛載的 drift 檢查讓每個讀它的容器在這次或下一次套用重啟（包含同一台主機同時跑兩個角色的情況）。第一次升級套用時，因為新增的掛載，既有容器會被重建一次 | 否 | `""` |
| `thanos_aws_access_key_id` | S3 access key；必須跟各站 `prometheus.md` 用同一組憑證（同一個 SeaweedFS `s3.json` identity） | 是 | 無 |
| `thanos_aws_secret_access_key` | S3 secret key | 是 | 無 |
| `thanos_query_store_group` | 要自動探索的 Ansible inventory group 名稱（每個 host 視為一個站台，套用時讀 `hostvars[h].ansible_host` 組出 `--store=<ip>:10901`） | 否 | `prometheus` |
| `thanos_query_sidecar_grpc_port` | 各站 Thanos Sidecar 的 gRPC（StoreAPI）port | 否 | `10901` |
| `thanos_query_alias` | Query 容器在 Docker network 中宣告的服務別名；同機 Grafana 以此名稱連到容器 port 10902，重建時由 Docker DNS 更新 IP；自訂時 dashboard 必須使用相同 alias | 否 | `thanos-query-backend` |
| `thanos_compact_retention_raw` | Compactor 保留 raw（原始 scrape 解析度）資料的期限（`--retention.resolution-raw`）；必須大於 40h，否則 Compactor 拒絕啟動；不要短於 5m/1h（見下方說明） | 否 | `90d` |
| `thanos_compact_retention_5m` | Compactor 保留 5 分鐘降採樣資料的期限（`--retention.resolution-5m`）；必須大於 10d | 否 | `90d` |
| `thanos_compact_retention_1h` | Compactor 保留 1 小時降採樣資料的期限（`--retention.resolution-1h`） | 否 | `90d` |

> **別名與容器（kjelly/pilot#506）**：`thanos_s3_alias` 一開始只 pin 進**主機**的
> `/etc/hosts`，但 `pilot-thanos-store`、`pilot-thanos-compact` 是接在使用者自訂
> bridge `pilot-metrics` 上的容器，它們的名稱解析走 Docker 內建 DNS（`127.0.0.11`），
> 讀不到主機的 `/etc/hosts`。主機的 `/etc/resolv.conf` 若是 systemd-resolved 的
> stub（`127.0.0.53`），resolved 會替容器回答主機 `/etc/hosts` 的項目，所以預設的
> Ubuntu 看不出問題；主機的 `/etc/resolv.conf` 直接列出 nameserver 時（
> `freeipa-dns-client` 在 Debian/Ubuntu 會這樣覆寫它，EL 的 NetworkManager 也是），
> 容器內解析不到別名，Store Gateway 起不來、Compactor 一直重試。所以 playbook
> 把 `thanos_s3_alias` 解析出的 IP 同時用 `etc_hosts` 寫進這兩個容器；alias 模式的判斷是
> 「`thanos_s3_endpoint` 去掉 `:port` 之後等於 `thanos_s3_alias`」（先前用子字串比對，
> `my-thanos-s3-backend.example.com:443` 這種外部 FQDN 會被誤判成 alias 模式），
> 同一個判斷也用在「S3 destination must be resolvable」gate 與建立 bucket 的步驟。
> 解析出來不是 IP（inventory 的 `ansible_host` 是主機名稱）時 playbook 會在動任何容器之前
> 失敗並指名變數與別名。C8 與 C14 都是從容器內跑 `thanos tools bucket ls`，走的是容器
> 自己的名稱解析，所以主機本身解析得到別名不能讓它們通過。
>
> **`thanos_s3_target_host`/`thanos_s3_bucket` 跟 `prometheus.md` 共用同一組
> 變數名稱、同一個值**：這是刻意設計成一份 group_vars 契約可以同時套用給
> 兩邊角色（複製一份改 `-e`/host_vars 覆寫掉站台專屬的部份即可），而不是
> 各自發明一套命名，避免「central 填的 bucket 名跟站台不一致」這種只有跑到
> 全局查詢那一刻才會發現的隱性錯誤——見 §5 已知偏差。
>
> **raw 不能比降採樣資料先刪，`--query.auto-downsampling` 也要開**：Compactor
> 只把時間跨度至少 40 小時的 raw block 降採樣成 5m、跨度至少 10 天的 5m block
> 降採樣成 1h，看的是 block 涵蓋的時間長度，不是資料多舊。只跑了幾小時的站台、
> 停用或改了 site label 的站台最後一段不滿 40 小時的 block，永遠只有 raw；raw
> 一到期就整段刪除，沒有低解析度的副本。所以三個 `thanos_compact_retention_*`
> 預設都是 90 天，90 天內的資料都查得到原始解析度。降採樣仍然有用：大時間範圍
> 的查詢改讀 5m/1h block，讀的資料量少很多。
> `scripts/thanos-retention-behavior-test.sh` 用同一版 image 實際跑 Compactor
> 檢查這件事（`make thanos-retention-test`，CI 每次都跑）：45 天前只有 2 小時
> 資料的站台、停用站台最後一段的 block 都要留著，95 天前的 block 要被刪掉；
> raw 改回 30d 時這個測試會失敗。
>
> Store Gateway 只挑「解析度不粗於查詢的 `max_source_resolution`」的 block，
> 空缺只往**更細**的解析度補，不會退回更粗的；查詢沒帶這個參數時只讀 raw
> （Thanos v0.36.1 `pkg/store/bucket.go` `getFor`、`pkg/api/query/v1.go`
> `parseDownsamplingParamMillis`）。Thanos Query 帶
> `--query.auto-downsampling`：range query 沒帶參數時以 `step / 5` 當作
> `max_source_resolution`，大時間範圍的圖表才會用到降採樣資料；操作者把 raw
> 調短時，raw 刪除後的時段也只有這樣才查得到。2026-10-12 在本機用 45 天的合成
> 資料、同一版 image 實測：
> - 不帶參數時，只剩降採樣資料的時段（raw 已刪）查詢結果是 0 點；
> - 開啟 auto-downsampling 後，同一時段 step 2h 的查詢由 5m block 回應；
> - instant query 不受影響，仍只讀 raw。
>
> 如果把 `thanos_compact_retention_raw` 調短（例如省 object storage 用量）：
> raw 刪除後的時段只在 step 夠大（`step / 5 ≥ 5m`，即 step ≥ 25 分鐘）時查得到，
> 放大到幾小時會是空白，instant query 與 alert rule 查不到，`rate(x[5m])` 這種
> 視窗小於兩個降採樣間隔的運算也是空的；上面說的短命站台與停用站台最後一段
> 資料會直接消失。
>
> **`thanos_query_store_group` 預設抓 `prometheus` group、不是寫死的 IP
> 清單**：套用時如果這個 group 是空的（`prometheus` 角色都還沒部署），
> playbook 仍會正常起 Thanos Query（只是 `--store` 清單只剩 Store
> Gateway 自己），C9（發現 StoreAPI up）跟 C10（全局查詢帶 site label）
> 在這個情境下预期 fail——不是 bug，是「站台還沒接上」的正常狀態，等
> 至少一個 `prometheus` 角色套用完、重新套用本 playbook 即可補上。

## 2. Checklist

| ID  | Category      | Check                                                            | Expected | Command |
|-----|---------------|-------------------------------------------------------------------|----------|---------|
| C1  | docker        | `pilot-thanos-query` container 存在且 running                      | ~pilot-thanos-query | docker ps --no-trunc 2>/dev/null | grep -m1 -oE 'pilot-thanos-query' | head -n1 |
| C2  | docker        | `pilot-thanos-store` container 存在且 running                      | ~pilot-thanos-store | docker ps --no-trunc 2>/dev/null | grep -m1 -oE 'pilot-thanos-store' | head -n1 |
| C3  | docker        | `pilot-thanos-compact` container 存在且 running                    | ~pilot-thanos-compact | docker ps --no-trunc 2>/dev/null | grep -m1 -oE 'pilot-thanos-compact' | head -n1 |
| C4  | http          | Thanos Query `/-/healthy`（10912）回 200                          | ~200 | curl -fsS -o /dev/null -w '%{http_code}' http://127.0.0.1:10912/-/healthy |
| C5  | http          | Thanos Query `/-/ready`（10912）回 200                            | ~200 | curl -fsS -o /dev/null -w '%{http_code}' http://127.0.0.1:10912/-/ready |
| C6  | http          | Thanos Store Gateway `/-/healthy`（10904）回 200                  | ~200 | curl -fsS -o /dev/null -w '%{http_code}' http://127.0.0.1:10904/-/healthy |
| C7  | http          | Thanos Compactor `/-/healthy`（10905）回 200                      | ~200 | curl -fsS -o /dev/null -w '%{http_code}' http://127.0.0.1:10905/-/healthy |
| C8  | object-storage | Thanos Store Gateway 可讀取 object storage bucket（在 `pilot-thanos-store` 容器內跑 `thanos tools bucket ls`，走容器自己的名稱解析） | 0 | sh -c 'docker exec pilot-thanos-store thanos tools bucket ls --objstore.config-file=/etc/thanos/objstore.yml >/dev/null 2>&1' |
| C9  | discovery     | Thanos Query 至少發現一個站台的 Thanos Sidecar（`sidecar` StoreAPI group）| 0 | sh -c 'curl -fsS http://127.0.0.1:10912/api/v1/stores | grep -q "\"sidecar\":\["' |
| C10 | query         | 全局查詢結果帶有 `site` label（證明跨站資料真的被彙總，不是只查中心自己） | 0 | sh -c 'curl -fsS "http://127.0.0.1:10912/api/v1/query?query=up" | grep -q "\"site\""' |
| C11 | config        | 執行中的 `pilot-thanos-compact` 對 raw、5m、1h 三種解析度都設了非零的保留期限（`--retention.resolution-*`） | 0 | sh -c 'a=$(docker inspect pilot-thanos-compact) || exit 1; for r in raw 5m 1h; do printf "%s\n" "$a" | grep -qE "\"--retention\.resolution-$r=[1-9][0-9a-z]*\"" || exit 1; done' |
| C12 | config        | 執行中的 `pilot-thanos-query` 帶 `--query.auto-downsampling`（不帶參數的 range query 才查得到 raw 刪除後的降採樣資料） | 0 | sh -c 'docker inspect pilot-thanos-query | grep -qF "\"--query.auto-downsampling\""' |
| C13 | object-storage | Thanos Store Gateway 已從 object storage 載入至少一個 block（`thanos_bucket_store_blocks_loaded` > 0） | 0 | sh -c 'm=$(curl -fsS http://127.0.0.1:10904/metrics) && printf "%s\n" "$m" | grep -qE "^thanos_bucket_store_blocks_loaded [1-9]"' |
| C14 | object-storage | Thanos Compactor 可讀取 object storage bucket（在 `pilot-thanos-compact` 容器內跑 `thanos tools bucket ls`；Compactor 解析不到 S3 別名時 C3/C7 仍可能 pass，它只是一直重試） | 0 | sh -c 'docker exec pilot-thanos-compact thanos tools bucket ls --objstore.config-file=/etc/thanos/objstore.yml >/dev/null 2>&1' |

> C9/C10 需要至少一個 `prometheus` 角色已經套用完成才會 pass；純中央
> 單獨套用時這兩行預期 fail，屬正常狀態（見 §1.5、§5）。
> C10 不檢查 site label 的**值**（值是部署時才知道的站名，spec 的
> Command/Expected 欄位是固定字串、不能內插），只檢查全局查詢結果**帶有
> 這個 label key**——證明「這筆資料是透過 Thanos 的跨站 label 機制查出來
> 的」，而不是 Thanos Query 自己開一個沒有意義的空查詢。

## 3. 證據收集

- 工具：`pilot verify docs/verification/thanos-query.md -i <inventory> -l thanos-query`
- 輸出格式：`.verification/thanos-query-<UTC>.{ndjson,md}`
- 預期 row 數：14
- Sanitized 摘要：`docs/evidence/thanos-long-term-retention/2026-10-12-1660889.md`
  （2026-10-12，candidate `f4d4db9` 全新安裝、`1660889` 升級，tree 見該檔；真實
  vm-target，raw/5m/1h 都 90d：兩個 candidate 都 `pass=13 fail=0`，冪等重跑
  `changed=0`。保留期限與降採樣需要數十天資料，VM 上未觀察，由
  `make thanos-retention-test` 以同版本 image 實跑 Compactor 涵蓋：raw 30d 時短命、
  停用、改 label 的站台資料都被刪掉，90d 時全部保留，見該檔 §1）。修正前
  C1–C10 PASS、C11–C13 FAIL 的重現，以及經 Store Gateway 查到不在 Query endpoint
  清單上的站台資料，見 `docs/evidence/thanos-long-term-retention/2026-10-12-0c2a8e2.md`

## 4. PASS / FAIL 規則

- C1–C14 全部 `status=pass` → **PASS**：中央 Thanos Query 已就緒，至少一個站台的資料已經可以被全局查詢查到，Store Gateway 已載入站台上傳的歷史 block，Store Gateway 與 Compactor 的容器都連得到 object storage，保留期限與降採樣查詢都已生效
- C1–C8、C11、C12、C14 pass 但 C9/C10/C13 fail → 中央本身健康，只是還沒有任何站台接上或上傳過 block（見 §1.5、§5）——不算全局查詢功能損壞，但也不能算「全局查詢已驗證」
- 任一 C1–C8、C11、C12、C14 fail → **FAIL**，常見修法：
  - C1–C3 fail → container 沒起；`docker ps -a` / `docker logs pilot-thanos-query` / `pilot-thanos-store` / `pilot-thanos-compact`
  - C4/C5 fail → Query 啟動參數有誤（例如 `--store` 清單語法錯）；`docker logs pilot-thanos-query`
  - C6/C7 fail → Store/Compact 連不到 object storage；檢查 objstore 設定與憑證
  - C8 fail → S3 憑證/bucket 有誤，或 bucket 尚未預先建立
  - C14 fail（C8 pass）→ Compactor 容器解析不到 S3 別名或連不上：`docker exec pilot-thanos-compact cat /etc/hosts` 應有 `thanos_s3_alias` 對應的 IP，沒有時重跑 apply（容器是在加入 `etc_hosts` 之前建立的，apply 會重建它）；有的話看 `docker logs pilot-thanos-compact`。C8 與 C14 都 fail 時先查 S3 憑證/bucket
  - C9 fail → 檢查 inventory 的 `prometheus` group 是否為空、各站 Thanos Sidecar 的 10901 是否對中央開放（防火牆/security group）
  - C10 fail → C9 若已 pass，通常是站台的 `prometheus_site_label` 沒設好（見 `prometheus.md` C8），或兩邊 `thanos_s3_bucket` 不一致
  - C11 fail → Compactor 沒帶保留期限，或某個 `thanos_compact_retention_*` 被設成 `0d`（永久保存）；`docker inspect pilot-thanos-compact` 看實際參數。Compactor 拒絕啟動時（raw ≤ 40h 或 5m ≤ 10d）C3/C7 也會 fail，`docker logs pilot-thanos-compact` 會說明
  - C12 fail → Query 沒帶 `--query.auto-downsampling`；Grafana 查不到 raw 保留期限之前的資料
  - C13 fail → 先看各站 `prometheus.md` C21/C22（Sidecar 有沒有真的上傳）；站台已有 block 時，檢查兩邊 `thanos_s3_bucket` 是否一致、`docker logs pilot-thanos-store`

## 5. 例外與已知偏差

| ID | 例外內容 | 適用環境 | 期限 |
|----|---------|---------|------|
| C9, C10 | `prometheus` group 尚無任何主機套用完成時，這兩行預期 fail | 站台尚未部署的環境 | 直到至少一站 `prometheus.md` PASS 為止 |
| C13 | 站台的第一個 block 要在 Prometheus 啟動後大約 3 小時才會上傳（見 `prometheus.md` §5 C22），Store Gateway 預設每 15 分鐘同步一次 bucket（`--sync-block-duration=15m`）；全新環境在這之前本行預期 fail | 剛部署、站台尚未上傳任何 block 的環境 | 直到至少一站 `prometheus.md` C22 PASS 為止 |
| C8, C14 | SeaweedFS 不會自動生出不存在的 bucket，套用前需手動 `weed shell` 建好 `thanos_s3_bucket`（跟 `restic-backup.md` §5 Bug 5 同一個坑） | SeaweedFS 目的地 | 無（預建 bucket 是常態操作） |

## 6. 變更紀錄

| 日期 | 版本 | 變更 | 變更者 |
|------|------|------|--------|
| 2026-07-06 | v1.0 | 初版 | sre |
| 2026-07-17 | v1.1 | 修正 C4/C5/C9/C10：`thanos-query-apply.yml` 的 `thanos_query_http_port` 早已預設改成 `10912`（避開跟站台 Thanos Sidecar 的 10902 collide），本規格的 checklist command 沒跟著更新，導致這 4 條在真實環境上必定 fail（`curl` 打 10902 拿到 000/connection refused）。`docs/runbooks/metrics-alerting.md` 整併重測時發現。若套用時有覆寫 `-e thanos_query_http_port=<其他值>`，這 4 條也要跟著改 | sre |
| 2026-08-28 | v1.2 | Detection Engine Stage A-0（見 `docs/superpowers/specs/2026-08-28-detection-engine-spec.md` §9/§57）：`contracts/thanos-query.yaml` 的 `query` endpoint 一直沒跟著 v1.1 這次修正同步，仍宣告 port `10902`（跟本檔實際驗證的 `10912` 不一致，一個下游 consumer contract 若照著 `contracts/thanos-query.yaml` 綁定會連錯 port）；已修正成 `10912` 並補上 `internal/spec/thanos_query_regression_test.go` 的 `TestRegression_ThanosQueryContractQueryEndpointIs10912` 鎖住。本檔 checklist 本身不變 | sre |
| 2026-10-12 | v1.3 | 新增 C11–C13 與 `thanos_compact_retention_raw`/`_5m`/`_1h`（預設 30d/90d/90d），Query 啟用 `--query.auto-downsampling`。需求是保存 90 天的資料、越舊的解析度可以越低。原本 Compactor 沒有保留期限（永久保存），而且各站 Sidecar 從未上傳成功（見 `prometheus.md` v1.6），Store Gateway 載入 0 個 block，C8 只檢查讀得到 bucket 所以沒抓到；C13 改為檢查 Store 真的載入了 block。分層保留只靠 Compactor 不夠：查詢沒帶 `max_source_resolution` 時只讀 raw，raw 刪除後的時段會是空的（本機實測，見 §1.5），所以 Query 必須開 auto-downsampling | pilot |
| 2026-10-12 | v1.4 | `thanos_compact_retention_raw` 預設由 `30d` 改為 `90d`，與 5m/1h 相同。PR #39 review 用同版本 image 重現：Compactor 只降採樣跨度至少 40h 的 raw block，45 天前只有 2 小時資料的 block 在 raw 30d 下被標記刪除，沒有 5m/1h 副本；停用或改 site label 的站台最後一段也一樣。新增 `scripts/thanos-retention-behavior-test.sh`（`make thanos-retention-test`，CI 每次都跑）實際跑 Compactor 檢查短命站台與停用／改名站台最後一段的 block 都留著、95 天前的 block 被刪除；regression test 鎖住 raw 不短於 5m/1h | pilot |
| 2026-12-04 | v1.5 | kjelly/pilot#506：`thanos_s3_alias` 只 pin 進主機 `/etc/hosts`，接在 `pilot-metrics` 上的 Store Gateway、Compactor 容器用 Docker 內建 DNS，讀不到主機的 `/etc/hosts`；主機 `/etc/resolv.conf` 直接列 nameserver 時（freeipa-dns-client 在 Debian/Ubuntu 會這樣設，EL 由 NetworkManager 管理）容器內解析不到別名，Compactor 一直重試、Store Gateway 退出，而 C3/C6/C7 只看容器在跑與 HTTP health，抓不到。playbook 改把別名解析出的 IP 以 `etc_hosts` 寫進兩個容器（外部 endpoint 不變），alias 模式由一個判斷決定（`thanos_s3_endpoint` 去掉 `:port` 後等於 `thanos_s3_alias`，取代子字串比對）；新增 C14（Compactor 容器內 `thanos tools bucket ls`，與 C8 對稱），C8 的說明改寫成容器內解析。既有 row 的 Command/Expected 不變 | pilot |
| 2026-12-17 | v1.6 | kjelly/pilot#575：Thanos 對 S3 一律寫死 `insecure: true`，無法接只提供 TLS 的物件儲存，也無法信任私有 CA。新增 `thanos_s3_insecure`（預設 `true`，行為與以前相同；只接受布林字樣或不設，空字串、null、拼錯的值被拒絕）與 `thanos_s3_ca_file`（主機上的 CA bundle），`prometheus` 與 `thanos-query` 角色處理方式逐字相同。CA 複製到 `{{ thanos_config_dir }}/s3-ca/ca.crt`，以唯讀**目錄**掛進 Sidecar、Store、Compactor；Thanos 只在啟動時讀 CA，而目錄掛載不在 mount-drift 檢查範圍，所以 CA 的 sha256 另外寫成 objstore.yml 的第一行註解（單檔掛載，drift 檢查涵蓋；沒設 CA 時 objstore.yml 與以前逐位元相同），CA 輪替因此會讓每個讀 objstore.yml 的容器重啟，包含同機跑兩個角色、或某次 `--tags` 漏掉重啟的情況。閘門（`always`）：`thanos_s3_ca_file` 需要 `thanos_s3_insecure: false`；檔案（跟隨 symlink）必須存在、是一般檔案、非空且含 PEM 憑證；`--check` 預覽時「檔案尚不存在」視為由先前的 playbook 產生（site.yml 中 freeipa-client 在前）而略過，其餘情況與真正執行相同，真正執行一律 fail closed；失敗訊息列出主機與路徑。未設定 CA 時移除先前安裝的 CA，`s3-ca` 目錄一律存在，所以開關 CA 不改變容器的 volumes。與 #506 的別名 pin 不衝突；憑證 SAN 通常只有主機名稱，`thanos_s3_endpoint` 要用主機名稱（見 §1.5 `thanos_s3_ca_file` 列的限制：`ca_file` 取代系統信任、bundle 要含 intermediate、容器內要解析得到端點名稱）。測試 `internal/spec/thanos_objstore_tls_regression_test.go`、`thanos_objstore_tls_ca_regression_test.go`（閘門矩陣含 check-mode、symlink、PEM/DER、布林字樣、指紋與同機兩角色輪替、對真實 Docker 與 Thanos image 的重啟測試）與全 repo lint `directory_bind_mount_regression_test.go`。實跑：對全新 vm-target（只提供 TLS 的 SeaweedFS、私有 CA 鏈）的完整鏈 L1、L3、L4、L5、L6 與失敗 arm（缺 CA 路徑、錯誤 CA、IP 端點、明文 HTTP、同機兩角色的 CA 輪替、跳過容器步驟的 run 之後的完整 run）的結果、涵蓋範圍與未涵蓋項目見 [`docs/evidence/thanos-s3-tls/LATEST.md`](../evidence/thanos-s3-tls/LATEST.md)；Thanos 端 `ca_file` 只在啟動時讀取、取代系統信任、不接受沒有 IP SAN 的 IP 端點，都已以 thanosio/thanos v0.36.1 與 SeaweedFS 4.37 實測。 | pilot |
