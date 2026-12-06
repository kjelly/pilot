# Runbook — `seaweedfs-s3` (SeaweedFS S3-compatible object storage gateway)

> Status: **seaweedfs-s3.md 7/7 PASS on VM `s3` (192.168.123.2)**, idempotency
> confirmed (`pilot vm-target test` — apply → verify → re-apply changed=0).
> Single `chrislusf/seaweedfs:4.37` docker container running `weed server -s3`
> (master + volume + filer + S3 gateway in one process).

> 撰寫日期：2026-07-04 (UTC)
> 對齊規範：見 `docs/verification/seaweedfs-s3.md`
> 維護者：sre

---

## 0. 一句話目標

> 起一個 `weed server -s3` docker container，四個子服務（master 9333 /
> volume 8080 / filer 8888 / S3 API 8333）全部 `/healthz` 200，並用**沒有簽章**
> 的 path-style `curl PUT`/`GET` 證明 S3 API 真的可以寫入/讀回檔案——不需要
> `aws` CLI、不需要在 spec 裡放任何 access key / secret key。

---

## 0.5 事實快照（2026-07-04T12:06 — 7/7 PASS，idempotency 已驗證）

```bash
$ go run ./cmd/pilot vm-target list
NAME              STATUS   IP             VCPU  MEM(MiB)  DISK(GiB)  CREATED
s3                running  192.168.123.2  2     2048      30         2026-07-04

$ go run ./cmd/pilot vm-target show-inventory --name s3 | grep "^    [a-z]"
    s3:
    seaweedfs-s3:

$ go run ./cmd/pilot spec docs/verification/seaweedfs-s3.md --lint
spec Verification Spec — seaweedfs-s3 (SeaweedFS S3-compatible object storage gateway): 7 rows, 0 findings (0 errors)

$ go test -count=1 -run TestRegression_SeaweedfsS3Spec ./internal/spec/ -v
--- PASS: TestRegression_SeaweedfsS3Spec (0.01s)
ok  	github.com/anomalyco/pilot/internal/spec	0.080s
```

VM `s3` 只有兩個 host alias（`s3` 本體 + `seaweedfs-s3` sibling），跟
`docs/verification/seaweedfs-s3.md` §1 的 Targets table 一致 — 用
`-e target_group=seaweedfs-s3` 對到這台。

### 0.5.1 實際 end-to-end 結果（`pilot vm-target test` 一次跑完 apply → verify → idempotency）

> 2026-07-17：docker preflight 改用獨立的 `playbooks/apply/docker-apply.yml`
> （原本是 `core-infra-provider-apply.yml -e infra_role=docker`），見
> `docs/runbooks/docker.md`；任務內容不變。

```bash
# 前置：docker engine role（沒有的話 community.docker.docker_container 會直接失敗）
$ go run ./cmd/pilot vm-target run --name s3 \
      playbooks/apply/docker-apply.yml \
      -e target_group=seaweedfs-s3
PLAY RECAP *********************************************************************
seaweedfs-s3               : ok=5   changed=2   unreachable=0   failed=0   skipped=2
#   - apt install docker.io
#   - docker service enable+start

# 一次跑完：L1 語法檢查 → snapshot → apply → verify → 再 apply 驗 idempotency
$ go run ./cmd/pilot vm-target test --name s3 \
      --playbook playbooks/apply/seaweedfs-s3-apply.yml \
      --spec docs/verification/seaweedfs-s3.md \
      --verify-timeout 40 \
      -- -e target_group=seaweedfs-s3

=== [Step 3/5] L4 Apply Playbook ===
PLAY RECAP *********************************************************************
seaweedfs-s3               : ok=9   changed=4   unreachable=0   failed=0   skipped=2
#   - mkdir /var/lib/pilot/seaweedfs (owner 1000:1000 — see §5)
#   - write /etc/pilot/seaweedfs-s3-check.txt
#   - docker run pilot-seaweedfs (server -s3 mode)
#   - weed shell: s3.bucket.create -name pilot-s3-smoke

=== [Step 4/5] L5 Verification Spec ===
✔ NDJSON:   .verification/seaweedfs-s3-20260704-120607.ndjson
✔ Report:   .verification/seaweedfs-s3-20260704-120607.md
verdict: **PASS**  (pass=7 fail=0 skip=0)

=== [Step 5/5] L6 Idempotency Check ===
PLAY RECAP *********************************************************************
seaweedfs-s3               : ok=8   changed=0   unreachable=0   failed=0   skipped=3
✓ Idempotency check passed (changed=0)
🎉 ALL TESTS PASSED SUCCESSFULLY!
```

最新 .verification 報告全文：

```
| ID | Status | Detail |
|----|--------|--------|
| C1 | pass | rc=0 matches expected 0 |
| C2 | pass | stdout contains "200" |
| C3 | pass | stdout contains "200" |
| C4 | pass | stdout contains "200" |
| C5 | pass | stdout contains "200" |
| C6 | pass | stdout contains "200" |
| C7 | pass | stdout contains "pilot-s3-smoke-check" |
```

---

## 1. 為什麼選這個設計（單一 container、匿名 S3）

### 1.1 單一 `weed server -s3` container，而不是 4 個獨立 container

SeaweedFS 官方支援 master / volume / filer / s3 各自獨立起（見
`docker/seaweedfs-compose.yml`），但那是給多機 cluster 用的拓樸。單機
sandbox 用 `weed server -s3` 一個 process 全包，跟 `keycloak-apply.yml`
單一 `pilot-keycloak` container 的簡化哲學一致——複雜度留給要真的 scale-out
的人。

### 1.2 預設匿名 S3（不掛 `-s3.config`）

實測 SeaweedFS 原始碼（`weed/s3api/auth_credentials.go`）：沒有 `-s3.config`
時「沒有 config file、沒有 identities」是官方定義的 **allow-all 匿名模式**
——連 `Authorization` header 都不用帶。這讓 spec C6/C7 可以用純 `curl`
做真正的 S3 讀寫驗證，不必在 spec 裡放 access key / secret key
（AGENTS.md 禁止密碼/token 進 spec），也不需要額外裝 `aws` CLI
（Ubuntu 24.04 `noble` 的 universe repo 其實**沒有** `awscli` 這個 apt
套件了——這是實測過程中撞到的第一個坑，見 §5）。

生產環境要開 identity 認證，走 `-e seaweedfs_s3_config_path=<s3.json>`；
apply playbook 對 `stage=prod` 有 `assert` 擋著，沒帶這個變數不給跑（見
`seaweedfs-s3-apply.yml` 的 `Gate: prod must not run with anonymous S3 access`）。
一旦掛上 identity 檔，C6/C7 這兩條匿名 smoke-test row 會因 403 fail——
這是**預期**行為，不是 regression（見 spec §5 已知偏差）。

### 1.3 S3 identity 從 restic-backup member 衍生（kjelly/pilot#473 PR 2）

`seaweedfs-s3-apply.yml` 讀 `restic-backup` group 每個 member 自己的 `restic_s3_prefix`、`restic_s3_bucket`、
`restic_aws_access_key_id`／`secret`，決定 `s3.json` 的內容（與 `restic-backup`、`restic-maintenance` 共用同一份計算，
`playbooks/apply/tasks/restic-repositories.yml`）：

- **legacy（預設）**：所有使用這台 S3 的 member 只有一組 key、repository 都在 bucket 根目錄 → 單一 `pilot` identity
  （Admin／Read／Write），內容與 v1.1 逐 byte 相同，沒有行為變更。
- **per-repository**：有 member 設了 `restic_s3_prefix`，或有 member 用不同的 key → 每把 key 一個 identity，名稱是
  `restic-<key 的 sha256 前 8 碼>`（名稱不含 key），actions 只有 `Read`／`Write`／`List`，限定在該 key 的 member 的
  `<bucket>`（bucket 根目錄的 repository）或 `<bucket>/<prefix>/*`，**沒有 Admin**。各 member 需要的 bucket 也由這個 playbook 建立。
  SeaweedFS 4.37 實測：`Read|Write|List:<bucket>/<prefix>/*` 能限定在 prefix 內，對鄰居 prefix 的請求回 `Access Denied`
  （restic 輸出見 `internal/spec/testdata/restic-s3-isolation/`），restic 不需要 Admin。
- **per-repository 模式不能與其他 S3 使用者共存**：Prometheus／thanos-query（`thanos_aws_*`，bucket `pilot-thanos-metrics`）在 legacy 模式
  靠同一個 `pilot` identity 讀寫；per-repository 的 `s3.json` 沒有它，gateway 重啟後它們全部 `Access Denied`，而 apply 是綠的（bucket 由
  `weed shell` 建立，不經 identity）。所以只要 per-repository 模式下有其他服務在用這台 S3（登記表見
  `playbooks/apply/tasks/seaweedfs-s3-consumers.yml`），apply 在寫入任何檔案之前就 `FATAL(seaweedfs_s3_unmanaged_consumer)`，
  訊息只列 `主機 (group)`。沒有 prefix 但有多把 key 的 inventory（原本是 legacy）也一樣。legacy 模式完全不受影響。
  走 alias 的 Prometheus／thanos-query 一律視為這台的使用者（不看 `thanos_s3_target_host`，因為 target 可以是這台的任何名稱）；endpoint 則與這台的
  所有名稱比對：inventory 對這台的稱呼（inventory 名稱、`ansible_host`、`ipa_client_fqdn`、`<名稱>.<freeipa_domain>`）加上 apply 當下向主機
  **重讀**的 FQDN、短名與所有 IPv4／IPv6 位址（`ansible.builtin.setup`，不讀 `gathering = smart` 的一小時 fact 快取：快取之後才出現的位址不會讓
  consumer 被放行而失去存取）；重讀不到任何位址時 `FATAL(seaweedfs_s3_server_names_unreadable)`。endpoint 是 loopback 而 consumer 就是這台機器也算。做法：拿掉 prefix 並讓所有 restic member 共用一把 key，**再給這台 S3 主機自己的 `restic_aws_*`**（pilot 已經寫過 per-repository 檔案時，只拿掉 prefix 會因為黏著規則留在 per-repository，見下一點），或刪掉檔案並取消設定 `seaweedfs_s3_config_path`（匿名，是刻意的選擇），或把那些服務改成
  非 alias 的外部 endpoint 指到另一台 S3。minimal PoC 與多台 S3 的 inventory 在 per-repository 模式下因此不能讓 Prometheus／Thanos 走 alias。
- **只有「用這台 gateway」的 member 才在這台得到 identity**：每個自建 member 用哪一台 seaweedfs-s3 由
  `restic_repo_members.store_host`（`tasks/restic-repositories.yml` 唯一的解析器）決定：沒有 `restic_s3_target_host` 時是第一台，有的話是名稱之一
  等於它的那台。指到另一台 gateway 的 member，它的 key／scope／bucket 不會寫進這台的 `s3.json`，也不會讓這台改成 per-repository 模式。
  per-repository 模式下說不出是哪一台的 member（target 不是任何一台的名稱，或是兩台的名稱）`FATAL(seaweedfs_s3_member_unresolved)`；
  解析到另一台、但 target 同時是這台此刻的位址 `FATAL(seaweedfs_s3_member_ambiguous)`。legacy 模式不評估這些，`s3.json` 與重啟行為不變。
  未涵蓋：restic-backup 的 Step 2b 把 bucket 建在 `groups['seaweedfs-s3'][0]`，不看 `store_host`。
- **誰擁有這個檔案：標記 identity 與黏著（merge-gate round 4）**：per-repository 的 `s3.json` 最後一個 identity 是**標記**
  （play var `seaweedfs_s3_managed_marker`，預設 `pilot-per-repository`），沒有 credential、沒有 action，不授權任何人，只是讓驗證保持開著
  （SeaweedFS 4.37 實測：`identities` 為空會關掉驗證，變成匿名；沒有 credential 且 actions 為空的 identity 則是驗證開著、每把 key 都被拒）並讓下一次執行
  認得這個檔案是 pilot 寫的。這台 S3 主機自己沒有 `restic_aws_*`、而檔案含標記時，最後一個 prefix 或最後一個 member 離開 inventory 後，
  模式**維持 per-repository**：沒有 member 時檔案只剩標記（所有 credential 被撤銷，gateway 重啟後生效）；只剩一把共用 key 時，檔案是那把 key 的根目錄範圍
  identity。以前這時模式掉回 legacy、什麼都不渲染，被移走的 identity 仍然有效，而且沒設路徑時容器會被重建成沒有 `-s3.config`（匿名）。
  apply 會輸出 `WARN(seaweedfs_s3_per_repository_kept)`（說明原因與交還方式，不含 key）。判斷只看檔案內容（唯讀，`--check` 與 `--tags` 也會跑）：
  **黏著規則不會接管、也不解析手寫的 `s3.json`（沒有標記）**（沒有 member 需要 per-repository identity、這台也沒有自己的 `restic_aws_*` 時原樣不動；member 帶 prefix 或用不同 key 時，那個路徑本來就由 per-repository 渲染寫入（PR 2 既有設計））；含標記卻不是合法 JSON 的檔案 `FATAL(seaweedfs_s3_file_unreadable)`（只印原因，不印內容；訊息建議的「move it away」只有在有 member 需要 per-repository identity 或這台有自己的 `restic_aws_*` 時才會重新渲染，否則 pilot 什麼都不渲染、路徑沒設時容器會變成沒有 `-s3.config`（匿名），所以先修檔案）。`restic_aws_*` 定義成空字串現在視為沒有 credential（以前 legacy 會渲染出 accessKey 為空的檔案）；這不是支援的用法（contract 要求這兩個變數有值）。
  **交還給 legacy**：給這台 S3 主機自己的 `restic_aws_access_key_id`／`restic_aws_secret_access_key`，下一次 apply 渲染 legacy 的單一 `pilot` identity
  （標記消失）；或刪掉檔案並取消設定 `seaweedfs_s3_config_path`（匿名，是刻意的選擇）。把標記手動複製進別的檔案，等於把它交給 pilot 管。
  未涵蓋：舊模式下 S3 主機自己的 key 被拿掉（base 就有）、檔案已掛進容器但磁碟上的檔案不見。
- 同一把 key 用在不同的 repository：identity 是它們的聯集，apply 輸出 `WARN(restic_shared_key_across_repositories)`。
- **大小寫與 alias 字串**：S3 的 key 分大小寫，所以只差大小寫的兩個 prefix（`Data` 與 `data`）是兩個 repository，只差大小寫的兩個
  access key id（`AbC` 與 `abc`）是兩個 identity；它們各自有自己的 scope 與 action，不會被收斂成一個。prefix 或 bucket 剛好寫成 alias 字串
  （`s3-backup-server`）或這台的位址，是資料，不會被當成 alias 改寫。repository 的 host 轉小寫（外部 URL 也是）；規則與測試見
  `docs/runbooks/restic-backup.md` §5.2 與 AGENTS.md §4.5 第 20 點。
- `s3.json` 內容改變（新增、移除成員或換 key，包含從 legacy 搬到 per-repository 而移除 Admin identity）會重啟 S3 gateway，
  因為 SeaweedFS 只在啟動時讀它；撤銷因此在重啟後生效。

---

## 2. Pipeline（apply 順序）

```bash
# 0. Lint
go run ./cmd/pilot spec docs/verification/seaweedfs-s3.md --lint

# 1. （此步驟已棄用 2026-07-17）不再產生 playbooks/verify/seaweedfs-s3.yml——
#    驗收由後面的 `pilot verify`/`vm-target test` 直接吃 spec 執行

# 2. 確認 VM inventory 跟 spec 對齊
go run ./cmd/pilot vm-target show-inventory --name s3 | grep "^    [a-z]"
# 預期：s3 / seaweedfs-s3 都要在

# 3. Docker role（先行依賴；2026-07-17 起獨立 playbook）
go run ./cmd/pilot vm-target run --name s3 \
    playbooks/apply/docker-apply.yml \
    -e target_group=seaweedfs-s3

# 4. SeaweedFS S3 role
go run ./cmd/pilot vm-target run --name s3 \
    playbooks/apply/seaweedfs-s3-apply.yml \
    -e target_group=seaweedfs-s3

# 5. Verify
go run ./cmd/pilot vm-target verify --name s3 \
    docs/verification/seaweedfs-s3.md
# verdict: **PASS**  (pass=7 fail=0 skip=0)
```

或直接用 `pilot vm-target test` 一次跑完 3 段（見 §0.5.1）。

---

## 3. Spec 對齊

| Spec ID | Apply task                                                              | 備註 |
|---------|--------------------------------------------------------------------------|------|
| C1      | `community.docker.docker_container: name=pilot-seaweedfs, state=started` | 容器內 `weed server` process → host `pidof weed` rc=0 |
| C2      | `-p 9333:9333`（master HTTP，`weed server` 預設值）                        | `curl :9333/healthz` → 200 |
| C3      | `-p 8080:8080`（volume HTTP，預設值）                                      | `curl :8080/healthz` → 200 |
| C4      | `-p 8888:8888`（filer HTTP；`-s3` 隱含開 filer）                            | `curl :8888/healthz` → 200 |
| C5      | `-p 8333:8333`（S3 API，預設值）+ apply 內建 30×2s readiness poll           | `curl :8333/healthz` → 200 |
| C6      | `weed shell: s3.bucket.create -name pilot-s3-smoke`                       | 匿名 `curl -X PUT` 寫入 `/pilot-s3-smoke/healthcheck.txt` → 200 |
| C7      | 同上（讀取同一個 bucket/key）                                              | 匿名 `curl GET` 內容吻合 `/etc/pilot/seaweedfs-s3-check.txt` |

四個 `/healthz` 是 SeaweedFS 原始碼裡四個子服務都各自註冊的**同名** route
（`weed/server/master_server.go` L172-173、`filer_server.go` L253-254、
`volume_server_handlers.go` L143、`weed/s3api/s3api_server.go` L738-739）——
比一開始猜測性想用的 `/cluster/status`（master 實際上**沒有**這個 route）
更可靠，寫 spec 前已用 `vm-target exec` 逐一 curl 確認過（見 §0.5.1）。

---

## 4. Rollback / 還原

- Container：`docker rm -f pilot-seaweedfs` 後重跑 `seaweedfs-s3-apply.yml`
- Data dir：`/var/lib/pilot/seaweedfs/`（bind mount）在 container 刪除後仍保留
- 完整 reset：`go run ./cmd/pilot vm-target rollback --name s3 --tag pre-apply`
  （或 `pilot vm-target test` 失敗時的 auto-rollback tag，例如
  `pre-test-<unix-ts>`）

---

## 5. 已知偏差 / 實測踩過的坑

| 問題 | 原因 | 修法 |
|------|------|------|
| Ubuntu 24.04 `noble` 沒有 `awscli` apt 套件 | AWS 把 CLI 打包方式改成官方 zip installer，`noble` universe 只剩零散的 `python3-aws*` 依賴套件，不含完整 CLI | 改用**不需要簽章的純 `curl`** 做 S3 PUT/GET（SeaweedFS 匿名模式下不驗證 Authorization header），完全不裝 `aws` CLI |
| container 內 `sh` 不支援 `/dev/tcp`（bash-ism） | `chrislusf/seaweedfs` image 的 `/bin/sh` 是 busybox ash，不是 bash | apply 的 S3 gateway readiness poll 跟 docker healthcheck 都改用 `curl -fsS http://127.0.0.1:8333/healthz`（container 內建 `curl`，本來就是 S3 gateway 自己會用的工具） |
| `ansible.builtin.file` 把 data dir 設 `owner=0` 導致**每次 apply 都 changed=1**（idempotency 測試 fail） | image 的 entrypoint 會把執行 `weed` 的使用者降權到 `seaweed`（uid=1000/gid=1000），啟動時把 bind-mount 目錄 chown 回 1000:1000，跟 apply 設的 `owner=0` 互相打架 | 把 `seaweedfs_host_data_dir` 的 owner/group 改成 **1000:1000**（跟 image 裡的 `seaweed` 使用者一致），不要跟 container 搶所有權 |
| `weed shell s3.bucket.create` 對已存在的 bucket 一樣印 `created bucket`、rc=0（不是 create-exclusive 語意） | filer 端把 bucket 當一般目錄用 `mkdir`-like 語意處理，沒有「已存在就報錯」這條路 | apply 先 `s3.bucket.list` 查一次，只有真的沒有才跑 `s3.bucket.create`，`changed_when` 才會在第二次 apply 正確回報 `false` |
| C6/C7 若 apply 換成掛 `-s3.config` identity 檔（prod 用）就會全部 fail | 兩條 row 走匿名、無簽章請求，一旦伺服器要求驗證身份，匿名請求直接 403 | 這是**設計上的預期行為**，不是 regression；上 prod 前把這兩條 row 視為「僅適用 sandbox」的已知例外（spec §5 已註記） |
| **任何會送簽章請求的 S3 client（`restic`、`aws` CLI、boto3…）對預設匿名模式一律失敗**，錯誤是 `Signed request requires setting up SeaweedFS S3 authentication`，跟上一列「匿名 client 對已加身份驗證的伺服器」剛好相反方向 | 匿名模式只接受**完全不帶簽章**的請求；一旦請求帶了 `Authorization: AWS4-HMAC-SHA256...` 表頭，SeaweedFS 會嘗試驗證卻找不到任何 identity 可比對，直接拒絕——跟「允許匿名」和「允許任何簽章」是兩件不同的事，本文件先前只驗證過純 `curl`（真正不簽章）這一種 client | 要接真正的 S3 SDK/CLI（包括 `restic`），必須掛 `-e seaweedfs_s3_config_path=<s3.json>`，且該 identity 的 access/secret key 要跟 client 端設定的一致。完整實測見 `docs/runbooks/restic-backup.md` §5（`restic` 對接這個 S3 gateway 的案例）|
| 換過一次 `restic_aws_access_key_id`/`secret`（vault 輪替）後，`restic`（或其他簽章 client）開始回報 `The access key ID you provided does not exist in our records`，即使每次都用全站部署、`s3.json` 檔案內容其實已經更新成新的了 | **SeaweedFS 的 S3 身份只在 `weed` process 啟動當下讀一次，之後完全不會重新載入**——已用同一支 image 隔離實測證實：把掛進去的 `s3.json` 內容整個換掉、不重啟容器，新身份被拒絕（403）、舊身份（已經不在檔案裡）反而還能用。`community.docker.docker_container` 的 `state: started` 只比對 image/ports/volume 清單等容器規格，偵測不到「掛進去的檔案內容變了」，所以不會自動重啟 | apply 讓 render `s3.json` 的任務 `register: seaweedfs_s3_json_result`，容器任務加 `restart: "{{ seaweedfs_s3_json_result is changed }}"`——身份檔真的被改過的那次 apply 就會強制重啟容器讓新憑證生效，不再依賴 `docker_container` 自己看不到的 idempotency 判斷 |

---

## 6. 變更紀錄

| 日期       | 版本 | 變更 | 變更者 |
|------------|------|------|--------|
| 2026-07-04 | v1.0 | 初版：SeaweedFS S3 gateway spec + apply playbook，單一 `weed server -s3` container；vm-target `s3` 7/7 PASS，`pilot vm-target test` 全套（apply/verify/idempotency）跑過 | sre |
| 2026-07-27 | v1.1 | 修正：`restic_aws_access_key_id`/`secret` 輪替後 `s3.json` 內容雖已更新，已在跑的容器不會重新讀取，簽章 client 認證失敗（見 §5）。render s3.json 任務加 `register`，容器任務加 `restart: "{{ ... is changed }}"` 讓身份異動時強制重啟生效 | sre |
| 2026-12-03 | v1.2 | 新增 §1.3：`s3.json` 可依 restic-backup member 衍生每把 key 一個限定 `<bucket>[/<prefix>/*]` 的 identity（kjelly/pilot#473 PR 2），預設 legacy 單一 `pilot` identity 不變；撤銷在 gateway 重啟後生效 | pilot |
| 2026-12-06 | v1.3 | 補 §1.3：consumer gate 的「這台的名稱」改成 inventory 名稱加 apply 當下重讀的位址（不讀 fact 快取），重讀不到時 fail closed；只有 `store_host` 等於這台的 member 才得到 identity；`seaweedfs_s3_member_unresolved`／`_ambiguous`／`_server_names_unreadable`（kjelly/pilot#473 PR 2 merge-gate round 3） | pilot |
| 2026-12-06 | v1.4 | 補 §1.3：per-repository 的 `s3.json` 以標記 identity 黏著（pilot 寫過、且這台沒有自己的 `restic_aws_*` 時，最後一個 prefix／member 離開後仍維持 per-repository，驗證保持開著，被移走的 credential 被撤銷）；黏著規則不接管手寫檔案；`seaweedfs_s3_file_unreadable`／`seaweedfs_s3_per_repository_kept`；交還 legacy 的方式（kjelly/pilot#473 PR 2 merge-gate round 4） | pilot |
