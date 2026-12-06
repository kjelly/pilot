# Verification Spec — seaweedfs-s3 (SeaweedFS S3-compatible object storage gateway)

> 版本：v1.4（每把 access key 一個 identity，kjelly/pilot#473 PR 2；consumer gate 重讀位址、只看 store_host；per-repository 檔案以標記 identity 黏著；C1–C8 不變）
> 對齊規範：pilot 通用 container-backed 服務規範（比照 `keycloak.md` 的單一
> docker container 模式；SeaweedFS `weed server -s3` 一個 process 同時起
> master + volume + filer + S3 gateway）
> 維護者：sre

## 1. 目標系統

| Hostname | Group         | Address | User | Port | IdentityFile |
|----------|---------------|---------|------|------|--------------|
| s3       | seaweedfs-s3  |         |      |      |              |

> `seaweedfs-s3` group 是本檔預設目標。單一 docker container
> `pilot-seaweedfs` 對外開 4 個 port：master 9333 / volume 8080 /
> filer 8888 / S3 API 8333（皆為 SeaweedFS 官方預設值）。

## 2. Checklist

| ID | Category | Check                                                              | Expected | Command |
|----|----------|---------------------------------------------------------------------|----------|---------|
| C1 | process  | `weed server` process 可見                                          | 0        | sh -c 'pidof weed >/dev/null 2>&1; echo $?' |
| C2 | http     | Master HTTP `/healthz`（9333）回 200                                 | ~200     | curl -fsS -o /dev/null -w '%{http_code}' http://127.0.0.1:9333/healthz |
| C3 | http     | Volume HTTP `/healthz`（8080）回 200                                 | ~200     | curl -fsS -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/healthz |
| C4 | http     | Filer HTTP `/healthz`（8888）回 200                                  | ~200     | curl -fsS -o /dev/null -w '%{http_code}' http://127.0.0.1:8888/healthz |
| C5 | http     | S3 gateway HTTP `/healthz`（8333）回 200                             | ~200     | curl -fsS -o /dev/null -w '%{http_code}' http://127.0.0.1:8333/healthz |
| C6 | s3       | S3 API 可匿名 PUT object 到預建 bucket（path-style `PUT /bucket/key`） | ~200     | curl -fsS -X PUT --data-binary @/etc/pilot/seaweedfs-s3-check.txt -o /dev/null -w '%{http_code}' http://127.0.0.1:8333/pilot-s3-smoke/healthcheck.txt |
| C7 | s3       | S3 API 可匿名 GET 回同一個 object，內容吻合                            | ~pilot-s3-smoke-check | curl -fsS http://127.0.0.1:8333/pilot-s3-smoke/healthcheck.txt |
| C8 | s3       | S3 API 可匿名 DELETE object，刪後 GET 回 404                         | ~404     | sh -c 'curl -fsS -X DELETE -o /dev/null -w "%{http_code}" http://127.0.0.1:8333/pilot-s3-smoke/healthcheck.txt && curl -fsS -o /dev/null -w "%{http_code}" http://127.0.0.1:8333/pilot-s3-smoke/healthcheck.txt' |

> C1 用 `pidof weed`（不是 `pgrep`）：`weed server` 單一 binary 同時扮演
> master/volume/filer/s3 四個角色，`pgrep -f` 容易誤中 ansible 自己的
> shell 命令列。
> C2–C5 四個 `/healthz` 是 SeaweedFS 內建、四個子服務都有的統一 endpoint
> （`weed/server/master_server.go` / `filer_server.go` / `volume_server_handlers.go`
> / `weed/s3api/s3api_server.go` 都註冊了 `/healthz`），比猜測性的
> `/cluster/status`（SeaweedFS master 其實沒有這個 route）更可靠。
> C6–C8 直接用**沒有簽章**的 path-style `curl PUT`/`GET`/`DELETE`：apply
> playbook **預設不啟用** `-s3.config` identity 檔（見 §5 已知偏差），SeaweedFS
> 官方文件定義「沒有 config file、沒有 identities」時是 allow-all 匿名模式——
> 連 Authorization header 都不必帶，所以不需要在 spec 裡放 access key /
> secret key（AGENTS.md 禁止 spec 內夾帶密碼/token），也不必依賴 `aws`
> CLI（target host 不用額外裝套件）。
> C8 同一個 shell 行內串接 DELETE + GET：DELETE 預期 ~204、GET 在刪除後預期
> ~404；兩個都成功才算整 row pass。

## 3. 證據收集

- 工具：`pilot verify docs/verification/seaweedfs-s3.md -i <inventory> -l seaweedfs-s3`
- 輸出格式：`.verification/seaweedfs-s3-<UTC>.{ndjson,md}`
- 預期 row 數：8

## 4. PASS / FAIL 規則

- C1–C8 全部 `status=pass` → **PASS**：S3 server 已就緒，完整 CRUD 可用（寫入/讀取/刪除）
- 任一 fail → **FAIL**，常見修法：
  - C1 fail → container 沒起；`docker ps -a` / `docker logs pilot-seaweedfs`
  - C2–C5 fail → 對應子服務還沒 ready（`weed server` 啟動需數秒 volume
    先向 master 註冊完才會全綠）；先看 C1 是否 pass，再等幾秒重試
  - C6 fail → bucket `pilot-s3-smoke` 沒建好（apply 的 `weed shell
    s3.bucket.create` 沒跑成功）
  - C7 fail → C6 沒先 PASS（bucket 裡沒有這個 key），或 filer 資料層異常
  - C8 fail → DELETE 回的不是 204，或 DELETE 後 GET 不是 404（可能 object
    根本没被 C6 寫入、或 DELETE 後 filer metadata 沒即時更新）

## 5. 例外與已知偏差

| ID      | 例外內容                                                                                       | 適用環境 | 期限 |
|---------|------------------------------------------------------------------------------------------------|---------|------|
| C6–C8   | 預設不掛 `-s3.config` identity 檔，S3 API 對任何 access key（甚至完全不簽章）全部視為匿名 admin  | sandbox | 上 staging/prod 前必須改掛 `seaweedfs_s3_config_path`（vault 提供的 s3.json），屆時 C6–C8 這三條 anonymous smoke-test row 會因 403 fail——預期行為，需另外用帶簽章的探測或調整 bucket policy |
| C6–C8   | **簽章模式下不適用**（`seaweedfs_s3_config_path` 有值，包含下面的 per-repository 模式）：anonymous smoke-test row 會因 403 fail，與上一列相同 | 簽章模式 | 同上一列 |
| —       | **S3 identity 的來源（v1.2）**：預設（legacy）維持單一 `pilot` identity（Admin／Read／Write），內容與 v1.1 逐 byte 相同——適用於「所有使用這台 S3 的 restic-backup member 用同一組 key，且 repository 都在 bucket 根目錄」。只要有 member 設了 `restic_s3_prefix`，或有 member 用不同的 key，就改成 per-repository 模式：每把不同的 `restic_aws_access_key_id` 一個 identity（名稱 `restic-<key 的 sha256 前 8 碼>`），actions 只有 `Read`／`Write`／`List` 限定在該 key 的 member 的 `<bucket>`（根目錄 repository）或 `<bucket>/<prefix>/*`，沒有 Admin | 自建 S3 | 外部 S3（`restic_repository` 自訂）不受影響；隔離由 restic-backup.md 的 C13 驗證 |
| —       | **per-repository 模式只支援 restic member 是這台 S3 唯一的使用者（v1.2）**：legacy 的 `pilot` identity 同時是 Prometheus／thanos-query 的 identity，per-repository 的 `s3.json` 沒有它。同一台 S3 上有其他使用者時，apply 在寫入任何檔案之前 `FATAL(seaweedfs_s3_unmanaged_consumer)`（只列 `主機 (group)`）；沒有 prefix 但有多把 key 的 inventory 也在範圍內。走 alias 的使用者一律算（不看 `thanos_s3_target_host`），endpoint 與這台的所有名稱（inventory 的稱呼加 apply 當下重讀的位址，不讀 fact 快取；重讀不到位址時 `FATAL(seaweedfs_s3_server_names_unreadable)`）比對，loopback endpoint 而 consumer 就是這台機器也算。只有 `store_host`（`restic_s3_target_host` 解析出的 gateway）等於這台的 restic member 才在這台得到 identity；per-repository 模式下無法解析的自建 member `FATAL(seaweedfs_s3_member_unresolved)`，解析到另一台但 target 同時是這台位址 `FATAL(seaweedfs_s3_member_ambiguous)`。為其他使用者推導 identity 不在本變更 | per-repository 模式 | 移除 `restic_s3_prefix` 並共用一把 key，**再給這台 S3 主機自己的 `restic_aws_*`**（只拿掉 prefix 不夠，見下一列）回到 legacy，或把其他服務改成非 alias 的外部 endpoint；row 不變（apply 端的拒絕，不新增 verify row） |
| —       | **per-repository 的 `s3.json` 以標記 identity 黏著（v1.4）**：per-repository 檔案的最後一個 identity 是標記（play var `seaweedfs_s3_managed_marker`，沒有 credential、沒有 action）。這台 S3 主機自己沒有 `restic_aws_*` 而檔案含標記時，最後一個 prefix 或最後一個 member 離開後模式仍是 per-repository：檔案只剩標記（或剩下那把 key 的根目錄範圍 identity），被移走的 credential 在 gateway 重啟後被拒絕，驗證保持開著（空的 `identities` 會關掉驗證）。給這台自己的 `restic_aws_*` 後下一次 apply 回到 legacy 的檔案（標記消失）；黏著規則不接管手寫的檔案（沒有標記；沒有 member 需要 per-repository identity 時原樣不動，member 帶 prefix 或用不同 key 時該路徑本來就由 per-repository 渲染寫入）。row 不變（不新增 verify row） | per-repository 模式 | 見 `docs/runbooks/seaweedfs-s3.md` §1.3 |
| C2–C5   | container 剛起時 volume/filer 可能還沒向 master 完成註冊，`/healthz` 短暫非 200                  | 任何    | apply 已加 30×2s 的 S3 gateway readiness poll，仍建議 verify 前等 5–10s |

## 6. 變更紀錄

| 日期       | 版本 | 變更 | 變更者 |
|------------|------|------|--------|
| 2026-07-04 | v1.0 | 初版：SeaweedFS S3 gateway spec，單一 `weed server -s3` container，7 rows | sre |
| 2026-07-04 | v1.1 | C8 DELETE：驗證 S3 API 可匿名刪除 object，補上 CRUD 最後一環；同步更新 §3 row count、§4 PASS 規則、§5 例外 ID、changelog | sre |
| 2026-12-03 | v1.2 | 依 restic-backup member 衍生 S3 identity（kjelly/pilot#473 PR 2）：預設維持單一 `pilot` identity（內容逐 byte 不變）；有 member 設 `restic_s3_prefix` 或使用不同 key 時，每把 key 一個只限自己 `<bucket>[/<prefix>/*]` 的 identity，沒有 Admin；各 member 需要的 bucket 一併建立；`s3.json` 內容改變會重啟 S3 gateway（SeaweedFS 只在啟動時讀它）。row C1–C8 不變；隔離由 restic-backup.md C13 驗證。per-repository 模式有其他 S3 使用者（Prometheus／thanos-query 等）時 `FATAL(seaweedfs_s3_unmanaged_consumer)`（fail-closed，legacy 不受影響），見 §5 | pilot |
| 2026-12-06 | v1.3 | §5 補充：consumer gate 的名稱集合改為 inventory 名稱加 apply 當下重讀的位址（不讀 fact 快取，讀不到 fail closed）；identity、模式、scope、bucket 只看 `store_host` 等於這台的 member；新增 `seaweedfs_s3_member_unresolved`／`_ambiguous`／`_server_names_unreadable`。row C1–C8 不變（kjelly/pilot#473 PR 2 merge-gate round 3） | pilot |
| 2026-12-06 | v1.4 | §5 補充：per-repository 的 `s3.json` 以標記 identity 黏著，最後一個 member／prefix 離開後撤銷其 identity 並保持驗證開啟；`seaweedfs_s3_file_unreadable`、`seaweedfs_s3_per_repository_kept`。row C1–C8 不變，不新增 verify row（kjelly/pilot#473 PR 2 merge-gate round 4） | pilot |
