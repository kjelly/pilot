# Verification Spec — restic-maintenance（共用 restic repository 的集中保留與修剪）

> 版本：v0.3（每個 repository 一台 maintainer，kjelly/pilot#473 PR 2；playbook 已實作；以真實 restic 與暫存 repository、真實 ansible 與假 `systemctl` 做過本機行為測試。
> row 的 command 在 vm-target 實跑的目前有效結果、節點與未涵蓋範圍只在 `docs/evidence/restic-maintenance/LATEST.md`，此處不重複；已知偏差見 §5）。
> 需求脈絡與決策見 `docs/superpowers/specs/2026-12-01-restic-repository-scope-and-maintenance-spec.md`
> （起因：kjelly/pilot#473）。
> 對齊規範：pilot 通用 config-only 服務規範；本角色疊加在 `restic-backup` 之上，沿用它寫好的
> `/etc/pilot/restic-env`，不新增任何 secret 輸入。
> 維護者：sre
> 驗證逾時：180

## 1. 目標系統

| 項目 | 值 |
|------|----|
| Hostname / Inventory group | `restic-maintainer`（疊加型 group；該主機**必須同時**屬於 `restic-backup`，因為維護腳本沿用該角色寫下的 repository 位置、S3 credential 與 restic 密碼）|
| OS / version | Ubuntu 24.04 LTS、AlmaLinux 9（restic 由 `restic-backup` 安裝，本角色不安裝套件）|
| 角色 | 替「自己所在的」restic repository 執行保留策略與修剪：對與它共用同一個 repository 的每個 member 各跑一次 `restic forget --host <member>`，最後只跑一次 `restic prune`。client（`restic-backup`）不再執行這兩個動作。每個 repository 一台 maintainer；不同 repository（`restic_s3_prefix` 或 `restic_repository` 不同）各有自己的 maintainer |
| 套用範圍 | `/usr/local/bin/pilot-restic-maintenance.sh`、`restic-maintenance.service`／`.timer` |
| 風險等級 | High（會刪除快照與資料；範圍錯誤就是 #473 的事故）|

> 為何獨立成一個 component，而不是 `restic-backup` 的布林變數：`pilot verify` 對整個 group 跑同一組 row。
> 若維護 row 放在 `restic-backup` 裡，就得寫成「不是 maintainer 就視為通過」，維護腳本沒裝成功時
> 也會假綠。獨立 group 讓 row 只對真正的 maintainer 執行（見需求摘要 A4）。

## 1.5 依賴變數契約

在套用或驗證此主機時，Playbook 與變數參數必須嚴格遵守以下命名，禁止擅自縮寫或發明新變數：

| 變數名稱 | 說明/用途 | 是否必填 | 預設值 |
|---------|----------|---------|--------|
| `restic_maintenance_schedule` | `restic-maintenance.timer` 的 `OnCalendar=` 排程字串 | 否 | `*-*-* 05:00:00`（每日 05:00，避開 02:00 起、最多延遲 1 小時的備份）|
| `restic_lock_retry` | `forget`／`prune` 遇到其他主機活躍 lock 時的最長等待時間；沿用 `restic-backup` 的同名變數 | 否 | `120s` |

## 1.6 讀取 member 的變數（不是本 component 的 inventory 輸入）

本 component **讀取**（不是輸入）`restic-backup` group 每台 member 上的下列變數，它們由 `restic-backup`
的 contract 宣告；未設定的 member 用括號內預設值：

| 讀取的變數 | 用途 |
|-----------|------|
| `restic_retention_daily` / `restic_retention_weekly` / `restic_retention_monthly`（`7` / `4` / `6`）| 該 member **自己的**快照要保留的份數；每個 member 一行 `forget --host`，各用各的 |
| `restic_backup_timer_enabled` | 只用於「沒有 maintainer 時是否警告」的判斷，不影響維護範圍 |

> 一台 maintainer 只處理與自己共用同一個 repository 的 member（repository 位置由
> `tasks/restic-repositories.yml` 與 restic-backup、seaweedfs-s3 以同一份計算決定；`restic_s3_prefix`、
> `restic_s3_bucket`、`restic_repository`、`restic_s3_target_host` 任何一個不同就是不同的 repository）。
> 別的 repository 的 member 不在腳本裡，也不產生警告：它們由自己的 maintainer 處理，沒有 maintainer 時
> 只有 `restic-backup` 的 `WARN(restic_no_maintainer)`。`--host` 的值是 inventory 名稱（小寫），必須與
> `restic-backup` 備份時記錄的 `--host` 一致。

## 2. Checklist

| ID  | Category | Check                                                        | Expected | Command |
|-----|----------|---------------------------------------------------------------|----------|---------|
| C1  | file     | 維護腳本權限為 `0700`                                          | 700      | stat -c '%a' /usr/local/bin/pilot-restic-maintenance.sh |
| C2  | config   | 維護腳本沿用 `restic-backup` 的 env 檔（不另存 secret）         | 0        | grep -q -- '/etc/pilot/restic-env' /usr/local/bin/pilot-restic-maintenance.sh; echo $? |
| C3  | config   | 維護腳本至少有一行 `restic forget … --host`（不含註解行）        | 0        | grep -vE '^[[:space:]]*#' /usr/local/bin/pilot-restic-maintenance.sh | grep -Eq 'restic forget .*--host'; echo $? |
| C4  | config   | 沒有任何一行 `restic forget` 缺少 `--host`（每個 forget 都有主機範圍）| 0   | test -f /usr/local/bin/pilot-restic-maintenance.sh && ! grep -vE '^[[:space:]]*#' /usr/local/bin/pilot-restic-maintenance.sh | grep -E 'restic forget' | grep -qv -- '--host'; echo $? |
| C5  | config   | 剛好一行 `restic prune`（不含註解行）                           | 1        | grep -vE '^[[:space:]]*#' /usr/local/bin/pilot-restic-maintenance.sh | awk '/restic prune/{n++} END{print n+0}' |
| C6  | config   | 沒有任何 `--prune` 旗標（修剪只由單一 `restic prune` 負責）     | 0        | test -f /usr/local/bin/pilot-restic-maintenance.sh && ! grep -vE '^[[:space:]]*#' /usr/local/bin/pilot-restic-maintenance.sh | grep -Eq -- '--prune'; echo $? |
| C7  | service  | `restic-maintenance.timer` 為 enabled                          | 0        | systemctl is-enabled restic-maintenance.timer >/dev/null 2>&1; echo $? |
| C8  | service  | `restic-maintenance.timer` 為 active                           | 0        | systemctl is-active restic-maintenance.timer >/dev/null 2>&1; echo $? |
| C9  | config   | 維護腳本以 dry-run 模式對真實 repository 執行成功（憑證、`--host` 名稱與指令語法都有效）| 0 | RESTIC_MAINTENANCE_DRY_RUN=1 /usr/local/bin/pilot-restic-maintenance.sh >/dev/null 2>&1; echo $? |
| C10 | file     | 這台 maintainer 也是 `restic-backup` member（env 檔存在）        | 0        | test -f /etc/pilot/restic-env; echo $? |

> C1–C10 都是 rc 或單一整數輸出，沒有 `^…$` 錨點，也沒有 `~active`（見 `verification-spec-template.md` 的陷阱 1–3）。
> C3–C6 的指令含字面 `|`，依模板約定直接寫 `|`、不用 `\|` 跳脫，讓 parser 把多出來的欄位接回同一個 Command。
> C4／C6 用 `test -f … && ! …` 避免維護腳本不存在時「沒有違規行」造成假通過；C4 在「完全沒有
> forget 行」時仍會通過，那一種情況由 C3 擋下。
> C9 沒有 `--retry-lock` 以外的內建等待：`forget`（含 `--dry-run`）與 `prune --dry-run` 都取獨占鎖，有備份在跑時
> 等 `--retry-lock` 後失敗（需求摘要 U1、U4 的實測）；每個 member 一次 `forget`，加上一次 `prune`，
> 在最壞情況下等待上限是 `restic_lock_retry`（120 秒）的整數倍，所以 verify 用 `--timeout 180`；
> member 很多時要依實測結果再調整，不要等到逾時才補。

## 3. 證據收集

- 工具：`pilot verify docs/verification/restic-maintenance.md -i <inventory> -l restic-maintainer --timeout 180`
- 輸出格式：`.verification/restic-maintenance-<UTC>.{ndjson,md}`
- 預期 row 數：10（C1–C10）

## 4. PASS / FAIL 規則

- 全部 C1–C10 `status=pass` → **PASS**：維護腳本的範圍正確（每個 forget 都有主機範圍、剛好一次 prune）、排程已啟用、dry-run 對真實 repository 成功
- 任一 `status=fail` → **FAIL**，常見修法：
  - C1／C2／C3／C4／C5／C6 fail → 維護腳本被手動改過或尚未 apply；重跑 apply（C4 fail 代表有 forget 缺少 `--host`，會重現 #473，優先處理）
  - C7／C8 fail → timer 沒裝好或被停用；`systemctl status restic-maintenance.timer`
  - C9 fail → repository 不可達、credential 或密碼錯誤、`--host` 名稱不合法，或 restic 指令語法錯誤；看 `journalctl -u restic-maintenance.service`
  - C10 fail → 這台主機不是 `restic-backup` member，維護角色沒有可用的 repository 設定；先套用 `restic-backup`

## 5. 例外與已知偏差

| ID | 例外內容 | 適用環境 | 期限 |
|----|---------|---------|------|
| C9 | `restic forget --dry-run` 與 `restic prune --dry-run` 的取鎖行為與耗時（需求摘要 U1、U4）只在 vm-target 的小型 repository 量過（結果記在需求摘要的 U1、U4，不在這份 spec）；member 與 repository 變大後要重新確認 verify timeout（180 秒）與 `restic_lock_retry` 的關係 | 所有環境 | 有大型 repository 的實測之前 |
| — | 保留是依 restic 預設的 `--group-by host,paths` 分組套用：`forget --host <member>` 對該 member 的每一組備份路徑各自套用保留。member 改過 `restic_backup_paths` 之後，舊路徑那一組的快照獨立計算（它最近的快照會一直保留，直到那一組全部過期），這與 v1.5 以前每台 client 自己 `forget` 的行為相同；`--host` 只負責不跨主機（#473），不改變分組 | 改過 `restic_backup_paths` 的 member | 無（restic 的行為，已用真實 restic 確認）|
| — | `restic-backup` 在 v1.6 以前記錄的快照，host 欄位是 OS hostname，與維護腳本使用的 `--host <inventory 名稱>` 不同時，那些舊快照不會被 `forget --host` 比對到，也就不會被修剪（需求摘要 U3，遷移方式待實測）| 從 `restic-backup` v1.5 以前升級的 repository | 遷移方式確定前 |
| — | 只處理目前在 `restic-backup` group 的主機；已退役主機的舊快照不再被修剪，由 decommission 的人工處置負責 | 所有環境 | 無（設計如此）|
| — | 某個 repository 沒有 `restic-maintainer` 成員時，那個 repository 不會有人修剪、會持續成長；`restic-backup` 的 apply 只輸出 `WARN(restic_no_maintainer)`（逐 repository 判斷），不失敗（使用者決策 D3、D7）| 所有環境 | 無（設計如此）|

## 6. Playbook 對應

對應 apply playbook：`playbooks/apply/restic-maintenance-apply.yml`；decommission：`playbooks/decommission/restic-maintenance-decommission.yml`（只移除本地腳本與 timer，不碰 repository；先停掉 timer，再停掉正在執行的 `restic-maintenance.service`，兩者的 `ActiveState` 都是 `inactive` 或 `failed` 之後才移除檔案，停不掉或查不到狀態就失敗，不回報完成）

| Spec ID | Apply task | 備註 |
|---------|------------|------|
| — | `pre_tasks`：標準 stage／confirm／環境 group cross-check gate（AGENTS §4.3，全部標 `always`）| 與其他 apply playbook 一致 |
| — | `pre_tasks: assert` 這台主機屬於 `restic-backup`、且 `/etc/pilot/restic-env` 存在、`restic` 已安裝 | fail closed；對應 C10 |
| — | `include_tasks: tasks/restic-repositories.yml`：每個 member 的 repository 位置由共用的一份計算決定（restic-backup、seaweedfs-s3 也用它），並先跑版面 gate（G1–G4） | 三個 playbook 對「哪些主機共用同一個 repository」判斷一致 |
| — | `pre_tasks: assert` 與這台共用 repository 的 `restic-maintainer` 只有它自己，否則 `FATAL(restic_multiple_maintainers)` | 兩個 pruner 會互搶同一個 repository 的獨占鎖；不同 repository 的 maintainer 不算；用 `groups` 判斷，不用 `ansible_play_hosts` |
| — | 渲染前先列出 member：用共用計算得到的「與這台同一個 repository 的 restic-backup 主機」，名稱取 `inventory_hostname` 轉小寫，與 `restic-backup` 的 `--host` 一致；retention 取各 member 自己的 `restic_retention_*` | 別的 repository 的 member 不在清單內（它們有自己的 maintainer），不再有 `WARN(restic_maintenance_foreign_member)` |
| C1, C2, C3, C4, C5, C6 | `copy` 產生 `/usr/local/bin/pilot-restic-maintenance.sh`（`mode: '0700'`）：先 source `/etc/pilot/restic-env`，每個 member 一行 `restic forget --retry-lock … --host <member> --keep-daily … --keep-weekly … --keep-monthly …`，最後一行 `restic prune --retry-lock …`；`RESTIC_MAINTENANCE_DRY_RUN=1` 時各指令加 `--dry-run` | 腳本不寫入任何 secret；每個 `forget` 必須帶 `--host`，不使用 `--prune` |
| C7, C8 | `copy` 產生 `restic-maintenance.service`（`Type=oneshot`）與 `.timer`（`OnCalendar={{ restic_maintenance_schedule }}`），`systemd: enabled+started` | apply 不同步觸發維護（與 `restic-backup` v1.4 不同步觸發備份一致）|
| C9, C10 | **無對應 apply task（verify-only，需登記 traceability exemption 與 `tag_coverage_test.go` 的豁免表）** | C9 是 dry-run 的外部行為探測；C10 由 pre_tasks 的 assert 把關 |

回歸測試鎖的不變量（`internal/spec/restic_maintenance_regression_test.go`、`restic_retention_scope_test.go`、`restic_apply_rescue_test.go`）：row ID 連號且無 vague expected；
渲染出來的腳本每個 `forget` 都帶 `--host`、沒有 `--prune`、剛好一個 `prune`；每個 member 的 keep 值來自該 member 自己的變數；
gate 的「應該通過」與「應該觸發」兩種案例（含 `--limit` 只框單台）；以真實 restic 與暫存 repository 重現 #473 的
host-a／host-b 案例（較短保留的主機不會修剪較長保留主機的快照）。

## 7. SOP（目前有效的實跑結果見 `docs/evidence/restic-maintenance/LATEST.md`）

```bash
# 1. inventory：把其中一台 restic-backup member 同時加進 restic-maintainer group。
#    讀事實用：go run ./cmd/pilot vm-target show-inventory --name <name>（AGENTS §0.1）

# 2. 兩個節點共用 repository、一台兼任 maintainer 的完整測試（對全新 VM，含 --check --diff、
#    apply、verify、冪等 changed=0；AGENTS §1.4、§4.0）
go run ./cmd/pilot vm-target topology test --topology <topology.yaml> \
    --playbook playbooks/site.yml \
    --verify docs/verification/restic-backup.md=restic-backup \
    --verify docs/verification/restic-maintenance.md=restic-maintainer \
    --evidence-record docs/evidence/restic-maintenance/issue-473.md \
    -- -e stage=sandbox

# 3. 需要立即驗證 C9 以外的維護行為時，手動觸發一次（oneshot，會等到執行完才回）：
#    sudo systemctl start restic-maintenance.service
```

## 8. 變更紀錄

| 日期 | 版本 | 變更 | 變更者 |
|------|------|------|--------|
| 2026-12-01 | v0.1 | 初版（kjelly/pilot#473）：共用 restic repository 的集中保留與修剪，取代「每台 client 各自 `forget --prune`」；playbook 與 decommission playbook 已實作並通過本機行為測試；目前有效的 vm-target 實跑結果見 `docs/evidence/restic-maintenance/LATEST.md` | pilot |
| 2026-12-04 | v0.2 | decommission playbook 補上「執行中的服務」：原本只停 timer 並以檔案是否存在判斷完成，一個已經在跑的 oneshot `restic-maintenance.service`（含它的 prune）在腳本與 unit 檔被刪之後會繼續執行，decommission 卻回報完成；resume 時檔案已不在也直接視為完成，永遠不會停掉它（kjelly/pilot#473 review）。現在 timer 停止後，若服務是 activating／active／deactivating 就以 `systemctl stop` 停止（失敗即整次失敗），`systemctl show` 確認兩個 unit 都是 `inactive` 或 `failed` 才移除檔案；inspect 的 marker 同時看檔案與兩個 unit 的狀態，`systemctl show` 回答不了時 inspect 以非 0 結束而不印 marker。真實 systemd 上被停掉的執行中 oneshot 會以 `ActiveState=failed` 結束，移除 unit 檔並 daemon-reload 之後會留下 not-found／failed 的殘影（`systemctl --failed` 列出它、`is-system-running` 回 `degraded`），所以移除後對仍是 `failed` 的 unit 執行 `systemctl reset-failed`（只對 failed 的 unit，失敗即整次失敗）；檔案已先被移除而殘影仍在時 inspect 回報完成、executor 不會再跑 playbook，只有移除檔案的那一次 run 會清掉殘影（已記錄的限制）。只改 decommission playbook 與測試，spec 的 checklist 與驗收行不變 | pilot |
| 2026-12-03 | v0.3 | 每個 repository 一台 maintainer（kjelly/pilot#473 PR 2，使用者決策 D7）：maintainer 只維護與自己共用同一個 repository 的 member；「inventory 只能有一台 maintainer」改成「每個 repository 至多一台」，不同 repository 各自一台；`WARN(restic_maintenance_foreign_member)` 移除（別的 repository 的 member 有自己的 maintainer）。member 的 repository 位置改由與 restic-backup、seaweedfs-s3 共用的 `tasks/restic-repositories.yml` 計算。contract 的 `hostCardinality` 由 `exactly-one` 改成 `one-or-more`。spec 的 row（C1–C10）不變 | pilot |
