# restic-backup：client 排程 opt-in、集中維護與 per-host repository 設計與交付計畫

- 狀態：**PR 1 已實作並通過本機行為測試（真實 restic、真實 ansible、假 `systemctl`）；vm-target 實跑證據見 `docs/evidence/restic-maintenance/LATEST.md`（該檔不存在代表尚未實跑），尚未合併**
- 日期：2026-12-01
- 起因：kjelly/pilot#473（共用 repository 時，每台主機的 `forget --prune` 沒有主機範圍）
- 流程：依 AGENTS.md §0.2，先確定 spec，再寫 playbook 與 regression test，最後依 §1.4 在目標環境實跑

## 1. 使用者已確認的決策（2026-12-01）

| # | 決策 |
|---|------|
| D1 | 一台主機綁定一個 repository（S3 位置、S3 credential、restic 密碼）；多台主機填同一組值就是共用 |
| D2 | **整個備份 timer 預設不裝在 client**，除非使用者自己指定 |
| D3 | 共用 repository 沒有指定 maintainer 時，apply **只警告**，不失敗 |
| D4 | 拆成三個 PR 交付 |
| D5 | A3（未設定且既有 timer 啟用：警告並保留不動；明確 `false` 才移除）與 A6（多於一台 `restic-maintainer` 時 fail）照建議採用 |
| D6 | #360（env 檔單引號寫入秘密）與 #399（restic-backup、restic-maintenance 與 host-monitoring 三處「rescue 無條件停服務」）一起在 PR 1 處理 |

## 2. 現況為什麼做不到

1. 備份腳本的 `restic forget … --prune`（`playbooks/apply/restic-backup-apply.yml` Step 5）沒有 `--host`，每台主機每晚用自己的保留數修剪整個 repository（#473）。
2. Step 2b 以 `run_once` 建 bucket、Step 10a 以 `run_once` 初始化 repository，都隱含「全部主機共用一個 repository」。
3. `seaweedfs-s3-apply.yml` 只渲染一個 identity（`pilot`，Admin/Read/Write），值取自該主機自己的 `restic_aws_*`；`seaweedfs_extra_buckets` 寫死在 play vars。S3 端因此不認得「每台主機各一組 credential」。
4. `ComponentContract` 的變數型別沒有 map，所以不能用「命名 profile」的結構，改用平的變數加 host_vars 覆寫。

## 3. 交付計畫（三個 PR）

| PR | 範圍 | 狀態 |
|----|------|------|
| 1 | 修 #473：client timer 預設不裝（D2）、client 腳本只做 `restic backup --host`、新 component `restic-maintenance`（集中 forget／prune）、沒有 maintainer 時警告（D3） | 本文件 §4 |
| 2 | per-host repository：`restic_s3_prefix`、依 repository 分組的 init 與 bucket、seaweedfs-s3 由 member 推導多組 identity、密碼不一致等 gate | 待 PR 1 合併後另寫 spec |
| 3 | 選配：一台 maintainer 管多個 repository、append-only／immutability 評估、`pilot edit` 的 vault 操作體驗、`pilot deploy` preflight 警告 | 待評估 |

## 4. PR 1 範圍與驗收標準

### 4.1 行為變更

- `restic_backup_timer_enabled`（boolean）：只有明確 `true` 才安裝並啟用 `restic-backup.timer`。未設定或 `false` 時，仍安裝 restic、`/etc/pilot/restic-env`、備份腳本與 `restic-backup.service`，備份只能手動 `systemctl start restic-backup.service`。
- client 備份腳本不再執行 `forget`／`prune`；`restic backup` 帶 `--host <inventory 名稱，小寫>`。
- `restic-maintainer` group 的主機（必須同時屬於 `restic-backup`）安裝維護腳本與 timer：對每個 member 各跑一次 `restic forget --host <member>`（套用該 member 自己的 `restic_retention_*`），最後只跑一次 `restic prune`。
- 沒有維護者時：任一 member 啟用了 timer、inventory 卻沒有 `restic-maintainer` 主機，輸出 `WARN(restic_no_maintainer)`，不失敗。

### 4.2 驗收標準

| ID | 驗收 | 證明方式 |
|----|------|----------|
| AC1 | 拋棄式 repository、兩個主機名稱：一台以較短保留跑完維護後，另一台的快照數不變（對照 #473 的重現：不是 3、3） | 以真實 restic 與暫存 repository 的行為測試，同時有「應該保留」和「應該修剪」兩種案例 |
| AC2 | client 腳本沒有 `forget`／`prune`；維護腳本每個 `forget` 都帶 `--host`、沒有 `--prune`、剛好一個 `prune` | spec C7／C11、`restic-maintenance.md` C3–C6 與 regression test |
| AC3 | 逐主機保留：host_vars 設較長保留的主機，其快照在其他主機的維護之後仍然存在 | 行為測試 |
| AC4 | 沒有 maintainer 且有 member 啟用 timer 時有警告；有 maintainer 時沒有警告；用 `--limit` 只框單台也一致 | regression test 同時有觸發與不觸發案例（AGENTS §5.12） |
| AC5 | 全新主機預設不裝 timer；明確 `true` 會裝；明確 `false` 會移除既有 timer；未設定且既有 timer 啟用時警告並保留不動 | regression test 與 vm-target 實跑（含移除路徑，§5.14） |
| AC6 | 兩個節點共用 repository：apply → verify → 再 apply 為 `changed=0`；對全新 VM 先跑 `--check --diff` | `vm-target topology test --ephemeral`（§1.4、§4.0），evidence 依 §1.2 另存 |

### 4.3 影響到的檔案（實作階段，spec 確認後才動）

- `docs/verification/restic-backup.md`（v1.6）、`docs/verification/restic-maintenance.md`（新）
- `contracts/restic-backup.yaml`、新增 `contracts/restic-maintenance.yaml`
- `playbooks/apply/restic-backup-apply.yml`、新增 `playbooks/apply/restic-maintenance-apply.yml`、`playbooks/decommission/restic-backup-decommission.yml`（只補提示）
- `internal/spec/restic_backup_regression_test.go`、新增 `internal/spec/restic_maintenance_regression_test.go`、`cmd/pilot/cmd/tag_coverage_test.go`（`specTagMap` 與 exempt rows）、`cmd/pilot/cmd/contract_test.go`（component 清單）
- `group_vars/restic-backup.example.yml`、`docs/runbooks/restic-backup.md`、`cmd/pilot/cmd/deploy_catalog.go`、`cmd/pilot/cmd/edit_tui_role_presets.go`、`inventory.example.yml`（§4.2）
- `playbooks/site.yml` 與 `cmd/pilot/cmd/site_yml_consistency_test.go`：依 §4.3.1 四點，`restic-maintenance` 由 inventory 角色指定（1）、第二次 apply `changed=0`（2）、第一次套用可自動進行，前置條件（必須同時是 `restic-backup` member）不滿足時明確失敗（3）、不需要額外單次授權（4），所以應 import 進 `site.yml`，緊接在 `restic-backup` 之後。

## 5. 假設、未知項與風險

### 5.1 假設（A3、A6 已由使用者確認〔D5〕；其餘尚未確認，review 時請逐項確認或推翻）

- **A1** opt-in 機制是 `restic_backup_timer_enabled`，contract 不宣告 `default`，才能區分「未設定」與「明確 `false`」。
- **A2** timer 關閉時仍安裝 restic、env 檔、備份腳本與 `restic-backup.service`，只是不安裝與啟用 timer。
- **A3** 既有主機已有啟用中的 `restic-backup.timer`、而變數未設定：**警告並保留不動**（`WARN(restic_legacy_timer_untouched)`）；明確 `false` 才移除。理由：升級後不會靜默失去備份，也不會讓全站部署中斷；verify 的 C8／C9 會把這個狀態呈現為 fail。
- **A4** maintainer 是獨立 component（group `restic-maintainer`），不是 `restic-backup` 的布林變數。理由：verify 對整個 group 跑同一組 row，條件式 row 會因「不適用就通過」而假綠。
- **A5** PR 1 假設整個 `restic-backup` group 共用同一個 repository；與 maintainer 自己 `RESTIC_REPOSITORY` 不同的 member 輸出 `WARN(restic_maintenance_foreign_member)` 並略過，留給 PR 2。
- **A6** 同一個 inventory 有多於一台 `restic-maintainer` 時 **fail**（`FATAL(restic_multiple_maintainers)`）：兩個 pruner 會互搶獨占鎖。這與 D3（沒有 maintainer 只警告）不衝突，因為這是設定錯誤而不是「尚未設定」。
- **A7** 警告以 `debug` task 輸出固定前綴（Ansible 沒有一級 warn action），regression test 以該前綴證明 gate 會觸發。
- **A8** 維護預設排程每日 05:00（`restic_maintenance_schedule`），避開 02:00 起、最多延遲 1 小時的備份；以 `--retry-lock` 處理仍重疊的情況。
- **A9** `--host` 固定為 inventory 名稱（小寫，AGENTS §5.13），不用 OS hostname。

### 5.2 未知項（動手前先實測，不憑文件假設，AGENTS §5.6）

- **U1**（已實測，2026-12-01）`restic forget`（不帶 `--prune`）取得的是**獨占鎖**，連 `--dry-run` 也是：別台的備份持有非獨占鎖（鎖物件 `"exclusive": false`）時，`forget`、`forget --dry-run` 都在 `--retry-lock` 的等待後失敗（restic 0.16.4 在 VM、0.18.0 在本機；結束碼 0.16.4 是 1、0.18.0 是 11）。所以 maintainer 的每個 `forget` 與最後的 `prune` 都要等到沒有任何備份在跑，上限是各自的 `restic_lock_retry`（預設 120 秒）；member 很多時最壞等待是 `(member 數 + 1) × restic_lock_retry`。紀錄見 `docs/evidence/restic-maintenance/LATEST.md`。
- **U2** SeaweedFS 4.37 的 `Write:<bucket>/<prefix>` 是否真能限縮路徑（PR 2）。
- **U3** 既有 repository 的舊快照 host 欄位是 OS hostname，與新的 `--host <inventory 名稱>` 不同時的遷移方式；否則舊快照永遠不會被修剪。
- **U4**（已實測，2026-12-01）`restic prune --dry-run` 同樣取獨占鎖（0.16.4 與 0.18.0 都是），有備份在跑時等 `--retry-lock` 後失敗。無競爭時，一個約 15 筆快照、資料很小的 repository 上：`forget --dry-run` 0.7 秒、`prune --dry-run` 0.7 秒、整支維護腳本 dry-run（spec C9）2.2 秒，所以 verify 的 180 秒 timeout 足夠；大型 repository 的 `prune` 耗時沒有量，要再確認。C9 在有備份同時進行時會失敗，這是預期行為，不是維護腳本壞了。

### 5.3 風險與破壞性邊界

- 維護腳本會刪除快照與資料；範圍錯誤就是 #473 的事故。apply 不同步觸發維護（與 v1.4 不同步觸發備份一致），只安裝 timer。
- 即使 client 不再 prune，SeaweedFS 沒有 append-only，持有寫入權限的 client 被入侵時仍能刪自己可寫的資料。獨立 credential（PR 2）的效益是限縮影響範圍，不是防刪除。
- 已退役主機的舊快照不在 member 清單內，不會再被修剪；仍由 decommission 的人工處置負責。
- #360（env 檔以單引號寫入秘密）與 #399（rescue 無條件停用 timer）改的是同一支腳本與 env 檔，PR 1 會碰到同一段程式碼，建議先修或同一批處理，避免衝突與複製既有缺陷。
