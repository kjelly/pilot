# Runbook — restic-backup（跨主機通用 restic 備份到 S3）

> 撰寫日期：2026-07-06 (UTC)；v1.1 補 FreeIPA 災難復原演練（見 §6）
> 對齊：`docs/verification/restic-backup.md`（v1.6，見 §5.1）、`playbooks/apply/restic-backup-apply.yml`、
> `docs/verification/restic-maintenance.md`、`playbooks/apply/restic-maintenance-apply.yml`
> 維護者：sre
>
> v1.2 (2026-07-17)：原本獨立的可重複步驟清單
> `docs/runbooks/restic-backup-dr-drill-test-plan.md` 已整併進本檔 §6（含
> VM 建立、S3 identity、bucket、teardown 與統一 gotcha 表），該檔已歸檔到
> `docs/runbooks/archived/`。§6 現在**同時是**帶真實輸出的紀錄**及**可直接
> 複製貼上重跑的步驟清單，不需要再對照兩份文件。

---

## 0. 目標與範圍

用 [restic](https://restic.net/) 把「本專案有用到的軟體」的資料與設定檔加密
備份到 S3。目的地預設是本專案自建的 `docs/verification/seaweedfs-s3.md`
（SeaweedFS S3 gateway），也可以整個覆寫成外部/獨立 S3。備份範圍（路徑清單、
備份前置指令）逐主機可覆寫，比照 `wazuh-fim.md` 的 `wazuh_fim_directories`
設計——見 `docs/verification/restic-backup.md` §1.5。

本 runbook 涵蓋兩台 vm-target：一台跑 `seaweedfs-s3-apply.yml` 當備份目的地
（`s3-dest`），一台跑 `restic-backup-apply.yml` 當被備份的主機
（`restic-backup`）。

---

## 1. §0.5 事實快照（AGENTS.md §2）

```
$ go run ./cmd/pilot vm-target list
s3-dest         running  192.168.122.3  2  1536  15  2026-07-06
restic-backup   running  192.168.122.5  2  1536  15  2026-07-06
```

**規格對齊**：兩台都是單一 host key 的 vm-target inventory（沒有 group），
所以 apply 一律帶 `-e target_group=all`，不能沿用 `wazuh-manager.md`/
`log-server.md` 那種「host key 剛好等於 playbook 預設 group 名」的免 override
寫法——`restic-backup-apply.yml` 的 `hosts:` 預設是 `restic-backup` 這個
**group**，vm-target 的單機 inventory 裡沒有這個 group，只有同名的 **host**，
兩者在 ansible 的 pattern-matching 語意下不相等，必須顯式 `target_group=all`
才會命中。

機密（`restic_aws_access_key_id`/`restic_aws_secret_access_key`/
`restic_password`）本 runbook 用 `-e` 帶入方便重現；正式 inventory 應改用
`-e @<vault 檔>`，見 §1.5 的變數說明與 `AGENTS.md` 對機密的通則。

---

## 2. 部署（apply）

### 2.1 前置：備份目的地（SeaweedFS S3 gateway）

```bash
go run ./cmd/pilot vm-target up --name s3-dest \
    --ssh-user ubuntu --disk 15 --memory 1536 --vcpus 2 \
    --ssh-timeout 5m --boot-timeout 5m

go run ./cmd/pilot vm-target run --name s3-dest \
    playbooks/apply/docker-apply.yml \
    -e target_group=all
```

> 2026-07-17：docker preflight 改用獨立的 `playbooks/apply/docker-apply.yml`
> （原本是 `core-infra-provider-apply.yml -e infra_role=docker`），見
> `docs/runbooks/docker.md`。

實際輸出（`docker-apply.yml` 拆分後在 vm-target 上重測，見 `docs/runbooks/docker.md` §2）：

```
PLAY RECAP *********************************************************************
s3-dest                    : ok=5    changed=2    unreachable=0    failed=0    skipped=2    rescued=0    ignored=0
```

```bash
go run ./cmd/pilot vm-target run --name s3-dest \
    playbooks/apply/seaweedfs-s3-apply.yml -e target_group=all
```

實際輸出：

```
PLAY RECAP *********************************************************************
s3-dest                    : ok=9    changed=6    unreachable=0    failed=0    skipped=2    rescued=0    ignored=0
```

> 到這一步 SeaweedFS S3 gateway 是**預設的匿名模式**（`seaweedfs-s3.md` 的
> C6-C8 已知偏差）——這對純 `curl` 的 smoke test 夠用，但 §5 會說明這對
> `restic` **不夠用**，需要額外一步。

### 2.2 首次 apply restic-backup（會先踩到一個真的 bug，見 §5）

```bash
go run ./cmd/pilot vm-target up --name restic-backup \
    --ssh-user ubuntu --disk 15 --memory 1536 --vcpus 2 \
    --ssh-timeout 5m --boot-timeout 5m

go run ./cmd/pilot vm-target run --name restic-backup \
    playbooks/apply/restic-backup-apply.yml \
    -e target_group=all \
    -e restic_s3_target_host=192.168.122.3 \
    -e restic_aws_access_key_id=sandbox-access-key \
    -e restic_aws_secret_access_key=sandbox-secret-key \
    -e restic_password=sandbox-repo-password-123
```

第一次跑，實際輸出（失敗，rescue 自動接手清掉機密檔+停用 timer）：

```
TASK [Step 11: Run one backup now if needed (spec C4, C5, C6)] *****************
[ERROR]: Task failed: Module failed: Unable to start service restic-backup.service: Job for restic-backup.service failed because the control process exited with error code.

TASK [ROLLBACK — stop and disable the timer] ***********************************
changed: [restic-backup]

TASK [ROLLBACK — remove the env file (contains secrets)] ***********************
changed: [restic-backup]

PLAY RECAP *********************************************************************
restic-backup              : ok=15   changed=10   unreachable=0    failed=1    skipped=0    rescued=1    ignored=0
```

`journalctl -u restic-backup.service` 的真正錯誤：

```
Fatal: create key in repository at s3:http://s3-backup-server:8333/pilot-restic-backup failed: client.PutObject: Signed request requires setting up SeaweedFS S3 authentication
```

根因與修法見 §5「Bug 1」。修好後（在 `s3-dest` 掛上 `-s3.config` identity
檔並讓 access/secret key 跟 restic 端一致）重跑同一條指令：

```
TASK [Step 11: Run one backup now if needed (spec C4, C5, C6)] *****************
changed: [restic-backup]

PLAY RECAP *********************************************************************
restic-backup              : ok=12   changed=1    unreachable=0    failed=0    skipped=1    rescued=0    ignored=0
```

---

## 3. Verify

```bash
go run ./cmd/pilot vm-target verify --name restic-backup \
    docs/verification/restic-backup.md
```

實際輸出：

```
verdict: **PASS**  (pass=10 fail=0 skip=0)
```

完整報告：

```
| ID | Status | Detail |
|----|--------|--------|
| C1 | pass | rc-from-stdout=0 matches expected 0 |
| C2 | pass | rc-from-stdout=0 matches expected 0 |
| C3 | pass | rc-from-stdout=600 matches expected 600 |
| C4 | pass | rc-from-stdout=0 matches expected 0 |
| C5 | pass | rc-from-stdout=0 matches expected 0 |
| C6 | pass | rc-from-stdout=0 matches expected 0 |
| C7 | pass | rc-from-stdout=0 matches expected 0 |
| C8 | pass | rc-from-stdout=0 matches expected 0 |
| C9 | pass | rc-from-stdout=0 matches expected 0 |
| C10 | pass | rc-from-stdout=0 matches expected 0 |
```

`rc-from-stdout=` 前綴代表這是真的跑出來的 rc（不是巧合的 fallback 值），
見 `docs/verification/wazuh-fim.md` §5 對這個 detail 欄位的說明。

---

## 4. 冪等性 + 逐主機自訂路徑（實測）

### 4.1 冪等檢查：同樣變數重跑，changed=0

```bash
go run ./cmd/pilot vm-target run --name restic-backup \
    playbooks/apply/restic-backup-apply.yml \
    -e target_group=all -e restic_s3_target_host=192.168.122.3 \
    -e restic_aws_access_key_id=sandbox-access-key \
    -e restic_aws_secret_access_key=sandbox-secret-key \
    -e restic_password=sandbox-repo-password-123
```

實際輸出：

```
TASK [Step 11: Run one backup now if needed (spec C4, C5, C6)] *****************
skipping: [restic-backup]

PLAY RECAP *********************************************************************
restic-backup              : ok=11   changed=0    unreachable=0    failed=0    skipped=2    rescued=0    ignored=0
```

`Step 11` 被跳過（已有快照、env/腳本都沒變），這是刻意設計的條件觸發（見 §5
「Bug 2」），不是意外的 no-op。

### 4.2 負向測試：沒填目的地，apply 必須在任何 mutation 前乾淨失敗

```bash
go run ./cmd/pilot vm-target run --name restic-backup \
    playbooks/apply/restic-backup-apply.yml \
    -e target_group=all \
    -e restic_aws_access_key_id=x -e restic_aws_secret_access_key=y -e restic_password=z
```

實際輸出：

```
TASK [Gate: backup destination must be resolvable] *****************************
fatal: [restic-backup]: FAILED! => {
    "assertion": "(restic_s3_target_host | length > 0) or (restic_s3_alias not in restic_repository)",
    "changed": false,
    "evaluated_to": false,
    "msg": "restic_s3_target_host is empty AND restic_repository still uses the default s3-backup-server alias — the backup would have no reachable destination. Either pass -e restic_s3_target_host=<S3 IP/FQDN> (default SeaweedFS S3 gateway target), or override -e restic_repository=... to a fully externally-resolvable S3 endpoint."
}

PLAY RECAP *********************************************************************
restic-backup              : ok=1    changed=0    unreachable=0    failed=1    skipped=0    rescued=0    ignored=0
```

`ok=1 changed=0` — 卡在 `pre_tasks` 的 assert，沒有任何檔案/服務被動到。

### 4.3 逐主機自訂備份路徑（host_vars 覆寫的實測）

```bash
go run ./cmd/pilot vm-target run --name restic-backup \
    playbooks/apply/restic-backup-apply.yml \
    -e target_group=all -e restic_s3_target_host=192.168.122.3 \
    -e restic_aws_access_key_id=sandbox-access-key \
    -e restic_aws_secret_access_key=sandbox-secret-key \
    -e restic_password=sandbox-repo-password-123 \
    -e '{"restic_backup_paths": ["/etc", "/var/log/apt"]}'
```

實際輸出：

```
TASK [Step 11: Run one backup now if needed (spec C4, C5, C6)] *****************
changed: [restic-backup]

PLAY RECAP *********************************************************************
restic-backup              : ok=12   changed=2    unreachable=0    failed=0    skipped=1    rescued=0    ignored=0
```

env 檔內容變了（新路徑清單）→ 觸發一次新備份。用
`restic snapshots --json` 確認新快照真的涵蓋新路徑：

```json
[
  {
    "paths": ["/etc"],
    "short_id": "76f40059"
  },
  {
    "paths": ["/etc", "/var/log/apt"],
    "short_id": "8d02e88e"
  }
]
```

第二筆快照正確多了 `/var/log/apt`，第一筆（只有 `/etc`）沒被覆蓋或刪除——
restic 的快照是累加的，不是覆寫的，這也是選它而非單純 `tar` 的原因之一。
重跑 verify 仍是 10/10 PASS（`restic check` 對多快照的 repository 一樣過）。

---

## 5. 已知偏差 / 實測踩過的坑

| 問題 | 原因 | 修法 |
|------|------|------|
| **Bug 1 — `restic init` 對預設匿名模式的 SeaweedFS S3 gateway 失敗**：`Fatal: create key in repository ... Signed request requires setting up SeaweedFS S3 authentication` | `seaweedfs-s3.md` 的「匿名模式」只接受**完全不帶簽章**的請求（見該 spec §5 已知偏差，及本次同步補充的 `docs/runbooks/seaweedfs-s3.md` §5 對應列）。但 `restic` 的 S3 後端（跟 `aws` CLI/boto3 一樣）**一律**送 AWS SigV4 簽章請求，即使 access/secret key 是隨便填的字串——SeaweedFS 收到「有簽章、但沒有任何 identity 可比對」的請求時直接拒絕，跟「完全不簽章」是不同的程式路徑。這在只用純 `curl` 驗證過 `seaweedfs-s3.md` 的情況下不會被發現——本 spec 是第一個用「真正的 S3 client」對接這個 gateway 的案例 | 在 `s3-dest` 掛 `-e seaweedfs_s3_config_path=<s3.json>`（`seaweedfs-s3-apply.yml` 既有的選填變數），內容是一組 `{accessKey, secretKey}`，並讓 `restic-backup-apply.yml` 的 `restic_aws_access_key_id`/`restic_aws_secret_access_key` 跟這組值一致。**要用 `restic`（或任何簽章 S3 client）接這個 gateway，identity 設定不是「可選的加固項」，是必要條件**——跟 `seaweedfs-s3.md` 自己 C6-C8 anonymous smoke test 的定位剛好相反 |
| **Bug 2（設計階段就避免，未落地成真的 bug）— oneshot service 的 `state: started` 天生不冪等** | `ansible.builtin.systemd: name=<oneshot>.service state=started` 每次執行都會觸發，因為 oneshot 服務執行完就變回 `inactive`，下次 apply 一樣判定「需要 start」而回報 changed——跟 `spec-driven-feature-workflow` skill 點名的 `state: restarted` 陷阱是同一類問題 | 先跑一個唯讀的 `restic snapshots --json`（`changed_when: false`）查現況，只在「完全沒有快照」或「env/腳本剛被這次 apply 改過」時才觸發 `restic-backup.service`；§4.1 的冪等重跑（`changed=0`）與 §4.3 的「改路徑就觸發新快照」都證明這個條件邏輯正確 |
| **Bug 3 — apply playbook 原本只支援 Debian（`apt`），對 EL 系（FreeIPA server 用的 AlmaLinux 9）100% 會 fail** | `docs/verification/restic-backup.md` C1 原本用 `dpkg -s restic`，EL 系沒有 `dpkg` 指令，會直接以 rc=127 誤判成「沒裝」；EL9 BaseOS/AppStream 也沒有 `restic` 套件本身，需要 EPEL。這是本次拿真實 FreeIPA server（EL9）當備份對象才第一次踩到的組合——先前所有實測都在 Ubuntu vm-target 上做 | `restic-backup-apply.yml` 新增 `ansible_os_family` 分流：`Debian`→`apt`；`RedHat`→先 `dnf install epel-release` 再 `dnf install restic`。checklist C1 改成套件管理器中立的 `command -v restic`（見 spec v1.1 變更紀錄）|
| **Bug 4 — systemd oneshot service 底下 `restic` 找不到 `$HOME`，備份直接失敗** | `Fatal: ... unable to open cache: unable to locate cache directory: neither $XDG_CACHE_HOME nor $HOME are defined`。systemd 啟動的 service（即使 `User=root` 隱含執行）預設不帶 `$HOME`，跟互動式 shell 不同；`restic` 需要 `$HOME` 定位本機 metadata cache 目錄 | 備份腳本（`pilot-restic-backup.sh`）開頭補 `export HOME=/root`；Step 10 的唯讀 precheck 也補上同一行，兩處呼叫 `restic` 的地方都要一致 |
| **Bug 5 — 目的地 bucket 若從未存在，`restic`（`restic snapshots`／`restic init`）不會快速失敗，而是用遞增 backoff 重試到看起來像卡死** | SeaweedFS S3 gateway **不會**在 `PutObject`/`CreateBucket` 時自動生出不存在的 bucket（跟部分「隱式建立 bucket」的 S3 相容實作行為不同）；`restic` 的 S3 後端把「bucket does not exist」歸類成可重試錯誤，backoff 從 1s 開始每次翻倍，真的等到失敗可能要數十分鐘，观察上跟「hang 住」幾乎沒有分別。本次 FreeIPA 演練第一次 apply 就撞到——因為 `restic_s3_bucket` 預設值 `pilot-restic-backup` 從未在 SeaweedFS 上建立過（`seaweedfs-s3-apply.yml` 只會建它自己的 smoke bucket `pilot-s3-smoke`）| **兩層修法**：(1) 操作面——走本專案 SeaweedFS 目的地時，首次套用 `restic-backup-apply.yml` 前，先在該 SeaweedFS host 用 `weed shell` 手動建好 `restic_s3_bucket`（預設 `pilot-restic-backup`）：`sudo docker exec pilot-seaweedfs sh -c "echo 's3.bucket.create -name pilot-restic-backup' \| weed shell"`（跟 `seaweedfs-s3-apply.yml` 建自己 smoke bucket 用的是同一招）；(2) 程式面防禦——`restic-backup-apply.yml` 的 Step 10 precheck 與腳本內的 `restic snapshots`/`restic init` 呼叫全部包一層 `timeout 60`，即使真的忘記先建 bucket，也會在 60 秒內乾淨失敗並留下清楚的 rc 而不是無限期看似卡住 |
| **升級注意（#360）— 既有 repository 的 `restic_password` 含偶數個單引號 `'` 時，升級到修正後的 playbook，下一次 apply 會 fail closed（apply 持續失敗，直到加好 key）** | 修正前 Step 4 把每個值包成 `export RESTIC_PASSWORD='<值>'`。密碼裡的 `'` 成對（例如 `a''b`）時，這一行對 shell 仍是合法語法：`.` 讀進來不報錯，但 shell 讀到的不是設定的位元組：成對的引號被吃掉，落在引號之外的部分被 shell 處理（空白斷詞、`$`／`\`／反引號展開，`x'$(...)'y` 這種值裡的指令還會由讀這個檔的 root shell 執行）。所以那組密碼先前已經 `restic init` 過的 repository，實際是用**被改寫後的有效密碼**初始化的，不是 inventory／vault 裡設定的那串。奇數個 `'` 在修正前一般會讓檔案在結尾留下未結束的引號（syntax error），Step 10a 在 `restic init` 之前就失敗，所以通常沒有 repository 是用那種密碼建立的。修正後 Step 4 以 `quote` 輸出，shell 讀回的就是設定的位元組；Step 10a 的 `restic snapshots` 因此用設定的密碼開不了既有 repository，印出 `restic repository exists but could not be opened; refusing to initialize over it` 並失敗（fail closed：不會在既有 repository 上另外 `restic init`，也不會用設定的密碼對它備份）；apply 持續失敗直到加好 key。rescue 只還原這次 run 改過的東西：env 檔、備份腳本與 unit 檔回到升級前的內容，timer 只在這次 run 動過它時才還原成記錄的狀態，所以升級前已經在跑的備份仍用升級前的 env 檔（也就是舊的有效密碼）繼續，不會停擺 | 升級**之前**，先用舊的有效密碼（修正前 apply 渲染出的 env 檔被 shell 讀進來之後 `RESTIC_PASSWORD` 的值）對既有 repository 做 `restic key add`，把 inventory／vault 設定的密碼新增為第二把 key，再 apply 修正後的 playbook；兩把 key 都開得了 repository，備份不中斷。新 key 確認可用、不再需要舊的有效密碼之後，才考慮用 `restic key remove` 移掉舊 key。已經升級並撞到上述失敗的主機，復原做法相同（rescue 已把 env 檔還原成升級前的內容，舊的有效密碼就是 shell 讀進那個檔案之後 `RESTIC_PASSWORD` 的值；全新主機的第一次 apply 失敗時 env 檔則被移除），加完 key 再重跑 apply。密碼不含 `'` 的 repository 不受影響：修正前整個值落在單引號內、被原樣保留，修正後也是，兩邊讀到的值相同 |

### 5.1 v1.6 行為變更（kjelly/pilot#473、#360、#399）

> **狀態**：本節是 `restic-backup-apply.yml` v1.6 與新 component `restic-maintenance` 的**操作契約**。
> 行為已用真實 ansible（假 `systemctl`）與真實 restic 在本機測過（`internal/spec/restic_*_test.go`），
> 並依 AGENTS.md §1.4 在 vm-target 的多節點拓樸實跑（L3 check-mode、apply、verify、冪等、失敗注入、鎖行為量測與
> decommission）；目前有效的節點、OS、verdict 與未涵蓋範圍只在
> [LATEST.md](../evidence/restic-maintenance/LATEST.md)，這裡不重複數字。§1–§6 其餘內容描述的是 v1.5 以前的實測，節內凡提到
> 「每台自己 `forget --prune`」「apply 後自動排程」之處，以本節為準。

| 項目 | v1.5 以前 | v1.6 | 操作者要做什麼 |
|------|-----------|------|----------------|
| 備份排程 | 每台 `restic-backup` 主機 apply 後自動安裝並啟用 timer | **預設不安裝** timer；只裝 restic、env 檔、備份腳本與 `restic-backup.service`，備份只能手動 `systemctl start restic-backup.service`。`restic_backup_timer_enabled: true` 才安裝；明確 `false` 移除既有 timer；未設定時不動既有 timer | 要排程的主機在 host_vars 或 group_vars 明確設 `restic_backup_timer_enabled: true` |
| 保留與修剪 | 每台 client 備份腳本結尾都跑 `forget --keep-* --prune`，**沒有 `--host`**，共用 repository 時每台用自己的保留數修剪全部主機的快照（#473） | client 只做 `restic backup --host <inventory 名稱，小寫>`，不再 forget／prune。由與它共用同一個 repository 的 `restic-maintainer` 主機（v1.7 起每個 repository 一台，見 §5.2），對每個 member 各跑一次 `restic forget --host <member>`（套用該 member 自己的 `restic_retention_*`），最後只 `restic prune` 一次 | 把一台 `restic-backup` member 同時加進 inventory 的 `restic-maintainer` group（見 `group_vars/restic-maintainer.example.yml`）；沒有 maintainer 時 apply 只警告，repository 不會被修剪 |
| env 檔寫法 | 每個值以單引號包住（`export X='…'`），含 `'` 的秘密會讓 `. /etc/pilot/restic-env` 語法錯誤，精心構造的值能在 root shell 執行指令（#360）| 每個值經 `quote` filter 寫成 shell 安全的字串，sh／dash／bash 讀回的位元組與設定一致 | 不需動作；既有主機下次 apply 會重寫 env 檔 |
| 失敗時的 rescue | 不論哪一步失敗，一律停用 timer、刪掉 env 檔（#399）| 只還原**這次 run 改過的東西**：env 檔、備份腳本與兩個 unit 檔回到執行前記錄的內容（執行前不存在就移除）；timer 只在這次 run 動過它時才還原成記錄的 enabled／active 狀態。沒改到任何東西的失敗（例如 S3 暫時連不上）完全不動健康主機的 timer 與憑證 | 不需動作；rescue 的最終訊息會如實說明做了什麼、沒動什麼 |

**既有環境升級**（v1.5 以前已經有排程的主機）：

1. 第一次套用 v1.6 時，沒有設定 `restic_backup_timer_enabled` 的主機會輸出
   `WARN(restic_legacy_timer_untouched)`：舊 timer 被**保留不動**（它改跑 backup-only 腳本），沒有被移除。
   同時 `docs/verification/restic-backup.md` 的 C8／C9 會對這台主機 fail——這是刻意的，讓「舊 timer 還在、意圖未宣告」的狀態可見。
   C8／C9 輸出 `1` 是「已讀到 timer 的狀態、與意圖不同」；輸出 `2` 是讀不到狀態（`systemctl show` 失敗）、值不在白名單，或 `RESTIC_TIMER_ENABLED` 不是 `true`／`false`，這兩種都是 FAIL。
2. 決定每台主機的意圖：要保留排程就設 `restic_backup_timer_enabled: true`，不要就設 `false`（會移除既有 timer）。
   值必須是布林，打錯字（例如 `ture`）會在任何變更之前被 gate 擋下，不會被當成 `false` 而移除 timer。
3. 指定 maintainer（每個 repository 一台，見 §5.2）。某個 repository 沒有時，只要它有任何 member 在跑 timer，apply 就輸出 `WARN(restic_no_maintainer)`。
4. 已知未涵蓋：v1.5 以前記錄的快照，`host` 欄位是 OS hostname，與 v1.6 起固定的 `--host <inventory 名稱>`
   不同時，maintainer 的 `forget --host` 比對不到那些舊快照，也就不會修剪它們（遷移方式待實測，
   見 `docs/verification/restic-maintenance.md` §5）。

**退役 maintainer（`restic-maintenance` decommission）**：`restic-maintenance.service` 是 oneshot，修剪可能跑很久。
decommission 會先停 timer，再把正在執行的 service 以 `systemctl stop` 停掉，兩個 unit 的 `ActiveState` 都是
`inactive` 或 `failed` 之後才移除腳本與 unit 檔；停不掉、或 `systemctl show` 回答不了，整次 decommission 失敗、
檔案保留，`pilot host decommission resume` 會重試，`inspect` 也不會把仍在執行的主機報成已完成。
已記錄的限制（**尚未實測**，待在 VM 上擷取後補進 evidence）：systemd 的預設停止流程是先 SIGTERM、`TimeoutStopSec`
（預設 90 秒）之後 SIGKILL，被 SIGKILL 的 `restic prune` 可能在 repository 留下一把過期的獨占鎖，
其他 member 的備份會被擋到 restic 判定這把鎖過期為止；這是文件化的限制，不是已證實的行為，也沒有程式去清它。
被停掉的執行中 service 會以 `failed` 狀態結束（真實 systemd 實測），移除 unit 檔之後仍殘留為 not-found／failed，讓 `systemctl is-system-running` 回 `degraded`；decommission 移除檔案後會對 `failed` 的 unit 執行 `systemctl reset-failed` 清掉它。

### 5.2 v1.7 每台主機各自的 repository（kjelly/pilot#473 PR 2）

> **狀態**：操作契約。行為已用真實 ansible、真實 restic 在本機測過（`internal/spec/restic_per_host_repository_test.go`、
> `seaweedfs_s3_identities_test.go`）；C13 對真實 SeaweedFS 的拒絕輸出來自一次真實擷取
> （`internal/spec/testdata/restic-s3-isolation/`）。vm-target 實跑結果只在
> [LATEST.md](../evidence/restic-maintenance/LATEST.md)，這裡不重複。

**預設不變**：沒有設定 `restic_s3_prefix` 的主機，repository、bucket、`s3.json` 與 v1.6 完全一樣
（所有 member 共用 bucket 根目錄的同一個 repository、一組 key）。逐台 opt-in：

| 想要 | 怎麼設（host_vars） | 結果 |
|------|---------------------|------|
| 這台主機有自己的 repository | `restic_s3_prefix: "<名稱>"`，並給它自己的 `restic_password`、`restic_aws_access_key_id`、`restic_aws_secret_access_key` | repository 是 `s3:http://s3-backup-server:<port>/<bucket>/<prefix>`，apply 時對它 `restic init` 一次；seaweedfs-s3 為這把 key 產生只能讀寫 `<bucket>/<prefix>/*` 的 identity（沒有 Admin），別台主機的 key 打不進來 |
| 幾台主機共用一個 repository | 設同一個 `restic_s3_prefix`（或都不設）、同一個 `restic_password` | 它們是同一個 repository，可以共用同一把 key；該 repository 要有一台 `restic-maintainer` |
| 某台主機用另一個 bucket | `restic_s3_bucket: "<bucket>"` | seaweedfs-s3 apply 會建立它（每個 bucket 在 SeaweedFS 是一個 collection，小機器的 volume 數有限，優先用 prefix） |
| 外部 S3 | 自訂 `restic_repository` | 不受 prefix／identity 影響；不能同時設 `restic_s3_prefix`（`FATAL(restic_repository_ambiguous)`） |

**每個 repository 一台 maintainer**：`restic-maintainer` 主機只維護與它共用同一個 repository 的 member（維護腳本沿用它自己的
`/etc/pilot/restic-env`，所以只握有自己那個 repository 的 credential）。同一個 repository 有兩台以上會
`FATAL(restic_multiple_maintainers)`；不同 repository 各一台不衝突；某個 repository 沒有 maintainer 時只有
`WARN(restic_no_maintainer)`。這樣不需要任何主機持有別的 repository 的密碼。

**apply 在任何變更前就會拒絕的設定**（錯誤訊息只列主機名稱，不印密碼、key 或 secret）：

| Gate | 擋什麼 |
|------|--------|
| G1 `FATAL(restic_password_mismatch)` | 同一個 repository 的 member 用了不同的 `restic_password` |
| G2 `FATAL(restic_repository_layout)` | 同一個 S3 server 的同一個 bucket 內，bucket 根目錄的 repository 與 prefix 的 repository 並存，或一個 prefix 在另一個之內（外層的 identity 讀得到內層） |
| G3 `FATAL(restic_repository_unsafe)`／`_unparsable`／`_ambiguous` | prefix 或 bucket 含不允許的字元（萬用字元、空白、`.`／`..` 片段、前後斜線等；prefix 會寫進 S3 identity 的 action）、自建 S3 的 repository 不是 `s3:http(s)://s3-backup-server[:port]/<bucket>[/<prefix>]`、同時設 `restic_repository` 與 `restic_s3_prefix` |
| G4 `FATAL(restic_s3_key_mismatch)` | 同一把 access key id 對應到不同的 secret |
| G5 `FATAL(seaweedfs_s3_unmanaged_consumer)`（seaweedfs-s3 apply） | per-repository 模式（有 `restic_s3_prefix`，或有多把 key）下，還有其他服務在用這台 S3：Prometheus／thanos-query（endpoint 的主機部分是這台的任一名稱〔inventory 的名稱：inventory 名稱、`ansible_host`、`ipa_client_fqdn`、`<名稱>.<freeipa_domain>`；加上 apply 當下向主機重讀的 FQDN、短名與所有 IPv4／IPv6 位址，不讀一小時的 fact 快取〕，或 endpoint 是 loopback 而該 consumer 就是這台機器，或 endpoint 走 alias：alias 模式一律算使用者，不看 `thanos_s3_target_host`；consumer 自己的 gate 另外要求 alias 模式的 target 非空），或經 IP／主機名（不經 alias）連到這台的 restic member。訊息只列 `主機 (group)`。原因：per-repository 的 `s3.json` 沒有 `pilot` Admin identity，這些使用者會在 gateway 重啟後全部 `Access Denied`，apply 卻是綠的 |
| `FATAL(seaweedfs_s3_server_names_unreadable)`（seaweedfs-s3 apply，per-repository 模式） | 這台主機此刻沒有回報任何 IPv4 或 IPv6 位址（`setup` 重讀的 `ansible_all_ipv4_addresses`／`ansible_all_ipv6_addresses` 沒有定義或兩者皆空）：名稱集合為空會讓每個 consumer 都通過，所以拒絕。檢查主機的網路與 `ip` 指令，再重跑；不要靠清 fact 快取繞過 |
| `FATAL(seaweedfs_s3_member_unresolved)`（seaweedfs-s3 apply，per-repository 模式） | 有自建的 restic member（repository 的主機是 alias）無法確定它用哪一台 seaweedfs-s3：它的 `restic_s3_target_host` 不是任何一台 seaweedfs-s3 host 的名稱（inventory 名稱、`ansible_host`、`ipa_client_fqdn`、`<名稱>.<freeipa_domain>`），或同時是兩台的名稱；或 inventory 沒有 seaweedfs-s3 host。把 `restic_s3_target_host` 改成 inventory 認得的那台的名稱，或在 inventory 補上 `ansible_host` |
| `FATAL(seaweedfs_s3_member_ambiguous)`（seaweedfs-s3 apply，per-repository 模式） | 一個 member 解析到**另一台** gateway，但它的 `restic_s3_target_host` 同時也是這台此刻的位址：無法確定它要的是哪一台，兩邊都不替它寫授權 |

**seaweedfs-s3 的兩種模式**（見 `docs/verification/seaweedfs-s3.md` §5）：所有使用這台 S3 的 member 只有一組 key 且都在 bucket
根目錄時，維持單一 `pilot` identity（`s3.json` 與 v1.6 逐 byte 相同）；有 member 設了 prefix 或用了不同的 key 時，改成每把 key 一個
identity（`restic-<key 的 sha256 前 8 碼>`，只有 `Read`／`Write`／`List`，限定在該 key 的 member 的 bucket 或 `bucket/prefix/*`）。
**同一把 key 用在不同的 repository 時是它們的聯集**，apply 輸出 `WARN(restic_shared_key_across_repositories)`：
那些主機彼此讀得到、也刪得到對方的備份；要隔離就給每台（或每個 repository）自己的 key。

**per-repository 模式只支援「restic member 是這台 S3 唯一的使用者」**（G5）。legacy 的單一 `pilot` identity 同時是 Prometheus 與
thanos-query 的 identity（`thanos_aws_*` 必須等於 `restic_aws_*`）；per-repository 模式沒有它，也還沒有替 Prometheus／Thanos 推導 identity，
所以同一台 S3 上有它們時，`seaweedfs-s3-apply.yml` 會在寫入任何檔案之前拒絕（沒有 prefix、但有多把 key 的 inventory 也一樣：
原本是 legacy，現在會變成 per-repository）。可行做法：拿掉所有 `restic_s3_prefix`、所有 restic member 共用一把 key，**並且給這台 S3 主機自己的 `restic_aws_access_key_id`／
`restic_aws_secret_access_key`**（回到 legacy，行為與 v1.6 完全相同；只有 S3 主機自己有 key 時才成立，見下面的「撤銷」——pilot 已經寫過
per-repository 的 `s3.json` 時，只拿掉 prefix 會因為黏著規則而留在 per-repository）；或刪掉那台的 `s3.json` 並取消設定
`seaweedfs_s3_config_path`（匿名存取，是刻意的選擇）；或把 Prometheus／thanos-query 的 `thanos_s3_endpoint` 改成指到另一台 S3 的**非 alias** endpoint（走 alias 的 consumer 一律被視為這台的使用者，所以多台 S3 的 inventory 在 per-repository 模式下不能讓它們經 alias 用另一台）。minimal PoC（nexus 同機有 Prometheus 與
thanos-query）在為其他使用者推導 identity 完成之前不能設 `restic_s3_prefix`（見 `docs/runbooks/minimal-poc-configuration.md`）。
**member 用哪一台 S3（`store_host`）的規則**（`tasks/restic-repositories.yml` 是唯一的解析器；restic-backup、restic-maintenance、seaweedfs-s3 都讀它的結果）：

- repository 的 URL 主機部分**等於** `restic_repo_alias`（預設 `s3-backup-server`）才是自建；`s3:https://s3-backup-server.corp.example/ext` 這類只是「含有」alias 字串的外部 URL 是外部 S3，不受 prefix／identity／G2 影響，也不會觸發 `restic_repository_unparsable`。
- **repository 的身分**＝ `(scheme, 正規化後的 authority, ":port" 與路徑原樣)`：只有 authority 被正規化（host 轉小寫、alias 換成 S3 gateway 的位址、IPv6 位址加方括號、port 照寫），**bucket 與 prefix 一個字都不改**。所以：prefix 或 bucket 剛好寫成 alias 字串（`s3-backup-server`）或 gateway 的位址，是資料，不會被當成 alias 改寫，兩個這樣的 repository 不會被併成一個（它們各自 `restic init`、各自有 maintainer、G1 不要求它們同密碼）；只差大小寫的 prefix（`Data` 與 `data`）是兩個 repository（S3 key 分大小寫），只差大小寫的 access key id 是兩個 identity。副作用：host 以大小寫不同的方式寫的兩個**外部** repository（`S3.Example.COM` 與 `s3.example.com`）現在是同一個 repository，G1（同一個 repository 要同一個 `restic_password`）與 maintainer 的「一個 repository 一台」閘門會把它們當成同一個。寫成大寫的 alias（`S3-Backup-Server`）不是 alias，仍是 `FATAL(restic_repository_unparsable)`。
- 自建 member 沒有 `restic_s3_target_host` 時用 inventory 的**第一台** seaweedfs-s3 host（與 restic-backup 的目的地自動偵測相同）；有的話，用「名稱之一等於它」的那台（大小寫不分）。同一台 S3 寫成 IP、短名、FQDN、`ipa_client_fqdn` 都認得，也算同一個 repository／store（G2 與分組都用正規化後的值）。
- `restic_s3_target_host` 指到另一台 seaweedfs-s3 的 member，它的 key／scope／bucket **不會**寫進這台的 `s3.json`，也不會讓這台改成 per-repository 模式；只有 `store_host` 等於這台的 member 才會在這台得到 identity。
- 說不出是哪一台時（target 不是任何一台的名稱、或是兩台的名稱）：per-repository 模式 `FATAL(seaweedfs_s3_member_unresolved)`；legacy 模式不評估，`s3.json` 與 gateway 行為與 v1.6 逐 byte 相同。
- 多台 gateway 的 inventory 仍有未涵蓋的部分：restic-backup 的 Step 2b 把 bucket 建在 `groups['seaweedfs-s3'][0]`，不看 `store_host`（另一台 gateway 的 bucket 要自己建，或把那台排在第一）；audit-log-forwarding、wazuh-manager、dns 對自己的 S3／服務位址的同型解析不在這個修正的範圍。

**撤銷**：把一台主機從 `restic-backup` 移除、或換掉它的 key，下一次 seaweedfs-s3 apply 的 `s3.json` 就不再有舊 identity，
S3 gateway 會重啟（SeaweedFS 只在啟動時讀 `s3.json`），舊 key 隨即失效。已經 decommission 的主機要記得重跑 seaweedfs-s3 apply。
從 legacy 搬到 prefix 的部署，下一次 apply 也會把單一 `pilot` Admin identity 一併撤掉。

**最後一個 member（或最後一個 prefix）離開之後**：pilot 寫的 per-repository `s3.json` 最後一個 identity 是**標記**
（`seaweedfs_s3_managed_marker`，預設 `pilot-per-repository`，沒有 credential、沒有 action）。這台 S3 主機自己沒有
`restic_aws_*` 時，只要檔案含這個標記，模式就維持 per-repository（黏著）：沒有 member 時檔案只剩標記，所有 credential 被撤銷，
驗證仍然開著（SeaweedFS 的 `identities` 為空會關掉驗證，所以不能渲染空清單）；只剩一把共用 key、全在 bucket 根目錄時，檔案是那把 key
的一個根目錄範圍 identity，被移走的 key 不在檔案裡。apply 會輸出 `WARN(seaweedfs_s3_per_repository_kept)`（不含 key），`--check` 會預測
這個變更。**只拿掉 prefix 不會回到單一 `pilot` identity**；要交還給 legacy，給這台 S3 主機自己的 `restic_aws_access_key_id`／
`restic_aws_secret_access_key`，下一次 apply 就渲染 legacy 的檔案（標記消失）；或刪掉檔案並取消設定 `seaweedfs_s3_config_path`（匿名）。
黏著規則不會接管手寫的 `s3.json`（沒有標記）：沒有 member 需要 per-repository identity、這台也沒有自己的 `restic_aws_*` 時原樣不動；member 帶 prefix 或用不同 key 時，那個路徑本來就由 per-repository 渲染寫入（PR 2 既有設計）。已知未涵蓋：舊模式下 S3 主機自己的 key 被拿掉、檔案已掛進容器但磁碟上的檔案不見、
把標記手動複製進一個檔案（等於把它交給 pilot 管）。

**搬遷既有 repository**：加上 `restic_s3_prefix` 會指向一個全新的 repository，不會搬動 bucket 根目錄裡原有的資料；
要保留舊快照，請先用 `restic copy` 把它們複製進新 repository，或讓該主機繼續用 bucket 根目錄的 repository。

**未涵蓋（#473 PR 2 的已知缺口）**：(1) `-e restic_s3_target_host=…` 這種 extra var 會蓋掉每台主機自己的 target，所有 member 因而落在同一台 gateway（Ansible 變數優先序，既有行為）；(2) restic-backup 的 Step 2b、prometheus、thanos-query 用子字串判斷 bucket 是否已存在，bucket 名稱互為子字串時會誤判，Step 2b 的 bucket 一律建在第一台 seaweedfs-s3；(3) 以 `join(':')` 組合的比對（key／secret）在值含 `:` 時有歧義，只用於比較、不寫入檔案；(4) `contracts/restic-backup.yaml` 以 `notContains s3-backup-server` 當第三種「自建」的定義，沒有改成讀解析器；(5) 其他 playbook 的 `unique`／`groupby` 預設不分大小寫（約 40 處，多數是 `unique|length` 的唯一性 gate），只登記在 ratchet allowlist，沒有改行為。

**範圍之外**：systemd `EnvironmentFile=` 的同類問題（agent-controller、detection-engine）追蹤在 #390，
S3 秘密寫進手寫 JSON／YAML（SeaweedFS `s3.json`、Thanos／Prometheus `objstore.yml`）追蹤在 #391。#399 的另一半
`host-monitoring`（rescue 無條件停用 node_exporter）在同一個 PR 處理，見 `docs/runbooks/host-monitoring.md` §4b。

---

## 6. FreeIPA server + client 災難復原演練（實測；建置沿用 2026-07-06，
故障/復原重測於 2026-07-17）

> 目的：用本專案既有的 `freeipa-server`/`freeipa-client` 當「有實際資料/設定檔
> 的軟體」範例，驗證 `restic-backup` 真的能保護到這些資料——不只是「有跑
> `restic backup` 沒報錯」，而是**故意打斷 server、讓 client 登入失敗，再從
> 備份救回來、確認整條認證/授權鏈路恢復**。
>
> 本節原本分散在本檔與已歸檔的 `restic-backup-dr-drill-test-plan.md`
> 兩份文件；2026-07-17 整併時，§6.1–§6.2（VM 建立、S3 signed identity）
> 的指令沿用 2026-07-06 原始真實輸出（未重跑，因指令本身未變更）；
> §6.3 起（FreeIPA 部署、restic apply、故障注入、還原、三份 spec 重驗）
> 於 2026-07-17（Git SHA `b80ca43`）用本次整併驗證的環境**重新實跑**，
> 下方輸出為當次真實結果，取代舊有的 2026-07-06 DR 段輸出。

### 6.0 拓撲與角色

三台 vm-target，角色名稱可自訂（`--name` 只是 label，不影響 playbook 判斷）：

| 角色 | 本次重測使用的 target 名稱 | OS | IP（本次） |
|---|---|---|---|
| FreeIPA server（被破壞/被備份對象） | `freeipa-server` | AlmaLinux 9.8 | 192.168.122.3 |
| FreeIPA client（觀察登入/授權是否恢復） | `client-vm`（即 `freeipa-client` 角色） | Ubuntu 24.04 | 192.168.122.6 |
| S3 備份目的地（SeaweedFS S3 gateway） | `nexus`（即 `s3-dest` 角色） | Ubuntu 24.04 | 192.168.122.5 |

vault 至少需要 `ipa_admin_password`（`ipa_dm_password` 未設時自動沿用同一組密碼，
見 `freeipa-server-apply.yml` 的 `ipa_dm_password: "{{ ipa_admin_password }}"`
預設）；restic 側機密本節沿用 `-e` 直接帶入方便重現，正式環境建議改
`-e @<vault 檔>` 附加同名 key（`restic_password`/`restic_aws_access_key_id`/
`restic_aws_secret_access_key`，見 `vault.example.all.yaml`）。

### 6.1 起 3 台 VM（沿用 2026-07-06 原始真實輸出，指令未變更故未重跑）

```bash
go run ./cmd/pilot vm-target up --name freeipa-server --base-image almalinux-9 \
    --ssh-user ubuntu --vcpus 2 --memory 4096 --disk 30 \
    --ssh-timeout 8m --boot-timeout 8m

go run ./cmd/pilot vm-target up --name freeipa-client \
    --ssh-user ubuntu --vcpus 2 --memory 2048 --disk 20 \
    --ssh-timeout 8m --boot-timeout 8m

go run ./cmd/pilot vm-target up --name s3-dest \
    --ssh-user ubuntu --vcpus 2 --memory 1536 --disk 15 \
    --ssh-timeout 5m --boot-timeout 5m
```

**預期結果**：三台都印出 `✓ target <name> up`，各自拿到一個
`192.168.122.x` 靜態 IP。`virt-customize ... supermin exited` 警告是已知
無害訊息（見 `vm-target-spec-testing` skill），忽略即可。

> 本次（2026-07-17）整併驗證重用既有 vm-target pool 中已存在、角色相符的
> 三台 VM，改用 `go run ./cmd/pilot vm-target reset --name <target>`
> （revert 回 pristine post-boot state，跟全新 `up` 是同一份 base image
> 的乾淨起點，效果等價）取代重新 `up`，省下建置時間；`up` 指令本身仍是
> 未來從零建置時的正確做法，維持不變。

驗證就緒 + 互通：

```bash
go run ./cmd/pilot vm-target exec --name freeipa-server -- sudo -n id
go run ./cmd/pilot vm-target exec --name freeipa-client -- sudo -n id
go run ./cmd/pilot vm-target exec --name s3-dest -- sudo -n id
```

### 6.2 部署備份目的地（SeaweedFS S3，掛簽章 identity）

**必須先掛 identity 設定再啟動**——SeaweedFS 預設匿名模式會拒絕 `restic`
（簽章 client），見 §6.9 gotcha 表第 1 條、§5 Bug 1。

```bash
go run ./cmd/pilot vm-target run --name s3-dest \
    playbooks/apply/docker-apply.yml \
    -e target_group=all

go run ./cmd/pilot vm-target exec --name s3-dest -- sudo mkdir -p /etc/seaweedfs
go run ./cmd/pilot vm-target exec --name s3-dest -- sudo tee /etc/seaweedfs/s3.json <<'EOF'
{"identities":[{"name":"restic-backup","credentials":[{"accessKey":"sandbox-access-key","secretKey":"sandbox-secret-key"}],"actions":["Admin","Read","Write"]}]}
EOF

go run ./cmd/pilot vm-target run --name s3-dest \
    playbooks/apply/seaweedfs-s3-apply.yml \
    -e target_group=all -e seaweedfs_s3_config_path=/etc/seaweedfs/s3.json
```

**預期結果**：`PLAY RECAP ... failed=0`。

> **2026-07-17 重測發現：手動建 bucket 這步現在已經是防禦性動作，不再是
> 必要條件**——`seaweedfs-s3-apply.yml` 目前預設
> `seaweedfs_extra_buckets: ["pilot-restic-backup"]`，apply 本身就會
> 自動建好 restic 要用的 bucket（本次重測的真實 PLAY RECAP：
> `TASK [SeaweedFS — create extra S3 buckets (idempotent)] changed: [nexus] => (item=pilot-restic-backup)`）。
> §5 Bug 5 記載的手動 `weed shell` 建 bucket 步驟現在是**歷史包袱**，
> 保留下方指令純粹當作「萬一 `seaweedfs_extra_buckets` 被覆寫成不含這個
> bucket 名稱」時的手動備援：

```bash
go run ./cmd/pilot vm-target exec --name s3-dest -- \
    sudo docker exec pilot-seaweedfs sh -c "echo 's3.bucket.create -name pilot-restic-backup' | weed shell"
```

記下 `s3-dest` 的 IP（後面步驟要用）：

```bash
go run ./cmd/pilot vm-target list
```

### 6.3 部署 FreeIPA server + client，建立登入基線（2026-07-17 真實輸出）

```bash
go run ./cmd/pilot vm-target run --name freeipa-server \
    playbooks/apply/freeipa-server-apply.yml \
    -e target_group=all -e ipa_server_ip=192.168.122.3 \
    -e @~/.vault/main.yaml
```

真實 PLAY RECAP：

```
PLAY RECAP *********************************************************************
freeipa-server             : ok=30   changed=10   unreachable=0    failed=0    skipped=5    rescued=0    ignored=0
```

```bash
go run ./cmd/pilot vm-target verify --name freeipa-server docs/verification/freeipa-server.md --timeout 40
```

**第一次 verify 真實輸出**：`FAIL total=18 pass=17 fail=1`——`C16`（389-ds
稽核日誌檔已寫入）回 `rc=2`。這是 apply 最後一步「寫入 dummy 描述觸發稽核
寫入」跟 verify 之間的短暫 race（稽核檔剛觸發寫入、尚未真正落盤），不是稽核
功能沒開；**立即重跑 verify 兩次都乾淨 PASS**：

```
verdict: **PASS**  (pass=18 fail=0 skip=0)
```

（新 gotcha，見 §6.9 表最後一列。）

```bash
go run ./cmd/pilot vm-target run --name freeipa-server \
    playbooks/test/fixtures/freeipa-client-fixtures.yml \
    -e fixtures_target_group=all -e @~/.vault/main.yaml
```

真實 PLAY RECAP：`ok=7 changed=4 failed=0`（建立 `pilotuser` + sudo 規則
`pilot-all`）。

```bash
go run ./cmd/pilot vm-target run --name freeipa-client \
    playbooks/apply/freeipa-client-apply.yml \
    -e target_group=all -e ipa_server_ip=192.168.122.3 \
    -e ipa_verify_user=pilotuser -e @~/.vault/main.yaml

go run ./cmd/pilot vm-target verify --name freeipa-client docs/verification/freeipa-client.md --timeout 40
```

真實輸出：`ok=25 changed=13 failed=0`；verify **PASS pass=10 fail=0 skip=0**
（一次就過，未踩到 C8 sudo 快取冷啟動 gotcha）。

端到端登入基線（真實輸出）：

```
$ id pilotuser@ipa.pilot.internal
uid=275400003(pilotuser) gid=275400003(pilotuser) groups=275400003(pilotuser)

$ sudo runuser -u pilotuser -- sudo -n -l
User pilotuser may run the following commands on client-vm:
    (root) NOPASSWD: ALL
```

（uid 跟 2026-07-06 的 552800003 不同，是 IPA 幫每個 realm 生命週期分配的
uidNumber 範圍不同，非異常。）

### 6.4 在 FreeIPA server 上套用 restic-backup（FreeIPA 專用範圍）

```bash
go run ./cmd/pilot vm-target run --name freeipa-server \
    playbooks/apply/restic-backup-apply.yml \
    -e target_group=all \
    -e restic_s3_target_host=192.168.122.5 \
    -e restic_aws_access_key_id=sandbox-access-key \
    -e restic_aws_secret_access_key=sandbox-secret-key \
    -e restic_password=sandbox-repo-password-123 \
    -e '{"restic_backup_paths": ["/etc", "/var/lib/ipa/backup"]}' \
    -e restic_backup_pre_hook="ipa-backup --data --logs"
```

本次乾淨一次過（§5 Bug 3–5 對應的修法都已經在 playbook 裡，未再踩到）：

```
PLAY RECAP *********************************************************************
freeipa-server             : ok=18   changed=11   unreachable=0    failed=0    skipped=5    rescued=0    ignored=0
```

`pilot vm-target verify --name freeipa-server docs/verification/restic-backup.md`
→ **PASS pass=10 fail=0 skip=0**。快照內容確認涵蓋正確路徑：

```json
{"paths":["/etc","/var/lib/ipa/backup"],"hostname":"ipa1.ipa.pilot.internal",
 "summary":{"files_new":1006,"data_added":30335702},"short_id":"0927137b"}
```

冪等重跑（同樣變數）：`changed=0`（Step 11 因「已有快照且 env/腳本沒變」
被跳過）：

```
PLAY RECAP *********************************************************************
freeipa-server             : ok=16   changed=0    unreachable=0    failed=0    skipped=7    rescued=0    ignored=0
```

**建立可辨識測試資料，證明「最新快照真的包含它」**（2026-07-17 新增的重測
步驟，原 2026-07-06 演練沒做這步，直接沿用既有快照）：

```bash
go run ./cmd/pilot vm-target exec --name freeipa-server -- \
    sudo bash -c 'echo "dr-drill-marker-20260717-restic-consolidation" > /etc/dr-drill-marker.txt'
go run ./cmd/pilot vm-target exec --name freeipa-server -- sudo systemctl start restic-backup.service
go run ./cmd/pilot vm-target exec --name freeipa-server -- \
    sudo bash -c '. /etc/pilot/restic-env && export HOME=/root && restic ls latest /etc/dr-drill-marker.txt'
```

真實輸出（確認新快照 `e8123314` 真的收錄了這個檔案）：

```
snapshot e8123314 of [/etc /var/lib/ipa/backup] at 2026-07-17 06:34:03... by root@ipa1.ipa.pilot.internal filtered by [/etc/dr-drill-marker.txt]:
/etc/dr-drill-marker.txt
```

### 6.5 打斷 server：刪除 389-ds 設定檔

第一次嘗試只刪單一檔 `/etc/dirsrv/slapd-IPA-PILOT-INTERNAL/dse.ldif`
**不夠**——389-ds 自己在同一個目錄留了 `dse.ldif.bak`/`dse.ldif.startOK`，
`ipactl start` 時會自動從這兩份補檔案復原，服務照樣正常起來（389-ds 自帶的
自我修復機制）。改成刪掉**整個設定目錄**才是真正會讓 389-ds 起不來的破壞：

```bash
sudo ipactl stop
sudo rm -rf /etc/dirsrv/slapd-IPA-PILOT-INTERNAL
sudo ipactl start
```

真實輸出（服務啟動失敗）：

```
Starting Directory Service
Failed to start Directory Service: CalledProcessError(Command ['/bin/systemctl', 'start', 'dirsrv@IPA-PILOT-INTERNAL.service'] returned non-zero exit status 1)

$ sudo ipactl status
Directory Service: STOPPED
Directory Service must be running in order to obtain status of other services
```

LDAP（389）/ Kerberos（88）埠確認不再 listening（`ss -tln` 對 `:389 `/`:88 `
均無命中）。

### 6.6 確認 client 端登入真的失敗

清掉 client 的 SSSD 快取、重啟 SSSD，強制走「即時查 server」而非吃舊快取
（不清快取的話，短時間內 `id`/`sudo -l` 會因為快取命中而看起來「還是通的」，
掩蓋了 server 其實已經掛掉的事實）：

```bash
sudo rm -f /var/lib/sss/db/cache_ipa.pilot.internal.ldb \
           /var/lib/sss/db/timestamps_ipa.pilot.internal.ldb
sudo systemctl restart sssd
```

真實輸出（登入/授權都失敗）：

```
$ id pilotuser@ipa.pilot.internal
id: 'pilotuser@ipa.pilot.internal': no such user

$ sudo runuser -u pilotuser -- sudo -n -l
runuser: user pilotuser does not exist or the user entry does not contain all the required fields
```

**故障因果鏈完整成立**：server 設定檔遺失 → 389-ds 起不來 → LDAP/Kerberos 埠
關閉 → client 端 SSSD 查不到帳號 → 認證與 sudo 授權雙雙失效。

### 6.7 從 restic 備份還原、確認系統恢復正常

在 server 上用 restic 把 `/etc/dirsrv` 從最新快照救回來：

```bash
. /etc/pilot/restic-env && export HOME=/root
restic restore latest --target / --include /etc/dirsrv -v
```

真實輸出：

```
restoring snapshot e8123314 of [/etc /var/lib/ipa/backup] at 2026-07-17 06:34:03... to /
Summary: Restored 44 / 43 files/dirs (992.978 KiB / 992.978 KiB) in 0:00, skipped 4 files/dirs 17.284 KiB
```

（還原回來的檔案 owner/權限跟原本一致——`dirsrv:dirsrv`，restic 以 root 執行
時預設保留原始 owner/mode，不需要額外修權限。）

重新啟動、確認服務健康：

```
$ sudo ipactl start
Starting Directory Service
Starting krb5kdc Service
Starting kadmin Service
Starting named Service
Starting httpd Service
Starting ipa-custodia Service
Starting pki-tomcatd Service
Starting ipa-otpd Service
Starting ipa-dnskeysyncd Service
ipa: INFO: The ipactl command was successful

$ sudo ipactl status
Directory Service: RUNNING
krb5kdc Service: RUNNING
kadmin Service: RUNNING
named Service: RUNNING
httpd Service: RUNNING
ipa-custodia Service: RUNNING
pki-tomcatd Service: RUNNING
ipa-otpd Service: RUNNING
ipa-dnskeysyncd Service: RUNNING
```

> 本次重測服務清單多了 `named`/`ipa-dnskeysyncd`（2026-07-06 演練只有 7 個
> 服務）——`freeipa-server-apply.yml` 的 `ipa_setup_dns` 實際預設是 `true`
> （`ipa_setup_dns: "{{ freeipa_setup_dns | default(true) }}"`）。這是本次
> 整併重測發現的真實文件/程式落差：`docs/verification/freeipa-server.md`
> §1 當時記載「預設 `false`」，已於同一次整併作業更正為 `true`（見該檔
> v1.3 變更紀錄）；不影響本次 DR 演練的通過條件（C17/C18 兩種狀態都設計
> 成能乾淨過）。

`pilot vm-target verify --name freeipa-server docs/verification/freeipa-server.md`
→ **PASS pass=18 fail=0 skip=0**（跟 §6.3 基線一致）。

清掉 client 快取、重啟 SSSD 後，登入/授權雙雙恢復：

```
$ id pilotuser@ipa.pilot.internal
uid=275400003(pilotuser) gid=275400003(pilotuser) groups=275400003(pilotuser)

$ sudo runuser -u pilotuser -- sudo -n -l
User pilotuser may run the following commands on client-vm:
    (root) NOPASSWD: ALL
```

`pilot vm-target verify --name freeipa-client docs/verification/freeipa-client.md`
→ **PASS pass=10 fail=0 skip=0**。`restic-backup` 本身的 spec 也重新
verify 一次確認未受影響 → **PASS pass=10 fail=0 skip=0**。

**這步過了，DR 演練就算成功。**

### 6.8 收尾：Teardown

```bash
go run ./cmd/pilot vm-target down --name freeipa-client
go run ./cmd/pilot vm-target down --name freeipa-server
go run ./cmd/pilot vm-target down --name s3-dest
go run ./cmd/pilot vm-target list   # 確認為空
```

> 本次整併重測選擇**保留**三台 VM（`vm-target snapshot --tag
> post-workstream-a`）供同一次整併作業後續 workstream 沿用，未執行上方
> `down`；下次要做乾淨的 DR 演練、且不需要保留環境給後續工作時，才需要跑
> 完整 teardown。

### 6.9 演練結論 + 統一 gotcha 表

- **restic-backup 對 FreeIPA server 的保護鏈路是真的**：從「刪設定檔 → 服務
  掛掉 → client 認證/授權失效」到「restic restore → 服務恢復 → client
  認證/授權恢復」，每一步都是真實指令、真實輸出，不是紙上談兵。
- 2026-07-06 首次演練發現並修好 3 個真事故（Bug 3–5，見 §5）；2026-07-17
  整併重測**未再踩到**這三個舊 bug（已在 playbook 修好），但發現了下方表格
  最後兩列的新事項。
- 389-ds 自己的 `dse.ldif.bak`/`.startOK` 自我修復機制、SSSD 本機快取，都
  可能讓「看起來系統正常」掩蓋「其實 server 已經掛了」的事實——驗證故障/
  復原時要注意繞過這兩層快取，才是量測真實狀態。

本表是 DR 演練專屬 gotcha（跟通用 restic-backup 的 §5 Bug 表不同層次，
兩份都要看）：

| 症狀 | 原因 | 解法 |
|---|---|---|
| 刪了 `dse.ldif`，`ipactl start` 卻還是正常起來 | 389-ds 自己在同目錄留了 `dse.ldif.bak`/`.startOK`，`ipactl start` 會自動從中復原 | 要模擬「真的救不回來」的故障，得刪整個 `/etc/dirsrv/slapd-<instance>` 目錄，不能只刪一個檔（見 §6.5） |
| server 明明已經掛了，client 的 `id`/`sudo -l` 卻還是成功 | SSSD 本機快取還沒過期，命中舊快取而非即時查 LDAP | 清 `/var/lib/sss/db/cache_*.ldb`/`timestamps_*.ldb` 並 `systemctl restart sssd` 再測（見 §6.6） |
| `freeipa-client-apply.yml` 的 C8 verify 第一次 fail：`sudo: a terminal is required to read the password` | 剛 enroll 完，SSSD 的 sudo 快取還沒刷新 | `sudo rm -f /var/lib/sss/db/*.ldb && sudo systemctl restart sssd` 後重跑 verify（2026-07-17 本次重測未踩到，一次就過，但仍是已知可能出現的偏差） |
| `pilot vm-target run --name <某台> ...` 顯示 `skipping: no hosts matched` | apply playbook 的 `hosts:` 預設是角色 group 名，vm-target 單機 inventory 只有同名的 **host**、沒有這個 **group** | 一律加 `-e target_group=all` |
| `pilot vm-target verify` 對 C16（389-ds 稽核日誌檔已寫入）第一次回 `rc=2`，緊接著重跑就 PASS | apply 最後一步「寫入 dummy 描述觸發稽核寫入」跟稽核檔實際落盤之間有短暫 race；verify 若緊接在 apply 完成後立刻執行可能撞到 | 重跑一次 verify（2026-07-17 本次重測實測：第一次 FAIL pass=17 fail=1，間隔數秒後連續兩次重跑皆 PASS pass=18 fail=0） |
| `ipactl start` 印出 `named`/`ipa-dnskeysyncd`（DNS 相關服務），比 2026-07-06 首次演練多兩個服務 | `playbooks/apply/freeipa-server-apply.yml` 的 `ipa_setup_dns`/`ipa_setup_ntp` 實際預設都是 `true`（由 FreeIPA 自己管理 DNS/NTP），2026-07-17 整併重測發現時 `docs/verification/freeipa-server.md` 文件記載跟程式碼不一致 | 已修：`docs/verification/freeipa-server.md` v1.3 更正文件描述以符合程式碼；要精確重現「DNS/NTP 由既有 role 管理、FreeIPA 不管」則顯式 `-e ipa_setup_dns=false -e ipa_setup_ntp=false` |

---

## 7. 變更紀錄

| 日期 | 版本 | 變更 | 變更者 |
|------|------|------|--------|
| 2026-07-06 | v1.0 | 初版：restic 備份到 S3（預設本專案自建 SeaweedFS S3 gateway），實測踩到「匿名 S3 gateway 對簽章 client 拒絕」的真事故，修法為掛 SeaweedFS identity 設定；驗證通過 10/10、冪等重跑 changed=0、逐主機自訂路徑正確累加快照、負向測試（無目的地）在任何 mutation 前乾淨失敗 | sre |
| 2026-07-06 | v1.1 | 新增 §6：用 FreeIPA server/client 做完整的備份/故障/還原演練，實測踩到並修好 3 個真事故（EL9 不支援、systemd oneshot 缺 `$HOME`、SeaweedFS bucket 不存在時的 retry storm，見 §5 Bug 3–5），演練最終 PASS：server/client/restic-backup 三份 spec 故障前後皆綠燈 | sre |
| 2026-07-17 | v1.2 | 文件整併：`restic-backup-dr-drill-test-plan.md` 併入 §6（該檔已歸檔），§6 從「證據記錄」升級為「證據記錄+可重跑步驟清單」二合一。§6.3 起（FreeIPA 部署、restic apply、故障注入、還原、三份 spec 重驗）於本次整併時重新實跑，全部 PASS；發現並記錄 2 個新事項：(1) C16 verify 緊接 apply 之後有短暫 race，重跑即過；(2) `ipa_setup_dns`/`ipa_setup_ntp` 實際預設 `true`，跟 `freeipa-server.md` 文件記載的 `false` 不一致——已在同一次整併作業修好 `freeipa-server.md`（v1.3）。新增建立可辨識標記檔、確認其被最新快照收錄的步驟，加強 DR 證據力；新增 §6.9 統一 DR 專屬 gotcha 表 | sre |
| 2026-11-19 | v1.3 | §5 新增「升級注意（#360）」：Step 4 的 env 檔改用 `quote` 輸出後，含偶數個 `'` 的既有 `restic_password` 會讓 Step 10a 以 fail closed 結束、備份停擺；升級前須先用舊的有效密碼對既有 repository `restic key add` 加入設定的密碼 | pilot |
| 2026-12-01 | v1.6 | **目前有效的 vm-target 實跑結果見 `docs/evidence/restic-maintenance/LATEST.md`**（kjelly/pilot#473、#360、#399）：新增 §5.1。client 備份腳本不再執行 `forget --prune`，改由新 component `restic-maintenance` 對每個 member 逐主機套用保留；備份 timer 預設不安裝（`restic_backup_timer_enabled`）；env 檔改用 `quote` filter；rescue 只還原這次 run 改過的東西。以真實 restic 與真實 ansible（假 `systemctl`）的本機行為測試證明：maintainer 不會修剪其他主機的快照（突變驗證：拿掉 `--host` 會得到 host-a=3、host-b=3，即 #473 的原始症狀）、20 種含引號／`$()`／反引號的秘密原樣讀回且不執行指令、失敗在變更前發生時健康主機的 timer 與憑證不動 | pilot（草稿）|
| 2026-12-03 | v1.7 | 新增 §5.2：每台主機可以有自己的 repository（`restic_s3_prefix`，預設不變）、每個 repository 一台 maintainer、apply 前的 gate G1–G4、seaweedfs-s3 依 member 衍生每把 key 一個限定範圍的 identity、撤銷與搬遷注意事項（kjelly/pilot#473 PR 2） | pilot |
