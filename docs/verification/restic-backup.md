# Verification Spec — restic-backup（跨主機通用 restic 備份到 S3，涵蓋本專案各軟體的資料/設定檔）

> 版本：v1.7（v1.0 的通用骨架已於 vm-target 沙盒實測；v1.1 用真實的 FreeIPA
> server/client 做完整備份/故障/還原演練，修好 3 個真事故，見 §8 與
> `docs/runbooks/restic-backup.md` §5–§6；v1.2 讓多主機共用 repository 的並行驗證
> 以有界 lock 等待安全完成；v1.3 用 `> 驗證逾時：` 讓這份 spec 自己宣告所需的
> 逾時秒數，`pilot verify` 會自動套用——不用再靠操作者記得手動加 `--timeout 180`，
> 見 round 13 教訓 `docs/runbooks/minimal-poc-architecture.md`；v1.4 不在 apply
> 期間同步建立 snapshot，避免同 repository 的 timer/host 併發互鎖；timer 以隨機
> 延遲錯峰，repository 寫入以有界 lock 等待完成；v1.5 補完 v1.4 遺漏的
> traceability exemption bookkeeping；v1.6〔目前有效的 vm-target 實跑結果見 `docs/evidence/restic-maintenance/LATEST.md`〕
> 改為 client 預設不安裝排程、client 腳本不再執行 forget/prune，保留與修剪改由 `restic-maintenance`
> 負責，並一併處理 #399（rescue 無條件停 timer；#360 的 env 檔引號已由 #392 併入 main），見 §8 與
> `docs/verification/restic-maintenance.md`。v1.7 讓每台主機可以有自己的 repository（`restic_s3_prefix`），
> 新增 C13，見 §8 與 `docs/superpowers/specs/2026-12-03-restic-per-host-repository-spec.md`。）
> 對齊規範：pilot 通用 config-only 服務規範；備份目的地預設指向本專案自建的
> `docs/verification/seaweedfs-s3.md`（SeaweedFS S3 gateway），亦可透過變數
> 切換到外部/獨立 S3（AWS S3、另一台 MinIO 等）。
> 維護者：sre
> 驗證逾時：180

## 1. 目標系統

| 項目 | 值 |
|------|----|
| Hostname / Inventory group | `restic-backup`（跨主機通用；掛在任何需要備份的既有主機上，例：`ipa-1`、`web-1`——比照 `wazuh-fim`/`audit-log-forwarding` 的「疊加型」group，不是獨立角色）|
| OS / version | Ubuntu 22.04 / 24.04 LTS |
| 角色 | 用 [restic](https://restic.net/) 把這台主機上「本專案有用到的軟體」的資料與設定檔加密備份到 S3（預設本專案自建的 SeaweedFS S3 gateway，可切換外部 S3），排程執行**預設不安裝**（需明確設定 `restic_backup_timer_enabled: true`）；保留策略（retention/prune）**不在 client 執行**，改由 `restic-maintainer` 主機負責（見 `docs/verification/restic-maintenance.md`） |
| 套用範圍 | `restic` 套件、`/etc/pilot/restic-env`（機密/設定，0600）、`/usr/local/bin/pilot-restic-backup.sh`、`restic-backup.service`、`restic-backup.timer`（僅 `restic_backup_timer_enabled: true` 時）、`/etc/hosts`（`s3-backup-server` 別名，選填） |
| 風險等級 | High（備份是最後一道資料遺失防線；備份目的地/密碼設定錯誤會導致「以為有備份、實際上救不回來」） |

> 為何用 restic 而非 `tar`+cron 或 `rsync`：restic 原生支援 S3 後端
> （`-r s3:http://host:port/bucket`）、加密（`RESTIC_PASSWORD`）、去重/增量儲存、
> 內建 `restic check` 完整性驗證與 `restic forget --prune` 保留策略，一套
> binary 涵蓋這份 spec需要的全部能力，不必手刻加密/去重/保留邏輯。
>
> 為何備份範圍設計成「通用角色 + 每台主機自訂路徑」而非「每個軟體各寫一份
> 備份 playbook」：本專案已有的資料型軟體（FreeIPA server 的 389-ds 目錄、
> Keycloak 的 PostgreSQL、log-server 的 rsyslog 落地檔、Wazuh manager 的
> 設定與索引）分布在不同角色的 group_vars 裡，各自的資料位置/備份手法（例如
> PostgreSQL 需要 `pg_dump` 而不是直接複製執行中的 data 目錄）差異很大。比照
> `wazuh-fim.md` 的 `wazuh_fim_directories` 設計：本 spec 提供一個通用、可在
> 任何主機套用的 restic 執行骨架（`restic_backup_paths` 可逐主機覆寫），另外
> 用選填的 `restic_backup_pre_hook`（逐主機覆寫的一行 shell 指令）讓需要「先
> dump 再備份」的軟體（如 Keycloak 的 PostgreSQL、FreeIPA 的 `ipa-backup`）
> 在 restic 執行前先把資料轉成靜態檔案，兩種需求共用同一套 apply/verify
> 骨架，不必每個軟體重複一份 restic 安裝/排程/驗證邏輯。見 §1.5 與
> `group_vars/restic-backup.example.yml` 的逐軟體 host_vars 範例。

## 1.5 依賴變數契約

在套用或驗證此主機時，Playbook 與變數參數必須嚴格遵守以下命名，禁止擅自縮寫或發明新變數：

| 變數名稱 | 說明/用途 | 是否必填 | 預設值 |
|---------|----------|---------|--------|
| `restic_s3_target_host` | S3 端點的 IP 或 FQDN；套用時會被 pin 進 `/etc/hosts` 的 `s3-backup-server` 別名，供預設的 `restic_repository` 使用。**兩種情境擇一必填**：填這個變數（走預設 repository，指向本專案自建的 SeaweedFS S3 gateway），或直接覆寫 `restic_repository` 指向已有真實 DNS 的外部 S3（見下）| 二擇一必填 | 空字串 |
| `restic_repository` | restic repository 完整位置字串（`restic -r` 的值）| 否 | `s3:http://s3-backup-server:{{ restic_s3_port }}/{{ restic_s3_bucket }}[/{{ restic_s3_prefix }}]`（走 `s3-backup-server` 別名，指向 `restic_s3_target_host`）|
| `restic_s3_port` | 預設 repository 使用的 S3 埠 | 否 | `8333`（SeaweedFS S3 gateway 預設埠，見 `seaweedfs-s3.md`）|
| `restic_s3_bucket` | 預設 repository 使用的 bucket 名稱 | 否 | `pilot-restic-backup` |
| `restic_s3_prefix` | 預設 repository 在 bucket 底下的路徑（例：`web-01`、`team/web`）。**預設空字串＝repository 在 bucket 根目錄，由所有沒設定它的主機共用**（v1.7 前的行為，不變）。設定後這台主機有自己的 repository：`s3:http://s3-backup-server:{{ restic_s3_port }}/{{ restic_s3_bucket }}/{{ restic_s3_prefix }}`；自建 SeaweedFS 時 S3 端會為這台主機的 access key 產生只限這個 prefix 的 identity（見 `seaweedfs-s3.md`）。只能含 `A-Za-z0-9._-` 與 `/` 分段，不得有 `.`／`..` 段、前後斜線或萬用字元。已設 `restic_repository` 時不得同時設非空的 `restic_s3_prefix`（歧義，apply 會 fail） | 否 | 空字串（共用 bucket 根目錄）|
| `restic_aws_access_key_id` | S3 後端認證用的 access key（來自 vault，不可硬編碼；SeaweedFS 預設匿名模式下任何非空字串皆可，仍要求明確帶入，見 `seaweedfs-s3.md` §5 已知偏差）| 是 | 無（`mandatory`）|
| `restic_aws_secret_access_key` | S3 後端認證用的 secret key（來自 vault，不可硬編碼，`no_log`）| 是 | 無（`mandatory`）|
| `restic_password` | restic repository 加密密碼（來自 vault，不可硬編碼，`no_log`；遺失此密碼等同遺失所有備份，不經過任何托管機制）| 是 | 無（`mandatory`）|
| `restic_backup_paths` | 這台主機要備份的路徑清單（list）——逐主機可覆寫，比照 `wazuh_fim_directories` 的 pattern | 否 | `["/etc"]` |
| `restic_backup_pre_hook` | 備份前執行的一行 shell 指令（例：先 `pg_dump` 到檔案、或跑 `ipa-backup`），執行完才跑 `restic backup`；逐主機可覆寫 | 否 | 空字串（不執行）|
| `restic_backup_timer_enabled` | 是否在這台主機安裝並啟用備份 timer。**預設不安裝**：未設定或 `false` 時，只安裝 restic、env 檔、備份腳本與 `restic-backup.service`，備份只能手動 `systemctl start restic-backup.service`；`true` 才安裝並啟用 `restic-backup.timer`。明確 `false` 會移除既有 timer；未設定而主機上已有啟用中的 timer 時，apply 警告並保留不動（見 §5、§6）| 否 | 未設定（視同不安裝；contract 不宣告 default，才能區分「未設定」與「明確 false」）|
| `restic_backup_schedule` | `systemd` timer 的 `OnCalendar=` 排程字串；只在 `restic_backup_timer_enabled` 為 true 時使用 | 否 | `*-*-* 02:00:00`（每日 02:00）|
| `restic_backup_timer_persistent` | 是否在 timer 啟用後立刻補跑離線期間錯過的排程；預設關閉，確保 apply 不會觸發 snapshot | 否 | `false` |
| `restic_backup_randomized_delay` | 每次 timer 觸發前的隨機延遲，用來錯開共用 repository 的多台主機 | 否 | `1h` |
| `restic_lock_retry` | restic repository 寫入／查詢遇到其他主機活躍 lock 時的最長等待時間 | 否 | `120s` |
| `restic_retention_daily` / `restic_retention_weekly` / `restic_retention_monthly` | 這台主機**自己的**快照要保留的份數。client **不**執行 forget/prune；`restic-maintainer` 主機（見 `restic-maintenance.md`）讀取每台 member 的這三個值，逐主機套用 | 否 | `7` / `4` / `6` |

> `restic_s3_target_host` 沿用 `siem_forward_host`/`wazuh_manager_host` 同一種
> 「別名 + 選填 IP」設計，但**語意不同、不能比照跳過**：`siem_forward_host`
> 沒填只是少了「轉送」這個加值層，本機仍有完整功能；`restic_s3_target_host`
> 沒填、且 `restic_repository` 也沒被覆寫成外部 S3 的話，備份**完全沒有目的
> 地**——這不是「先本機、之後補」的過渡態，是整個功能失效。因此 apply
> playbook 在 `pre_tasks` 明確擋下這個組合（見 §6），不會靜默裝好排程卻永遠
> 備份失敗。
>
> `restic_backup_paths` 與 `restic_backup_pre_hook` 都是**逐主機**變數，放進
> 該主機的 `host_vars/<主機短名>.yml`（不要放進共用的 `group_vars/
> restic-backup.yml`，否則同 group 所有主機會被覆寫成同一份清單）——見
> `group_vars/restic-backup.example.yml` 針對 FreeIPA server / Keycloak DB /
> log-server / Wazuh manager 的建議路徑與 pre_hook 範例。

> **timer 預設不安裝（v1.6）**：`restic_backup_timer_enabled` 未設定或為 `false` 時，apply 只安裝 restic、
> `/etc/pilot/restic-env`、備份腳本與 `restic-backup.service`，沒有任何排程；備份只能手動
> `systemctl start restic-backup.service`。只有明確設為 `true` 才安裝並啟用 `restic-backup.timer`。
> 設定值以 `RESTIC_TIMER_ENABLED` 寫進 env 檔，讓 §2 的 C5/C6/C8/C9 能比對「宣告的意圖」與「實際狀態」。
>
> **保留策略不在 client（v1.6）**：備份腳本只做 `restic backup --host <inventory 名稱，小寫>`，不再執行
> `restic forget`／`prune`。保留與修剪由 `restic-maintainer` group 的主機負責（見
> `docs/verification/restic-maintenance.md`）；`--host` 固定為 inventory 名稱，讓 maintainer 的
> `forget --host` 與備份記錄的主機名稱一致。這修正 #473：原本每台 client 都用自己的保留數修剪整個共用 repository。

## 2. Checklist

| ID  | Category | Check                                                        | Expected | Command |
|-----|----------|---------------------------------------------------------------|----------|---------|
| C1  | package  | `restic` 已安裝                                               | 0        | command -v restic >/dev/null 2>&1; echo $? |
| C2  | file     | 機密/設定檔 `/etc/pilot/restic-env` 存在                       | 0        | test -f /etc/pilot/restic-env; echo $? |
| C3  | file     | `/etc/pilot/restic-env` 權限為 `0600`（內含 S3 credentials 與 repository 密碼）| 600 | stat -c '%a' /etc/pilot/restic-env |
| C4  | config   | repository 可連線且已初始化（`restic snapshots` 執行成功）      | 0        | sh -c '. /etc/pilot/restic-env && restic snapshots >/dev/null 2>&1; echo $?' |
| C5  | data     | 至少已有一筆快照（僅在 timer 已啟用時要求，未啟用視為不適用）                  | 0        | sh -c '. /etc/pilot/restic-env; case "${RESTIC_TIMER_ENABLED-false}" in false) echo 0;; true) if restic snapshots --retry-lock 120s --json 2>/dev/null | grep -q short_id; then echo 0; else echo 1; fi;; *) echo 2;; esac' |
| C6  | data     | `restic check` 完整性驗證通過（僅在 timer 已啟用時要求，未啟用視為不適用）                                  | 0        | sh -c '. /etc/pilot/restic-env; case "${RESTIC_TIMER_ENABLED-false}" in false) echo 0;; true) restic check --retry-lock 120s >/dev/null 2>&1; echo $?;; *) echo 2;; esac' |
| C7  | config   | client 備份腳本不含 `restic forget`／`restic prune`（保留與修剪由 maintainer 負責）                        | 0        | test -f /usr/local/bin/pilot-restic-backup.sh && ! grep -vE '^[[:space:]]*#' /usr/local/bin/pilot-restic-backup.sh | grep -Eq 'restic[[:space:]]+(forget|prune)'; echo $? |
| C8  | service  | `restic-backup.timer` 的 enabled 狀態與宣告的意圖一致（宣告啟用時必須 enabled，否則必須不是 enabled）                              | 0        | sh -c '. /etc/pilot/restic-env; if u=$(systemctl show --property=UnitFileState --value restic-backup.timer 2>/dev/null) && l=$(systemctl show --property=LoadState --value restic-backup.timer 2>/dev/null); then :; else echo 2; exit 0; fi; case "$u" in enabled) t=0;; disabled) t=1;; masked) t=1;; "") if [ "$l" = not-found ]; then t=1; else echo 2; exit 0; fi;; *) echo 2; exit 0;; esac; case "${RESTIC_TIMER_ENABLED-false}" in true) w=0;; false) w=1;; *) echo 2; exit 0;; esac; if [ "$t" = "$w" ]; then echo 0; else echo 1; fi' |
| C9  | service  | `restic-backup.timer` 的 active 狀態與宣告的意圖一致（宣告啟用時必須 active，否則必須不是 active）                               | 0        | sh -c '. /etc/pilot/restic-env; if a=$(systemctl show --property=ActiveState --value restic-backup.timer 2>/dev/null); then :; else echo 2; exit 0; fi; case "$a" in active) t=0;; inactive) t=1;; failed) t=1;; *) echo 2; exit 0;; esac; case "${RESTIC_TIMER_ENABLED-false}" in true) w=0;; false) w=1;; *) echo 2; exit 0;; esac; if [ "$t" = "$w" ]; then echo 0; else echo 1; fi' |
| C10 | register | `/etc/hosts` 已 pin `s3-backup-server` 別名（僅當使用預設 repository、`restic_s3_target_host` 有填時適用，見 §5）| 0 | getent hosts s3-backup-server >/dev/null 2>&1; echo $? |
| C11 | config   | client 備份腳本的 `restic backup` 帶 `--host`（固定主機身分，供 maintainer 的 `forget --host` 對應；不含註解行） | 0 | grep -vE '^[[:space:]]*#' /usr/local/bin/pilot-restic-backup.sh | grep -Eq 'restic backup .*--host'; echo $? |
| C12 | file     | `restic-backup.service` 存在（不論 timer 是否啟用都安裝，供手動 `systemctl start`） | 0 | test -f /etc/systemd/system/restic-backup.service; echo $? |
| C13 | access | 自建 S3 且 repository 有 prefix 時，這台主機的 credential 只限它自己的 prefix：對鄰居 prefix（`<repository>-isolation-probe`）的存取被拒（`Access Denied`）。bucket 根目錄的 repository 與外部 S3 視為不適用（輸出 0） | 0 | sh -c '. /etc/pilot/restic-env; if echo "$RESTIC_REPOSITORY" | grep -Eq "^s3:https?://s3-backup-server(:[0-9]+)?/[^/]+/.+"; then if restic -r "${RESTIC_REPOSITORY}-isolation-probe" snapshots --retry-lock 5s 2>&1 | grep -q "Access Denied"; then echo 0; else echo 1; fi; else echo 0; fi' |

> C1–C12 全部用**正邏輯 rc**或單一整數輸出：多數 row 以 `...; echo $?` 讓外層指令恆回 0
> （見 `verification-spec-template.md` 陷阱 1）；C5/C6/C8/C9 用 `sh -c` 先 source env 檔，再依
> `RESTIC_TIMER_ENABLED` 的值（`case`）輸出單一整數。C5、C7、C11 含字面 `|`，依模板約定用多欄位讓
> parser 把 pipeline 接回同一個 Command，不用 `\|` 跳脫。
> C7 用 `test -f … && ! grep … | grep …` 避免腳本不存在時「沒有違規行」造成假通過；C11 排除註解行，
> 避免註解裡的 `restic backup --host` 讓它誤過。
> C3 是**數字 expected**（`600`），不是字串 `~0600`——比照模板「涉及檔案權限
> 的 row 寫出數字」的規則；`stat -c '%a'` 本身輸出就是不帶前導 0 的十進位
> 字串（`600`，不是 `0600`）。
> C8/C9 的輸出只有三種單一整數，Expected 一律 `0`：`0` = 已讀到狀態、且與宣告的意圖相同；`1` = 已讀到狀態、
> 但與意圖不同；`2` = 其他所有情況（`systemctl` 查詢失敗、值不在白名單、`RESTIC_TIMER_ENABLED` 不是 `true`／`false`）。
> 未知結果任何時候都不會變成 `0`。row 用 `systemctl show --property=<X> --value restic-backup.timer` 讀狀態，
> 不用 `is-enabled`／`is-active` 的 rc：本次真實擷取（vm-target，Ubuntu 24.04.4 systemd 255；AlmaLinux 9.8
> systemd 252 的 `show --value` 逐行相同）顯示，`show --value` 對任何 unit 狀態（含不存在、masked）rc 都是 0，
> 只有查詢本身失敗（連不上 bus）才是非 0；而 `is-enabled` 的 rc 分不出「disabled」與「連不上 bus」（兩者都是 rc 1，
> 且 252 與 255 對不存在的 unit 的 rc 不同：1 與 4），`is-active` 也分不出「inactive」與錯誤。把非 0 rc 當成「不是
> enabled／active」再反轉，會讓查詢失敗在「意圖為 false 或未宣告」時變成 PASS（舊 row 的缺陷）。
> C8 讀 `UnitFileState`，白名單：`enabled`（已啟用）、`disabled` 與 `masked`（未啟用；masked 的 unit 不會被啟動，
> 視為 not enabled）；`UnitFileState` 為空時，要再讀到 `LoadState=not-found` 才算「沒有這個 unit」（未啟用），
> 空值但 unit 已載入則是 `2`。`enabled-runtime`、`static`、`linked`、`alias`、`indirect`、`generated`、`transient`、
> `bad`（unit 檔被刪、尚未 `daemon-reload`）等一律是 `2`。C9 讀 `ActiveState`，白名單：`active`（啟用中）、`inactive`
> 與 `failed`（都不在運作，`failed` 視為 not active；砍掉 unit 檔再 `daemon-reload` 後的 ghost 是 `not-found` +
> `failed`）；`activating`、`deactivating`、`reloading` 等是 `2`。判定與 apply Step 0 一致
> （`UnitFileState=enabled`、`ActiveState=active`）。`RESTIC_TIMER_ENABLED` 未設定視同 `false`（apply 在意圖未宣告時
> 也寫入 `false`），空字串或 `True`、`yes` 等不是 `true`／`false` 的值是 `2`，不會被當成「不適用」。
> C5/C6 同樣用 `case`：`false` 輸出 `0`（不適用），`true` 才執行檢查，其他值輸出 `2`。
> 對 `.timer` unit，`ActiveState=active` 在 timer 被 `systemctl start` 後立刻成立（`active (waiting)`），不需要等到
> 下一次 `OnCalendar` 觸發。
> Apply **不會**在 playbook 執行期間同步建立 snapshot，timer 也預設不安裝（v1.6）。
> C5/C6 只在宣告啟用 timer（`RESTIC_TIMER_ENABLED=true`）時要求；啟用後要在下一個 timer 排程
> 窗口結束後驗證，新 repository 在首次 timer run 前沒有快照而讓 C5/C6 fail 是預期狀態，不是 apply 失敗。
> C8/C9 兩個方向都比對：宣告啟用時 timer 必須 enabled/active；沒有宣告啟用時，timer 必須**不是**
> enabled/active——這讓「v1.5 以前留下的舊 timer、意圖卻未宣告」的主機在 verify 裡可見，而不是靜默沿用。
> 讀不到狀態時不論意圖為何都不是 PASS（輸出 `2`）。
> C1 用 `command -v restic`（查 `$PATH` 是否有這個執行檔）而不是
> `dpkg -s restic`——後者在 EL 系（AlmaLinux/RHEL/Rocky）上因為沒有 `dpkg`
> 指令會直接以 rc=127 misreport 成「沒裝」，即使套件（EPEL 的 `restic.rpm`）
> 其實已經裝好。apply playbook 同時支援 Debian（`apt`）與 EL（`dnf`+EPEL，
> 見 §6），checklist 用套件管理器中立的檢查法避免綁死單一發行版。
> C6 保留 restic repository lock 的安全性，但允許多台
> `restic-backup` host 的 per-host verifier 並行時有界等待 120 秒。因此對整個
> group 驗證時必須配 `--timeout 180`，避免 pilot 預設 15 秒先中止等待。

## 3. 證據收集

- 工具：`pilot verify docs/verification/restic-backup.md -i <inventory> -l restic-backup --timeout 180`
- 輸出格式：`.verification/restic-backup-<UTC>.{ndjson,md}`
- 預期 row 數：12（C1–C12）

## 4. PASS / FAIL 規則

- 全部 C1–C12 `status=pass` → **PASS**：備份鏈路完整（repository 已初始化、client 腳本範圍正確、排程狀態與宣告一致；宣告啟用 timer 的主機另有至少一份快照與完整性驗證通過）
- 任一 `status=fail` → **FAIL**，常見修法：
  - C1 fail → 套件沒裝好，檢查 apt 來源/網路
  - C2/C3 fail → env 檔沒 render 或權限被改動；重跑 apply
  - C4 fail → S3 端點不可達（`restic_s3_target_host`/`restic_repository` 設錯，或目的地 S3 服務本身沒起來）、或 credentials 錯誤
  - C5 fail → C4 通過但備份從沒真的跑成功；看 `journalctl -u restic-backup.service`
  - C6 fail → repository 資料損毀（罕見；需要人工介入，`restic check --read-data` 進一步定位）
  - C7 fail → client 備份腳本含 `restic forget`／`restic prune`（被手動改過，或仍是 v1.5 以前的舊腳本；重跑 apply）。這會重現 #473，優先處理
  - C8/C9 fail → 輸出 `1`：timer 的實際狀態與宣告的意圖（`RESTIC_TIMER_ENABLED`）不一致：宣告啟用卻沒裝好或被停用；或沒有宣告啟用卻仍有 enabled/active 的 timer（常見於 v1.5 以前升級的主機，見 §5）。輸出 `2`：讀不到狀態（`systemctl show` 失敗，例如連不上 bus）、值不在白名單（見 §2 說明），或 `RESTIC_TIMER_ENABLED` 不是 `true`／`false`；先在主機上跑 `systemctl show --property=UnitFileState,LoadState,ActiveState restic-backup.timer` 與 `grep RESTIC_TIMER_ENABLED /etc/pilot/restic-env`。`systemctl status restic-backup.timer`
  - C5/C6 輸出 `2` → `RESTIC_TIMER_ENABLED` 不是 `true`／`false`；重跑 apply 重寫 env 檔
  - C10 fail → 見 §5，需先確認 `restic_s3_target_host` 是否有填
  - C11/C12 fail → 腳本不是 v1.6 的 backup-only 版本，或 `restic-backup.service` 沒渲染；重跑 apply

## 5. 例外與已知偏差

| ID | 例外內容 | 適用環境 | 期限 |
|----|---------|---------|------|
| C10 | 若套用時**沒有**填 `restic_s3_target_host`（即改用完全外部覆寫的 `restic_repository`，目的地本身有真實 DNS，不需要靠 `/etc/hosts` 別名），這條會合理 fail——此時應只看 C1–C9 是否全 pass，C10 視為不適用 | 使用外部 S3（真實 DNS）的部署 | 無（設計如此，非暫時偏差） |
| C4, C5, C6 | v1.4 起 apply **不會**在套用期間同步觸發第一次備份（避免共用同一個 repository 的多台主機在 apply 當下互搶 lock）；剛 apply 完、timer 還沒到下一個排程窗口（`RandomizedDelaySec` 錯峰後）的主機上，這三條 row 會合理 fail——這是預期的 eventually-consistent 狀態，不是 apply 失敗。等 timer 至少觸發一次後重新 `pilot verify` 即可轉 pass；vm-target 測試想立即驗證可手動 `systemctl start restic-backup.service` | 所有環境 | 無（設計如此，非暫時偏差） |
| — | `restic_backup_paths` 預設只有 `/etc`；這是通用、對任何主機都安全的最小備份範圍（設定檔），**不是**針對本專案各軟體資料的完整備份。要備份 FreeIPA/Keycloak/log-server/Wazuh 的實際資料，必須在該主機的 `host_vars` 補上對應路徑與（需要的話）`restic_backup_pre_hook`，見 §1.5 與 `group_vars/restic-backup.example.yml` 的範例——這些範例路徑/指令**未在本 repo 的 vm-target 沙盒實測**（沙盒測的是通用骨架本身，見 `docs/runbooks/restic-backup.md` §2），套用到正式主機前建議先在 staging 跑過一次確認 | 所有環境 | 無（設計如此的範圍界定） |
| — | `restic check`（C6）只做 metadata/tree 完整性檢查，不加 `--read-data`（會把整個 repository 內容重新讀一次驗 checksum，資料量大時非常耗時），日常排程/verify 不適合每次都做 | 所有環境 | 建議另外排一個較低頻率（如每月）的 `--read-data` 全量檢查，不在本 spec 範圍 |
| C5, C6 | v1.6 起這兩列只在 `RESTIC_TIMER_ENABLED=true`（`restic_backup_timer_enabled: true`）時要求；`false`（或未設定）的主機視為不適用而直接通過——該主機本來就不宣稱自己有排程備份；值不是 `true`／`false` 時是 `2`（FAIL），不當成不適用 | timer 未啟用的主機 | 無（設計如此）|
| C8, C9 | 比對「timer 實際狀態」與「宣告的意圖」兩個方向，讀不到狀態時輸出 `2`（不論意圖）。`masked` 視為 not enabled、`failed` 視為 not active（設計決定）；`enabled-runtime`、`static` 等白名單外的值是 `2`。從 v1.5 以前升級、仍有 enabled 的舊 timer 而變數未設定的主機，這兩列會 fail——這是刻意的：apply 對這種主機只警告並保留不動（`WARN(restic_legacy_timer_untouched)`），不靜默移除（避免升級後無聲失去備份），也不讓全站部署中斷；操作者要明確設 `restic_backup_timer_enabled: true`（保留）或 `false`（移除） | 從 v1.5 以前升級的主機 | 升級後第一次明確設定前 |
| — | v1.6 起 client 不再執行 forget/prune。有任一 member 啟用 timer、inventory 卻沒有 `restic-maintainer` 主機時，repository 不會有人修剪、會持續成長；apply 只輸出 `WARN(restic_no_maintainer)`，不失敗（使用者決策） | 所有環境 | 無（設計如此）|
| — | v1.6 以前記錄的快照，host 欄位是 OS hostname，與 v1.6 起固定的 `--host <inventory 名稱>` 不同時，maintainer 的 `forget --host` 比對不到那些舊快照（遷移方式待實測，見 `restic-maintenance.md` §5）| 從 v1.5 以前升級的 repository | 遷移方式確定前 |
| C13 | 只有「自建 S3 且 repository 有 prefix」時才檢查（`RESTIC_REPOSITORY` 符合 `s3:http(s)://s3-backup-server[:port]/<bucket>/<prefix>`）；bucket 根目錄的 repository 與外部 S3 一律輸出 0（不適用）。這一列只證明 credential **不是 bucket 層級**：它探測的是不屬於任何 member 的鄰居路徑 `<repository>-isolation-probe`，**不**證明這台主機讀不到「另一台 member 的 repository」——兩台主機共用同一把 access key 時，那把 key 的 identity 是兩個 repository 的聯集，彼此讀得到，這種情況由 seaweedfs-s3 apply 的 `WARN(restic_shared_key_across_repositories)` 指出 | 自建 SeaweedFS 且逐台設 `restic_s3_prefix` 的部署 | 無（設計如此）|

## 6. Playbook 對應

對應 apply playbook：`playbooks/apply/restic-backup-apply.yml`

| Spec ID | Apply task | 備註 |
|---------|------------|------|
| — | `pre_tasks: assert` 擋下「`restic_s3_target_host` 空字串且 `restic_repository` 仍是預設值」的組合 | 見 §1.5 說明；避免裝好排程卻永遠備份失敗 |
| — | `pre_tasks: assert` 擋下非 Debian/RedHat 的 OS family | C1 的安裝手法依 OS family 分流（見下） |
| C1 | `ansible_os_family == 'Debian'` → `apt install restic`；`== 'RedHat'` → 先 `dnf install epel-release` 再 `dnf install restic`（EL9 的 BaseOS/AppStream 沒有 restic，需 EPEL）| Ubuntu/Debian universe 套件庫已有，不需額外加 repo；EL 系（AlmaLinux/RHEL/Rocky）實測需要先裝 EPEL，見 `docs/runbooks/restic-backup.md` §5 對 FreeIPA server（EL9）實測踩到的坑 |
| C2, C3 | `template`/`copy` 產生 `/etc/pilot/restic-env`（`mode: '0600'`，`no_log: true`） | 內含 S3 credentials、repository 密碼與 `RESTIC_TIMER_ENABLED`；v1.6 起不再含 `RESTIC_RETENTION_*`（保留策略由 maintainer 套用）|
| C7 | `copy` 產生 `/usr/local/bin/pilot-restic-backup.sh`（`mode: '0700'`） | v1.6 起只含 `restic init`（僅未初始化時）與 `restic backup --host "<inventory 名稱，小寫>"`（C11）；**不再含** `restic forget`／`prune`（C7）|
| C8, C9 | `copy` 產生 `restic-backup.timer`（僅 `restic_backup_timer_enabled` 為 true 時）並 `systemd: enabled+started`；明確 `false` 時 stopped+disabled 並刪除 `.timer`（移除路徑要有測試，AGENTS §5.14）| timer 觸發 service；service 是 `Type=oneshot`；未設定時不安裝、也不動既有 timer，見下方列 |
| C4, C5, C6 | **無對應 apply task（verify-only，見 contract traceability exemptions）**：v1.4 起 apply 只查現有快照（`restic snapshots --json`，僅供日誌/除錯用），**不再**觸發 `systemd: name=restic-backup.service state=started` 同步跑一次備份——避免多台主機共用同一個 repository 時，apply 期間同時搶 lock 互鎖。C4–C6 改成純粹由 `restic-backup.timer`（`RandomizedDelaySec`錯峰觸發）自己的排程視窗產生快照，apply 完成當下這三條 row 預期 fail，屬正常狀態，見 §5 | 備份腳本開頭 `export HOME=/root`——systemd 起的 oneshot service 預設不帶 `$HOME`，`restic` 找不到本機 metadata cache 目錄會直接失敗（實測踩過，見 `docs/runbooks/restic-backup.md` §5）；如需立即驗證 C4–C6（例如 vm-target 測試），可手動 `systemctl start restic-backup.service`（oneshot，`systemctl start` 會等到執行完才回）強制跑一次，而不是靠 apply 本身 |
| C10 | `lineinfile /etc/hosts` pin `s3-backup-server`（`when: restic_s3_target_host | length > 0`）| 必須在備份腳本第一次執行（觸發 restic init）之前 |
| C12 | `copy` 產生 `/etc/systemd/system/restic-backup.service`（不論 timer 是否啟用都安裝）| 讓未啟用排程的主機仍可手動 `systemctl start restic-backup.service` |
| — | `pre_tasks`：既有 `restic-backup.timer` 仍是 enabled、而 `restic_backup_timer_enabled` 未設定時，輸出 `WARN(restic_legacy_timer_untouched)`（`debug` task），不失敗、不移除 | 對應 §5 的升級例外；regression test 要證明「有舊 timer 且未設定時有警告」與「已明確設定時沒有警告」 |
| — | `pre_tasks`：`restic-backup` group 內任一 member 的 `restic_backup_timer_enabled` 為 true、而 inventory 沒有 `restic-maintainer` 主機時，輸出 `WARN(restic_no_maintainer)`（`debug` task），不失敗 | 一律用 `groups` 判斷整個 `restic-backup` group，不用 `ansible_play_hosts`，避免 `--limit` 到單台時漏警告；regression test 要證明「沒有 maintainer 時有警告」與「有 maintainer 時沒有警告」 |
| — | `pre_tasks`（`always`，任何變更之前）：repository 位置與憑證的 gate（v1.7）。**G1** 同一個 repository 的 member 之間 `restic_password` 必須相同；**G2** 同一個 S3 server 的同一個 bucket 內不得同時有 bucket 根目錄 repository 與有 prefix 的 repository，也不得有一個 repository 的 prefix 位在另一個之內；**G3** prefix／bucket 的字元與解析（自建 S3 的 repository 必須解析得出 bucket 與 prefix；`restic_repository` 與非空 `restic_s3_prefix` 同時設定視為歧義）；**G4** 同一個 S3 access key id 對應不同 secret。訊息只列主機名稱，不印任何秘密值 | 用 `playbooks/apply/tasks/restic-repositories.yml` 共用推導（與 restic-maintenance、seaweedfs-s3 同一份）；每個 gate 的 regression test 要有「應該觸發」與「不應觸發」兩種案例 |
| — | Step 2b 對本次 play 內每個不同的 bucket 各建一次；Step 10a 對本次 play 內每個不同的 repository，委派給該 repository 在本次 play 內第一台 member 執行一次 `restic init`（用它的 env 檔，所以用的是那個 repository 的 credential） | v1.7 前兩者都是 `run_once`，只處理第一台主機的 bucket 與 repository；同一個 repository 仍只 init 一次（多台同時 init 會損毀 repository metadata） |
| C13 | **無對應 apply task（verify-only，見 contract traceability exemptions）**：prefix 的隔離由 seaweedfs-s3 apply 渲染的 `s3.json`（只限該 prefix 的 `Read`／`Write`／`List`）決定，不是 restic-backup 的 task | 外部行為探測（對鄰居 prefix 的存取被 S3 拒絕），不對應單一 task |

## 7. SOP

### 7.1 標準情境：走本專案自建的 SeaweedFS S3 gateway

```bash
S3_IP=$(go run ./cmd/pilot vm-target show-inventory --name seaweedfs-s3 \
    | awk '/ansible_host:/{print $2; exit}')

# 1. 起 VM
go run ./cmd/pilot vm-target up --name restic-backup \
    --ssh-user ubuntu --disk 20 --memory 2048 --vcpus 2 \
    --ssh-timeout 5m --boot-timeout 5m

# 2. apply（機密走 -e，正式環境請改用 vault 檔）
go run ./cmd/pilot vm-target run --name restic-backup \
    playbooks/apply/restic-backup-apply.yml \
    -e restic_s3_target_host=$S3_IP \
    -e restic_aws_access_key_id=sandbox-access-key \
    -e restic_aws_secret_access_key=sandbox-secret-key \
    -e restic_password=sandbox-repo-password-123

# 3. verify — v1.6: the timer is NOT installed by default, so C8/C9 pass
#    (intent false, no timer) and C5/C6 are not applicable (they only enforce
#    when restic_backup_timer_enabled is true, see §7.3). To produce a real
#    snapshot anyway, manually trigger one run first (oneshot service; blocks
#    until done):
#      go run ./cmd/pilot vm-target exec --name restic-backup -- \
#          sudo systemctl start restic-backup.service
go run ./cmd/pilot vm-target verify --name restic-backup \
    docs/verification/restic-backup.md

# 4. 冪等檢查（同樣的變數再跑一次，應 changed=0；v1.4 起 apply 不再觸發
#    restic-backup.service 本身，見 §6，這一步天生冪等）
go run ./cmd/pilot vm-target run --name restic-backup \
    playbooks/apply/restic-backup-apply.yml \
    -e restic_s3_target_host=$S3_IP \
    -e restic_aws_access_key_id=sandbox-access-key \
    -e restic_aws_secret_access_key=sandbox-secret-key \
    -e restic_password=sandbox-repo-password-123
```

### 7.2 逐軟體自訂備份範圍（host_vars 覆寫）

```bash
# host_vars/ipa-1.yml（FreeIPA server：備份設定 + 用官方 ipa-backup 產生的資料快照）
# restic_backup_paths: ["/etc", "/var/lib/ipa/backup"]
# restic_backup_pre_hook: "ipa-backup --data --logs"

go run ./cmd/pilot vm-target run --name restic-backup \
    playbooks/apply/restic-backup-apply.yml \
    -e restic_s3_target_host=$S3_IP \
    -e restic_aws_access_key_id=sandbox-access-key \
    -e restic_aws_secret_access_key=sandbox-secret-key \
    -e restic_password=sandbox-repo-password-123 \
    -e '{"restic_backup_paths": ["/etc", "/var/lib/ipa/backup"]}' \
    -e restic_backup_pre_hook="ipa-backup --data --logs"
```

> 在真實 inventory 中，`restic_backup_paths`/`restic_backup_pre_hook` 應放進
> 該主機的 `host_vars/<hostname>.yml`，不要每次用 `-e` 帶——見
> `group_vars/restic-backup.example.yml`。

### 7.3 啟用排程（opt-in）與指定 maintainer

```yaml
# host_vars/<主機>.yml（或 group_vars/restic-backup.yml）：明確啟用這台主機的備份排程
restic_backup_timer_enabled: true
```

要讓保留策略生效，另外把一台 `restic-backup` member 加進 inventory 的 `restic-maintainer` group
（見 `docs/verification/restic-maintenance.md`）。沒有 maintainer 時 apply 只警告
（`WARN(restic_no_maintainer)`），repository 不會被修剪。

## 8. 變更紀錄

| 日期 | 版本 | 變更 | 變更者 |
|------|------|------|--------|
| 2026-07-06 | v1.0 | 初版：跨主機通用 restic 備份到 S3（預設本專案自建 SeaweedFS S3 gateway，可切換外部 S3），逐主機可覆寫備份路徑與 pre-hook | sre |
| 2026-07-06 | v1.1 | 用真實的 FreeIPA server（EL9）跑一次完整備份/故障/還原演練，發現並修正三個真事故：(1) apply playbook 原本只支援 Debian `apt`，補上 EL 系 `dnf`+EPEL 分流，C1 checklist 從 `dpkg -s` 改成套件管理器中立的 `command -v restic`；(2) 備份腳本在 systemd oneshot service 底下缺 `$HOME`，補 `export HOME=/root`；(3) 目的地 SeaweedFS bucket 若從未存在，`restic snapshots` 對「bucket does not exist」的重試退避會拖非常久、看起來像卡死，非 playbook bug 但記錄於 runbook 供排查。演練成功：刪除 389-ds 設定檔造成 server 故障、client 登入失敗，restic restore 還原後系統恢復正常，見 `docs/runbooks/restic-backup.md` §7 | sre |
| 2026-07-22 | v1.2 | C6 加入 `--retry-lock 30s`，使多台 host 共用 repository 時的並行 verifier 保留 lock 保護並有界等待；group 驗證明確使用 `--timeout 60` | sre |
| 2026-07-22 | v1.3 | C6 的 lock 等待延長為 `--retry-lock 120s`，group verifier timeout 同步為 180 秒；三台 host 共用 signed S3 repository 的並行 probe 實測全數通過 | sre |
| 2026-08-24 | v1.4 | apply 不再於套用期間同步觸發第一次備份（移除舊的「Run one backup now if needed」task），避免多主機共用同一個 repository 時 apply 期間互搶 lock；timer 改以 `RandomizedDelaySec=1h` 錯峰、預設不 `Persistent`；`restic backup`/`forget`/`snapshots` 一律帶 `--retry-lock` | sre |
| 2026-08-24 | v1.5 | 補完 v1.4 遺漏的 bookkeeping：`contracts/restic-backup.yaml` 與 `tag_coverage_test.go` 加上 C4/C5/C6 的 `verifyOnly` traceability exemption（移除觸發 task 後這三條 row 沒有對應 tagged task，CI 的 tag-coverage/contract-fixture 測試因此開始 FAIL）；§6 對應表與 §7.1 SOP 註解更新成反映新設計（不再描述已移除的同步觸發行為），§5 補上對應例外列 | sre |
| 2026-12-01 | v1.6 | **playbook 已實作並通過本機行為測試（真實 restic、真實 ansible、假 `systemctl`）；目前有效的 vm-target 實跑結果見 `docs/evidence/restic-maintenance/LATEST.md`**（kjelly/pilot#473、#360、#399；需求與決策見 `docs/superpowers/specs/2026-12-01-restic-repository-scope-and-maintenance-spec.md`）：(1) client 備份腳本不再執行 `restic forget --prune`（原本沒有 `--host`，共用 repository 時每台主機用自己的保留數修剪全部主機的快照），`restic backup` 固定帶 `--host <inventory 名稱>`；保留與修剪改由新 component `restic-maintenance`（`docs/verification/restic-maintenance.md`）負責；(2) 備份 timer 預設不安裝，需明確 `restic_backup_timer_enabled: true`，明確 `false` 移除既有 timer，未設定而既有 timer 啟用時警告並保留；(3) C5/C6 只在宣告啟用 timer 時要求；C7 改為「client 腳本不含 forget/prune」；C8/C9 改為兩個方向比對「宣告的意圖」與「實際狀態」；新增 C11（`--host`）、C12（service unit）；(4) env 檔新增 `RESTIC_TIMER_ENABLED`、移除 `RESTIC_RETENTION_*`；(5) 沒有 maintainer 時只警告；(6) #360：env 檔每個值改用 `quote` filter 寫成 shell 安全的字串；(7) #399：rescue 只還原這次 run 改過的東西，不再無條件停用 timer 與刪除 env 檔 | pilot |
| 2026-12-04 | v1.6.1 | C8/C9 改讀 `systemctl show --property=<X> --value`（C8 讀 `UnitFileState` 並以 `LoadState` 區分「沒有這個 unit」與「值為空」，C9 讀 `ActiveState`），輸出 `0`（與意圖相同）／`1`（不同）／`2`（讀不到、值不在白名單、意圖不是 `true`／`false`），未知結果不會是 `0`；修正 merge gate 抓到的缺陷（舊 row 把 `is-enabled`／`is-active` 的所有非 0 rc 當成「不是 enabled／active」，意圖為 `false` 或未宣告時再以 `$((1 - t))` 反轉，所以 `systemctl` 查詢失敗會 PASS，遷移中仍有 enabled 舊 timer 的主機也會 PASS）。C5/C6 同 class 一併收斂：意圖不是 `true`／`false` 時輸出 `2`，不再當成「不適用」。`masked` 視為 not enabled、`failed` 視為 not active。row 數與 ID 不變。測試：`internal/spec/restic_backup_timer_rows_test.go` 以真實 shell（dash 與 POSIX 模式的 bash）執行 spec 裡的真實 row，回放 `internal/spec/testdata/restic-timer-systemctl/` 的真實擷取（含兩種 `systemctl` 查詢失敗），白名單外的狀態與意圖亂值為合成輸入（README 列出）；整合測試跑 production apply 之後的 env 檔與舊 timer。class 掃描：全 repo `echo $((1 - ` 只有 C8/C9；`restic-maintenance.md` C7/C8、`host-monitoring.md` C7 是正邏輯 `…; echo $?`，無此缺陷；`wazuh-fim-agent-skew-hotfix.md` C1/C2、`freeipa-server.md` 的 `! systemctl is-active --quiet named…` 是既存的同 class row，不在這個變更內 | pilot |
| 2026-12-03 | v1.7 | （kjelly/pilot#473 PR 2；需求、決策 D7/D8、假設與未知項見 `docs/superpowers/specs/2026-12-03-restic-per-host-repository-spec.md`）：每台主機可以有自己的 repository。新增 `restic_s3_prefix`（預設空字串＝共用 bucket 根目錄，既有部署行為不變）、新增 C13（自建 S3 且有 prefix 時，credential 只限自己的 prefix）、§6 補 gate G1–G4 與「Step 2b／10a 對每個 bucket／repository 各做一次」；playbook 已實作：repository 位置由 `tasks/restic-repositories.yml` 與 restic-maintenance、seaweedfs-s3 共用同一份計算，seaweedfs-s3 的 `s3.json` 依 member 衍生每把 key 一個 identity。C1–C12 的 row、command、Expected 都沒有改 | pilot |
