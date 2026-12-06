# restic-backup：每台主機獨立的 repository（PR 2）設計與交付計畫

- 狀態：**已實作；本機行為測試（真實 ansible、真實 restic、真實 `s3.bucket.list` 與 restic 拒絕輸出的擷取）與突變驗證完成；開發階段已在 5 台全新 VM 對 dirty tree 實跑過主路徑、四個 gate、金鑰輪替、成員移除與預設佈局（結果見 AGENTS.md 變更紀錄 v1.87，不是 candidate-bound evidence），candidate-bound 的正式 evidence 尚未產生**；PR 1（kjelly/pilot#489）已合併進 main，本 PR 以 main 為基底
- 日期：2026-12-03
- 前置：`docs/superpowers/specs/2026-12-01-restic-repository-scope-and-maintenance-spec.md`（PR 1 的需求、決策與假設）
- 起因：kjelly/pilot#473 與使用者的原始需求「一台主機有獨立的 S3 位置與密碼（可以多台共用）」
- 流程：依 AGENTS.md §0.2，先確定 spec，再寫 playbook 與 regression test，最後依 §1.4 在目標環境實跑

## 1. 使用者已確認的決策

PR 1 的 D1–D6 仍然有效。PR 2 新增：

| # | 決策（2026-12-03） |
|---|------|
| D7 | **每個 repository 一台 maintainer**：同一個 repository 超過一台 `restic-maintainer` 才 fail（`FATAL(restic_multiple_maintainers)`）；maintainer 必須是該 repository 的 member，所以它本來就持有那個 repository 的 credential，不需要把任何主機的 S3 key 或密碼分享給別人；只有一台 member 的私有 repository，那台自己當 maintainer。這是對 D5/A6（多於一台就 fail）的細化：A6 的理由「兩個 pruner 互搶同一個獨占鎖」只在同一個 repository 成立。沒有 maintainer 的 repository 仍然只警告（D3）。「一台 maintainer 管全部 repository」（它要集中持有所有人的備份密鑰）不在 PR 2。 |
| D8 | **預設維持共用，逐台 opt-in**：沒有設定 `restic_s3_prefix` 的主機行為完全不變（共用 bucket 根目錄的同一個 repository，S3 端維持現在的單一 identity、`s3.json` 逐 byte 相同）。要獨立才在 host_vars／group_vars 設 `restic_s3_prefix`（可寫成 inventory 名稱）。既有部署升級不會悄悄換 repository，也不會失去備份歷史。 |

## 2. 現況為什麼做不到（讀程式碼的結果，2026-12-03，基底 `ed237940`）

1. `restic_repository` 已經可以用 host_vars 逐台覆寫，但**兩個步驟隱含「全部主機共用一個 repository」**：
   - Step 2b（建 bucket）是 `run_once`，只會建第一台主機的 `restic_s3_bucket`。
   - Step 10a（`restic init`）是 `run_once` 並委派給 `ansible_play_hosts_all | first`，只會初始化第一台主機的 repository。其他主機的 repository 不存在，第一次備份就失敗。
2. `seaweedfs-s3-apply.yml` 只渲染一個 identity（`pilot`，`Admin`/`Read`/`Write`，全域），值取自**這台 SeaweedFS 主機自己**的 `restic_aws_*`；`seaweedfs_extra_buckets` 寫死。S3 端不認得「每台主機各一組 credential」，也沒有任何路徑限縮。
3. `restic-maintenance`（PR 1）只維護和 maintainer 自己同一個 repository 的 member，其他 member 輸出 `WARN(restic_maintenance_foreign_member)` 並略過；contract 是 `hostCardinality: exactly-one`。
4. `ComponentContract` 的變數型別沒有 map，所以不能用「命名 profile」的結構，改用平的變數加 host_vars。

## 3. 設計

### 3.1 repository 的位置模型

- 新增 `restic_s3_prefix`（string，預設 `""`）：repository 在 bucket 底下的路徑。預設 repository 變成 `s3:http://<alias>:<port>/<bucket>[/<prefix>]`。bucket 仍然是 `restic_s3_bucket`（逐台可設，兩種隔離方式都支援）。
- 明確設了 `restic_repository` 時它勝出；此時再設非空的 `restic_s3_prefix` 是歧義，**fail**（不猜哪個對）。
- 「自建 S3」的判斷沿用 Step 2b：有效 repository 含 `restic_s3_alias`（`s3-backup-server`）。只有自建 S3 才會推導 bucket、identity 與 prefix；外部 S3（AWS 等）的 repository 不由本專案管 S3 端。
- 自建 S3 的有效 repository 必須能解析成 `s3:http(s)://<alias>[:<port>]/<bucket>[/<prefix>]`，否則 fail（解析不出來就無法推導 identity 的範圍）。
- 安全字元（gate）：prefix 必須是 `^[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$`（每個路徑段不得以 `.` 開頭，所以 `.`、`..`、隱藏目錄都被拒絕）；bucket 必須是 `^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`。原因：prefix 會被寫進 S3 identity 的 action 字串，`*`、空白或跳脫字元會讓授權範圍變寬（見 §5.3）。

### 3.2 repository 分組（共用推導）

一份共用 task 檔 `playbooks/apply/tasks/restic-repositories.yml`，由 restic-backup、restic-maintenance 與 seaweedfs-s3 三支 playbook 以 `include_tasks` 使用，輸出每個 `restic-backup` member 的：主機名、有效 repository、`repo_key`（repository 的身分，見 §3.7 的「repository 身分」：scheme、正規化後的 authority、路徑原樣）、是否自建 S3、bucket、prefix。**單一來源**取代 PR 1 在 restic-maintenance 裡重複計算有效 repository 的那一段（AGENTS §5.7）。含秘密的比對（密碼、S3 secret）只在 `no_log` 的 task 裡做，輸出只指名主機，不印值。

### 3.3 restic-backup 的改動

1. 預設 repository 把 `restic_s3_prefix` 算進去（§3.1）。
2. Step 2b：對本次 play 內 member 的每一個**不同 bucket** 建一次（`run_once` 加迴圈），不再只建第一台的。
3. Step 10a：對本次 play 內每一個**不同的 repository**，委派給該 repository 在本次 play 內第一台 member 執行一次 `restic init`（用該台的 env 檔，所以用的是那個 repository 的 credential），而不是全 play 只做一次。同一個 repository 仍然只 init 一次（保留「多台同時 init 會損毀 repository metadata」的防護）。
4. 在任何變更之前的 gate（`always`，fail closed）：
   - **G1** 同一個 repository 的 member 之間 `restic_password` 必須相同，否則 restic 打不開（訊息列主機，不列值）。
   - **G2** 同一個 bucket 內，不得同時有「bucket 根目錄的 repository」和「有 prefix 的 repository」，也不得有一個 repository 的 prefix 位在另一個之內（`a` 與 `a/b`）。原因：根目錄 repository 的 identity 是 bucket 層級，會讀到所有 prefix；巢狀 prefix 會讓外層 identity 讀到內層 repository。隔離就不成立。
   - **G3** prefix／bucket 的字元與解析（§3.1）。
   - **G4** 同一個 S3 access key id 對應不同的 secret → fail（會讓 S3 端無法決定 identity）。

### 3.4 seaweedfs-s3 的改動（S3 端的授權）

- 在 SeaweedFS 這台主機上，從所有 `restic-backup` member 的 hostvars 推導 identity，不再只看這台自己的 `restic_aws_*`。
- **模式判斷**：「舊模式」＝所有自建 S3 member 合起來**至多一組** `(access key, secret)` 且**沒有任何 member 設 prefix**。舊模式走現有的 `s3.json` 渲染與現有的 bucket 清單，逐 byte 不變（D8、AC5）。其他情況是「per-repository 模式」。
- **模式是黏著的（merge-gate round 4，為什麼改 spec）**：原本模式只由 member 決定，最後一個 prefix 或最後一個 member 離開 inventory 時，模式就掉回舊模式；舊模式的渲染需要這台 S3 主機自己的 `restic_aws_*`，沒有就整段略過，而 per-repository 的渲染在舊模式下也略過，所以 `s3.json` 完全不更新：被移走的 member 的 identity 仍然有效，apply 還回報成功（AC6 失效）；`seaweedfs_s3_config_path` 沒設時預設值也跟著掉成 `''`，容器被重建成沒有 `-s3.config`，等於匿名、可讀寫 repository 物件。修法不是在舊模式補一個渲染，而是讓「pilot 管著這個檔案」這件事可以被下一次執行讀到：
  - **標記 identity**：per-repository 的 `s3.json` 最後一個 identity 固定是 play var `seaweedfs_s3_managed_marker`（預設 `pilot-per-repository`；名稱 `anonymous` 在 SeaweedFS 有特殊語意，不可用）。它沒有 credential、沒有 action，所以不授權任何人，卻讓 `identities` 永遠不是空的（空的 `identities` 會關掉驗證，見 U5）。
  - **黏著規則**：這台主機服務的 `s3.json`（明確的路徑，否則預設路徑 `seaweedfs_s3_default_config_path`）含有標記 identity（pilot 管著它），而且這台 S3 主機自己沒有 `restic_aws_*`（沒有它，舊模式什麼都渲染不出來）時，模式維持 per-repository，即使 member 單獨看會是舊模式。此時 identity 由現有的 member 推導：沒有 member 就只剩標記（每一個 credential 都被撤銷、驗證仍開著）；只剩一把共用 key 且全在 bucket 根目錄，就是那把 key 的一個根目錄範圍 identity，被移走的 key 不在檔案裡。
  - **判斷只讀檔案**：先 `stat`、再 `slurp` 那個路徑（唯讀，`always`，`--check` 也會跑，所以 `--check` 預測得到變更），只有內容含有帶引號的標記字串才解析 JSON；沒有標記的檔案（手寫的）不解析，黏著規則不接管它：沒有 member 需要 per-repository identity、這台也沒有自己的 `restic_aws_*` 時原樣不動；member 帶 prefix 或用不同 key 時，那個路徑本來就由 per-repository 渲染寫入（PR 2 既有設計），行為與 round 4 之前相同。含標記卻不是合法 JSON 時 `FATAL(seaweedfs_s3_file_unreadable)`，訊息只有原因，不印內容。
  - **交還給 legacy 的方式（A20）**：給這台 S3 主機自己的 `restic_aws_*`，下一次執行就渲染舊模式的檔案（標記消失、與舊模式逐 byte 相同）；或刪掉檔案並取消設定路徑（回到匿名，是刻意的選擇）。只拿掉 prefix 不夠。
- per-repository 模式的 `s3.json`：
  - 每個不同的 access key id 一個 identity，名稱 `restic-<access key id 的 sha256 前 8 碼>`（名稱不含秘密，穩定，排序後渲染所以冪等）。
  - actions 只有範圍限縮的 `Read:<bucket>/<prefix>/*`、`Write:<bucket>/<prefix>/*`、`List:<bucket>/<prefix>/*`（根目錄 repository 則是 `Read:<bucket>`、`Write:<bucket>`、`List:<bucket>`）。**沒有 `Admin`**。bucket 由 `weed shell` 建立，不經 S3 identity。
  - 用 `to_json` 由資料結構產生，不用字串模板拼 JSON，所以 key／secret 裡的引號或反斜線不會破壞檔案（舊模式的模板拼接問題由 #391 追蹤，這個 PR 不改舊模式的 bytes）。
  - 建立的 bucket＝`seaweedfs_extra_buckets` 加上所有 member 的 bucket，去重排序。
- 撤銷：member 從 `restic-backup` 移走（或換了 access key）後，下一次 seaweedfs-s3 apply 的 `s3.json` 不再有它的 identity，容器因 `s3.json` 變更而重啟（現有行為）。它的 repository 資料**不會被刪**。**最後一個 member（或最後一個 prefix）也一樣**：由於模式是黏著的，檔案只剩標記 identity（或剩下那把 key 的根目錄範圍 identity），驗證保持開啟；`--check` 會預測這個變更；`WARN(seaweedfs_s3_per_repository_kept)` 說明為什麼這台還在 per-repository 模式、怎麼交還（不含任何 key 或 secret）。
- 警告 `WARN(restic_shared_key_across_repositories)`：同一個 access key 被用在不同 repository 時，那個 identity 會得到這些 repository 的聯集，彼此讀得到。不 fail：現有部署常用全域 `-e restic_aws_*`，一換 prefix 就 fail 會擋死遷移。
- **其他 S3 使用者的 fail-closed gate（PR 2 review，P2）**：legacy 的單一 `pilot` identity（`Admin`/`Read`/`Write`，不限 bucket）同時是 Prometheus（`thanos_aws_*`，bucket `pilot-thanos-metrics`）與 thanos-query 的 identity，因為 thanos 的 key 必須等於 restic 的 key；`seaweedfs-s3-apply.yml` 是 `s3.json` 唯一的寫入者，per-repository 模式只從 restic member 推導 identity，所以那個 identity 被拿掉之後，這些使用者在 gateway 重啟時全部 `Access Denied`，而 apply 全綠（bucket 由 `weed shell` 建立，不經 identity）。保守預設：**per-repository 模式下，只要有任何非 restic 的 S3 使用者在用這台 S3，就在寫入任何檔案之前 `FATAL(seaweedfs_s3_unmanaged_consumer)`**（只列 `主機 (group)`，不含 key 或 secret）。
  - 誰算「使用這台」：登記表（`playbooks/apply/tasks/seaweedfs-s3-consumers.yml`，目前登記 `prometheus`、`thanos-query`）的主機，其 endpoint 的主機部分是這台的名稱（名稱集合見下一點；無法確認就不算，因為非 alias 的外部 endpoint 是合法放行情境；IPv6 endpoint 要用 `[addr]:port` 才能帶 port），或 endpoint 是 loopback（`127.0.0.0/8`、`::1`、`localhost`）而該 consumer 就是這台機器（它的 inventory 名稱是這台，或它的 `ansible_host` 在這台的名稱集合內），或處於 alias 模式（endpoint 的主機部分**等於** alias，與 consumer playbook 的 `thanos_s3_alias_mode` 同一個判斷，不是子字串，#506）。**alias 模式的已登記使用者一律算使用這台，不看 `thanos_s3_target_host`**：alias 在 consumer 上被解析成 target host，而 target 可以是這台的任何名稱（IP、FQDN、短名），gate 列舉不完，所以「target 與名稱集合不符」不能證明它不是這台；consumer 自己的 gate 另外要求 alias 模式的 target 非空，沒有任何自動偵測 S3 主機的機制。因此多台 S3 的 inventory 若讓 Prometheus／thanos-query 經 alias 指到另一台 S3，這個 PR 在 per-repository 模式下也一律拒絕（要共存請改用非 alias 的外部 endpoint，或移除 prefix／多 key）。restic 端：不經 alias（非自建）、但 repository URL 的主機（`restic_repo_members.url_host`，唯一的 URL 解析器）是這台的名稱或這台機器上的 loopback 的 member 也算。這些使用者的 key 是否被 restic member 涵蓋，一律視為未涵蓋（不去比對）。
  - **這台的名稱集合（merge-gate P2-A）**：(1) inventory 對這台的所有稱呼（`restic_repo_s3_names[inventory_hostname]`：inventory 名稱、`ansible_host`、`ipa_client_fqdn`、`freeipa_domain` 有設時的 `<inventory 名稱>.<freeipa_domain>`），加上 (2) 這個 play **此刻**向主機重讀的位址與名稱：`ansible.builtin.setup`（`gather_subset: ['!all','!min','network','platform']`，filter 只留 `ansible_all_ipv4_addresses`、`ansible_all_ipv6_addresses`、`ansible_fqdn`、`ansible_hostname`，`always`，不加 `cacheable`、不設 `check_mode: false`）的 registered 結果。**不讀裸的 `ansible_*` 變數**：repo 的 Ansible 設定是 `gathering = smart` 加一小時 jsonfile 快取，快取寫入之後才出現的位址（docker bridge、第二張網卡）不在快取裡，已經用那個位址的 consumer 會被放行，gateway 重啟後它靜默失去存取。重讀得到的 IPv4 與 IPv6 位址清單都沒有定義、或兩者都是空的，`FATAL(seaweedfs_s3_server_names_unreadable)`：空集合會讓每個 consumer 都通過。
  - 沒有 prefix、但有多把 key 的 inventory（base 是 legacy、HEAD 會變 per-repository）也在這個 gate 範圍內，同樣一律 FATAL（保守預設）。
  - legacy 模式完全不動（D8）：不評估使用者、`s3.json` 與 gateway 行為不變。
  - 登記表是 task 內部資料，不是 inventory 輸入；它與 contract bindings、consumer playbook 預設值的一致性由 `internal/spec/seaweedfs_s3_consumers_registry_test.go` 鎖住（§5.7）。
  - 可行做法（訊息也這樣寫）：拿掉所有 `restic_s3_prefix`、所有 restic member 共用一把 key，**並且給這台 S3 主機自己的 `restic_aws_*`** 回到 legacy（pilot 已經寫過 per-repository 檔案時，只拿掉 prefix 會因為黏著規則而留在 per-repository）；或刪掉這台的 `s3.json` 並取消設定 `seaweedfs_s3_config_path`（匿名，是刻意的選擇）；或把那些服務改成非 alias 的外部 endpoint（`thanos_s3_endpoint=<另一台 S3>:<port>`）。

### 3.5 restic-maintenance 的改動（D7）

- gate 從「整個 inventory 必須剛好一台 maintainer」改成：**同一個 repository 超過一台 maintainer → `FATAL(restic_multiple_maintainers)`**。
- 每台 maintainer 只維護和自己 `repo_key` 相同的 member（PR 1 已是如此）；不同 repository 的 member 不再輸出 `WARN(restic_maintenance_foreign_member)`（那是 PR 1 的過渡措辭），由它們自己的 maintainer 負責。
- `WARN(restic_no_maintainer)`（在 restic-backup apply）改成**逐 repository** 判斷：有 member 啟用 timer、該 repository 卻沒有 maintainer 時警告，訊息列主機名稱（不印 repository 字串）。
- contract `restic-maintenance`：`hostCardinality: exactly-one` 改成 `one-or-more`（上限「每個 repository 一台」由 playbook 的 gate 保證，contract 無法表達）。

### 3.6 驗證 spec 的改動

| spec | 改動 |
|------|------|
| `restic-backup.md`（v1.7） | 新增 **C13**：自建 S3 且有 prefix 的主機，其 credential 對「鄰居 prefix」（`<repository>-isolation-probe`）被拒（`Access Denied`）；bucket 根目錄的 repository 與外部 S3 視為不適用（輸出 0）。verify-only（外部行為，不對應單一 apply task）。C4（repository 可連線且已初始化）本來就逐台執行，現在能證明**每台**自己的 repository 都被 init。 |
| `restic-maintenance.md`（v0.3） | 說明與變更紀錄；cardinality 改變不新增 row。 |
| `seaweedfs-s3.md` | 變更紀錄與 §5 已知偏差：per-repository 模式是簽章模式，C6–C8 的匿名探測在該模式下不適用（與現有「簽章模式」的既有偏差同一類）。 |

### 3.7 member 用哪一台 S3：一個解析器（merge-gate round 3）

`playbooks/apply/tasks/restic-repositories.yml` 是唯一回答「這個 restic-backup member 用哪一台 S3、它的 repository 是哪一個」的地方（AGENTS.md §5.10：先前 restic-backup、restic-maintenance、seaweedfs-s3 與 consumer gate 各自用字串或子字串猜，分出了四個缺陷）。

- 輸入只有 inventory 資料（hostvars、groups），不讀任何 gathered fact；每個 play 算出同一個答案。
- `url_host`：repository URL 的主機部分（小寫、去掉 IPv6 的方括號）。`selfhosted` ＝ `url_host` **等於** alias（不是子字串）：外部 URL 如 `s3:https://s3-backup-server.corp.example/ext` 不是自建，不經過 alias 的 gate（原 P2-D：舊的子字串判斷讓所有 playbook `FATAL(restic_repository_unparsable)`，是相對 base 的回歸）。
- `store_host`：自建 member 實際使用的 seaweedfs-s3 inventory host。沒有 target 時是第一台 seaweedfs-s3 host（與 restic-backup 的自動偵測相同）；有 `restic_s3_target_host` 時是**名稱之一等於它**的那台（名稱＝`restic_repo_s3_names`，大小寫不分）；target 不是任何一台的名稱、或同時是兩台的名稱，就是 `''`（未解析）。非自建一律 `''`。
- **repository 身分**（merge-gate round 5）＝ `(scheme, 正規化後的 authority, ":port" 與路徑原樣)`。URL 只被切一次（scheme／authority／其餘），`url_host`、port、`repo_key`、`store`、bucket、prefix 都讀這一次的結果；**不對整個 URL 做 replace**。authority 的正規化只有：host 轉小寫（host name 不分大小寫）、alias 換成 store 的位址（`store_host` 的 `ansible_host`，沒有就用它的 inventory 名稱；未解析時用小寫的 `restic_s3_target_host`）、IPv6 位址加方括號；port 照原樣。bucket 與 prefix **一個字都不改**：S3 key 分大小寫，而且安全字元 gate 允許的字串可以長得像 alias 或位址（原 P2-1：舊的 `replace(alias, 位址)` 作用在整個 URL，prefix 或 bucket 寫成 alias 字串時被一起改寫，兩個不同的 repository 得到同一個 `repo_key`，G1 誤擋合法的獨立密碼，或只有一個 repository 被 `restic init`）。`_parts`（bucket、prefix）只在 authority 的 host 與 alias **逐字相同**時解析：寫成大寫的 alias 仍是 `FATAL(restic_repository_unparsable)`（它是本專案要管 S3 端的 alias，不是別的名字）。
- **大小寫**：外部 URL 的 host 也轉小寫，所以 host 只差大小寫的兩個外部 repository 是同一個（G1、maintainer 閘門會以它們為同一個 repository 判斷）；路徑只差大小寫的是兩個不同的 repository（原 P2-2）。所有「把一組東西收斂成集合」的操作（member 清單、`repo_key`、access key id、scope、action）一律寫 `case_sensitive=true`：Jinja 的 `unique`／`sort`／`groupby` 預設不分大小寫，而 member 是用分大小寫的相等來挑的，只差大小寫的 prefix 或 key id 會少掉一個（AGENTS.md §4.5 第 20 點，`TestRegression_CollapsingFiltersStateCaseSensitivity`）。
- `repo_key`／`store`／`store_id` 以上述正規化的 authority 組成：同一台 server 無論寫成 IP、短名還是 FQDN，都是同一個 repository／store；G1、G2、G4 的分組、restic-backup 的 init 與 bucket、maintainer 的分組都只讀這些欄位。G2 比較 `store_id`（原 P2-C：G2 原本比較原始字串，同一台 server 的另一種寫法繞過它）。`repo_key` 只用來分組，不寫進任何檔案或輸出；預設佈局（沒有 prefix）的 key 與先前逐 byte 相同，僅有的差別是 host 以大寫寫成的 inventory 名稱與 IPv6 位址（現在是小寫、帶方括號）。
- **未涵蓋（round 5 的決定）**：(a) `-e restic_s3_target_host=…` 這種 extra var 會蓋掉每台主機自己的 target（Ansible 的變數優先序），所有 member 因而落在同一台 gateway；這是既有行為，沒有在這個 PR 處理。(b) `restic-backup-apply.yml` 的 Step 2b 與 prometheus／thanos-query 的 bucket 建立，用子字串判斷 bucket 是否存在，bucket 名稱互為子字串時會誤判存在（`bucket-exists` 的整行比對只在 restic-backup 已修）；D10 的 bucket 委派到第一台 seaweedfs-s3 也沒有動。(c) `_pairs` 之類以 `join(':')` 組合的比對在 key 或 secret 含 `:` 時有歧義（只用於比較，不寫入檔案）。(d) `contracts/restic-backup.yaml` 以 `notContains s3-backup-server` 當第三種「自建」的定義，是 base 就有的，沒有改成讀解析器。(e) 其他 playbook 裡 `unique`／`groupby` 的預設大小寫行為（約 40 處，大多是 `unique|length` 的唯一性 gate）沒有改，列在全 repo lint 的 ratchet allowlist。
- 「這台 gateway 的 member」＝ `selfhosted` 且 `store_host == inventory_hostname`。seaweedfs-s3 的模式判斷、identity 的 credential、scope 與 bucket 都只看這些 member（原 P2-B：原本把每個 alias member 都算進來，另一台 gateway 的 member 會在這台 `s3.json` 得到同樣的授權）。
- 兩個 fail-closed：per-repository 模式下有自建 member 的 `store_host` 是 `''` → `FATAL(seaweedfs_s3_member_unresolved)`；別台 gateway 的 member，其 target 同時也是這台的位址（此刻重讀的位址包含它）→ `FATAL(seaweedfs_s3_member_ambiguous)`。legacy 模式不評估這兩項，`s3.json` 與重啟行為與先前逐 byte 相同。
- restic-backup 的目的地自動偵測與 gate 讀同一個 member 的 `selfhosted`（原本各用 `alias in repository` 子字串）。

## 4. 驗收標準

| ID | 驗收 | 證明方式 |
|----|------|----------|
| AC1 | 兩台設了不同 `restic_s3_prefix` 的主機各有自己的、各自已初始化的 repository，快照互不可見 | 本機真實 restic 與暫存 repository；vm-target |
| AC2 | 多台填同一組 repository／credential／密碼就是共用，只 init 一次 | 行為測試（同一 repository 不會 init 兩次）；vm-target |
| AC3 | per-repository 模式下，某台的 credential 在自己的 prefix 可以 init／backup／forget／prune／check，對其他 prefix 與 bucket 根目錄的 GET／LIST／DELETE 都是 403 | 真實 SeaweedFS（vm-target）；U2 已用拋棄式容器實測（§5.2） |
| AC4 | G1–G4 各有「應該觸發」與「不應觸發」兩種案例，全部在任何變更之前 fail，訊息不含秘密值 | 真實 ansible 的行為測試（AGENTS §5.12） |
| AC5 | 沒有設定 prefix、至多一組 credential 的既有部署：`s3.json` 與現在逐 byte 相同、bucket 清單相同、第二次 apply `changed=0`，不重啟容器 | 行為測試對照現在的渲染；vm-target 冪等 |
| AC6 | 撤銷：member 移走或換 key 後，`s3.json` 不再含其 identity；那台的 credential 之後被拒絕。**包含最後一個 member、最後一個 prefix（只剩一把 key）與 member 改用另一台 gateway**：檔案只剩標記 identity（或剩下那把 key 的根目錄範圍 identity），驗證保持開啟（沒有 `-s3.config` 的容器是匿名），第二次 apply `changed=0`；給這台 S3 主機自己的 `restic_aws_*` 後回到舊模式的檔案（標記消失） | 行為測試（JSON、容器指令與掛載、`--check`、`--tags`）；vm-target（真實 403 與驗證仍開著）；AGENTS §5.14 |
| AC7 | 每個 repository 一台 maintainer：兩個 repository 各自的 maintainer 只修剪自己 repository 的 member（真實 restic、兩個暫存 repository，各 member 不同保留數）；同一個 repository 兩台 maintainer → `FATAL`；有 member 啟用 timer 而該 repository 沒有 maintainer → `WARN` | 行為測試（有觸發與不觸發案例）；vm-target |
| AC8 | 全新 VM：`--check --diff`、apply、verify、第二次 apply `changed=0`；含 EL9 member | `vm-target topology test`（AGENTS §1.4、§4.0） |
| AC9 | 一個 member 用哪一台 S3 只有一個答案：同一台 server 的不同寫法是同一個 repository／store（G2 擋得到）；外部 URL 含 alias 字串不被當成自建；另一台 gateway 的 member 不會在這台 `s3.json` 得到 identity；快取過期的位址事實不會讓 consumer gate 放行；重讀不到位址時 fail closed | 真實 ansible 的行為測試（含突變驗證）；`TestRegression_S3StoreResolutionIsOneDefinition`（AGENTS §5.10） |

## 5. 假設、未知項與風險

### 5.1 假設（逐項請確認或推翻）

- **A10** 隔離的單位是 **identity（access key）**，不是主機：同一把 key 用在兩個 repository，就能讀兩邊（§3.4 的警告）。
- **A11** 自建 S3 的 repository 一定是 `s3:http(s)://<alias>[:<port>]/<bucket>[/<prefix>]` 這種 path-style；其他寫法不支援推導。
- **A12** per-repository 模式的 identity 不需要 `Admin`（init／backup／forget／prune／check 都只用 PutObject／GetObject／DeleteObject／ListObjects）。U2 的實測證實。
- **A13** identity 名稱用 access key id 的雜湊前綴，不用主機名：同一把 key 被多台共用時只有一個 identity。
- **A14** 把既有主機改成有 prefix 會在新位置建立**新的空 repository**；舊位置的快照不會自動搬（要用 `restic copy` 手動遷移），runbook 要寫清楚。
- **A15** 不處理 repository 內容的遷移，也不處理 U3（舊快照的 `host` 欄位是 OS hostname）。
- **A16（實作時加入，merge-gate round 3 改寫）** G2 只比較**同一個 S3 server** 的同一個 bucket，而且「同一個 server」由 `store_id`（見 §3.7）判斷，不是比對操作者寫的字串：同一台 server 寫成 IP、短名、FQDN 或 `ipa_client_fqdn` 是同一個 store，G2 一樣擋；兩台主機用同名 bucket 但指向不同的 S3 host，是兩個不同的物件儲存，不衝突。PR 1 的測試原本就有「同一個預設 alias 指向兩個不同 S3 host」的案例。
- **A17（實作時加入）** legacy 模式只在「這台 S3 主機自己有 `restic_aws_*`」時才渲染 `s3.json`（與 v1.84 相同）；member 有 key 但 S3 主機沒有時仍是匿名模式，不改變既有行為。per-repository 模式不依賴 S3 主機自己的 key。
- **A19（merge-gate round 3 加入）** 「這個 member 用哪一台 gateway」只由 `restic_repo_members.store_host` 決定（§3.7）：`restic_s3_target_host` 指到**另一台** seaweedfs-s3 host 的 member，不會在這台的 `s3.json` 得到 identity，也不會改變這台的模式、bucket 或 scope。per-repository 模式下，無法確定在哪台 gateway 的自建 member 一律 `FATAL(seaweedfs_s3_member_unresolved)`（寧可擋下，也不把某台的授權寫到猜的那台）。
- **A20（merge-gate round 4 加入）** pilot 是否管著 `s3.json`，只由檔案內容含不含標記 identity（`seaweedfs_s3_managed_marker`）決定，不看檔案是否存在、也不看 identity 名稱像不像 `restic-<8 碼>`。因此：黏著規則永遠不會接管手寫的檔案（沒有 member 需要 per-repository identity、這台也沒有自己的 `restic_aws_*` 時原樣不動；member 帶 prefix 或用不同 key 時，那個路徑本來就由 per-repository 渲染寫入（PR 2 既有設計））；把標記手動複製進一個檔案，就是把那個檔案交給 pilot 管；這台 S3 主機自己有 `restic_aws_*` 時不黏著（舊模式有自己的渲染，標記在下一次渲染時消失）。要把一台黏著的主機交還給 legacy：給它自己的 `restic_aws_*`（回到舊模式的單一 `pilot` identity），或刪掉檔案並取消設定路徑（匿名）。
- **A18（PR 2 review 加入）** per-repository 模式只支援「restic member 是這台 S3 唯一的使用者」。同一台 S3 上還有 Prometheus／thanos-query 等其他使用者時，gate 拒絕（§3.4），因為本 PR 不為它們推導 identity。

### 5.2 未知項

- **U2（已實測，2026-12-03）** SeaweedFS 4.37 的路徑限縮 action 真的有效。用拋棄式容器（`chrislusf/seaweedfs:4.37`，restic 0.18.0 當 client）、三個 identity（admin、`host-a`、`host-b`，後兩者的 actions 是 `Read/Write/List:bkt/<host>/*`）：
  - `host-a` 在 `bkt/host-a` 底下 `init`、`backup`、`snapshots`、`forget`、`check` 成功，`forget --prune` 也成功（刪除 2 個 pack）。
  - `host-a` 對 `bkt/host-b` 的 `snapshots`，以及在沒授權的 `bkt/host-c` 底下 `init`，都是 `Access Denied`。
  - 用 curl（sigv4）以 `host-a` 的 credential：LIST bucket 根目錄 403、LIST `prefix=host-a/` 200、LIST `prefix=host-b/` 403、GET／DELETE `host-b/config` 403、HEAD bucket 403。
  - 前綴撞名：另一個 repository 放在 `bkt/host-ab`，`host-a/*` 的 identity 碰不到（`host-a/*` 不會匹配 `host-ab/`）。
  - 殘留：列出**所有 bucket 的名稱**（`GET /`）仍回 200，會洩漏 bucket 名稱。
  - 這個結果是 restic 0.18.0 對 SeaweedFS 4.37；VM 實跑會用 restic 0.16.4（Ubuntu）與 0.19.1（EL9）再確認一次。
- **U3** 既有 repository 舊快照的 `host` 欄位是 OS hostname（PR 1 遺留，PR 2 不處理）。
- **U5（merge-gate round 4 實測：SeaweedFS 4.37 + restic 0.18.0）** 改 `s3.json` 要重啟 S3 gateway：沒有熱重載，檔案換掉之後執行中的 gateway 仍用啟動時讀的內容。重啟時進行中的備份會中斷，靠 restic 重試；重啟耗時沒有量測。`identities` 為空（`{"identities":[]}` 或 `{}`）會**關掉驗證**，匿名的 list／get／put 全部成功；有 credential 但 actions 為空的 identity 驗證仍開，但 ListBuckets 成功（洩漏 bucket 名稱）；**沒有 credential 且 `actions` 為空（或沒有 actions、或 `credentials: []`）的 identity** 是 `Available keys: 0, Auth enabled: true`：匿名在每個地方都被拒絕、每把 key 都是 `InvalidAccessKeyId`，healthz 與 `weed shell s3.bucket.list` 仍可用——標記 identity 用的就是這個形狀。名稱 `anonymous` 有特殊語意，不能當標記。
- **U6** 同一個 identity 的 action 數量很多時（很多 member 共用一把 key）對效能或設定大小有沒有上限，沒有查證。

### 5.3 風險與破壞性邊界

- **授權範圍錯誤＝隔離失效或資料外洩**：prefix 進入 action 字串，萬用字元或路徑跳脫會讓範圍變寬。G3 的字元白名單與「用資料結構產生 JSON」是對策；regression test 要有「`*`、`..`、空白、前後斜線」的觸發案例。
- 即使每台各有 identity，SeaweedFS 沒有 append-only：持有寫入權限的 client 被入侵時，仍能刪光自己 prefix 的資料。獨立 identity 限縮的是影響範圍，不是防刪除（與 PR 1 的結論相同）。
- `s3.json` 變更會重啟 S3 gateway（U5）；撤銷與新增 member 都會觸發。
- 同一把 key 共用於多個 repository 時隔離不成立，只警告（§3.4）；這是為了不擋死使用全域 `-e` credential 的既有部署。
- per-repository 模式不再有 `Admin` identity；原本靠 `pilot` admin identity 做的任何手動操作要改用 `weed shell`（容器內）。要在 runbook 說明。
- bucket 數量：每個 bucket 是一個 SeaweedFS collection，小 VM 的 volume 數有上限（先前實測 15 GB 的 VM 只有 10 個 volume），所以建議用「同一個 bucket、不同 prefix」，不要每台一個 bucket。兩種都支援，文件要講。

## 6. 影響到的檔案（實作階段，spec 確認後才動）

- `docs/verification/restic-backup.md`（v1.7，新增 C13）、`restic-maintenance.md`（v0.3）、`seaweedfs-s3.md`（變更紀錄與 §5）
- `contracts/restic-backup.yaml`（新增 `restic_s3_prefix`、C13 的 traceability 豁免）、`contracts/restic-maintenance.yaml`（`hostCardinality`）、`contracts/seaweedfs-s3.yaml`（regression test 清單）
- `playbooks/apply/tasks/restic-repositories.yml`（新）、`playbooks/apply/tasks/seaweedfs-s3-consumers.yml`（新，§3.4 的其他使用者登記表）、`restic-backup-apply.yml`、`restic-maintenance-apply.yml`、`seaweedfs-s3-apply.yml`
- `internal/spec/restic_*_test.go`、`seaweedfs_s3_regression_test.go`、新的 per-repository 行為測試；`cmd/pilot/cmd/tag_coverage_spec_restic_backup_test.go`（C13 豁免）
- `group_vars/restic-backup.example.yml`、`group_vars/restic-maintainer.example.yml`、`docs/runbooks/restic-backup.md`、`inventory.example.yml`、`DELIVERY.md`、AGENTS.md（§4.3.1 對 maintainer 數量的說明、§4.2、changelog）
- vm-target：新的 topology（SeaweedFS、兩台共用一個 repository 的 member、一台私有 prefix 的 member，含 EL9），以及撤銷與 gate 的失敗路徑 arm

## 7. 不在 PR 2

- 一台 maintainer 管全部 repository（集中持有所有人的備份密鑰）、append-only／immutability 的評估、`pilot edit` 的 vault 操作體驗、`pilot deploy` 的 preflight 警告：PR 3。
- 既有 repository 的快照搬遷（`restic copy`）與 U3。
- 舊模式 `s3.json` 的 JSON 注入問題（#391）。
- 為其他 S3 使用者推導 identity（例如把 Prometheus／Thanos 的 key 與 `pilot-thanos-metrics` 也寫進 per-repository 的 `s3.json`，讓 per-repository 模式能與它們共存）：不在本 PR，本 PR 只做 §3.4 的 fail-closed gate；minimal PoC（nexus 同機有 Prometheus 與 thanos-query）在這個做完之前不能設 `restic_s3_prefix`。
- 用 `restic_s3_target_host` 指到「另一台」S3 的 member 的 key 寫進這台 `s3.json`（原 P3）：已在 merge-gate round 3 修正（§3.7，A19）。
- Step 2b 的 bucket 建立委派給 `groups['seaweedfs-s3'][0]`（不看 `store_host`）：多台 S3 時，另一台 gateway 的 bucket 會建在第一台上。不在本 PR，runbook 的「未涵蓋」列出。
- audit-log-forwarding、wazuh-manager、dns 等 playbook 對自己的 S3／服務位址的同型解析：不在本 PR。
- 黏著規則（§3.4，merge-gate round 4）刻意不處理的情境：(1) 舊模式下這台 S3 主機自己的 `restic_aws_*` 被拿掉（檔案留著舊的 `pilot` identity，或預設路徑變成匿名）：base 就有，要不要處理是產品決策；(2) 檔案已掛進容器、但磁碟上的檔案不見了；(3) 「maintainer 被拿掉、timer 還在」（PR 1／base）。
