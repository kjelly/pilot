# Pilot MCP 遠端存取（GitHub 設定來源）— 實作規格

> **文件狀態：可開始實作（2026-10-30 修訂）**
> **設計基準：** `main@584e1b75`（本檔引用的 pilot 程式碼位置都在這個 commit 核對過）
> **raw 模式修訂（2026-12-19，issue #633）：** D3 改為「observe/edit 是預設，raw 是需要簽章 grant 的
> opt-in」，新增 D9–D11（§8.1–§8.4）。raw 的部分以 `main@bf70487d` 為基準；常數、原因碼、路徑與格式以
> `internal/mcpremote/rawgrant`、`internal/mcpwire` 的程式碼為準，`internal/mcpremote/rawgrant/docs_consistency_test.go`
> 鎖住本檔與 runbook 對這些值的敘述（§13.4）。
> **raw 指令字串的處理（2026-12-19，issue #633 review F1；2026-12-20 改版）：** D12 與 §8.5：Ansible 在 deploy node 上先處理
> `-a` 的指令字串（Jinja、`key=value` 選項、JSON 物件、跳脫序列），raw 因此**不把 client 的字串交給 `-a`**，而是交給一個固定形狀的
> 字面引數（`internal/diagnose.LiteralCommandArgs`，gate 的 `ModuleArgs` 是唯一的出口）；只有無法這樣攜帶的指令被拒絕
> （`command_refused`：長度大於 16384 位元組、含 NUL、不是 UTF-8；空或只有空白的指令在這之前就由工具以 `invalid_param` 拒絕，不進 gate、沒有稽核事件）。啟動時仍確認 deploy node 的 ansible-core series 在支援清單內
> （`ansible_unsupported`）。早先版本的 deny-list（拒絕含範本語法的指令）已移除，原因見 §8.5。
> **client 文字一律是資料（2026-12-20，issue #633 維護者條件）：** 不只 raw 的 `command`：observe 工具 `pilot_diagnose_logs`、`pilot_diagnose_security_logs`、
> `pilot_diagnose_metrics` 的 query 類參數與本機的 `pilot_diagnose_run` 也一律經同一個編碼點（`internal/diagnose.StepModuleArgs`，`RunSteps` 對每個 `Step` 套用）
> 交給 Ansible，正式的 runner 在啟動 Ansible 之前斷言 `-a` 是這個編碼的輸出（§8.5）。
> **edit 模式存進 workspace 的值同樣是資料（2026-12-21，issue #633 維護者條件的第二部分；決定由 Root 先採保守預設，D-a／D-b／D-c／D-d 已由維護者於 PR #638 留言確認（2026-12-21），見 §16 第 28 項）：**
> 遠端 edit session（只有 `remoteServeOptions` 這個決定點）寫進 `hosts.yml`、group_vars、host_vars、`internal-endpoints.yaml`、`freeipa-dns.yaml` 的自由文字，
> 只要它在 Ansible 看來可能是範本（含 `{` 或以 `#` 開頭），就存成 `!unsafe` 字面值，deploy node 的 Ansible 不會評估它；合法的值（位址、使用者、路徑、布林、數字、清單）逐 byte 與以前相同、沒有標記。
> 這個保證**不涵蓋**的部分（如實）：client 自己產生的 snapshot（§16 第 5 項）、`ansible_ssh_common_args` 這類連線變數本身的語意（例如 ProxyCommand）、
> 以及 `value_env` 讀取 deploy node container 的環境變數（相鄰問題，另案）；完整清單與處理見 §16 第 28 項。
> **本檔位置：** `docs/superpowers/specs/2026-10-30-pilot-mcp-remote-access-spec.md`（2026-10-30 自 `docs/tmp/` 移入）。
> **範圍：** 使用者端 Linux/macOS；deploy node 為 Linux + Docker。Windows 不在範圍內。
> **工作項目：** §14 只列 coding agent 能獨立完成的工作。需要操作者在真實環境做的事，
> 列在 §4.1 前置條件與 §16 上線後事項，不是本規格的工作項目。
> **路徑與名稱：** 本檔所有 deploy node 路徑、主機名稱、repo 名稱都是佔位符（`<env-root>`、
> `<ssh-alias>`、`<org>/<config-repo>`）。依本規格新增、會進 Git 的任何檔案（runbook、evidence、
> 範例設定、測試 fixture）也只能用佔位符或測試用的假路徑，不得寫入真實環境的路徑、主機名稱、IP
> 或 repo 名稱。使用者本機的 profile 不進 Git，可以寫真實值。

## 0. 決策摘要

| ID | 決策 | 來源 |
|---|---|---|
| D1 | 設定檔的來源是 GitHub private repo。使用者電腦用本機 Git 憑證取得，經 SSH 傳到 deploy node。deploy node 不持有 GitHub 憑證，也不執行 `git clone`。 | 使用者，2026-10-30 |
| D2 | Secret（`.vault/`）留在 deploy node，不放進 GitHub 傳來的設定。未來可能改從 Azure Key Vault 讀取；本規格只固定「secret 來自 deploy node 端的目錄」這個邊界，Azure Key Vault 另寫規格。 | 使用者，2026-10-30 |
| D3 | 預設只提供 `observe` 與 `edit` 兩種權限，行為不變。第三種 `raw` 模式**預設關閉**：只有 deploy node 自己驗證過的簽章 grant（D9、D10）才能開啟，開啟後多一個工具 `pilot_diagnose_run`（在 grant 指定的 inventory 主機上，以 Ansible 的 `command` 模組執行呼叫者給的指令，可以改變目標主機）。`--enable-repair`、`--enable-diagnose-active` 仍不開放，raw 也不開放寫入 workspace。 | 使用者，2026-10-30；raw 修訂：維護者決策（issue #633 Q2） |
| D4 | 執行環境是既有的 pilot-cli Docker image，以 **tag** 指定；tag 可以在 coding agent 的 MCP 設定（`pilot-mcp connect --image <repo>:<tag>`）或 profile 中指定。 | 使用者，2026-10-30 |
| D5 | **deploy node 上只啟動一個 docker container**：`pilot-mcp` 經 SSH 執行一次 `docker run`，一個 MCP session 就是一條 SSH 連線、一個 container。deploy node 只需要 pilot-cli image 與一個能用 docker 的 SSH 帳號；不放啟動器、不用 forced command、不建新目錄。 | 使用者，2026-10-30 |
| D6 | 同一條連線的 stdin 先送設定 snapshot，再送 MCP 串流；stdout 先回一行 ready，再回 MCP 串流（§7.2）。 | 本規格 |
| D7 | 容器內的路徑配置與現行 Deploy workflow 相同（§2.2）：workspace 在 `/pilot/config`、`.vault` 在 `/pilot/config/.vault`、該環境的 pilot data dir 共用。設定檔裡 `/pilot/config/...` 的絕對路徑不必修改。 | 本規格，依現行 runner 做法 |
| D8 | 每個 container 只掛載一個環境的 `.vault`（唯讀）與 `.pilot-data`。edit mode 只改非秘密設定；vault 與 secret 由操作者在 deploy node 上維護。 | 本規格 |
| D9 | **raw 的信任錨**：授權只來自 deploy node 上的檔案。核准者以 SSH key 對 grant 做 SSHSIG 簽章（namespace `pilot-mcp-raw-grant`），操作者把 grant、簽章與 `allowed_signers` 以 root 安裝在該環境的 `.vault/mcp-raw/`，`pilot mcp remote` 以 deploy node 自己的 `ssh-keygen -Y` 驗證。client 的 profile、旗標、MCP 工具、snapshot 內容與環境變數都不是授權。這道檢查擋下 client、profile、旗標與 MCP 工具自行升權；**擋不住持有 deploy node SSH key 的人**（與 D5 一致：他本來就能 `docker run` 掛載 `.vault` 與 `.pilot-data`，可以改 grant、`allowed_signers`、claim 與稽核）。要擋 key 持有者需要 forced command 或 sudo 啟動器，另寫規格。詳見 §8.1。 | 維護者決策（issue #633 Q1、Q3、Q4） |
| D10 | **raw 的一次性使用與綁定**：一個 grant 只能啟動一個 session（session 啟動時以 `O_EXCL` 建立 claim，之後同一個 grant 一律 `grant_already_used`）；有效期上限 12 小時；grant 綁定環境、snapshot 的 `content_digest` 與主機清單；主機必須在 session 的 inventory 內，且只能以 ssh 連線（`ansible_connection` 未設、`ssh` 或 `ansible.builtin.ssh`）；**每次呼叫**都重新讀取 allowed_signers、grant、簽章與 claim 並重新驗證，不沿用啟動時的結果，所以撤銷與到期在下一次呼叫就生效。詳見 §8.2。 | 維護者決策（issue #633 Q5、Q6、Q8） |
| D11 | **raw 的稽核**：每個決定與每次執行都在 deploy node 上留下只新增、不改寫的事件檔。`call_start` 先寫並 fsync，寫不進去就不執行；執行後寫 `call_end`；不存任何 stdout/stderr 內容；指令只存遮蔽過、有長度上限的摘要；稽核與 claim 保留到操作者手動刪除。可寫 `.pilot-data` 的人能竄改稽核，或刪掉 claim 在有效期內重放 grant（限制見 §16）。詳見 §8.3。 | 維護者決策（issue #633 Q7） |
| D12 | **raw 的指令字串不被 deploy node 上的 Ansible 讀成它自己的文法**：「沒有 shell」只描述受管主機；Ansible 在 deploy node（controller）上會先處理 `-a` 的指令字串（`key=value` 選項、以 `{` 開頭 `}` 結尾時的 JSON 物件、Jinja 範本、跳脫序列、`#jinja2:` 標頭），之後才交給主機上的模組。受控的 `pilot_diagnose_run` 因此不把 client 的字串當 `-a` 文字：gate 的 `BeginCall` 以 `diagnose.LiteralCommandArgs` 把它編成 `{"_raw_params":{"__ansible_unsafe":"<指令>"}}`（JSON 文法，沒有 `key=value` 切分；unsafe 字串，不套用 Jinja），放在 `Call.ModuleArgs`，handler 只把它交給 runner。受管主機的 `command` 模組用 `shlex.split` 切成 argv，**沒有 shell**；主機端的模組仍會展開引數裡的 `$NAME`、`${NAME}`、開頭的 `~` 與 `~user`（`expand_argument_vars`），這一點如實寫在工具說明與文件，不遮掩。拒絕只留給無法被攜帶的指令：長度大於 16384 位元組、含 NUL、不是合法的 UTF-8（原因碼 `command_refused`，稽核 `call_denied`，不呼叫 runner、不執行）；空或只有空白的指令在這之前就由工具以 `invalid_param` 拒絕，不進 gate、沒有稽核事件（§8.4 步驟 1）。`docker … --format '{{.Names}}'` 因此照寫就能用；`chdir=`、`creates=`、`removes=`、`stdin=` 變成一般引數文字（換目錄用 `env -C <目錄> <指令>`）。這個編碼只對 `internal/ansible.SupportedSeries` 內、實測過的 ansible-core series 成立：session 啟動時以 deploy node 自己的 `ansible --version` 確認 series，不在清單內就不啟動（`ansible_unsupported`，稽核 `session_denied`，grant 不被用掉）。同一個編碼點（`diagnose.StepModuleArgs`）現在由 `diagnose.RunSteps` 對**每一個** `Step` 套用，所以本機的 `pilot mcp serve --enable-diagnose-raw`、observe 工具 `pilot_diagnose_logs`、`pilot_diagnose_security_logs`、`pilot_diagnose_metrics` 的 query 類參數與所有 generator 產生的 step 也都以字面資料送達（curl 類的步驟用 argv 形式，查詢文字逐位元組送給 curl，不經 shell 引號）；正式的 runner 在啟動 Ansible 之前斷言 `-a` 是編碼的輸出，不是就 fail closed（固定訊息）。本機 raw 因此也不再處理 Jinja、`chdir=`、`stdin=` 與 JSON 參數，並要求 deploy node 的 ansible-core 是支援的 series（啟動時檢查，observe 工具不受限）。詳見 §8.5 與 §16 第 27、28 項。 | 獨立 review F1、F10（issue #633）；維護者決策 A、S |

不變式：

1. deploy node 不接收 GitHub 憑證；使用者端不需要、也不得開 SSH agent forwarding。
2. GitHub 傳來的 snapshot 只含非秘密設定。secret 只來自 deploy node 上該環境的 `.vault`，且唯讀。
3. `docker run` 不傳任何環境變數。container 內只有 image 內建的環境變數與 docker 自動設定的
   `HOSTNAME`、`HOME`，都不是 secret。
4. 一個 container 只看得到一個環境的 `.vault` 與 data dir。
5. `pilot-mcp connect` 輸出給 agent 的 stdout 只有 MCP JSON-RPC bytes；所有狀態與錯誤都寫 stderr。
6. 每個 session 固定一個環境、一個 commit SHA、一個內容 digest。branch 或 tag 之後的更新不影響進行中的 session。
7. 驗證失敗一律 fail closed：不回退舊 snapshot，也不改用其他設定。
8. edit 只走既有 `pilot_edit_*` 路徑。非秘密的變更要回到 GitHub，一律由人審核後 commit/PR；
   本工具不 commit、不 push。
9. raw 預設關閉：沒有 grant 就沒有 `pilot_diagnose_run`。client 送來的任何值都不是授權，授權只來自
   deploy node `.vault/mcp-raw/` 內經 SSHSIG 驗證的 grant（D9）。
10. raw 的每次呼叫先重新驗證 grant、再寫稽核、最後才執行；稽核寫不進去就不執行，稽核也不存指令的輸出
    （D10、D11）。

**權限的限制由使用者端決定（D5 的代價）**：SSH 帳號能用 docker，持有 key 的人等同 deploy node 的 root，
能讀所有環境的 `.vault`。observe/edit、環境與 image 的限制來自使用者端 profile，用來防止誤用與限制
coding agent 能呼叫的工具，不是對持有 key 的人的強制控制。這和舊做法（直接 `ssh … docker run`）相同。

**raw 的授權不由使用者端決定，但邊界相同（D9）**：profile 只能「要求」raw，不能授權它；授權是 deploy node
驗證過的簽章 grant。這防止 client、profile、旗標與 MCP 工具自行升權，但擋不住持有 SSH key 的人：他可以
自己 `docker run` 一個不經過 `pilot-mcp` 的 container，改掉 `.vault/mcp-raw/`、claim 與稽核。要擋 key 持有者，
需要 forced command 或 sudo 啟動器，那是另一份規格（§16）。

## 1. 目標與非目標

### 1.1 目標

- Codex、Claude Code、Crush 等 coding agent 只要設定一行本機指令
  `pilot-mcp connect --profile <name> [--image <repo>:<tag>]`，就能使用 deploy node 上的 pilot MCP。
- deploy node 上每個 session 只啟動一個 container，除了 image 與 SSH 帳號之外不需要任何設定。
- agent 設定裡沒有 GitHub、SSH 或 vault 的憑證。
- 設定來自 GitHub，每個 session 可以追溯到環境、commit SHA 與 pilot binary。
- 取代已經無法使用的舊做法（pilot repo 內 `.codex/config.toml`、`crush.json`：把 deploy node 上的單一
  設定目錄掛進 container，並預設開啟 raw 指令與寫入權限）。
- edit session 中對非秘密設定的修改，可以帶回使用者本機的 Git 工作目錄，由人審核後送 PR。
- 需要在受管主機上執行臨時指令時，經簽章、一次性、限時的 grant 開啟 raw 模式（D3、D9–D11）；沒有 grant
  就沒有這個能力，每一次使用都有 deploy node 端的稽核。

### 1.2 非目標

- 不在 pilot runtime 加入 LLM。
- 不讓 deploy node 存取 GitHub；不在 deploy node 執行 commit、push 或開 PR。
- 不經遠端修改 `.vault` 或任何 secret；不經遠端修改位於 `.vault/` 以外的 roster（§2.1）。
- 不對持有 SSH key 的人做 deploy node 端的權限強制（D5）；raw 的簽章 grant 也不例外（D9）。
- 不提供 agent 設定安裝器（各 agent 已有官方 `mcp add` 指令，見 §10）。
- 不改變 `pilot mcp serve` 既有的 flag、預設值與工具行為；本機的 `--enable-diagnose-raw` 不經 grant，行為不變
  （受控的 handler 只在遠端 session 註冊，§8.4）。
- 不取代 GitHub Actions 的 Deploy workflow；MCP 不執行部署。
- 其他自原規格移除的項目見 §15。

## 2. 現況

### 2.1 pilot（已核對，`main@584e1b75`）

| 事實 | 位置 | 對本規格的影響 |
|---|---|---|
| `pilot mcp serve` 只支援 stdio，使用 `mcp.StdioTransport`，它固定讀 `os.Stdin`；go-sdk 另有 `mcp.IOTransport{Reader, Writer}` 可接任意 reader/writer；`mcp.CommandTransport` 會自己啟動子程序 | `cmd/pilot/cmd/mcp.go:76-78`、`:158-162`；go-sdk v1.8.0 `mcp/transport.go:128-161`、`mcp/cmd.go:20-45` | `serveMCP` 改成接受 transport；remote 以 `IOTransport` 接在讀完 snapshot 的同一個 reader 上（§7.2）；doctor 也用 `IOTransport`（§5.5） |
| flag：`--dir`、`--allow-write`、`--enable-diagnose`、`--enable-diagnose-active`、`--enable-diagnose-raw`、`--enable-repair`、`--audit-dir`、`--diagnose-inventory` 等 | `mcp.go:58-69` | 遠端只用 `--dir`、`--allow-write`、`--enable-diagnose`、`--audit-dir`、`--diagnose-inventory`（§8） |
| `capabilities`/`inspect`/`plan`、workspace integrity、diagnose session 工具一定註冊；`pilot_edit_apply` 只在 `--allow-write` 時註冊 | `mcp_edit_tools.go:120-138`、`mcp_workspace_tools.go:25-68` | observe 也有這些工具（§8） |
| `--enable-diagnose` 註冊 sudo/dns/logs/metrics/login 等，以及 composite 與 delivery 工具 | `mcp_diagnose_tools.go:138-174`、`mcp_delivery_tools.go:64-68` | 工具名單放在 `internal/mcpwire`，以一致性測試對齊（§13.1） |
| raw 指令工具 `pilot_diagnose_run`；repair 5 個工具；SNMP active probe | `mcp_diagnose_tools.go:1659`、`mcp_repair_tools.go:63-79`、`mcp_diagnose_active_tools.go:42` | repair 與 active probe：remote 沒有任何 flag 能開啟（D3）。`pilot_diagnose_run`：只有 raw 模式、經 grant 才註冊，而且是受控版本（§8.4）；`newMCPServer` 在遠端（`RequireRawGate`）沒有 gate 卻要註冊它時回錯誤，絕不退回未受控的本機工具 |
| 本機的 `pilot_diagnose_run` 會寫 diagnose evidence（內含 stdout/stderr），並在指令前多跑一次 `id -un` 探測 | `mcp_diagnose_tools.go`（`registerDiagnoseRunTool`） | raw 的受控 handler（`cmd/pilot/cmd/mcp_diagnose_raw_remote.go`）不寫含輸出的 evidence、不跑額外探測；身分欄位取 inventory 設定的 remote_user 與 become（§8.4）。稽核不存輸出是 D11 的前提 |
| secret action（`add_vault_key`、`set_vault_value`、`delete_vault_key`、`save_vault`、`discard_vault`、`set_user_password`、`configure_alertmanager_receiver`）只接受 `value_env`，值在 server process 內以 `os.Getenv` 讀取 | `mcp_edit_tools.go:41-57`、`edit_automation_driver.go:631-639` | container 內沒有 secret 環境變數（不變式 3）；寫入 `.vault` 會因唯讀掛載失敗（D8） |
| plan 與 MCP apply 不寫 `.vault/` 以外的 roster（`errRosterOutsideEditScope`） | `edit_tui_roster.go:661`、`:723` | roster 放在 workspace 根目錄的設定（§2.2），遠端無法改 roster（§1.2） |
| 舊診斷工具經 `resolveDiagnoseInventory` → `autoRegenerateInventoryFromHosts` 重寫 `inventory.yml`；delivery/monitoring 工具用不會重寫的 `resolveDiagnoseInventoryReadOnly`，`inventory.yml` 不存在就失敗 | `mcp_diagnose_tools.go:99-136`、`mcp_delivery_tools.go:73` | session 開始時必須先產生 `inventory.yml`（§7.2） |
| `autoRegenerateInventoryFromHosts` 除了寫 `inventory.yml`，還會從目前目錄的 `group_vars/` 補缺少的 group_vars（`copyMissingGroupVars` 用相對路徑），並補 host_vars skeleton、NFS roster 條目與 vault skeleton | `cmd/pilot/cmd/inventory.go:465-505`、`:206-208` | 這些補寫不能被當成 edit 的變更匯出（§7.2 baseline）；vault skeleton 在唯讀 `.vault` 上只印 `vault: skip` 警告（`inventory.go:291-294`） |
| NFS roster 補寫以 host 變數裡的 roster 路徑為準，沒有範圍限制 | `inventory.go:372-386`、`edit_tui_roster.go:718` | 設定裡指向 `/pilot/vault`、`/pilot/data`、`/tmp/pilot-mcp` 的路徑在 session 開始時拒絕（§6.2） |
| 走訪不可信 YAML 時跟隨 alias 會遇到環與指數級展開；repo 的 `parseYAMLDocument`/`checkAliasGraph` 為此而設（未匯出） | `internal/inventory/yaml_alias_graph.go:23`、`:45`、`AGENTS.md` §5.11 第 6 點 | remote 的路徑檢查只走 node 樹、從不跟隨 alias，每個 node 只看一次，不需要匯出它們（§6.2） |
| delivery 工具從 `<--dir>/contracts` 載入 contract catalog | `mcp_delivery_tools.go:80-85`、`mcp_diagnose_tools.go:66-78` | session 開始時把 image 內的 `contracts/` 複製進 workspace（§7.2） |
| contract root 由 flag、`PILOT_ROOT` 或目前目錄決定 | `cmd/pilot/cmd/contract.go:123-133` | container 內目前目錄是 `/pilot`；測試以 `--pilot-root` 指定 |
| audit 預設寫在 workspace 內 `<dir>/.pilot/audit/edit`；`pilot_diagnose_recent_changes` 從這裡讀變更歷史；所有工具都遵守 `--audit-dir` | `mcp.go:86-89`、`mcp_diagnose_composite_tools.go:598`、`mcp_diagnose_evidence.go:81-86` | 遠端一律指定 data dir 內的 `--audit-dir`，跨 session 保留 |
| edit 的 workspace lock 在 `<dir>/.pilot` | `cmd/pilot/cmd/edit_workspace_lock.go:43` | 每個 session 各自一份 |
| data dir 來源依序：`--data-dir`（package 變數 `dataDir`）、`PILOT_DATA_DIR`、設定檔的 `data_dir`、預設 `~/.local/share/pilot`；工具在每次呼叫時讀取 | `cmd/pilot/cmd/root.go:95-106`、`internal/config/config.go:35`、`cmd/pilot/cmd/spec.go:271-273` | remote 設定 package 變數 `dataDir`（§7.2） |
| secret 政策檢查 `configpolicy.Policy.Workspace(dir)` 檢查 `group_vars/`、`host_vars/` | `internal/configpolicy/secrets.go:283` | session 開始時重用，不另寫掃描器 |
| 主機 `env` 只接受 `prod`、`staging`、`sandbox`；`inventory.Parse` 對沒寫的 env 回空字串 | `internal/inventory/catalog.go:62`、`inventory.go:238` | 空字串視為 `sandbox`；環境名稱限這三個 |
| `.vault` 目錄是 symlink 時可通過 `secretpath` 與 managed vault 檢查（靜態閱讀，未實跑） | `internal/secretpath/`、`docs/config-secret-storage.md` | `.vault` 以 symlink 疊進 workspace；由 I15 實跑確認（§13.3） |
| pilot-cli image 執行階段以 root 執行，`WORKDIR /pilot`，沒有 ENTRYPOINT；pilot 在 `/usr/local/bin/pilot`；`/pilot` 內有 `ansible.cfg`、playbooks、group_vars、contracts 等，沒有 `/pilot/config` | `images/Dockerfile.pilot-cli:244,259,262` | 以 `--entrypoint /usr/local/bin/pilot` 執行；可建立 `/pilot/config` symlink |
| `cmd/pilot` 無法編譯成 darwin（`internal/peercred/peercred.go:30`、`internal/sessionrecording/redaction.go:54`、`internal/inventory/roster_write.go:49`、`roster_lock.go:563`；2026-10-30 以 `GOOS=darwin go build ./cmd/pilot` 實測）；`go-sdk/mcp`、`configpolicy`、`secretpath`、`contract`、`statefile` 可以 | — | 使用者端必須是獨立的 `cmd/pilot-mcp`（§5.1） |
| Go panic 以結束碼 2 結束；`cmd/pilot/main.go` 只處理回傳的 error | `cmd/pilot/main.go` | remote 的錯誤結束碼避開 1、2（§7.5） |
| session/state 持久化一律用 `internal/statefile.Store[T]` | `AGENTS.md` §5.1 | edit session 的 `session.json` 用 `statefile.Store` |
| go-sdk 版本有 `CommandTransport` | `go.mod`（`modelcontextprotocol/go-sdk` v1.8.0） | doctor 以它當 MCP client |
| `kjelly/pilot` 是 public repo，目前沒有 release tag | `gh repo view`、`git ls-remote --tags` | 使用者端以 `go install …@<commit>` 安裝 |

### 2.2 設定 repo 與 Deploy workflow 的現行做法（2026-10-30 讀取使用者提供的設定 repo）

- 一個設定 repo 內有多個環境（`sandbox`／`staging`／`prod`），每個環境是一個獨立的 pilot workspace
  目錄（`hosts.yml`、`group_vars/`、`host_vars/`、`monitoring/`、`integrations.yaml`，部分環境有
  roster 檔）。`inventory.yml` 由 `hosts.yml` 產生，不進 Git。
- 環境名稱、目錄名稱、pilot stage 是同一個值；每台主機的 `env` 必須等於環境名稱（沒寫視為 `sandbox`）。
- roster 檔放在 workspace 根目錄、進 GitHub（使用者 2026-10-30 確認：roster 不放 `.vault`），只有結構；密碼欄位寫成
  vault 變數引用，值在 `.vault/main.yaml`。所以 roster 是 snapshot 的一部分。（2026-10-30 讀取時，prod 已是如此；
  staging 的 `hosts.yml` 仍以 `/pilot/config/.vault/ipa-identity.yaml` 引用 roster，屬設定 repo 待調整的項目。）
- 不進 Git 的資料放在 deploy node 上，依環境分目錄：`<env-root>/<env>/.vault/`（`main.yaml`、
  Ansible 用的 SSH key 等）與 `<env-root>/<env>/.pilot-data/`（pilot data dir，含執行紀錄）。
- 設定檔以 `/pilot/config/...` 絕對路徑引用檔案，例如 `ansible_ssh_private_key_file` 指向
  `/pilot/config/.vault/<key>`、`freeipa_roster_file` 指向 `/pilot/config/<roster 檔>`。
- Deploy 由 deploy node 上的 self-hosted GitHub Actions runner 執行，透過 host 的 docker socket 啟動
  pilot-cli container。每次執行的掛載方式：

  ```text
  -v <checkout>/<env 目錄>:/pilot/config
  -v <env-root>/<env>/.vault:/pilot/config/.vault          # Deploy 為可寫：pilot 會補 vault skeleton
  -v <env-root>/<env>/.pilot-data:/root/.local/share/pilot
  ```

- workflow 先把 image tag 解析成 image ID，整次執行都用這個 ID；同一個環境同時只跑一個 Deploy。
- 改到設定的 PR 必須通過設定 repo 既有的 lint 與 preview 檢查才能合併。
- 舊的 MCP 做法把 deploy node 上一個固定的設定目錄掛成 `/pilot/config`。設定改成「依環境分目錄、
  workspace 只在 GitHub、`.vault` 與 `.pilot-data` 另外存放」之後，那個目錄已不存在，舊指令無法使用。

## 3. 架構

```text
使用者電腦                                    deploy node
┌──────────────────────────┐                ┌─────────────────────────────────────────────┐
│ coding agent             │                │ sshd：能用 docker 的帳號                     │
│   │ stdio (MCP)          │                │                                             │
│   ▼                      │  一條 SSH 連線  │ docker run --rm -i <repo>:<tag>             │
│ pilot-mcp connect ─────────────────────────▶   pilot mcp remote session --env prod …     │
│   │ git fetch（本機憑證）│ stdin：         │   1. 讀 snapshot → 驗證 → 建 workspace       │
│   │ 產生 snapshot        │  snapshot＋MCP  │   2. stdout 回一行 ready                    │
│   │ 組 docker run 參數   │ stdout：        │   3. in-process MCP server（stdio）          │
│   └─ 轉送 MCP ◀──────────── ready＋MCP     │   /pilot/config → session work 目錄          │
└──────────────────────────┘                │   work/.vault → /pilot/vault（ro）           │
        ▲ git（使用者憑證）                 │   data dir = /pilot/data                     │
   GitHub private repo                      │        │ Ansible / SSH → managed hosts       │
                                            └─────────────────────────────────────────────┘
```

信任邊界：

1. **使用者電腦**持有 GitHub 憑證與 SSH key，決定要用的環境、mode 與 image tag（D5）。
2. **GitHub 設定**是資料，不是程式。remote 不執行其中的任何檔案；snapshot 不能提供 `.vault`、
   `contracts` 等保留路徑，也不能引用 `/pilot/config/` 以外的 `/pilot/...` 路徑（§6.2）。這些檢查防止
   設定錯誤或被汙染的 repo 內容造成傷害。
3. **source 宣告是使用者端的聲明**：deploy node 沒有 GitHub 憑證，無法驗證「這份內容真的來自該
   commit」。remote 只驗證內容 digest、檔案規則與環境一致性，並把 commit SHA 記錄下來，供稽核用。
4. **raw 的授權只來自 deploy node 的 `.vault/mcp-raw/`**（D9）：grant、簽章與 `allowed_signers` 由操作者以
   root 安裝，remote 以自己的 `ssh-keygen` 驗證；上面三點的任何一項都不是授權。這個邊界擋 client、profile、
   旗標與 MCP 工具，不擋持有 SSH key 的人（D5、D9）。

## 4. Deploy node

### 4.1 前置條件（操作者提供；不是本規格的工作項目）

- deploy node 上的 pilot-cli image 必須由**包含 WP2 的 commit** build 並載入（與 Deploy workflow 用同一個
  repository 與 tag 慣例）。舊 image 沒有 `pilot mcp remote`，連線會以 `REMOTE_RUNTIME` 失敗，`doctor`
  第 4 步會指出這一點。
- 一個能執行 docker 的 SSH 帳號（屬於 `docker` group）。建議為 MCP 另建帳號，方便單獨撤銷；
  把使用者的公鑰加進它的 `authorized_keys`，每行前面加 `restrict`（關掉 port/agent/X11 forwarding 與
  PTY，仍可執行指令）。
- 這個帳號的 login shell 必須相容 POSIX sh（bash、sh、dash、zsh 皆可）：遠端指令以單引號包住每個
  token 後交給它執行。shell 啟動檔不得輸出到 stdout，也不得讀取 stdin（會吃掉 snapshot）。
- 既有的 `<env-root>/<env>/.vault/` 與 `<env-root>/<env>/.pilot-data/`（§2.2），不需要搬動。
- 不需要建立其他目錄：edit session 與 audit 由 container 自動建立在 `<env-root>/<env>/.pilot-data/mcp/` 下。
- 只有要用 raw 模式時才需要：`<env-root>/<env>/.vault/mcp-raw/`，由 root 擁有，內含 `allowed_signers` 與
  `grants/`（§8.1、runbook §5）。observe 與 edit 不需要。

### 4.2 每次 `docker run` 的掛載

由 `pilot-mcp` 依 profile 組出（§5.4），只掛被要求的那一個環境：

| host 路徑 | container 路徑 | 掛載 | 內容 |
|---|---|---|---|
| `<env-root>/<env>/.vault` | `/pilot/vault` | **ro** | 該環境的 secret 與 SSH key；raw 模式另有 `mcp-raw/`（grant、簽章與 `allowed_signers`，§8.1） |
| `<env-root>/<env>/.pilot-data` | `/pilot/data` | rw | 該環境的 pilot data dir，與 Deploy workflow 共用（delivery 工具看得到部署紀錄）；MCP 自己的資料放在 `/pilot/data/mcp/` |

`/pilot/data/mcp/` 的內容：

| 路徑 | 內容 |
|---|---|
| `/pilot/data/mcp/audit/` | `--audit-dir`，跨 session 保留 |
| `/pilot/data/mcp/sessions/<id>/` | edit session 的 source、work 與 `session.json`；保留給 `changes` 使用（§7.3、§7.4） |
| `/pilot/data/mcp/raw-claims/<grant-id>.json` | raw grant 的 claim：一個 grant 啟動過 session 的證明（D10、§8.2）；永不自動清除 |
| `/pilot/data/mcp/audit/raw/<session-id>/` | raw session 的稽核事件，每個事件一個檔案（D11、§8.3）；永不自動清除，被拒絕的啟動也會留下一個目錄 |

observe 與 raw session 的 workspace 放在 container 內的 `/tmp/pilot-mcp/<id>/`，container 結束（`--rm`）就消失，
不在 host 留下 workspace；raw 只在 data dir 留下 claim 與稽核（上表）。container 路徑定義為 `internal/mcpwire`
的常數，使用者端與 remote 共用。raw 不新增掛載。

## 5. 使用者端 `pilot-mcp`

### 5.1 獨立 binary

使用者端是新的 `cmd/pilot-mcp`，只匯入可移植的 package（§12）。原因是 `cmd/pilot` 無法編譯成
darwin（§2.1）。CI 必須對 `./cmd/pilot-mcp` 做 `linux/amd64`、`linux/arm64`、`darwin/amd64`、
`darwin/arm64` 的 cross-compile 檢查。安裝方式：`go install github.com/kjelly/pilot/cmd/pilot-mcp@<commit>`。

### 5.2 指令

```text
pilot-mcp connect  --profile <name> [--image <repo>:<tag>] [--raw-grant <id>]
pilot-mcp doctor   --profile <name> [--image <repo>:<tag>] [--json]
pilot-mcp changes  --profile <name> [--session <id>] --into <git-worktree>
pilot-mcp sessions [--profile <name>]
pilot-mcp version
```

`connect` 給 agent 的 stdout 只有 MCP bytes；其他指令的人類可讀輸出寫 stdout。image 的優先順序：
`--image` → profile 的 `target.image`；兩者都沒有時報 `PROFILE_INVALID`。

`--raw-grant <id>` 是 raw session 要使用的 grant 的 id（32 個小寫 hex）。`mode: raw` 的 profile 必須帶它，其他
mode 的 profile 帶了就拒絕，兩種情況都回 `PROFILE_INVALID`，而且在 Git、SSH、snapshot 之前檢查。grant 本身不
從使用者端送出，由 deploy node 從自己的 `.vault/mcp-raw/` 讀取（§8.1）；grant id 不放在 profile 裡。
`sessions` 的輸出在 raw session 那一行附上 grant id。

### 5.3 Profile

路徑 `$XDG_CONFIG_HOME/pilot-mcp/profiles.yaml`（沒有 XDG 時 `~/.config/pilot-mcp/profiles.yaml`）。
檔案不含憑證，但不得 group/world 可寫，避免被他人改掉連線目標或 mode。使用者手動編輯，不提供
`profile add` 這類指令。每個「環境 × mode」一個 profile。

```yaml
version: 1
profiles:
  prod-observe:
    source:
      url: git@github.com:<org>/<config-repo>.git
      ref: main
      subdir: <env 目錄>               # 該環境 workspace 在 repo 內的路徑
    target:
      ssh_host: <ssh-alias>            # ssh config 的 alias
      ssh_config: ~/.ssh/config        # 選填；有填時以 ssh -F 傳入
      env: prod
      env_root: <env-root>             # deploy node 上放 <env>/.vault、<env>/.pilot-data 的目錄
      image: pilot-cli:latest          # 選填；會被 --image 覆蓋
      docker: docker                   # 選填；deploy node 上的 docker 指令，預設 docker
      network_host: false              # 選填；true 時加 --network host
    mode: observe                      # observe | edit | raw
    timeouts:
      git_seconds: 60
      ssh_seconds: 15
      startup_seconds: 60              # 選填；送出 snapshot 後等 ready 的上限，預設 60
```

驗證規則（strict decode，未知欄位、重複 key、空值一律拒絕）：

- profile 名稱 `^[a-z][a-z0-9_-]{0,47}$`。
- `source.url` 只接受 `git@<host>:<owner>/<repo>[.git]`、`ssh://git@<host>[:port]/<owner>/<repo>[.git]`、
  `https://<host>/<owner>/<repo>[.git]`。拒絕 userinfo（`user:pass@`）、`file://`、`ext::`、本機路徑與
  以 `-` 開頭的值。測試用本機 bare repo 只能經 package 層級的測試接縫開放，不提供使用者可設定的開關。
- `source.ref` 是 branch/tag 名稱（`git check-ref-format --branch` 合法）或完整 40/64 位 hex SHA；
  縮寫 SHA 拒絕。
- `source.subdir` 是乾淨的相對路徑，不含 `..`；可以是 `.`。
- `target.ssh_host` 符合 `^[A-Za-z0-9][A-Za-z0-9._-]*$`；`target.ssh_config` 展開 `~` 後必須是存在的一般檔案。
- `target.env` 只接受 `sandbox`、`staging`、`prod`。
- `target.env_root`、`target.docker`：`env_root` 必須是絕對路徑；兩者字元都限 `[A-Za-z0-9._/-]`，
  不含 `..`、不以 `-` 開頭。這讓組出的遠端指令不需要跳脫，也不含逗號（可以安全放進 `--mount`）。
- `target.image` 與 `--image`：`<repo>:<tag>`，`<repo>` 符合 `^[a-z0-9]+([._/-][a-z0-9]+)*$`，
  `<tag>` 符合 `^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`；不接受 digest。
- `mode` 只接受 `observe`、`edit`、`raw`。`raw` 只表示這個 profile 要求 raw session，**不授權任何事**：能不能
  啟動由 deploy node 的 grant 決定（D9），grant id 由 `connect --raw-grant` 給。raw profile 的 `source.ref`
  建議寫完整 SHA：grant 綁定 snapshot 的 `content_digest`，branch 前進之後舊 grant 就不再適用（`content_digest_mismatch`，
  fail closed），釘 SHA 讓核准的內容就是啟動時的內容。

### 5.4 `connect` 流程

1. 讀 profile 並驗證；檢查 `--raw-grant` 與 `mode` 的組合（raw 需要、其他拒絕，§5.2）。這一步在任何 Git 或
   SSH 動作之前，所以被拒絕的組合不會在 deploy node 上留下任何東西。
2. **Git**：以系統 `git` 操作 bare cache `$XDG_CACHE_HOME/pilot-mcp/git/<sha256(正規化 url)>`
   （`0700`）。git 子程序以新的 session 執行（`Setsid`，沒有 controlling terminal），並設
   `GIT_TERMINAL_PROMPT=0`、`SSH_ASKPASS_REQUIRE=never`：不能互動輸入就直接失敗，同時保留使用者的
   `core.sshCommand` 與 credential helper。
   - 子程序的上限（git、ssh 都適用）：每個子程序以 `Setsid` 成為自己 process group 的 leader，它啟動的
     helper（SSH、credential helper、ProxyCommand）都在同一個 group。git 每個指令受 `git_seconds` 限制
     （使用者 clone 裡的 `changes` git 指令也是），逾時或取消（SIGINT/SIGTERM）時先對整個 group 送
     SIGTERM（git 會清掉自己的 lock 檔），1 秒後送 SIGKILL；ssh 直接 SIGKILL。`WaitDelay`（2 秒）限制
     子程序結束或被 kill 後等待管線的時間，所以離開 group、仍拿著管線的 helper 也不會讓指令卡住。git 成功
     但 helper 還拿著管線時，視為成功。
   - cache 的 git 一律用 `--git-dir=<cache>`（不用 `-C`），git 不會從 cache 往上找到別的 repository（例如
     cache 在 `~/.git` 底下時）；fetch 後的自動 gc 在前景執行（`gc.autoDetach=false`、
     `maintenance.autoDetach=false`），留在 cache 鎖內，不會有在背景活過鎖的 gc，cache 也不會無限長大；
     gc 不 prune（`gc.pruneExpire=never`）：每次 resolve 都會移動 `refs/pilot/fetched`，另一個 pilot-mcp 剛
     resolve 的 commit 可能已不可達，卻還沒讀完。
     所有 git（cache 與使用者 clone）都不繼承會指定 repository 的環境變數（`GIT_DIR`、`GIT_WORK_TREE`、
     `GIT_INDEX_FILE`、`GIT_OBJECT_DIRECTORY`、`GIT_ALTERNATE_OBJECT_DIRECTORIES`、`GIT_COMMON_DIR`、
     `GIT_NAMESPACE`、`GIT_CONFIG`、`GIT_SHALLOW_FILE`、`GIT_GRAFT_FILE`、`GIT_REPLACE_REF_BASE`、
     `GIT_NO_REPLACE_OBJECTS`、`GIT_QUARANTINE_PATH`；`GIT_CONFIG_GLOBAL`、`GIT_CONFIG_COUNT` 等使用者設定保留）。被 SIGKILL 的 git 可能留下 lock 檔或只初始化一半的 cache：每次開 cache 時，在鎖內移除
     cache 裡的 `*.lock`（沒有拿鎖就不會有 git 在 cache 裡寫入），缺少 `HEAD`、`config`、`objects/` 或
     `refs/`、或 `HEAD` 不是 ref 也不是 hash 的 cache 會重建（在旁邊的暫存目錄初始化後 rename 進來）。這個檢查只看檔案、不執行 git，所以 git
     失敗或逾時不會讓正常的 cache 被刪掉；git 無法解析的 `config`（只有手動修改或磁碟損壞才會出現）不會
     自動重建，錯誤訊息寫出 cache 目錄，刪掉它就會重建。使用者 clone 裡的 git 設 `GIT_OPTIONAL_LOCKS=0`，`git status` 不會拿
     `index.lock`。
   - branch/tag：fetch `refs/heads/<ref>` 與 `refs/tags/<ref>`；兩者都存在時報錯（不猜）。
   - SHA：`git fetch origin <sha>`；失敗時 fetch 所有 heads/tags 後再檢查該 SHA 是否存在。
   - 以 `git rev-parse --verify <x>^{commit}` 取得完整 SHA。
   - 會改動 cache 的指令（`init`、`config`，以及 fetch 連同讀回它更新的 ref）在 `<cache>.lock` 的
     `flock` 下執行：agent 會同時啟動每個 profile 的 MCP server，同一個 repo 的 profile 共用 cache，沒有鎖時
     會互相蓋掉 fetch 的 ref 或撞上 git 的 `config.lock`。`ls-remote` 與讀 object 不需要鎖。持有者在鎖內最多
     執行三個 git 指令（SHA 的兩次 fetch 加 `rev-parse`），每個都受 `git_seconds` 限制，所以等鎖最多等
     三倍 `git_seconds`；SIGINT/SIGTERM 會立刻結束等鎖。
3. **Snapshot**：依 §6.1 產生 tar。
4. **組遠端指令**（每個 token 都符合 §5.3 的字元規則，再逐一加單引號後以空白串接）：

   ```text
   <docker> run --rm -i --init --pull never --log-driver none
     --cap-drop ALL [--cap-add <§13.3 實測證明必要的最小集合>]
     --security-opt no-new-privileges [--network host]
     --mount type=bind,source=<env_root>/<env>/.vault,target=/pilot/vault,readonly
     --mount type=bind,source=<env_root>/<env>/.pilot-data,target=/pilot/data
     --entrypoint /usr/local/bin/pilot <repo>:<tag>
     mcp remote session --protocol v1 --mode <mode> --env <env> [--raw-grant <id>]
   ```

   - `--raw-grant <id>` 只在 `mode` 是 raw 時附上；其他 mode 的指令與沒有 raw 的 image 看到的完全相同。
   - 不傳任何 `-e`/`--env`（不變式 3）。grant id 是參數，不是環境變數，也不是 secret：授權在檔案裡（D9）。
   - `--log-driver none`：MCP 流量（包含工具輸出）不得留在 docker 的 log。
   - `--pull never`：只用 deploy node 上已有的 image。
   - `--mount type=bind`：host 路徑不存在時 docker 直接失敗，不會自動建立空目錄。
5. **SSH**：`ssh <固定選項> <ssh_host> '<遠端指令>'`。固定選項：`-T -e none -o BatchMode=yes
   -o ForwardAgent=no -o ClearAllForwardings=yes -o StrictHostKeyChecking=yes -o RemoteCommand=none
   -o RequestTTY=no -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o ConnectTimeout=<ssh_seconds>`，
   有 `ssh_config` 時加 `-F <path>`。`RemoteCommand=none`、`RequestTTY=no` 讓使用者 ssh config 裡的同名設定
   不會影響連線。不接受其他使用者提供的 ssh 參數。
6. **送出 snapshot**：先寫 header 行 `PILOT-MCP-SNAPSHOT <位元組數>\n`，再寫 tar（§7.2）。寫入期間同時讀
   ssh 的 stdout 與 stderr，避免雙方互等；寫入遇到 EPIPE 就停止寫，改讀 remote 的錯誤行（§11）。
7. **等 ready**：讀 ssh 的 stdout 直到出現以 `PILOT-MCP-READY ` 開頭的一行，上限 `startup_seconds`。在它
   之前的位元組（例如遠端 shell 啟動檔印出的內容）不轉給 agent，改印到 stderr 當警告；超過 64 KiB 或超過
   時間仍沒有 ready 就報 `REMOTE_RUNTIME`。ready 行的 JSON 中 `mode`、`env`、`protocol` 必須與 profile
   相符，否則報 `REMOTE_REJECTED`；`raw_grant` 必須等於這次要求的 grant（非 raw 的 session 必須沒有這個欄位），
   否則同樣報 `REMOTE_REJECTED`。讀 ready 行用的 buffered reader 若已多讀了 ready 之後的位元組，
   這些位元組屬於 MCP 串流，必須先轉給 agent。raw 的 deploy node 拒絕（`RAW_NOT_AUTHORIZED`，§7.5）發生在送出
   ready 之前，所以 agent 的 stdout 一個 byte 都沒有，client 回 `REMOTE_REJECTED`（exit 6），訊息以原因碼開頭
   （§8.1 表）。
8. 把 session 紀錄附加到 `$XDG_STATE_HOME/pilot-mcp/sessions.jsonl`（`0600`）：時間、profile、env、
   image、mode、session_id、commit_sha、content_digest；raw session 另有 `raw_grant`（grant id）。也在 stderr
   印一行 session ID。
9. **轉送 MCP**：之後才開始把 agent 的 stdin 寫進 ssh，並把 ssh 的 stdout 原樣寫給 agent；ssh 的
   stderr 原樣轉到自己的 stderr。

串流規則：

- ready 之前，給 agent 的 stdout 不寫任何 byte。
- 串流不解析、不緩衝整份 JSON-RPC；處理短寫、雙向 EOF 與子程序結束。
- SIGINT/SIGTERM：關閉 ssh 的 stdin，最多等 5 秒後 kill ssh 的整個 process group；結束碼 130/143。
  一次性的 ssh 讀取（`changes` 的 tar、doctor 的 `remote-version`）收到 SIGINT/SIGTERM 時立刻 kill ssh 的
  process group 並關閉 stdout 管線（離開 group 的 helper 仍拿著它時也不會卡住），以 130/143 結束；輸出超過
  上限時也直接 kill，不等 remote。stdout 結束之後等 ssh 結束（取 exit status）的那一步也一樣：ssh 可能在
  stdout 關閉後仍在執行（remote 關了 descriptor 卻還在跑、連線斷了在等 exit status），收到訊號就 kill。
- 不自動重試。失敗由 agent 重新啟動 MCP server 處理。raw 尤其如此：grant 在 deploy node 建立 claim 的那一刻就
  用掉了（D10），啟動 ssh 之後的任何重試都不可能成功，所以 client 在 ssh 啟動後不重啟 session；agent 重新啟動
  MCP server 要用新的 grant（§16）。
- raw profile 啟動失敗而且 remote 回 `COMMAND_INVALID`（沒有 raw 的舊 image 把 `--mode raw` 或 `--raw-grant` 當成
  未知的旗標或值）時，訊息附上提示：deploy node 的 image 可能不支援 raw，請跑 `pilot-mcp doctor`。
- 錯誤判讀見 §11。

### 5.5 `doctor`

依序檢查，每一步輸出 `pass|fail|skip` 與原因；`--json` 時輸出
`[{check_id,status,reason_code,elapsed_ms}]` 加上 `profile`、`env`、`image`、`mode`、`commit_sha`、
`content_digest`、`pilot_binary_sha256`。

1. profile 合法。
2. git 可非互動取得 ref，解析出完整 SHA。
3. snapshot 可產生且在限制內。
4. `ssh <ssh_host> '<docker> run --rm --pull never --log-driver none --entrypoint /usr/local/bin/pilot <repo>:<tag> mcp remote version'`
   回傳 protocol 與 pilot binary SHA-256（確認 image 存在且支援 `mcp remote`）。
5. 依 §5.4 建立 session，收到 ready。
6. 以 MCP client（`github.com/modelcontextprotocol/go-sdk/mcp` 的 client）完成 `initialize` 與 `tools/list`。
   transport 用 `mcp.IOTransport`，Reader 是讀 ready 行的同一個 buffered reader（保留已多讀的位元組），
   Writer 是 ssh 的 stdin。不用 `CommandTransport`：它會自己啟動子程序，無法接在已經在跑的 ssh 上。
7. 工具集斷言（名單定義在 `internal/mcpwire`，與 server 的一致性由 §13.1 的測試鎖住）：
   - 兩種 mode 都必須有 `pilot_edit_inspect`、`pilot_edit_plan` 與 `pilot_diagnose_sudo`；都不得有
     `pilot_diagnose_run`、`pilot_diagnose_snmp_probe` 或任何 `pilot_repair_*`。
   - observe 不得有 `pilot_edit_apply`；edit 必須有。
8. 結束 session。doctor 不呼叫任何工具，所以 edit session 也不會被保留（§7.2 第 8 步）。

**raw profile 的 doctor 不開 session（D10）**：raw session 是一次性的，健康檢查不能用掉 grant 或建立 claim。
raw profile 只執行第 1–4 步，再加一步 `raw-mode`：檢查第 4 步回傳的 `modes` 含 `raw`（舊 image 沒有 `modes`，
明確 fail 並說明要更新 image）；不執行第 5–8 步（沒有 session、沒有 MCP handshake、沒有工具斷言），報告
仍可 `OK()`。第 3 步（snapshot）的 detail 與 `--json` 的 `content_digest` 就是核准者要簽進 grant 的值（§8.1）。
observe 與 edit 的六個步驟完全不變。raw 的工具名單（`RequiredTools`/`ForbiddenTools`）由 §13.1 的一致性測試
在真實的 server 上鎖住，不靠 doctor。

### 5.6 `changes`

把 edit session 對非秘密設定的修改帶回本機 Git 工作目錄：

1. 決定 session：`--session`，或 `sessions.jsonl` 裡該 profile 最近一次 edit session。
2. 以 §5.4 相同的方式 SSH 執行 `docker run`（不加 `-i`，只掛 `/pilot/data`，不掛 `.vault`），container 指令為
   `mcp remote changes --protocol v1 --env <env> <session-id>`，stdout 收到 tar（§7.3）。超過 80 MiB 時
   直接結束 ssh（remote 還在寫一個沒人讀的 pipe，等它結束會永遠卡住），報 `CHANGESET_INVALID`。
3. 驗證 tar：第一個 entry 是 manifest；其餘 entry 只能是 regular file，路徑規則同 §6.2，必須正好是
   manifest 列出的 add/modify 路徑，SHA-256 必須等於 manifest 的 `new_sha256`；manifest 的所有路徑（含
   delete）與它們的上層目錄經 `mcpwire.FoldCollision` 比較也不得有兩種拼法：macOS 的 clone 上它們是同一個
   名字，Git 在那裡（`core.ignorecase`）也只記錄其中一個。任何不符都報 `CHANGESET_INVALID`，一個檔案都
   不寫。
4. 檢查 `--into`：等於 `git rev-parse --show-toplevel`（是 repo 的最上層）、`origin` 的 URL 與 profile 的
   `source.url` 指向同一個 repo、`git status --porcelain` 為空，且 base commit（session 的 commit_sha）
   在本機存在（不存在就從 `origin` fetch）。「同一個 repo」的判斷：把兩個 URL 都解析成 host、owner、
   repo（三種 URL 寫法視為相同），去掉結尾的 `.git`，不分大小寫比較。
5. tar 內的路徑相對於 profile 的 `subdir`，寫入時加上這個前綴。
6. `git check-ignore` 判定為忽略的路徑一律跳過，並在 stderr 列出。
7. 對其餘每個變更的路徑，確認 `HEAD` 上的內容等於 base commit 上的內容
   （`git diff --quiet <base> HEAD -- <path>`）。任何一個不符就報 `CHANGESET_CONFLICT`，一個檔案都不寫。
8. 寫入前對每個目標路徑的每一層既有元件做 `Lstat`，任何一層是 symlink、或上層是檔案（檔案換成目錄）
   就報 `CHANGESET_CONFLICT`
   （`os.Root` 只防止寫出根目錄，仍會跟隨根目錄內的 symlink）。之後經 `os.Root`（以 `--into` 為根）
   在改動任何檔案之前，檢查每個 `add` 的路徑：它在 base 與 `HEAD` 都不存在、clone 也是乾淨的，所以若已
   存在於磁碟，代表它是目錄（不支援把目錄換成同名檔案），或指到另一個檔案（檔案系統不分大小寫或正規化
   Unicode，例如 macOS 上 NFC 與 NFD 的同名檔），報 `CHANGESET_CONFLICT`，一個檔案都不改。之後先刪除
   被刪的檔案，再以「同目錄暫存檔 + rename」寫入新增/修改的檔案。暫存檔名帶隨機字串（被殺掉的上一次
   留下的暫存檔不會擋住之後的匯入），rename 失敗時刪除暫存檔。寫到一半失敗時，錯誤列出已經寫入或刪除的
   路徑（`--into` 在匯入前是乾淨的，`git status` 會列出它們）。
9. stdout 列出變更清單，並提示：用 `git diff` 審核，自行 commit 並開 PR；PR 會經過設定 repo
   既有的 lint 與 preview 檢查。

`changes` 不 commit、不 push、不呼叫 GitHub API。

## 6. Snapshot 規則

### 6.1 使用者端產生

1. 以 `git ls-tree -r -l -z --full-tree <sha>:<subdir>`（subdir 是 `.` 時用 `<sha>`）列出檔案與大小，以
   `git cat-file --batch` 讀取內容。下面的大小上限先以列出的大小檢查，超過就不讀任何 blob。不用 `git archive`，避免 `export-ignore`／`export-subst` 改變內容。
   - mode `120000`（symlink）、`160000`（submodule）或其他非 `100644`/`100755` 的 entry：報
     `SNAPSHOT_INVALID`。
   - 內容以 `version https://git-lfs.github.com/spec/v1` 開頭（LFS pointer）：報 `SNAPSHOT_INVALID`。
   - `.vault/`、`.pilot/`、`.pilot-data/`、`contracts/`、`docs/verification/`、`.git/` 下的路徑（不分大小寫）：
     移除，並在 stderr 逐一列出（正常情況下設定 repo 不會有這些路徑）。
   - 上限：檔案總量 ≤ 64 MiB、檔案數 ≤ 10,000、單檔 ≤ 8 MiB；超過報 `SNAPSHOT_TOO_LARGE`。
2. 寫出正規化的 tar：mode 一律 `0644`，mtime/uid/gid 歸零，依路徑 byte 排序，不含 directory entry。
3. tar 的第一個 entry 是 `.pilot-mcp-manifest.json`（≤ 1 MiB）。manifest 本身不在 `files` 清單內，
   也不計入 digest：

```json
{
  "protocol": "pilot-mcp-remote/v1",
  "source": {"url": "git@github.com:<org>/<config-repo>.git", "ref": "main",
             "commit_sha": "<40/64 hex>", "subdir": "<env 目錄>"},
  "env": "prod",
  "client_version": "<pilot-mcp 版本>",
  "client_user": "<本機使用者名稱，只供稽核>",
  "files": [{"path": "hosts.yml", "size": 1234, "sha256": "<hex>"}],
  "content_digest": "<hex>"
}
```

`content_digest` 的定義（使用者端與 remote 必須用同一份實作，放在 `internal/mcpwire`）：
依 path 的 byte 順序，對每個檔案依序寫入 `uint32 BE len(path)`、path bytes、
`uint64 BE size`、32 bytes 的 raw SHA-256，對整個串流取 SHA-256。檔案順序、mtime 改變不影響
digest；內容、路徑或大小改變一定改變 digest。raw 的 grant 以這個值綁定核准的 snapshot（§8.1）：任何
檔案一變，舊 grant 就失效（commit 前進但內容沒變，不影響 digest）。

### 6.2 Remote 驗證

- header 行必須完全符合 `^PILOT-MCP-SNAPSHOT [0-9]{1,9}\n$`，長度上限 64 bytes，位元組數 ≤ 80 MiB
  （檔案上限加 tar header 與 manifest 的餘裕）；否則 `SNAPSHOT_INVALID` 或 `SNAPSHOT_TOO_LARGE`。
- 第一個 entry 必須是 manifest；manifest 的 `env` 必須等於 `--env`，否則 `ENV_MISMATCH`。
- 每個 entry 只接受 regular file（directory entry 忽略）。路徑必須：
  - 是相對路徑，且 `path.Clean(p) == p`；
  - 長度 ≤ 4096 bytes，每一層 ≤ 255 bytes（Linux 的 `PATH_MAX`/`NAME_MAX`；也讓每個路徑檢查的成本有上限，
    `FoldCollision` 對路徑總長是線性的）；
  - 不含 `..`、`\`、NUL 或控制字元；
  - 不重複；路徑與它們的上層目錄經 `mcpwire.FoldCollision`（以 `FoldPath` 比較：不分大小寫、忽略下面列
    的 HFS+ code point）也不得有兩種拼法；
  - 不在 `.vault/`、`.pilot/`、`.pilot-data/`、`contracts/`、`docs/verification/` 之下，任何一層都不是 `.git`
    （與 Git 相同：巢狀的 `.git/config` 可以指定 Git 會執行的指令）。比對方式與不分大小寫的檔案系統（macOS
    預設）相同：不分大小寫，並忽略 HFS+ 比對名稱時略過的 code point（U+200C–U+200F、U+202A–U+202E、
    U+206A–U+206F、U+FEFF，與 Git 的 `is_hfs_dotgit` 相同），所以 `.GIT/config` 與 `.g<U+200C>it/config`
    都算 `.git/config`。一般檔名可以含這些 code point（例如 emoji 的 ZWJ 序列）。這條規則也用在 `changes`
    的路徑（§5.6）。違反時回 `SNAPSHOT_INVALID`；
    `.vault/` 的訊息寫明「secret 由 deploy node 提供」。
- 寫入 session 目錄的 `source/`：目錄由 remote 自己建立（`0700`），檔案以
  `O_CREAT|O_EXCL|O_NOFOLLOW` 建立（`0600`）。
- 解開後：
  - 重新計算 digest，必須等於 manifest 的 `content_digest`；檔案清單必須與 manifest 完全相同；
  - snapshot 根目錄必須有 `hosts.yml`；
  - 用 `inventory.Parse` 讀出每台主機的 `env`（空字串視為 `sandbox`），全部必須等於 `--env`；
    否則 `ENV_MISMATCH`。這可以防止把一個環境的設定配上另一個環境的 `.vault`；
  - **路徑引用範圍**：以 `yaml.Decoder` 解析 snapshot 內每個 `.yml`/`.yaml` 檔的每一份 document（解析失敗回
    `SNAPSHOT_INVALID`），只走 node 樹、從不跟隨 alias，所以 alias 環或大量共用的 anchor 都只花線性時間
    （§2.1）。逐一檢查所有 scalar 字串：以 `/` 開頭、`path.Clean` 後等於或位於
    `/pilot/vault`、`/pilot/data`、`/tmp/pilot-mcp` 之下的，回 `PATH_OUT_OF_SCOPE`（`/pilot/config/../data`
    清理後是 `/pilot/data`，一樣拒絕）。image 內其他唯讀路徑（例：`/pilot/dist/…`）與受管主機上的路徑
    不受影響。以 Jinja 模板組出的路徑檢查不到（§16）；
  - 從 `/pilot/contracts` 嚴格載入 contract catalog（載入失敗回 `RUNTIME_ERROR`，不得退回空 catalog），
    `configpolicy.New(catalog).Workspace(source)` 必須沒有 violation，否則回
    `SECRET_POLICY_VIOLATION`。violation 只回報檔案、欄位與行號，不回報值（沿用既有格式）。

## 7. `pilot mcp remote`

### 7.1 子指令與 flag

只在 container 內執行，由 `pilot-mcp` 組出的 `docker run` 呼叫：

```text
pilot mcp remote version
pilot mcp remote session --protocol v1 --mode <observe|edit|raw> --env <env> [--raw-grant <id>]
pilot mcp remote changes --protocol v1 --env <env> <session-id>
```

- `--protocol` 只接受 `v1`，否則 `PROTOCOL_UNSUPPORTED`；`--env` 只接受 `sandbox`、`staging`、`prod`；
  `--mode` 只接受 `observe`、`edit`、`raw`；`<session-id>` 是 32 個小寫 hex。`--raw-grant` 是 32 個小寫 hex，
  `--mode raw` 必須帶它，其他 mode 帶了就拒絕。不符：`COMMAND_INVALID`。
- 沒有任何 flag 能開啟 repair 或 active 工具。raw 只能以 `--mode raw --raw-grant <id>` 開啟，而且 deploy node
  驗證 grant 通過、claim 建立之後才會送 ready（§7.2 第 5a 步、§8.1）。
- 容器內路徑有固定預設值（`internal/mcpwire` 的常數）。只為測試保留 `--vault-dir`、`--tmp-dir`、
  `--pilot-root`、`--config-link`，以及 root 的 `--data-dir`：
  - `--pilot-root` 會切換目前目錄並設定 `PILOT_ROOT`（container 內不需要，目前目錄本來就是 `/pilot`）；
  - `--config-link ""` 代表不建立 `/pilot/config` symlink、直接以 work 目錄當 `--dir`。

`version` 在 stdout 輸出一行 JSON：`{"protocol":"pilot-mcp-remote/v1","pilot_binary_sha256":…,"modes":["observe","edit","raw"]}`。
`modes` 是這個 image 提供的 session mode；raw 之前的 image 沒有這個欄位，`pilot-mcp doctor` 以此分辨它們（§5.5）。

### 7.2 `session`

1. 產生 session ID（32 個小寫 hex，128-bit CSPRNG）。session 目錄：observe 是 `/tmp/pilot-mcp/<id>/`；
   edit 是 `/pilot/data/mcp/sessions/<id>/`（建立後立刻取得它的 `.lock`，§7.4）。edit mode 開始前先做
   一次回收（§7.4）。
2. 以一個 buffered reader 包住 `os.Stdin`：讀 header 行，再以 `io.LimitReader(reader, n)` 讀 tar，並讀完
   全部 n bytes。之後同一個 reader 正好停在 MCP 串流的開頭；MCP server 用
   `mcp.IOTransport{Reader: reader, Writer: stdout}`，不用固定讀 `os.Stdin` 的 `StdioTransport`（§2.1）。
3. 依 §6.2 驗證，寫入 `source/`。
4. 建立 workspace：
   1. 把 `source/` 複製成 `work/`。
   2. 建立 symlink `work/.vault → /pilot/vault`。
   3. 把 `/pilot/contracts` 複製成 `work/contracts`（delivery 工具從 workspace 載入 catalog，§2.1）。
   4. 建立 symlink `/pilot/config → <session>/work`（`--config-link` 預設值），讓設定檔裡的
      `/pilot/config/...` 絕對路徑照常可用（D7）。`/pilot/config` 若已存在且不是 symlink，回
      `RUNTIME_ERROR`（代表 image 改了，不可覆蓋）。
   5. 以目前目錄 `/pilot`（與 Deploy workflow 的 container 相同，`copyMissingGroupVars` 從這裡讀
      `group_vars/`）呼叫既有的 `autoRegenerateInventoryFromHosts`（由 `cmd/pilot/cmd` 注入，§12），
      產生 `work/inventory.yml` 並完成它的補寫（§2.1）。失敗回 `WORKSPACE_INVALID`。唯讀 `.vault`
      造成的 `vault: skip` 警告寫 stderr，不算失敗。
   6. edit mode 記錄 **baseline**：`work/` 內所有 regular file（不跟隨 symlink，排除 `.pilot/`、`contracts/`）
      的路徑與 SHA-256，並以 `statefile.Store` 寫入 `session.json`：`id`、`mode`、`env`、`created_at`、
      source 聲明、`client_user`、`content_digest`、baseline、`pilot_binary_sha256`、`state: serving`。
5. 建立 `/pilot/data/mcp/audit/`。啟動時所有可能失敗的步驟都在 ready 之前，使用者端看到的是啟動失敗，
   而不是一個開始後就結束的 session。
   - **5a. raw**：以 snapshot 的 `content_digest` 與第 4 步產生的 `inventory.yml` 啟動 raw gate（§8.1–§8.3），
     順序固定：驗證 grant（簽章、`id` 與檔名一致、環境、`content_digest`、有效期）→ 確認 deploy node 的
     ansible-core series 在支援清單內（D12、§8.5；不在清單內是 `ansible_unsupported`）→ 每台主機都在 inventory
     內且以 ssh 連線 → 寫 `session_start`（fsync）→ 以 `O_EXCL` 建立 claim → 寫 `grant_claimed`。任何一步
     失敗都不送 ready：grant 的問題回 `RAW_NOT_AUTHORIZED`（訊息以原因碼開頭，並盡量寫 `session_denied`），
     稽核或 claim 寫不進去回 `RUNTIME_ERROR`。claim 一旦建立就不會被收回：使用過的 grant 永遠用掉了，即使
     後面的步驟失敗。驗證只讀 deploy node 上的檔案與這次 snapshot 產生的 inventory，不讀 client 送來的任何
     值（除了 grant 必須吻合的那份 snapshot）。
6. stdout 輸出一行 ready（之後才有 MCP bytes）：

   ```text
   PILOT-MCP-READY {"protocol":"pilot-mcp-remote/v1","session_id":"<32 hex>","mode":"observe","env":"prod","commit_sha":"<hex>","content_digest":"<hex>","files":42,"pilot_binary_sha256":"<hex>"}
   ```

   raw session 的 ready 多兩個欄位：`"mode":"raw"`、`"raw_grant":"<grant id>"`、`"raw_not_after":"<RFC 3339 UTC>"`
   （grant 的結束時間）；其他 mode 沒有這兩個欄位。

7. root 的 `--data-dir` 沒有指定時，設定 package 變數 `dataDir = /pilot/data`（等同 `pilot --data-dir`；
   工具在呼叫時讀它，§2.1；測試以 `--data-dir` 指定時保留測試值）。然後在同一個 process 內啟動 MCP
   server（由 `cmd/pilot/cmd` 注入的 `serveMCP`，傳入第 2 步的 `IOTransport`，§12），等同：
   `pilot mcp serve --dir /pilot/config --audit-dir /pilot/data/mcp/audit
   --diagnose-inventory /pilot/config/inventory.yml --enable-diagnose [--allow-write]`。
   `--allow-write` 只在 edit mode。stdout 只有 MCP bytes；診斷寫 stderr（`slog`）。raw mode 另加
   `--enable-diagnose-raw`，並把 gate 交給 server：`pilot_diagnose_run` 是受控版本（§8.4），沒有 gate 時
   `newMCPServer` 回錯誤、session 不啟動（遠端一律設 `RequireRawGate`）；raw 不開 `--allow-write`、
   `--enable-diagnose-active`、`--enable-repair`。
8. 結束條件：stdin EOF、SIGTERM/SIGHUP，或執行超過 `--max-session-duration`（預設 12h）；raw session 另在 grant
   的 `not_after` 結束，執行中的指令也以它為上限（§8.2），稽核的 `session_end` 原因記為 `max_duration`。結束時：
   - observe 與 raw：不需處理（container 結束後 `/tmp` 一起消失）；raw 另寫 `session_end`（§8.3），claim 與稽核
     留在 data dir。
   - edit：跟 baseline 比沒有變更（§7.3 的清單為空）就刪除 session 目錄；否則寫入 `state: ended`、
     `ended_at`，保留給 `changes` 使用。變更無法計算或無法匯出時（例如 `RUNTIME_ERROR`、
     `CHANGESET_INVALID`）也以 `ended` 保留，讓 `changes` 回報原因，不會停在 `serving`。
9. 任何一步在送出 ready 之前失敗：刪除 session 目錄，依 §7.5 輸出錯誤，stdout 不輸出任何內容。

### 7.3 `changes <session-id>`

- `/pilot/data/mcp/sessions/<id>/session.json` 不存在：`SESSION_NOT_FOUND`。`env` 必須等於 `--env`、
  `mode` 必須是 edit、`state` 必須是 `ended`，否則 `SESSION_NOT_FOUND`（訊息說明原因）。
- 變更清單：`work/` 內（不跟隨 symlink，排除 `.pilot/`、`contracts/`、`.vault`，以及 source 裡沒有的
  `inventory.yml`，那是產生出來的）與 baseline 相比新增、修改或刪除的 regular file。每個路徑的 `op` 依
  source 決定：
  - source 沒有、work 有：`add`；
  - source 有、work 沒有：`delete`；
  - 兩者都有：`modify`；
  - 兩者都沒有（只存在於 baseline 的產生檔被刪掉）：不匯出。
  `base_sha256` 是 source 的 SHA-256（`add` 為空）。
- 任何匯出的檔案內容含有 session 目錄的內部路徑（`/pilot/data/mcp/` 或 `/tmp/pilot-mcp/`）時回
  `CHANGESET_INVALID`。
- 匯出的變更會被 commit，成為下一個 session 的 snapshot，所以「source 套用這些變更之後」要通過 import
  的全部檢查（與 §6.2 共用同一份實作），否則回 `CHANGESET_INVALID`，訊息寫出 import 會回的 code：
  檔案清單規則（路徑規則、`FoldPath` 後不得重複、檔案數 ≤ 10,000、單檔 ≤ 8 MiB、總量 ≤ 64 MiB），以及
  內容檢查（每台主機的 `env`、路徑引用範圍、secret policy）。沒變更的檔案取自 session 的 `source/`（不是
  workspace 裡重新產生的版本），有變更的取自 workspace。例如在 prod 的 edit session 新增一台沒有 `env`
  的主機（等於 sandbox），會在匯出時被拒絕，而不是 commit 之後讓之後每個 session 都 `ENV_MISMATCH`。
  每個檢查都對整個下一個 snapshot 執行，所以沒被修改的檔案失敗時也一樣拒絕（例如 session 開始後 image
  升級，新的 contract 把某個沒被修改的檔案標成明文 secret；訊息列出的檔案會說明這一點）：在設定 repo
  修正後，用新的 edit session 重做修改。不因 base 已經失敗而放行，否則 base 的失敗會蓋掉這些變更新增的
  失敗。session 照樣以 `ended` 保留，`changes` 每次都能說明原因。
- 使用者端無法照實套用到 base 的 clone 的變更，在匯出時就拒絕（`CHANGESET_INVALID`，訊息說明原因），
  而不是匯出後才被使用者端拒絕：
  - 變更的路徑與它們的上層目錄經 `mcpwire.FoldCollision` 比較有兩種拼法（只改大小寫的改名、
    `host_vars/WEB/` 對 `host_vars/web/`）：macOS 的 clone 上它們是同一個名字，Git 在那裡也只記錄其中
    一個；
  - `add` 的路徑在 base 是目錄（目錄換成同名檔案），或它的上層在 base 是檔案（檔案換成目錄）。
  這類修改無法經 `changes` 帶回，session 裡的其他修改也一起帶不回；要在設定 repo 直接做（改名用
  `git mv`），再用新的 edit session 重做其他修改。只差在 Unicode 正規化（NFC/NFD）的改名，server 端
  無法辨識（§16），使用者端會拒絕。
- 匯出的 tar 也要符合使用者端讀取的上限：變更數 ≤ 10,000、manifest ≤ 1 MiB、整個 tar ≤ 80 MiB，否則回
  `CHANGESET_INVALID`。
- stdout 輸出 tar：第一個 entry 是 manifest（`.pilot-mcp-changes.json`）
  `{"protocol","session_id","env","base_commit_sha","changes":[{"path","op","base_sha256","new_sha256"}]}`，
  之後是 `add`/`modify` 的檔案，依路徑排序。
- 不刪除 session（可重複執行）；由 §7.4 的保留期限回收。

### 7.4 edit session 的鎖與回收

- 每個 edit session 目錄有一個 `.lock`，session 期間持有 `flock(LOCK_EX)`，process 結束時由 kernel 釋放
  （照 `internal/secretpath/private_temp_dir.go` 的寫法）。
- 每次執行 edit 的 `session` 與 `changes` 時，處理之前先對 `/pilot/data/mcp/sessions/` 做一次有時間上限
  （2 秒）的回收。只處理非阻塞拿得到 `.lock` 的目錄（拿得到代表沒有 process 在用），處理期間一直持有鎖：
  - 沒有 `session.json`、且目錄建立超過 10 分鐘（session 在寫入 `session.json` 之前就中斷）：刪除。
    還沒超過 10 分鐘的這種目錄連 `.lock` 都不碰：它可能是剛建立、還沒取得自己的鎖的 session，回收先拿到
    鎖會讓那個 session 啟動失敗；
  - `state: serving`（container 被殺掉，沒走到結束步驟）：視為已中斷，照 §7.2 第 8 步處理：沒有變更就刪除，
    有變更就改成 `ended`（`ended_at` 用目前時間）保留；
  - `ended` 且 `ended_at` 超過 7 天、或建立超過 30 天：刪除。
  這是 AGENTS.md §5.14 第 5 點的要求：不能只靠正常結束清理。回收失敗只記 `slog.Warn`，不影響請求。
- observe session 不在 host 留下任何東西，不需要回收。raw session 的 workspace 同樣不留；它的 claim 與稽核
  刻意不回收（§8.2、§8.3）：它們是「這個 grant 用過了」與「發生過什麼」的證據，保留到操作者手動刪除。

### 7.5 錯誤輸出

所有錯誤都在 stderr 輸出一行：

```text
pilot-mcp-remote: <CODE>: <訊息>
```

並以下列結束碼結束。結束碼避開 1（一般錯誤）、2（Go panic）、125–127（docker 與 shell）與 255（ssh）：

| exit | code |
|---|---|
| 0 | 成功 |
| 64 | `COMMAND_INVALID`、`PROTOCOL_UNSUPPORTED` |
| 65 | `SNAPSHOT_INVALID`、`SNAPSHOT_TOO_LARGE`、`ENV_MISMATCH`、`PATH_OUT_OF_SCOPE`、`SECRET_POLICY_VIOLATION`、`WORKSPACE_INVALID`、`SESSION_NOT_FOUND`、`CHANGESET_INVALID`、`RAW_NOT_AUTHORIZED` |
| 66 | `RUNTIME_ERROR` |

成功時的 stdout：`version` 是一行 JSON；`session` 是 ready 行加 MCP bytes；`changes` 是 tar。
失敗時 stdout 不輸出任何內容。

`RAW_NOT_AUTHORIZED` 表示 deploy node 不授權這個 raw session：grant 不存在、不合法、簽章不成立、過期、已經用過，
或不符這次的環境、snapshot 與主機。訊息以穩定的原因碼開頭，格式
`pilot-mcp-remote: RAW_NOT_AUTHORIZED: <原因碼>: <說明>`（原因碼表見 §8.1），說明只寫看到了什麼，不含任何檔案
內容。稽核或 claim 寫不進去不是 grant 的問題，回 `RUNTIME_ERROR`（66）。session 開始之後，每次呼叫的拒絕不是
結束碼，而是工具的錯誤 `raw_not_authorized`（§8.4）。

## 8. 權限模型

| mode | 註冊的工具 | `.vault` | 說明 |
|---|---|---|---|
| `observe` | `pilot_edit_capabilities/inspect/plan`、workspace integrity 與 diagnose session 工具，加上 `--enable-diagnose` 的全部工具 | ro | 沒有 apply；plan 在暫存複本上執行，不改 work |
| `edit` | 上述全部，加上 `pilot_edit_apply` | ro | 只能改非秘密設定；寫 `.vault` 的 action 因唯讀掛載失敗並 rollback，`.vault/` 以外的 roster 由既有的 `errRosterOutsideEditScope` 拒絕（§2.1）。變更只在 session 內，用 `changes` 帶回 |
| `raw` | observe 的全部工具，加上受控的 `pilot_diagnose_run`；沒有 `pilot_edit_apply` | ro | **預設關閉**，需要簽章、一次性、限時的 grant（D9、D10；§8.1–§8.2）。沒有 apply、repair 與 active probe；workspace 與 observe 相同（`/tmp`，結束即消失）。指令以 inventory 設定的 Ansible 帳號（以及 `ansible_become`，若有設）在 grant 內的主機上執行，**可以改變目標主機**；每次呼叫都重新驗證並先寫稽核（D11；§8.3、§8.4） |

不開放：`pilot_repair_*`（`--enable-repair`）、`pilot_diagnose_snmp_probe`（`--enable-diagnose-active`），任何
mode 都沒有。`pilot_diagnose_run`（`--enable-diagnose-raw`）只在 raw 模式、經 grant 才有。需要其他能力時由操作者
在 deploy node 上自己執行。

roster 在 GitHub 的 workspace 裡（§2.2），既有 pilot 對它有兩個限制，本規格不改變：

- `pilot_diagnose_login` 等工具透過 host 變數 `freeipa_roster_file`（`/pilot/config/<roster>`）讀得到它。
- `pilot_edit_inspect` 的 roster 檢視只在 `.vault/` 的 secret 檔案裡找 roster，看不到它；plan 與 MCP apply 拒絕寫
  `.vault/` 以外的 roster（`errRosterOutsideEditScope`）。因此 roster 無法經 edit session 修改，要直接在設定 repo
  送 PR。若要開放，需要另寫規格調整 `pilot edit` 的寫入範圍（§16）。

mode 由 profile 決定（D5）。coding agent 只能呼叫這次 session 註冊的工具，無法在 session 中提高 mode。raw 是
例外的一半：profile 只能「要求」raw，不能授權它；授權來自 deploy node 的 grant（D9）。

`--enable-diagnose` 的工具會以該環境 `.vault` 內的 Ansible SSH key，對受管主機執行固定的唯讀指令。raw 的
`pilot_diagnose_run` 用同一把 key，但執行的是呼叫者給的任意指令，不是固定的唯讀指令。

### 8.1 raw 的授權：grant、簽章與 allowed_signers（D9）

deploy node 上的檔案（host 路徑相對於 `<env-root>/<env>/.vault/`；container 內是 `/pilot/vault/` 之下，唯讀）：

| 檔案 | 內容 |
|---|---|
| `mcp-raw/allowed_signers` | OpenSSH `allowed_signers`：誰可以核准。每行 `<principal> namespaces="pilot-mcp-raw-grant" <key-type> <public-key>` |
| `mcp-raw/grants/<id>.json` | grant（下表的 schema） |
| `mcp-raw/grants/<id>.json.sig` | 核准者對 grant 檔案**逐位元組**做的 SSHSIG 簽章：`ssh-keygen -Y sign -n pilot-mcp-raw-grant` |

`mcp-raw/`、`grants/` 必須是真正的目錄（不是 symlink），每個檔案必須是一般檔案、不是 symlink、group 與 other
都不可寫，以 `O_NOFOLLOW|O_NONBLOCK` 開啟，並有大小上限（grant 檔至多 16 KiB）；任何一項不符都拒絕。程式檢查
權限位元，**不檢查擁有者**：container 以 `--cap-drop ALL` 執行，root 在沒有 `CAP_DAC_OVERRIDE` 時讀不到「非 root
擁有、mode 0600」的檔案，所以部署上必須是 root 擁有、目錄 0755、檔案 0644（讀不到時的錯誤訊息會這樣說明）。
`allowed_signers` 不存在或是空的是 `raw_not_configured`：沒有人能核准。

**grant schema v1**（嚴格 parse：只能是一個 JSON 物件、不接受未知欄位、不接受重複的 key、key 必須完全是下列
拼法、時間欄位只接受字串）：

```json
{"schema":"pilot-mcp-raw-grant/v1","id":"<32 hex>","env":"prod","principal":"<allowed_signers 裡的名稱>",
 "hosts":["web-1"],"content_digest":"<64 hex>",
 "not_before":"<RFC 3339 UTC，整秒>","not_after":"<RFC 3339 UTC，整秒>","reason":"<為什麼需要>"}
```

- `schema` 必須是 `pilot-mcp-raw-grant/v1`。`id` 是 32 個小寫 hex，必須等於檔名（`<id>.json`）；id 先通過格式
  檢查才會用來組路徑。
- `env` 是 `sandbox`、`staging`、`prod` 之一；`principal` 符合 `^[A-Za-z0-9._@+-]{1,128}$` 且不以 `-` 開頭。
- `hosts`：主機至多 32 台、至少 1 台，不重複；每一個都是 inventory 裡的**精確主機名稱**（規則與
  `pilot_diagnose_run` 對 `host` 的規則相同：不是 pattern、群組或清單，大小寫須完全相同）。
- `content_digest` 是 64 個小寫 hex：核准者核准的 snapshot（§6.1）；取自 `pilot-mcp doctor --json`。
- grant **沒有 commit 欄位**：授權綁定的是 `content_digest`（內容相同就是同一份設定，commit 只是來源聲明，§3）。
  先前草稿有選填的 `commit_sha`，只檢查格式、從未與 session 的 commit 比對，核准者會誤以為它被強制，所以移除；
  含 `commit_sha` 的 grant 與任何未知欄位一樣，以 `grant_invalid` 拒絕（不是忽略）。稽核事件的 `commit_sha` 是
  session 的 commit（§8.3），不來自 grant。
- `not_before`、`not_after` 是 `2006-01-02T15:04:05Z` 形式的 UTC 整秒；`not_before` 必須早於 `not_after`；
  `not_after - not_before` 不得超過 12 小時（有效期上限 12 小時，D10）。
- `reason` 必填，至多 200 個字元，只能是可列印字元；它被簽進 grant，稽核事件以 grant 的 `id` 與 `sha256` 指回那份檔案，
  事後可以從檔案看到為什麼開放（稽核事件本身不複製它）。

**驗證**（每次授權都從頭做，結果不快取；`allowed_signers`、grant 與簽章各讀一次進記憶體，兩次 `ssh-keygen` 看同一
份位元組）：

1. 讀三個檔案（上面的規則）→ 嚴格 parse grant（`id` 與檔名一致）。
2. 把 `allowed_signers` 與簽章寫進 session 私有的 `0700` 暫存目錄，以最小環境（`PATH=/usr/bin:/bin`）、cwd 在暫存目錄、
   逾時 10 秒、逾時殺整個 process group 的方式執行 deploy node image 內的 `ssh-keygen`（image 已有
   `openssh-client`）；grant 的位元組由 stdin 餵入。`ssh-keygen` 找不到、無法執行或逾時一律拒絕，訊息分辨
   `verifier_unavailable` 與 `signature_invalid`。
3. `ssh-keygen -Y find-principals -f <allowed_signers 副本> -s <簽章副本>`：grant 的 `principal` 必須**字面**出現在輸出
   （每行一個名稱，逗號分隔的名稱拆開）。這一步不能省：`allowed_signers` 若有 `*` 行，`-Y verify -I <任何名稱>`
   也會成功；`find-principals` 只印字面的 `*`，字面比對擋得住（`principal_not_listed`）。
4. `ssh-keygen -Y verify -f <副本> -I <principal> -n pilot-mcp-raw-grant -s <簽章副本>`，只認結束碼 0
   （`find-principals` 不檢查 namespace，所以 `verify` 不可省；任何失敗，包括 namespace 不符、內容被改、key 不在
   清單，都是同一個非 0 結束碼，所以只能回 `signature_invalid`）。
5. 對 session 檢查：環境、`content_digest`、現在時間落在 `[not_before, not_after)`。
6. 啟動時另外檢查：grant 的每台主機都在 inventory 內、以 ssh 連線（§8.2）。

簽章者的 key 類型與 SHA256 指紋取自 `ssh-keygen` 的輸出，取不到記為 `unknown`；它們只進稽核，不影響授權。
`ssh-keygen` 的輸出格式以 OpenSSH 9.2p1 與 10.2p1 的真實擷取為準（`internal/mcpremote/rawgrant/testdata/sshsig`），
兩個版本行為一致。

**原因碼**。每個拒絕都帶一個穩定的原因碼：wire 錯誤行（`RAW_NOT_AUTHORIZED: <原因碼>: …`）、每次呼叫的工具錯誤
（`raw_not_authorized`）與稽核事件都用同一組：

| 原因碼 | 意義 |
|---|---|
| `raw_not_configured` | `.vault/mcp-raw/` 或 `allowed_signers` 不存在、不是真正的目錄／一般檔案、或是空的 |
| `grant_not_found` | grant 或簽章檔不存在（`grants/` 不存在也是） |
| `grant_invalid` | grant 不符 schema 或值域、檔案是 symlink／特殊檔案／過大／group 或 other 可寫、`id` 與檔名不一致 |
| `signature_invalid` | 簽章不成立：key 不在 `allowed_signers`（撤銷簽章者的那一行也是這個）、namespace 不符、內容被改、簽章損毀 |
| `principal_not_listed` | 簽章者的 key 有列在 `allowed_signers`，但不是以 grant 的 `principal` 這個名稱（含 `*` 或 pattern 行） |
| `grant_not_yet_valid` | 現在早於 `not_before` |
| `grant_expired` | 現在不早於 `not_after` |
| `grant_window_too_long` | `not_after - not_before` 超過 12 小時 |
| `env_mismatch` | grant 的 `env` 不是這個 session 的環境 |
| `content_digest_mismatch` | grant 核准的 snapshot 不是這個 session 的 snapshot |
| `host_not_in_inventory` | grant 的主機（啟動時）或被呼叫的主機不是 inventory 內的單一主機，或 inventory 無法解析 |
| `grant_already_used` | 這個 grant 已經啟動過 session（claim 已存在；訊息盡量帶原 session id） |
| `claim_mismatch` | 呼叫時，這個 session 的 claim 不存在、讀不到、屬於別的 session，或磁碟上的 grant 不是 claim 記下的那一份 |
| `host_not_granted` | 被呼叫的主機不在 grant 的 `hosts`（精確比對，包括大小寫） |
| `connection_not_ssh` | 主機的 `ansible_connection` 不是 ssh（`local`、`docker`、Jinja 模板等） |
| `verifier_unavailable` | `ssh-keygen` 不存在、無法執行、逾時、被中止，或請求先結束：答案未知，所以拒絕 |
| `ansible_unsupported` | deploy node 的 `ansible --version` 讀不到、沒有 ansible-core 版本，或 series 不在支援清單內（§8.5）；只在啟動時出現，grant 不被用掉 |
| `command_refused` | 被呼叫的指令字串無法當成一個字面的模組引數交給 Ansible：長度大於 16384 位元組（`too_long`）、含 NUL（`nul`）、不是合法的 UTF-8（`not_utf8`；§8.5）。在 `call_start` 之前拒絕，只出現在呼叫的 `call_denied`；含 Jinja 語法的指令**不會**被拒絕。空或只有空白的指令不在這裡：工具在進 gate 之前以 `invalid_param` 拒絕，不進 gate、沒有稽核事件（gate 的 `empty` kind 只有直接呼叫 rawgrant 時才會出現；§8.4 步驟 1） |
| `claim_failed` | claim 建立失敗，而且不是因為已被使用（例如 claims 目錄寫不進）；只出現在稽核的 `session_denied`，wire 上是 `RUNTIME_ERROR` |

### 8.2 一次性、有效期與綁定（D10）

- **一次性**：session 啟動時，`<data>/mcp/raw-claims/<grant-id>.json` 以 `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW`、`0600`
  建立，內容 `{session_id, grant_sha256, sig_sha256, claimed_at}`，檔案與目錄都 fsync 後才算成功。已存在就是
  `grant_already_used`；內容半殘、讀不到也視為已使用。多個 session 搶同一個 grant 時恰一個成功。程式從不刪除或
  改寫 claim：用過的 grant 永遠用掉了，即使啟動中後面的步驟失敗。要再開 raw session 必須用新的 grant（新的 id）。
- **每次呼叫重新驗證**：除了 §8.1 的驗證，還比對 claim 的 `session_id` 與 `grant_sha256`：同一個 id 換成另一份
  合法簽章的 grant、claim 被改成別的 session，都是 `claim_mismatch`。撤銷（刪 grant、刪簽章者的行）與到期在
  下一次呼叫生效；已經在執行的指令不會被中止，但它的期限是 grant 的 `not_after`（見下）。
- **有效期**：有效期上限 12 小時；session 與其中執行的每個指令都不會超過 `not_after`：raw session 在 `not_after`
  結束，單一指令另受 20 秒的步驟上限。
- **綁定**：環境（`env_mismatch`）、snapshot（`content_digest_mismatch`）、主機清單（`host_not_granted`、
  `host_not_in_inventory`）。呼叫時的主機必須與 grant 的某一台**完全相同**（區分大小寫，`all`、pattern、清單一律
  拒絕），而且 inventory 每次呼叫都以 `ansible-inventory` 重新解析（不快取）。
- **只允許 ssh 連線的主機**：`ansible_connection` 未設、`ssh` 或 `ansible.builtin.ssh` 才行；`local`、`docker`、
  `kubectl`、Jinja 模板或任何其他值都是 `connection_not_ssh`。目的：raw 指令要經 SSH 到遠端受管主機，「主機」
  不能變成 deploy node 自己的 container。不拒絕 `ansible_host` 指向 deploy node 本身的 ssh 主機（例如
  `network_host: true` 時的 127.0.0.1）：那需要核准者在簽 grant 時審查 inventory（§16）。
- **路徑**：容器內的路徑只有一個函式衍生（`internal/mcpremote/rawgrant` 的 `Layout`）；`--vault-dir` 與 data dir 在
  `pilot mcp remote` 的入口只做一次 `filepath.Abs`，之後都是絕對路徑；以 `os.OpenRoot` 開檔，不跟隨 symlink。

### 8.3 稽核（D11）

每個事件一個檔案：`<data>/mcp/audit/raw/<session-id>/<seq:06d>-<event>.json`（例如 `000001-session_start.json`）。
目錄 `0700`、檔案 `0600`，以 `O_EXCL` 建立、寫入後 fsync 檔案與目錄；只新增，從不改寫或刪除（寫到一半失敗的
檔案會被移除，序號保留，所以序號的缺口就是寫入失敗的記號）。`seq` 由 mutex 保護，同一個 session 內單調遞增。
schema 是 `pilot-mcp-raw-audit/v1`。

| 事件 | 何時寫 |
|---|---|
| `session_start` | grant 驗證通過、尚未建立 claim 之前（寫不進去就不 claim、不送 ready） |
| `session_denied` | session 被拒絕（`reason` 為原因碼）；能寫時才寫 |
| `grant_claimed` | claim 建立之後、送 ready 之前 |
| `call_denied` | 一次呼叫被拒絕（`reason`、被要求的主機與指令摘要；`call_id` 是這次呼叫新產生的，它沒有 `call_start`） |
| `call_start` | 呼叫通過驗證之後、**執行之前**；寫不進去就不執行 |
| `call_end` | 指令執行結束之後；含 `outcome` |
| `session_end` | session 結束；`reason` 是 `client_disconnect`、`max_duration`（含 grant 到期）、`shutdown`、`error` |

沒有 `session_end` 代表這個 session 沒有正常結束：process 被殺或節點當掉。看到 `call_start` 而沒有對應的
`call_end`，代表指令可能已經執行、結果不明（§16）。

共同欄位：`schema`、`event`、`seq`、`call_id`（只有呼叫事件）、`session_id`、`env`、`time`（UTC，RFC 3339 奈秒）、
`grant`（`id`、`sha256`、`sig_sha256`、`principal`、`signer_type`、`signer_fp`、`not_after`、
`allowed_signers_sha256`）、`client`（`user`：snapshot manifest 的使用者名稱；`mcp_client`：client 的名稱與版本；
`verified` 一律 `false`：兩者都是 client 的聲明，操作者身分是 grant 的 `principal` 與 deploy node 上的 SSH 登入）、
`commit_sha`、`content_digest`、`pilot_binary_sha256`。呼叫事件另有：

- `target`：`host`、`resolved_addr`、`connection`、`remote_user`、`become`（inventory 設定的值；指令實際的身分不另外探測）。
- `command`：`summary`、`bytes`（原始長度）、`argc`、`redacted`、`truncated`。
- `result`（`call_end`）：`outcome`、`rc`、`rc_known`、`duration_ms`、`stdout_bytes`、`stderr_bytes`、`error_kind`。
  `outcome` 是 `completed`、`command_nonzero`、`unreachable`、`timeout`、`interrupted`、`unknown`；`error_kind` 是
  封閉的集合（空、`request_cancelled`、`timeout`、`unreachable`、`run_error`、`no_result`、`module_failed`），所以
  Ansible 的 stderr 或指令輸出的文字不可能經由錯誤進入稽核。逾時依 `context.DeadlineExceeded` 分類，請求被取消
  是 `interrupted`；`call_end` 的寫入不沿用已被取消的請求 context。

**不存輸出**：稽核、claim、`ansible.log`、diagnose evidence 都不含 stdout 或 stderr 的內容，只有位元組數。
（呼叫的回應仍可帶經遮蔽與截斷的輸出給 agent；那是 agent 的對話，不在 deploy node 上，§16。）

**指令摘要的遮蔽**：逐個 argv 詞處理：`ansible.RedactSecrets`；含換行或 `-----BEGIN` 的詞與整個 PEM 區塊；URL 的
userinfo；`Authorization:`／`Proxy-Authorization:` 後的值與 `Bearer`／`Basic`／`Negotiate`／`Digest` 後的憑證；
名稱像 secret 的選項與賦值（`--password X`、`--token X`、`password=…`）。遮蔽處寫 `[REDACTED]`，`redacted` 為 true。
摘要上限 512 位元組，超過標 `truncated`。不存原文，也不存雜湊（短秘密的雜湊可以被猜出來）。殘餘風險：只以**位置
參數**出現的秘密與其他普通的詞無法分辨，會留在摘要裡；操作者與 agent 都不要把秘密放在指令列（runbook §5）。
摘要的切詞只是顯示用的近似：`rawgrant.Summarize` 用 Go 實作的 POSIX shell 引號規則，受管主機的 `command` 模組用 Python 的 `shlex.split`，兩者對雙引號內的 `\$` 與 `` \` `` 的處理不同（前者去掉反斜線，後者保留），所以摘要裡的某個詞（與 `argc`）可能和主機實際收到的 argv 不完全相同；稽核不是主機收到的 argv 的精確記錄。

**保留與存取**：稽核與 claim 不會被程式刪除，保留到操作者手動刪除（D11）。被拒絕的啟動也會留下一個含
`session_denied` 的目錄。目錄與檔案由 container 內的 root 建立，host 上屬於 root；可寫 `.pilot-data` 的人能竄改或刪除
它們，包括刪掉 claim 重放 grant（§16）。

### 8.4 raw session 與每次呼叫的流程

啟動見 §7.2 第 5a 步。每次 `pilot_diagnose_run` 呼叫：

1. `command` 為空（空字串或只有空白，以 `strings.TrimSpace` 判斷，所以 NBSP、U+2028、NEL 等 Unicode 空白也算）：以 `invalid_param`（訊息 `command must not be empty`）拒絕，不進 gate、不寫 `call_denied`，沒有任何稽核事件；`command_refused` 的 `empty` kind 因此只在直接呼叫 gate 或編碼器時出現，經 MCP 工具到不了。
2. gate `BeginCall`：重新驗證（§8.1、§8.2）→ 檢查主機（`host_not_granted`、`host_not_in_inventory`、`connection_not_ssh`）
   → 把指令編成字面的模組引數（`command_refused` 只在無法編碼時：長度大於 16384 位元組、含 NUL、不是 UTF-8；D12、§8.5；排在授權之後，所以沒有權限的呼叫看到的是授權的原因）
   → 寫 `call_start`（fsync）。拒絕是工具錯誤 `raw_not_authorized`，訊息以原因碼開頭並註明「指令沒有執行」，
   並寫 `call_denied`；`call_start` 寫不進去是工具錯誤 `recording_failed`（沿用既有的代碼），指令沒有執行。
   session 已結束後的呼叫是 `raw_not_authorized`。
3. 執行：以 Ansible 的 `command` 模組，經 `realDiagnoseAdHocRunner`（#632：結果不寫進 `ansible.log`）。交給 runner 的是 gate 的
   `ModuleArgs`（字面引數），不是 client 的字串；回應的 `command` 欄位仍回顯 client 原本的字串。受管主機上的模組以 `shlex.split`
   切成 argv 直接 exec，沒有 shell，所以管線、重新導向、串接、`$(…)`、反引號與萬用字元都不會被解讀；**但 `$NAME`、`${NAME}`、開頭
   的 `~` 與 `~user` 仍會被主機端的 `command` 模組依遠端帳號的環境與帳號資料庫展開**（`expand_argument_vars`；§8.5）。期限不晚於 grant 的 `not_after`，單次最多
   20 秒。整次 Ansible 失敗（`RunErr`）時，回應的 `error` 欄位只有封閉的 kind（`request_cancelled`、`timeout`、`unreachable`、`run_error`、
   `no_result`、`module_failed` 之一，與稽核相同）加一句固定說明，不含 Ansible 的 stderr（其中有 deploy node 的路徑與設定）；本機工具不變。
4. 寫 `call_end`；寫不進去時回應仍帶指令的結果，並標 `audit_status: incomplete` 與 `audit_error`，由呼叫者回報
   「指令已執行但稽核不完整」。`call_end` 保證在 `session_end` 之前寫完（`session_end` 最多等執行中的呼叫 10 秒）。
5. 回應含結果與 `raw_call_id`（稽核裡的 `call_id`）、inventory 設定的 `configured_remote_user`、`configured_become`，
   沒有 `audit_directory`：稽核在 deploy node 上，不是 agent 該讀的東西。

受控 handler 與本機的 `pilot mcp serve --enable-diagnose-raw` 不同的地方：不寫 diagnose evidence（那份紀錄含
stdout/stderr）、不多跑 `id -un` 探測，回應多了稽核狀態欄位；本機的工具逐位元不變。

### 8.5 指令字串在 deploy node 上的處理（D12）

受控的 `pilot_diagnose_run` 把 client 給的 `command` 交給 `ansible <host> -m command -a …`。`-a` 的字串**先在 deploy node 上被
Ansible 讀過**，才交給受管主機，而且它有好幾套文法：`key=value` 選項（`chdir=`、`stdin=`、`creates=`、`removes=`）、字串以 `{` 開頭
`}` 結尾時當 JSON 物件讀、Jinja 範本、反斜線跳脫與 `#jinja2:` 標頭。所以 client 能影響的不只是「主機上執行什麼」：這些處理發生在
deploy node 上，在 `call_start` 與主機上的任何 argv 之前。「沒有 shell」只描述受管主機一側。本檔不描述怎麼利用它。

**為什麼不用 deny-list**：第一版列舉會被處理的形式（`{{`、`{%`、`{#`、`#jinja2:`、`\x`…）並拒絕。review 先後找到 Jinja 之外的
`key=value` 選項與 JSON 物件文法沒被涵蓋（F10），可見「列舉 Ansible 的文法」沒有終點：每個 ansible-core 版本、每個文法都要靠
列舉。deny-list 因此移除（列舉形式的檢查函式與它的常數都不存在了），改為**編碼**：不判斷字串，只改變 Ansible
讀它的方式。

**保證**（只涵蓋 `pilot_diagnose_run` 的 `command` 欄位，範圍見本節最後的「範圍」）：交給 Ansible 的不是 client 的字串，而是 `diagnose.LiteralCommandArgs(command)`（`internal/diagnose/literal_command.go`，唯一的
編碼點）：

```
{"_raw_params":{"__ansible_unsafe":"<指令字串，JSON 字串跳脫>"}}
```

JSON 物件文法讓 Ansible 不做 `key=value` 切分；`__ansible_unsafe` 標記讓字串被當成資料，不當 Jinja 範本評估。編碼用 `encoding/json`
並關閉 HTML 跳脫（`SetEscapeHTML(false)`，否則 `<`、`>`、`&` 會膨脹成六個字元）；輸出會再解碼一次，要求形狀剛好是這一個物件、不含
未知欄位、值與原字串相同，否則是內部錯誤（不會送出）。拒絕的指令（`LiteralCommandError`，錯誤文字每種固定、不回顯指令）：空或只有空白
（`empty`；Unicode 空白也算；經 MCP 工具呼叫時，空指令在進 gate 之前就以 `invalid_param` 拒絕，到不了編碼器，§8.4 步驟 1）、長度大於 16384 位元組（`MaxLiteralCommandBytes`）、含 NUL、不是合法的 UTF-8。16384 的選擇：Linux 單一 argv 字串上限是
`MAX_ARG_STRLEN`（128 KiB），編碼最壞膨脹 6 倍（控制字元變成 `\u00XX`），16384 × 6 加外框約 98 KB，還在上限之下（測試鎖住這個算式）；
調高會讓執行時 `E2BIG`。

**實際行為（受管主機端）**：主機上的 `command` 模組把字串用 `shlex.split` 切成 argv 直接 exec，沒有 shell。因此：

- `|`、`>`、`;`、`&&`、`$(…)`、反引號與萬用字元都不會被解讀。
- `docker ps --format '{{.Names}}'` 照寫就能用；`{{ }}`、`{% %}`、`{# #}`、`#jinja2:` 與 `\x7b` 都是字面文字（`\x…` 經過 `shlex.split` 後
  反斜線被拿掉，不會變成字元）。
- `chdir=`、`creates=`、`removes=`、`stdin=` 不再是選項，只是一般的引數文字；要換目錄用 `env -C <目錄> <指令>`。
- **`$NAME`、`${NAME}`、開頭的 `~` 與 `~user`（例如 `~root`）仍會被主機端的 `command` 模組展開**（`expand_argument_vars` 的預設行為，依遠端帳號的環境變數與帳號資料庫；沒有
  設定的名稱、`$$`、`$(…)`、反引號、`~+`、不存在的使用者名稱與不在引數開頭的 `~` 不動）。這是受管主機上的行為，不是 deploy node 上的；工具說明、input schema、runbook §5.1 都如實這麼寫。

**受控工具的流程**（`internal/mcpremote/rawgrant/command.go`、`gate.go`）：

- 位置：`Gate.BeginCall` 在 `authorize` 通過之後、寫 `call_start` 之前呼叫 `moduleArgsFor`。順序固定：沒有權限的呼叫（主機不在 grant、grant
  到期、非 ssh 連線……）得到的是授權的原因碼，不是 `command_refused`；通過授權、指令無法編碼時，寫 `call_denied`（目標、遮蔽過的指令
  摘要、原因 `command_refused`），回工具錯誤 `raw_not_authorized`（訊息以 `command_refused: <too_long|nul|not_utf8>` 開頭，並註明指令
  沒有執行）；runner 沒有被呼叫，也沒有 `call_start`。
- `BeginCall` 成功時 `Call.ModuleArgs` 是編好的字面引數，是 gate 唯一交出的指令形式；handler 的 `diagnose.Step.Command` 只能是它。
  舊的 taint 守衛（`TestRegression_NoClientTextReachesADiagnoseStepCommand`）已移除：前提（Step 的文字不得含 client 輸入）不再成立，改由 `RunSteps` 的編碼點、
  runner 的執行期斷言與下面「範圍」列的 L1、L3 守衛負責。
- 拒絕訊息只說是哪一種，不回顯指令（稽核的摘要仍是遮蔽過的摘要）。

**信任模型**：這個編碼的正確性建立在「這個 ansible-core series 對 unsafe 標記與 JSON 物件文法的處理方式實測過」上（2.19 與 2.22 行為相同，以無害的
探針驗證）。所以 raw session 啟動時（§7.2 第 5a 步，在驗證 grant 之後、檢查主機之前）以 deploy node 自己的 `ansible --version` 的第一行判斷
series，重用 `internal/ansible.SeriesOfVersionLine` 與 `SeriesSupported`，不在支援清單內就拒絕啟動：原因碼 `ansible_unsupported`、稽核
`session_denied`、不送 ready、grant 不被用掉（claim 尚未建立）。讀不到版本（指令不存在、逾時、輸出沒有 ansible-core 版本）也是同一個原因碼，
fail closed。支援的 ansible-core series（`internal/ansible.SupportedSeries`）：`2.19`、`2.22`。新增 series 要先重新驗證這個編碼對它成立
（CI 的每個 ansible lane 都跑 `TestRawRunCommandTextIsNeverReadByTheDeployNode`，缺 ansible 時失敗而不是跳過），再加進清單。這個檢查只在 session 啟動時
做一次：session 進行中 deploy node 的 ansible-core 被換掉，不在保護範圍（§16）。

**操作者的收緊選項**：若 Ansible 的執行環境設了 `_ANSIBLE_TEMPLAR_UNTRUSTED_TEMPLATE_BEHAVIOR=error`，含 `{{` 的指令會在 Ansible 讀到
「不受信任的範本」時失敗（fail closed，回應沒有 rc），不含的照常執行；沒有設時含 `{{` 的指令照字面執行。這是本機在 2.19.2 與 2.22.1 觀察到的
行為，不是本規格要求的保證。

**範圍（2026-12-20 改版）**：編碼點是 `diagnose.StepModuleArgs`，由 `diagnose.RunSteps` 對每個 `Step` 套用（`RunComponentSteps` 也經它）；`Step` 的形式有兩種：
`Command`（文字，`command` 或 `shell` 模組：編成上面的 `_raw_params` 形狀）與 `Argv`（`ArgvStep`：只用於 `command` 模組，編成
`{"argv":[{"__ansible_unsafe":…},…],"expand_argument_vars":false}`，主機上直接 exec 這個 argv，沒有切詞，也不展開 `$NAME`、`~`；`Command` 欄位只是顯示用的
`ArgvText(argv)`，不一致就是編碼錯誤）。client 文字進入 Ansible 的路徑與處置：

| 工具 | client 文字 | 處置 |
|---|---|---|
| `pilot_diagnose_logs` | `query`、`direction`、…… | curl 步驟用 `Argv`（`curlQueryStep`）：`--data-urlencode <name>=<value>` 逐位元組送給 curl；handler 在進 runner 之前以 `CheckClientText` / `PrecheckSteps` 拒絕無法攜帶的文字（空、含 NUL、不是 UTF-8、整個 argv 大於 16384 位元組），錯誤是固定文字的 `invalid_param`，不回顯內容 |
| `pilot_diagnose_security_logs` | `host`、`search`、`direction`（host 與 search 組成 LogQL 後仍是同一個 curl 步驟） | 同上 |
| `pilot_diagnose_metrics` | `query`、`time`、`start`、`end`、`step` | 同上 |
| `pilot_diagnose_run`（本機） | `command` | `Command` 步驟，經 `StepModuleArgs`；空、大於 16384 位元組、含 NUL、不是 UTF-8 是 `invalid_param` |
| `pilot_diagnose_run`（raw session） | `command` | gate 的 `BeginCall` 以 `LiteralCommandArgs` 編碼放進 `Call.ModuleArgs`；handler 重新以 `StepModuleArgs` 計算並要求相同，不同就不呼叫 runner（內部錯誤） |
| 其餘 diagnose 工具 | `host`（`ValidateHost`）、component、閘門值 | host 必須是 inventory 內的精確主機名稱，`ValidateHost` 另外拒絕控制字元、`{`、`}`、`#`、開頭的 `-` 與 `@`（`%` 單獨不拒絕：IPv6 zone id `fe80::1%eth0` 是合法的主機名稱，Jinja 需要 `{`）；其餘值由 generator 以 `Argv` 或 `Command` 送出 |

**執行期斷言**：`realDiagnoseAdHocRunner()` = `requireLiteralModuleArgs(execDiagnoseAdHoc())`：每次啟動 Ansible 之前，`-a` 必須剛好出現一次、
能被 `diagnose.DecodeLiteralModuleArgs`（位元組逐一相同的解碼，不接受空白、其他跳脫或多餘欄位）讀回，而且 `-m` 是 `command` 或 `shell`，否則
固定訊息的錯誤、Ansible 不啟動。沒有檢查的 `execDiagnoseAdHoc()` 只被這個 wrapper 使用（測試拿它當對照組，證明真實的 Ansible 對原文字確實會評估）。

**ansible-core series**：編碼依賴 `__ansible_unsafe` 的語意（Ansible 內部的序列化標記，不是公開 API）。raw session 啟動時確認 series（上面）；本機 raw 在
`newMCPServer` 以同一組函式確認（`--enable-diagnose-raw` 在 series 不在支援清單或讀不到版本時拒絕啟動，訊息指名原因；observe 工具不受限）；CI 的兩個 lane
（2.19 與 2.22）都跑對真實 Ansible 的隔離測試。這個依賴由 series 檢查與測試監控，不是保證。

**守衛**：(L1) `internal/diagnose/adhoc_args_guard_test.go::TestRegression_EveryAnsibleAdHocArgumentIsBuiltByStepModuleArgs`（AST：非測試 Go 中凡是同時有 `"-m"` 與
`"-a"` 的引數列表，`-a` 的值必須來自 `StepModuleArgs`，或登記在附理由的 ratchet 清單；清單的項目過期也失敗）與
`cmd/pilot/cmd/mcp_literal_args_guard_test.go::TestRegression_ProductionAdHocRunnerRefusesAnythingButALiteralArgument`（runner 鏈完整，`execDiagnoseAdHoc` 只被 wrapper 使用）；
(L3) `cmd/pilot/cmd/mcp_literal_args_test.go::TestRegression_EveryToolGivesAnsibleOnlyLiteralModuleArguments`（行為：以所有 flag 啟動真實的 MCP server，列出工具，對每個工具的每個字串欄位送入敵意文字，
記錄 runner 收到的每個 `-a` 都必須是字面形狀；工具之後新增也會被涵蓋）；隔離的真實 Ansible 迴歸測試在 `cmd/pilot/cmd/mcp_untrusted_input_ansible_test.go`
（標記檔不得出現；對照組用同一個文字當 `-a` 原文字，標記檔必須出現）。

**不在這次修正內（如實）**：(1) edit 模式存進 workspace 的值已另行處理：遠端 session 把可能是範本的自由文字存成 `!unsafe` 字面值（§16 第 28 項、§13.4 R14），
但那不是 `RunSteps` 的編碼，§8.5 的「`-a` 是編碼的輸出」斷言不涵蓋它；(2) `pilot_repair_*` 以 `-e stage=<值>` 的 key=value 形式傳值（P3，repair 本機專用，不在 remote 任何 mode 內）。

**回應裡 Ansible 的訊息**：`error` 欄位在整次 Ansible 失敗時只有封閉的 kind（§8.4 步驟 3），但主機連不上或模組失敗時，回應的 `message` 欄位（模組失敗或
指令無法啟動時，`error` 重複同一段文字）是 Ansible 回報的 `msg` 原文，可能含 ssh 傳輸層的錯誤文字，其中可能有 deploy node 上的路徑（例如 known_hosts 或金鑰檔的路徑）。
client 是持有已簽 grant 的授權操作者，風險低，列為已知限制（§16 第 26 項），不在本次變更內處理。

**指令沒有啟動的結局**：切出來的第一個詞在受管主機上不是可以執行的程式時（例如 `chdir=/tmp pwd`：`key=value` 不再是選項），指令沒有執行，回應是 `failed: true`、
`command_start_failed: true`、`rc_known: false`、`outcome: "unknown"`，稽核的 `call_end` 是 `unknown`、`error_kind: module_failed`；**`rc_known` 為 `false` 時
`rc` 欄位不可信**（工具填 0，不代表成功）。這不是拒絕，也不是成功；runbook §5.1、§6 寫給操作者與 agent。

## 9. Edit 變更流程

```text
GitHub commit（base）
  → session（edit）：source/ → work/（產生 inventory.yml，記錄 baseline）
  → agent 用 pilot_edit_plan / pilot_edit_apply 修改 work/ 的非秘密設定
  → session 結束（有變更才保留，7 天）
  → pilot-mcp changes --into <本機 clone>：驗證、檢查衝突後寫入工作目錄
  → 人用 git diff 審核，自行 commit 並開 PR（經設定 repo 的 lint 與 preview 檢查）
  → 合併後由既有的 Deploy workflow 部署
```

vault 與 roster 密碼的修改不經本工具，由操作者在 deploy node 上維護 `.vault`。

## 10. Agent 設定範例（只寫文件，不做安裝器）

image tag 寫在 agent 的 MCP 設定裡（`--image`）；不寫時用 profile 的 `target.image`。

Claude Code：

```bash
claude mcp add --transport stdio --scope user pilot-prod -- \
  /absolute/path/to/pilot-mcp connect --profile prod-observe --image pilot-cli:latest
```

Codex：

```bash
codex mcp add pilot-prod -- \
  /absolute/path/to/pilot-mcp connect --profile prod-observe --image pilot-cli:latest
```

並在 `~/.codex/config.toml` 的 `[mcp_servers.pilot-prod]` 加 `startup_timeout_sec = 90`，涵蓋首次
git fetch、上傳與 container 啟動的時間。

Crush（`crush.json`，格式同 pilot repo 內現有檔案）：

```json
{
  "mcp": {
    "pilot-prod": {
      "type": "stdio",
      "command": "/absolute/path/to/pilot-mcp",
      "args": ["connect", "--profile", "prod-observe", "--image", "pilot-cli:latest"]
    }
  }
}
```

其他 agent：依其官方文件，把同樣的 command 與 args 設成 local stdio MCP server。本規格不列
未查證的設定格式。runbook 只能寫實際執行過的指令（AGENTS.md §1）；agent CLI 在測試環境無法
執行時，該段標示為「未實跑的設定範例」。

## 11. 使用者端錯誤與結束碼

`pilot-mcp` 在 stderr 輸出一行 `pilot-mcp: <CODE>: <訊息>`，訊息不含 URL userinfo 或 secret。
remote 錯誤時保留 remote 的 code（例：`pilot-mcp: REMOTE_REJECTED: ENV_MISMATCH: …`）。

raw 的補充：舊 image 不認得 `--mode raw` 或 `--raw-grant` 時回 `COMMAND_INVALID`（結束碼 64），client 照 remote 的 code
歸為 `REMOTE_REJECTED`，並附提示「deploy node 的 image 可能不支援 raw 模式，請跑 `pilot-mcp doctor`」；
image 沒有 `mcp remote` 的更舊版本走上面第 3 點。

判讀順序：

1. ssh 結束碼 255：`SSH_FAILED`（exit 5）。
2. stderr 最後一行符合 `^pilot-mcp-remote: ([A-Z_]+): ` 時，**以 code 為準**（不看結束碼）：
   `CHANGESET_INVALID` → exit 8；`RUNTIME_ERROR` → exit 7；其餘 → `REMOTE_REJECTED`（exit 6）。
3. 沒有 code 行：結束碼 125 → `DOCKER_FAILED`（訊息提示「image 不存在，或 docker 無法啟動 container」）；
   126/127 → `DOCKER_FAILED`（訊息提示「deploy node 上找不到 docker 或沒有權限」）；其他非 0（例：panic 的 2、
   舊 image 不認得 `mcp remote` 的 1）→ `REMOTE_RUNTIME`，訊息提示「可能是 image 版本太舊，請跑
   `pilot-mcp doctor`」。兩者都是 exit 7。

| exit | code | 意義 |
|---|---|---|
| 0 | — | 成功 |
| 2 | `PROFILE_INVALID` | profile 或參數錯誤；raw profile 沒有 `--raw-grant`、`--raw-grant` 用在非 raw profile、grant id 格式不對，都在這裡（任何 Git 或 SSH 動作之前） |
| 3 | `GIT_AUTH_REQUIRED`、`GIT_REF_NOT_FOUND`、`GIT_FAILED` | Git 認證、ref 或指令失敗 |
| 4 | `SNAPSHOT_INVALID`、`SNAPSHOT_TOO_LARGE` | 使用者端 snapshot 檢查失敗 |
| 5 | `SSH_FAILED` | 連線、host key 或認證失敗 |
| 6 | `REMOTE_REJECTED` | remote 驗證失敗，或 ready 行的 mode/env/protocol/raw_grant 不符；raw 被 deploy node 拒絕時訊息形如 `pilot-mcp: REMOTE_REJECTED: RAW_NOT_AUTHORIZED: <原因碼>: <說明>`（§8.1 的原因碼表） |
| 7 | `REMOTE_RUNTIME`、`DOCKER_FAILED` | remote 執行期錯誤、docker 失敗、無法解析的回應 |
| 8 | `CHANGESET_CONFLICT`、`CHANGESET_INVALID` | `changes` 的檢查失敗（使用者端或 remote） |
| 130/143 | — | SIGINT/SIGTERM |

## 12. 檔案配置

```text
cmd/pilot-mcp/main.go                 # 使用者端 binary（可移植）
internal/mcpwire/                     # 兩端共用：container 路徑常數、manifest、header/ready 行、digest、錯誤行、工具名單（可移植）
internal/mcpclient/
  profile.go  repourl.go  git.go  snapshot.go  dockercmd.go  connect.go
  doctor.go   changes.go  records.go  errors.go  sys_unix.go
internal/mcpremote/
  remote.go  archive.go  validate.go  session.go  gc.go
  workspace.go  export.go  sys_unix.go
internal/mcpremote/rawgrant/          # raw 的 gate：grant、SSHSIG 驗證、claim、稽核、指令摘要、原因碼
  doc.go  errors.go  grant.go  gate.go  source.go  claim.go  verify.go  verify_unix.go
  audit.go  event.go  summary.go
  rawgranttest/                       # 測試用：產生 grant 與簽章的工具
  testdata/sshsig/                    # OpenSSH 9.2p1 與 10.2p1 的真實擷取
cmd/pilot/cmd/mcp_remote.go           # pilot mcp remote；注入 callback
cmd/pilot/cmd/mcp.go                  # 抽出 serveMCP(ctx, mcpServeOptions, mcp.Transport)，pilot mcp serve 傳 StdioTransport，行為不變
cmd/pilot/cmd/mcp_diagnose_raw_remote.go  # raw 的受控 pilot_diagnose_run（經 gate、稽核、不存輸出）
```

- `internal/mcpwire`、`internal/mcpclient` 不得匯入 Linux 專用的 package（`cmd/pilot/cmd`、
  `internal/inventory`、`internal/peercred` 等）；以 CI 的 darwin cross-compile 檢查鎖住。
- `internal/mcpremote` 不能匯入 `cmd/pilot/cmd`（會造成 import cycle）。它定義兩個 callback：
  `GenerateInventory(workDir string, stderr io.Writer) error` 與
  `Serve(ctx context.Context, opts ServeOptions) error`，由 `cmd/pilot/cmd/mcp_remote.go` 以
  `autoRegenerateInventoryFromHosts` 與 `serveMCP` 注入。`internal/mcpremote` 可以直接匯入
  `internal/configpolicy`、`internal/contract`、`internal/inventory`（`Parse`）與 `internal/statefile`。
- `internal/mcpremote` 不匯入 Git 相關程式，也不讀任何 GitHub 憑證。
- secret 檢查只用 `internal/configpolicy`；`hosts.yml` 只用 `inventory.Parse`；inventory 產生只呼叫既有的
  `autoRegenerateInventoryFromHosts`，不另寫 parser 或產生器。
- docker 參數只在 `internal/mcpclient/dockercmd.go` 組出，container 路徑只用 `internal/mcpwire` 的常數。
- `internal/mcpremote/rawgrant` 不匯入 `cmd/pilot/cmd`；`pilot_diagnose_run` 的受控 handler 在 `cmd/pilot/cmd`，經
  gate 介面（`BeginCall`）取得授權與稽核，不自己判斷授權。raw 的路徑只由 `rawgrant.Layout` 衍生，原因碼與稽核
  常數只定義一次（`rawgrant.Reasons`、`AuditSchema`、事件名稱）；runbook 與本規格的敘述由
  `internal/mcpremote/rawgrant/docs_consistency_test.go` 鎖住（§13.4）。

## 13. 測試與驗收

所有測試 fixture 只用假路徑、假主機名稱與假 repo（例：`example.invalid`、`t.TempDir()`）。

### 13.1 單元測試

- `TestProfile_*`：合法、缺欄位、未知欄位、重複 key、URL 含 userinfo、`file://`、`ext::`、`..`、
  縮寫 SHA、ssh_host 以 `-` 開頭、非法 env、非法 env_root/docker、非法 image、沒有 image、檔案 group 可寫。
- `TestGitResolve_*`（本機 bare repo，經測試接縫）：branch → 完整 SHA、tag、完整 SHA、
  branch 與 tag 同名、force-push 後重新解析、非互動認證失敗、subdir。
- `TestSnapshot_*`：正規化、保留路徑移除、symlink/submodule/LFS 拒絕、`export-ignore` 不影響內容、
  上限、digest 對順序與 mtime 不變、對內容/路徑/大小敏感（兩端用同一份 `mcpwire` 實作）。
- `TestDockerCmd_*`：組出的遠端指令 golden（沒有 `-e`、有 `--log-driver none` 與 `--pull never`、用
  `--mount type=bind`、只掛一個環境、`.vault` 一定是 `readonly`、`changes` 不掛 `.vault`、每個 token 都加
  單引號）。
- `TestRemoteArchive_*`：header 格式與上限、絕對路徑、`..`、`\`、控制字元、重複與大小寫衝突、
  symlink/hardlink/device/FIFO、PAX 路徑、manifest 不符、保留路徑、主機 `env` 與 `--env` 不符、
  `PATH_OUT_OF_SCOPE`（`/pilot/vault/x`、`/pilot/data/x`、`/tmp/pilot-mcp/x`、`/pilot/config/../data`；
  `/pilot/dist/x` 與 `/opt/pilot/x` 不受影響）、YAML alias 有環與過度展開、configpolicy violation、catalog
  載入失敗；另加 `FuzzRemoteArchive`（語料包含 alias bomb）。失敗時不留 session 目錄。
- `TestRemoteStdin_*`：讀完 header 與 tar 之後，同一個 reader 的下一個 byte 正好是 MCP 串流的第一個 byte；
  `IOTransport` 從這裡開始讀（以 `io.Pipe` 測試，tar 後緊接著 JSON-RPC，不必替換 `os.Stdin`）。
- `TestRemoteCommand_*`：flag 驗證、`PROTOCOL_UNSUPPORTED`。
- `TestSession_*`：observe 不在 data dir 留東西、edit 有變更才保留、`session.json` 經 `statefile.Store`
  讀寫、回收規則（含沒有 `session.json` 的目錄與停在 `serving` 的 session）、持有鎖的 session 不被刪、
  測試指定的 `--data-dir` 不被覆蓋。
- `TestPrepareWorkspace_*`：產生 `inventory.yml`、baseline 不含產生器補寫的變更、`contracts` 複製、
  `.vault` symlink。因為 `copyMissingGroupVars` 讀相對路徑，這些測試用 `t.Chdir` 且不得平行執行。
- `TestBridge_*`：ready 之前給 agent 的 stdout 為零 byte、ready 之前的雜訊印到 stderr、超過 64 KiB 或
  `startup_seconds` 沒有 ready 時失敗、ready 行之後已被多讀的位元組會轉給 agent、寫 snapshot 時遇到 EPIPE
  改讀錯誤行、短寫、雙向 EOF、訊號、子程序提早結束。
- `TestRepoMatch_*`：`git@`、`ssh://`、`https://` 三種寫法、有無 `.git`、大小寫不同時視為同一個 repo；
  不同 host、owner 或 repo 時不同。
- `TestErrorMapping_*`：ssh 255、有 code 行（各 code 對應的 exit，含 `CHANGESET_INVALID` → 8）、沒有 code
  行的 125、126、127、2 與其他值。
- `TestChanges_*`：add/modify/delete、只存在 baseline 的檔案不匯出、subdir 前綴、`git check-ignore`
  跳過、tar 驗證（多餘檔案、SHA 不符、symlink entry）、`--into` 不是最上層或 origin 不符、工作目錄內
  任一層是 symlink 時拒絕、衝突時一個檔案都不寫、含 session 內部路徑的內容被拒絕。
- **一致性測試（AGENTS.md §5.7）**：以 observe、edit 與 raw 的選項建立 server，列出實際註冊的工具，必須
  滿足 `internal/mcpwire` 的名單（必須有、不得有）；故意加一個 repair 工具時測試要失敗。raw 與 observe 的差別
  只有 `pilot_diagnose_run`（`TestCheckToolsRaw`、`TestRemoteServeOptionsMatchTheWireToolLists`）。
- `pilot mcp serve` 回歸：抽出 `serveMCP` 後，既有 `mcp_test.go` 全部通過，flag 與預設值不變。

### 13.2 整合測試（真實 process，不用 Docker）

- 測試在 `127.0.0.1` 的隨機 port 以目前使用者身分啟動 `sshd`（自產 host key、`UsePAM no`、自訂
  `AuthorizedKeysFile`，key 行前加 `restrict`），使用者端以 profile 的 `target.ssh_config` 指向測試產生的
  ssh config。
- profile 的 `target.docker` 指向 shim（假的 docker，例：測試 binary 以 `TestMain` 重新執行自己）：
  - `run` 時解析 `pilot-mcp` 給的 argv，把每個 `--mount` 的 source 對應到 remote 的測試 flag
    （`/pilot/vault` → `--vault-dir`、`/pilot/data` → `--data-dir`），加上 `--tmp-dir`、`--config-link ""`
    與 `--pilot-root <repo 根目錄>`，然後執行 image 後面的 `pilot mcp remote …`；
  - 另一種模式先在 stdout 印幾行雜訊再執行，模擬遠端 shell 啟動檔的輸出；
  - 記錄收到的 argv，供斷言「只掛一個環境」。
- `readonly` 由測試把 `.vault` 測試目錄設成不可寫（目錄 `0555`、檔案 `0444`）來模擬。以 root 執行時這個
  模擬無效，相關 case skip；設了 `PILOT_REQUIRE_SSHD_TESTS=1` 時改為失敗。
- 本機沒有 `sshd` 時 skip；CI 安裝 `openssh-server` 並設 `PILOT_REQUIRE_SSHD_TESTS=1`，讓 skip 變成失敗。
  新增 `make mcp-remote-test`；它的 CI job 必須加進 `image` job 的 `needs`
  （`cmd/pilot/cmd/ci_needs_test.go`），`timeout-minutes` 必須通過
  `cmd/pilot/cmd/ci_timeout_consistency_test.go`。

| Case | 操作 | 驗收 |
|---|---|---|
| I01 | `pilot-mcp connect`（本機 bare repo，含兩個環境目錄）→ MCP `initialize` + `tools/list` | 成功；給 agent 的 stdout 第一個 byte 就是 JSON-RPC |
| I02 | observe profile | 沒有 `pilot_edit_apply`、`pilot_diagnose_run`、`pilot_repair_*`；data dir 內沒有留下 session |
| I03 | edit profile | 有 `pilot_edit_apply`；對 `hosts.yml` 做一次 apply 後 `changes` 帶回正確檔案（含 subdir 前綴），不含產生器的補寫 |
| I04 | shim 在 ready 前印雜訊 | 連線成功；雜訊出現在 stderr，不在給 agent 的 stdout |
| I05 | 兩個 session 用不同 SHA 同時執行 | 讀到的設定各自對應自己的 SHA |
| I06 | session 產生 `inventory.yml` | 只寫在 `work/`；`source/` 不變；`changes` 不帶出（I03 一併驗證） |
| I08 | SIGKILL 在獨立行程中執行的 `pilot-mcp` | remote process 在 30 秒內結束 |
| I09 | repo 的環境目錄含 `.vault/x` | 使用者端不送出並在 stderr 列出；session 照常開始（remote 端對保留路徑回 `SNAPSHOT_INVALID` 由 §13.1 涵蓋） |
| I10 | snapshot 的 `group_vars` 有明文密碼 | `SECRET_POLICY_VIOLATION`，訊息不含密碼 |
| I11 | 帶假 GitHub token 的 credential helper | remote 的檔案、process args、env、audit 都找不到該 token |
| I12 | edit session 呼叫 `set_vault_value`（`value_env=HOME`） | apply 失敗並 rollback；`.vault` 內容不變 |
| I13 | profile 的 env 是 staging，但 subdir 指向 `env: prod` 的設定 | `ENV_MISMATCH` |
| I14 | 任何連線 | shim 記錄的 argv 只掛 profile 指定環境的 `.vault` 與 `.pilot-data` |
| I16 | `pilot_diagnose_delivery` 呼叫 | 能載入 catalog 並讀到 data dir 的紀錄（以測試資料建立） |
| I17 | snapshot 的 `freeipa_roster_file` 指向 `/pilot/data/x` | `PATH_OUT_OF_SCOPE`，data dir 沒有被寫入 |

### 13.3 vm-target 端對端

- 新增 `playbooks/test/fixtures/mcp-remote-access-setup.yml`（AGENTS.md §4.0 的測試前置；不對應
  `docs/verification/` spec）：在 VM 上安裝 docker（沿用 `docker-apply.yml`）、載入本機 build 的
  pilot-cli image（兩個不同 tag）、建立能用 docker 的帳號並登記測試公鑰（`restrict`），以及至少兩個環境的
  `<env-root>/<env>/.vault`、`.pilot-data`（用 VM 上的測試路徑）。fixture 必須冪等。
- 情境：
  - observe handshake 加一次對 VM 本身的 `pilot_diagnose_dns` 呼叫；
  - **I15**：設定檔以 `/pilot/config/.vault/<key>` 與 `/pilot/config/<roster>` 引用檔案時，診斷、roster
    讀取與 `.vault` symlink 都正常運作；
  - delivery 工具讀到 `.pilot-data` 內的紀錄；同一環境同時有 MCP session 與另一個寫 data dir 的 pilot
    指令時，兩邊都正常；
  - edit apply 加 `changes`；
  - `--image` 選兩個不同 tag 都能連線；不存在的 tag 回 `DOCKER_FAILED`；
  - container 內 `env` 只有 image 內建值與 `HOSTNAME`、`HOME`；`docker logs` 沒有留下 MCP 內容；
  - 強制中斷、edit session 回收；
  - 決定 `--cap-add` 的最小集合，並更新 `TestDockerCmd_*` 的 golden。
- 證據放在 `docs/evidence/mcp-remote-access/<date>-<tested-sha>.md`；完整輸出只放 `.verification/`。
  evidence 只寫 VM 的測試路徑或佔位符，不寫真實 deploy node 的資訊。
- 新增 `docs/runbooks/mcp-remote-access.md`，含 AGENTS.md §2 要求的事實快照段。裡面的每一條設定指令，
  都必須先在 vm-target 上實際跑過；路徑與名稱一律用佔位符。
- 自動化測試不使用真實 GitHub repo（沒有憑證）；以本機 bare repo 代替，並在 evidence 寫明這個限制。
- raw 的 vm-target 實跑（grant 簽章與安裝、真實 image 與真實 `ssh-keygen`、對受管 VM 的 `pilot_diagnose_run`、
  撤銷與重放、稽核檢查）見 §13.4 的 E2E 一列與 runbook §5；實跑紀錄見
  `docs/evidence/mcp-remote-access/2026-12-19-5fe24cd.md`。

### 13.4 raw 模式的測試（issue #633）

下表每一列的測試名稱都真實存在（`docs_consistency_test.go` 會檢查：表中反引號內的 `Test…` 名稱必須是某個 `*_test.go`
裡的函式）。測試用的 grant 與簽章由 `rawgrant/rawgranttest` 以真實的 `ssh-keygen` 產生；整合測試用真實的 `pilot`
binary 與真實的 sshd（§13.2）；Ansible 是假的 runner 或測試用的假 `ansible` 執行檔，不碰真實主機；R12 的整合測試例外：它用真實的 `ansible`
與 `ansible_connection=local` 的合成 inventory（暫存目錄內），證明 deploy node 確實會評估這些指令字串（只用算術探針），再證明受控工具沒有讓它發生，
仍不碰任何受管主機。

| Case | 要證明什麼 | 測試 |
|---|---|---|
| R01 預設拒絕 | 沒有 grant 的 server 沒有 `pilot_diagnose_run`；observe 與 edit 的工具名單不含它；遠端沒有 gate 卻要註冊 raw 工具時 server 不啟動；沒有 flag 能開 repair 與 active | `TestRemoteServeOptionsMatchTheWireToolLists`、`TestRemoteServeOptionsNeverEnableActiveRepairOrWritesInRaw`、`TestNewMCPServerRefusesRawToolsWithoutAGateWhenOneIsRequired`、`TestServeMCPRegistersTheControlledToolOnlyWithAGate`、`TestRemoteServeOptionsRawWithoutAGateDoesNotServe`、`TestRunSessionRawFlagAndModeMustAgree`、`TestRunSessionOtherModesServeWithoutAGate`、`TestIntegrationRawToolIsNotInObserveOrEditSessions`、`TestCheckToolsRaw` |
| R02 授權只來自 deploy node | client 的旗標、profile、環境變數都不是授權；client 在 SSH 之前就拒絕不一致的 `mode` 與 `--raw-grant`；deploy node 對每個啟動前的拒絕都不送 ready、不建立 claim；啟動拒絕與 grant 格式的各種變形 | `TestConnectRawFlagAndProfileModeMustAgreeBeforeAnyWork`、`TestCLIRawGrantFlagAndProfileModeMustAgree`、`TestLoadProfileAcceptsRawModeButGrantsNothing`、`TestRawStartDenials`、`TestVerifyRefusals`、`TestVerifyWildcardLineWouldAcceptAnyNameWithoutTheFindPrincipalsCheck`、`TestRunSessionRawRefusalsSendNoReadyAndClaimNothing`、`TestIntegrationRawRefusalsSendNothingAndClaimNothing`、`TestReadSourcesRefusals`、`TestParseGrantRefusesWhatTheSchemaDoesNotAllow`、`TestParseGrantRefusesACommitSHAItDoesNotEnforce`、`TestRawVerificationUsesTheBytesThatWereParsed` |
| R03 到期與撤銷 | 到期與撤銷在下一次呼叫生效；每次呼叫重新驗證；session 在 grant 結束時結束；指令期限不超過 `not_after` | `TestRawGrantExpiredMidSessionStopsTheNextCall`、`TestRawGrantRevokedMidSessionStopsTheNextCall`、`TestRawCallReverifiesEverythingEachTime`、`TestIntegrationRawEveryCallIsCheckedAgainstTheGrantOnDisk`、`TestIntegrationRawSessionEndsWhenTheGrantEnds`、`TestRunSessionRawServesUnderTheGrantsDeadline`、`TestGrantCheckAppliesTheSessionAndTheClock` |
| R04 跨環境與越權 | 其他環境、其他 snapshot、grant 以外的主機（含大小寫不同）、不在 inventory 的主機、非 ssh 連線的主機都被拒絕；inventory 不快取；被拒絕的呼叫不會到達 runner | `TestRawStartDenials`、`TestRawCallReverifiesEverythingEachTime`、`TestGrantHasIsAnExactMatch`、`TestRawInventoryResolverReportsHowEachHostIsReached`、`TestRawInventoryResolverIsNeverCached`、`TestRawRunRefusedCallsNeverReachTheRunner` |
| R05 授權的執行 | 授權的呼叫真的執行，結果與 `outcome` 分類正確；輸出不進稽核、claim、`ansible.log` 與 data dir；真實 image 的端對端 | `TestRawRunOutcomesAreRecordedFromWhatTheStepReturned`、`TestRawRunCancelledCallIsRecordedAsInterrupted`、`TestRawRunKeepsOutputOutOfEveryFileOnTheDeployNode`、`TestRawRunKeepsCommandOutputOutOfTheAnsibleLog`、`TestRawNothingSecretReachesTheDataDir`、`TestClassifyOutcome`、`TestIntegrationRawAuthorizedSession`、`TestE2ERawSessionOnTheRealImage` |
| R06 重用與競爭 | 同一個 grant 的第二個 session 被拒絕；多個 session 搶同一個 grant 恰一個成功；claim 是用過一次的永久證明；啟動不會重複執行 ssh | `TestRawGrantReuseAcrossSessionsIsRefused`、`TestRawGrantRacingSessionsHaveOneWinner`、`TestClaimGrantOfManyRacersHasOneWinner`、`TestRunSessionRawGrantIsUsedUpByTheFirstSession`、`TestIntegrationRawGrantIsUsedUpByTheFirstSession`、`TestRawStartupNeverRunsSSHTwice` |
| R07 observe/edit 不回歸 | observe 與 edit 的 doctor 仍是六個步驟；raw 的 doctor 不開 session、不用掉 grant | `TestDoctorObserveAndEditKeepTheirSixSteps`、`TestIntegrationDoctorObserveAndEditKeepTheirSixSteps`、`TestIntegrationRawDoctorSpendsNoGrant`、`TestDoctorRawStartsNoSessionAndChecksTheImageModes`、`TestDoctorRawFailsForAnImageThatDoesNotReportRawMode` |
| R08 稽核寫入失敗 | 稽核寫不進去就不執行、不 claim；`call_end` 寫不進去時回應標示不完整；拒絕仍是拒絕 | `TestRawCallNotRunWhenPreRecordFails`、`TestRawRunWithoutARecordedStartIsNotRun`、`TestIntegrationRawCallWithoutARecordedStartIsNotRun`、`TestRawCallEndFailureIsReportedAndTheCallStillEnded`、`TestRawRunWithAnUnrecordableEndReportsAnIncompleteTrail`、`TestRawStartRefusesWhatItCannotRecord`、`TestRunSessionRawWithoutATrailNeitherClaimsNorStarts`、`TestRawSessionEndFailureIsReported`、`TestRawCallDenialIsRefusedEvenWhenItCannotBeRecorded` |
| R09 遮蔽 | 指令摘要遮蔽 secret 的各種寫法並保留稽核需要的內容；有上限；不含雜湊或原文；秘密不進 data dir | `TestSummarizeMasksWhatACommandLineCarries`、`TestSummarizeKeepsWhatAnAuditorNeeds`、`TestSummarizeKeepsAnUnmarkedPositionalWord`、`TestSummarizeIsBounded`、`TestSummaryCarriesNoHashOrOriginal`、`TestRawNothingSecretReachesTheDataDir` |
| R10 中斷追溯 | remote 被殺掉時留下沒有 `call_end` 的 `call_start`，而 grant 已用掉；`session_end` 不無限等待一個永不結束的呼叫 | `TestIntegrationRawKilledRemoteLeavesAnOpenCallAndAUsedGrant`、`TestRawSessionEndGivesUpOnACallThatNeverEnds` |
| R11 文件與程式一致 | 原因碼是文件記載的集合；runbook 與本規格的常數、路徑、事件、原因碼、有效期上限與結束碼都對得上程式 | `TestReasonCodesAreTheDocumentedSet`、`TestDocsStateTheRawConstantsTheCodeEnforces`、`TestDocsNameOnlyTestsThatExist`、`TestRawCommandLimitInDocsMatchesTheControlledTool`、`TestDocsStateTheCommandContractAndTheSupportedSeries` |
| R12 client 文字不被 deploy node 讀取（raw 的 command 與 observe 的 query 類參數、本機 raw）| client 的指令字串不是 `ansible -a` 的參數：受控工具只把 gate 的 `ModuleArgs`（`diagnose.LiteralCommandArgs`：`{"_raw_params":{"__ansible_unsafe":…}}`）交給 runner；超過 16384 bytes、含 NUL、不是 UTF-8 的指令在 `call_start` 之前被拒絕（`command_refused`、`call_denied`、runner 0 次），空或只有空白的指令由工具以 `invalid_param` 在進 gate 之前拒絕（沒有稽核事件、runner 0 次）；原本被拒絕的範本語法與 `chdir=`、JSON 物件形式的指令現在照常執行且逐字送達（對照組在支援的每個 ansible-core series 上證明真實的 Ansible 會評估 Jinja、解碼 key=value 選項與 JSON 物件；實驗組證明經受控工具後都不會）；授權先於指令檢查；拒絕在稽核寫不進去時仍是拒絕；Ansible 整次失敗時回應的 `error` 只有封閉的 kind；工具說明如實描述；結構守衛不讓任何 tool handler 把 client 的字串放進 `diagnose.Step` 的 command | `TestLiteralCommandArgsExactShape`、`TestLiteralCommandArgsRefusals`、`TestLiteralCommandArgsStaysUnderTheArgumentLimitInTheWorstCase`、`TestStepModuleArgsExactShapes`、`TestStepModuleArgsRefusals`、`TestDecodeLiteralModuleArgsAcceptsOnlyTheEncodersShapes`、`TestRunStepsHandsTheRunnerOnlyLiteralArguments`、`TestEveryGeneratedDiagnoseStepIsHandedToAnsibleAsLiteralData`、`TestRegression_EveryAnsibleAdHocArgumentIsBuiltByStepModuleArgs`、`TestAdHocArgumentLintFires`、`TestRegression_ProductionAdHocRunnerRefusesAnythingButALiteralArgument`、`TestRegression_EveryToolGivesAnsibleOnlyLiteralModuleArguments`、`TestRemoteSessionToolListsAreExact`、`TestLocalRawIsRefusedOnAnUnsupportedOrUnreadableAnsibleCore`、`TestUntrustedInputControlTheControllerEvaluatesAVerbatimArgument`、`TestObserveQueryFieldsAreNeverEvaluatedOnTheController`、`TestObserveQueriesReachCurlByteForByte`、`TestLocalRawCommandIsNeverEvaluatedOnTheController`、`TestRemoteRawCommandNeverCreatesTheControllerMarker`、`TestGrantCheckEnvironmentMatrix`、`TestRawStartEnvironmentMatrix`、`TestRunSessionRawEnvironmentMatrix`、`TestIntegrationRawAuthorizedSessionInEveryEnvironment`、`TestIntegrationRawGrantOfAnotherEnvironmentIsRefused`、`TestModuleArgsForIsTheLiteralEncodingOrAFixedRefusal`、`TestRawCallHandsOutOnlyTheLiteralArgument`、`TestRawCallRefusesACommandThatCannotBeCarriedBeforeRecordingAStart`、`TestRawCallRefusalRecordsARedactedSummaryAndNoText`、`TestRawCallAuthorizationComesBeforeTheCommandCheck`、`TestRawCallRefusalDoesNotChangeWhatTheSessionAllows`、`TestRawCallCommandRefusalStandsWhenItCannotBeRecorded`、`TestRawRunPassesTheLiteralArgumentToTheRunner`、`TestRawRunRefusesWhatCannotBeCarriedBeforeTheRunner`、`TestRawRunCommandRefusalComesAfterTheGrantAndHostChecks`、`TestRawToolStatesWhatItDoes`、`TestRawRunCommandTextIsNeverReadByTheDeployNode`、`TestRawRunErrorFieldNeverCarriesAnsibleStderr`、`TestMCPRemoteRawSessionOverTheRealBinary` |
| R13 ansible-core series | 支援的 series 能啟動、不支援或讀不到的在啟動時被拒絕並寫 `session_denied`、grant 不被用掉；檢查排在 grant 驗證之後、主機檢查之前；沒有版本探測的 gate 不啟動；真實 binary 與真實 `ansible` 的路徑 | `TestRawStartRequiresASupportedAnsibleSeries`、`TestRawStartAnsibleSeriesIsCheckedAfterTheGrantAndBeforeTheInventory`、`TestRawStartWithoutAnAnsibleProbeDoesNotStart`、`TestRunSessionRawRefusalsSendNoReadyAndClaimNothing`、`TestRawAnsibleVersionReadsTheFirstLineOfTheDeployNodesAnsible`、`TestRawAnsibleVersionIsAskedOfTheRealAnsible`、`TestRawSessionStartIsDecidedByTheDeployNodesAnsible`、`TestMCPRemoteRawSessionOnAnUnsupportedAnsibleDoesNotStart` |
| R14 edit 存進 workspace 的值是資料（遠端 policy；issue #633；D-a～D-d 已由維護者確認）| 遠端 edit session 寫的、可能是範本的自由文字在檔案裡是 `!unsafe` 字面值，deploy node 的 Ansible 不評估（對每個 client-literal 參數用 `lookup('pipe','touch <標記>')`，標記檔必須不存在；對照組一：同一個 scenario 用本機（操作者）policy，標記必須存在；對照組二：同樣的檔案拿掉標記，標記必須存在）；合法的值本機與遠端 policy 寫出逐 byte 相同的檔案、沒有標記、`ansible-inventory --list` 沒有 `__ansible_unsafe`；標記在別的欄位被編輯後仍在、只有同一個值被改掉才換成操作者打的值、寫入相同值不改 byte；session 內 apply 之後的 `pilot_diagnose_*` 不評估它；每個 action 的每個字串參數、每個寫檔的函式、每個 playbook 讀檔的方式都被分類；`from_yaml` 讀的檔案（monitoring）從不標記；plan 與 apply 的 `warnings` 說出哪個欄位被存成字面值 | `TestRegression_RemoteEditStoresClientTextAsData`、`TestRegression_ANameThatIsNotAPlainNameIsNeverWritten`、`TestRegression_AKeyPositionPayloadIsNotEvaluatedByAnsible`、`TestRegression_ATemplateShapedLiteralAddressIsNotWashedIntoAnExtraVar`、`TestRegression_ATemplateShapedLiteralAddressIsNotWashedIntoARoster`、`TestRegression_EveryReaderOfAHostValueIsClassified`、`TestLiteralTagSurvivesAMergeKey`、`TestRegression_EveryTemplateShapeIsStoredAsData`、`TestRegression_LegitimateValuesAreWrittenIdenticallyByBothPolicies`、`TestRegression_ATagSurvivesLaterEditsAndOnlyAnEditOfThatValueClearsIt`、`TestRegression_ARemoteEditIsDataToTheNextDiagnoseCall`、`TestRemoteSessionEditToolsCarryTheClientTrustToTheWriters`、`TestRegression_EveryEditActionParameterIsClassified`、`TestClassificationCheckFires`、`TestRegression_AllowlistedEditParametersRefuseATemplate`、`TestRegression_ManagedFilesAreWrittenOnlyByClassifiedWriters`、`TestWriterGuardFires`、`TestRegression_FilesReadWithFromYAMLAreNeverTagged`、`TestPossiblyTemplateCoversAnsible`、`TestPossiblyTemplateTable`、`TestDecideTable`、`TestScalarKeepsTheLegacyQuotingAndTagsLiterals`、`TestUnwrapAndStringVar`、`TestRenderOfLegitimateValuesKeepsTheLegacyBytes`、`TestGenerateOfLegitimateValuesHasNoTag`、`TestParseReadsTheLiteralTagOfEverySlot`、`TestRenderAndGenerateKeepEveryTag`、`TestApplyLiteralPolicyDecisions`、`TestApplyLiteralPolicyReportsWhatItTurnedIntoALiteral`、`TestManifestWritersTagOnlyWhatTheWriteChanged`、`TestEntriesReadAnUnsafeTag`、`TestSetValueWithTable`、`TestWritingTheValueAThatLineAlreadyHoldsLeavesTheBytes`、`TestListItemsKeepTheirTagThroughSetList`、`TestEscapedQuoteInAListItemDoesNotSplitIt`、`TestLegitimateValuesAreWrittenAsTheyAlwaysWere`、`TestHostAddrAndHostVarReadAnUnsafeLiteral`、`TestTargetFromHostVarsReadsUnsafeLiterals`、`TestValidateInputTypeReadsAnUnsafeLiteral`、`TestManagedProviderBindingReadsAnUnsafeLiteralAndRefusesATemplateOne`、`TestInspectGroupVars_UnsafeTaggedScalarsAreClassifiedLikeStrings` |

R05 的 `TestE2ERawSessionOnTheRealImage` 不在 `make mcp-remote-test` 內（它需要真實 image 與 SSH 可連的 VM，環境變數見
runbook §7）；其餘都是一般的 `go test`。raw 的 E2E 所用 grant 以 root 擁有安裝（目錄 0755、檔案 0644）。

## 14. 工作包（coding agent，依序，每包一個 PR）

| WP | 內容 | 完成條件 |
|---|---|---|
| WP1 | 把 `runMCPServe` 抽成 `serveMCP(ctx, mcpServeOptions, mcp.Transport)`，`pilot mcp serve` 傳 `StdioTransport`，行為不變 | 既有 MCP 測試全綠；`go test -race ./...` 綠 |
| WP2 | `internal/mcpwire`、`internal/mcpremote`、`pilot mcp remote`；工具名單一致性測試 | §13.1 中 remote、session、workspace、stdin、一致性測試全綠；fuzz 跑過 |
| WP3 | `internal/mcpclient`、`cmd/pilot-mcp`（connect/doctor/changes/sessions/version）；CI 加 darwin/linux cross-compile job，加進 `image.needs` 並通過 timeout 一致性測試 | §13.1 中 client 的測試全綠；四種 GOOS/GOARCH 都能 build；`ci_needs_test`、`ci_timeout_consistency_test` 綠 |
| WP4 | §13.2 整合測試（含 shim）、`make mcp-remote-test`、CI job（安裝 `openssh-server`、`PILOT_REQUIRE_SSHD_TESTS=1`、加進 `image.needs`） | §13.2 全部 case 通過；CI 綠，含 `ci_needs_test`、`ci_timeout_consistency_test` |
| WP5 | §13.3 fixture、vm-target 實跑、`docs/runbooks/mcp-remote-access.md`、evidence | evidence 記錄 tested revision/tree 與實際結果；runbook 指令都實跑過；本 WP 新增的檔案只含佔位符與測試路徑 |
| WP6 | README 加入 `pilot-mcp` 說明與 §10 的設定範例 | README 範例只用佔位符；`go test ./...` 綠 |

| WP7（issue #633） | raw 模式：`mcpwire` 的 mode 與錯誤碼、client 的 `--raw-grant` 與 raw doctor、`rawgrant` package（grant、SSHSIG、claim、稽核、摘要）、遠端 session 的 gate 接線、受控的 `pilot_diagnose_run`、本節與 runbook 的文件 | §13.4 全綠；`make mcp-remote-test` 綠；vm-target 實跑（grant 簽章與安裝、授權的指令、撤銷、重放被拒絕、稽核）；runbook 的 raw 指令都實跑過 |

每個 WP 都要遵守 AGENTS.md：`go build ./...`、`go vet ./...`、`go test ./...`、`go test -race ./...`
全綠；正式 evidence 依 §1.5 對不可變 candidate commit 執行。

## 15. 自原規格移除的項目

| 原規格內容 | 處置 | 原因 |
|---|---|---|
| 自訂分幀傳輸協定、`client_nonce` 冪等、prepare/serve 兩段連線 | 改成一條連線：header＋tar＋MCP | 使用者要求 deploy node 每個 session 只啟動一個 container（D5） |
| Remote policy YAML、forced command、host 上的啟動器、`authorized_keys` 產生器 | 移除 | 使用者要求 deploy node 只啟動 docker，不放其他東西（D5）；權限由使用者端 profile 決定 |
| `repair` mode 與伺服器端核准機制 | 移除 | 使用者決定不開 repair（D3） |
| `raw-debug` mode | 改成 `raw` mode：預設關閉、只能由 deploy node 驗證的簽章 grant 開啟（D3、D9–D11） | 維護者決策（issue #633）：需要臨時指令時必須有一次性、限時、可稽核的授權；沒有 grant 就沒有這個能力。原本的「伺服器端核准機制」（服務、lease、核准流程）仍然移除，授權只是 deploy node 上的檔案 |
| edit mode 修改 vault、secret 與 roster | 移除 | `.vault` 唯讀掛載（D8）；secret action 的值只能來自 server process 的環境變數；roster 在 `.vault/` 以外時 MCP 拒絕寫入 |
| Session 狀態機、lease/heartbeat、remote systemd 服務 | 移除 | observe 的狀態只在 container 內；edit 用 flock 加 TTL 回收 |
| Agent 安裝器、`pilot mcp init` TUI、`profile add/remove` | 移除 | 各 agent 已有官方 `mcp add`；四種設定格式變動快，維護成本高、效益低 |
| changeset 自動開 PR（`gh` 整合）、三方合併 | 改成 `changes --into` 寫入本機工作目錄 | 開 PR 留給人；遇到衝突就停止；PR 走設定 repo 既有的檢查 |
| commit 簽章、provenance 驗證 | 移除 | deploy node 沒有 GitHub 憑證，本來就無法獨立驗證；改為明確記錄為使用者端聲明 |
| 強制 image digest | 改成 tag（使用者決定，D4） | 與 Deploy workflow 追 tag 的做法一致；tag 可在 agent 設定中選擇 |
| Prometheus metrics、observability counter | 移除 | 使用量小，`audit` 與 `sessions.jsonl` 就夠 |
| 本機/遠端 cache 預熱（`prefetch`）、SLO | 移除 | 沒有實測數據前不設計 |
| `--insecure-legacy-ssh`、GitHub Enterprise allowlist | 移除 | 沒有需求 |
| 把 MCP 工具改成依 session 區分 inventory 輸出 | 移除 | `work/` 本來就是每個 session 一份的私有複本，既有程式碼不用改 |
| Windows、OpenCode V1/V2、Crush `crushrc` 的格式細節 | 移除 | 不在範圍；未查證的格式不寫進規格 |

## 16. 已知風險、限制與上線後事項

1. **持有 SSH key 的人等同 deploy node root**：帳號能用 docker，可以讀所有環境的 `.vault`。observe/edit、
   環境與 image 的限制只來自使用者端 profile（D5），和舊做法相同。要撤銷某人的存取，刪掉他在
   `authorized_keys` 的那一行。
2. **coding agent 可能改 profile**：agent 若有寫入使用者家目錄的權限，可以改 profile 的 mode，在下次啟動
   時變成 edit。agent 無法在進行中的 session 提高權限。必要時只為 agent 建立 observe 的 profile。
3. **遠端 shell 啟動檔**：SSH 會透過帳號的 login shell 執行指令，shell 啟動檔印出的內容會在 ready 之前
   出現；`pilot-mcp` 會跳過並警告（§5.4 第 7 步）。啟動檔若讀取 stdin，會吃掉 snapshot，連線以
   `SNAPSHOT_INVALID` 失敗。MCP 專用帳號不要有會輸出內容或讀 stdin 的啟動檔（§4.1）。
4. **連線斷掉的偵測**：`docker run -i` 在 stdin 結束時關閉 container 的 stdin，pilot 收到 EOF 後結束（I08）。
   網路直接斷掉、沒有送出 FIN 時，使用者端由 `ServerAliveInterval` 發現並結束；deploy node 端要等 sshd
   發現連線中斷（依 sshd 的 keepalive 設定）或 `--max-session-duration` 到期，container 才會結束。
5. **source 是使用者端聲明**：deploy node 無法驗證 commit SHA 的真偽，只能記錄。
6. **路徑引用檢查只擋字面路徑**：以 Jinja 模板組出的路徑仍可能碰到同一環境的 data dir；不同環境的資料
   不會被掛進 container（不變式 4）。
7. **symlink 相容性**：`/pilot/config` 與 `.vault` 都是 symlink。I15（§13.3）必須證明 roster 解析、
   `configpolicy`、Ansible 的 SSH key 路徑都能透過 symlink 正常運作。若某個既有檢查拒絕這種配置，
   停下來回報，不得放寬既有檢查。
8. **data dir 與 Deploy 共用**：MCP 會讀寫 `<env-root>/<env>/.pilot-data`（run store、Ansible runtime、
   `mcp/` 子目錄），與同環境的 Deploy 並行時由 SQLite 與既有檔案鎖處理；§13.3 在 vm-target 上驗證並行。
9. **MCP 看到的設定不一定是最後部署的版本**：session 用 profile 的 ref（通常是 `main`），而 deploy node
   最後一次部署的可能是另一個 commit。delivery 工具讀得到部署紀錄，可用來比對。
10. **roster 無法經 edit session 修改**：roster 在 GitHub，但 `pilot edit` 的 plan/MCP apply 只寫 `.vault/` 內的
    roster（§8）。要讓 agent 也能改 roster 並帶回 PR，需要另寫規格調整 `pilot edit` 的寫入範圍，並重新驗證
    AGENTS.md §5.11 的 roster 鎖與 rollback 規則。
11. **只差在 Unicode 正規化的檔名**：`FoldPath` 不做 NFC/NFD 正規化（不為此加依賴），所以 NFC 與 NFD
    拼法不同的改名會被 server 匯出，而在 macOS 的 clone 上被使用者端拒絕（已存在的檔案，§5.6），不會
    寫錯檔案，但這次 session 的修改帶不回。設定 repo 的檔名實務上都是 ASCII。
12. **Azure Key Vault**：未來改用時，邊界仍是 container 內的 `/pilot/vault`（或替代它的 secret 來源）；
   需另寫規格，不影響使用者端與傳輸方式。
13. **上線後事項（使用者決定時機；不是本規格的工作包）**：以包含 WP2 的 commit build pilot-cli image 並
    載入 deploy node、在 deploy node 建立 SSH 帳號並登記公鑰、用真實 GitHub repo 跑 `pilot-mcp doctor`、
    確認後再把 pilot repo 內 `.codex/config.toml` 與 `crush.json` 改成 `pilot-mcp connect`。
14. **raw 的 grant 擋不住持有 deploy node SSH key 的人（D9）**：他可以改 `.vault/mcp-raw/`、刪 claim、改稽核，或繞過 `pilot-mcp`
    直接 `docker run`。簽章 grant 防的是 client、profile、旗標與 MCP 工具自行升權。要擋 key 持有者，需要 forced command
    或 sudo 啟動器讓 deploy node 帳號本身受限，另寫規格。
15. **可寫 `.pilot-data` 的人能竄改稽核，或刪掉 claim 在有效期內重放 grant（D11）**：claim 與稽核都是 `.pilot-data/mcp/`
    內的檔案，程式只新增、不改寫，但不能防止有檔案系統權限的人。有效期上限 12 小時，把重放的窗口限制在 grant 的期間內；
    重放時稽核會多出第二個 session 的 `session_start`，但竄改者也能刪它。要防這個需要把稽核送到另一台主機（不在本規格）。
16. **agent 的健康檢查或自動重連會用掉一次性的 grant（D10）**：raw 的 `connect` 每次啟動就消耗一個 grant，沒有重試。
    把 raw profile 放進會自動重啟 MCP server 的 agent 設定，第一次健康檢查、斷線重連或重新載入設定都會用掉 grant，
    之後的 session 失敗（`grant_already_used`）。runbook §5 要求：只在需要的那一次工作階段才加入 raw 的 agent 設定，
    用完就移除；`pilot-mcp doctor` 不用掉 grant（§5.5）。
17. **`ssh-keygen` 的版本差異**：驗證用的是 pilot-cli image 內的 `ssh-keygen`。OpenSSH 9.2p1 與 10.2p1 的輸出格式已實測相同；
    其他版本的輸出若不符（找不到簽章者資訊），簽章者的 key 類型與指紋記為 `unknown`，不影響授權的判斷（授權只看
    `find-principals` 的字面比對與 `verify` 的結束碼）。image 沒有 `ssh-keygen` 時是 `verifier_unavailable`，fail closed。
18. **指令摘要的殘餘風險（D11）**：遮蔽只認得標記（選項名稱、賦值、`Authorization:`、URL userinfo、PEM）。只以位置參數出現
    的秘密（例如 `somecmd s3cr3t`，沒有任何選項名稱或賦值標示它是秘密）與其他普通的詞無法分辨，會留在稽核的摘要裡；`-u user:pw`、`-pSECRET`、
    `key = value`（等號兩側有空白）與 cookie 這類形式目前也不會被遮蔽。操作者要告訴 agent 與
    核准者：不要把秘密放在指令列。稽核不存輸出，也不存指令的雜湊。
19. **授權與執行之間的 TOCTOU 窗口**：`BeginCall` 的驗證在指令啟動之前完成；驗證之後到指令真正在遠端執行之間，grant 若被撤銷，
    這個已通過驗證的指令仍會執行（它的期限是 grant 的 `not_after`，單次最多 20 秒）。窗口以秒計，不可能消除；撤銷之後的下一次
    呼叫才保證被拒絕。`call_start` 在執行之前寫入，所以這個指令仍有紀錄。
20. **raw 不拒絕指向 deploy node 本身的 ssh 主機**：`connection_not_ssh` 擋 `local`、`docker` 等連線方式，但 `ansible_host` 是
    127.0.0.1 或 deploy node 位址的 ssh 主機（例如 `network_host: true` 時從 container 連回 deploy node 的 sshd）仍是合法的
    ssh 主機：raw 指令會以 Ansible 帳號在 deploy node 上執行。核准者簽 grant 時要審查 inventory 與主機名稱；這個窗口沒有
    程式檢查，也不在本規格內修（維護者決策）。
21. **grant 不綁定 commit**：grant 沒有 `commit_sha` 欄位（含它的 grant 以 `grant_invalid` 拒絕），授權比對的是 `content_digest`；
    內容相同、commit 不同的 session 用得到同一份 grant。核准者要綁定「這份內容」就簽 `content_digest`；raw profile 的
    `source.ref` 建議寫完整 SHA（§5.3）。
22. **檔案擁有者不由程式檢查**：raw 的檔案檢查權限位元（不可 group 或 other 寫入），不檢查擁有者與目錄的 mode。
    `.vault/mcp-raw/` 由 root 擁有是部署要求（runbook §5）：如果其他使用者能寫這個目錄，就能在 deploy node 上放一份
    自己簽的 grant 與 `allowed_signers`；這與 D9 的邊界一致（能寫 `.vault` 的人就是持有 key 的人）。
23. **字面編碼只對實測過的 ansible-core series 成立（D12、§8.5）**：unsafe 標記與 JSON 物件文法是 Ansible 的行為，不是 pilot 的；它只對
    `internal/ansible.SupportedSeries` 內實測過的 series 成立，所以啟動時確認 series（`ansible_unsupported`）。啟動之後 deploy node 的
    ansible-core 被換成別的 series，這個保證就不再成立（只有可寫 deploy node 的人做得到，與第 14 點同一個邊界）。這個編碼不判斷字串：
    它不是「證明字串無害」，而是「改變 Ansible 讀它的方式」；仍然可能有尚未發現的、改變這一點的 Ansible 行為，所以才需要 series 清單與測試。
24. **主機端仍會展開 `$NAME`、`${NAME}`、開頭的 `~` 與 `~user`（維護者決策 A）**：受管主機的 `command` 模組的 `expand_argument_vars` 預設會展開
    引數裡的環境變數與家目錄；沒有 shell，所以 `$(…)`、反引號、管線、重新導向與萬用字元都不會被解讀。這是受管主機上以遠端帳號的環境發生的事，
    不是 deploy node 上的；agent 若需要字面的 `$`，沒有可用的跳脫（`$$` 不會被改寫成 `$`，但沒設定的名稱本來就不動）。另外 `key=value`
    選項（`chdir=` 等）不再有效，改用 `env -C <目錄> <指令>`。runbook §5.1、§6 寫給操作者與 agent。
25. **本機的 `--enable-diagnose-raw` 現在也有這個編碼（2026-12-20 改版）**：`pilot mcp serve --enable-diagnose-raw` 的 `pilot_diagnose_run` 與其餘 diagnose 工具都經
    `diagnose.RunSteps` 的編碼點；行為變更：本機 raw 不再評估 Jinja、不再處理 `chdir=`、`stdin=` 與 JSON 參數，大於 16384 位元組或含 NUL 的指令以 `invalid_param`
    拒絕；啟動時要求 ansible-core 是支援的 series（讀不到版本也拒絕）。
26. **回應裡的 `message` 是 Ansible 的原文（已知限制）**：`pilot_diagnose_run` 的回應中，`error` 欄位在整次 Ansible 失敗時只帶封閉的 kind 與一句固定說明
    （`TestRawRunErrorFieldNeverCarriesAnsibleStderr`）；但主機連不上或模組失敗時，`message` 欄位（模組失敗或指令無法啟動時，`error` 重複同一段文字）是
    Ansible 回報的 `msg` 原文，可能含 ssh 傳輸層的錯誤文字，其中可能有 deploy node 上的路徑（例如 known_hosts 或金鑰檔的路徑）。client 是持有已簽 grant 的授權
    操作者，風險低，不在這次變更內處理；稽核不受影響（稽核只存封閉的 kind 與位元組數，§8.3）。runbook §5.1 寫給操作者。
27. **observe 工具的 query 類參數（已處理，2026-12-20）**：`pilot_diagnose_logs`、`pilot_diagnose_security_logs`、`pilot_diagnose_metrics` 的 query、time、start、end、step、direction、
    host、search 原本以文字放進 `-a`，在 deploy node 上被當成範本或 key=value 讀（SA 在 ansible-core 2.19.15 與 2.22.1 實測）；現在是 curl 的 argv，逐位元組送達（§8.5）。
    行為變更：logs 的 `line_format` / `label_format` 等含 `{{` 的 LogQL 現在可用；查詢文字裡的 `$VAR` 不再在主機上被展開；大於 16384 位元組的查詢以 `invalid_param` 拒絕。
28. **edit 模式存進 workspace 的值不被 deploy node 當範本評估（issue #633；決定由 Root 先採保守預設，D-a～D-d 已由維護者於 PR #638 留言確認，2026-12-21）**：
    `pilot_edit_apply` 與 plan 寫進 `hosts.yml`、group_vars、host_vars、`internal-endpoints.yaml`、`freeipa-dns.yaml` 的值，之後由 Ansible 在 deploy node 上載入；沒有處理時，
    `set_host_field` 的 `ansible_user`、`set_group_var` 的值等會被當範本評估（SA 實測 `ansible_connection: "{{ lookup('pipe', …) }}"` 在 2.22 的 controller 上被評估）。這條路徑不經 `RunSteps`。
    **決定**（D1–D4 由 Root 先採保守預設；D-a／D-b／D-c／D-d 與列出的行為變更已由維護者於 PR #638 留言確認，2026-12-21）：
    - **D1 只標可能是範本的字串。** 「可能是範本」是 Ansible 自己的 `is_possibly_template` 的上位集合：含 `{` 或以 `#` 開頭（`internal/ansibleliteral.PossiblyTemplate`）；
      `TestPossiblyTemplateCoversAnsible` 以語料與固定亂數 fuzz 對真實 Ansible（2.19 與 2.22）證明它不漏。其他值（位址、使用者、`~/.ssh/id`、`true`、`300`、清單、Unicode）逐 byte 與以前相同、不帶標記。
    - **D2 範本引用被遠端 edit 寫入時，存成字面值，並說出來。** 例如 client 寫 `{{ vault_x }}`，結果是 `!unsafe "{{ vault_x }}"`，Ansible 把它當文字；plan 與 apply 的 `warnings` 各有一行
      `stored as a literal (!unsafe), so Ansible will not evaluate template syntax in it: <檔案>: <欄位>`；`pilot deploy` 的 preflight 讀到這類字面值時訊息點名 `!unsafe`，
      並說明這不是範本引用（要範本引用的值由操作者在本機寫）。
    - **D3 只有遠端 policy。** 唯一的決定點是 `remoteServeOptions`（`LiteralTrust: ansibleliteral.Client`）；本機 `pilot edit` 與本機 `pilot mcp serve --allow-write` 寫的是操作者自己的值，維持不標。
      已存在的 `!unsafe` 在任何模式下做 read-modify-write 時都保留：改別的欄位不會解除標記，只有把**同一個值**改掉才換成操作者打的值（不帶標記）；寫入檔案已有的相同值不改任何 byte。
    - **D4 不在範圍：** 不做連線變數的 denylist（例如 `ansible_ssh_common_args` 的 ProxyCommand）；key 位置（主機名稱、變數名稱、annotation key、role 名稱、group_vars 檔名）不是值，標記保護不了，所以改成**嚴格白名單**，見下面的「key 位置」；
      `monitoring/targets.yml` 與 `scrape-profiles.yml` 由 playbook 以 `from_yaml` 讀，標記會讓解析失敗，所以**從不**標記（`TestRegression_FilesReadWithFromYAMLAreNeverTagged`）。
    **單一決定點，不是逐 action 標記**：hosts.yml 由 `saveHostsWith` 在寫檔前對每個欄位呼叫 `inventory.ApplyLiteralPolicy`（比對磁碟上的基準），group_vars 由 `groupvars.SetValueWith`/`SetListWith`，
    manifest 由 `encodeManifestEntry`；`inventory.Render`/`Generate` 把每個欄位的標記原樣寫回，所以 `inventory.yml` 與 `pilot inventory generate` 也保留它。每個 action 的每個字串參數都被分類
    （`TestRegression_EveryEditActionParameterIsClassified`：client-literal 要有真實 Ansible 的證明列、allowlisted 要有「validator 拒絕範本」的證明列、key-position、remote-unreachable〔`.vault` 與 roster〕、
    pilot-only、untrusted-consumer 各有理由）；寫檔的函式也被分類（`TestRegression_ManagedFilesAreWrittenOnlyByClassifiedWriters`，並禁止手刻雙引號跳脫）；
    playbook 讀檔的方式被掃描（`from_yaml` 的檔案不標、`include_vars` 的檔案是 client-literal 或 roster）。讀 `ansible-inventory --list` 的 pilot 程式把 `{"__ansible_unsafe": …}` 讀成它包的文字
    （`networkcheck`、`sshdial`、`pilot deploy`、`inspect`）；`pilot deploy` 以 `-e key=value` 把 provider 的位址交給 Ansible 時，拒絕範本形狀的字面值，不把它洗回範本。
    **key 位置（F1，review of d3557493）**：主機名稱、extra var／fleet var／annotation 的 key、role 名稱、group_vars 檔名在檔案裡是不加引號的 YAML key，
    不能用 `!unsafe` 保護（review 以 `add_extra_var` 的 Key `adv_x: "{{ lookup('pipe','touch M') }}" #` 在真實 Ansible 2.19.2 與 2.22.1 重現：hosts.yml 與 `inventory.yml` 出現沒有標記的範本）。
    唯一的處理是在兩層各自檢查、任何一層單獨就夠：(a) action registry 與 TUI 的 validator（`ansibleliteral.CheckHostName`／`CheckVarName`／`CheckKey`／`CheckFileName`）以固定文字拒絕、
    不重複輸入的內容；(b) 寫入層 `inventory.Render`、`inventory.Generate`、`HostVarsFileName`（host_vars 骨架、decommission 清理）在輸出前呼叫 `inventory.CheckNames`（`ansibleliteral.CheckStructure`：結構上寫不出來或範本形狀的名稱 `ErrUnsafeName`），其餘名稱用 YAML 安全的 key 編碼寫出（見下面「名稱的兩層政策」）。
    白名單（entry 層，只用於**新**名稱）：主機名稱 `[A-Za-z0-9_][A-Za-z0-9_.-]*`、新變數名稱是 Ansible 的變數識別字 `[A-Za-z_][A-Za-z0-9_]*`、既有檔案裡的 key 與 role 名稱用較寬的純 ASCII 字元集（讓舊檔仍能存），長度皆以 253 字元為上限；
    合法名稱的輸出逐 byte 不變。`TestRegression_ANameThatIsNotAPlainNameIsNeverWritten`（15 個 action × 每個 key 位置的 payload 語料，Render→Parse 結構不變、payload 不在任何檔案裡）、
    `TestRegression_AKeyPositionPayloadIsNotEvaluatedByAnsible`（真實 Ansible 的標記檔 oracle，對照組為手寫的未標記 key）、`TestRegression_EveryKeyPositionParameterIsHeldToAPlainName`（G2 的 key-position 參數每個都要有一列）。
    **F2／F4（同一類，§5.10）**：`pilot deploy` 的自動帶值（`resolveGroupHost`、`promptAutoHostVar`、全站精靈、`completeDependencyBindingVars`）與 roster 自動補 `ip_address`
    （`AutoFillFreeIPAClientRosterHosts`）原本把 `!unsafe` 字面值的文字取出再交給會評估的地方（`-e key=value`、`include_vars` 的 roster），等於洗回範本；現在一律經 `ansibleliteral` 的 choke point
    （`ForEvaluation`／`VarForEvaluation`、`Host.AnsibleHostForEvaluation` 等），範本形狀的字面值以 `RefusedLiteral` 拒絕（固定文字，指名主機與欄位，不印值），roster 與 `-e` 不被寫。
    每個讀 host 值的函式都在 `hostValueReaders` 分類（`TestRegression_EveryReaderOfAHostValueIsClassified`）。掃描的觸發是**值的來源原語**，不是某一輪 review 剛好找到的地方：Host 欄位與 `Extra`／`Annotations`／`Vars` 的索引、
    `groupvars` 的 `Entries()`、`networkcheck.ResolvedInventory.HostVar`、`ansible-inventory` hostvars 的連線 key，以及任何「解碼 workspace 的 hosts.yml／group_vars／host_vars／manifest 檔」的函式；函式的集合由測試從原始碼推導，這份文件不寫總數。
    分類要被機械檢查：宣稱 evaluated-sink／choke-point 卻沒呼叫 choke point、宣稱 validated 卻沒呼叫 DNS 名稱的驗證（`CanonicalFQDN`／`CanonicalDomain` 一族）、宣稱 fail-closed／names-only／not-a-value 卻讀 raw 的 Host 值、
    宣稱不把值交出去（display／dial／path／lint／snapshot 等）卻在同一個函式拼出 `-e` 參數或呼叫會把值交給 Ansible 的函式、path 類回傳 raw 字串卻沒有說明，都失敗；過期的項目也失敗（`TestHostValueReaderGuardFires` 自測每一種）。
    **D-a**：不做 typed provenance 的重構（每個值帶「來源是否為字面值」進整條程式；follow-up 是 issue #644），這一輪修 sink，並把守衛從 Host 欄位選擇器擴到來源原語。
    **D-b**：不改變 pilot 為操作者的值建 `-e` 的方式；操作者自己寫的（未標記的）範本照舊可用，只有標記為字面值的範本形狀文字被拒絕。
    **D-d**：從別的檔案推導出的 domain（`group_vars/freeipa.yml` 的 `freeipa_domain`／`freeipa_server_fqdn`）若是範本形狀的字面值，拒絕（`ansibleliteral.RefusedLiteral`，指名檔案與欄位），不是略過、也不是換成預設值；
    推導出的名稱還要是 DNS 名稱（與 decommission provider 共用 `ansibleliteral.CanonicalFQDN`／`CanonicalDomain` 的同一個定義）。被拒絕時 roster 的 bytes 不變、不留 lock 檔。
    **decommission（#633 第三輪）**：`ipa_client_fqdn`（進 provider 的 `-e` JSON）與 `freeipa_roster_file`（進 `-e freeipa_roster_file=`）改經 `Host.ExtraForEvaluation`，字面值被拒絕（`RosterPathFor` 回傳 error，其他主機的值不會被換進來）；
    明確設定的 `ipa_client_fqdn` 不是 canonical FQDN 時也拒絕（訊息不重複值），provider 在 `Plan`、`Execute`、查詢入口各再檢查一次。`host_vars` 檔案無法尋找或移除時，plan 與 receipt 都有 warning，不再靜默略過。
    **名稱的兩層政策（D-c）**：(a) action registry、MCP 與 TUI 的 validator 對**新**名稱維持嚴格白名單；(b) 寫入層（`Render`、`Generate`、host_vars 骨架）對既有的舊名稱（`fe80::1`、`web@1`、`web 1`、`資料庫1`）仍可寫：
    `ansibleliteral.EncodeKey` 對單純的名稱原樣輸出（逐 byte 不變）、其餘加引號，只拒絕結構上寫不出來的輸入（換行、控制字元、U+2028／2029／0085、BOM、空字串、超長、範本形狀）與不是單一檔名的 host_vars 檔名。
    `inventory lint` 對 Ansible 會讀錯的名稱（glob、`[ ]` 範圍、`host:port`）報 error（`Generate` 與 decommission 的 finalize 拒絕它們），對只是不單純的名稱報 warning 並附修法。
    Render→Parse 結構不變由屬性測試（hostile 語料加隨機）與真實 Ansible 的標記檔 oracle 鎖住（`TestRegression_AWriterWrittenHostNameIsNeverEvaluatedAndKeepsItsMeaning`，含對照組）。
    行為變更（請維護者確認）：範本形狀的名稱在寫入層一律拒絕（實測 Ansible 2.19.2 不評估加引號的範本名稱，但沒有理由讓它進檔案）；error 類的舊名稱（`*`、`?`、`[ ]`、單一個 `:`）本來就無法正常運作，現在由 lint 與 Generate 明確拒絕。
    **merge key**：`<<: *common` 現在把標記一起帶給主機（`literalBits` 沿用 YAML 解碼器的 merge 與 alias 語意，明確的 key 蓋過 merge 的；`TestLiteralTagSurvivesAMergeKey`、
    真實 Ansible 的 `TestRegression_ATaggedValueSharedByAMergeKeyIsNotEvaluatedAfterTheInventoryIsRegenerated`）。
    **殘留的限制（如實）**：(0) 沒有 typed provenance（D-a）：新增一個讀 host 值的函式，只靠上面的來源原語掃描與分類表被抓到；經由「呼叫另一個已分類的 reader 再把結果交出去」的間接路徑，掃描只看函式本身，不追蹤呼叫鏈；
    機械檢查「宣稱不交出值的類別（fail-closed、names-only、not-a-value、display、dial、snapshot、path）卻拼 `-e`」的偵測條件比分類宣稱窄：只在函式同時含字面 `-e`（或字面前綴 `key=` 的連接）並讀 Host 欄位選擇器或 `.Extra`／`.Annotations`／`.Vars` 索引時才算，另外偵測四個具名的 evaluated-sink 呼叫；
    以變數連接（例如 `binding.Input + "=" + address`）、經 map 索引讀 hostvars、經 helper、reflect 或串接組出 key 的形式看不到（獨立 review 把三個真正的 evaluated-sink 誤標成 display／path／lint／dial／names-only，守衛都沒有抓到）。
    反方向（標 evaluated-sink 卻沒呼叫 choke point）與未分類、過期的項目有效。所以「現存 tree 收斂」有逐一審查的證據，「新增的 reader 一定被擋」沒有；(0b) 日期形狀的主機名稱（例如 `2001-01-01`）與 base 一樣以未加引號的純量寫出，
    Ansible 的 YAML loader 把它讀成日期，整份 inventory 載入失敗（`ansible-inventory` 回空清單）；`EncodeKey` 對「單純名稱」維持與 base 逐 byte 相同，所以沒有處理這個形狀，entry 層白名單也接受它。
    這不是範本評估（沒有 marker），但「寫出的文字在每個 YAML loader 都讀回同一個字串」的說法不成立；追蹤在 follow-up；(0c) hosts.yml 含 error 類舊名稱（`host:22`、`*.example.com`、`web-[01:02]`）時，`pilot host decommission plan` 對每一台主機都被
    `inventory: refusing to generate, fix these first:` 拒絕（訊息指名主機並提示改名），要先在 hosts.yml 改名才能 plan 或退役任何主機；
    `ansible.builtin.include_vars` 載入的、由 `freeipa_roster_file`／`*_manifest_file` 指到的、從未被標記的檔案（例如 monitoring 的檔案）不在這個保證內；`-e` JSON 的 `__ansible_unsafe` 寫法沒有採用（D-b）；
    (1) snapshot 是 client 產生的（第 5 項）：client 在 snapshot 裡放什麼，deploy node 就讀到什麼，這個修正只涵蓋 session 內由 edit 寫入的值；
    (2) 連線變數本身的語意（`ansible_ssh_common_args` 的 ProxyCommand 是 ssh 執行的指令，不是範本）不在這次；key 位置的結構注入已處理（上面）。tag 之外的 YAML 結構（anchor 本身的內容、`x-common` 這類頂層 key）只在 merge 到 `hosts` 與 `vars` 時被讀；
    手寫在別處、再由別的機制載入的值不在這個保證內；
    (3) `changes --into` 的 git diff 會顯示 `!unsafe`，審核者看得到；審核者把標記拿掉再合併，就是授權那個範本（標記不是簽章）；
    (4) 舊版 pilot image 產生 `inventory.yml` 時會丟掉標記（它不認得 `!unsafe` 的 hosts.yml 欄位）：deploy node 的 pilot 與遠端 session 的 pilot 必須同版；
    (5) `value_env` 讀的是 deploy node container 的環境變數，值再經同一個 policy 存進檔案（標記），但「client 能指名讀哪個環境變數」是相鄰問題，另案；
    (6) 自動帶值（`autofillCrossRoleHostVars`、`persistAutoHostVarToGroupVars`）把 inventory 的值複製到 group_vars 時，以 Client trust 決定，所以字面的 `ansible_host` 不會被洗回未標記的範本。
    編碼依賴 ansible-core 的 `__ansible_unsafe` 與 `!unsafe` 語意（不是公開 API）；只對實測過的 series 成立，由啟動檢查與 CI 兩個 lane 監控。
    `pilot_repair_*` 以 `-e stage=<值>` 的 key=value 形式傳值（P3，本機專用，remote 不提供）。
