# Runbook：pilot-mcp 遠端存取

## 0. 目標

讓 Codex、Claude Code 等 coding agent 以一行 `pilot-mcp connect` 使用 deploy node 上的 pilot MCP：設定由
使用者電腦從 GitHub 取得，經 SSH 在 deploy node 上啟動一個 pilot-cli container 執行。設計見
[規格](../superpowers/specs/2026-10-30-pilot-mcp-remote-access-spec.md)。

## 0.5 目前有效的事實快照

| 項目 | 狀態 |
|---|---|
| 最新驗證 | 2026-10-30，tested commit `4ff4fc7`（tree `994e2354`），[evidence](../evidence/mcp-remote-access/2026-10-30-4ff4fc7.md) |
| 驗證 target | 拋棄式 vm-target（Ubuntu 24.04 golden），已刪除；inventory 只有 `all` 一台 host |
| 結果 | fixture `--check --diff` 對全新 VM 通過；fixture 冪等（第二次 `changed=0`）；E2E 4/4 PASS；`pilot-mcp doctor` 全部 pass；Claude Code `claude mcp get` 為 `✔ Connected` |
| 真實 deploy node | 尚未依本 runbook 設定（由操作者決定時機，規格 §16） |
| raw 模式（§5） | 預設關閉的 opt-in 模式（規格 D3、D9–D12）。2026-12-19，tested commit `5fe24cd`（tree `98a193c8`），[evidence](../evidence/mcp-remote-access/2026-12-19-5fe24cd.md)：拋棄式 vm-target（Ubuntu 24.04），image 內 ansible-core 2.19.15；E2E 5/5 PASS、`make mcp-remote-test` PASS、raw doctor 與最小 raw session 通過。撤銷、到期、`docker kill`／`docker stop`、啟動拒絕矩陣、舊 image 提示等失敗路徑是在前一個 candidate `b44a2b6d` 上實跑（兩者的差異只有文件、說明文字、註解與測試）。未涵蓋：image 內的 ansible-core 2.22、`ansible_unsupported` 在真實 image 上、AlmaLinux 與 become、真實 GitHub 設定來源、macOS 與 Codex 連線 |
| 外部 state | 每個環境的 `<env-root>/<env>/.vault/`：Ansible 用的 SSH key 與 `main.yaml` 等；MCP 以唯讀掛載，不讀寫 secret 值 |
| 對齊決定 | 不適用：本功能不是 Ansible 元件，沒有 spec §1 Targets table |

## 1. 為什麼

舊做法（直接 `ssh … docker run …`，把 deploy node 上一個設定目錄掛進 container）在設定改成「依環境分目錄、
workspace 只在 GitHub、`.vault` 與 `.pilot-data` 另外存放」後已無法使用，而且預設開啟 raw 指令與寫入權限。
新做法：
- 設定的版本來自 GitHub，每個 session 固定一個 commit。
- secret 留在 deploy node，以唯讀掛載提供。
- 預設只開放 observe 與 edit；raw（在受管主機上執行臨時指令）是需要簽章 grant 的 opt-in，見 §5。
- deploy node 上每個 session 只啟動一個 container。

## 2. Deploy node 設定（操作者）

持有這個帳號 SSH key 的人等同 deploy node 的 root（帳號在 `docker` group）。observe/edit 與環境的限制只來自
使用者端 profile（規格 §0 D5）。

1. 以包含 `pilot mcp remote` 的 commit build pilot-cli image，送到 deploy node：

   ```bash
   make pilot-cli-image PILOT_CLI_IMAGE=<repo>:<tag>
   docker save <repo>:<tag> -o <image-file>
   # 在 deploy node 上（root）：
   docker load -i <image-file>
   ```

   確認 image 支援遠端協定：

   ```bash
   docker run --rm --pull never --log-driver none --entrypoint /usr/local/bin/pilot <repo>:<tag> mcp remote version
   ```

   輸出應為 `{"protocol":"pilot-mcp-remote/v1",…}`。

2. 建立專用帳號，登記使用者的公鑰（每行前面加 `restrict`）。在 deploy node 上以 root 執行：

   ```bash
   useradd -m -s /bin/bash -G docker <mcp-account>
   install -d -m 0700 -o <mcp-account> -g <mcp-account> /home/<mcp-account>/.ssh
   printf 'restrict %s\n' '<public-key>' > /home/<mcp-account>/.ssh/authorized_keys
   chown <mcp-account>:<mcp-account> /home/<mcp-account>/.ssh/authorized_keys
   chmod 600 /home/<mcp-account>/.ssh/authorized_keys
   ```

   帳號的 login shell 必須相容 POSIX sh；shell 啟動檔不得輸出到 stdout，也不得讀取 stdin。

3. 既有的 `<env-root>/<env>/.vault/` 與 `<env-root>/<env>/.pilot-data/` 不需要搬動；不需要建立其他目錄。

撤銷某人的存取：刪掉他在 `authorized_keys` 的那一行。

## 3. 使用者端設定

1. 從 pilot repo build `pilot-mcp`（Linux 與 macOS 都可以）：

   ```bash
   go build -o <bin-dir>/pilot-mcp ./cmd/pilot-mcp
   ```

2. 在 `~/.ssh/config` 為 deploy node 設一個 alias（`User <mcp-account>`、`IdentityFile <key>`），並先 `ssh` 一次
   把 host key 存進 `known_hosts`。確認非互動 ssh 沒有輸出：

   ```bash
   ssh -T <ssh-alias> true | wc -c
   ```

   應為 `0`。

3. 寫 `~/.config/pilot-mcp/profiles.yaml`（權限 `600`），每個「環境 × mode」一個 profile：

   ```yaml
   version: 1
   profiles:
     <profile>:
       source:
         url: https://github.com/<org>/<config-repo>
         ref: main
         subdir: <env 目錄>
       target:
         ssh_host: <ssh-alias>
         env: <env>
         env_root: <env-root>
         image: <repo>:<tag>
       mode: observe
       timeouts:
         git_seconds: 60
         ssh_seconds: 15
   ```

   本機 git 必須能非互動讀取設定 repo（SSH key 已載入 ssh-agent，或 HTTPS 有 credential helper，例如 `gh`）。

4. 檢查：

   ```bash
   <bin-dir>/pilot-mcp doctor --profile <profile>
   ```

   六項（profile、git、snapshot、remote-version、session、mcp-tools）都應為 `pass`。

5. 加到 coding agent：

   ```bash
   claude mcp add --transport stdio --scope user <name> -- <bin-dir>/pilot-mcp connect --profile <profile> --image <repo>:<tag>
   claude mcp get <name>
   codex mcp add <name> -- <bin-dir>/pilot-mcp connect --profile <profile> --image <repo>:<tag>
   ```

   `claude mcp get` 應顯示 `✔ Connected`。Codex 要在 `~/.codex/config.toml` 的 `[mcp_servers.<name>]` 加
   `startup_timeout_sec = 90`。Crush 的設定格式見規格 §10（未實跑）。

## 4. Edit 變更送回 GitHub

edit profile（`mode: edit`）的 session 結束後，把變更寫進設定 repo 的乾淨 clone，自行審核、commit、開 PR：

```bash
<bin-dir>/pilot-mcp changes --profile <edit-profile> --into <clone>
```

（2026-10-30 的驗證以 E2E 測試呼叫同一個函式實跑；CLI 子指令本身沒有對 VM 實跑。）

vault、roster 密碼與 roster 本身都不能經 edit session 修改（規格 §8）：vault 由操作者在 deploy node 上維護，
roster 直接在設定 repo 送 PR。

## 5. raw 模式（opt-in，預設關閉）

raw 讓 coding agent 多一個工具 `pilot_diagnose_run`：在 grant 指定的受管主機上，以 inventory 設定的 Ansible 帳號
（有設 `ansible_become` 時以 become 執行）執行一條指令（Ansible `command` 模組：指令字串以「資料」交給 Ansible，在受管主機上以 `shlex.split` 切成 argv 直接 exec，沒有 shell，見 §5.1）。
**這個指令可以改變目標主機。** 沒有 grant 就沒有這個工具；observe 與 edit 的行為不受影響。設計見規格 D3、D9–D11、§8。

### 5.1 先讀這些限制

- 授權是 deploy node 上的檔案：核准者用 SSH key 對 grant 簽章，deploy node 以自己的 `ssh-keygen` 驗證。client 的 profile、
  旗標與 MCP 工具都不是授權。這擋的是 client、profile、旗標與工具自行升權，**擋不住持有 deploy node SSH key 的人**
  （他本來就能 `docker run` 掛載 `.vault` 與 `.pilot-data`，改 grant、改稽核、刪 claim）。要擋 key 持有者需要另一份規格。
- grant 只能啟動**一個** session（一次性）；有效期上限 12 小時；綁定環境、snapshot 的 `content_digest` 與主機清單。
  只能連 ssh 連線的 inventory 主機。每次呼叫都重新驗證。
- 稽核留在 deploy node，不存指令的輸出；指令只存遮蔽過、至多 512 位元組的摘要。**不要把秘密放在指令列**：遮蔽只涵蓋少數常見的形式；只以位置參數
  出現的秘密，以及 `-u user:pw`、`-pSECRET`、`key = value`（等號兩側有空白）、cookie 這類形式都認不出來，會留在摘要裡。
- 稽核與 claim 不會被程式刪除。可寫 `<env-root>/<env>/.pilot-data` 的人能竄改稽核，或刪掉 claim 在有效期內重放 grant。
- **`pilot_diagnose_run` 的 `command` 當成資料交給 Ansible，不會在 deploy node 上被評估**（client 的其他文字欄位同樣當成資料，edit 模式寫進 workspace 的值也是；不在保證內的部分見 spec §8.5 與 §16 第 28 項）：`ansible -a` 在 deploy node 上有自己的幾套文法（`key=value` 選項、
  `{…}` 的 JSON 物件、Jinja、反斜線跳脫、`#jinja2:` 標頭），所以 raw 不把 client 的字串交給 `-a`，而是交給一個固定形狀的
  JSON 引數 `{"_raw_params":{"__ansible_unsafe":"<指令字串>"}}`（`internal/diagnose.LiteralCommandArgs`，gate 的 `ModuleArgs` 是唯一的出口）：
  Ansible 把它讀成資料，不套用上述任何一套文法。實際效果：
  - `docker ps --format '{{.Names}}'` 照寫就能用，`{{ }}`、`{% %}`、`{# #}`、`#jinja2:`、`\x7b` 都是字面文字。
  - 指令由受管主機的 `command` 模組用 `shlex.split` 切成 argv（引號可以把字組在一起）後直接 exec，**沒有 shell**：`|`、`>`、`;`、`&&`、
    `$(…)`、反引號與萬用字元都不會被解讀。
  - `chdir=`、`creates=`、`removes=`、`stdin=` 不再是選項，只是一般的引數文字；要換目錄請寫 `env -C <目錄> <指令>`。
  - **受管主機的 `command` 模組仍會展開引數裡的 `$NAME`、`${NAME}`、開頭的 `~` 與 `~user`（例如 `~root`）**（`expand_argument_vars` 的
    預設行為，依遠端帳號的環境變數與帳號資料庫），這是主機端的行為，不是 deploy node 上的；沒有設定的變數名稱、`$$`、`$(…)`、反引號、
    `~+`、不存在的使用者名稱與不在引數開頭的 `~` 都不動。
  - 只有這些會被拒絕：
    - 長度大於 16384 位元組、含 NUL、不是合法的 UTF-8：原因碼 `command_refused`，在寫 `call_start` 之前；agent 看到工具錯誤
      `raw_not_authorized`，訊息以 `command_refused: <too_long|nul|not_utf8>` 開頭並註明指令沒有執行；稽核寫 `call_denied`，沒有
      `call_start`。
    - 空字串或只有空白（Unicode 空白也算，例如 NBSP、U+2028、NEL）：**不是** `command_refused`。工具在進 gate 之前就以 `invalid_param`
      （訊息 `command must not be empty`）拒絕，不進 gate、不寫 `call_denied`，沒有任何稽核事件（session 的稽核目錄裡看不到這次呼叫）；
      gate 的 `empty` kind 只有直接呼叫 rawgrant 套件時才會出現，經 MCP 工具到不了。
  - **指令沒有啟動的結局是 `unknown`，不是成功**：`command` 模組把切出來的第一個詞當成程式去啟動；找不到或不能執行時（例如沿用舊習慣寫
    `chdir=/tmp pwd`、`stdin=… cat`，或把指令寫成 JSON 物件的形式：這些現在只是一般的引數文字，第一個詞不是程式），指令根本沒有執行。這不是
    被拒絕（沒有工具錯誤），回應是 `failed: true`、`command_start_failed: true`、`rc_known: false`、`outcome: "unknown"`；`launcher_rc` 是啟動器回報的代碼
    （例如 2），`message` 是 Ansible 的說明（例如 `Error executing command.`）。**`rc_known` 為 `false` 時 `rc` 欄位不可信**：工具填 0，不代表指令
    成功；先看 `command_start_failed` 與 `outcome`。稽核的 `call_end` 是 `outcome: unknown`、`rc_known: false`、`error_kind: module_failed`。
  - 若 Ansible 的執行環境（例如自製 image 的 `ENV`）設了 `_ANSIBLE_TEMPLAR_UNTRUSTED_TEMPLATE_BEHAVIOR=error`，含 `{{` 的指令會因為
    「不受信任的範本」而失敗（fail closed：工具回應沒有 rc，不是被主機執行過的結果），不含它的指令照常執行；沒有設時含 `{{` 的指令照字面執行。
    這是在本機 ansible-core 2.19.2 與 2.22.1 觀察到的行為（`TestRawRunCommandTextIsNeverReadByTheDeployNode` 鎖住），不是在 vm-target 驗證過的。
- **只支援實測過的 ansible-core series**：上面這個編碼（unsafe 標記與 JSON 文法）只在規格 §8.5 列的 series 驗證過。
  支援的 ansible-core series（`internal/ansible.SupportedSeries`）：`2.19`、`2.22`。session 啟動時以 deploy node 的 `ansible --version` 確認；不在清單內
  或讀不到版本就拒絕啟動（`ansible_unsupported`，稽核 `session_denied`，grant 不會被用掉）。
- **client 的文字一律是資料（2026-12-20）**：不只 raw 的 `command`：observe 工具 `pilot_diagnose_logs`、`pilot_diagnose_security_logs`、`pilot_diagnose_metrics` 的 query 類參數與本機的
  `pilot mcp serve --enable-diagnose-raw` 也都以字面資料交給 Ansible（`diagnose.StepModuleArgs`；curl 類查詢用 argv，逐位元組送給 curl），正式的 runner 在啟動 Ansible 之前斷言這一點。
  行為變更：logs 的 `line_format`/`label_format` 等含 `{{` 的 LogQL 現在可用；查詢文字裡的 `$VAR` 不再在主機上展開；大於 16384 位元組或含 NUL 的查詢與指令以 `invalid_param` 拒絕；
  本機 raw 不再處理 Jinja、`chdir=`、`stdin=` 與 JSON 參數，而且 `--enable-diagnose-raw` 在 deploy node 的 ansible-core 不是支援的 series（或讀不到版本）時拒絕啟動。
- **edit 模式存進 workspace 的值是資料，不是範本（issue #633；決定由 Root 先採保守預設，D-a～D-d 已由維護者於 PR #638 留言確認，2026-12-21；typed provenance 的 follow-up 是 issue #644）**：遠端 edit session 經 `pilot_edit_apply` 寫進 `hosts.yml`、group_vars、host_vars、
  `internal-endpoints.yaml`、`freeipa-dns.yaml` 的自由文字，只要可能是範本（含 `{`，或以 `#` 開頭），就存成 `!unsafe` 字面值，deploy node 的 Ansible 不會評估它；
  合法的值（位址、使用者、路徑、布林、數字、清單）逐 byte 與以前相同、沒有標記。plan 與 apply 的 `warnings` 會說哪個檔案的哪個欄位被存成字面值。
  你會看到的：(1) `pilot deploy` 的 preflight 讀到範本形狀的字面值時，訊息說它是 `!unsafe` 字面值、Ansible 當文字、不評估；真的需要範本引用（例如 `{{ vault_x }}`）的值請在本機用 `pilot edit` 寫，
  遠端 session 寫不出範本引用；(2) `pilot deploy` 以 `-e key=value` 傳 provider 位址、或自動把位址補進 FreeIPA roster 時，範本形狀的 `ansible_host` 字面值會被拒絕（訊息指名主機與欄位，不印值），不會被洗回範本；
  (2a) 遠端 session 新增的主機名稱、變數名稱、annotation key、role 名稱與 group_vars 檔名只接受純 ASCII 的英數字與 `_`、`-`、`.`（新變數名稱是 Ansible 識別字），其餘在 plan 與 apply 一律被拒絕、訊息不重複輸入的內容；
  workspace 裡**既有**的舊名稱（例如 `web 1`、`web@1`、`fe80::1`）不受影響，仍可由 `pilot inventory generate` 寫出，`pilot inventory lint` 對 Ansible 會讀錯的名稱（`*`、`?`、`[ ]`、單一個 `:`）報 error、對其他不單純的名稱報 warning 並說怎麼改；
  error 類舊名稱（`host:22`、`*.example.com`、`web-[01:02]`）會讓 `pilot inventory generate`、deploy 與 `pilot host decommission plan` 對**每一台**主機都被拒絕（訊息指名主機並提示改名）：要先在 hosts.yml 改名，才能 plan 或退役任何主機；日期形狀的名稱（例如 `2001-01-01`）以未加引號的純量寫出，Ansible 會把它讀成日期、整份 inventory 載入失敗，請不要使用這種名稱；
  (2b) `pilot host decommission` 與 NFS roster 自動補項目：`ipa_client_fqdn`、`freeipa_roster_file`、`group_vars/freeipa.yml` 的 `freeipa_domain` 若是範本形狀的 `!unsafe` 字面值，plan／apply 被拒絕並指名檔案與欄位（不印值），沒有範本形狀的值被寫進 roster（只有 `pilot deploy` 的 freeipa-client roster 自動補完這條路徑：roster 還是舊 schema 時，deploy 的前置步驟會先自動升級它並留下 `.bak` 與 lock 檔，之後才拒絕，這是既有行為，與拒絕無關；`freeipa_domain` 與 NFS 路徑拒絕時 roster 前後相同）；
  明確設定的 `ipa_client_fqdn` 不是 canonical FQDN 時也被拒絕；操作者自己寫、沒有標記的範本形狀 `freeipa_domain`，以及含底線或其他非 DNS 名稱字元的 domain，現在也被拒絕（原本會被寫進 roster 名稱）；
(3) `pilot_edit_inspect` 的 group_vars 照常顯示這類值（遮蔽規則與一般字串相同）；
  (4) `changes --into` 的 git diff 會顯示 `!unsafe`，審核時看得到：把標記拿掉再合併等於授權那個範本（標記不是簽章）。
  **這個保證不涵蓋**：沒有 typed provenance（每個值帶來源標記，另開 follow-up）所以新增的讀值程式靠掃描與分類表被抓到、被 `freeipa_roster_file`／`*_manifest_file` 指到的從未標記的檔案（例如 monitoring 的）、`-e` JSON 的 `__ansible_unsafe` 寫法（沒有採用）、審核者把標記拿掉再合併、client 自己產生的 snapshot（規格 §16 第 5 項）、連線變數本身的語意（例如 `ansible_ssh_common_args` 的 ProxyCommand 是 ssh 會執行的指令，不是範本）、
  `value_env` 讀 deploy node container 的環境變數（相鄰問題）；deploy node 與遠端 session 的 pilot image 必須同版，舊版 image 產生 `inventory.yml` 時會丟掉標記。
  `monitoring/targets.yml` 與 `scrape-profiles.yml` 由 playbook 以 `from_yaml` 讀，不標記。本機 `pilot edit` 與本機 `pilot mcp serve --allow-write` 寫操作者自己的值，不標記，但不會解除已經存在的標記。
  完整的決定（D1–D4）與限制見規格 §16 第 28 項。
  編碼依賴 ansible-core 的 `__ansible_unsafe` 語意（不是公開 API），只對上面列的 series 成立；`_ANSIBLE_TEMPLAR_UNTRUSTED_TEMPLATE_BEHAVIOR=error` 之類的收緊設定會讓任何仍含範本的輸入 fail closed。
- **回應裡的 `message` 是 Ansible 的原文（已知限制）**：`error` 欄位在整次 Ansible 失敗時只帶封閉的 kind（`request_cancelled`、`timeout`、
  `unreachable`、`run_error`、`no_result`、`module_failed`）與一句固定說明；但主機連不上或模組失敗時，`message` 欄位（模組失敗或指令無法啟動時，
  `error` 重複同一段文字）是 Ansible 回報的 `msg` 原文，可能含 ssh 傳輸層的錯誤文字，其中可能有 deploy node 上的路徑（例如 known_hosts 或金鑰檔的路徑）。
  client 是持有已簽 grant 的授權操作者，風險低，不在本次變更內處理。
- 不拒絕 `ansible_host` 指向 deploy node 本身的 ssh 主機（例如 `127.0.0.1`）：簽 grant 前請核對 inventory 的主機位址。`content_digest` 只證明 snapshot 的內容沒變，不代表其中的連線設定安全：
  請一併檢視這些主機的 `ansible_host`、`ansible_ssh_common_args`、`ansible_ssh_executable` 等連線變數（`ProxyCommand` 之類的設定會在 deploy node 上執行）。

### 5.2 一次性設定：核准者的 key 與 deploy node 上的目錄

核准者（不一定是使用 agent 的人）在自己的電腦產生一把專用的簽章 key，私鑰留在核准者手上，不放上 deploy node：

```bash
ssh-keygen -t ed25519 -C <principal> -f <approver-key>
```

`<principal>` 是 `allowed_signers` 裡的名稱（`^[A-Za-z0-9._@+-]{1,128}$`，不以 `-` 開頭）；grant 會指名它。

在 deploy node 上以 **root** 建立目錄與 `allowed_signers`（root 擁有、目錄 0755、檔案 0644：container 以 `--cap-drop ALL`
執行，讀不到「非 root 擁有、0600」的檔案；group 或 other 可寫的檔案一律被拒絕）：

```bash
install -d -m 0755 -o root -g root <env-root>/<env>/.vault/mcp-raw <env-root>/<env>/.vault/mcp-raw/grants
printf '%s namespaces="pilot-mcp-raw-grant" %s\n' '<principal>' '<key-type> <public-key>' \
  > <env-root>/<env>/.vault/mcp-raw/allowed_signers
chown root:root <env-root>/<env>/.vault/mcp-raw/allowed_signers
chmod 0644 <env-root>/<env>/.vault/mcp-raw/allowed_signers
```

`<key-type> <public-key>` 是核准者公鑰檔（`<approver-key>.pub`）的前兩欄（例如 `ssh-ed25519 AAAA…`），由核准者交給 root。每行三欄：
名稱、`namespaces="pilot-mcp-raw-grant"`、key type 與公鑰；namespaces 限制讓這把 key 的簽章只對 raw grant 有效。

`allowed_signers` 不存在或是空的，raw 一律是 `raw_not_configured`。每個環境各自一份。

### 5.3 核准一個 session（每次都要做）

1. 取得這個 profile 現在對應的 `content_digest`（grant 綁定這個值；raw profile 建議 `source.ref` 寫完整 SHA，這樣核准的內容就是
   啟動時的內容；branch 前進之後舊 grant 會是 `content_digest_mismatch`）：

   ```bash
   <bin-dir>/pilot-mcp doctor --profile <raw-profile> --json | jq -r .content_digest
   ```

   raw profile 的 doctor 只做 profile、git、snapshot、remote-version、raw-mode 五步，不開 session，所以不會用掉 grant。

2. 寫 grant（核准者的電腦）。`hosts` 是 inventory 裡的精確主機名稱（區分大小寫），至多 32 台；有效期上限 12 小時，建議越短越好；
   `reason` 必填、至多 200 字元：

   ```bash
   id=$(openssl rand -hex 16)
   now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
   until=$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)
   jq -nc --arg id "$id" --arg env <env> --arg principal <principal> --arg host <host> \
     --arg digest <content-digest> --arg nb "$now" --arg na "$until" --arg reason '<為什麼需要>' \
     '{schema:"pilot-mcp-raw-grant/v1", id:$id, env:$env, principal:$principal, hosts:[$host],
       content_digest:$digest, not_before:$nb, not_after:$na, reason:$reason}' > "$id.json"
   ```

   時間只接受 `2006-01-02T15:04:05Z` 這種 UTC 整秒；多台主機把 `hosts:[$host]` 改成清單。grant 檔至多 16 KiB，不接受未知欄位。
   grant 沒有 commit 欄位：授權綁定的是 `content_digest`，寫了 `commit_sha` 的 grant 與其他未知欄位一樣以 `grant_invalid` 拒絕。

3. 簽章（簽的是 grant 檔案的位元組，之後不能再改它）：

   ```bash
   ssh-keygen -Y sign -f <approver-key> -n pilot-mcp-raw-grant "$id.json"
   ```

   產生 `"$id.json.sig"`。namespace 必須是 `pilot-mcp-raw-grant`。

4. 安裝到 deploy node（root；先 grant、再簽章）。檔案必須是 root 擁有、0644：

   ```bash
   ssh <admin-ssh-alias> 'umask 022 && cat > <env-root>/<env>/.vault/mcp-raw/grants/'"$id"'.json' < "$id.json"
   ssh <admin-ssh-alias> 'umask 022 && cat > <env-root>/<env>/.vault/mcp-raw/grants/'"$id"'.json.sig' < "$id.json.sig"
   ssh <admin-ssh-alias> 'stat -c "%U:%G %a %n" <env-root>/<env>/.vault/mcp-raw/grants/'"$id"'.json*'
   ```

   `<admin-ssh-alias>` 是能以 root 登入 deploy node 的 alias（不是給 agent 用的 `<ssh-alias>`）。`stat` 應顯示 `root:root 644`。
   把 `$id` 交給要啟動 session 的人。

### 5.4 啟用：raw profile 與 agent 設定

raw profile（`mode: raw`；profile 只是「要求」raw，不授權任何事）：

```yaml
    <profile>-raw:
      source:
        url: https://github.com/<org>/<config-repo>
        ref: <完整 40 位 commit SHA>
        subdir: <env 目錄>
      target:
        ssh_host: <ssh-alias>
        env: <env>
        env_root: <env-root>
        image: <repo>:<tag>
      mode: raw
```

grant id 不寫在 profile 裡，由 `--raw-grant` 給。`mode: raw` 的 profile 沒有 `--raw-grant`、或其他 mode 的 profile 帶了 `--raw-grant`，
`pilot-mcp` 都以 `PROFILE_INVALID`（結束碼 2）拒絕，而且在 Git 與 SSH 之前：

```bash
<bin-dir>/pilot-mcp connect --profile <profile>-raw --raw-grant <id>
claude mcp add --transport stdio --scope local <name>-raw -- <bin-dir>/pilot-mcp connect --profile <profile>-raw --raw-grant <id>
```

**一個 grant 只能用一次**：`connect` 每次啟動都會用 grant 開一個 session，建立 claim 的那一刻 grant 就用掉了，之後同一個 grant 一律
`grant_already_used`，不會自動重試。因此：

- **不要**在實際使用之前先跑會連線的健康檢查（例如 `claude mcp get`）：它們啟動 MCP server，會用掉 grant。要先確認環境，
  用 `pilot-mcp doctor --profile <profile>-raw`（不用掉 grant）。
- agent 在啟動、重新載入設定或斷線重連時可能重新啟動 MCP server；第一次之後的重啟都會失敗。只在需要 raw 的那一次工作才把
  raw 的 agent 設定加進去，用完就移除（`claude mcp remove <name>-raw`），下次再核准新的 grant。
- `pilot-mcp sessions --profile <profile>-raw` 會在這個 session 那一行列出 `raw-grant <id>`。

`pilot_diagnose_run` 的 `host` 必須是 grant 裡的精確主機名稱，而且只有 ssh 連線的 inventory 主機可用（`ansible_connection` 未設、
`ssh` 或 `ansible.builtin.ssh`）。單次指令最多 20 秒；session 與指令都不會超過 grant 的結束時間。
指令逾時、client 中斷或 session 結束，只代表 controller 不再等待結果：受管主機上的程序不保證被終止，稽核的 `timeout`／`interrupted` 也不代表指令已停止；
有副作用的指令（寫檔、重啟服務）請在主機上確認實際狀態。

### 5.5 撤銷與到期

每次呼叫都重新讀取 `allowed_signers`、grant、簽章與 claim，所以撤銷在**下一次呼叫**生效（已經在執行的指令不會被中止）：

```bash
# 撤銷這個 grant：刪掉它與簽章 → 下一次呼叫是 grant_not_found
ssh <admin-ssh-alias> 'rm -f <env-root>/<env>/.vault/mcp-raw/grants/<id>.json <env-root>/<env>/.vault/mcp-raw/grants/<id>.json.sig'
```

撤銷某個核准者：用編輯器刪掉 `<env-root>/<env>/.vault/mcp-raw/allowed_signers` 裡他的那一行。檔案裡還有其他核准者時，他簽過的所有 grant
下一次呼叫都是 `signature_invalid`（key 不在清單）；那一行是檔案裡唯一的一行、刪完檔案就空了，則是 `raw_not_configured`（連其他人簽的 grant
也一併失效）。grant 到期（`not_after`）時 session 自行結束，稽核的 `session_end` 原因是 `max_duration`。

要立刻中止一個正在跑的 session：在 deploy node 上 `docker ps` 找到用該 image 啟動的 container，`docker stop <container>`。
若這時有一個呼叫正在執行，gate 最多等它 10 秒才結束；`docker stop` 預設也只等 10 秒，之後 container 會被強制終止，所以這種情況
通常**沒有 `session_end`**，那個呼叫有 `call_start` 而沒有 `call_end`（指令可能已經執行，見 §5.9）。

### 5.6 查稽核

稽核在 deploy node：`<env-root>/<env>/.pilot-data/mcp/audit/raw/<session-id>/`，每個事件一個檔案 `<seq:06d>-<event>.json`
（目錄 0700、檔案 0600，由 root 讀取）。claim 在 `<env-root>/<env>/.pilot-data/mcp/raw-claims/<grant-id>.json`。事件有
`session_start`、`session_denied`、`grant_claimed`、`call_denied`、`call_start`、`call_end`、`session_end`，schema 是
`pilot-mcp-raw-audit/v1`。被拒絕的啟動也會留下一個含 `session_denied` 的目錄。

```bash
cd <env-root>/<env>/.pilot-data/mcp/audit/raw
ls                                    # 每個 session 一個目錄
ls <session-id>
# 一個 session 發生了什麼（時間序）
jq -c '{seq, event, time, call_id, host: .target.host, outcome: .result.outcome, rc: .result.rc, reason, command: .command.summary}' <session-id>/*.json
# 哪個 grant、誰核准、什麼時候結束
jq -c 'select(.event=="session_start") | {session_id, grant: .grant.id, principal: .grant.principal, signer_fp: .grant.signer_fp, not_after: .grant.not_after, commit_sha, content_digest}' <session-id>/*.json
# 有 call_start 卻沒有 call_end 的呼叫（可能已執行、結果不明）
jq -s '[.[] | select(.event=="call_start" or .event=="call_end")] | group_by(.call_id) | map(select(length==1)) | map(.[0] | {call_id, host: .target.host, time, command: .command.summary})' <session-id>/*.json
# 某個 grant 用在哪個 session
jq . <env-root>/<env>/.pilot-data/mcp/raw-claims/<grant-id>.json
```

稽核記錄的是：誰（grant 的 principal 與簽章者指紋）、哪個 snapshot（`commit_sha`、`content_digest`）、哪台主機（名稱、解析出的位址、
連線方式、inventory 設定的 remote user 與 become）、什麼指令（遮蔽過的摘要、原始位元組數、argc）、結果（`outcome`、`rc`、耗時、stdout 與
stderr 的位元組數，**沒有內容**）。`client.user` 與 `mcp_client` 是 client 的聲明（`verified` 一律 `false`）。

指令摘要會遮蔽 `password=…`、`--token …` 這類選項與賦值、Authorization/Bearer/Basic 憑證、URL 內的帳密與 PEM；遮蔽處是
`[REDACTED]`，`redacted` 為 `true`；超過 512 位元組標 `truncated`。**位置參數的秘密不會被認出**，`-u user:pw`、`-pSECRET`、`key = value`（等號兩側有空白）、cookie 這類形式也一樣。
摘要的切詞只是顯示用的近似：deploy node 的 `rawgrant.Summarize` 用 Go 實作的 POSIX shell 引號規則，受管主機的 `command` 模組用 Python 的
`shlex.split`，兩者對雙引號內的 `\$` 與 `` \` `` 的處理不同（前者去掉反斜線，後者保留），所以摘要裡的某個詞（與 `argc`）可能和主機實際收到的 argv
不完全相同。稽核可以用來追溯「什麼時候對哪台主機執行了什麼樣的指令」，不是主機收到的 argv 的精確記錄。

### 5.7 保留與存取權限

- 稽核與 claim 不會被程式清除，保留到操作者手動刪除；保存多久由操作者決定。
- 稽核目錄與檔案是 root 建立的（0700／0600）；只有能讀 `.pilot-data` 的人（deploy node 的 root、docker group 成員）看得到。
- **刪除 claim 會讓同一個 grant 在有效期內重新可用。** 要清理舊紀錄時，先確認 grant 已過 `not_after`，或同時刪掉 grant 與簽章
  （§5.5）；只刪 claim 不刪 grant 等於重新核准。

### 5.8 原因碼

拒絕有穩定的原因碼：啟動時在 stderr 是 `pilot-mcp: REMOTE_REJECTED: RAW_NOT_AUTHORIZED: <原因碼>: <說明>`（結束碼 6）；session 之後每次呼叫
被拒絕是 agent 看到的工具錯誤 `raw_not_authorized`（訊息以原因碼開頭，並註明指令沒有執行）；稽核的 `reason` 欄位是同一組。

| 原因碼 | 什麼時候 | 怎麼處理 |
|---|---|---|
| `raw_not_configured` | `.vault/mcp-raw/` 或 `allowed_signers` 不存在、不是真正的目錄或一般檔案、或是空的 | 完成 §5.2 |
| `grant_not_found` | grant 或簽章檔不存在（或 `grants/` 不存在） | 確認 id；§5.3 第 4 步安裝兩個檔案；是否已被撤銷（§5.5） |
| `grant_invalid` | grant 不符 schema 或值域（未知欄位、重複 key、不是字串、id 與檔名不一致、檔案過大、symlink、group 或 other 可寫等） | 重新寫 grant 並重簽；檔案權限改 root:root 0644 |
| `signature_invalid` | 簽章不成立：key 不在 `allowed_signers`、namespace 不是 `pilot-mcp-raw-grant`、grant 簽完後被改過、簽章檔損毀 | 重簽（`-n pilot-mcp-raw-grant`）；確認簽章者的公鑰在 `allowed_signers` |
| `principal_not_listed` | 簽章者的 key 有列在 `allowed_signers`，但不是以 grant 的 `principal` 這個名稱（`*` 與 pattern 行也不算） | 讓 grant 的 `principal` 與 `allowed_signers` 的名稱字面相同 |
| `grant_not_yet_valid` | 現在早於 `not_before` | 等到 `not_before`，或重寫 grant |
| `grant_expired` | 現在不早於 `not_after` | 核准新的 grant（新的 id） |
| `grant_window_too_long` | `not_after` 減 `not_before` 超過 12 小時 | 縮短有效期（上限 12 小時）後重簽 |
| `env_mismatch` | grant 的 `env` 不是這個 session 的環境 | 為正確的環境寫 grant |
| `content_digest_mismatch` | grant 核准的 snapshot 與這次 session 的不同（內容變了：commit 前進帶來變更、設定檔被改；只有 commit 前進、內容相同不算） | 重新取得 `content_digest`（§5.3 第 1 步）並重簽；profile 的 `source.ref` 建議釘完整 SHA |
| `host_not_in_inventory` | grant 的主機（啟動時）或被呼叫的主機不是這個 session inventory 內的單一主機，或 inventory 無法解析 | 對照 `hosts.yml` 的主機名稱（精確、區分大小寫） |
| `grant_already_used` | 這個 grant 已經啟動過 session（claim 已存在；訊息盡量帶原 session id）。agent 的健康檢查或重連也會造成 | 核准新的 grant；見 §5.4 的提醒 |
| `claim_mismatch` | 呼叫時，這個 session 的 claim 不存在、讀不到、屬於別的 session，或磁碟上的 grant 不是 claim 記下的那一份 | 結束 session；查 `.pilot-data/mcp/raw-claims/` 是否被動過；核准新的 grant |
| `host_not_granted` | 被呼叫的主機不在 grant 的 `hosts`（精確比對，包括大小寫） | 呼叫 grant 裡的主機，或核准包含它的新 grant |
| `connection_not_ssh` | 該主機的 `ansible_connection` 不是 ssh（`local`、`docker`、模板等） | raw 只用於 ssh 連線的受管主機 |
| `verifier_unavailable` | deploy node 的 image 內 `ssh-keygen` 不存在、無法執行、逾時（10 秒）或被中止，答案未知所以拒絕 | 確認 image 內有 `/usr/bin/ssh-keygen`；稍後重試（新的 grant 不需要，因為 claim 尚未建立）；換有 `openssh-client` 的 image |
| `ansible_unsupported` | deploy node 的 `ansible --version` 讀不到、沒有 ansible-core 版本，或 series 不在支援清單內（`2.19`、`2.22`）。只在啟動時出現；claim 尚未建立，grant 不會被用掉 | 在 deploy node 上確認 image 內的 ansible-core：`docker run --rm --pull never --log-driver none --entrypoint ansible <repo>:<tag> --version`（第一行是 `ansible [core X.Y.Z]`）；換用支援 series 的 image，不要改 grant |
| `command_refused` | 呼叫的指令字串無法當成一個字面的模組引數交給 Ansible：長度大於 16384 位元組（`too_long`）、含 NUL（`nul`）、不是合法的 UTF-8（`not_utf8`）。只出現在呼叫的工具錯誤與稽核的 `call_denied`；指令沒有執行。含 `{{` 等 Jinja 語法的指令**不會**被拒絕，它們照字面執行。空字串或只有空白不在這裡：工具在進 gate 之前以 `invalid_param` 拒絕，不進 gate、不寫 `call_denied`，沒有任何稽核事件（gate 的 `empty` kind 只有直接呼叫 rawgrant 時才會出現） | 修改指令；不需要新的 grant |
| `claim_failed` | claim 建立失敗，而且不是因為已被使用（例如 `.pilot-data/mcp/raw-claims/` 寫不進去）。只出現在稽核的 `session_denied`；終端機上是 `RUNTIME_ERROR` | 修好 `.pilot-data` 的權限或空間；grant 在 claim 建立前不會被用掉 |

另外兩個工具錯誤不是 grant 的問題：`recording_failed`（`call_start` 寫不進稽核，指令**沒有**執行）與回應裡的 `audit_status: incomplete`
（指令**已經**執行，但 `call_end` 沒寫進去，`audit_error` 說明原因）。稽核或 claim 寫不進去不會被當成授權：啟動時是 `RUNTIME_ERROR`、不送 ready。

### 5.9 session 中斷之後怎麼追溯

- 沒有 `session_end`：session 沒有正常結束（container 被殺、deploy node 當機、ssh 被切斷後 container 仍在等）。
- 有 `call_start` 沒有 `call_end`：指令**可能已經在主機上執行**，結果不明。到該主機的 `journalctl`／`auth.log` 與 `last` 查那個時間點
  附近的活動（稽核有 `time`、`host`、`resolved_addr` 與指令摘要）。
- `seq` 有缺口：那個序號的事件寫入失敗（寫到一半的檔案被移除，序號不重用）。
- grant 已用掉（claim 存在），即使 session 啟動後馬上失敗：要再開一個 raw session 必須核准新的 grant。
- 授權與執行之間有幾秒的窗口：已通過驗證的指令，若在它真正啟動之前 grant 被撤銷，仍會執行（期限是 grant 的結束時間，單次至多 20 秒）；
  下一次呼叫才保證被拒絕。這個指令仍有 `call_start`。

### 5.10 doctor 與舊 image

`pilot-mcp doctor --profile <profile>-raw` 對 raw profile 不開 session、不列工具（一次性的 grant 不能被健康檢查用掉）：只檢查 profile、
git、snapshot（detail 列出 `content_digest`）、remote-version，以及 `raw-mode`（image 回報的 `modes` 要含 `raw`）。observe 與 edit 的
doctor 仍是六步，不變。

deploy node 的 image 若在 raw 模式之前 build（沒有 `modes`、不認得 `--mode raw`）：doctor 的 `raw-mode` 步驟失敗；直接 `connect` 時
是 `REMOTE_REJECTED: COMMAND_INVALID`，訊息提示「image 可能不支援 raw 模式，請跑 `pilot-mcp doctor`」，而且不會建立 claim、不會用掉 grant。
重新 build 並載入 image（§2 第 1 步）；確認：

```bash
docker run --rm --pull never --log-driver none --entrypoint /usr/local/bin/pilot <repo>:<tag> mcp remote version
```

輸出的 `modes` 應含 `"raw"`。

## 6. 疑難排解

`pilot-mcp` 在 stderr 印一行 `pilot-mcp: <CODE>: <訊息>`，結束碼見規格 §11。

| code | 常見原因 |
|---|---|
| `GIT_AUTH_REQUIRED` | 本機 git 無法非互動取得設定 repo：ssh-agent 沒載入 key、HTTPS 沒有 credential helper（`gh` 找不到自己的設定目錄時也會如此） |
| `SSH_FAILED` | host key 不在 `known_hosts`、key 不對、連不到 deploy node |
| `DOCKER_FAILED` | deploy node 上沒有該 image tag，或帳號不在 `docker` group |
| `REMOTE_RUNTIME`（提示 image 太舊） | image 的 pilot 沒有 `mcp remote`；重新 build 並載入 image |
| `REMOTE_REJECTED: ENV_MISMATCH` | profile 的 `env` 與設定裡主機的 `env` 不同 |
| `REMOTE_REJECTED: SECRET_POLICY_VIOLATION` | 設定的 `group_vars`/`host_vars` 有明文 secret（訊息只列檔案、欄位與行號） |
| `REMOTE_REJECTED: PATH_OUT_OF_SCOPE` | 設定裡有字面路徑指向 `/pilot/vault`、`/pilot/data` 或 `/tmp/pilot-mcp`；改用 `/pilot/config/...` |
| `PROFILE_INVALID`（raw） | `mode: raw` 的 profile 沒有 `--raw-grant`、其他 mode 的 profile 帶了 `--raw-grant`，或 grant id 不是 32 個小寫 hex；在 Git 與 SSH 之前就拒絕 |
| `REMOTE_REJECTED: RAW_NOT_AUTHORIZED: <原因碼>` | deploy node 不授權這個 raw session；原因碼與處理方式見 §5.8 |
| `REMOTE_REJECTED: RAW_NOT_AUTHORIZED: ansible_unsupported` | deploy node 的 ansible-core 不是支援的 series，或讀不到版本；見 §5.8。grant 沒有被用掉，換 image 後可以用同一個 grant |
| 工具錯誤 `raw_not_authorized`，訊息以 `command_refused` 開頭（指令沒有執行） | 指令長度大於 16384 位元組、含 NUL 或不是合法的 UTF-8；訊息的第二段（`too_long`、`nul`、`not_utf8`）說是哪一種；見 §5.1 |
| 回應 `failed: true`、`command_start_failed: true`、`rc_known: false`、`outcome: "unknown"`（不是工具錯誤） | 指令沒有啟動：切出來的第一個詞在受管主機上不是可以執行的程式（常見：沿用 `chdir=…`、`stdin=…` 這類 `key=value` 寫法，或把指令寫成 JSON 物件；它們現在是一般的引數文字）。這不是成功：`rc_known` 為 `false` 時 `rc` 欄位不可信（工具填 0），要看 `command_start_failed`、`launcher_rc` 與 `message`；要換目錄寫 `env -C <目錄> <指令>`；見 §5.1 |
| 工具錯誤 `invalid_param`，訊息 `command must not be empty`（指令沒有執行） | 指令是空字串或只有空白：工具在進 gate 之前就拒絕（不進 gate，不是 `command_refused`），沒有 `call_denied`，也沒有任何稽核事件；見 §5.1 |
| `REMOTE_REJECTED: COMMAND_INVALID`（raw，提示跑 doctor） | deploy node 的 image 不認得 raw 模式；見 §5.10 |
| `CHANGESET_CONFLICT` | `--into` 不是乾淨的最上層 clone、origin 不同、HEAD 在 base 之後改過同一個檔案，或新增的路徑在 clone 裡已經存在（目錄，或 macOS 上大小寫／Unicode 拼法不同的同名檔） |
| `CHANGESET_INVALID`（`changes`） | 修改後的設定會被下一個 session 拒絕（訊息列出 import 的 code 與檔案，包含沒被修改、但 image 升級後才被拒絕的檔案），或修改含只改大小寫的改名、目錄與檔案互換。這類修改帶不回：在設定 repo 修正或直接做，再用新的 edit session 重做 |

## 7. 測試

不用 Docker 的整合測試（本機 sshd）：

```bash
make mcp-remote-test
```

端對端（拋棄式 vm-target、真實 Docker 與 image）：

```bash
pilot vm-target up --name <vm> --memory 4096
pilot vm-target run --name <vm> playbooks/apply/docker-apply.yml -e target_group=all
pilot vm-target run --name <vm> playbooks/test/fixtures/mcp-remote-access-setup.yml -e @<fixture-vars.json>
PILOT_MCP_E2E=1 PILOT_MCP_E2E_SSH_CONFIG=<ssh-config> PILOT_MCP_E2E_SSH_HOST=<alias> \
  PILOT_MCP_E2E_ADMIN_HOST=<root-alias> PILOT_MCP_E2E_TARGET_IP=<vm-ip> \
  PILOT_MCP_E2E_ENV_ROOT=/srv/pilot-mcp-e2e/env PILOT_MCP_E2E_IMAGE=<repo>:<tag> \
  PILOT_MCP_E2E_IMAGE_ALIAS=<repo>:<tag2> PILOT_MCP_E2E_MANAGED_USER=mcp-managed \
  go test -count=1 -timeout 20m -run TestE2E ./internal/mcpclient
pilot vm-target down --name <vm>
```

`<fixture-vars.json>` 的欄位見 fixture 檔頭（image tarball、image tag、client 與 managed-host 的公鑰、managed-host
私鑰路徑），全部用測試值。

`TestE2E*` 在同一個 deploy node 重跑之前，要先清掉 `<env-root>/<env>/.pilot-data/mcp/sessions/`：`TestE2EEditChangesAndAStrandedSession`
刻意留下一個被切斷的 session，下一輪 observe 的測試會因為 `sessions` 目錄不為空而失敗。每次最好用全新的 node。

raw 模式的端對端（同一個 vm-target 與同一組環境變數；測試機需要 `ssh-keygen`，grant 由測試簽章，並以 `<root-alias>` 安裝到
deploy node 的 `.vault/mcp-raw/`，root 擁有、目錄 0755、檔案 0644，測試結束後移除）：

```bash
PILOT_MCP_E2E=1 PILOT_MCP_E2E_SSH_CONFIG=<ssh-config> PILOT_MCP_E2E_SSH_HOST=<alias> \
  PILOT_MCP_E2E_ADMIN_HOST=<root-alias> PILOT_MCP_E2E_TARGET_IP=<vm-ip> \
  PILOT_MCP_E2E_ENV_ROOT=/srv/pilot-mcp-e2e/env PILOT_MCP_E2E_IMAGE=<repo>:<tag> \
  PILOT_MCP_E2E_IMAGE_ALIAS=<repo>:<tag2> PILOT_MCP_E2E_MANAGED_USER=mcp-managed \
  go test -count=1 -timeout 20m -run TestE2ERawSessionOnTheRealImage ./internal/mcpclient
```

它檢查：raw doctor（不用掉 grant）、`pilot_diagnose_run` 的三種結局（結束碼 0、非 0、逾時）、不在 grant 內的主機被拒絕、deploy node 上的稽核
事件序列與 claim，以及同一個 grant 第二次使用被拒絕。程式內的規則、原因碼與常數由 `internal/mcpremote/rawgrant/docs_consistency_test.go`
與本檔、規格逐項對照（`go test -count=1 -run TestDocsStateTheRawConstantsTheCodeEnforces ./internal/mcpremote/rawgrant`）。
