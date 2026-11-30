# Pilot Remote VM Target：SSH Worker + ProxyJump — 實作規格

> **文件狀態：可開始實作（2026-11-26 修訂）**
> **設計基準：** `main@d6146db8`（本檔引用的程式碼位置都在這個 commit 核對過）。
> **本檔位置：** `docs/superpowers/specs/2026-11-26-remote-vm-target-spec.md`（2026-11-26 自 `docs/tmp/` 移入）。
> **範圍：** `pilot vm-target` 的 VM 改在一台遠端 KVM Host 上建立；Ansible、`pilot verify`、evidence 仍在本機執行，經 SSH ProxyJump 連進遠端 libvirt NAT 內的 guest。
> **工作項目：** §7 只列 coding agent 能獨立完成的工作。需要使用者授權或操作的事列在 §2，不是工作項目。
> **名稱：** 依本規格新增、會進 Git 的檔案（runbook、evidence、範例設定、測試 fixture）只能用佔位符（`<kvm-alias>`、`<worker-user>`、`<remote-id>`）或測試用假值，不得寫入真實主機名稱、IP 或 SSH alias。

---

## 0. 決策摘要

| ID | 決策 | 來源 |
|---|---|---|
| D1 | 驗收主機是使用者指定的一台遠端 KVM Host（也是之後的遠端開發機），本檔以 `<kvm-alias>` 表示它的 SSH alias。coding agent 直接對它實跑驗收；真實的 alias 由使用者在開工時提供，只存在使用者本機設定與 `tmp/` 下的驗收設定檔，不進 Git。 | 使用者，2026-11-26 |
| D2 | Worker binary 由 Controller 自動上傳：遠端沒有 `<remote_data_dir>/bin/pilot-<sha256>` 時，把本機正在執行的 pilot binary 經 SSH 傳過去。不需要人手安裝，也不做版本協商（兩端是同一個 binary）。 | 使用者，2026-11-26 |
| D3 | 隔離只做三件事：SSH 帳號（各自的 `remote_data_dir`）、domain 名稱前綴、操作前比對 domain UUID。不做 request 重放、recover、session registry、GC。 | 使用者，2026-11-26 |
| D4 | 一次 SSH 執行就是一個 request：固定的指令列、stdin 一份 JSON request、stdout 一份 JSON response。沒有長連線、framing 或 daemon。 | 本規格 |
| D5 | 不抽 `vmtarget.Backend` 大介面。CLI 端用一個只含它實際呼叫的方法的小介面；遠端實作回傳一般的 `vmtarget.Target`，連線方式放在新的 `Target.Conn` 欄位。`Conn` 為 nil 時所有既有輸出逐 byte 不變。 | 本規格 |
| D6 | 只有 vm backend 支援 `--remote`。docker-target 不做（AGENTS §5.1 的問題的答案：容器 target 的用途是本機快速測試，沒有把它移到遠端的需求）。 | 本規格 |
| D7 | 分兩階段交付：Phase 1 單一 VM，Phase 2 topology。Phase 2 在 Phase 1 的實跑紀錄提交後才開始。 | 本規格 |

不變式：

1. 沒有設定 `--remote` 或 `vm_target.default_remote` 時，行為與現在完全相同。remote 失敗時一律報錯，不改用本機 backend。
2. 私鑰不跨主機：跳板機金鑰由使用者的 `~/.ssh/config` 管理，pilot 不讀；Worker 對 guest 的金鑰留在遠端；Controller 對 guest 的金鑰留在本機，只有公鑰傳給 Worker。
3. Controller 對 guest 的連線一律 `StrictHostKeyChecking=yes`，host key 來自 Worker 讀回的值。不關閉跳板機的 host key 檢查。
4. SSH 指令列上不出現任何使用者輸入的資料。指令列只有設定檔裡通過字元檢查的路徑；其餘全部在 stdin 的 JSON 裡。
5. 不開 DNAT，不要求本機有到 NAT 子網的路由，guest 不暴露到 LAN。

---

## 1. 現況（已核對）

| 項目 | `main@d6146db8` 的現況 | 位置 |
|---|---|---|
| Manager 建立 | `vtNewManager()` 直接回傳 `*vmtarget.Manager`；具體型別引用 41 處，都在兩個檔案 | `cmd/pilot/cmd/vm_target.go:122`、`vm_target_topology.go` |
| libvirt URI | 固定 `LIBVIRT_DEFAULT_URI=qemu:///system` | `internal/vmtarget/vmtarget.go:283` |
| Manager 對 guest 的 SSH | `StrictHostKeyChecking=no`、`UserKnownHostsFile=/dev/null`，金鑰是 `Target.KeyPath` | `vmtarget.go:428` |
| cloud-init 公鑰 | `buildSeed` 只寫入一把公鑰 | `vmtarget.go:735`–`800` |
| Inventory | `writeSSHHost` 用 `fmt.Fprintf` 組 YAML，ControlPath 放 `ansible_ssh_args` | `vmtarget.go` `RenderInventory`、`ControlDir` |
| Image 準備 | 十多處 `fmt.Print*`、`cmd.Stdout = os.Stdout` 直接寫 stdout | `internal/vmtarget/imagemanager.go:69`–`135` |
| Fact cache | `dropFacts` 只在 `Up`（`:508`）與 teardown（`:1113`）呼叫；`Rollback`、`Reset` 沒有 | `vmtarget.go` |
| Domain UUID | `Target` 沒有 UUID 欄位；只有 service consumer 有 UUID 檢查 | `internal/vmtarget/service_consumer.go:44`–`81` |
| Go SSH allowlist | 允許 `ConnectTimeout`、`ProxyJump`、`ServerAlive*`、`StrictHostKeyChecking`、`UserKnownHostsFile`；沒有 `HostKeyAlias`、`IdentitiesOnly` | `internal/sshdial/sshdial.go:48` |
| Flag 解析 | `vm-target run`、`verify` 是 `DisableFlagParsing: true`，旗標由 `extractValueFlag` 手動取出 | `vm_target.go:406`、`:1011`、`:435` |
| Deploy 的 Ansible 環境 | 只設 `ANSIBLE_HOME`，不改 `HOME`，所以 `~/.ssh/config` 的 alias 在 deploy 內仍可解析 | `cmd/pilot/cmd/deploy.go:143` |
| 設定檔 | `Config` 沒有 `vm_target` 區段 | `internal/config/config.go:14` |

---

## 2. 需要使用者處理的事（不是工作項目）

### 2.1 驗收主機的事實（2026-11-26 以 `ssh <kvm-alias>` 唯讀查得）

| 項目 | 結果 |
|---|---|
| OS／架構 | Ubuntu 24.04.5，`Linux x86_64`（與本機相同） |
| 資源 | 16 vCPU、54 GiB RAM（可用約 53 GiB）、根檔案系統剩 43 GiB |
| 帳號 | `<worker-user>`，在 `libvirt`、`docker`、`sudo` 群組；`sudo -n` 可用 |
| KVM／libvirt | `/dev/kvm` 存在；`virsh -c qemu:///system` 可用；`default` 網路 active（`virbr0`，DHCP `192.168.122.2`–`.254`）；目前沒有任何 domain |
| 工具 | 有 `virsh`、`qemu-img`、`setfacl`、`ssh-keygen`；**沒有 `cloud-localds`、`virt-customize`** |
| VM 目錄 | `/var/lib/libvirt/images` 是 `root:root 0711`；`/var/lib/libvirt/images/pilot` 不存在 |
| sshd | `AllowTcpForwarding yes`、`DisableForwarding no`、`PermitOpen any`、`MaxSessions 10`、`MaxStartups 10:30:100` |
| 本機 SSH 設定 | alias 可用 BatchMode 登入（host key 已在 known_hosts）；`ForwardAgent no` |

### 2.2 開工前需要使用者授權的主機變更

coding agent 不得自行對驗收主機做下列變更；使用者同意後才執行，並把執行結果記進實跑紀錄。

**狀態**：使用者 2026-11-26 同意 H1–H3，已執行（`cloud-localds`、`virt-customize` 已安裝；`/var/lib/libvirt/images/pilot` 為 `<worker-user>:libvirt 0755`）。

| # | 變更 | 原因 | 建議 |
|---|---|---|---|
| H1 | `sudo apt-get install -y cloud-image-utils` | `cloud-localds` 不存在，`Up` 建不出 seed ISO | 同意 agent 執行 |
| H2 | `sudo apt-get install -y libguestfs-tools` | 沒有 `virt-customize` 時 image 不預裝 python3，每台 VM 開機都用 cloud-init 安裝，較慢 | 同意 agent 執行；不裝也能運作 |
| H3 | 建立 `/var/lib/libvirt/images/pilot`，擁有者 `<worker-user>` | Worker 以 `<worker-user>` 身分寫 overlay 與 seed | 同意 agent 執行 `sudo install -d -o <worker-user> -g libvirt -m 0755 …`；實際需要的權限以 W5 實跑為準 |

### 2.3 使用者本機設定（不進 Git）

`~/.config/pilot/config.yaml` 加入 §4.1 的 `vm_target.remotes`，`ssh_host` 填自己的 alias。agent 驗收時用 `--config` 指向 `tmp/` 下的設定檔，不改使用者的檔案。

### 2.4 上線後事項（由使用者決定何時做）

- 多人共用同一台主機時，每人使用自己的 SSH 帳號與 `remote_data_dir`。
- 磁碟只剩 43 GiB：base image 加多台 30 GiB（thin）overlay 可能用完，需要時由使用者擴充。

---

## 3. 範圍

### 3.1 本規格要做

1. 三個與 remote 無關、可獨立合併的修正（W1–W3）。
2. Phase 1：單一 VM 的 `up/down/list/show-inventory/ssh/shell/exec/wire/snapshot/rollback/reset/resize-disk/run/verify/test` 支援 `--remote`。
3. Phase 2：`topology up/down/inventory/test/reset` 支援 `--remote`（只支援 `services: none`）。
4. `--evidence-record` 在 remote 下產生正確的 record。
5. 對驗收主機的實跑紀錄與 runbook。

### 3.2 明確不做（遇到時報錯，不默默改走別的路徑）

| 組合 | 行為 |
|---|---|
| `--remote` 加 `run --sandbox`（container 內跑 Ansible） | 拒絕：container 內沒有跳板機的 SSH 設定與金鑰 |
| `--remote` 加 `--evidence-controller=pinned` | 拒絕，理由同上 |
| `--remote` 加 topology `services: local` 或 `--services` | 拒絕：service 位置的判定要在遠端做，本規格不含 |
| 本機與遠端 OS／架構不同 | 拒絕上傳 Worker，訊息列出兩邊的 `uname -sm` |
| 一個 topology 跨多台 KVM Host | 不支援：一次指令只有一個 remote |
| docker-target `--remote` | 沒有這個旗標（D6） |

下列項目已從本規格移除，需要時另寫規格：用真正的 `pilot deploy`／`pilot reconcile` 驅動的 `workflow test`、Go-native reconcile 的 remote 驗收、request 冪等重放與 `sessions` 指令、pinned controller 的 remote 路由、CI 上的 KVM lab。

---

## 4. 介面契約

### 4.1 設定

擴充 `internal/config/config.go`：

```yaml
vm_target:
  default_remote: ""            # 空字串：不使用 remote
  remotes:
    <remote-id>:
      ssh_host: <kvm-alias>     # 必填；~/.ssh/config 的 Host alias
      remote_data_dir: ""       # 選填；預設遠端家目錄下的 .local/share/pilot-remote（見 §4.5）
      vm_dir: ""                # 選填；預設 /var/lib/libvirt/images/pilot
      name_prefix: ""           # 選填；預設本機使用者名稱
      max_parallel: 4           # 選填；同時進行的 SSH request 上限
      request_timeout: 15m      # 選填；單一 request 的上限
```

驗證（vm-target 指令選定 remote 時，對被選中的那一筆執行；任何一項不符就報錯並指名欄位，不改用本機）：

- `<remote-id>`、`name_prefix`：`^[a-z0-9][a-z0-9-]{0,30}$`。
- `ssh_host`：`^[A-Za-z0-9._-]+$`，不以 `-` 開頭。
- `remote_data_dir`、`vm_dir`：絕對路徑，`^/[A-Za-z0-9._/-]+$`，不含 `..`。
- `max_parallel`：1–8（上限來自 sshd 的 `MaxSessions 10`、`MaxStartups 10:30:100`）。

### 4.2 `--remote`

- `vm-target` 的 persistent flag `--remote <remote-id>`。解析順序：旗標，其次 `vm_target.default_remote`，都沒有就是本機。
- `--remote ""` 明確指定本機，蓋過 `default_remote`。
- 設定檔讀不到或不是合法 YAML 時，除了 `--remote ""` 之外一律報錯：此時無法判斷 `default_remote` 是否指定了遠端，猜成本機會把 VM 建錯主機（其他指令維持既有的「警告後用預設值」）。
  - 明確以 `--config <path>` 指定的檔案不存在，也是「讀不到」：報錯並點名該檔案（`config.LoadFile`，錯誤原樣回傳，含 not-exist），不當成空設定。`--remote ""`（或 `--remote=`）先短路，不讀檔，仍是本機。
  - 沒有給 `--config` 時讀預設位置（`$XDG_CONFIG_HOME/pilot/config.yaml`），該檔不存在就是「沒有設定」，等同本機（`config.Load` 的既有語意，其他指令仰賴它，不改）。
  - `run`、`verify`、`topology` 等入口一視同仁：它們各自把 `--config` 取出（不傳給 `ansible-playbook` 或 `pilot verify`），讀不到時在任何對主機的動作之前報錯。
- `run`、`verify`（`DisableFlagParsing`）用 `extractValueFlag` 取出 `--remote id` 與 `--remote=id`，取出後不得出現在傳給 `ansible-playbook` 的參數裡。`--` 之後的 `--remote` 不處理。
- remote 模式下 `--vm-dir` 與 `--data-dir` 指的是本機；遠端路徑只來自設定檔。remote 模式下帶 `--vm-dir` 報錯。

### 4.3 名稱

- 使用者給的名稱是邏輯名稱（`--name dev-dns`），也是 inventory 的 host key。
- 遠端的 domain 名稱是 `<name_prefix>-<邏輯名稱>`。Worker 只看到這個名稱；MAC 由它推導，所以不同前綴不會撞。
- `list --remote` 只列出前綴相符的 target，顯示時去掉前綴；另印一行「另有 N 個其他前綴的 target」（N>0 時）。
- 邏輯名稱相同的兩個 session 會操作同一台 VM，這與本機 vm-target 現在的行為相同。

### 4.4 Worker 指令

隱藏子指令 `pilot vm-target worker`，只供 Controller 經 SSH 呼叫：

```text
ssh -T -o BatchMode=yes <ssh_host> -- \
  <remote_data_dir>/bin/pilot-<sha256> --data-dir <remote_data_dir> vm-target --vm-dir <vm_dir> worker
```

- stdin：一份 JSON request，上限 16 MiB，超過就拒絕。
- stdout：只有一份 JSON response。Worker 內任何其他輸出都寫 stderr（見 W3）。
- stderr：進度與診斷，Controller 原樣轉到本機 stderr。
- Worker 的結束碼：寫出了 response 就是 0（操作成功或失敗都記在 response 裡）；寫不出 response 才非 0。

Request：

```json
{"v": 1, "op": "up", "name": "alice-dev-dns", "args": { }}
```

| `op` | `args` | Response 的內容 |
|---|---|---|
| `up` | `Options` 的欄位（`base_image`、`ssh_user`、`vcpus`、`memory_mb`、`disk_gb`、`network`、`hosts`、`ssh_timeout`、`boot_timeout`、`keep_on_failure`）加 `extra_authorized_keys` | `target` |
| `get` | 無 | `target` |
| `list` | 無 | `targets` |
| `down` | 無 | 無 |
| `exec` | `argv`、`stdin_b64` | `exec`：`stdout_b64`、`stderr_b64`、`exit_code` |
| `snapshot`、`rollback` | `tag` | `rollback` 另回 `target` |
| `reset` | 無 | `target` |
| `resize_disk` | `new_gb` | 無 |

Response：

```json
{"v": 1, "ok": true, "target": { }, "error": null}
```

- `target` 是 `vmtarget.Target` 的 JSON，含 `domain_uuid`、`host_key`（`ssh-ed25519 <base64>`，不含 comment），W8 再加 `base_image_sha256`。Controller 不使用其中的 `key_path`、`dir`、`overlay_path`、`seed_path`。
- `error`：`{"kind": "...", "message": "..."}`。`kind` 至少有 `not_found`、`uuid_mismatch`、`invalid_request`、`failed`。
- 未知的 `v`、`op` 或 `args` 欄位：`invalid_request`，不執行任何操作。
- `exec` 的 `stdin_b64` 與輸出不得寫進任何 log 或 error message。

Controller 對結果的分類（每一種都有測試）：

| 觀察到的結果 | 回報 |
|---|---|
| ssh 結束碼 255，或沒有收到完整的 JSON | 傳輸失敗。`up`、`down`、`rollback`、`reset`、`resize_disk`、`snapshot` 的訊息要說「結果未知，請用 `list --remote` 確認」；不自動重試 |
| 收到 JSON，`ok: false` | 操作失敗，顯示 `error.kind` 與 `message`。`up` 的 `ok: false` **不代表遠端沒有東西**：`--keep-on-failure` 會刻意保留 VM；VM 已經啟動之後的步驟失敗，沒有 `--keep-on-failure` 時 Worker 才會 teardown，而 teardown 不是 best-effort：它以 UUID destroy／undefine 並再問一次 libvirt，沒有被正面確認 domain 已不存在時 target 會被保留在 state（錯誤訊息說明，以 `down` 移除）。Controller 不從錯誤類別推論遠端狀態，見 §5.2 |
| `exec` 的 `ok: true`、`exit_code` 非 0 | 這是 guest 指令的結果，不是錯誤：結束碼原樣交給呼叫者（wire、clock recovery 讀它）。`vm-target exec` 與本機一致，不因 guest 指令的非 0 結束碼而失敗 |
| 超過 `request_timeout` | 逾時；終止 ssh 子行程（含其 process group），訊息同傳輸失敗 |
| pilot 收到 SIGINT、SIGTERM 或 SIGHUP（啟動時未被忽略的才算） | 先同步終止每一個進行中請求的 ssh process group，之後不再啟動任何新請求（等待 `max_parallel` 的請求回報「未送出」），對每個進行中的請求印出復原指令，最後以**同一個信號**結束 pilot（結束狀態與本機 Ctrl-C 相同：被信號終止，130／143／129）。進行中的請求是傳輸失敗，原因 `interrupted by <信號>`，mutating op 的結果未知；絕不歸類成 `ok: false` 或 `not_found`，所以不刪 session（§5.2）。啟動時已被忽略的信號（例如 `nohup` 的 SIGHUP）維持被忽略。遠端 worker 與 guest 指令**不保證**停止，與逾時相同（`ssh -T` 沒有 tty，sshd 不送 SIGHUP），`list`、`down` 能看到與清理它們 |

### 4.5 Worker binary 上傳

每次 remote 指令開始時做一次（同一個行程內只做一次）：

1. 計算 `os.Executable()` 的 SHA-256，遠端路徑是 `<remote_data_dir>/bin/pilot-<sha256>`。
2. 執行 `ssh <ssh_host> -- uname -sm`，與本機的 OS／架構比對，不同就拒絕。
3. 執行遠端的 `sha256sum <路徑>`。檔案不存在或雜湊不符時上傳：經 `ssh … 'cat > <暫存檔>'` 以 stdin 傳送，遠端指令在暫存檔的 sha256 等於預期值之後才 `chmod 0755`、`mv` 到最終路徑；雜湊不符（例如連線中斷、sshd 關掉 stdin，`cat` 把被截斷的串流當成正常結束）時刪除暫存檔、以訊息 `the upload was not published` 結束碼 1 失敗，最終路徑不會出現被截斷的檔案。之後 Controller 再跑一次 `sha256sum` 確認。
4. 上傳成功後刪除同目錄下超過 7 天沒被用過的其他 `pilot-*`（每次使用時 `touch` 目前的 binary）。

第 2、3 步的遠端指令字串只由通過 §4.1 字元檢查的路徑與固定文字組成。

`remote_data_dir` 留空時，Controller 先執行一次 `ssh <ssh_host> -- 'printf %s "$HOME"'` 取得遠端家目錄，結果必須通過同一個路徑檢查，之後使用 `<home>/.local/share/pilot-remote`。

---

## 5. 設計

### 5.1 CLI 端的小介面（D5）

在 `cmd/pilot/cmd` 新增（名稱可調整）：

```go
// vtBackend is what the vm-target commands call on a target backend.
type vtBackend interface {
    Up(ctx context.Context, opt vmtarget.Options) (*vmtarget.Target, error)
    Get(ctx context.Context, name string) (*vmtarget.Target, error)
    List(ctx context.Context) ([]vmtarget.Target, error)
    Down(ctx context.Context, name string) error
    ExecStdin(ctx context.Context, name string, argv []string, stdin io.Reader) (*vmtarget.CommandResult, error)
    Snapshot(ctx context.Context, name, tag string) error
    Rollback(ctx context.Context, name, tag string) error
    Reset(ctx context.Context, name string) error
    ResizeDisk(ctx context.Context, name string, newGB int) error
}
```

- 實作時先列出 `vm_target.go`、`vm_target_topology.go`、`vm_target_evidence.go` 實際對 `*vmtarget.Manager` 呼叫的每一個方法；介面要涵蓋全部，上面只是起點。
- `Exec`／`ExecStdin` 現在回傳未匯出的 `*cmdResult`；匯出成 `CommandResult`（型別別名即可），不改欄位。
- `*vmtarget.Manager` 直接滿足這個介面（必要時加一層很薄的 adapter）。
- `vtNewManager()` 改成 `vtNewBackend(cmd)`：沒有 remote 時回傳本機 Manager，有 remote 時回傳 `remoteBackend`。
- `PrepareBaseImage` 在 remote 模式下不在本機呼叫；`up` 的 `base_image` 原樣交給 Worker，由 Worker 呼叫。

### 5.2 `remoteBackend`

放在新 package `internal/vmremote`（transport、上傳、request/response 型別、結果分類），`cmd` 端只做組裝。

- 每個方法：把邏輯名稱加上前綴 → 送一個 request → 把回來的 `target` 轉成本機用的 `vmtarget.Target`：
  - `Name` 換回邏輯名稱；`Hosts` 原樣。
  - `KeyPath` 換成本機的 Controller 金鑰路徑（§5.3）。
  - `Dir`、`OverlayPath`、`SeedPath` 清空。
  - `Conn` 填入 §5.4 的連線設定。
- `Up`：先確保 Controller 金鑰存在，把公鑰放進 `extra_authorized_keys`。成功後把 `host_key` 寫進 known_hosts（§5.3），再清本機 fact cache（§5.5）。
  - session（金鑰、known_hosts）是到達或清理遠端 target 的唯一入口，所以只有在 Worker 明確表示「這個名稱不存在」之後才刪：`down` 成功，或 `not_found`。永遠不由 `up` 的錯誤類別推論。
  - `up` 收到 Worker 的 `ok: false` 時，Controller 只在「這次呼叫建立了 session、沒有 `--keep-on-failure`、且緊接著對同一名稱送 `get` 得到 `not_found`」三者同時成立時才刪除該 session。`get` 回其他結果（target 存在、host key 讀不到而失敗、傳輸失敗）一律保留 session，錯誤訊息指引 `pilot vm-target down --remote <id> --name <name>`。呼叫前已存在的 session 屬於可能還活著的 target（Worker 對已存在的名稱回 `failed`），不刪；本機 fact cache 也不動（這次呼叫沒有得知任何 target 被建立）。傳輸失敗（結果未知）與 `--keep-on-failure` 都保留 session。
  - 呼叫前尚不存在的 session 目錄若在送出 request 之前就建立失敗（`EnsureKey` 失敗），由 `EnsureKey` 自己移除它在這次呼叫建立的目錄；那時還沒有任何 request 到達遠端，沒有 target 需要入口。除此之外 `Up` 本身沒有任何移除 session 的呼叫（`internal/vmremote` 的 lint 鎖住：只有 `Down`、確認 `not_found` 後的路徑與 `EnsureKey` 可以移除）。
- `Rollback`、`Reset`：成功後用回傳的 `host_key` 重寫 known_hosts，清本機 fact cache。
- `Down`：成功後刪除本機的 session 目錄與 ControlPath 目錄，清本機 fact cache。Worker 回 `not_found` 時視為成功（冪等），仍清本機資料。`Down` 不重讀 guest host key（不呼叫 `get`）：host key 讀不到的 running target（例如 `--keep-on-failure` 保留、guest ssh 一直沒有通的 VM）仍必須能被 `down`。target 的 inventory 名稱與 ControlPath 目錄所需的資料（`Hosts`、`created_at`）取自 Worker 的 `list`（只讀 state），不是 `get`。Worker 已經沒有這個 target 時（`not_found`），建立時間未知，ControlPath 目錄無法推算而留著，這是既有限制（它只放 ssh master socket）。CLI 的 `down` 只在 `get` 回 `not_found` 時當成打錯名字而中止；其他的讀取失敗不阻擋 `down`，繼續交給 `Down`。
- 「Worker 明確表示這個名稱不存在」的前提（§5.6）：對 Worker 的 state **有記錄**的 target，Worker 的 `down` 回 `ok`、`get` 回 `not_found`，只出現在 libvirt **正面確認**該 domain 已不存在之後。Worker 的 state 沒有該名稱的記錄時，`Manager.Down` 刻意冪等地回 nil（`ok`），不問 libvirt、也不移除任何東西（沒有記錄時 pilot 本來就拒絕對該 domain 動作）；此時的 `ok`／`not_found` 只表示「Worker 沒有這個名稱的記錄」，不表示 libvirt 上沒有同名 domain。libvirt 回答不了（連不上、權限、逾時）、或確認不了 teardown 的結果時，Worker 的 `down` 回 `failed`、state 記錄保留、`get` 仍回該 target，所以 Controller 保留 session 與金鑰（`Backend.Down` 回傳該錯誤，不動 session）。`ErrDomainUnknown` 絕不對應到 `not_found`；Controller 的規則（只在 `not_found` 或 `down` 成功之後才刪 session）因此不需要改，它的輸入才是被修正的部分。
- 同時進行的 request 數量用 semaphore 限制在 `max_parallel`。
- 中斷（§4.4 的信號列）：
  - ssh 以 `childproc.Isolate` 在自己的 session 啟動，終端機的 Ctrl-C 到不了它，所以 `internal/vmremote` 在**有請求進行中時**自己接信號（`vmremote.HandleInterrupts`，只在 remote 分支的 `vtNewBackend` 呼叫；本機分支不接信號，本機 Ctrl-C 的行為不變）。沒有請求進行中時不接任何信號，`ansible-playbook` 執行期間的 SIGTERM 仍直接結束 pilot。
  - 順序固定：先同步終止所有進行中請求的 ssh process group（`childproc.KillGroup`，不用 context 取消：它是非同步的，結束 pilot 的動作可能先到），再停止接信號、印出復原指令，最後對自己送出同一個信號。第一個信號之後沒有第二階段，也沒有任何清理（不 rollback、不拆 ephemeral target、不為 `up` 送 `get`）：session 只在 Worker 明確回報該名稱不存在之後才刪，中斷不是這樣的回報。
  - 被中斷的 `up` 一律保留 session，並印出 `pilot vm-target down --remote <id> --name <name>`（同時移除遠端 target 與 session）；其他 mutating op 指引 `pilot vm-target list --remote <id>`，`down` 指引重跑同一個指令，`exec` 說明 guest 指令可能仍在執行。復原指令不含 exec 的 argv、stdin 或輸出。
- 中斷的限制（不在本 PR）：只處理 SIGINT、SIGTERM、SIGHUP。SIGQUIT（Ctrl-\）與 pilot 的 stdout／stderr 的 SIGPIPE 會結束 pilot 但不結束隔離的 ssh（只在臨時檢查中以忽略 SIGPIPE 的假 ssh 觀察到，與 OpenSSH 行為相同，沒有測試涵蓋）；SIGKILL 與 panic 無法處理。
- 提示規則：pilot CLI（controller 端）印出的每一個 `pilot vm-target …` 提示（錯誤訊息的指引、`up`／`topology` 結尾的下一步、ephemeral 保留時的除錯與清理指令）都重複使用者實際的選擇：選到遠端（含經 `default_remote`）時加 ` --remote <id>`；`default_remote` 存在而以 `--remote ""` 明確選本機時加 ` --remote ""`；其餘不加。照這些提示執行會落在同一台主機上。由單一 helper 產生，`cmd/pilot/cmd` 的 lint 禁止繞過它。
  - 已知缺口（不在本 PR）：worker 的 Manager 訊息原樣經 RemoteError／stderr 到達 controller，不帶 `--remote`（`internal/vmtarget/vmtarget.go` 的 `run `pilot vm-target down --name <domain>` first`、`To tear down later, run: pilot vm-target down --name …`）。照印出的指令對本機執行會回 `no target named …`（結束碼 1），除非本機剛好有同名（含前綴）的 target 才會誤動它；helper 與 lint 管不到 worker 端的文字。

Worker 端（`vm-target worker` 的 handler）用既有的 `vmtarget.NewManager(stateDir, vmDir)`，只做 dispatch，不含業務邏輯。

### 5.3 金鑰與 host key

本機 session 目錄：`<本機 data dir>/vm-target-remote/<remote-id>/<邏輯名稱>/`（`0700`）：

| 檔案 | 內容 |
|---|---|
| `id_ed25519`（`0600`）、`id_ed25519.pub` | Controller 對 guest 的金鑰；`up` 時不存在就產生 |
| `known_hosts`（`0600`） | 一行：`<HostKeyAlias> <host_key>`；每次 `up`、`rollback`、`reset` 重寫 |

- `HostKeyAlias` 是 `pilot-<remote-id>-<遠端 domain 名稱>`，與 IP 無關。
- `extra_authorized_keys` 的每一項在 Worker 端驗證：單行、`ssh-ed25519`／`ssh-rsa`／`ecdsa-sha2-*` 開頭、第二欄是合法 base64、沒有控制字元、不以 option（`command=`、`from=` 等）開頭、長度上限 8 KiB；去除重複。任何一項不符就 `invalid_request`，不建 VM。
- `Options` 新增 `ExtraAuthorizedKeys []string`；`buildSeed` 把它們接在既有那把公鑰之後。欄位為空時產生的 user-data 與現在逐 byte 相同（golden test）。
- `Manager.Up` 在 SSH 可用後用自己的 guest SSH 讀 `/etc/ssh/ssh_host_ed25519_key.pub`，驗證為 ed25519 後存進 state 的 `Target.HostKey`（本機 target 讀不到只記 warning，`Up` 照常成功）。所有 snapshot 都在第一次開機之後建立，所以 rollback／reset 不會改變 host key。
- Worker 的 `up` 要求讀得到 host key **與 domain UUID**：Worker 以 `Options.RequireIdentity`（不在 wire 上，`UpArgs` 沒有這個欄位，Controller 無法關掉它）呼叫 `Manager.Up`，任一個讀不到就在 `Up` 內以外層 `err` 失敗，走一般失敗路徑（沒有 `--keep-on-failure` 時 teardown，teardown 的結果沒有被 libvirt 確認時保留 state，有則保留），錯誤訊息帶讀取失敗的原因（§5.6）。原因：UUID 是之後每個操作辨識「這是 pilot 建的 domain」的唯一依據，記不下來的 remote target 之後的 `exec`／`down` 就沒有這道保護。本機的 `Up` 不設這個旗標：讀不到只記 warning（行為不變）。因此成功的 `up` 回應一定帶 `HostKey` 與 `DomainUUID`。
- Worker 回應 `get`、`rollback`、`reset` 時，running 且已有 IP 的 target 若沒有 `HostKey`（讀取失敗或舊 target），先經 guest SSH 補讀；讀不到時**只有該操作失敗**，不回傳連得到卻沒有 host key 的 target，也不阻擋 `down`（`down` 不走這條路，見 §5.2）。停止的、或還沒有 IP 的 target（連線中斷而仍在遠端進行的 `up`）不讀，照原樣回傳，`down` 才找得到它。
- 邏輯名稱是 session 路徑的最後一層，`down` 與失敗的 `up` 會遞迴刪除它：名稱必須符合 `[A-Za-z0-9_.-]{1,128}` 且不是 `.` 或 `..`（本機 target 的名稱規則加上這兩個），不符時在任何 ssh 或檔案系統動作之前拒絕。
- session 目錄的路徑必須符合 `sshdial` 的 `optionValueRe`（`^[A-Za-z0-9._,:@/+=-]+$`）；本機 data dir 路徑含其他字元時 `up` 直接報錯並說明原因。

### 5.4 `Target.Conn` 與 inventory

`vmtarget.Target` 新增不序列化的欄位：

```go
// Conn, when set, replaces the local connection settings of t: the commands
// reach the guest through a jump host with a pinned host key.
Conn *ConnProfile `json:"-"`

type ConnProfile struct {
    ProxyJump      string // ssh alias of the KVM host
    KnownHostsFile string
    HostKeyAlias   string
    ControlDir     string
}
```

`SSHBaseArgs`、`ControlDir`、`RenderInventory`（`writeSSHHost`）在 `Conn != nil` 時改用它；`Conn == nil` 時輸出與現在逐 byte 相同（golden test 鎖住 `show-inventory` 與 topology inventory）。

Remote 的 host 條目：

```yaml
    dev-dns:
      ansible_connection: ssh
      ansible_host: 192.168.122.101
      ansible_user: root
      ansible_port: 22
      ansible_ssh_private_key_file: <session 目錄>/id_ed25519
      ansible_ssh_args: -o ControlMaster=auto -o ControlPath=<ControlDir>/%C -o ControlPersist=60s
      ansible_ssh_common_args: -o ProxyJump=<kvm-alias> -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=<session 目錄>/known_hosts -o HostKeyAlias=<alias>
```

- 選項的分配不能改：`ansible_ssh_args` 只放三個 mux 選項（`sshdial` 的 `multiplexOptions`），其餘放 `ansible_ssh_common_args`。
- `ControlDir` 沿用既有的短路徑規則，但 remote 的目錄名稱要由 `remote-id` 加遠端 domain 名稱推導，不能只用 IP（不同 remote 會配到相同的 `192.168.122.x`）。完整 socket 路徑不得超過 108 bytes（AGENTS §5.11 第 4 點）。
- `ProxyJump` 那一跳讀的是使用者的 `~/.ssh/config`，指令列上的 `-i`、`UserKnownHostsFile`、`IdentitiesOnly` 不會套用到它。這是預期行為，要有測試用 `ssh -G` 鎖住。
- `show-inventory`、`ssh`、`shell`、`run`、`verify`、`test`、topology inventory 全部從同一個 `Target`（含 `Conn`）產生連線參數，不得各自組字串。

`exec`、`wire` 走 Worker（Worker 對 guest 的既有 SSH）；`ssh`、`shell`、Ansible、`pilot verify` 走本機 ProxyJump。

### 5.5 Fact cache

- Worker 端 Manager 的 `dropFacts` 清的是遠端的 cache，沒有作用但無害，維持不動。
- `remoteBackend` 用 `factcache.Dropper(<本機 data dir>)` 清本機 cache，對象是該 target 的 `inventoryNames()`（邏輯名稱加 `Hosts`）。時機：`Up`、`Down`、`Rollback`、`Reset` 成功之後。清理失敗時該指令失敗。

### 5.6 Domain UUID 檢查（D3）

libvirt 對「這個名稱的 domain」只有三種結果，所有操作都要分開處理，**「不知道」絕不當成「不存在」或「成功」**（同一類問題在這個 PR 出現過四次：R1、MG1、`down` 重讀 host key、MG3）：

| 結果 | 判定（`Manager.lookupDomain`） |
|---|---|
| 存在，UUID 是 `U` | `virsh domuuid <name>` 啟動成功、結束碼 0，且 stdout 去掉空白後恰好是一個 UUID |
| 確認不存在 | 上一條不成立，而 `virsh list --all --name` 啟動成功、結束碼 0，且逐行去掉空白後沒有任何一行等於該名稱 |
| 不知道（`ErrDomainUnknown`） | 其他一切：virsh 啟動失敗、結束碼非 0（連不上 libvirt、權限、逾時被殺）、輸出不是 UUID 而 list 失敗、list 顯示有這個名稱卻讀不到 UUID |

- 不以 stderr 文字判斷「不存在」：真實擷取（libvirt 12.0.0）的「domain 不存在」與「連不上 libvirt」都是結束碼 1，12.0.0 只印 `error: failed to get domain '<name>'`，較舊版本多一行 `Domain not found`。判定只看結束碼與 `list` 的內容；錯誤訊息帶兩個指令的結束碼與 stderr 供人閱讀。`ErrDomainUnknown` 與 `ErrNotFound` 無關，不互相包含。
- virsh 的連線 URI 固定為 `qemu:///system`：除了設 `LIBVIRT_DEFAULT_URI`，子行程環境也移除 `VIRSH_DEFAULT_CONNECT_URI`（virsh 以它為先，真實擷取確認），否則 virsh 可能問另一個連線而回報「failed to get domain」。
- `Target` 新增 `DomainUUID string`（`json:"domain_uuid,omitempty"`）。`Up` 在 SSH 可用後讀回並存進 state。本機 `Up` 讀不到時記 warning、不存、之後不檢查；Worker 的 `Up`（`Options.RequireIdentity`，§5.3）讀不到就失敗。
- `Exec`/`ExecStdin`、`Snapshot`、`Rollback`、`Reset`、`ResizeDisk` 開始前：state 有 UUID 時查 libvirt：UUID 不符就拒絕並回 `uuid_mismatch`；**不知道就拒絕**（回 `failed`，錯誤是 `ErrDomainUnknown`），兩者都不做任何變更；確認不存在時處理維持現狀。state 沒有 UUID 的舊 target 不檢查。這個檢查對本機與 remote 都生效。
- `Down` 無論 state 有沒有 UUID 都先查：不知道就拒絕（state 記錄、VM 目錄、DHCP reservation 都不動）；有 UUID 而 libvirt 回另一個 UUID 就 `uuid_mismatch`。接著 teardown：domain 存在時以 **UUID**（不是名稱，避免查詢與動作之間被同名 domain 取代）`destroy`／`undefine`（結束碼不判斷），然後**再查一次**：不知道，或 domain 仍存在（例如 `undefine` 在執行中的 domain 上只會讓它變成 transient），就失敗並留下全部東西；只有第二次查詢也確認不存在，才移除 target 目錄、DHCP reservation，最後才刪 state 記錄。因此「已被別人用 virsh 移除的 domain」仍能 `down`（冪等），「libvirt 暫時回答不了」不行。
- `Up` 的失敗路徑用同一組規則：先查再 teardown；teardown 沒有被確認（不知道、或 domain 仍在）時保留 state 記錄與 VM 目錄、記 warning，`Up` 回傳的錯誤改為說明 target 仍留在 state、以 `down` 移除；之後 Worker 的 `get` 因此回 target（不是 `not_found`），Controller 不刪 session（§5.2）。`Up` 開頭「同名 domain 已存在」的檢查也用 `lookupDomain`：不知道就拒絕（尚未保留任何東西），存在就沿用原本的拒絕訊息。
- 本機行為的改變（有意）：本機 `vm-target down`、`topology down`、`--ephemeral` 的清理，以及對有 UUID 的 target 的本機 `exec`／`snapshot`／…，在 libvirt 回答不了時改為失敗並保留 state（以前靜默丟棄 state，並留下可能還活著的 domain）。libvirt 永久消失時（例如重灌主機）的復原：手動從 `vm-targets.json` 刪除該筆記錄與 VM 目錄；本 PR 沒有 `--force`。
- service consumer 路徑（`service_consumer.go`）早已 fail-closed（以 UUID 與名稱兩個清單交叉證明身分、清理後再證明一次），不屬於 `lookupDomain`；兩者都是 `internal/vmtarget` 裡僅有的、可以直接呼叫 `virsh domuuid`／`dominfo`／`list` 的地方（`internal/vmtarget` 的 lint 鎖住，非測試檔裡只有這兩處）。

### 5.7 Evidence（`--evidence-record` 加 `--remote`）

- record 的 target 區段多記：`remote`（`<remote-id>`，不是主機名稱或 alias）、遠端 domain 名稱、`domain_uuid`、`base_image_sha256`（來自 Worker）、Worker binary 的 SHA-256。
- 實作時先找出 evidence 程式碼裡所有讀本機檔案取得 target 資訊的地方（base image 雜湊、金鑰路徑）；remote 模式下不得讀本機路徑。
- inventory 區段照常記錄 rendered inventory；`redaction` 掃描要涵蓋新增的欄位。record 不得含 SSH alias、主機名稱或跳板機 IP。

### 5.8 Topology（Phase 2）

- `topology up/down/inventory/test/reset` 接受 `--remote`；每個 node 的操作經同一個 `remoteBackend`。
- `runTopologyNodesConcurrently` 的並行度在 remote 模式下受 `max_parallel` 限制。
- `--fresh`、`--ephemeral` 的「只清這次建立的 node」規則不變；「是否已存在」用 Worker 的 `get` 判斷。
- 不帶 `--fresh` 的 `topology up` 只在 `get` 回 `not_found` 時才建立該 node；其他錯誤（傳輸失敗、Worker 失敗）表示存在與否不明，整個指令停止，不對可能還活著的 node 發 `up`。
- `--remote` 加 `topology test --evidence-controller` 與 `vm-target test` 一樣在任何 ssh 之前拒絕（§3.2）。
- wire、clock recovery 用 `ExecStdin` 經 Worker 執行；rollback 之後的 rewire 與 fact cache 清理順序比照本機。
- `spec.Services` 不是空字串也不是 `none`，或任何 node 有 `service_capabilities` 時，remote 模式報錯（§3.2）。

---

## 6. 測試要求

每個工作項目的 DoD 都包含下列適用的部分：

- `go build ./...`、受影響 package 的 `go test`；懷疑有 race 的 package 加 `-race`。完整 `go test ./...` 交給 CI。
- gate 與分類要同時有「通過」與「觸發」的案例（AGENTS §5.12）。
- 解析外部指令輸出的地方，fixture 來自對驗收主機的真實擷取（AGENTS §5.6）：`virsh domuuid`、`uname -sm`、`sha256sum`、guest 的 host key 檔、ssh 在連線失敗時的 stderr 與結束碼。
- 不需要 KVM 的測試用假的 `ssh`（`PATH` 上的 shim）驅動：shim 在本機直接執行 Worker，或回傳預先準備的結果。
- 需要真實主機的測試比照 repo 既有 live test 的寫法（例如 `TestLiveGoApplyDriver`）：由環境變數指定 remote 與設定檔，沒有設定時 skip。
- 至少一個測試從 cobra 指令一路走到假 `ssh` 再讀回結果（AGENTS §5.15）。

---

## 7. 工作項目

W1–W3 互不相依，可各自一個 PR。W4 之後依序進行。

### W1：`sshdial` 接受 `HostKeyAlias`、`IdentitiesOnly`

- `allowedOptions` 加這兩個 key，其他不動。`IdentitiesOnly` 的值只接受 `yes`／`no`；`HostKeyAlias` 的值另加檢查 `^[A-Za-z0-9._-]+$`。
- 測試：`TargetFromHostVars` 接受 §5.4 的 host 條目並產生預期的 ssh 參數；`ProxyCommand`、`LocalForward`、未知選項、`IdentitiesOnly=maybe` 仍被拒絕。
- 用真實的 `ssh -G` 驗證產生的參數解析出預期的 `hostkeyalias`、`identitiesonly`、`proxyjump`、`userknownhostsfile`。

### W2：`Rollback`、`Reset` 之後清 fact cache（本機既有缺口）

- `Manager.Rollback`、`Manager.Reset` 成功還原之後呼叫 `m.dropFacts(ctx, t.inventoryNames())`；失敗時回傳錯誤。
- 測試：用可注入的 `dropFacts` 確認兩個方法各呼叫一次、主機清單正確、`dropFacts` 失敗時方法回傳錯誤；把呼叫拿掉時測試會失敗。
- 合併前先 `git grep` 其他會讓 guest 回到舊狀態的路徑（topology 的 cluster rollback、test chain 的 auto-rollback），確認它們經過這兩個方法或補上，並在 commit message 寫出搜尋範圍與結果。

### W3：`imagemanager` 的輸出改成可注入

- `Manager` 新增進度 writer（預設 `os.Stdout`，維持現有 CLI 輸出）；`imagemanager.go` 的 `fmt.Print*` 與 `cmd.Stdout = os.Stdout` 改寫到它。
- 掃 `internal/vmtarget` 其餘直接寫 `os.Stdout` 的地方，一併處理。
- 測試：writer 換成 buffer 時，`PrepareBaseImage` 的各分支不對 `os.Stdout` 寫任何東西；預設 writer 下輸出文字不變。

### W4：設定與 `--remote` 解析

- §4.1 的設定結構與驗證；§4.2 的旗標解析。
- 測試：每條驗證規則的通過與拒絕案例；`--remote` 在子指令前後、`=` 形式、`--remote ""` 蓋過 `default_remote`；`run`／`verify` 不把 `--remote` 傳給 ansible；沒有任何 remote 設定時所有既有指令的行為不變。
- 這個項目結束時，帶 `--remote` 的指令回報「尚未支援」並以非 0 結束（之後的項目逐一接上）。

### W5：Worker 與傳輸

- `vm-target worker`（隱藏）、`internal/vmremote` 的 request/response、§4.4 的結果分類、§4.5 的上傳。
- Worker 的進度輸出用 W3 的 writer 導到 stderr。
- 測試（假 `ssh`）：每個 `op` 的往返；未知 `v`／`op`／欄位被拒絕且沒有呼叫 Manager；request 超過 16 MiB 被拒絕；§4.4 表中四種結果各一個案例；Worker 在 stdout 多印一行時 Controller 判為傳輸失敗；逾時會終止子行程；`exec` 的 stdin 不出現在任何輸出或錯誤訊息裡；上傳的三個分支（已存在、不存在、雜湊不符）與 OS／架構不同被拒絕。
- 實跑（需要 §2.2 的 H1、H3）：對驗收主機執行上傳與 `list`，確認回傳空清單；確認遠端 binary 能啟動（若 binary 動態連結而無法啟動，把建置方式的要求寫進 runbook 並讓上傳後的檢查報出明確訊息）。

### W6：Controller 金鑰、host key、UUID

- §5.3、§5.6；`Options.ExtraAuthorizedKeys` 與 `buildSeed`；`Target.DomainUUID`、`Target.HostKey`；Worker 補讀 host key；Controller 的 session 目錄（`internal/vmremote.Session`：金鑰、known_hosts、`HostKeyAlias`）。`base_image_sha256` 移到 W8。
- 測試：公鑰驗證的每條規則；`ExtraAuthorizedKeys` 為空時 user-data 的 golden；UUID 相符、不符、state 沒有 UUID 三種情況；known_hosts 的內容與權限；路徑含不允許字元時 `up` 報錯。

### W7：`Target.Conn`、inventory、Phase 1 的 CLI 接線

- §5.1、§5.2、§5.4、§5.5；`up/down/list/show-inventory/ssh/shell/exec/wire/snapshot/rollback/reset/resize-disk/run/verify/test` 接上 `vtBackend`；§3.2 中屬於單一 VM 的拒絕規則。
- 測試：`Conn == nil` 的 inventory 與 ssh 參數 golden 不變；remote inventory 的 golden；`ssh -G` 對 remote 參數的解析；W1 的 `TargetFromHostVars` 接受 `show-inventory --remote` 的真實輸出；fact cache 在四個操作之後被清；`down` 對 `not_found` 冪等；§3.2 的每個拒絕案例。
- 實跑：§8 的 A1–A12。

### W8：Evidence

- §5.7。
- 測試：remote 模式的 record 含新欄位、不讀本機的 image 路徑、不含 alias 與主機名稱；本機模式的 record 不變。
- 實跑：§8 的 A13。

### W9：Phase 1 的文件與實跑紀錄

- `docs/runbooks/vm-target.md` 新增 remote 一節：前置條件（§2.1 的工具、目錄、sshd 設定）、設定檔、每個指令，以及 §3.2 的限制。指令與輸出只寫 A1–A13 實際跑過的，主機資訊用佔位符。
- `docs/evidence/vm-target/<change>.md`：candidate commit／tree、A1–A13 的結果、失敗路徑、未涵蓋範圍。

### W10：Phase 2 — topology

- §5.8；`topology up/down/inventory/test/reset` 接上 `vtBackend`。
- 測試：並行度不超過 `max_parallel`；`--fresh` 在任一 node 已存在時不建任何 node；`--ephemeral` 失敗時只清這次建立的 node；`services` 的拒絕案例；本機 topology 的既有測試不變。
- 實跑：§8 的 B1–B5；runbook 與 evidence 補上 topology。

---

## 8. 實跑驗收（對驗收主機）

每一列的 Expected 是外部可觀察的結果。實作時把這張表轉成測試腳本或 live test，Expected 的確切比對方式以第一次真實輸出為準，不要先猜。

### Phase 1

| # | 步驟 | Expected |
|---|---|---|
| A1 | `vm-target up --remote <id> --name t1 --hosts dns --base-image ubuntu-24.04` | 結束碼 0；遠端 `virsh list` 有 `<prefix>-t1`；本機 `virsh list --all` 沒有新增 domain |
| A2 | `vm-target list --remote <id>` | 列出 `t1`（沒有前綴）與它的 IP |
| A3 | 從本機直接 `ssh` 到 guest IP（不帶 ProxyJump，逾時 5 秒） | 連不上：證明本機沒有到 NAT 子網的路由 |
| A4 | `vm-target ssh --remote <id> --name t1 -- hostname` | 結束碼 0，印出 guest 的 hostname |
| A5 | `vm-target show-inventory --remote <id> --name t1` 的輸出存檔後 `ansible all -i <檔> -m ping` | `pong`，結束碼 0 |
| A6 | 同一份 inventory 交給 `sshdial.TargetFromHostVars` 再開 tunnel（live test） | 連到同一台 guest（比對 `/etc/machine-id`） |
| A7 | `vm-target exec --remote <id> --name t1 -- sh -c 'echo out; echo err >&2; exit 7'` | stdout `out`、stderr `err`，結束碼 0（與本機 `exec` 一致）；結束碼 7 送達 controller 由 `vmremote` 的測試鎖住 |
| A8 | `snapshot --tag s1` → 在 guest 建一個檔案 → `rollback --tag s1` → 檢查檔案 | 檔案不存在；之後 A4、A5 仍通過 |
| A9 | 把 session 目錄的 `known_hosts` 換成另一把合法但不相符的 key 後跑 A4 | 連線被拒絕，結束碼非 0；沒有退回不檢查 host key |
| A10 | 在遠端 `virsh undefine`＋重新定義一個同名但不同 UUID 的 domain（或直接改 state 檔的 `domain_uuid`）後跑 `vm-target exec` 與 `down` | 兩者都回 `uuid_mismatch`，domain 沒有被動到 |
| A11 | 預先在本機 fact cache 放入 `t1` 的假 facts → `rollback` | 該 cache 項目被移除 |
| A12 | `vm-target down --remote <id> --name t1`，再跑一次 | 第一次結束碼 0：遠端沒有該 domain、overlay、seed、DHCP reservation，本機 session 目錄與 ControlPath 目錄已刪除。第二次與本機一致，回報沒有這個 target（CLI 的打錯名字檢查；`Backend.Down` 本身對 not_found 冪等） |
| A13 | `vm-target test --remote <id> --name t2 --playbook <playbook> --spec <spec> --evidence-record <record>`（選一組能對空白 Ubuntu 跑完整 L1–L6 的 playbook 與 spec；實作時從 repo 既有的 vm-target 實跑紀錄挑） | L1–L6 全過；record 含 §5.7 的欄位，redaction 掃描 0 筆 |

另外兩個故障案例：

| # | 步驟 | Expected |
|---|---|---|
| A14 | 設定檔的 `ssh_host` 指向不存在的 alias，跑 `list --remote` | 回報傳輸失敗，結束碼非 0，沒有改用本機 backend |
| A15 | `up` 進行中從本機終止 ssh 子行程 | 指令回報「結果未知」；之後 `list --remote` 能看到實際狀態，`down` 能清乾淨 |

### Phase 2

| # | 步驟 | Expected |
|---|---|---|
| B1 | 兩個 node、互相 wire 的 topology（`services: none`）：`topology up --remote <id> --fresh` | 兩台都建立；各自能以另一台的名稱解析到對方 |
| B2 | `topology inventory --remote <id> --out <檔>` 後 `ansible all -m ping` | 兩台都 `pong`；group 與 topology 檔一致 |
| B3 | `topology test --remote <id> --ephemeral`（挑一支跨兩台的既有 playbook 與 spec） | 完整鏈通過；結束後遠端沒有殘留 |
| B4 | 先手動建其中一個 node，再跑 `topology up --fresh` | 失敗；沒有建立任何新 node；既有的那台沒被動到 |
| B5 | `topology test` 的 apply 步驟故意失敗 | 每台都 rollback；rewire 後 B2 仍通過；本機 fact cache 沒有這兩台的項目 |

### 中斷（本機 controller 被信號終止）

對已建置的 candidate 實跑；`list`／`exec` 用 `<kvm-alias>` 的唯一命名 target，信號直接送給 pilot（行程或其 process group，如終端機的 Ctrl-C）。「沒有 ssh／proxy 殘留」指 pilot 結束後 5 秒內，該次請求的 ssh 與它啟動的 proxy 行程都不存在。

| # | 步驟 | Expected |
|---|---|---|
| I1 | `vm-target exec --remote <id> --name <n> -- sleep 120` 進行中，對 pilot 的 process group 送 SIGINT | pilot 以 SIGINT 結束（shell 結束碼 130）；5 秒內沒有 ssh／proxy 殘留；stderr 說明 guest 指令可能仍在執行 |
| I2 | 同 I1，SIGTERM 只送給 pilot 的 pid | 結束碼 143；5 秒內沒有 ssh／proxy 殘留 |
| I3 | 同 I1，SIGHUP 送給 pilot 的 process group | 結束碼 129；5 秒內沒有 ssh／proxy 殘留 |
| I4 | 以 `nohup` 啟動（SIGHUP 被忽略）的 `vm-target exec … -- sleep 20`，對 process group 送 SIGHUP | pilot 繼續執行，指令正常結束，結束碼 0；沒有任何 ssh 被終止 |
| I5 | `vm-target up --remote <id> --name <n> …` 在 worker 的 ssh 出現約 10 秒後送 SIGINT 給 process group | 結束碼 130；stderr 有確切的 `pilot vm-target down --remote <id> --name <n>`；本機 session 目錄仍在；之後該 `down` 結束碼 0，遠端沒有該 domain，本機 session 目錄已刪除 |
| I6 | `vm-target list --remote <id>` 對全新（空的）`remote_data_dir`，在 EnsureWorker 的上傳進行中送 SIGINT 給 pilot 的 process group | 結束碼 130；最終的 worker 路徑只會是完整的 binary（sha256 等於預期值，只有上傳在信號前已完成時才存在），不會有被截斷的檔案；`bin/` 下沒有 `.pilot-upload-*` 暫存檔（上傳腳本在雜湊不符時自己刪除；只有遠端 shell 本身被殺時才可能留下暫存檔，由之後的 prune 在 60 分鐘後清除，這是可能的狀態，不是預期）；再跑一次同一個指令會上傳或驗證並結束碼 0 |
| H1 | `topology test --remote <id> --ephemeral --keep-on-failure`，apply 步驟故意失敗；依序照印出的 status、inventory、teardown 三個指令原樣執行 | 三個指令都帶 `--remote <id>`；teardown 之後遠端沒有這些 VM（用舊版 binary 的提示原樣執行會落在本機） |
| IB1 | 基準比對（與上面 Phase 2 的 B1 不同列）：同樣的 I1 步驟在**沒有這個修正的前一版 binary** | ssh 與 proxy 在 pilot 結束後仍然存在（證明 I1 會偵測到問題，不是恆真） |

### 「不知道」不等於「不存在」（MG3）

以下四列是對 `<kvm-alias>` 的實跑計畫，尚未執行；結果只記在 evidence record。每一列用唯一命名的 target，讀實際輸出。

| # | 步驟 | Expected |
|---|---|---|
| G1 | `vm-target down --remote <id> --name <n>`（target 存在） | 結束碼 0；之後在驗收主機上 `virsh -c qemu:///system list --all --name` 沒有該 domain；本機 session 目錄已刪；DHCP reservation 已移除；遠端 state 沒有該 target |
| G2 | 先在驗收主機上用 `virsh` 直接 `destroy`＋`undefine` 該 domain（繞過 pilot），再 `vm-target down --remote <id> --name <n>` | 結束碼 0（libvirt 正面確認 domain 不存在，冪等）；session 已清；target 目錄與 DHCP reservation 已移除 |
| G3 | （A10 重跑）把 worker state 裡該 target 的 `domain_uuid` 改成另一個值，`vm-target exec`、`down` | 兩者都回 `uuid_mismatch`，session 與 domain 都在 |
| G4 | 只對 worker 行程注入探測失敗：以一個 `PILOT_VIRSH_BIN` wrapper（它的 virsh 指向不存在的 socket URI），經 worker 的 ssh 呼叫（其他行程不受影響）；`vm-target down --remote <id> --name <n>`，然後 `get` | `down` 回 `ok: false`、`kind: failed`，結束碼非 0；`get` 回該 target（不是 `not_found`）；遠端 state 記錄、VM 目錄、DHCP reservation 與 libvirt 的 domain 都還在；本機 session 目錄（金鑰、known_hosts、ControlPath）都還在。拿掉注入後 `down` 成功並清乾淨 |

驗收結束後，遠端的 domain、DHCP reservation、`vm_dir`、`remote_data_dir` 的 state 與驗收前的基準比對，除了上傳的 binary 與 base image 之外沒有殘留。

---

## 9. 已知風險

| 風險 | 處理 |
|---|---|
| SSH 中斷時 `up` 可能已成功 | 不重試；訊息指引用 `list` 確認、`down` 清理（A15）。這是 D3 接受的限制 |
| 同時太多 SSH 連線被 sshd 丟棄 | `max_parallel` 上限 8、預設 4；Ansible 那一側靠 ControlMaster 每台 guest 一條連線 |
| pilot binary 若為動態連結，遠端 glibc 不同時無法啟動 | W5 實跑時確認；上傳後先執行一次遠端 binary 的檢查並給出明確錯誤 |
| 驗收主機磁碟只剩 43 GiB | 驗收用最小的磁碟大小；結束後清理；擴充由使用者處理（§2.4） |
| 重構碰到 evidence 最密集的 CLI 程式碼 | `Conn == nil` 的 golden 測試先寫、先綠，再改呼叫點 |
| libvirt 把 base image（整條 backing chain）改成 `libvirt-qemu 0600`，domain 拆掉後沒有改回（驗收主機實測） | 無法讀取時：golden image 改用 raw image、overlay 以 `qemu-img create -u` 建立、digest 取自 `<image>.sha256`（已實作並實跑） |
| `Manager.Up` 失敗後的 teardown 與 `Manager.Down` 原本是 best-effort（libvirt 回答不了時照樣丟掉 state 與 target 目錄，MG3） | 已改為「不知道＝拒絕」：teardown 以 UUID 動作並再查一次，沒有被 libvirt 正面確認 domain 已不存在就不移除任何東西（§5.6）；Worker 的 `ok`／`not_found` 因此只在確認之後出現，Controller 仍只在那之後刪 session（§5.2） |
| 連線中斷後遠端 worker 仍繼續（`ssh -T` 沒有 tty，sshd 不送 SIGHUP） | 回報「結果未知」；`list` 看得到、`down` 經同一個 domain lock 等它做完再拆（A15 實跑） |

---

## 10. 變更紀錄

| 日期 | 變更 |
|---|---|
| 2026-12-01 | 審查修正（merge gate P2 MG3，同一類第四次：「不知道」被當成「不存在」或「成功」）：`domainUUID` 把 virsh 無法啟動、結束碼非 0、被逾時殺掉、domain 不存在、輸出不是 UUID 全部回成同一個空字串，`checkDomainUUID` 視為「不檢查」，`Down` 與 `Up` 失敗路徑的 teardown 吞掉所有 virsh 錯誤後刪掉 state 與目標目錄，Worker 回 `ok`／`not_found`，Controller 因此刪掉 session，留下 Controller 再也到不了的 guest。改成三種結果（UUID／正面確認不存在／不知道），不知道一律拒絕；teardown 以 UUID 動作並再查一次；`Up` 失敗路徑在未確認時保留 state；Worker 的 `up` 也要求讀到 UUID（`RequireHostKey` 改名 `RequireIdentity`）；virsh 子行程移除 `VIRSH_DEFAULT_CONNECT_URI`（§5.2、§5.3、§5.6、§8 G1–G4、§9）。本機行為有意改變：libvirt 回答不了時本機 `down`／`topology down`／`--ephemeral` 清理會失敗並保留 state。 |
| 2026-12-01 | 審查修正（R-F2）：上傳腳本原本在串流被截斷時（`cat` 見到 EOF 回 0）仍把截斷的檔案 `mv` 到最終路徑，與「中斷不留下不完整 binary」的說法不符；改為雜湊相符才發佈、不符就刪暫存檔並失敗（§4.5），I6 的 Expected 對應更正，SIGQUIT／SIGPIPE 的說明改為臨時檢查、無測試涵蓋。 |
| 2026-12-01 | 審查修正：提示規則的範圍縮為 pilot CLI 印出的提示，worker 端訊息列為已知缺口；§5.2 補上中斷的限制（SIGQUIT、SIGPIPE、SIGKILL）；§8 新增 I6（上傳中被中斷）與 H1（`--keep-on-failure` 提示原樣執行）。 |
| 2026-11-30 | 審查修正（merge gate P2、SA P2）：(1) 隔離的 ssh 子行程在終端機信號下比 pilot 活得久（`childproc.Isolate` 的前提是呼叫端自己接信號，`vmremote.Client.run` 沒有）；新增 §4.4 的信號列、§5.2 的中斷規則與 §8 的 I1–I5／IB1。(2) `pilot vm-target …` 提示沒有重複 `--remote`，照印出的指令執行會落在本機；新增 §5.2 的提示規則（已知小缺陷「`topology up --remote` 的 inventory 提示少了 `--remote`」同時是這一類的一個案例）。 |
| 2026-11-30 | 審查修正（同一類：Controller 不得由 mutating op 的錯誤類別推論遠端狀態，第三次出現）。MR-1：Worker 的 `up` 以 `RequireHostKey` 要求 host key（讀不到走一般失敗路徑，不留下 Controller 到不了的 VM）；Controller 只在 `get` 回 `not_found` 且沒有 `--keep-on-failure` 時才刪它建立的 session。SA-1：`Backend.Down` 不再先 `get`（改用 `list`），host key 讀不到的 target 仍可 `down`；CLI 的 `down` 只在 `ErrNotFound` 時中止。MR-2：明確的 `--config` 指向不存在的檔案是錯誤（`config.LoadFile`），不當成空設定。 |
| 2026-11-26 | 初版計畫（26–43 人日，PR 0–8）。 |
| 2026-11-26 | Phase 2（W10）完成：實跑紀錄 `docs/evidence/vm-target/remote-vm-target-topology.md`（candidate `c119018`，B1–B5 全過）；已知小缺陷：`topology up --remote` 的 inventory 提示少了 `--remote`（2026-11-30 修正，見 §5.2 的提示規則）。 |
| 2026-11-26 | Phase 1（W1–W9）完成：實跑紀錄 `docs/evidence/vm-target/remote-vm-target.md`（candidate `55359bd`，A1–A15 全過）；驗收中發現並修正的問題記在該紀錄。 |
| 2026-11-26 | 自 `docs/tmp/` 移入 `docs/superpowers/specs/`。改寫成可實作規格：納入使用者的三項決策（D1–D3）與驗收主機的事實；以一次 SSH 一個 request 取代 framing／handshake；以 CLI 端小介面加 `Target.Conn` 取代 `Backend` 大介面；移除 `workflow test`、Go-native remote 驗收、session registry、pinned controller 路由、KVM CI；新增 W1–W3 三個獨立修正。 |
