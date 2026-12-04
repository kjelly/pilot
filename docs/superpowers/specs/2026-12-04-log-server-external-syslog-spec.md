# Pilot 改善計畫：外部設備 Syslog 接收（rsyslog）

> 狀態：**Ready for implementation**（範圍與安全決策已於 2026-12-04 由使用者確認，見 §1）
> 日期：2026-12-04
> Repository：[kjelly/pilot](https://github.com/kjelly/pilot)
> 參考基準：`main @ 8fcf4e7a803b2b6730106bf4d26678e13236abfa`
> Component：`log-server`（不新增 component）；下游沿用 `log-shipping`、`dashboard`
> 目標平台：**Ubuntu 24.04 LTS**（rsyslog 8.2312.x）。EL9 不在本期範圍。

本文件只列 coding agent 可以獨立完成並自行驗證的工作。需要 operator 決定或操作的事項（實際設備、管理網 ACL、容量規劃、正式 evidence 與上線授權）不在本文件，見 §9。

## 1. 已確認的決策

| # | 決策 | 影響 |
|---|---|---|
| D1 | 第一版含 UDP，選配、預設關閉；TCP 預設啟用 | 需新增 `imudp`，並更新「禁止 `imudp`」的既有 regression test（§7.7） |
| D2 | 只做 Ubuntu 24.04，EL9 另案 | 在非 Debian 系主機啟用本功能時 fail closed；不處理 SELinux UDP／TCP port label；不修 #365 |
| D3 | RELP 啟用時**不提供明文外部 listener 的例外**；兩者同時啟用即拒絕 | 不新增例外旗標，不修改 `pilot-siem-relp-check` 的安全語意 |
| D4 | #408 另開 PR；本功能的 restart 判斷改用 digest，不新增任何 systemd 時間戳解析 | 既有 10- drop-in 的 pending-restart 檢查原樣保留 |

## 2. 需求與完成定義

讓 Pilot 管理的中央 rsyslog server 可以透過 inventory／group_vars 設定，接收未由 Pilot 管理的外部主機及網路設備（Firewall、Switch、Router、NAS、其他 Linux/Unix 主機）送出的標準 Syslog。外部設備不需安裝 Pilot、Wazuh agent 或 auditd，也不需加入 Ansible inventory。

- 支援 Syslog over TCP 與 UDP，兼容 RFC 3164、RFC 5424；TCP 驗證 newline framing 與 octet-counted framing（RFC 6587）。
- 可設定綁定 IP、TCP／UDP port、允許的來源 IP 清單；預設不新增任何 listener，UDP 需明確 opt-in。
- 接受任意 facility／severity，不以 audit/auth facility 作為接收條件。
- 依實際傳輸來源 IP 隔離寫入 `siem_log_root/net-<IP>/network.log`，不混入 `audit.log`、`auth.log`、`wazuh-alerts.log`，也不進任何轉送規則。
- 沿用現有 logrotate；即使沒有部署 dashboard，落地仍獨立可用。
- 保留既有 TCP 514、RELP/mTLS、Wazuh forwarding 與自我轉送防迴圈契約。支援關閉、變更設定、rollback；重複 apply 本功能無額外變更。

## 3. 非目標（本期不做）

- EL9／SELinux（UDP 與自訂 TCP port label）、其他非 Debian 系 OS。
- RELP 與明文外部 listener 並存的任何例外。
- 由 Pilot 管理 UFW／firewalld 規則；既有 Step 6a／6b 的全來源開放行為不改，也不得套用到新 port。
- TLS syslog（RFC 5425）、HA relay、供應商專屬 parser、Wazuh decoder 匯入、SNMP polling、Agent 自動修復、第二套設備 registry。
- IPv6、CIDR／FQDN／萬用字元來源、多個綁定位址。
- impstats、queue／丟棄計數的新監控。
- 修正 #408（時間戳 CST 誤判）、#406（promtail bind mount 與 symlink）、#413（隱藏目錄）、#365。
- 外部日誌進 detection-engine：Loki 的 `host` label 會是 `net-<IP>`，而 detection-engine 只讀 `pilot_host`（#213），本期不處理。

明文 TCP／UDP 沒有密碼學身分驗證，也不承諾零遺失；UDP 來源 IP 可被偽造。這些在 runbook 明寫，不在 spec 宣稱已解決。

## 4. 現況（已對照 repository 核對）

| 項目 | 現況 |
|---|---|
| `contracts/log-server.yaml` | `exactly-one`；groupVars 為 `siem_receiver_tcp_port`（514）、RELP 相關、`siem_log_root`、logrotate 兩個數值。`endpoints` 只有靜態的 `tcp/514`。 |
| `playbooks/apply/log-server-apply.yml` | 單一 block/rescue，所有 step 帶 `[C1…C13]` 全部 tag。`10-siem-receiver.conf` 載入 `imtcp`／`imrelp`，`ruleset("siemReceiver")` 只路由 `local6`、`auth/authpriv` 與 Wazuh alert，其餘 `stop`。非 RELP 時 `imtcp` 綁萬用位址；RELP 時綁 `127.0.0.1`。 |
| 重啟判斷 | Step 6a 以 `date -d` 解析 `ActiveEnterTimestamp` 與 10- 檔 mtime 比較（#408 的問題點）；Step 7 做 listener 驗證，通過後才縮小 AppArmor 授權。 |
| `playbooks/files/pilot-siem-relp-check` | 只讀 `10-siem-receiver.conf`（`profile['config']`），要求恰好一個 `imtcp` 且綁 `127.0.0.1`。獨立的 20- drop-in 不會被它看到，也不得放寬它。 |
| 防火牆 | Step 6a／6b 只在 UFW／firewalld active 時，對 `siem_receiver_tcp_port`（或 RELP port）開放**全來源**。 |
| `rsyslog-selinux-tcp-port.yml` | 只處理 TCP；本期不使用。 |
| logrotate | `siem-incoming` 的 glob 為 `{{ siem_log_root }}/*/*.log`，已涵蓋 `net-<IP>/network.log`；`su {{ siem_log_owner }}`。 |
| `log-shipping` | Promtail 路徑 `{{ siem_log_root }}/**/*.log`，`host` label 取自 `…/(?P<host>[^/]+)/[^/]+\.log`，外部來源的 label 預期為 `net-<IP>`（需實測）。 |
| 既有測試 | `log_server_regression_test.go` 禁止 `module(load="imudp")`、`siem_receiver_udp_*`；`TestRegression_RsyslogDynaFilePathsAreSecpathReplaced` 要求 dynaFile 路徑的每個 `%property%` 只帶 `secpath-replace`；`TestRegression_LogServerReceiverUsesDedicatedRuleset` 鎖獨立 ruleset。 |

過去曾因 network input 落入 default ruleset，造成 rsyslog 自我轉送與磁碟耗盡。新 input 必須綁獨立 ruleset，不可進 `siemReceiver` 或 default ruleset。

## 5. 架構

```mermaid
flowchart TD
    FW[Firewall / Switch / Router / 外部主機] -->|TCP 或 UDP, 預設 5514| N[networkReceiver ruleset]
    L[Pilot Linux audit/auth sender] -->|既有 TCP 514 或 RELP mTLS| S[siemReceiver ruleset]
    subgraph LOG[既有 Pilot log-server / rsyslog]
        N -->|來源 IP allowlist| NF["siem_log_root/net-IP/network.log"]
        S --> SF["siem_log_root/hostname/audit.log, auth.log, wazuh-alerts.log"]
    end
    NF --> P[既有 log-shipping / Promtail]
    SF --> P
```

設計：保留 `/etc/rsyslog.d/10-siem-receiver.conf` 不動，新增由 `log-server-apply.yml` 管理的 `/etc/rsyslog.d/20-pilot-network-receiver.conf`。兩份 drop-in 在同一個 block/rescue 交易內處理。新規則只作用於新 input；`net-` 前綴避免與 hostname 目錄混淆（前綴不是身分認證）。exact-IP allowlist 同時限制了可建立的目錄數量。

## 6. Configuration contract（新增）

新變數須同時進入 `contracts/log-server.yaml` groupVars、`docs/verification/log-server.md` §1.5 與 `group_vars/log-server.example.yml`，且不得宣告在 play `vars:`（用 `always` 的 `set_fact` 補預設值，見 AGENTS §4.5 第 3 點）。

| 變數 | 型別 | 預設 | 驗證／語意 |
|---|---|---|---|
| `siem_network_syslog_enabled` | boolean | `false` | master switch。`false` 時移除本功能管理的 20- drop-in，不刪歷史日誌。 |
| `siem_network_syslog_tcp_enabled` | boolean | `true` | master 開啟時是否啟用 TCP input。 |
| `siem_network_syslog_udp_enabled` | boolean | `false` | master 開啟時是否啟用 UDP input。 |
| `siem_network_syslog_tcp_port` | integer | `5514` | 1–65535 十進位；不得等於 `siem_receiver_tcp_port`。 |
| `siem_network_syslog_udp_port` | integer | `5514` | 1–65535 十進位；可設 514；與 TCP port 同號可共存。 |
| `siem_network_syslog_bind_address` | string | 空 | 啟用時必填；單一 IPv4 unicast，非 loopback、非 `0.0.0.0`、非 multicast／broadcast，且必須是這台主機已配置的位址。 |
| `siem_network_syslog_allowed_senders` | stringList | `[]` | 啟用時必填且非空；每項為標準 dotted-decimal IPv4 unicast（不接受前導零、CIDR、FQDN、`*`、空白）；去重並穩定排序。 |

契約語意：

- `enabled=true` 時 TCP 與 UDP 至少啟用一個。布林必須是真正的 boolean；port 拒絕空值、浮點、負數、非十進位、boolean 被當整數。
- `enabled=true` 且 `siem_receiver_relp_enabled=true` → **拒絕**（D3）。
- `enabled=true` 且 `ansible_os_family != 'Debian'` → 拒絕（D2）。
- `enabled=false` 時不驗證其餘新變數，讓操作員能用安全退場移除舊 listener。
- 所有 gate 在改寫設定、開 port 或重啟之前完成，標 `always`，並與 §7.3 的 stage／環境 group gate 之後的既有 gate 並列。
- 來源 IP 以標準 IP parser 驗證並 canonicalize，不得把未驗證字串插入 RainerScript 或 shell。
- `contracts/log-server.yaml` 的 `endpoints` 是靜態宣告，**不得**無條件加入 5514；本期不擴充 contract schema，endpoint 由條件式 preflight 與驗證列涵蓋。

範例（IP 為站台範例）：

```yaml
siem_network_syslog_enabled: true
siem_network_syslog_tcp_enabled: true
siem_network_syslog_udp_enabled: true
siem_network_syslog_tcp_port: 5514
siem_network_syslog_udp_port: 5514      # 只能 UDP/514 的設備改 514，不動既有 TCP 514
siem_network_syslog_bind_address: '10.20.0.10'
siem_network_syslog_allowed_senders:
  - '10.20.0.1'
  - '10.20.0.2'
```

## 7. 實作規格

### 7.1 rsyslog drop-in（設計示意，須以 Ubuntu 24.04 的 rsyslog 8.2312 實測後定案）

```rsyslog
# Managed by Pilot (log-server-apply.yml). Do not edit manually.
# imtcp is loaded by 10-siem-receiver.conf; imudp only when UDP is enabled.
module(load="imudp")

template(name="PilotNetworkLogPath" type="string"
         string="{{ siem_log_root }}/net-%fromhost-ip:::secpath-replace%/network.log")
template(name="PilotNetworkLogLine" type="string"
         string="%rawmsg:::drop-last-lf%\n")

ruleset(name="networkReceiver") {
    if ($fromhost-ip != "10.20.0.1" and $fromhost-ip != "10.20.0.2") then {
        stop
    }
    action(type="omfile" dynaFile="PilotNetworkLogPath"
           template="PilotNetworkLogLine" createDirs="on")
    stop
}

input(type="imtcp" address="10.20.0.10" port="5514" ruleset="networkReceiver")
input(type="imudp" address="10.20.0.10" port="5514" ruleset="networkReceiver")
```

要求：

- 以 Ansible template 渲染；只渲染已啟用的 input；`module(load="imudp")` 只在 UDP 啟用時出現且只一次；allowlist 比對由已驗證的清單產生（等價寫法需以真實 rsyslogd 證明語意相同）。
- 20- 對 `imtcp` module 的依賴來自 10- 的載入順序；以真實 rsyslogd 驗證載入順序，`rsyslogd -N1` 對整份 config 無錯誤。
- 授權與路徑決策只用 `$fromhost-ip`，不用 `$HOSTNAME`；路徑 template 的 `%fromhost-ip%` 只帶 `secpath-replace` 這一個 option（不得併用其他 option，見 AGENTS §5.11 第 7 點）。
- 外部訊息自稱 `local6`／`auth`／`local5`、`pilot-wazuh-alert`、惡意 hostname，仍只能進 `network.log`，不得落入 `siemReceiver` 或 default ruleset。
- 以 `rawmsg` 保留設備原始 PRI／header／payload。實測並記錄：內嵌控制字元、超長訊息（`maxMessageSize`）、無 tag 的 RFC 3164 的實際行為；不得更動全域 parser 設定。
- 新目錄與檔案由既有 rsyslog service 身分建立，owner／mode 與既有 hostname 目錄一致，log-shipping 讀得到；不放寬權限。沿用 `siem_log_root` 的 confinement 與 AppArmor（含 `siem_log_root` 不在 `/var/log` 底下的情況）。
- 停用時只移除本功能擁有的 20- drop-in 與其 applied-state 記錄，保留歷史 `network.log`、10- drop-in 與其他服務設定。

### 7.2 禁止事項（以 regression test 鎖住）

- Step 6a／6b 的 UFW／firewalld loop **不得**納入新 port。
- 不放寬 `pilot-siem-relp-check` 的任何檢查，不修改 10- drop-in 的內容與其 mtime 判斷。
- 不新增任何 `systemctl show … Timestamp` 或 `date -d` 解析（D4）。
- 新 rows 不得使用會 fail open 的寫法：否定式 `! cmd | grep`、`cmd; echo $?` 以外的整數讀法、stdout 夾雜整數以外文字（#411、#385、#387）。負例必須證明目標狀態，不只是「grep 沒找到」。

### 7.3 Preflight、apply、rollback（同一交易）

在現有 `log-server-apply.yml` 的 block/rescue 內整合，所有新 step 帶 `[C1…C13]` 與新 row 的全部 tag（單一交易，不允許 `--tags Cx` 只套用半份）。

1. **Gate（pre_tasks，`always`）**：解析預設值 → 驗證型別／IP／port／D2／D3 → 唯讀檢查：
   - bind address 是否為本機已配置位址（`ansible_facts`）。
   - TCP／UDP 各自的 socket owner：同協定、同 port、位址重疊（同位址或萬用位址）且 owner 不是 rsyslogd（含 `docker-proxy`）時立即 fail；owner 是 rsyslogd 且屬本功能（比對 applied-state 記錄）時視為 idempotent rerun。不得殺程序或接管 port。
2. **Snapshot**：把 20- drop-in 與 applied-state 記錄加入現有 `log_server_snapshot` 清單（存在、內容、owner／mode），沿用現有 rescue 的還原與「新建則移除」路徑。
3. **Render**：20- drop-in（啟用）或移除（停用）；`rsyslogd -N1 -f /etc/rsyslog.conf` 驗整份 config，通過才重啟。
4. **Restart 判斷**：20- 變更，或 applied-state digest 與期望值不同時才重啟。digest 涵蓋「功能是否啟用」、20- 內容 hash、10- 內容 hash。這可偵測中斷的 apply、停用（20- 刪除）與 port 變更，且不解析時間戳。
5. **Postcondition（有限時間輪詢）**：rsyslog active；每個啟用的 socket 以 `ss -Hlntp`／`ss -Hlnup` 驗證 protocol／address／port 且 owner 為 rsyslogd；停用或舊 port 不再由 rsyslogd 監聽（以 applied-state 記錄的上一輪 socket 清單比對）；既有 10- 接收器的 Step 7 檢查仍通過。`unknown`、`pending-restart` 不算成功。
6. **成功後才寫 applied-state 記錄**（digest 與 socket 清單；位置在 `/var/lib/pilot` 下，不放 `/etc/rsyslog.d`）。**AppArmor 縮權（Step 7a）只在上述 postcondition 全部成立時執行。**
7. **Rescue**：還原 20-／applied-state／10-，先 `rsyslogd -N1`，僅在安全時重啟舊設定；確認舊 socket 恢復後才縮小 AppArmor 授權；無法確認時保留必要授權並如實報告 degraded。不回滾已接收的日誌。
8. `--check --diff` 不修改檔案、port 或 daemon，且不宣稱未實跑的功能已通過。

### 7.4 Storage 與 rotation

```text
/var/log/siem/
  net-10.20.0.1/network.log
  managed-host-01/audit.log
  managed-host-01/auth.log
```

沿用 `*/*.log` logrotate 與 Promtail `**/*.log`，不新增 logrotate policy（避免兩份 policy 匹配同一檔案）。以 `logrotate -d` 證明 `net-*/network.log` 被涵蓋且身分為 `su <siem_log_owner>`；HUP 後新事件可寫入。

## 8. Verification spec（新 row）

保留 C1–C13，不修改既有 row 的 Expected。新 row 自 C14 起，寫進 `docs/verification/log-server.md`、§1.5 變數契約表、§6 tag mapping 與 `cmd/pilot/cmd/tag_coverage_spec_log_server_test.go`（沿用 `registerSpecTag`，不改 `tag_coverage_test.go`）。

**單機 row（`pilot verify`）：**

| Row | 驗收 |
|---|---|
| C14 | 停用時：無 20- drop-in、無 `networkReceiver`、applied-state 為停用；啟用時：20- 內容與 resolved 設定一致。 |
| C15 | TCP 啟用：rsyslogd 實際監聽指定 IP／port；停用：無本功能的 TCP listener。 |
| C16 | UDP 啟用：rsyslogd 實際監聽指定 IP／port；停用：無本功能的 UDP listener。不得把 docker-proxy 等他程序的 socket 當成功。 |
| C17 | 所有新 `input(...)` 都綁 `networkReceiver`；沒有任何新 input 綁 `siemReceiver` 或 default ruleset；10- 內容 hash 與 apply 前相同。 |

**跨主機檢查（chain playbook，不勉強塞進單機 row）：** 新增 `playbooks/test/log-server-network-syslog-chain.yml`（比照 `siem-relp-chain.yml`、`audit-forward-queue-chain.yml`），與 `docs/topologies/log-server-network-syslog-topology.yaml`。拓樸：`log-server`（Ubuntu 24.04，同時是 `audit-log-forwarding` 自我轉送 client）＋ `sender-a`、`sender-b`（allowlist 內）＋ `sender-denied`（不在 allowlist，且封包確實到達 listener）。檢查內容（以唯一 nonce、有限時間輪詢、真實不同來源 IP）：

| 檢查 | 驗收 |
|---|---|
| X1 | TCP：RFC 3164／RFC 5424、newline 與 octet-counted framing，nonce 落在 `net-<該來源 IP>/network.log`。 |
| X2 | UDP 啟用：同上；UDP 未啟用：對該 port 送 UDP 不落地且無 listener。 |
| X3 | `sender-denied` 的 nonce 不落地、不轉送；同一輪 allowlist 內的正向 control 必須成功（避免服務故障被當成負例通過）。 |
| X4 | 來自 allowlist 來源、自稱 `local6`／`auth`／`local5`、hostname 為 `..`／`.hidden`、內嵌控制字元的訊息，只出現在該來源的 `network.log`；`audit.log`、`auth.log`、`wazuh-alerts.log` 不變；無轉送迴圈；`siem_log_root` 外無新檔；目錄與檔案 owner／mode 正確。 |
| X5 | `siem_receiver_relp_enabled=true` 且 `enabled=true`：apply 在任何變更前失敗，10- 與 20- 與 socket 狀態與執行前相同；RELP 啟用但 `enabled=false`：行為不變。 |
| X6 | 變更 IP／port／allowlist、關閉 TCP／UDP／整體後：舊 socket 消失、新設定生效、歷史日誌保留；人為中斷（寫入 20- 後、重啟前）的 apply，重跑可收斂。 |
| X7 | 強制 logrotate：新舊檔 owner／mode 正確，HUP 後新事件可寫入，C12 身分不變。 |
| X8 | 負例：TCP／UDP port 衝突（另一程序佔用）、非法參數、非 Debian 啟用、rsyslog 語法失敗、postcondition 失敗：gate 或 rollback 正確，既有 SIEM 服務可用，非 Pilot 檔案與服務未被接管。 |
| X9 | 同一設定連續 apply 兩次：第二次本功能無變更、rsyslog 未重啟（PID 不變）；完整 chain 的 L6 `changed=0`。 |
| X10 | 有 dashboard 的拓樸：nonce 在 Loki 以 `host="net-<IP>"` 查得到且沒有重複 stream；無 dashboard：落地獨立通過，Loki 項目標為 not applicable。 |

## 9. 不在本文件的工作（需要使用者）

以下無法由 coding agent 單獨完成，由使用者另行決定或操作；實作不以它們為前提：

1. 實際設備清單、管理 IP、設備支援的 transport／framing，以及設備端 Syslog 設定與實際送件 smoke test（設備相容性只有實測過的型號才可宣稱）。
2. 管理網的 host／network firewall ACL、anti-spoofing、VRF／routing；Pilot 不管理 firewall，沒有 ACL 的環境不應上 production。
3. 容量規劃：以 `平均 bytes/event × EPS × 86400` 估算每日寫入量，並決定共用磁碟的 retention 是否需要 network 專屬政策（既有 `rotate=14`、`maxage=90` 不保證保留 90 天）。
4. 正式 candidate evidence run 的時機與授權、staging／prod 上線授權。
5. #408、#406、#365、#413 與 EL9 支援的後續處理。

## 10. 工作項目（coding agent）

依序進行；spec 先確定，再寫 playbook（AGENTS §0.2、§3.0）。每個 WI 完成需附對應測試與命令輸出。

| WI | 內容 | 完成條件 |
|---|---|---|
| WI-0 | 讀 `AGENTS.md`、`TESTING.md`、`.agents/skills/spec-driven-feature-workflow/SKILL.md`；以真實 rsyslog 8.2312（Ubuntu 24.04 VM）擷取：`$fromhost-ip` 值、allowlist 比對寫法、`imtcp` 載入順序、控制字元與超長訊息行為、`ss` 輸出格式；記錄 `go test` 與 `pilot spec --lint` 的基準 | 擷取結果存 `.verification/`；§7.1 示意定案；§8 的 row 與 X-檢查確認可表達 |
| WI-1 | 更新 `contracts/log-server.yaml`（§6 的 7 個 groupVars）、`group_vars/log-server.example.yml`、`docs/verification/log-server.md`（版本、§1 平台註記、§1.5、C14–C17、§6 mapping、§8 變更紀錄、移除「不收 UDP」敘述並改成「預設不收，UDP 為 opt-in」）；`pilot spec --lint` 0 errors | lint 通過；`TestRegression_SpecInputsAreDeclaredContractInputs`、`TestRegression_ApplyPlayVarsDoNotShadowInventoryInputs` 通過；`pilot edit` 能呈現新變數 |
| WI-2 | 先寫失敗的 regression test：變數契約與 gate（型別／IP／port／D2／D3）、20- 渲染（停用時無 UDP module）、§7.2 禁止事項、tag 全覆蓋、既有 `imudp` 禁止測試改為「只允許出現在 20- 模板且受 UDP 啟用條件保護，不得出現在 10-」 | 新測試先失敗後通過；既有 C1–C13 相關測試維持通過 |
| WI-3 | 實作 gates、snapshot、20- drop-in、restart digest、postcondition、applied-state、rescue（§7.3）；全部 step 帶完整 tag；`--syntax-check`、`--list-tags` 通過 | `go test` 觸及 package 全綠（`internal/spec`、`cmd/pilot/cmd` 整個 package） |
| WI-4 | 真實 rsyslogd 行為測試（比照 `log_server_hostname_path_regression_test.go`）：每個 payload 落在 `net-<IP>/network.log` 恰好一層；對舊寫法（無 allowlist、用 `$HOSTNAME`、未用 secpath）逐個證明 oracle 會失敗；allowlist 通過與觸發兩種案例；`TestRegression_RsyslogDynaFilePathsAreSecpathReplaced` 納入新 template | 新增與既有 lint 均通過；突變驗證已記錄 |
| WI-5 | 拓樸、chain playbook 與 X1–X10；`docs/topologies/log-server-network-syslog-topology.yaml`、`playbooks/test/log-server-network-syslog-chain.yml` | 在 vm-target 對**全新** VM 跑 `--check --diff`、apply、檢查、L6 全部通過；負例與故障注入各觸發一次；結果寫入 `.verification/`（開發階段紀錄，不是正式 candidate evidence） |
| WI-6 | 文件：`docs/runbooks/log-server.md`（啟用／停用／排錯順序、ACL 與明文邊界、UDP 偽造與 NAT 影響、容量估算公式、已知限制）、`docs/runbooks/siem-relp-mtls.md`（RELP 啟用時拒絕外部明文 listener 的政策）、`docs/network-firewall-matrix.md`（新 ingress 與「Pilot 不管理」）；runbook §0.5 事實快照更新為未正式驗證前的真實狀態；不得連到 `.verification/` | `git grep` 無死連結；與 spec 一致 |
| WI-7 | 若需要，補 `docs/verification/log-shipping.md` 的 `net-*` label 證明（X10 對應）；`AGENTS.md` §8 變更紀錄新增一列 | 與 X10 結果一致 |
| WI-8 | 提交前檢查：`go build ./...`、`gofmt`、觸及 package 的 `go test`、`make playbook-lint`、`make lint`；整理並列出尚未涵蓋的範圍 | 輸出附在 PR 描述；正式 evidence 依 §9 第 4 點等使用者指示 |

建議以單一 PR 交付 spec、contract、playbook、regression test（AGENTS 規定同一變更需一起），正式 target evidence 以後續 evidence-only commit 補上。

## 11. 已知風險與相關 issues

| Issue | 與本功能的關係 |
|---|---|
| #408 | 既有 pending-restart 檢查有 CST 誤判；本功能以 digest 避開，不修也不擴大。 |
| #411、#385、#387 | verify matcher fail-open；新 row 寫法受 §7.2 約束，並以 `pilot verify --probe` 確認語意。 |
| #406 | root 的 promtail bind-mount `siem_log_root`；外部來源日誌也會被送進 Loki，風險面變大但屬既有問題，已列入 runbook 已知限制。 |
| #413 | 隱藏目錄不被 logrotate 輪替；新路徑以 `$fromhost-ip` 組成，不受影響，既有 hostname 路徑的問題不在本期。 |
| #213、#78 | Loki `host` label 與 `pilot_host`；外部日誌不進 detection-engine（§3）。 |
| #198 | 真實 ansible／logrotate 行為測試在 CI 可能被 skip；新增的真實 rsyslogd 測試沿用既有測試對 rsyslogd 缺席的處理方式，並在 PR 描述說明 CI 是否真的執行它們。 |
| #86、#211 | SELinux 與 UDP 歷史；本期不碰 EL，也不恢復 Wazuh 的 UDP 輸出。 |

- UDP 與明文 TCP 無身分驗證；allowlist 是第二層檢查，不是 connection filter，也不能防來源偽造。
- UDP best-effort；TCP 也不保證端到端 durable。本期不提供丟棄率的承諾與量測。
- 既有 514／TCP 在非 RELP 時仍綁萬用位址，哪些來源可連入由站台 ACL 決定，Pilot 不處理。

## 12. 參考

rsyslog 官方文件：[imtcp](https://docs.rsyslog.com/doc/configuration/modules/imtcp.html)、[imudp](https://docs.rsyslog.com/doc/configuration/modules/imudp.html)、[message properties](https://docs.rsyslog.com/doc/configuration/properties.html)、[fromhost-ip](https://docs.rsyslog.com/doc/reference/properties/message-fromhost-ip.html)。官方文件描述的是當前版本，不能取代 Ubuntu 24.04（rsyslog 8.2312）的 runtime 驗證；§7.1 的設定片段是設計示意，尚未執行 `rsyslogd -N1`。
