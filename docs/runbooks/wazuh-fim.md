# Runbook — wazuh-fim（Wazuh agent：檔案完整性監控 FIM + auditd who-data）

> 撰寫日期：2026-07-06 (UTC)；v1.1 更新：2026-07-06 (UTC)
> 對齊：`docs/verification/wazuh-fim.md`（v1.8）、`playbooks/apply/wazuh-fim-apply.yml`
> 維護者：sre

---

## 0. 目標與範圍

在一台 Ubuntu 24.04 vm-target 上部署 **Wazuh agent**，對可設定的目錄清單
（預設 `/etc`、`/boot`，**可依主機覆寫**，見 §2.3）做即時檔案完整性監控
（FIM/syscheck），whodata 模式（底層由 auditd 提供事件來源）取得 who-data
（誰、透過什麼程序、什麼時候改了檔案），並向中央
`docs/runbooks/wazuh-manager.md` 註冊回報。

本 runbook 依賴 `wazuh-manager.md` 已先部署完成（agent 註冊需要一個可連的
manager；manager 不存在時 agent 仍可先裝好本機 FIM 規則，見 §2.2）。

---

## 1. §0.5 事實快照（AGENTS.md §2）

```
$ go run ./cmd/pilot vm-target list
wazuh-fim      running  192.168.122.6  2  2048  20  2026-07-06
wazuh-manager  running  192.168.122.5  4  8192  60  2026-07-06

$ go run ./cmd/pilot vm-target show-inventory --name wazuh-fim
all:
  hosts:
    wazuh-fim:
      ansible_connection: ssh
      ansible_host: 192.168.122.6
      ansible_user: ubuntu
      ...
```

**規格對齊**：vm-target 的 inventory 只有單一 host key，playbook
`hosts: "{{ target_group | default('wazuh-fim') }}"` 直接命中，不需要
`-e target_group=` override（同 `log-server.md`/`wazuh-manager.md` 的設計）。

無 vault 依賴（開放式 enrollment，見 spec §5 的加固建議）。

### 1.1 agent 啟動預算（Issue #475）：目前有效的事實、假設與未修正的部分

目前有效的行為（細節與數字以 spec §2「agent 啟動預算」為準）：套用在任何可能啟動或重啟 `wazuh-agent` 的步驟之前，
由 coordinator 的 `agent-start-budget-ensure` 建立 `/etc/systemd/system/wazuh-agent.service.d/10-pilot-start-timeout.conf`
（只有 `[Service]` 與 `TimeoutStartSec=300`）並 `systemctl daemon-reload`。300 秒是 coordinator 的常數，不是 inventory
變數；drop-in 只設 `TimeoutStartSec`，所以 `TimeoutStopSec` 不變（沒有 drop-in 的原生擷取讀到 45 秒）。pilot 對 agent 的等待時限由它推導（start 330 秒、restart 375 秒、Step 11a 的 `SETTLE_WAIT`
465 秒）。驗收是 spec C12（`systemctl show wazuh-agent -p TimeoutStartUSec` 要是 `5min`）。

操作者要點：

- **覆寫**：想用別的值，寫在 `/etc/systemd/system/wazuh-agent.service.d/override.conf`（或任何排在
  `10-pilot-start-timeout.conf` 之後的檔名），然後 `systemctl daemon-reload`。systemd 以檔名排序套用，`override.conf` 勝出。
  這時 C12 會 FAIL（有效值不是 `5min`）：這是刻意的，C12 驗有效狀態；pilot 的等待時限仍照 300 秒推導，所以把預算調得
  比 300 秒更長時，pilot 可能在 systemd 之前放棄等待。
- **drop-in 不會被移除**：rollback、`pilot hotfix wazuh-agent-skew` 與 host decommission 都不刪它（它只是 systemd 等待啟動的
  上限，不含 agent 的狀態；刪掉只會讓下一次安裝回到上游的 45 秒）。要手動移除：刪檔後 `systemctl daemon-reload`。
- **測試用的慢啟動 fixture**：`playbooks/test/fixtures/wazuh-fim-slow-start-fixture.yml` 在 agent 上加一個測試用 drop-in，
  讓 agent 的啟動變慢或失敗（兩個檔名都排在 pilot 的 drop-in 與 `override.conf` 之後，只增加延遲或失敗、不決定逾時）：
  `-e slow_start_seconds=<秒>`（預設模式 `present`，`zz-pilot-test-slow-start.conf` 的 `ExecStartPre=/bin/sleep <秒>`，預設
  150 秒）、`-e slow_start_mode=fail`（`zz-pilot-test-fail-start.conf` 的 `ExecStartPre=/bin/false`，啟動約 1 秒內
  `Result=exit-code`）、`-e slow_start_mode=absent`（兩個都移除）；每個模式只留下自己的 drop-in，重跑 `changed=0`，
  `--check` 不寫入也不 reload。整條版本鏈（docker、receiver、manager、agent）用
  `playbooks/test/fixtures/wazuh-version-slow-start-topology.yml`：它與 `wazuh-version-topology.yml` 相同，只在
  `wazuh-fim-apply.yml` 之前多匯入這個 fixture。apply 不讀也不寫這些檔案。
- **已知限制（沒有程式修正）**：`--skip-tags` 只跳過 `C1`、`C2`、`C3`、`C4`、`C11`、`C12` 其中**一個** tag 時，預算 task
  會被跳過（它帶這六個 tag），但仍有會啟動或重啟 agent 的步驟照跑（Step 10 帶 `C3`、`C4`，Step 11 帶 `C3`，RedHat 的
  Step 11a 帶 `C11`；例如 `--skip-tags C1` 跳過預算 task、Step 10 照跑）。在還沒有 drop-in 的主機上，agent 就是在上游的 45 秒下
  啟動。所有 `--tags` 的選擇都沒問題（預算 task 的 tag 涵蓋每個啟動步驟的 tag，由 regression 鎖住）；不要用
  `--skip-tags` 排除其中一個 row 來套用。另外，`--check` 預覽不會顯示 drop-in 的寫入（#551）。

事實與假設（A1、A3 與 A4 的 AlmaLinux 9 部分已在 target 原生確認，2026-12-08；A2 只在 Ubuntu 24.04 確認；A4 的 Ubuntu 24.04 部分沒有結論）：

| # | 假設 | 狀態 |
|---|------|------|
| A1 | 上游 `wazuh-agent.service` 是 `Type=forking`、`KillMode=process`、`TimeoutSec=45`（start 與 stop 共用），沒有 drop-in 時 `TimeoutStartUSec=45s` | 已擷取：Ubuntu 24.04（systemd 255）與 AlmaLinux 9（systemd 252）的 `systemctl show`，AlmaLinux 的 `systemctl cat`（`internal/spec/testdata/native-captures/systemctl-show-wazuh-agent-timeouts.*`、`systemctl-cat-wazuh-agent.almalinux9.txt`） |
| A2 | `10-pilot-start-timeout.conf` 排在 `override.conf` 之前，所以 operator 的 override 勝出 | 已確認，**只在 Ubuntu 24.04（systemd 255）**，AlmaLinux 9 沒有做：`override.conf` 設 `TimeoutStartSec=45` 並 `daemon-reload` 後有效值是 `45s`、C12 的指令印 1，移除後又印 0（`systemctl-show-wazuh-agent-timeouts.operator-override.ubuntu2404.txt`） |
| A3 | `TimeoutStartSec=300` 載入後 `systemctl show -p TimeoutStartUSec` 印 `TimeoutStartUSec=5min`（C12 比對的字串） | 已確認：Ubuntu 24.04（systemd 255）與 AlmaLinux 9（systemd 252）在一個被拖慢到 150 秒的啟動成功之後，`-p Result -p TimeoutStartUSec -p ActiveState -p UnitFileState` 印 `5min`、`success`、`active`、`enabled`（`systemctl-show-wazuh-agent-timeouts.dropin.*`；載入 drop-in 後只讀了這四個屬性，`Type`、`TimeoutStopUSec`、`KillMode` 沒有重讀）；啟動失敗後（`Result=exit-code`、`Result=timeout`，`ActiveState=failed`、`UnitFileState=disabled`）仍是 `5min`（`systemctl-show-wazuh-agent-failed-start.*`） |
| A4 | `systemctl reload`（ExecReload）與 `daemon-reload` 後待處理的 job 受 `TimeoutStartSec` 限制 | AlmaLinux 9（systemd 252）已確認：ExecReload 卡住時在剛好 `TimeoutStartSec` 逾時（`TimeoutStartSec` 20 秒、`TimeoutStopSec` 5 秒）。Ubuntu 24.04（systemd 255）的探測被 `Connection reset by peer` 在 7 秒時中斷，**沒有結論**；`SETTLE_WAIT`＝60＋預算＋45＋60＝465 秒在 Ubuntu 上仍採較長的假設，等待是輪詢、unit 一進入穩定狀態就結束 |

這次沒有修正的部分（不要把它們當成已修；只有「在 300 秒內的慢啟動」被宣稱修正）：

- **F0 原始成因沒有重現**：Issue 的現場是一台約 49 萬個 process 的主機，啟動自然變慢；這次的驗證用 fixture
  （`ExecStartPre` 的 sleep）模擬「啟動超過 45 秒」，沒有重現那個真實負載，所以沒有證據顯示該主機現在能在 300 秒內啟動完。
- **F1 超過預算的啟動**：agent 啟動超過 300 秒時，systemd 仍在預算到期時以 `Result=timeout` 結束，套用失敗並 rollback
  （有上限的失敗，不是無限等待；實測在剛好 300 秒結束）。失敗訊息會附上 systemd 在 rollback 之前對 agent 最後一次啟動的
  判決（`Result` 與 `TimeoutStartUSec`），用它判斷是預算不夠還是別的原因。全新安裝的啟動失敗之後，rollback 的終態（needs-decision）
  還沒有決定：#549。
- **F2 hotfix 的 stop 逾時殘留**：`pilot hotfix wazuh-agent-skew` 的停止仍受上游 `TimeoutStopSec=45` 約束，停止逾時時
  已取消登記的 manager 端狀態與殘留，仍是 #522 記載的限制；停止逾時的殘留與 manager 重新註冊由 #550 追蹤，這次沒有動 hotfix。
- **F3 `--check` 的擬真度**：`agent-start-budget-ensure` 是 `script` task，`--check` 不執行（預覽不報告 drop-in 的
  變更，也不模擬 drop-in 生效後的啟動）；全新主機第一次真的套用才會建立它：#551。
- **audit-log-forwarding 的 re-arm**：它重啟 agent 時等待 375 秒，但不建立 drop-in（#552）。drop-in 只有在這個版本的
  wazuh-fim 套用過之後才存在；`site.yml` 的順序是 audit-log-forwarding 先於 wazuh-fim，所以對一台已有 agent 的主機做
  第一次全站部署時，那一步的重啟仍受上游的 45 秒約束。
- **#352**：與 agent 等待常數有重疊的整理由 #352 追蹤；本變更只把 agent 啟動相關的等待改成由預算推導（coordinator 與
  `audit-whodata.py` 各一份，測試鎖兩份相等），沒有整理其他等待常數。

---

## 2. 部署（apply）

### 2.1 標準情境：manager 已存在（註冊啟用）

> 自 Issue #244 起，啟用 enrollment 時 manager 必須是同一份 inventory 的 host（apply 在動 agent
> 之前先讀它的原生版本，見 `docs/verification/wazuh-fim.md` §2）；下面 2026-07-06 的單一 VM 加外部
> manager IP 紀錄是當時的實跑輸出，現行 apply 對這種組合會 typed 拒絕。

```bash
go run ./cmd/pilot vm-target up --name wazuh-fim \
    --ssh-user ubuntu --disk 20 --memory 2048 --vcpus 2 \
    --ssh-timeout 8m --boot-timeout 8m

go run ./cmd/pilot vm-target run --name wazuh-fim \
    playbooks/apply/wazuh-fim-apply.yml \
    -e wazuh_manager_host=192.168.122.5
```

**真實輸出**（2026-07-06，全新 VM 首次 apply）：

```
TASK [Step 0: Report whether manager enrollment is enabled this run] ***********
ok: [wazuh-fim] => {
    "msg": "wazuh_manager_host=192.168.122.5 — enrollment will be configured (spec C7-C9)."
}
TASK [Step 2: Import Wazuh apt GPG key (idempotent via creates:)] **************
changed: [wazuh-fim]
TASK [Step 3: Add Wazuh apt repository] ****************************************
changed: [wazuh-fim]
TASK [Step 4: Install wazuh-agent + auditd (spec C1, C2)] **********************
changed: [wazuh-fim]
TASK [Step 5: Append FIM whodata syscheck block to ossec.conf (spec C5, C6)] ***
changed: [wazuh-fim]
TASK [Step 6: Pin wazuh-manager -> 192.168.122.5 in /etc/hosts (spec C7)] ******
changed: [wazuh-fim]
TASK [Step 7: Point ossec.conf's <address> at the manager alias (or loopback placeholder) (spec C8)] ***
changed: [wazuh-fim]
TASK [Step 8: Check whether this agent is already enrolled (client.keys populated)] ***
ok: [wazuh-fim]
TASK [Step 9: Register with the manager via agent-auth (only once; spec C9)] ***
changed: [wazuh-fim]
TASK [Step 10: Ensure wazuh-agent + auditd enabled+started (spec C3, C4)] ******
changed: [wazuh-fim] => (item=wazuh-agent)
ok: [wazuh-fim] => (item=auditd)
TASK [Step 11: Restart wazuh-agent if config changed or a new enrollment just happened] ***
changed: [wazuh-fim]
PLAY RECAP *********************************************************************
wazuh-fim                  : ok=13   changed=9    unreachable=0    failed=0    skipped=0    rescued=0    ignored=0
```

**冪等驗證**（同指令再跑一次，注意 Step 9 正確 `skipping`——不會重新註冊）：

```
TASK [Step 9: Register with the manager via agent-auth (only once; spec C9)] ***
skipping: [wazuh-fim]
TASK [Step 11: Restart wazuh-agent if config changed or a new enrollment just happened] ***
skipping: [wazuh-fim]
PLAY RECAP *********************************************************************
wazuh-fim                  : ok=10   changed=0    unreachable=0    failed=0    skipped=2    rescued=0    ignored=0
```

### 2.2 過渡情境：manager 尚不存在（先裝 agent + FIM 規則）

```bash
go run ./cmd/pilot vm-target run --name wazuh-fim \
    playbooks/apply/wazuh-fim-apply.yml
# verify 時 C7-C9 預期 fail（見 spec §5），只看 C1-C6 是否全 pass
```

### 2.3 自訂監控路徑（v1.1，per-host 覆寫）

`wazuh_fim_directories` 可依主機覆寫，讓不同角色的主機盯不同路徑（真實
inventory 部署放進 `host_vars/<hostname>.yml`，見
`group_vars/wazuh-fim.example.yml`；這裡示範用 `-e` 帶入等效效果）：

```bash
go run ./cmd/pilot vm-target run --name wazuh-fim \
    playbooks/apply/wazuh-fim-apply.yml \
    -e '{"wazuh_fim_directories": ["/etc", "/boot", "/var/www"]}'
```

**真實輸出**（2026-07-06T07:32Z，`/var/www` 是本機一個全新、套件出廠設定
完全沒碰過的路徑）：

```
TASK [Step 0a: Report which paths this host is monitoring] *********************
ok: [wazuh-fim] => {
    "msg": "wazuh_fim_directories=['/etc', '/boot', '/var/www']"
}
```

`sudo grep "Monitoring path" /var/ossec/logs/ossec.log` 確認 `/var/www`
真的被納入 whodata 監控：

```
wazuh-syscheckd: INFO: (6003): Monitoring path: '/var/www', with options 'size | permissions | owner | group | mtime | inode | hash_md5 | hash_sha1 | hash_sha256 | whodata'.
wazuh-syscheckd: INFO: (6003): Monitoring path: '/etc', with options '... | whodata'.
wazuh-syscheckd: INFO: (6003): Monitoring path: '/boot', with options '... | whodata'.
```

再帶同一組清單重跑一次，`PLAY RECAP` 為 `changed=0`（冪等）；換一組不同的
清單重跑，`blockinfile` 會偵測內容差異、正確更新並重啟 agent。

---

## 3. 驗證（spec C1–C9）

```bash
go run ./cmd/pilot vm-target verify --name wazuh-fim \
    docs/verification/wazuh-fim.md
```

**真實輸出**（2026-07-06T07:14:46Z，§2.1 之後，預設路徑清單）：

```json
{"id":"C1","status":"pass","detail":"rc-from-stdout=0 matches expected 0"}
{"id":"C2","status":"pass","detail":"rc-from-stdout=0 matches expected 0"}
{"id":"C3","status":"pass","detail":"rc-from-stdout=0 matches expected 0"}
{"id":"C4","status":"pass","detail":"rc-from-stdout=0 matches expected 0"}
{"id":"C5","status":"pass","detail":"rc-from-stdout=0 matches expected 0"}
{"id":"C6","status":"pass","detail":"rc-from-stdout=0 matches expected 0"}
{"id":"C7","status":"pass","detail":"rc-from-stdout=0 matches expected 0"}
{"id":"C8","status":"pass","detail":"rc-from-stdout=0 matches expected 0"}
{"id":"C9","status":"pass","detail":"rc-from-stdout=0 matches expected 0"}
```

`verdict: PASS (pass=9 fail=0 skip=0)`。全部 rows 都是 `rc-from-stdout=`
（真正被 matcher 檢驗過，非回退到 ansible 進程自己永遠 0 的 exit code）。

**真實輸出**（2026-07-06T07:33:18Z，§2.3 之後，自訂清單 `["/etc", "/boot",
"/var/www"]`，manager 未設定）：

```
total: 9  pass: 6  fail: 3  skip: 0
verdict: FAIL
C7 fail  rc-from-stdout=2, expected 0   (manager 未設定，預期)
C8 fail  rc-from-stdout=1, expected 0   (manager 未設定，預期)
C9 fail  rc-from-stdout=1, expected 0   (manager 未設定，預期)
C1-C6    全部 pass
```

**這就是 C5 從 v1.0 改成通用檢查後的實際效果**：套用了完全不同的目錄清單
（含全新路徑 `/var/www`），C5（「至少一個目錄設定 whodata」）依然正確
`pass`，不會因為清單內容跟 v1.0 假設的 `/etc`/`/boot` 不一樣而誤判 fail。

---

## 4. 跨主機 cross-check（完整鏈路：FIM 變更 → manager 告警含 who-data → 轉送到 log-server）

C7-C9 只驗證「agent 端自己拿到憑證」，**不**驗證「manager 真的認得、真的
連上」；C1-C6 也只驗證「本機規則設定正確」，**不**驗證「規則真的觸發、
who-data 真的被附加」。完整鏈路的證明見
`docs/runbooks/wazuh-manager.md` §4（本文件不重複，指令與真實輸出都在
那邊）——簡述流程：

```bash
# 1. agent 端：觸發一筆真實檔案異動
go run ./cmd/pilot vm-target exec --name wazuh-fim -- \
    sudo sh -c 'echo "# PILOT-WAZUH-CHAIN-TEST $(date)" >> /etc/pilot-fim-chaintest.conf'

# 2. manager 端：確認 agent_control 顯示這台是 Active
#    （wazuh-manager v2.0 起是 Docker 部署,manager 端指令一律走 docker exec,
#      容器名見 wazuh-manager.md;agent 端本身完全不受影響）
go run ./cmd/pilot vm-target exec --name wazuh-manager -- \
    sudo docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_control -l

# 3. manager 端：確認告警含完整 who-data（見 wazuh-manager.md §4 的完整輸出）
go run ./cmd/pilot vm-target exec --name wazuh-manager -- \
    sudo docker exec single-node-wazuh.manager-1 sh -c \
    'grep "pilot-fim-chaintest" /var/ossec/logs/alerts/alerts.json'
```

**真實輸出（agent_control -l；agent 註冊狀態出自 v1.0 鏈路實測，
`docker exec` 指令形式已在 wazuh-manager v2.0 Docker 部署上重新實測——
無 agent 時只會列出 `ID: 000 ... (server)` 那行）**：

```
Wazuh agent_control. List of available agents:
   ID: 000, Name: wazuh-manager (server), IP: 127.0.0.1, Active/Local
   ID: 001, Name: wazuh-fim, IP: any, Active
```

---

## 5. 踩過的雷（實測 vm-target 時發現）

### 5.1 Wazuh 的 `ossec.conf` 允許附加新的 `<ossec_config>` 根節點，對同一路徑重複宣告是聯集不是覆蓋

跟 `wazuh-manager.md` §5.4 是同一個發現、同一個機制，這裡從 agent 端的
角度說明：套件出廠的 `<syscheck>` 本來就已經監控 `/etc`、`/boot`（在一個
逗號分隔的 `<directories>/etc,/usr/bin,/usr/sbin</directories>` 裡，沒有
`whodata`）。`wazuh-fim-apply.yml` 沒有去找、去改這行既有設定，而是在檔案
末端**附加**一個新的 `<ossec_config><syscheck><directories check_all="yes"
whodata="yes">/etc</directories>...` 區塊。

實測套用後 `ossec.log` 證實兩邊設定被正確合併，`/etc` 拿到聯集後的完整
選項：

```
wazuh-syscheckd: INFO: (6003): Monitoring path: '/etc', with options 'size | permissions | owner | group | mtime | inode | hash_md5 | hash_sha1 | hash_sha256 | whodata'.
wazuh-syscheckd: INFO: (6003): Monitoring path: '/bin', with options 'size | permissions | owner | group | mtime | inode | hash_md5 | hash_sha1 | hash_sha256 | scheduled'.
```

`/etc`（我們額外宣告過）多了 `whodata`；`/bin`（我们没碰）維持原本的
`scheduled`。這代表**完全不需要去理解或修改套件出廠的其餘設定**就能疊加
自己要的行為，風險面比「找到既有行、原地修改」小很多——同樣的技巧也用在
`wazuh-manager.md` 的 `<syslog_output>`。

### 5.2 who-data：本機管線在 agent 端可以驗證，事件歸因要在 manager 端看

who-data 有兩件事，要分開看：

1. **本機管線有沒有接上（agent 端可觀察）**：agent 的 syscheckd 要連上 auditd 這一側的 who-data endpoint
   （`/var/ossec/queue/sockets/audit`，一個 af_unix socket）。endpoint 有 listener、且 `wazuh-syscheckd`
   與它的 server 端互相連線，用 `ss -xHap` 在 agent 主機上就看得到；這不需要 manager。EL 上這是 spec C11
   （見 `docs/verification/wazuh-fim.md` §2），一般套用的 Step 11a 負責建立它，建不起來就讓套用失敗。
   原因：EL 的 `audit` 套件不含 af_unix plugin（`/sbin/audisp-af_unix` 由 `audispd-plugins` 提供），agent 首次
   啟動寫入的 `/etc/audit/plugins.d/af_wazuh.conf`（`active = yes`）也沒有東西讓執行中的 auditd 載入它——EL 的
   auditd 拒絕 `systemctl restart`、minimal EL9 沒有 `service` 指令，Wazuh 自己的重啟失敗並在 `ossec.log` 記錄
   `Could not launch command to restart Auditd`，syscheckd 退回 real-time。這時設定文字全部正確、C1–C10 全綠，
   但沒有 who-data：只看設定與服務狀態會漏掉它（本節先前「那個證據本來就不在這台主機上」的說法不成立，
   該管線的證據就在這台主機上）。
2. **事件歸因**：真正組裝出 `syscheck.audit`（`login_user`/`effective_user`/`process` 完整鏈）的是 manager 端的
   `wazuh-analysisd`；agent 只送出原始事件。「這個檔案是誰改的」的端到端證明仍然只能去 manager 的
   `alerts.json` 找（見 §4、`wazuh-manager.md` §4）。

C11 的邊界：只涵蓋 EL（RedHat family），Debian family 不斷言；不要求 kernel `wazuh_fim` watch，因為
`audit-log-forwarding` 在 #324 之前每次套用的 `augenrules --load` 會把 watch 清為 0 而 endpoint 與連線不變（現在只在需要時載入並由該模組 re-arm，驗證在它的 C23），
本列仍不要求 watch：穩態 no-op 與驗收不依賴它；不辨識 listener 是哪個程序。排查 EL 上 C11 失敗或 Step 11a 失敗時，
讀 apply 輸出的 typed 原因，再看 `ss -xHap`（endpoint 路徑上的 LISTEN 與 ESTAB、以及 syscheckd 的 ESTAB）、
`auditctl -l`（有沒有 `wazuh_fim` 規則）與 `/etc/audit/plugins.d/af_wazuh.conf`（是否 `active = yes`）。
Step 11a 重啟 `wazuh-agent` 前後的行為與失敗原因（Issue #330）：新主機上 agent 註冊後收到第一份 shared config 時會自己
執行 `restart.sh agent reload`，與 pilot 的重啟重疊會出問題。所以 Step 11a 先等 agent 服務沒有進行中的 reload/restart
（有上限、fail-closed：`SETTLE_WAIT`＝465 秒〔Issue #475 之前是 120 秒，現在由 agent 的 start 預算推導：60＋300＋45＋60〕，
依上游行為與一次原生觀察訂定——`restart.sh` 最多等 unit active 60 秒，`systemctl reload` 的 ExecReload 在 unit 的 start
預算下執行（上游 `TimeoutSec=45`，pilot 的 drop-in 提高為 300 秒；reload 受 `TimeoutStartSec` 限制已在 AlmaLinux 9 原生確認，Ubuntu 24.04 的探測沒有結論，
Ubuntu 上仍採較長的假設，見 §1.1 的 A4），曾見一個卡住的 reload job 歷經兩次 45 秒的 `Reload operation timed out` 才 `Reload failed`；等待是輪詢，
unit 一進入穩定狀態就結束；reload 留在進行中超過上限就拒絕、不重啟，下一次套用即可恢復）；再看 agent 的 syscheckd：若恰好
一個、而且是在 endpoint 出現之後啟動的（例如 Wazuh 自己的 reload 啟動的），Step 11a **不重啟也不殺它**，最多等 60 秒讓它
連上 endpoint 並出現 `wazuh_fim` watch，就緒即成功（這時 `ansible` 的 Step 11a 只有在本次送出了 SIGHUP 時才算 changed）；
時限內沒就緒，會再確認一次 unit 已 settle（最多再一個上限，不 settle 就拒絕、不重啟），才重啟一次；沒有、多於一個、或比
endpoint 更早啟動的 syscheckd 則不等，直接（在第一次 settle 之後）重啟一次。之後各個條件有各自固定的訊息，指出缺的是
哪一個：「did not finish an in-flight reload or restart」＝agent 自己的 reload/restart 在上限內沒結束，Step 11a 自己
沒有重啟 agent（看 `systemctl status wazuh-agent` 與 `/var/ossec/logs/active-responses.log` 是否有 `restart.sh`）；
注意：若同一次套用也改了 `/var/ossec/etc/ossec.conf` 或 `/etc/hosts`，既有的 rescue（未變更）會還原這些檔案並重啟 agent，
所以「沒有重啟」只指 Step 11a 的指令，不是這次套用的整體；「survived the agent restart」＝比 endpoint 更早啟動的
`wazuh-syscheckd` 在重啟後仍在，重啟沒有換掉它（看 journal 有沒有 `remains running after unit stopped`、
`wazuh-syscheckd already running`）；「exactly one wazuh-syscheckd」、「no longer listening」、「did not connect」、
「no wazuh_fim kernel audit watch」各對應 syscheckd 行程數、endpoint 的 listener、stream、kernel watch。看
`/var/ossec/logs/ossec.log` 時：`(6019) ... Whodata engine started` 是 who-data engine 已啟動，`(6642) Audit health check
couldn't be completed correctly` 與 `(6913) Who-data engine could not start. Switching who-data to real-time` 是它退回
real-time（沒有 watch）。

為什麼不重啟 endpoint 之後啟動的 syscheckd：Issue #330 的 vm-target 實跑看到，只等 reload 結束就重啟時，reload 啟動的
syscheckd 在 who-data engine 已啟動、尚未就緒時被殺掉，下一個 syscheckd 的 audit health check 失敗而沒有 watch。這是
相關性，機制沒有被證明，所以規則是「不殺 endpoint 之後啟動的 syscheckd，給它時限就緒」，不是「已知殺掉它就會壞」。實跑的
sanitized record 見 [LATEST.md](../evidence/wazuh-fim/LATEST.md) 列出此變更時所指的那份。條件與判斷方式見
`docs/verification/wazuh-fim.md` §2 Step 11a。
在 EL 上較早 revision 套用的舊主機（沒有 `audispd-plugins`、沒有 endpoint）需要先重跑一次含 Step 11a 的一般
套用，之後才能帶 `wazuh_upgrade=true`；受控升級本身不會修復它，會以
`configured external audit endpoint is unavailable before upgrade` 拒絕。

### 5.3 apt 安裝 `wazuh-agent` 時**不要**用 `WAZUH_MANAGER` 環境變數觸發套件安裝時自動註冊

官方文件建議 `WAZUH_MANAGER="10.0.0.2" apt-get install wazuh-agent` 讓
套件的 postinst script 在安裝當下自動跑 `agent-auth`。這個做法在
「manager 選填、可能在 agent 裝好之後才出現」的場景下有個根本問題：
**postinst 只在套件第一次被安裝的那一刻執行**。若第一次 apply 時
`wazuh_manager_host` 是空的（manager 還不存在），套件裝好但沒有註冊；
之後 manager 就緒、帶著 `-e wazuh_manager_host=...` 重新 apply，`apt`
模組發現套件已安裝、視為無變化（不會重新觸發 postinst），**永遠不會
自動補上註冊**。

**修法**：完全不依賴套件安裝流程做註冊，改成明確、獨立的
`ansible.builtin.command: /var/ossec/bin/agent-auth -m {{ alias }}` task，
用 `client.keys` 是否為空當 idempotency 判斷（同 `freeipa-client-apply.yml`
的 `ipa-client-install --creates` 精神,只是 agent-auth 沒有原生
`creates:` 語法,改用明確 `when:`）。這樣「先裝 agent、之後才補 manager」
的過渡情境（spec §7.2）才能真的補得上,不用重裝任何東西。

### 5.4（v1.1）監控路徑改成可依主機覆寫後，spec checklist 不能再綁死字面路徑

v1.0 的 C5/C6 各自寫死 `grep '.../etc</directories>'`、
`grep '.../boot</directories>'`——這在「所有主機都監控同一組固定路徑」的
前提下沒問題，但一旦要支援「不同主機監控不同路徑」（例：web 主機多盯
`/var/www`），這兩條字面值檢查在**覆寫了清單的主機上會非預期 fail**，因為
spec 的 Command/Expected 欄位是跨主機共用的固定字串，沒辦法知道某台主機
實際填了什麼清單。

**修法**：把 C5/C6 合併成一條通用檢查——只驗證「至少一個目錄設定了
`check_all="yes" whodata="yes"`」，不管字面上是哪個路徑；原本的 C7（provider
檢查）遞補成 C6，後面的 register 系列（原 C8/C9/C10）依序遞補成 C7/C8/C9
（row 數 10 → 9）。實測驗證：套用一個含全新路徑 `/var/www` 的自訂清單後，
新版 C5 依然正確 `pass`（見 §2.3、§3），舊版寫法在同樣情境下會 `fail`
（因為 `/var/www` 不是 `/etc` 也不是 `/boot`）。

**這個教訓可以泛化**：spec 的 checklist 檢查的是「機制有沒有生效」，不是
「站台特定的設定值是什麼」——只要一個變數變成「允許逐站台/逐主機不同」，
所有依賴該變數具體值的 checklist row 都要重新檢視是不是綁死了字面值。

---

## 6. 常見問題

- **套用失敗，訊息裡 systemd 回報 `Result=timeout`，或 C12 FAIL**：先看訊息附的 `TimeoutStartUSec`。`45s` 表示預算沒生效
  （drop-in 不在、沒有 `daemon-reload`、或被 `override.conf` 蓋回 45 秒）；`5min` 但仍逾時表示 agent 的啟動真的超過 300 秒
  （見 §1.1 的 F1）。檢查：`systemctl cat wazuh-agent`（看有哪些 drop-in）與 `systemctl show wazuh-agent -p TimeoutStartUSec
  -p NeedDaemonReload`。
  訊息裡的三種值要分清楚：`45s` 是上游的預設（drop-in 沒生效）、`5min` 是 pilot 的 drop-in 已生效、`1min 30s` 加
  `Result=success` 是 systemd 的內建預設，表示 rescue 執行時 `wazuh-agent.service` 根本沒有被載入（例如全新主機在 agent
  套件安裝之前就失敗），此時 systemd 沒有任何 agent 的啟動判決可以報告（這個形狀沒有為這兩個屬性做過原生擷取，只有
  `LoadState=not-found` 的擷取）。
- **C7-C9 fail（沒註冊）**：這是預期行為（見 spec §5），沒帶
  `-e wazuh_manager_host=` 就是如此；補跑一次 apply 帶上這個變數即可
  （agent-auth 會在 client.keys 為空時自動觸發，見 §5.3）。
- **重新註冊/憑證疑似壞掉**：`sudo rm -f /var/ossec/etc/client.keys` 後
  重跑 apply，Step 9 的 `when:` 條件會判定 client.keys 為空、重新執行
  `agent-auth`。
- **manager 端 `agent_control -l` 看不到這台**：先確認
  `getent hosts wazuh-manager`（agent 端）解析到正確 IP，再確認 manager
  的 1515/tcp（authd）真的在監聽（`wazuh-manager.md` C6）。
- **想讓不同主機監控不同路徑**：見 §2.3——放進該主機的
  `host_vars/<hostname>.yml`，設定 `wazuh_fim_directories`（見
  `group_vars/wazuh-fim.example.yml`），不需要複製新 spec 或改這份的
  預設值（v1.1 起 C5 是通用檢查，不綁死特定路徑）。

---

## 7. agent 受控升級的回復重跑（Issue #581）

> 本節是 Issue #581 修正後的操作說明，**不是 vm-target 實測發現的踩雷**（§5 才是）。下面的操作步驟各在 vm-target 的
> Ubuntu 24.04 或 AlmaLinux 9 上實際執行過一次（涵蓋範圍與未涵蓋項目見
> [wazuh-fim 的 actual-run 紀錄](../evidence/wazuh-fim/LATEST.md)）；標明「未驗證」的才沒有跑過。

受控升級失敗後，回復在同一次 run 的 rescue 裡做：重新安裝留存的舊套件、還原冷備份的封存檔，然後證明 pin、hook、audit、
服務與 enrollment identity 都回到原狀。這些證明之一失敗時，run 失敗，交易 journal
（`/var/backups/pilot/wazuh/agent-active.json`）保留在 `recovering`，由操作者以同一個 owner 重跑回復
（owner、writer 與 `wazuh_recovery_owner` 的要求見 spec 的 ownership 契約）。

**重跑做什麼**取決於 journal 有沒有 `restored_archives`（還原的最後一步完成之後、其後的證明之前，由 coordinator 寫入一次，
內容是這次交易各封存檔的 SHA-256）：

- **有**：還原已經完成，重跑**不再重新安裝**留存的舊套件、**不再還原**封存檔，所以還原之後 agent 或操作者寫進
  `/var/ossec` 的東西保留。它只做：確認已安裝的套件仍是留存的那一個（不是就在停止 agent 之前拒絕，
  `old exact package has not been reinstalled`）、**停止 agent**（只影響可用性，證明要在停止狀態下做）、
  重做 pin、hook、audit、服務與 identity 的證明（並再次設定舊套件的原生保護）。證明失敗就拒絕，保留 journal 與資料，
  修好原因後再重跑。
- **沒有**（還原做到一半被打斷、失敗發生在還原的任何一步〔解開封存檔、移除舊版不存在的來源、保護、重建 hardlink〕、
  或這份 journal 是修正前的 coordinator 留下的）：與以前相同，重新安裝留存的舊套件並完整還原，還原之後才寫入的東西會被清掉。
  例外（修正前也一樣，不是這個修正造成的；Debian 實測）：中斷發生在 `/var/ossec` 封存檔解開途中、`/var/ossec/bin` 已不存在時，
  重新安裝留存的舊套件會以 preinst `exit status 127` 失敗（套件的安裝腳本要用 `/var/ossec/bin` 底下的程式），回復無法自行完成，
  要先從這次交易的冷備份手動還原 `/var/ossec`（這個手動步驟未驗證）。

**不要對同一份 journal 混用修正前與修正後的 coordinator。** 兩個方向的後果不同：

- 修正前的 coordinator 對沒有紀錄的 journal 運作：不受影響（本來就沒有紀錄）。修正後的 coordinator 寫入紀錄之後，
  修正前的 coordinator 只是忽略這個多出的欄位（journal 照常讀得進來），會再重新安裝並再還原一次。
- **不安全的方向**：journal 已經帶著修正後的 coordinator 寫的 `restored_archives`，之後由修正前的 coordinator 跑回復
  （它忽略這個欄位、重新安裝舊套件、再還原一次；若它的還原被打斷、資料樹只還原一半，欄位仍留在 journal 裡），
  再由修正後的 coordinator 重跑：`restore_completed` 仍然為真，那棵只還原一半的資料樹會被當成已還原，不會再還原。
  journal 沒有任何欄位可以分辨這個欄位是不是被舊版 coordinator 碰過（`AgentRecoveryRerunTests` 的
  `test_documented_limit_a_record_outlives_an_old_coordinators_interrupted_restore` 記錄這個限制，不是要保留的行為）。
  所以：舊版 coordinator 若碰過一份帶有 `restored_archives` 的 journal，就把那筆紀錄視為**未經證明**：保留現場
  （journal、冷備份、`writer-active.json`），不要直接重跑，從這次交易的冷備份手動還原，或先詢問能讀
  `wazuh-transaction.py` 的人。

**套件在兩次嘗試之間被換掉**：重跑在停止 agent 之前以 `old exact package has not been reinstalled` 拒絕，沒有任何動作，
journal 不變。要讓重跑繼續，先**只**重新安裝 journal 裡留存的那一個舊套件（`packages` 之中 key 是 `installed` 的那一筆，
用它的 `path` 指到的留存套件檔，檔案的 SHA-256 應等於同一筆的 `sha256`），不要安裝別的版本，然後再重跑回復：

- Debian：`DEBIAN_FRONTEND=noninteractive dpkg -i --force-confdef --force-confold <path>`。不加非互動選項時，
  `/etc/systemd/system/wazuh-agent.service` 的 conffile 提示會卡在 stdin；`dpkg -i` 會讓套件失去 APT hold，之後的重跑會重新設定。
- AlmaLinux 9：`rpm -Uvh --oldpackage --nodeps <path>`。

（2026-12-14 在 vm-target 的 Ubuntu 24.04 與 AlmaLinux 9 各實測一次：先把已安裝的套件換成留存的 4.14.9-1，重跑被拒絕且 agent
沒有被停止；照上面重新安裝留存的 4.14.1-1 後重跑完成，不再重新安裝或還原。）

**identity 證明失敗**（`agent enrollment identity changed`）：還原完成之後 `client.keys` 的 SHA-256 不等於交易開始時
journal 記錄的 `keys`。例如，若還原後的 agent 啟動時又重新註冊，或有人改了這個檔案，就會發生。重跑不會自動把它還原回去
（再還原一次會把還原之後寫入的其他東西也清掉），而是每次都以同一個原因拒絕，資料保留，直到 `client.keys` 回到原本的內容。
手動處理的步驟（2026-12-14 在 vm-target 的 Ubuntu 24.04 實測一次：以編輯 `client.keys` 模擬身分改變，重跑兩次都以同一個原因拒絕、
資料保留，照下面做完後重跑完成；AlmaLinux 9 沒有跑這個步驟）：

1. 先在 manager 上確認原本的 agent ID 與名稱仍在登記表裡。manager 是 Docker 部署時用
   `docker exec <manager 容器> /var/ossec/bin/agent_control -l`。原本的登記已被取代、不存在時，放回舊的
   `client.keys` 只會得到一個 manager 不認得的 identity：保留現場，不要放回，先詢問。
2. 停止 `wazuh-agent`。從這次交易的冷備份取回原本的 `client.keys`：journal 的 `archives` 裡 `path` 為 `/var/ossec` 的那一筆
   （檔名 `agent-state-<序號>.tar`，在 `/var/backups/pilot/wazuh/agent-<owner>/`），只取出 `ossec/etc/client.keys`，
   保留擁有者與權限：
   `tar --acls --xattrs --numeric-owner --same-owner --same-permissions -xpf <archive> -C /var ossec/etc/client.keys`，
   再確認它的 SHA-256 等於 journal 的 `keys`（只比對，不要印出內容）。
3. 以同一個 owner 重跑回復：它停止 agent、重做證明（不重新安裝、不再還原）、再啟動並完成。
