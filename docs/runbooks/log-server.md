# Runbook — log-server

對齊 [verification spec v2.3](../verification/log-server.md) 與
[apply playbook](../../playbooks/apply/log-server-apply.yml)。

## 0. 目標與範圍

接收 audit/auth 日誌，經專屬 siemReceiver ruleset 寫入
`siem_log_root/<hostname>/{audit,auth}.log`。預設 TCP；
選用 RELP 時強制 mTLS，遠端純 TCP 會被 loopback 綁定限制。
完整 TLS 契約見 [RELP runbook](./siem-relp-mtls.md)。

## 0.5 目前有效的事實快照

2026-10-20，候選 `34cfabea416eb9645aaa323e541198ae39bbbe96`，
tree `67f0299bcd8a39fc77ffd0e85821e6576ebd7211`，正式 target run 由乾淨隔離 checkout 執行。
實際 inventory：`log-server = aq-log`；
`audit-log-forwarding = aq-log, aq-ubuntu, aq-el`。前兩台 Ubuntu 24.04.4、後者 AlmaLinux 9.8
（SELinux Enforcing）；對齊採 A，中央主機也部署 forwarding 以提供本機 selftest。
使用獨立測試 CA 與私密 PEM 輸入（`siem_relp_ca_pem`、`siem_relp_cert_pem`、
`siem_relp_key_pem`），未使用正式 vault／PKI。

Fresh L3/L4 通過，receiver **11/11**、sender **66/66**，L6 三台 **changed=0**。
三台 × 四種 TLS 狀態的 **12 項** rollback 負例、兩種 OS 的 C19 程序保留均通過；
負例後再次 **77/77**、全鏈三台 **changed=0**。整庫普通 Go、race、build、vet、
golangci-lint 與阻擋性 playbook／CI 同等檢查通過；L2 ansible-lint 仍有 advisory findings。
測試 VM 已清理，共用 cache services 保留運行。

以上數字屬於 2026-10-20 的候選，其完整版本、指紋與驗證範圍見
[該輪證據摘要](../evidence/siem-relp-mtls/2026-10-20-34cfabe-review.md)；
該輪未重跑大流量、輪替與 decommission，歷史結果保留原候選歸屬。
最新一次實跑的完整版本、指紋與驗證範圍見 [evidence LATEST](../evidence/log-server/LATEST.md)。

## 1. 目標與輸入

預設目標群組為 `log-server`。本 spec 的 package row 使用 dpkg，正式完整 row 驗收平台
為 Ubuntu 24.04；AlmaLinux 9 的 forwarding 與 SELinux 行為另由 sender spec／跨主機演練驗證。
`stage` 必須符合 inventory 的 staging/prod 環境群組，並具備相應確認。

TCP 預設埠 514，根目錄預設 `/var/log/siem`，保留 rotate=14、maxage=90。
實際變數以 spec §1.5 與 [group_vars 範例](../../group_vars/log-server.example.yml) 為準。
RELP 使用獨立埠，預設 20514；須提供 CA、server cert/key 與允許的 client DNS 名稱清單。

`siem_log_root` 必須是獨立絕對路徑，不能指向共用目錄或以 symlink 繞到共用樹。
目錄由 rsyslog 執行帳號擁有，才能建立各來源主機的子目錄。
`siem_receiver_tcp_port` 必須是十進位 1–65535；非預設埠的 SELinux type 不可屬於其他服務。
先前建立的 port label 不會自動刪除。

logrotate 策略（`/etc/logrotate.d/siem-incoming`）以 `su <siem_log_owner> <siem_log_owner>` 輪替：
Ubuntu 是 `syslog`，EL 是 `root`（等於不切換），與上面建立落地根目錄的擁有者相同。
logrotate 以 root 展開 `siem_log_root/*/*.log` 後依完整路徑 rename、compress、刪除，
卻不擋路徑中間的 symlink 目錄；各來源目錄由 rsyslog 帳號建立，若輪替仍以 root 進行，
該帳號把某個來源目錄換成 symlink，就能讓 root 的每日輪替在別處動手。
改用落地根目錄擁有者的身分輪替後，這個影響範圍只剩 rsyslog 帳號本來就能寫的目錄。
postrotate 腳本仍以 root 執行，`systemctl kill -s HUP rsyslog.service` 不受影響。

## 2. 部署與驗收流程

先讀實際 inventory，確認接收端與同機 forwarding 的角色都存在，再部署 receiver、sender。
2026-10-20 的驗收使用 [三機拓樸](../topologies/audit-forward-queue-topology.yaml) 與
[RELP 測試 chain](../../playbooks/test/siem-relp-chain.yml) 跑全新 target 的
check mode → apply → verify → 第二次 apply。上游套件前置只限測試 VM，
正式主機由部署方先提供具有必要能力的套件與 PKI。

spec 共 C1–C13。C4 檢查實際載入的 transport、有效材料、daemon listener 與 TCP loopback 限制。
C7/C8 每次注入新的 local6/authpriv nonce，等待它寫入目前設定的根目錄，不能用舊 selftest PASS。
它們是同機 selftest；跨主機訊息與故障補送的證明由
[audit forwarding 流程](./audit-log-forwarding.md) 提供。
C12 對 logrotate 策略跑 `logrotate -d`，確認它列出的 euid/egid 切換是落地根目錄擁有者的身分
（根目錄屬於 root 時直接通過）。Ubuntu 24.04（logrotate 3.21.0）上，即使還沒有任何落地檔，
logrotate 也會印出這一行（2026-11-17 實測），所以 C12 不必等 C7/C8 先建出落地檔。
C13 送一則 hostname 為 `..` 的 RFC 5424 `local6` 訊息，要求它落在落地根目錄底下恰好一層（`<根目錄>/_./audit.log`），
而不是根目錄的上一層；rsyslog 什麼都沒收到時也算 FAIL。每次驗證會在 `<根目錄>/_./audit.log` 留一行 selftest，
與各來源目錄的檔案一樣輪替；在還沒套用修正的主機上 C13 FAIL，並在根目錄上一層的 `audit.log` 留一行。
套用修正不會移除先前已經寫到根目錄外的檔案，操作者要自己檢查（判讀與實測見 spec 的「C13 的由來與判讀」）。

## 3. 自我轉送與來源身分

所有 imtcp/imrelp input 綁定 siemReceiver ruleset，收到的日誌直接分檔後 stop。
中央主機也會收集自己的稽核；若網路輸入落回 default ruleset，就會再次匹配 sender，
造成無限自我轉送並填滿磁碟。C11 允許 input 的其他屬性，但一定要有正確的 ruleset。

mTLS 驗證的是 peer。檔案路徑的 HOSTNAME 仍來自訊息 payload，沒有與憑證身分綁定；
不能把每個目錄的名稱當成已驗證的來源主機。

路徑 template 寫 `%HOSTNAME:::secpath-replace%`：`/` 換成 `_`，`.` 與 `..` 換成 `_` 與 `_.`，
所以來源名稱只能決定根目錄底下自己的那一層目錄，走不出根目錄（C13）。名稱仍可以偽造成別台主機的名字。
只准用這一個 option，不要與 `lowercase` 等併用（rsyslog 8.2312 併用時 `a//b` 會變成兩層）。

## 4. 根目錄權限與復原

非 /var/log 的根目錄由 AppArmor local rule 或 SELinux var_log_t mapping 提供 rsyslog 寫入權限。
換根目錄時，先同時保留新舊 grant，直到確認服務已跑新設定、持有 listener，才縮小 AppArmor grant。

block/rescue 還原本輪前的 drop-in、logrotate、TLS profile 與材料；
只有安全確認服務使用舊設定後，才撤除本輪新增的根目錄 grant。
無法確認安全撤除時保留 grant，避免把仍運行的服務切斷寫入權限。
舊 port label 與接收日誌不視為本輪可任意刪除的資源。

## 5. 維護注意事項

- 重啟必須由設定／材料／有效權限或載入時間的變更觸發，不能每次 apply 都 restarted。
- UFW/firewalld 的站台政策仍需另行驗證；2026-10-20 的拋棄式環境未啟用它們。
- RELP 啟用時只對網路開放 mTLS listener；舊 TCP 只留 loopback，其他遠端 TCP client 需同步遷移。
- ACK、容量、重複、葉憑證輪替與單張撤銷的邊界，以 RELP runbook 為準。

## 5.5 外部設備 syslog 接收（選配，預設關閉）

防火牆、交換器、NAS 這類不能裝 Pilot agent 的設備，把一般 syslog 送到這台主機。
設計與取捨見 [外部設備 syslog 接收 spec](../superpowers/specs/2026-12-04-log-server-external-syslog-spec.md)，
驗收 row 是 [log-server spec](../verification/log-server.md) 的 C14–C17。

- 設定（[group_vars 範例](../../group_vars/log-server.example.yml)）：`siem_network_syslog_enabled: true`、
  `siem_network_syslog_bind_address`（這台主機的**一個** IPv4 管理位址）、
  `siem_network_syslog_allowed_senders`（逐一列出設備的 IPv4，不接受 CIDR、名稱或萬用字元）。
  TCP 預設開、UDP 預設關；兩個預設埠都是 5514，TCP 埠不可等於 `siem_receiver_tcp_port`。
- 這個接收器**只靠來源位址**判斷誰能寫、寫到哪裡：落地在
  `siem_log_root/net-<來源 IP>/network.log`，訊息內容自稱的 facility、主機名稱都不會影響檔案路徑，
  也不會進入 `siemReceiver` 或預設 ruleset（所以不會被 forwarding 規則轉送、也不會寫進 `audit.log`/`auth.log`）。
  UDP 與沒有加密的 TCP 無法防止偽造來源位址，allowlist 只是縮小範圍，不是認證；
  網路層的存取控制（只讓設備到這個位址與埠）是站台防火牆的責任，Pilot 不會替它開洞。
- 拒絕的組合（在任何變更之前失敗，訊息指出是哪一項）：非 Ubuntu／Debian 主機、同時啟用 RELP、
  沒有任何傳輸、埠或位址格式不對、綁定位址不是這台主機的位址（或是 loopback、multicast、`0.0.0.0`）、
  allowlist 為空或含非精確位址、要用的埠已被不是這個接收器的程式監聽。停用（`false`）永遠被接受，
  舊設定不合法也能把接收器收掉。
- 重啟與復原：重啟判斷看 `/var/lib/pilot/log-server/network-syslog-state.json`（上次成功套用的 digest 與 socket 清單）
  與目前的 drop-in 是否一致，不看 systemd 時間戳；失敗時回復設定檔並重啟，沒有改到的主機不動。
  停用或換埠後，上次記錄的 socket 必須已消失才算成功。
- 輪替：`net-*/network.log` 與其他落地檔同一份 `siem-incoming` 政策，輪替身分相同。
- 被中斷的 apply 之後 rerun 被拒絕：訊息是 `rsyslogd already holds the socket … but the applied-state record … has no entry for it`。
  常見原因是上一次 apply 在 rsyslog 重啟之後、寫入紀錄之前被中斷（或有人手寫了同位址同埠的 rsyslog input）；
  這時 pilot 無法證明那個 socket 是自己的，所以寧可拒絕也不接管。復原：在這台主機上先
  `rm /etc/rsyslog.d/20-pilot-network-receiver.conf` 並 `systemctl restart rsyslog`（或 `systemctl stop rsyslog`；
  只刪檔案不夠，rsyslogd 不會因檔案消失而放掉 socket），讓 rsyslogd 放掉該 socket
  （`ss -Hlntp`／`ss -Hlnup` 確認 `<綁定位址>:<port>` 已沒有 rsyslogd），再重新 apply；
  apply 會重新渲染 drop-in、重啟、驗證 socket 並寫入紀錄。`/var/lib/pilot/log-server/network-syslog-state.json`
  不要手改。socket 若是別的程式持有（訊息是 `A socket this role did not create already listens …`），改埠或位址，pilot 不會停掉它。
- 已知限制（不在這個版本處理）：`networkReceiver` ruleset 與 SIEM 接收端共用 rsyslog 的主佇列，
  allowlist 之外的來源在被丟棄之前仍會消耗接收與佇列資源，來源位址可偽造（UDP、明文 TCP）時更是如此；
  大量未授權流量可能擠壓同一台主機的正常 SIEM 接收。擋住它是網路邊界（交換器 ACL、站台防火牆）的責任，
  這個接收器不提供限速或獨立佇列。
- Loki：`log-shipping` 的 Promtail 以路徑 `siem_log_root/<目錄>/<檔>.log` 取 `host` label，所以這些檔案在 Loki 的
  label 會是 `host=net-<來源 IP>`（不是設備名稱，也不是 `pilot_host`；detection-engine 不讀這些日誌，見設計 spec §3）。
- 不在這個版本：EL9（SELinux 埠標籤與 `fromhost-ip` 行為另案）、RELP 與外部設備並存、
  設備端的 TLS、依設備分流到不同 ruleset。

## 6. 已知限制

- **`/var/log` 可被 `syslog` 群組改寫（issue #364，已接受為殘餘風險）。** Ubuntu 24.04 的 `/var/log` 是
  `root:syslog 0775`、沒有 sticky bit，以 `syslog` 身分執行的程式可以把 `/var/log` 底下的項目改名或換成 symlink，
  包括 root 擁有的目錄。`siem-incoming` 不受影響：它以落地根目錄擁有者的身分輪替（§1），落地根目錄
  （預設 `/var/log/siem`）被換掉時，輪替也只能動 `syslog` 本來就能寫的地方。受影響的是同機部署的
  audit-log-forwarding（§0.5 的 2026-10-20 驗收拓樸就是如此，中央主機也部署 forwarding）：它的
  `/etc/logrotate.d/auditd` 以 root 輪替 `/var/log/audit/audit.log`，`/var/log/audit` 被換成 symlink 時，
  root 的每日輪替會在 symlink 指向的目錄裡動手。Ubuntu 上接收端的 rsyslogd 降權成 `syslog`
  （見 [log-server spec 的 C12 由來](../verification/log-server.md)），並處理各來源主機送來的網路輸入；
  若它被攻陷，就滿足下面的前提。沒有實測過從網路輸入取得 `syslog` 身分的路徑，
  [#93 的實跑紀錄](../evidence/log-server/issue-93.md)以 `setpriv` 模擬這個前提。
  - 前提：攻擊者已經能以 `syslog` 身分執行程式。
  - 不修的理由：這是發行版層級的權限。發行版自己以 root 輪替的 policy（例如 apt 的 `/var/log/apt`）經過同一個父目錄，
    改 `/var/log` 的權限影響每一個寫入 `/var/log` 的服務與套件，這次沒有評估會壞什麼。
    2026-11-18 決定接受，不改 `/var/log` 的權限。
  - 重新評估的時機：發行版或支援的平台改變 `/var/log` 的擁有者或權限；pilot 讓其他身分取得 `/var/log` 的寫入權；
    或 pilot 新增以 root 輪替或寫入 `/var/log` 底下目錄的 policy 或服務。完整說明見
    [audit-log-forwarding runbook §6](./audit-log-forwarding.md)。
