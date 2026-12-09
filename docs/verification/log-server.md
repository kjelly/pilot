# Verification Spec — log-server（rsyslog 中央日誌接收端 / SIEM forward 目標）

> 版本：v2.3
> 對齊規範：pilot 通用 config-only 服務規範（比照 `pam-oidc-sshd.md` 的
> block/rescue + tags 模式）；為 `audit-log-forwarding.md`（client 端 auditd +
> rsyslog 轉送）提供中央接收端，兩份 spec 搭配構成一組 Shape 3（server+client）。
> 維護者：sre

> 實跑證據：[evidence LATEST](../evidence/log-server/LATEST.md)（每次重新驗證只更新 evidence 目錄）。

## 1. 目標系統

| 項目 | 值 |
|------|----|
| Hostname / Inventory group | log-server |
| OS / version | Ubuntu 24.04 LTS（rsyslog 8.2312+，內建 RainerScript / imtcp） |
| 角色 | 中央 syslog 接收端：收 client 端 rsyslog 轉送的 `auth,authpriv.*` 與 `local6.*`（auditd），依來源 hostname 分檔落地 |
| 套用範圍 | `/etc/rsyslog.d/10-siem-receiver.conf`、`/etc/rsyslog.d/20-pilot-network-receiver.conf`（外部設備接收啟用時）、`/etc/logrotate.d/siem-incoming`、`siem_log_root`（預設 `/var/log/siem/`）；`siem_log_root` 不在 `/var/log` 底下時，另外寫 `/etc/apparmor.d/local/usr.sbin.rsyslogd` 的 pilot 區塊並重新載入 rsyslogd 的 AppArmor profile（Ubuntu），或加 `var_log_t` 的 SELinux file-context 規則並 `restorecon`（EL）。換根目錄時，AppArmor 區塊在 rsyslog 重啟前同時保留舊根目錄與新根目錄的規則；等 rsyslog 以新的接收設定啟動、rsyslogd 在接收 port 監聽之後，才拿掉舊根目錄的規則。舊根目錄的 SELinux 規則刻意保留，不會移除。apply 失敗時 rescue 把兩個 drop-in 還原成這次 run 之前的內容、移除這次加的 file-context 規則，再用 `rsyslogd -N1` 檢查還原後的設定，通過才重啟 rsyslog（不通過時，例如失敗原因是別的 drop-in，就不重啟，讓正在跑的 rsyslog 維持原狀）。AppArmor local 檔在 rescue 中先同時授權這次 run 之前與這次 run 的規則；rsyslog 跑的是舊規則涵蓋的設定（rescue 重啟了它，或這次 run 沒有重啟過它）時，才還原成這次 run 之前的內容，否則保留兩者。rsyslog 仍在跑這次 run 之前的設定時，還原的接收設定也回到原本的修改時間，下一次 run 不會因此重啟 rsyslog。根目錄與 SELinux port 標籤留著 |
| 風險等級 | Medium（對外開 514/tcp 收網路日誌；設定錯誤頂多漏收，不影響本機既有日誌） |

> 為何選 rsyslog 而非 Loki/syslog-ng：client 端轉送已固定用 rsyslog 協定
> （`@@host:514`，TCP），中央端用同一套軟體收沒有協定/格式落差風險，且
> Ubuntu/EL9 都預裝，符合本 repo「單一 systemd service + 檔案」的 spec 模式
> （比照 `seaweedfs-s3.md`）。查詢/dashboard 需求可日後在此之上疊
> Promtail→Loki（見 `log-shipping.md`），不影響本 spec。
>
> **SIEM 接收端不收 UDP**：預設是 `imtcp` TCP；選用 RELP 時另開強制 mTLS 的
> `imrelp`。v1.2 因沒有任何角色轉送 UDP 而拿掉 `imudp`。
>
> **外部設備（v2.3，預設關閉）**：不是 Pilot 管理的設備（Firewall、Switch、NAS、其他
> 主機）可以用 `siem_network_syslog_*` 啟用獨立的 `20-pilot-network-receiver.conf`：
> TCP 預設、UDP 明確 opt-in，只綁一個管理 IPv4 位址，只接受明列的來源 IP，依**實際傳輸來源 IP**
> 寫入 `<siem_log_root>/net-<IP>/network.log`，不進 `siemReceiver`、不被任何轉送規則處理。
> 只支援 Ubuntu；RELP 啟用時拒絕（不提供明文例外）。明文 TCP/UDP 沒有身分驗證，UDP 來源
> 位址可偽造，管理網的防火牆 ACL 由站台負責，Pilot 不開也不管理這個 port 的規則。
> 完整設計見 `docs/superpowers/specs/2026-12-04-log-server-external-syslog-spec.md`。

## 1.5 依賴變數契約

在套用或驗證此主機時，Playbook 與變數參數必須嚴格遵守以下命名，禁止擅自縮寫或發明新變數：

| 變數名稱 | 說明/用途 | 是否必填 | 預設值 |
|---------|----------|---------|--------|
| `siem_receiver_tcp_port` | rsyslog `imtcp` 監聽埠 | 否 | `514` |
| `siem_receiver_relp_enabled` | 加開強制 mTLS 的 RELP listener；原 TCP listener 限制在 loopback，遠端無法繞過 mTLS | 否 | `false` |
| `siem_relp_port` | RELP listener 的獨立 TCP 埠，不得等於原 TCP 埠 | 否 | `20514` |
| `siem_relp_ca_pem` | 驗證 client 的信任 CA PEM；部署端管理簽發及更新 | RELP 必填 | — |
| `siem_relp_cert_pem` | 本機 server 憑證 PEM（同機兼 sender 時須有雙用途） | RELP 必填 | — |
| `siem_relp_key_pem` | 對應的未加密私鑰 PEM；由 vault/私密變數提供 | RELP 必填 | — |
| `siem_relp_client_names` | 允許的 client 憑證精確小寫 DNS 名稱清單，不接受 wildcard | RELP 必填 | — |
| `siem_log_root` | 依來源 hostname 分檔落地的根目錄 | 否 | `/var/log/siem` |
| `siem_logrotate_rotate` | logrotate 保留檔案數 | 否 | `14` |
| `siem_logrotate_maxage` | logrotate `maxage`（天） | 否 | `90` |
| `siem_network_syslog_enabled` | 外部設備 syslog 接收的總開關；`false` 時移除 20- drop-in，不刪歷史日誌 | 否 | `false` |
| `siem_network_syslog_tcp_enabled` | 啟用時是否開 TCP listener | 否 | `true` |
| `siem_network_syslog_udp_enabled` | 啟用時是否開 UDP listener | 否 | `false` |
| `siem_network_syslog_tcp_port` | 外部設備 TCP port（1–65535 十進位，不得等於 `siem_receiver_tcp_port`） | 否 | `5514` |
| `siem_network_syslog_udp_port` | 外部設備 UDP port（1–65535 十進位；可設 514；可與 TCP port 同號） | 否 | `5514` |
| `siem_network_syslog_bind_address` | 外部設備 listener 綁定的單一 IPv4 unicast 位址，必須是本機已配置位址 | 啟用時必填 | — |
| `siem_network_syslog_allowed_senders` | 允許的來源 IPv4 位址清單（exact 位址，不接受 CIDR／名稱／萬用字元） | 啟用時必填 | — |

## 2. Checklist

| ID  | Category  | Check                                                              | Expected | Command |
|-----|-----------|----------------------------------------------------------------------|----------|---------|
| C1  | package   | `rsyslog` 已安裝                                                     | 0        | dpkg -s rsyslog >/dev/null 2>&1; echo $? |
| C2  | service   | `rsyslog.service` 為 active                                          | 0        | systemctl is-active rsyslog >/dev/null 2>&1; echo $? |
| C3  | file      | 接收端 drop-in 設定檔存在                                             | present  | test -f /etc/rsyslog.d/10-siem-receiver.conf |
| C4  | config    | TCP listener 已載入；啟用 RELP 時另驗證 mTLS 契約、有效憑證、載入時間與 daemon listener | 0 | sudo env TZ=UTC /usr/local/libexec/pilot-siem-relp-check receiver; echo $? |
| C5  | network   | 接收設定裡 `imtcp` 的 TCP port（`siem_receiver_tcp_port`，預設 514）確實在監聽 | 0        | sh -c 'p=$(grep -o "imtcp\" port=\"[0-9]*" /etc/rsyslog.d/10-siem-receiver.conf 2>/dev/null | grep -o "[0-9]*$"); [ -n "$p" ] && ss -Hlnt "( sport = :$p )" | grep -q . && echo 0 || echo 1' |
| C6  | dir       | 接收設定裡 `SiemAuditPath` 的落地根目錄（`siem_log_root`，預設 `/var/log/siem`）存在 | 0        | sh -c 'r=$(sed -n "s#.*\"SiemAuditPath\".*string=\"\(/[^\"%]*\)/%HOSTNAME[^%]*%/audit\.log\".*#\1#p" /etc/rsyslog.d/10-siem-receiver.conf 2>/dev/null); [ -n "$r" ] && [ -d "$r" ] && echo 0 || echo 1' |
| C7  | functional| 本機注入這次唯一的 `local6` 測試訊息，6 秒內依 `%HOSTNAME%` 落地到接收設定那個根目錄下的 `audit.log` | 0        | sh -c 'r=$(sed -n "s#.*\"SiemAuditPath\".*string=\"\(/[^\"%]*\)/%HOSTNAME[^%]*%/audit\.log\".*#\1#p" /etc/rsyslog.d/10-siem-receiver.conf 2>/dev/null); [ -n "$r" ] || { echo 1; exit 0; }; n="PILOT-SIEM-SELFTEST-AUDIT-$$-$(date +%s%N)"; logger -p local6.info "$n"; i=0; while [ $i -lt 6 ]; do grep -qsF "$n" "$r"/*/audit.log && { echo 0; exit 0; }; sleep 1; i=$((i+1)); done; echo 1' |
| C8  | functional| 本機注入這次唯一的 `authpriv` 測試訊息，6 秒內依 `%HOSTNAME%` 落地到接收設定那個根目錄下的 `auth.log` | 0        | sh -c 'r=$(sed -n "s#.*\"SiemAuditPath\".*string=\"\(/[^\"%]*\)/%HOSTNAME[^%]*%/audit\.log\".*#\1#p" /etc/rsyslog.d/10-siem-receiver.conf 2>/dev/null); [ -n "$r" ] || { echo 1; exit 0; }; n="PILOT-SIEM-SELFTEST-AUTH-$$-$(date +%s%N)"; logger -p authpriv.info "$n"; i=0; while [ $i -lt 6 ]; do grep -qsF "$n" "$r"/*/auth.log && { echo 0; exit 0; }; sleep 1; i=$((i+1)); done; echo 1' |
| C9  | file      | logrotate 策略檔存在                                                  | present  | test -f /etc/logrotate.d/siem-incoming |
| C10 | logrotate | logrotate 策略檔語法正確（dry-run 不出錯）                            | 0        | logrotate -d /etc/logrotate.d/siem-incoming >/dev/null 2>&1; echo $? |
| C11 | config    | `imtcp` input 綁定專屬 ruleset（不會落回 default ruleset 被轉送規則二次處理） | 0        | grep -qE 'input\(type="imtcp"[^)]*ruleset="siemReceiver"[^)]*\)' /etc/rsyslog.d/10-siem-receiver.conf; echo $? |
| C12 | logrotate | SIEM 落地檔以落地根目錄擁有者的身分輪替（logrotate 的 `su` 生效） | 0        | sh -c 'r=$(sed -n "s#.*\"SiemAuditPath\".*string=\"\(/[^\"%]*\)/%HOSTNAME[^%]*%/audit\.log\".*#\1#p" /etc/rsyslog.d/10-siem-receiver.conf 2>/dev/null); [ -n "$r" ] && [ -d "$r" ] || { echo 1; exit 0; }; u=$(stat -c %u "$r") && g=$(stat -c %g "$r") || { echo 1; exit 0; }; [ "$u" = 0 ] && [ "$g" = 0 ] && { echo 0; exit 0; }; o=$(LC_ALL=C logrotate -d /etc/logrotate.d/siem-incoming 2>&1); printf "%s\n" "$o" | grep -qF "switching euid from 0 to $u and egid from 0 to $g " && echo 0 || echo 1' |
| C13 | security  | 接收端把來源 hostname 當路徑時，只落在落地根目錄底下的單一層子目錄：本機送一則 hostname 為 `..` 的 RFC 5424 `local6` 測試訊息，6 秒內只出現在 `<根目錄>/<單一層>/audit.log`，不出現在根目錄的上一層 | 0        | bash -c 'c=/etc/rsyslog.d/10-siem-receiver.conf; r=$(sed -n "s#.*\"SiemAuditPath\".*string=\"\(/[^\"%]*\)/%HOSTNAME[^%]*%/audit\.log\".*#\1#p" "$c" 2>/dev/null); p=$(grep -o "imtcp\" port=\"[0-9]*" "$c" 2>/dev/null | grep -o "[0-9]*$"); [ -n "$r" ] && [ -n "$p" ] && [ -d "$r" ] || { echo 1; exit 0; }; o=$(readlink -f "$r/..")/audit.log; n="PILOT-SIEM-SELFTEST-PATH-$$-$(date +%s%N)"; { printf "<182>1 - .. pilot-selftest - - - %s\n" "$n" >/dev/tcp/127.0.0.1/"$p"; } 2>/dev/null || { echo 1; exit 0; }; i=0; while [ $i -lt 6 ]; do grep -qsF "$n" "$o" && { echo 1; exit 0; }; grep -qsF "$n" "$r"/*/audit.log && { echo 0; exit 0; }; sleep 1; i=$((i+1)); done; echo 1' |
| C14 | config    | 外部設備接收的設定與上次成功 apply 的紀錄一致：停用時沒有 `20-pilot-network-receiver.conf`，也沒有任何檔案引用 `networkReceiver`；啟用時 drop-in 內容的 digest 與紀錄相同、紀錄的 socket 清單等於 drop-in 的 input | 0 | sudo /usr/local/libexec/pilot-log-server-network-check check state; echo $? |
| C15 | network   | 外部設備 TCP：設定裡每個 `imtcp` input 的 `<綁定位址>:<port>` 確實由 rsyslogd 監聽；沒有設定的 TCP（停用 TCP、換埠、停用整個接收器）不得仍有這個接收器的 rsyslogd socket——紀錄列過但不再設定的 socket，或 rsyslogd 在接收器綁過的位址上的任何 TCP socket（紀錄的 `bind` 在停用後仍保留該位址）都算殘留 | 0 | sudo /usr/local/libexec/pilot-log-server-network-check check tcp; echo $? |
| C16 | network   | 外部設備 UDP：設定裡每個 `imudp` input 的 `<綁定位址>:<port>` 確實由 rsyslogd 監聽，不把 docker-proxy 等其他程序的 socket 當成功；沒有設定的 UDP（UDP 預設關閉、停用 UDP、停用整個接收器）不得仍有這個接收器的 rsyslogd socket（殘留的判斷同 C15） | 0 | sudo /usr/local/libexec/pilot-log-server-network-check check udp; echo $? |
| C17 | security  | 外部設備的每個 input 都綁 `ruleset="networkReceiver"` 與單一位址；`10-siem-receiver.conf` 沒有 input 綁它；ruleset 先丟掉不在 allowlist 的來源（allowlist 的 `if` 只以 `and` 連接 `$fromhost-ip != "<IPv4>"`，區塊內只有 `stop`），且只有 `omfile` 一個 action、之後以 `stop` 結束、不呼叫其他 ruleset；沒有其他檔案引用 `networkReceiver` | 0 | sudo /usr/local/libexec/pilot-log-server-network-check check rulesets; echo $? |

> C1/C2/C4/C5/C10 用**正邏輯 rc**（`; echo $?` 或原生 rc），不用反邏輯
> grep + 數字 expected；C5 用 `sh -c '... && echo 0 || echo 1'` 讓外層指令
> 恆回 rc=0，避免 ansible ad-hoc 把「沒監聽」的判定結果誤判成 task FAILED
> 而把 rc 吃成 2（見 `verification-spec-template.md` 陷阱 1）。
> C6–C8 從 `10-siem-receiver.conf` 的 `SiemAuditPath` 讀出實際生效的落地根目錄
> （`siem_log_root`），不寫死 `/var/log/siem`；讀法同時接受 `%HOSTNAME%` 與帶 option 的
> `%HOSTNAME:::secpath-replace%`（C6、C7、C8、C12、`log-shipping.md` C3 都用同一個 sed），
> 所以還沒套用 v2.2 的主機照樣驗得到根目錄；其他拼法讀不出根目錄，回 1。C7/C8 每次送出唯一的 nonce 訊息（`$$` 加
> `date +%s%N`），最多等 6 秒，只認這一則（`grep -qsF "$n"`），用 `sh -c '… echo 0 … echo 1'`
> 讓外層恆回 rc=0、expected `0`：先前留在任何目錄裡的舊 selftest 字串都不會讓它們 PASS。
> C7/C8 只驗證**本機注入**：訊息走 `/dev/log` 進 default ruleset，由同機的
> `audit-log-forwarding` 轉送規則以所選的 TCP 或 RELP/mTLS 送回本機，再由 `siemReceiver` 依
> `%HOSTNAME%`（log-server 自己的 hostname）落地，所以需要同機也部署 `audit-log-forwarding`
> （本專案的 topology 一律如此，見 C11 的由來）；驗證**跨主機**轉送有沒有真的
> 送到（client 端 `@@` 轉送 → 這台收到），屬於 Shape 3 cross-check，做法見
> `docs/runbooks/audit-log-forwarding.md` §4（在 client 端注入、在這台讀檔驗證）。
> **C11 的由來**：本 spec 原本假設「收到的訊息本來就只會被寫進 dynaFile，
> 不會再發生什麼事」，但沒考慮到本機同時也是 `audit-log-forwarding.md` 的
> client（這個拓樸的設計就是中央 SIEM 主機也要收集自己的稽核/認證日誌）。
> v1.2 以前，`imtcp` input 沒有綁定專屬 ruleset，落在跟
> `99-siem-forward.conf` 轉送規則相同的 default ruleset 裡——本機轉送給
> 自己的訊息，被 `imtcp` 收下後又重新進了同一個 default ruleset，再被同一條
> 轉送規則轉送出去，永遠迴圈下去。minimal-poc round 20（2026-08-07）實測：
> 3 台主機其中身兼兩角色的那台，`auth.log` 在不到一小時內長到 1.2 千萬行
> /13GB，把 77GB 的磁碟塞爆到 100%。v1.3 把 `imtcp` 的 receive 動作移進專屬
> `ruleset(name="siemReceiver")`，收到的訊息只會被寫進 dynaFile 一次，永遠
> 不會再進到 default ruleset 的轉送規則——C11 直接 grep 這個綁定關係。
>
> **C12 的由來與判讀**：logrotate 以 root 展開 `siem_log_root/*/*.log` 後，依完整路徑
> rename、create、compress、刪除。它拒絕 symlink 或 hard link 的 log 檔，卻不擋
> 路徑中間的 symlink 目錄；Ubuntu 的 `siem_log_root` 由 `syslog` 擁有，各來源目錄由
> 降權成 `syslog` 的 rsyslogd 建立，所以 `syslog` 身分的行程可以把
> `<root>/<host>` 換成 symlink，讓 root 的每日 logrotate 在目標目錄裡動手。v2.1 起
> 策略檔寫 `su <siem_log_owner> <siem_log_owner>`，輪替改以落地根目錄擁有者的權限
> 進行（postrotate 腳本仍以 root 執行，`systemctl kill -s HUP` 不受影響）。C12 對**單獨**
> 這個策略檔跑 `logrotate -d`（以 root，所以指令含 `/etc/` 時 pilot 會 become），
> 看 logrotate 是否真的列出 `switching euid from 0 to <根目錄 uid> and egid from 0 to
> <根目錄 gid> `。判讀注意：
>
> - 落地根目錄底下沒有任何 `*.log` 時，這一行照樣會印出：Ubuntu 24.04（logrotate 3.21.0）上，
>   策略檔有 `missingok`，pattern 本身仍會被「考慮」，停掉 rsyslog 並移走所有 `*.log` 後
>   實測仍印出 switching 行（2026-11-17）。C12 因此不依賴 C7/C8 先建出落地檔。
> - 根目錄屬於 root（EL，`siem_log_owner` 是 root）時直接回 0：`su root root` 沒有
>   權限切換可以證明。
> - 比對字串結尾的空白不能省，否則 gid `110` 會被 `1100` 之類的前綴誤判符合。
> - 指令寫在 `sh -c '… echo 0 … echo 1'` 裡，外層恆回 rc=0（陷阱 1 不適用）。
>
> **C13 的由來與判讀**：接收設定的落地路徑含 `%HOSTNAME%`，這個值取自 client 送來的訊息，不是
> log-server 自己決定的，而 rsyslog 在沒有 option 時原樣把它接進路徑。Ubuntu 24.04.4（rsyslog
> 8.2312.0，AppArmor enforce，rsyslogd 降權成 `syslog`）實測：RFC 5424 的 HOSTNAME 欄位是 `..` 時，
> `local6` 訊息寫到落地根目錄上一層的 `audit.log`（`/var/log/audit.log`），`auth`/`authpriv`
> 訊息寫進這台自己的 `/var/log/auth.log`（`syslog:adm 640`，與本機的認證日誌混在一起）；
> `a/../../x` 寫到 `/var/log/x/audit.log`；沒有 tag、hostname 之後什麼都沒有的 RFC 3164 裸訊息
> 也一樣（hostname 的檢查被跳過）；`../../tmp` 被擋下的是 AppArmor（`mknod /var/tmp/audit.log`
> 被拒），不是 rsyslog，而且被拒的那一次寫入讓同一條 TCP 連線上的下一則合法訊息一起遺失。
> `.` 與空 hostname 則寫到落地根目錄本身。任何能連到接收 port 的 client 都能這樣寫（RELP 模式只限
> 持有合法憑證的 client，但憑證只驗證 peer，不驗證訊息裡的 hostname）。
>
> v2.2 起三個路徑 template（`SiemAuditPath`、`SiemAuthPath`、`SiemWazuhPath`）都寫
> `%HOSTNAME:::secpath-replace%`：`/` 換成 `_`，`.` 與 `..` 換成 `_` 與 `_.`，每個來源因此恰好是落地根目錄底下
> 的一層目錄。合法名稱（`host1.example.com`、`HOST2.EXAMPLE.COM`、`-`）的路徑與修正前相同；
> `a/b` 變 `a_b`，`a//b` 變 `a__b`，`a/../../x` 變 `a_.._.._x`。**只准用這一個 option**：8.2312
> 把它與別的 option 併用時有 bug（`lowercase,secpath-replace` 把 `a//b` 變成 `a_/b`，又是兩層），
> `secpath-drop` 則把 `a//b` 併成 `ab`，讓不同來源寫進同一個目錄。全 repo 的
> `internal/spec/rsyslog_dynafile_secpath_regression_test.go` 對 `playbooks/**` 每個 dynaFile template
> 鎖住這一點。
>
> C13 用 bash 的 `/dev/tcp` 對接收設定裡 `imtcp` 的 port 送一則 hostname 為 `..`、帶這次唯一 nonce 的
> RFC 5424 `local6` 訊息（RELP 模式時 `imtcp` 只聽 loopback，仍連得上；RELP 的 input 與它共用同一個
> `siemReceiver` ruleset 與同一組 template，所以這一列驗的 template 也管 RELP）。最多等 6 秒：
>
> - nonce 出現在落地根目錄**上一層**的 `audit.log`：回 1（沒修的主機就是這樣 FAIL）；
> - nonce 出現在 `<根目錄>/*/audit.log`（根目錄底下恰好一層）：回 0；
> - 兩處都沒出現（rsyslog 停了、連不上、訊息被丟或被擋）：回 1。
>
> 最後一條是刻意的：只檢查「根目錄外沒有新檔案」，rsyslog 什麼都沒收到時也會通過。指令寫在
> `bash -c '… echo 0 … echo 1'` 裡，不論哪種結果都只印單獨的 `0` 或 `1`（`/dev/tcp` 是 bash 的功能，
> `sh` 是 dash 時不能用），讀不到根目錄或 port 也印 `1`，不讓 `pilot verify` 退回程序 rc。
> 指令含 `/etc/`，pilot 會以 root 執行，才讀得到 `syslog:adm 640` 的落地檔。
>
> 副作用：
>
> - 每次驗證都在 `<根目錄>/_./audit.log` 留一行 `PILOT-SIEM-SELFTEST-PATH-…`。這個目錄與各來源目錄一樣由
>   logrotate 輪替（`*/*.log`）、被 `log-shipping` 的 Promtail 掃到（`host` label 是 `_.`），
>   不會另外清理，與 C7/C8 留在各目錄的 selftest 行相同。
> - 沒修的主機上 C13 FAIL 時，會在落地根目錄上一層的 `audit.log` 留下這一行（例如 `/var/log/audit.log`）。
> - apply 只改規則，不會移除修正前已經寫到根目錄外的檔案或行（`/var/log/audit.log`、`/var/log/auth.log`
>   裡的偽造行、`/var/log/x/` 之類），這些要操作者自己檢查與清理。

## 3. 證據收集

- 工具：`go run ./cmd/pilot vm-target verify --name log-server docs/verification/log-server.md`
- 輸出格式：`.verification/log-server-<UTC>.{ndjson,md}`
- 預期 row 數：17（C1–C17）

## 4. PASS / FAIL 規則

- 全部 C1–C17 `status=pass` → **PASS**
- 任一 `status=fail` → **FAIL**，列出 fail id + actual + want

## 5. 例外與已知偏差

| ID | 例外內容 | 適用環境 | 期限 |
|----|---------|---------|------|
| — | 防火牆（ufw/firewalld）開放 514/tcp 不在本 checklist 內：拋棄式 vm-target 預設無啟用防火牆，spec 只驗證 rsyslog 自身確實監聽（C5）；上真實主機且有啟用防火牆的站台，apply playbook 會在偵測到 `ufw`/`firewalld` 為 active 時才加規則（見 §6），但驗證責任落在該站台自己的防火牆 spec，不重複進本 spec | 有啟用防火牆的真實主機 | 視站台 |
| C7/C8 | 兩者皆為本機 selftest，不代表跨主機轉送已驗證（見上方 checklist 註記） | 所有環境 | 永久（設計如此，非暫時偏差） |

## 6. Playbook 對應

對應 apply playbook：`playbooks/apply/log-server-apply.yml`

| Spec ID | Apply task | 備註 |
|---------|------------|------|
| C1 | `install rsyslog` | apt/dnf 依 `ansible_os_family` |
| C2, C5 | `ensure rsyslog enabled+restarted` | 只在設定檔語法檢查通過後才重啟（`rsyslogd -N1` gate）；rsyslog 啟動時間早於接收設定最後寫入的時間（上一次 run 中斷，或 rescue 還原設定卻無法重啟）時也重啟 |
| C2, C5 | `Step 7: rsyslog runs the receiver config and listens on its port` | 重啟後 rsyslog 必須在跑、接收 port 由 rsyslogd 監聽，否則 apply 失敗 |
| C3, C4, C7, C8, C11, C13 | `template 10-siem-receiver.conf` | RainerScript：`imtcp` + `%HOSTNAME:::secpath-replace%` dynaFile 路由（來源 hostname 一律轉成落地根目錄底下的單一層目錄名，見 C13），`imtcp` 綁定 `ruleset="siemReceiver"` 避免自我轉送迴圈 |
| C6 | `create siem_log_root`（預設 `/var/log/siem`） | `createDirs="on"` 讓 rsyslog 自動建每台來源主機的子目錄，這裡先建根目錄 |
| C6, C7, C8 | `let a confined rsyslogd write siem_log_root`（Step 2a，`tasks/rsyslog-confined-log-root.yml`，phase `grant`） | 根目錄不在 `/var/log` 底下時：AppArmor local 規則（保留區塊裡現有的規則）+ 依已載入 profile 的 sha256 判斷要不要重新載入；SELinux `var_log_t` 規則，看目錄實際的 type 決定要不要 `restorecon` |
| C6, C7, C8 | `drop the AppArmor rules for roots rsyslog no longer writes`（Step 7a，同一個 task 檔，phase `narrow`） | 只在 Step 7 的檢查此刻成立時執行：區塊只留新根目錄的規則（`/var/log` 底下則整段移除），有變才重新載入 |
| C9, C10, C12 | `template /etc/logrotate.d/siem-incoming` | `rotate`/`maxage` 走 `siem_logrotate_*` 變數；策略檔內寫 `su {{ siem_log_owner }} {{ siem_log_owner }}`（與 Step 2 建立落地根目錄的 owner/group 相同），輪替以 rsyslog 帳號的權限進行，postrotate 仍以 root 執行 |
| C14, C15, C16, C17 | `Step 3b: Render 20-pilot-network-receiver.conf`（外部設備接收，停用時移除該檔） | 獨立 drop-in：`ruleset(name="networkReceiver")` 先丟掉不在 allowlist 的 `$fromhost-ip`，只有一個 `omfile` action 寫 `<siem_log_root>/net-%fromhost-ip:::secpath-replace%/network.log`；`imtcp`／`imudp` input 只綁單一管理位址；`module(load="imudp")` 只在 UDP 啟用時出現。gates 在 `tasks/log-server-network-inputs.yml`（平台、RELP、型別、位址、port 衝突，全部在任何變更之前） |
| C14, C15, C16, C17 | `Step 6a/7b`（restart 判斷、socket 驗證、applied-state 紀錄） | restart 以 `pilot-log-server-network-check pending`（上次成功 apply 的 digest 與現在的檔案比較）判斷，不解析時間戳；`verify` 確認每個 socket 由 rsyslogd 持有，且上次紀錄、這次不再需要的 socket 已消失；通過後才 `record`，並且才縮小 AppArmor 授權 |

> playbook 的每個 task 都帶全部 row tag（C1–C17）：這些步驟共用根目錄、port 與接收設定，只跑其中幾步會讓改過的 `siem_log_root` 只套用一半（例如 `--tags C6` 把 AppArmor 規則換成新目錄，rsyslog 卻還寫舊目錄）。上表是每列驗的是哪一步，不是 `--tags` 只跑哪一步。
>
> 反過來，`--skip-tags` 任一列（例如 `--skip-tags C9`）會跳過整個 log-server 的步驟，只剩 `always` 的 gate 與 snapshot。

## 7. SOP

```bash
# 1. 起 VM
go run ./cmd/pilot vm-target up --name log-server \
    --ssh-user ubuntu --disk 20 --memory 2048 --vcpus 2 \
    --ssh-timeout 8m --boot-timeout 8m

# 2. apply（無敏感變數，不需要 vault）
go run ./cmd/pilot vm-target run --name log-server \
    playbooks/apply/log-server-apply.yml -e target_group=all

# 3. verify
go run ./cmd/pilot vm-target verify --name log-server \
    docs/verification/log-server.md

# 4. 冪等檢查（重跑一次 apply，PLAY RECAP 應 changed=0）
go run ./cmd/pilot vm-target run --name log-server \
    playbooks/apply/log-server-apply.yml -e target_group=all
```

> vm-target 的 inventory 只有單一 host key（見 `vm-target-basics.md`），
> `pilot vm-target run/verify` 會自動加 `-l log-server`；本 spec §1 宣告的
> group `log-server`與該 host key 同名，不需要 `-e target_group=` override
> （不同於 freeipa-client/freeipa-server 用 `all` 的例外情形）。

## 8. 變更紀錄

| 日期 | 版本 | 變更 | 變更者 |
|------|------|------|--------|
| 2026-07-06 | v1.0 | 初版：rsyslog 中央接收端，供 `audit-log-forwarding.md` client 轉送的目標 | sre |
| 2026-08-06 | v1.1 | 修真實 incident：6 台主機轉送到同時是 `wazuh-manager` 的主機（`siem-log-server` fallback 到 wazuh-manager），但該主機從未真正跑過 `log-server` 角色——舊版 apply playbook 有一個 `end_play` gate，只要 inventory 裡任何一台是 `wazuh-manager` 就整個跳過 log-server，理由是「避免 double-deployed syslog collectors」，但這個假設是錯的：官方 wazuh-docker compose 映射的 514/udp 從未接任何東西（`wazuh-manager.md` §5 早就記錄這件事）。移除該 gate；新增 `siem_receiver_udp_enabled`（同機是 wazuh-manager 時預設關閉 UDP，避開唯一真的會撞的埠），保留 TCP 514（`audit-log-forwarding.md` 實際轉送用的協定）一律開啟。新增 C4 對應的已知偏差列（§5；C6 實測不受影響，因為 Wazuh 自己的 compose 已經佔了 514/udp，通用監聽檢查依然回報有東西在聽） | sre |
| 2026-08-06 | v1.2 | 拿掉整條 UDP 支援（`imudp`、`siem_receiver_udp_port`、`siem_receiver_udp_enabled` 全部移除）：確認本 repo 沒有任何角色轉送 UDP syslog，v1.1 留著的條件式 UDP 只是沒人用的推測性容量，直接拿掉比繼續維護「同機是 wazuh-manager 時關閉」的條件邏輯更簡單。Checklist 從 12 條收斂成 10 條（移除舊 C4「imudp module」與 C6「UDP 514 監聽」，其餘全部往前遞補：舊 C5→新 C4、舊 C7→新 C5、舊 C8→新 C6、舊 C9→新 C7、舊 C10→新 C8、舊 C11→新 C9、舊 C12→新 C10）；v1.1 新增的 C4 已知偏差列連同 UDP 一起移除，因為已經沒有 UDP 分支會 fail | sre |
| 2026-08-07 | v1.3 | 新增 C11：`imtcp` input 綁定專屬 `ruleset="siemReceiver"`。real incident（minimal-poc round 20）：這個拓樸的中央 SIEM 主機同時也是 `audit-log-forwarding.md` 的 client，轉送給自己時，`imtcp` 收到的訊息若落回 default ruleset 會被 `99-siem-forward.conf` 的轉送規則二次處理、再度轉送出去，形成無窮迴圈——3 台主機中身兼兩角色的那台，`auth.log` 在不到一小時內長到 1.2 千萬行/13GB，把 77GB 磁碟塞到 100% 滿。修法：把接收動作移進專屬 ruleset，收到的訊息只寫一次 dynaFile，不再進 default ruleset | sre |
| 2026-10-14 | v1.4 | C5 改成讀接收設定裡 `imtcp` 的 port 再檢查它在監聽，不再寫死 514。PR #79 讓 inventory 的 `siem_receiver_tcp_port` 生效後，`siem_receiver_tcp_port: 2514` 的 log-server 在 2514 監聽、client 的訊息也送達，舊 C5（`grep ":514"`）卻 FAIL；新 C5 在 2514 PASS，rsyslog 停掉時 FAIL（2026-10-14 對 pr79-log 實測）。也修掉舊寫法 `:514` 會被 `:5140` 這類 port 誤判成 PASS 的問題 | pilot |
| 2026-10-15 | v1.5 | C6–C8 改成從接收設定的 `SiemAuditPath` 讀出實際生效的 `siem_log_root`，不再寫死 `/var/log/siem`；C7/C8 改送這次唯一的 nonce 訊息（`PILOT-SIEM-SELFTEST-<AUDIT|AUTH>-$$-$(date +%s%N)`），只認這則訊息，最多等 6 秒，改用 rc 形式（expected `0`）。起因：PR #79 讓 inventory 的 `siem_log_root` 生效後，非預設根目錄的主機 C6–C8 會 FAIL，而預設目錄留有舊的固定字串時 C7/C8 會假 PASS（PR #79 review） | pilot |
| 2026-10-15 | v1.6 | 只改說明，row 不變：§1 套用範圍補上 Step 2a 對 AppArmor local 檔、SELinux file-context 規則的修改與 rescue 會還原什麼；§6 補上 Step 2a 一列，並說明 playbook 每個 task 都帶全部 row tag（PR #79 review：`--tags C6` 改 `siem_log_root` 時只換了 AppArmor 規則，rsyslog 仍寫舊目錄，訊息全部丟失） | pilot |
| 2026-10-15 | v1.7 | 只改說明，row 不變：§6 的說明移到表格下面（原本插在表格中間，C9/C10 那列因此沒有算在表格裡），並註明 `--skip-tags` 任一列會跳過整個 log-server 的步驟。§1 的 rescue 說明補上：rescue 先用 `rsyslogd -N1` 檢查還原後的設定，通過才重啟 rsyslog | pilot |
| 2026-10-15 | v1.8 | 只改說明，row 不變：v1.7 拿掉 §6 表格中間的說明時留下一個空行，C9/C10 那列仍然沒有算在表格裡（GitHub 把它顯示成表格後的一段文字）；拿掉這個空行 | pilot |
| 2026-10-16 | v1.9 | 只改說明，row 不變：§1、§6 補上換根目錄時 AppArmor 規則的兩階段處理（重啟前保留舊根目錄的規則，Step 7 確認 rsyslog 以新設定在監聽後才拿掉）、Step 6a 對啟動時間早於設定檔的 rsyslog 也重啟，以及 rescue 對 AppArmor local 檔與接收設定修改時間的處理。起因：Step 2a 重新載入只含新根目錄的 profile 後、rsyslog 重啟前，正在跑的 rsyslogd 不能寫舊根目錄，訊息遺失（PR #79，2026-10-16 在 pr79-log 實測） | pilot |
| 2026-10-20 | v2.0 | RELP/mTLS 接收與 loopback-only legacy TCP；C4 驗證已載入的實際 transport，C11 允許 ruleset 後的 input 屬性。驗收見本輪 evidence 摘要 | pilot |
| 2026-11-17 | v2.1 | 新增 C12：落地檔以落地根目錄擁有者的身分輪替。根因：`/etc/logrotate.d/siem-incoming` 沒有 `su`，logrotate 以 root 展開 `siem_log_root/*/*.log` 後依完整路徑 rename、create、compress、刪除；它拒絕 symlink 與 hard link 的 log 檔，卻不擋路徑中間的 symlink 目錄，而 Ubuntu 上 `siem_log_root` 與各來源目錄由 `syslog`（rsyslogd 降權後的身分）擁有，`syslog` 身分的行程可以把 `<root>/<host>` 換成 symlink，讓 root 的每日輪替在目標目錄裡動手；Ubuntu 的全域 `su root adm` 也讓 logrotate 自己的 insecure-parent 檢查不再作用。修法：策略檔無條件寫 `su {{ siem_log_owner }} {{ siem_log_owner }}`（EL 上 `siem_log_owner` 是 root，等於不切換），輪替改用 rsyslog 帳號的權限；postrotate 腳本仍以 root 執行（logrotate 先切回 root 才 fork 腳本），原本的 `systemctl kill -s HUP rsyslog.service` 不變。playbook 的每個 task 補上 C12 tag。row C1–C11 不變。標頭原本的「最後驗證」單次摘要改為指向 `../evidence/log-server/LATEST.md` 的固定連結（AGENTS.md §1.2：spec 不累積單次驗證結果） | pilot |
| 2026-11-20 | v2.2 | 新增 C13（security）：來源 hostname 取自訊息、直接接進落地路徑，`..`（RFC 5424 HOSTNAME 欄位，或沒有 tag 的 RFC 3164 裸訊息）把檔案寫到落地根目錄的上一層（`/var/log/audit.log`，`authpriv` 則寫進這台自己的 `/var/log/auth.log`），`a/../../x` 走出根目錄，`.` 與空 hostname 寫到根目錄本身；Ubuntu 24.04.4/rsyslog 8.2312.0 實測，AppArmor 只擋下 `/var/tmp`（kjelly/pilot#363）。修法：`SiemAuditPath`、`SiemAuthPath`、`SiemWazuhPath` 三個 template 都改寫 `%HOSTNAME:::secpath-replace%`（只用這一個 option；與別的 option 併用在 8.2312 有 bug，`secpath-drop` 會合併來源），合法 hostname 的路徑與修正前相同。C6、C7、C8、C12 與 `log-shipping.md` C3 讀根目錄的 sed 同步改成同時接受 `%HOSTNAME%` 與 `%HOSTNAME:::secpath-replace%`（否則新 template 讓它們全部讀不出根目錄而 FAIL），Expected 不變；rescue 解析還原後接收設定的 Python 也同時接受兩種拼法（還原的可能是修正前的檔案），其他拼法仍 fail closed。C13 要求 `..` 的 nonce 訊息落在根目錄底下恰好一層、且不出現在上一層：只檢查「根目錄外沒有新檔案」，rsyslog 什麼都沒收到時也會通過。每次驗證在 `<根目錄>/_./audit.log` 留一行 selftest，沒修的主機 FAIL 時會在上一層 `audit.log` 留一行，修正前已寫到根目錄外的檔案不會被移除。playbook 的每個 task 補上 C13 tag。row C1–C12 的 Expected 不變 | pilot |
| 2026-12-04 | v2.3 | 新增外部設備 syslog 接收（`siem_network_syslog_*` 七個變數，預設關閉；新增 C14–C17）：獨立 `20-pilot-network-receiver.conf` 與 `networkReceiver` ruleset、TCP 預設與 UDP opt-in、單一管理 IPv4 位址、exact-IP allowlist、`net-<來源 IP>/network.log` 落地。只支援 Ubuntu，RELP 啟用時拒絕（不提供明文例外）。restart 判斷用 digest 紀錄，不新增時間戳解析（#408 另案）。C1–C13 與既有 Expected 不變；SIEM 接收端本身仍不收 UDP。獨立 review 後收緊 C15/C16/C17 的內容（Expected 仍是 0，只會更嚴格，不放寬）：C15/C16 在協定沒有設定時原本直接通過，停用 UDP 或停用接收器後 rsyslogd 仍持有 socket 也不會被這兩列發現，現在也檢查殘留的 socket（見各列）；helper 的紀錄多一個 `bind`（接收器最後綁定的位址，停用後保留）；C17 原本只檢查 ruleset 以 allowlist 比較開頭，現在也檢查丟棄區塊只有 `stop`、之後是單一 `omfile` action 與結尾的 `stop`。跨主機的功能檢查（落地、框架、拒絕未授權來源、輪替、rollback）在 `playbooks/test/log-server-network-syslog-chain.yml`。設計見 `docs/superpowers/specs/2026-12-04-log-server-external-syslog-spec.md` |
| 2026-12-08 | Issue #534 | C4 的指令改成以 `sudo env TZ=UTC` 開頭執行 helper（只改指令，Expected、row 數與其他 row 都不變，沒有放寬或收緊任何檢查）：被固定位元組（SHA-256 寫進 Wazuh 交易 journal，#502）的 helper 用 systemd 回報的 ActiveEnterTimestamp 文字加 `date -d` 讀 rsyslog 的啟動時間；沒有 `TZ=UTC` 時那段文字以當地時區縮寫結尾，uutils `date`（Ubuntu 25.10 以後的預設）從自己的美國時區表讀它（`CST` 讀成 US Central，在 Asia/Taipei 差 14 小時），比 rsyslog 晚的設定被判成已載入。helper 的位元組不能改，所以由呼叫端以 `TZ=UTC` 執行它：Step 6a（RELP profile 存在時先檢查啟動時間可讀為 UTC，不可讀就視為 pending，再以 `TZ=UTC` 執行 helper 的 pending 模式）、Step 7 的 receiver 檢查與 `rsyslog-relp-retire.yml`（刪除 TLS 私鑰前先確認啟動時間可讀為 UTC，不可讀就失敗、不刪除，helper 在 `TZ=UTC` 下執行）。helper 自己讀到空的啟動時間時會把它讀成今天午夜（`date -d ""`），這在固定的位元組裡無法修正，只由呼叫端把關；根本修正在 #502 | pilot |
