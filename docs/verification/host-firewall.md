# Verification Spec — host-firewall

> 版本：v1.0(草案)
> 維護者：pilot
> Issue：kjelly/pilot#653

## 1. 目標系統

| 項目 | 值 |
|------|----|
| Inventory group | `host-firewall` |
| OS | Ubuntu 24.04 |
| 範圍 | IPv4 inbound；Docker 對外發布的 port |
| 不管理 | IPv6、egress、EL/firewalld、網路設備 |
| 風險等級 | High(可能中斷連線) |

## 1.5 依賴變數契約

| 變數名稱 | 說明/用途 | 是否必填 |
|---------|----------|---------|
| `host_firewall_policy_file` | controller 上政策 YAML 的絕對路徑 | `present` 時必填 |
| `host_firewall_state` | `present`(預設)或 `absent` | 否 |
| `host_firewall_rollback_seconds` | 未確認時自動還原的秒數(30–900,預設 120) | 否 |
| `host_firewall_allow_ufw` | ufw 啟用中仍要套用(預設 `false`) | 否 |

## 1.6 政策格式與語意

範例:`docs/examples/host-firewall-policy.example.yml`。

- 必填 `schema_version: 1`、`default_inbound: deny`。只有 `allow`,規則取聯集,順序不影響結果。
- 規則:`id`(唯一)、`from`、`to`、`services`(非空陣列)、`description`(選填)。
- 端點只用 `hosts`(IPv4 位址)或 `cidrs`(IPv4 網段)其中一種;`any` 保留。
- 服務用 `tcp`/`udp` 列出 1–65535 的整數埠號。
- 重複 YAML key、未知欄位、重複 ID、未定義引用、無效位址或埠號,在任何變更前拒絕。
- 效果已被其他規則完全涵蓋的規則,會警告。
- 刪除規則後,若其他規則仍放行同一流量,計畫結果列出那些規則 ID。
- 規則只套用在 `to` 端點包含本機位址的主機,目的位址照端點原樣寫入;Docker 比對發布的原始目的 IP 與
  主機埠(`8443:443` 寫 `8443`)。
- 管理連線的目的端點建議用 `cidrs` 或固定位址;DHCP 位址會在計畫結果警告。
- 整數必須是一般十進位(`022` 會被拒絕)。

政策無法表達、固定放行的例外:已建立/相關連線、`lo`、套用當下存在的 Docker bridge
(`docker0`、`br-<12 位 hex>`)、ICMP echo-request(其他 ICMP 只放行與既有連線相關的)、DHCP client 回應(udp 67→68)。

pilot 的 chain 在 INPUT 第一位並以 DROP 結尾,因此政策是**完整的** inbound 清單:
ufw 或手動 iptables 的放行規則不會生效。
所以 ufw 啟用中的主機預設拒絕套用,設 `host_firewall_allow_ufw: true` 才繼續;`absent` 不受此限。

## 1.7 不把自己鎖在外面

1. 任何變更前,規則必須明確放行目前的 SSH 連線(來源、目的 IP、port),否則拒絕。
2. 第一個變更前,主機以 systemd timer 排定還原。
3. 還原與開機載入只重播先前擷取的 iptables 規則與掛載狀態(有沒有掛上、掛在第幾條),不重新編譯政策;
   原本沒有掛上的 chain 維持沒有掛上。重播結尾讀回整張表核對,讀不到或與擷取不符時回報失敗,不當成成功。
4. 只有變更之後建立的 sshd 連線可以確認。
5. 狀態只有一個生效點:每次變更在自己的版本目錄 `v.<id>` 寫好還原腳本與待確認內容並同步到磁碟;
   確認時先寫完該版本的開機腳本與確認紀錄,再把 `current` 指標切到該版本,這一步才算「已確認」。
   開機、計畫與還原腳本只看 `current`:切換之前任何一步失敗或中斷(含磁碟寫滿、斷電),
   timer 還原與重開機都回到上一個已確認的狀態;切換之後 timer 不再撤銷,重開機也是新狀態。
   `pending` 指標指到 `current` 同一版本時不算待確認;切換之後的清理(移除 `pending`、刪舊版本、停 timer)
   失敗不會把已確認的變更回報成未確認。確認前先讀回整張表,與剛套用的結果不符就拒絕,交給 timer 還原。
   iptables 讀取失敗,或表格不完整(例如 iptables-nft 因不相容的 base chain 只列出部分內容),
   一律視為無法判斷而拒絕,不視為「chain 不存在」。
6. 開機時若確認當下的管理位址已不存在,不掛上任何規則(fail open),unit 回報失敗。
   重播時父 chain(`DOCKER-USER`)不存在,不建立該 chain,unit 回報失敗,之後的計畫與套用不受影響。
7. 一次只套用一台主機。

## 2. Checklist

在已套用 `host_firewall_state: present` 的主機上執行。

| ID  | Category | Check | Expected | Command |
|-----|----------|-------|----------|---------|
| C1 | network | pilot chain 是 INPUT 第一條(整表讀不到或不完整視為失敗) | 0 | sh -c 'test -x /usr/sbin/iptables || { echo 1; exit; }; t=$(/usr/sbin/iptables -S) || { echo 1; exit; }; if printf "%s\n" "$t" | grep -q "^#"; then echo 1; else test "$(printf "%s\n" "$t" | grep -m1 -E "^-A INPUT( |$)")" = "-A INPUT -j PILOT-FW-IN" && echo 0 || echo 1; fi' |
| C2 | network | pilot chain 最後預設拒絕(整表讀不到或不完整視為失敗) | 0 | sh -c 'test -x /usr/sbin/iptables || { echo 1; exit; }; t=$(/usr/sbin/iptables -S) || { echo 1; exit; }; if printf "%s\n" "$t" | grep -q "^#"; then echo 1; else test "$(printf "%s\n" "$t" | grep -E "^-A PILOT-FW-IN( |$)" | tail -n 1)" = "-A PILOT-FW-IN -j DROP" && echo 0 || echo 1; fi' |
| C3 | network | 有 Docker 時 DOCKER-USER 掛上 pilot chain(整表讀不到或不完整視為失敗) | 0 | sh -c 'test -x /usr/sbin/iptables || { echo 1; exit; }; t=$(/usr/sbin/iptables -S) || { echo 1; exit; }; if printf "%s\n" "$t" | grep -q "^#"; then echo 1; elif printf "%s\n" "$t" | grep -qx -- "-N DOCKER-USER"; then printf "%s\n" "$t" | grep -qx -- "-A DOCKER-USER -j PILOT-FW-DOCKER" && echo 0 || echo 1; else echo 0; fi' |
| C4 | service | 開機載入 unit 已啟用 | 0 | sh -c 'systemctl is-enabled --quiet pilot-host-firewall.service && echo 0 || echo 1' |
| C5 | file | 已確認版本的開機重播腳本存在 | 0 | sh -c 'test -s /var/lib/pilot/host-firewall/current/boot.sh && echo 0 || echo 1' |
| C6 | file | 沒有未確認的變更(沒有 `pending` 指標,或它與 `current` 同一版本) | 0 | sh -c 'd=/var/lib/pilot/host-firewall; if [ ! -e $d/pending ] && [ ! -L $d/pending ]; then echo 0; else p=$(readlink $d/pending) && c=$(readlink $d/current) && test "$p" = "$c" && echo 0 || echo 1; fi' |

## 3. 證據收集

- `pilot vm-target test`;sanitized 摘要放 `docs/evidence/host-firewall/`。
- 防鎖死與移除情境(C1–C6 之外)依 `docs/runbooks/host-firewall.md` §3 手動演練。

## 4. PASS / FAIL 規則

全部 row pass 為 PASS;任一 fail 為 FAIL。

## 5. 例外與已知偏差

- 移除 allow 規則不會中斷已建立的連線,只影響新連線。
- 主機執行中改變位址(未重開機),而政策以固定位址指名它時,新位址的連線會被拒絕,且沒有自動還原;
  需要 console 或舊位址處理。管理端點用 `cidrs` 可避免。
- Docker 在套用後才安裝,或之後新增 Docker network,需要重新套用;重開機時 Docker 沒有起來,
  `PILOT-FW-DOCKER` 不會建立,Docker 回來後需要重新套用。
- 有 Docker 的主機上,非 Docker 的 DNAT 轉發同樣預設拒絕。
- 確認只證明 SSH 可連,政策漏列的其他服務不會自動還原。
- 管理連線必須是 IPv4 SSH。

## 變更紀錄

| 日期 | PR | 驗收語意變更 |
|------|----|--------------|
| 2026-12-23 | #653 | 初版 |
| 2026-12-24 | #653 | §1.7 第 3、6 項與 §5:還原與開機重播包含掛載狀態,父 chain 不存在時不建立 chain;checklist 與 Expected 不變 |
| 2026-12-25 | #653 | C1–C3 只會更嚴:`iptables` 讀取失敗,或 iptables-nft 因不相容的 base chain 印出註解行(表格不完整)時回 1;C1、C2、C3 一律讀整表 `iptables -S`(C1 取第一條 `-A INPUT`、C2 取最後一條 `-A PILOT-FW-IN`);Expected 不變。更正:前一版 C1、C2 讀單一 chain(`iptables -S INPUT`、`-S PILOT-FW-IN`),但真實 iptables-nft 只有整表讀取會印該註解行,單一 chain 讀取不印(rc 0、沒有註解),所以表格不完整時 C1、C2 會誤回 0;原本的測試用的假 kernel 讓單一 chain 也印註解,與真機不符,已改成與真機一致。§1.7 第 3、5 項:helper 讀不到或讀到不完整的表格一律拒絕,套用與確認會讀回核對,還原腳本結尾讀回核對 |
| 2026-12-25 | #653 | §1.7 第 5 項改寫:`confirm` 先覆寫 `boot.sh` 再更新 `committed.json`,中間失敗(磁碟寫滿)時 timer 還原了規則,但重開機用舊的確認紀錄加新的 `boot.sh`,把未確認的規則(撤銷方向則是已撤銷的規則)放行回來。改成每個變更一個版本目錄、`current` 指標是唯一生效點(見 §1.7 第 5 項)。C5 改查 `current/boot.sh`,C6 改為「沒有 `pending` 指標,或 `pending` 與 `current` 同一版本」;兩者 Expected 不變(0),只是路徑與判斷隨狀態配置而變 |
