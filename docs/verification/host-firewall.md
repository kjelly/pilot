# Verification Spec — host-firewall

> 版本：v1.1(草案)
> 維護者：pilot
> Issue：kjelly/pilot#653、#660

## 1. 目標系統

| 項目 | 值 |
|------|----|
| Inventory group | `host-firewall` |
| OS | Ubuntu 24.04 |
| 範圍 | IPv4 inbound；Docker 對外發布的 port |
| 套用入口 | `pilot reconcile --component host-firewall`(先預覽,確認後才套用);不在 `playbooks/site.yml`,也不在 `pilot deploy` 的元件清單 |
| 不管理 | IPv6、egress、EL/firewalld、網路設備 |
| 風險等級 | High(可能中斷連線) |

## 1.5 依賴變數契約

| 變數名稱 | 說明/用途 | 是否必填 |
|---------|----------|---------|
| `host_firewall_policy_file` | controller 上政策 YAML 的絕對路徑;檔案必須存在且不是空的 | `present` 時必填;缺少時在任何變更前失敗(`pilot reconcile` 的 preflight 與 playbook 的 gate 各擋一次) |
| `host_firewall_source_address` | 這台主機被其他主機連線時的來源 IPv4 位址(host_vars);優先於 `ansible_host`(§1.8) | 否 |
| `host_firewall_state` | `present`(預設)或 `absent` | 否 |
| `host_firewall_rollback_seconds` | 未確認時自動還原的秒數(30–900,預設 120) | 否 |
| `host_firewall_allow_ufw` | ufw 啟用中仍要套用(預設 `false`) | 否 |

## 1.6 政策格式與語意

範例:`docs/examples/host-firewall-policy.example.yml`。

- 必填 `schema_version: 1`、`default_inbound: deny`。只有 `allow`,規則取聯集,順序不影響結果。
- 規則:`id`(唯一)、`from`、`to`、`services`(非空陣列)、`description`(選填)。
- 端點只用 `hosts`(IPv4 位址)或 `cidrs`(IPv4 網段)其中一種;`any` 保留,代表所有位址(`0.0.0.0/0`),
  `from` 與 `to` 都能引用。`to: [any]` 的規則套用在每台主機,不比對目的位址(INPUT 不寫 `-d`,Docker 不寫
  `--ctorigdst`,與 iptables 讀回的形式一致)。政策可以只有一條管理 SSH 規則(`from` 管理網段、`to: [any]`、
  `ssh`):其餘服務由 §1.8 的自動規則放行。
- 規則 `id` 不能以 `auto-` 開頭(不分大小寫):那是 §1.8 自動規則專用的前綴,在任何變更前拒絕。
- 服務用 `tcp`/`udp` 列出 1–65535 的整數埠號。
- 重複 YAML key、未知欄位、重複 ID、未定義引用、無效位址或埠號,在任何變更前拒絕。
- 效果已被其他規則完全涵蓋的規則,會警告。
- 刪除規則後,若其他規則仍放行同一流量,計畫結果列出那些規則 ID。
- 檢查「目前的 SSH 連線是否被放行」與「規則被其他規則完全涵蓋」的警告,只看操作者寫的規則;§1.8 的自動規則
  不算(管理路徑必須是操作者審過的明確規則)。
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
7. 一次只套用一台主機;但第一台主機被變更之前,每台目標主機(`--limit` 之內)都已通過同一組唯讀檢查:輸入與政策檔、inventory 資料(來源位址、port 變數)、
   helper 的 plan(包含「目前 SSH 必須被明確放行」、`rollback_seconds` 在 30–900、上一次的變更已確認〔沒有 `pending` 指標〕)。`apply` 自己不做
   任何拒絕:它先呼叫 `plan`,所以每一個唯讀的拒絕(`check_change_allowed` 與 plan 的其餘檢查)只有一份,預覽、每台主機的 plan 與 `apply` 讀同一份。
   任何一台拒絕或連不上,整次執行沒有任何主機被變更,`state: absent` 也一樣(第一個 play 是 `any_errors_fatal`,第二個 play 的 gate 再確認一次:
   還在 play 裡的主機數等於所有目標主機數,而且這台主機自己記錄了通過)。輪到某台主機才發生的失敗(plan 之後主機狀態又變了、套用或確認失敗)
   不在這個保證內:前面的主機已經變更。只在 `apply` 之後、或只能在變更發生時才檢查的拒絕不在 plan:`confirm` 的「有符合 id 的待確認變更」與
   「確認連線必須比變更新」(變更與新連線在 plan 時還不存在)、`apply` 安裝之後讀回核對(核對的是變更之後的表)、還原(開機時管理位址是否還在本機)。

## 1.8 inventory 與 contract 算出的最低必要放行

預設拒絕之後,元件之間本來就需要的連線不必逐條寫進政策:`pilot-host-firewall.py` 依 contract 與 inventory 算出,
與操作者政策取聯集。

- **流量表**(`playbooks/apply/files/host-firewall-flows.json`,由 `internal/hostfirewall` 從 contract 產生並提交;
  `go test ./internal/hostfirewall -run TestFlowTableIsUpToDate -update` 重新產生,contract 改了而表沒改就失敗):
  每個非 `local` 的網路 endpoint 一筆,內容是提供者元件的 role、協定、port、`portVar`、`audience`,以及連線到它的元件
  (來源:`providerEndpoint` 依賴、`bindings`、`connects`;`connects` 只給防火牆與 networkcheck 讀,
  `pilot deploy` 不讀,所以不影響 `--limit` 的依賴展開)。`audience`:`peers`(預設,其他元件連)、`users`(人連)、
  `peers-and-users`、`local`(只在本機,例如 loopback 發布的 port,不開)。
- **規則**:提供者 role 的每台主機,對每個 endpoint 產生 `auto-<元件>.<endpoint>` 規則:來源是連線元件 role 的**其他**主機
  (同一個位址只算一個來源,以 CIDR 合併),目的是這台主機的任何位址,協定與 port 照 contract。
  `audience: users` 的 endpoint 沒有元件來源,不開;若操作者政策沒有任何規則放行它的協定與 port,計畫結果以警告(`warnings`)指出
  (不是失敗:誰能連由政策決定)。`peers-and-users` 的 endpoint 在操作者政策沒有規則放行它的協定與 port 時,計畫結果以**註記**
  (`notes`,不是 `warnings`)指出:`only components can reach it (N source network(s) allowed by the derived rules); no operator rule
  allows users`,意思是服務可連(元件那一半已由自動規則放行),但沒有任何規則讓人連;它不是「沒有人連得到」,所以字句與 users 的警告不同。
  註記與警告都不會讓計畫或套用失敗,政策加一條放行該協定與 port 的規則(來源不限)就消失;`peers-and-users` 的 endpoint 若 inventory
  裡沒有任何主機持有連線它的 role(沒有自動規則),就沒有人連得到它,這時是警告。
- **範圍(scope)與條件**:一條自動規則的來源只是「真的會連到這台主機的那些主機」,不是「持有連線 role 的每一台」。
  流量表的每個連線方有 `scope`:`role`(預設,連線 role 的每台其他主機)、`group-input`(消費者的 `thanos_query_store_group`
  這類輸入指名的 group,沒設用 contract 的預設 group)、`login-probe-targets`(login-probe 實際選到的目標,見下)、
  `operator`(inventory 決定不了,不推導,見下)。連線方與 endpoint 另可帶 `when` 條件(contract 的 `firewall.when`:
  布林、字串、清單輸入的 equals、notEquals、empty、nonEmpty),條件不成立就不開、不警告;「沒設」的值就是消費者或提供者 playbook
  自己的預設(`default(x)` 只在未定義時,`default(x, true)` 連空字串、null 也算沒設;流量表記錄用哪一種,
  `internal/hostfirewall` 的 `TestRegression_FirewallUnsetValuesMatchThePlaybooks` 對 playbook 的文字鎖住)。現有的條件:
  `alertmanager_forward_to_agent_controller`(Alertmanager 轉送到 agent-controller)、`siem_receiver_relp_enabled`
  (log-server 的 514 與 20514 擇一)、`freeipa_client_topology_mode`(`single` 不連 replica)、
  `node_exporter_targets`／`dcgm_exporter_targets`(明確清單時 Prometheus 連的是清單,不推導,預覽警告)、
  `freeipa_dns_client_servers`(明確設了就不連 inventory 裡的 DNS server,同樣警告)、`freeipa_setup_dns`(提供 DNS 的
  FreeIPA 主機)、`pilot_access_gateway_recording_session_store_url`(沒設就沒有錄影轉送)。條件的輸入值是**明確但不合法**時(型別
  不對、不在 `allowed` 內、`0`、`false` 當字串)拒絕並指名主機與輸入,不當成「沒設」。
- **login-probe 的 tcp/22**:`pilot-host-firewall.py` 以和 `login-probe-apply.yml` 相同的規則算出每台 probe 主機實際登入的主機:
  `login_probe_targets` 的 `name=host[:port]` 項目(`host` 以不分大小寫與每台 inventory 主機的名稱、`<名稱>.<freeipa_domain>`、
  `login_probe_host` 比對;IP 位址不拿來比 `ansible_host`)、沒有明確項目時 `login_probe_target_group`(預設 `freeipa-client`)的每台主機、
  `login_probe_exclude_targets`、`login_probe_ssh_port`。算不出對應主機的項目(沒有這台主機、兩台以上符合、port 不在 1–65535、項目不合 probe 自己的格式、
  group 為空或有大寫名稱而 probe 會拒絕執行)**不產生規則**,每台主機的預覽都有一則警告指名 probe 主機與項目;絕不退回「整個 group」。
  `login-probe-apply.yml` 的選擇與這裡的算法由 `internal/spec` 的 `TestRegression_FirewallLoginProbeSelectionMatchesTheProbe`
  對真實 playbook 的 task 比對。
- **Gateway 到 transport target 的 SSH 是操作者政策**:`pilot-access-target-policy` 主機的 sshd 只對 Gateway 的位址開放,但哪些主機是某個 Gateway
  scope 的 transport target 在 FreeIPA hostgroup,不在 inventory,所以防火牆**不推導**這條規則。target 主機的預覽對每台 Gateway 主機警告
  `<flow> (tcp/22): pilot-access-gateway host <名稱> (<位址>) connects to this host when this host is a transport target …, and no rule in the
  policy allows <位址> on tcp/22 …`,政策裡有一條規則放行該位址的 tcp/22(或管理規則的來源網段已含它)就消失。
- **來源位址**:`host_firewall_source_address`(IPv4)優先,否則 `ansible_host` 必須是 IPv4 位址;只有「未定義、null、空字串」算沒設。
  **明確但不合法**的值(`false`、`0`、`true`、清單、前後有空白、主機名稱、IPv6、網段、loopback、`0.0.0.0`、群播)一律拒絕並指名主機與變數
  (不解析 DNS,規則不能依賴套用當下的名稱查詢),在任何變更之前;不會退回 `ansible_host`(P2:`host_firewall_source_address: false` 原本被
  當成沒設)。`ansible_host` 同樣只有未定義、null、空字串算沒設。只有「會成為來源」的主機需要位址。
- **port 與其他輸入由 helper 驗證**:endpoint 有 `portVar` 時讀這台主機的該變數(整數 1–65535 或十進位字串,未定義、null、空字串用 contract 預設),
  `false`、`0`、清單、前後有空白、超出範圍一律拒絕並指名變數;`host_firewall_rollback_seconds`(30–900,未設 120)與 `host_firewall_allow_ufw`(布林)也一樣。
  playbook 與 template 對 inventory 的值只做「有沒有定義」的判斷,不做 `default`、`bool`、`int`、`or`(
  `internal/spec` 的 `TestRegression_HostFirewallRequestPassesInventoryValuesRaw`)。contract 的 port 與 playbook 的預設值一致由 `internal/hostfirewall` 的測試鎖住。
- **`--limit` 不縮小自動規則**:資料只取 `groups` 與 inventory 變數(不讀其他主機的 gathered facts,過期的 fact 快取不影響),
  所以 `--limit` 只決定改哪些主機,不改每台主機規則的內容。尚未部署的主機也算:inventory 寫了就放行。
- **移除**:role 或主機從 inventory 拿掉,下次套用就不再放行(計畫結果的 `auto_rules.removed` 列出)。
- **原生 listener 與主機對主機的 SSH 也是 contract 的事**:playbook 自己啟動的 listener 與 ssh 連線若沒有宣告,防火牆就不知道
  要開。`pam-oidc-sshd` 的 `backchannelLogout`(tcp 7291,`audience: peers`,連線的一方是 keycloak 的 `connects`;維持 role 對 role 的決定,
  已知殘留:playbook 只安裝 `keycloak-ssh-monitor` 而不啟動它,Keycloak 的 Backchannel logout URL 是手動設定,所以每台 `linux-servers` 主機都對
  keycloak 主機開 7291)、`pilot-access-gateway.ssh`(Directory 的 `connects`)、`freeipa-client.ssh`(login-probe 的 `connects`,scope
  `login-probe-targets`)、`pilot-access-target-policy.ssh`(Gateway 的 `connects`,scope `operator`:只提示,不推導)是這個原則的例子;`internal/hostfirewall` 的測試讀 playbook、task 檔與 template,
  listener 沒有對應的 endpoint 就失敗(見 AGENTS.md §5.7)。它看不到:`-e` 覆寫(`kc_monitor_port`、`login_probe_ssh_port`、
  `login_probe_target_group`)、provider 端手動設定的回呼(Keycloak 的 Backchannel logout URL 要指到這個 port)、執行時才決定的對象、
  腳本與資料檔裡的 listener。
- **不涵蓋**(留給操作者政策):Ansible 從 controller 連到主機的 SSH、
  `kc_monitor_port` 被 `-e` 改掉、指到 inventory 以外的連線(`alertmanager_target_host`、`loki_target_host`、`thanos_query_target_host`、`siem_forward_host`、
  `thanos_s3_target_host` 填的位址)、經 reverse proxy 或 8443 的 Keycloak 連線、外部 restic repository 或外部 Thanos 的 S3 endpoint、
  兩台以上 NFS server 或 session store 時每台都放行、dns tier 超過三台(`[:3]`)、Prometheus 寫死的 `:9100`、`:9400`、sidecar port、
  不在 inventory 的 Keycloak 對 7291 的連線、primary 到 replica 的 389、88、464、80、443(`freeipa-server-replica` 的 `connects` 沒有宣告)、
  internal-endpoint 的 `tls.port` 不是 443、
  `pilot_access_target_gateway_addresses`(target 端 sshd 的 `Match Address` 是操作者的名單,防火牆的來源是 Gateway 主機的
  `host_firewall_source_address` 或 `ansible_host`)、可選的 log-server 外部設備 syslog 接收埠(`siem_network_syslog_*`)、
  由 URL 變數指定的外部連線、reverse-proxy 轉送到 internal-endpoint manifest 以 `upstream.inventory_host` 指名的主機(該主機上的 port 由
  manifest 決定,不是 contract)、以及全 fleet 主機(internal-endpoint 的 resolver baseline,`tasks/freeipa-dns-client-resolver.yml`)
  在 inventory 有 `dns` group 時對 dns tier 的查詢:contract 只能用 role 命名連線的來源,`all` 不是來源,所以 freeipa-dns-client 以外的主機
  對 dns tier 的連線要寫在政策。
- 請求大小:plan 請求以單一命令參數傳給 helper,超過 120000 字元(約 1000 台主機的規模還放得下)時在任何變更前失敗並指出數字。
- 套用順序與代價:先 `pilot deploy` 讓服務與 Docker network 都存在,再 `pilot reconcile --component host-firewall`;
  inventory 有改動(新增主機、role 或 port 變數)後要重新 reconcile,否則既有主機不會放行新來源。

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
- 自動規則只涵蓋 §1.8 的連線;其餘(Ansible 的 SSH、可選的外部設備 syslog、Gateway 到 transport target、由 URL 或明確清單指定對象的連線)要在政策裡寫。
  已經套用 v1.0 政策的主機,下一次 reconcile 會多出自動規則(計畫結果的 `auto_rules.added` 列出)。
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
| 2026-12-28 | #660 | 新增 §1.8:inventory 與 contract 算出的最低必要放行(`auto-` 規則、`audience`、`connects`、`host_firewall_source_address`、流量表);§1.6:`any` 可用在 `from` 與 `to`,政策可以只有一條管理 SSH 規則,規則 id 不能以 `auto-` 開頭,SSH 路徑檢查只算操作者規則;§1.5:`host_firewall_policy_file` 在 `present` 時必填且檔案必須存在;§1.7 第 7 項:第一台主機被變更之前每台目標主機都先通過唯讀檢查(含 `rollback_seconds` 範圍與「上一次的變更已確認」,`apply` 不再有自己的拒絕),任何一台拒絕或連不上就沒有主機被變更;§1.8:`peers-and-users` endpoint 只有自動規則放行時,計畫以註記(`notes`,不是警告)指出「只有元件連得到、沒有規則讓人連」、新增兩項不涵蓋(reverse-proxy 的 upstream、全 fleet 對 dns tier 的查詢);§1 與 §5:套用入口改為 `pilot reconcile --component host-firewall`(不在 site.yml、不在 `pilot deploy`)。checklist 與 Expected 不變 |
| 2026-12-31 | #660 | §1.8:原生 listener 與主機對主機的 SSH 也由 contract 宣告並進流量表——`pam-oidc-sshd` 的 Keycloak backchannel logout(tcp 7291,keycloak 的 `connects`)、Directory 到 Gateway、login-probe 到 `freeipa-client`、Gateway 到 `pilot-access-target-policy`(三條 SSH 的 audience 為 `peers-and-users`);更正「沒有主機對主機的 SSH」的說法;「不涵蓋」更新(`-e` 覆寫的 `kc_monitor_port`、非預設的 `login_probe_*`、不在 inventory 的 Keycloak、internal-endpoint 的 `tls.port` 非 443)。checklist 與 Expected 不變 |
| 2026-12-31 | #660 | §1.8(merge gate 第三輪):自動規則的來源只含真的會連線的主機——連線方有 `scope`(`role`、`group-input`、`login-probe-targets`、`operator`)與 `when` 條件,「沒設」的值是 playbook 自己的預設;login-probe 到目標的 tcp/22 依 `login_probe_targets`、`login_probe_target_group`、`login_probe_exclude_targets`、`login_probe_ssh_port`、`freeipa_domain`、`login_probe_host` 精確計算,算不出對應主機的項目不產生規則並在預覽警告(不再開給整個 freeipa-client group);Gateway 到 transport target 的 tcp/22 撤回,改由操作者政策填寫,預覽指名缺的規則;`host_firewall_source_address`、`ansible_host`、port 變數、條件輸入、`host_firewall_rollback_seconds`、`host_firewall_allow_ufw` 的**明確但不合法**值(`false`、`0`、清單、前後空白)一律拒絕並指名,不再當成沒設;另收窄:agent-controller webhook(`alertmanager_forward_to_agent_controller`)、Prometheus 對 host-monitoring 與 dcgm-exporter(明確 targets 清單時)、dns 對 freeipa-dns-client、freeipa-client 對 replica(`single`)、log-server 的 syslog 與 RELP(依 `siem_receiver_relp_enabled`)、DNS endpoint(依 `freeipa_setup_dns`)、session store ingest(依 URL)、Prometheus sidecar(依 `thanos_query_store_group`);freeipa-dns-client 只連 freeipa-server 的 DNS endpoint。流量表 schema 升到 2。checklist 與 Expected 不變 |
