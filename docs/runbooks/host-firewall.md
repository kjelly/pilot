# Runbook — host-firewall

## 0. 目標

管理 Ubuntu 主機的 inbound 防火牆:元件之間需要的連線由 contract 與 inventory 自動放行,操作者只用一份 YAML 政策
寫「誰能管理主機、哪些網路能使用服務」,不把自己鎖在外面,移除後不留殘留。

## 0.5 目前有效的事實快照

目標是拋棄式 vm-target(Ubuntu 24.04),inventory 依紀錄分別為單一主機(#653)或三台(#660)。測試版本、verify 數字、失敗情境與
未涵蓋範圍見 [最新驗證](../evidence/host-firewall/LATEST.md)。尚未在任何實體主機執行。
#660 的自動放行與 `pilot reconcile` 入口另在三台 vm-target 上依 §1.2 的順序實跑過(紀錄同上,手寫段落列出情境與未涵蓋範圍)。

## 1. 使用

host-firewall 是 day-2 的 reconciler:只由 `pilot reconcile --component host-firewall` 套用,不在
`playbooks/site.yml`,`pilot deploy` 也沒有這個元件(全站部署會在「site.yml 不會執行的主機角色」列出它與這個指令)。

1. 複製 `docs/examples/host-firewall-policy.example.yml`,改成實際位址。政策最少只要一條管理 SSH 規則
   (`from` 管理網段、`to: [any]`、`ssh`);元件之間的連線不用寫(§1.1)。
2. inventory 加 `host-firewall` group(`ansible_host` 是 IPv4 位址;不是的主機要設 `host_firewall_source_address`,
   見 §1.1);`group_vars/host-firewall.yml` 設 `host_firewall_policy_file`(絕對路徑,**必填**,檔案必須存在;
   少了它 reconcile 的 preflight 與 playbook 都在任何變更前失敗)。
3. **先 `pilot deploy`**,讓服務與它們的 Docker network 都存在,再 reconcile(順序見 §1.2)。
4. 預覽:`pilot reconcile --component host-firewall --preview-only`,檢查 `management`、`rules`、`auto_rules`、
   `warnings`、`notes`、`removed_but_still_allowed`。
5. 確認主機上所有需要的服務都列在政策或自動規則裡(預設拒絕),再套用。reconcile 先對每台目標主機做唯讀檢查(政策檔、來源位址、
   port 變數、`host_firewall_rollback_seconds` 的範圍(30–900)、上一次的變更還沒確認、「目前 SSH 必須被明確放行」),任何一台拒絕或連不上,
   **沒有任何主機被變更**;通過之後才一次一台套用。一次先做一台:
   `pilot reconcile --component host-firewall --limit <host>`(互動式:先預覽,確認後才套用)。
   ufw 啟用中的主機會被拒絕:停用 ufw,或在政策列齊服務後設 `host_firewall_allow_ufw: true`
   (之後 `ufw status` 列出的放行不再代表實際可連)。
6. production 加 `--stage prod --staging-attested-within-hours <0-168>`(staging 用 `--stage staging`)。

### 1.1 自動放行了什麼

規則來自 contract 的 endpoint(`audience`、`portVar`、`connects`)與 inventory 的 group(完整語意:
`docs/verification/host-firewall.md` §1.8):

- 提供者 role 的每台主機,對連線它的元件 role 的**其他**主機放行該 endpoint 的協定與 port,規則 id 是
  `auto-<元件>.<endpoint>`。計畫結果的 `auto_rules` 列出新增與移除(`count`、`added_count`、`removed_count`,
  清單最多 20 筆),不用讀完整的 iptables 規則。
- 來源只含**真的會連到這台主機的那些主機**,不是持有連線 role 的每一台:連線依 inventory 與設定縮小——log-server 只開
  `siem_receiver_relp_enabled` 對應的 514 或 20514、Alertmanager 只在 `alertmanager_forward_to_agent_controller: true` 時連 agent-controller、
  Prometheus 在有明確 `node_exporter_targets`／`dcgm_exporter_targets` 清單時不推導、freeipa-dns-client 設了 `freeipa_dns_client_servers`
  就不推導、`freeipa_client_topology_mode: single` 不連 replica、thanos-query 的 `thanos_query_store_group` 指名的 group 才是目標。
  設定寫成「推導不出」的(明確清單)時,預覽有警告指名該主機與輸入,要不要放行由你在政策寫。
- login-probe 到目標的 tcp/22 依 probe 實際會登入的主機算:`login_probe_targets`、`login_probe_target_group`、`login_probe_exclude_targets`、
  `login_probe_ssh_port`、`freeipa_domain`、各主機的 `login_probe_host`(與 `login-probe-apply.yml` 同一套規則,測試對真實 playbook 比對)。
  算不出對應 inventory 主機的項目(寫了不在 inventory 的 FQDN、IP 位址、兩台主機符合、port 不在 1–65535、probe 本身會拒絕的設定)**不產生規則**,
  每台主機的預覽都有警告 `login-probe host <probe>: login_probe_targets entry '<項目>' …`,絕不退回「整個 freeipa-client group」。
  要放行這種目標,在政策寫一條來源為 probe 主機位址的 tcp/22 規則,或把項目改成 inventory 主機的 FQDN。
- 來源位址是各主機的 `host_firewall_source_address`,沒設(未定義、null、空字串)才用 `ansible_host`;
  兩者都不是單一 IPv4 位址(主機名稱、IPv6、網段、loopback)就在任何變更之前拒絕並指名主機。不解析 DNS。
  **明確但不合法**的值(`host_firewall_source_address: false`、`0`、清單、前後有空白)同樣拒絕並指名變數,不會悄悄退回 `ansible_host`;
  port 變數、條件輸入、`host_firewall_rollback_seconds`、`host_firewall_allow_ufw` 也是同樣的規則。
- port 隨 `portVar`(例如 log-server 的 `siem_receiver_tcp_port`)走。
- `--limit` 只決定改哪些主機:規則一律由完整 inventory 算,尚未部署的主機也算(inventory 寫了就放行)。
- 主機之間的 SSH 與 listener 也來自 contract:`pam-oidc-sshd` 的 keycloak-ssh-monitor(tcp 7291,Keycloak 的 backchannel logout 回呼)
  對 inventory 的 `keycloak` 主機放行(已知殘留:playbook 只安裝 `keycloak-ssh-monitor` 而不啟動它,Keycloak 的回呼 URL 是手動設定,
  所以每台 `linux-servers` 主機都開 7291);Directory 到 Gateway(`pilot-access-gateway` 的 tcp 22)、login-probe 到它選到的 `freeipa-client` 主機
  (tcp 22,見上)各放行來源角色的主機。這些 endpoint 同時給人連(SSH)或只給元件(7291),給人連的部分仍是政策的事。
- **Gateway 到 transport target(`pilot-access-target-policy` 主機,tcp 22)不自動推導**:哪些主機是某個 Gateway scope 的 transport target 在
  FreeIPA hostgroup,不在 inventory。target 主機的預覽對每台 Gateway 主機警告:
  `auto-pilot-access-target-policy.ssh (tcp/22): pilot-access-gateway host gw1 (10.0.1.10) connects to this host when this host is a transport target
  in the gateway's portal scope (FreeIPA) and pilot_access_gateway_transport_enabled is true on that gateway, and no rule in the policy allows 10.0.1.10 on tcp/22.
  This allow is not derived from the inventory; add it to the policy: …`。照警告在政策加一條規則,例如:

  ```yaml
  endpoints:
    gateways: {hosts: [10.0.1.10]}         # Gateway 主機的 host_firewall_source_address 或 ansible_host
  services:
    ssh: {tcp: [22]}
  allow:
    - {id: gateway-transport, from: [gateways], to: [any], services: [ssh]}
  ```

  管理規則的來源網段已含 Gateway 位址時不用另寫;警告對沒有這種規則的 target 主機持續出現,不會讓套用失敗。
- 「人」連的服務(Grafana、Keycloak、Wazuh dashboard、reverse proxy、NTP、DNS 給使用者網段、gateway 的 SSH)
  不自動開:政策沒有放行它的協定與 port 時,計畫結果的 `warnings` 指出是哪個 endpoint(「沒有任何規則放行,沒有人連得到」)。同時給主機與人連的服務(DNS、
  Alertmanager API、Thanos query、Keycloak OIDC)只有自動規則放行時,計畫結果的 `notes` 說「only components can reach it; no operator rule allows
  users」:服務對元件是可連的,只是沒有規則讓人連,要不要讓人連由你決定(政策加一條放行該協定與 port 的規則就不再提示;這不是警告,不影響套用)。
- 角色或主機從 inventory 拿掉,下次 reconcile 就不再放行。
  被拿掉的那台主機自己的防火牆會留著;要解除,先在它還列在 inventory 時設 `host_firewall_state: absent` 再 reconcile。
- 不涵蓋(要寫在政策):Ansible 從 controller 連到主機的 SSH(不是主機對主機)、指到 inventory 以外的連線
  (`alertmanager_target_host`、`loki_target_host`、`thanos_query_target_host`、`siem_forward_host`、`thanos_s3_target_host` 填的位址)、
  經 reverse proxy 或 8443 的 Keycloak 連線、外部 restic repository 與外部 Thanos 的 S3 endpoint、兩台以上 NFS server 或 session store 時
  每台都放行(NFS client 由名冊決定)、dns tier 超過三台、Prometheus 寫死的 `:9100`、`:9400` 與 sidecar port、primary 到 replica 的
  389、88、464、80、443(`freeipa-server-replica` 沒有宣告 `connects`),
  `-e kc_monitor_port=…` 改掉的 7291(`kc_monitor_port` 是 play 變數,不是 inventory 輸入,流量表固定 7291),
  不在 inventory 的 Keycloak(外部的 Keycloak 主機要在政策放行它到 7291)、internal-endpoint 的 `tls.port` 不是 443、
  `pilot_access_target_gateway_addresses`(target 端 sshd 的 `Match Address` 名單由操作者給,防火牆的來源則是 Gateway 主機的
  `host_firewall_source_address`,沒設才用 `ansible_host`,兩者不會自動一致)、
  log-server 可選的外部設備 syslog 接收埠(`siem_network_syslog_*`)、由 URL 變數指定的外部連線,以及 playbook 以原生套件
  安裝的服務(rsyslog、node_exporter、unbound、chrony、FreeIPA)若改過預設 port 而 contract 沒有 `portVar`、
  reverse-proxy 轉送到 internal-endpoint manifest 以 `upstream.inventory_host` 指名的主機(要在政策放行 reverse-proxy 主機到該主機的 port)、
  以及 freeipa-dns-client 以外的主機對 dns tier 的查詢(internal-endpoint 的 resolver baseline 會讓全 fleet 主機先問 dns tier,contract 沒有「所有主機」
  這種來源,要在政策放行)。
- 一台 inventory 超過約 1000 台、而且它們都是同一個提供者的來源時,plan 請求超過單一命令參數的上限,
  會在任何變更前失敗並說明大小;這是目前的已知限制。

### 1.2 順序與代價

1. 改 inventory(新增主機、角色、port 變數)。
2. `pilot reconcile --component host-firewall --limit <既有主機>`:已經有服務在跑的主機先放行新來源。
3. `pilot deploy`(site.yml):新主機與新服務部署上去。
4. 再對全部主機 `pilot reconcile --component host-firewall`:部署新建的 Docker network 與新服務的 port 在這一步放行。

**忘記步驟 2 的代價**:inventory 已有新來源、但既有主機的防火牆還是舊的,新主機一連線就被擋(部署到那些服務的步驟
失敗或逾時),直到對既有主機重新 reconcile。**忘記步驟 4 的代價**:Docker 發布的 port 與新建的 bridge
(`br-<12 位 hex>`)在上一次 reconcile 之後才出現,它們不在放行名單裡,同樣被擋。已經套用過 v1.0 政策的主機,
第一次 reconcile 會多出自動規則,預覽的 `auto_rules.added` 會列出來。

## 2. 出事時

- 套用後 SSH 連不上:什麼都不要做,等 `host_firewall_rollback_seconds` 秒,主機會還原。
- 重開機也會回到上一次**確認過**的規則。
- 由 console 手動解除:`iptables -D INPUT -j PILOT-FW-IN`;有 Docker 時再
  `iptables -D DOCKER-USER -j PILOT-FW-DOCKER`。chain 本身留著,下一次套用會重新掛上。
- 還原(逾時或重開機)重播的是套用前**實際**的狀態,包含每個 chain 有沒有掛上、掛在第幾條:
  console 解除後未確認的套用,時間到會回到「chain 還在、沒有掛上」,不會自行重新掛上。
- 還原腳本結尾會讀回整張 iptables 表核對:`pilot-host-firewall.service`(或 rollback 的 transient unit)失敗代表
  讀不到、表格不完整或與擷取不符,INPUT 的還原仍已盡力完成;用 `iptables -S` 檢查實際狀態,不要把 unit 失敗當成沒事。
- `iptables -S` 讀不到,或 iptables-nft 因不相容的 base chain(例如 priority 不是 iptables 管理的)印出
  `# Table filter contains incompatible base-chains` 而只列出部分內容時,計畫、套用、確認一律拒絕,
  沒有任何變更。先用 `nft list ruleset` 處理該 base chain,再重新套用。
- 重開機時 Docker 沒有起來(`DOCKER-USER` 不存在):不建立 `PILOT-FW-DOCKER`,`pilot-host-firewall.service`
  回報失敗;INPUT 的規則照常還原。Docker 回來後重新套用即可(計畫結果會是 changed)。
- 停用:在 `group_vars/host-firewall.yml` 設 `host_firewall_state: absent`,再 `pilot reconcile --component host-firewall`
  (`absent` 不需要政策檔)。同樣經過「排定還原 → 新連線確認」。`absent` 也先對每台目標主機做唯讀檢查:只要有一台
  連不上或拒絕(例如它還有未確認的變更),**沒有任何主機被停用**;要停用其他主機就用 `--limit` 排除那一台
  (它不被檢查也不被變更),之後再處理它。
- 確認那一步回報失敗(磁碟寫滿、讀不到表格、新連線被擋)時,先預覽判斷主機實際狀態:
  `pilot reconcile --component host-firewall --preview-only --limit <host>`。
  `changed=false` 代表這次變更已經生效(已確認,timer 不會撤銷,重開機也是這個狀態);
  `changed=true` 代表尚未確認,時間到會還原(或已還原),重開機回到上一次確認的狀態。
  不要手動修改或刪除 `/var/lib/pilot/host-firewall/` 裡的任何檔案。
- 狀態目錄 `/var/lib/pilot/host-firewall/`:每個變更一個 `v.<id>/`(還原腳本、待確認內容;確認時再寫開機腳本與
  確認紀錄),`current` 指向已確認的版本,`pending` 指向等待確認的版本。`current` 切換的那一刻就是確認,
  開機與計畫只看它;舊版本與中斷留下的暫存內容由下一次套用清掉。

## 3. 上線前演練

| 情境 | 預期 |
|------|------|
| 政策沒放行目前的 SSH | 拒絕,沒有任何變更 |
| 套用後新 SSH 連不上 | 時間到自動還原 |
| 用舊連線確認 | 拒絕,時間到還原 |
| 未確認時重開機 | 回到套用前 |
| 刪一條規則再套用 | 新連線被擋 |
| inventory 新增一台 client,未 reconcile 就連 log-server 的 port | 被擋(§1.2 的代價) |
| 對既有主機 `--limit` reconcile 後再連 | 通過;預覽的 `auto_rules.added` 有那台 client 的位址 |
| 政策檔不存在或沒設 `host_firewall_policy_file` | reconcile 的 preflight 拒絕,沒有任何變更 |
| 排在後面的主機拒絕(來源位址不是 IPv4、port 變數不合法、政策沒放行它的 SSH、連不上) | 整次執行沒有任何主機被變更,錯誤指名那台主機 |
| 某台主機上一次的變更還沒確認(rollback timer 還在),或 `host_firewall_rollback_seconds` 不在 30–900 | 整次執行沒有任何主機被變更,錯誤指名那台主機(`an unconfirmed change is pending` / `rollback_seconds must be 30-900`) |
| `state=absent` 時有一台目標主機連不上 | 整次執行沒有任何主機被停用;`--limit` 排除那台後其餘主機可以停用 |
| 只有一條 `to: [any]` 的管理 SSH 規則 | 可套用、可確認;其餘服務由自動規則放行 |
| `absent` 跑兩次 | chain、unit、helper、狀態檔消失,第二次 `changed=0` |
| 確認時寫入失敗(狀態目錄寫滿)或確認程序被 kill,切換 `current` 之前 | 時間到還原;重開機仍是套用前 |
| 確認程序在切換 `current` 之後被 kill | timer 不撤銷;重開機是新狀態;`--check` 回 `changed=false` |

## 4. 踩過的雷

| 症狀 | 根因 | 修法 |
|------|------|------|
| 新版 helper 有 bug 擋掉 SSH,時間到後仍連不上 | 自動還原用**新版** helper 重新編譯舊政策,同一個 bug 一起重現;開機還原也一樣 | 還原與開機只逐字重播套用前擷取的 iptables 規則 |
| 重開機後規則有回來,unit 卻是 `failed` | 重播腳本最後一個指令在沒有 `DOCKER-USER` 時回傳非 0 | 重播腳本自己記錄 status,只有真的還原失敗才非 0 |
| 政策正確卻一律「沒有放行 SSH」 | 目的位址存成不帶 `/32` 的字串,preflight 比對不到(往安全方向失敗) | 目的位址一律 `/32` |
| console 解除後,下一次套用沒確認,時間到主機反而比套用前更嚴 | 還原只重播 chain 內容,一律重新掛上 INPUT 第一位 | 還原一併重播擷取到的掛載位置與數量;沒掛上的維持沒掛上 |
| Docker 停掉或移除後,每次計畫、套用、移除都被拒絕 | 重播先建立 `PILOT-FW-DOCKER` 才掛上 `DOCKER-USER`,後者不存在;`iptables -S DOCKER-USER` 失敗就中止 | 讀不到父 chain 視為沒有掛載;重播先確認父 chain,不在就不建立並回報失敗 |
| 全新主機上 `iptables` 查詢失敗,套用回報成功,INPUT 卻沒有保護 | 把任何查詢失敗當成「chain 不存在」,跳過主機規則 | 只讀一次整表並嚴格解析,失敗或不完整即拒絕;套用與確認都讀回核對 |
| ufw 啟用且預設拒絕,Docker 發布的 port 仍可連 | Docker 走 `DOCKER-USER`/FORWARD,不經 ufw 的 INPUT 規則 | pilot 另管 `PILOT-FW-DOCKER` |
| 確認時磁碟寫滿,timer 還原了規則,重開機後卻出現未確認的規則 | 確認先覆寫 `boot.sh`、再更新 `committed.json`,兩個檔案之間失敗時,重開機讀到舊紀錄加新腳本 | 每個變更一個版本目錄,先寫完再切 `current` 指標;所有寫入先同步檔案與目錄,timer 與開機都只看 `current` |
