# FreeIPA DNS Client Runbook

## 0. 目標

讓任意目標主機的 OS 層級 DNS resolver 真的指向已經在跑 DNS 的 FreeIPA
server/replica（`ipa-server-install`/`ipa-replica-install --setup-dns`），
而不是只靠 `/etc/hosts` 靜態 pin。與 `freeipa-client-apply.yml`（AAA 身分
納管）是互不相依的獨立能力：目標主機不需要先做 FreeIPA client enrollment
就能套用本檔；FreeIPA server/replica 自己也適用（自動優先指向自己）。

- Spec：`docs/verification/freeipa-dns-client.md`
- Apply：`playbooks/apply/freeipa-dns-client-apply.yml`
- Contract：`contracts/freeipa-dns-client.yaml`
- 對偶：`docs/verification/freeipa-dns.md`（FreeIPA 自己的 DNS zone/record 控制平面；本檔只消費它已存在的 DNS 服務，不管理 zone/record 資料）

## 0.5 目前有效的事實快照

- 目標：兩台拋棄式 vm-target。
  - `freeipa-dns-server`：AlmaLinux 9，`freeipa-server-apply.yml`
    （`ipa_setup_dns` 預設 `true`，原生 `ipa-server-install --setup-dns`），
    IP `192.168.122.2`。**同時**是本檔的驗證目標之一（自我指向案例，
    NetworkManager 路徑）。
  - `freeipa-dns-ubuntu`：Ubuntu 24.04，**一般未納管**的 plain client
    （沒有跑過 `freeipa-client-apply.yml`），IP `192.168.122.3`，
    systemd-resolved 路徑。
- Inventory 組法：兩台 VM 各自 `pilot vm-target up` 起好後，用
  `pilot vm-target run --group freeipa-server=freeipa-dns-server
  --group dns-clients=freeipa-dns-ubuntu` 把兩台合成同一份 inventory 的
  ansible group，讓 playbook 自己的 `groups['freeipa-server']` 查詢能看到
  對方的 `ansible_host`——不需要手改 inventory YAML。
- Sandbox 控制平面 image：本檔是本 repo第一支用到
  `community.general.nmcli` 的 playbook；`pilot-cli:latest` 原本沒裝
  `community.general` collection，2026-07-31 已修 `images/Dockerfile.pilot-cli`
  補上（見 §5）。
- 正式結果（2026-07-31）：兩台 6/6 PASS + idempotent `changed=0`；
  過程中找到並修好 3 個 spec vacuous-check bug + 2 個 playbook bug + 1 個
  sandbox image gap（見 §5）。
- 最新實跑（2026-09-24，candidate `62d8069`，拋棄式 vm-target：Ubuntu 24.04
  `rbk-dns`、AlmaLinux 9 一般 client `rbk-el`，DNS 由 AlmaLinux 9 FreeIPA server
  `rbk-ipa` 提供）：兩台 `vm-target test` L1→L6 皆 PASS（verify 6/6、重跑
  `changed=0`）；rescue 在 Ubuntu 首次／重跑／還原失敗、EL 首次四種情境都把主機
  還原成套用前的狀態或如實回報失敗。見
  [evidence](../evidence/freeipa-dns-client/2026-09-24-62d8069.md)。
  之後只改過 EL 分支的 snapshot（`nmcli … | head -n1` 在 pipefail 下偶發
  SIGPIPE rc=141）：candidate `f405753` 在 AlmaLinux 9 client `g11-el` 重跑，
  `vm-target topology test` L1→L6 PASS（verify 6/6、重跑 `changed=0`），rescue
  把 connection DNS 設定還原成上一次成功的值。Ubuntu 路徑未變動。見
  [evidence](../evidence/freeipa-dns-client/2026-09-24-f405753.md)。
- 最新實跑（2026-10-01，candidate `5478c5d`，含 dns tier 的 ACL 修正，`docs/topologies/dns-tier-topology.yaml`）：
  新增的 C7（有 2 筆以上 nameserver 時 `options timeout:1 attempts:2`）在 Ubuntu 與
  AlmaLinux consumer 都 PASS，C1–C7 21/21、重跑 `changed=0`；第一台 nameserver 封包被丟棄時
  查詢從 5～20 秒降到 1～4 秒；EL 改成單一 nameserver 會清掉 options，rescue 會還原 options。見
  [evidence](../evidence/freeipa-dns-client/2026-10-01-5478c5d.md)。
- 最新實跑（2026-10-02，candidate `6224982`，C7 改為比對 glibc 實際生效的值，playbook 未變）：
  5 台新 VM 的 dns tier 拓樸 C1–C7 21/21、重跑 `changed=0`。在 Ubuntu 與 AlmaLinux consumer 上
  把 options 改成 `timeout:1 attempts:2 timeout:10 attempts:5` 或多加一行 `options timeout:10`，
  VM 上 glibc 的 `res_init()` 都回報 10 秒，新的 C7 都判 FAIL；舊的 C7 對這三種寫法仍判 PASS。
  EL 上手動改過 `/etc/resolv.conf` 時重跑 apply 是 `changed=0`、改不回來，`nmcli general reload dns-rc`
  才會重新產生。見 [evidence](../evidence/freeipa-dns-client/2026-10-02-6224982.md)。
- 最新實跑（2026-10-02，candidate `065a1c6`，C7 的數值照 glibc 的 `strtol` 解析，playbook 未變）：
  5 台新 VM 的 dns tier 拓樸 C1–C7 21/21、重跑 `changed=0`。Ubuntu 與 AlmaLinux 上
  `timeout:10e-1`（glibc 用 10 秒）與 `attempts:20e-1`（glibc 用 5 次）新的 C7 都判 FAIL，
  先前的 C7 判 PASS。見 [evidence](../evidence/freeipa-dns-client/2026-10-02-065a1c6.md)。
- 最新實跑（2026-10-14，candidate `6522b94`，replica 未設 `freeipa_setup_dns` 時也是 DNS
  提供者，issue #67）：4 台新 VM（primary、replica、dns tier、consumer）`vm-target topology test`
  L3 check mode→L6 PASS，本檔 7/7、重跑 `changed=0`；consumer 的 `/etc/resolv.conf` 依序是 tier、
  primary、replica。見 [evidence](../evidence/freeipa-replica-dns-provider/2026-10-14-6522b94.md)。
- 最新實跑（2026-10-16，candidate `b82a0c9`，tree `b733b150`，PR #92：沒被 FreeIPA 列為 DNS server 的 replica 排除、
  nameserver 寫入前逐一檢查）：6 台與 4 台新 VM 的 `vm-target topology test` L3→L6 PASS，本檔 7/7（`023cd719`、`d3ace139`）、
  重跑 `changed=0`；沒 promote 的 replica 不寫進 `resolv.conf`（`main` 會寫）、`freeipa_setup_dns: true` 時在任何變更前擋下、
  promote 之後納入；FreeIPA 列出的 replica named 停掉時只印 WARNING。見
  [evidence](../evidence/freeipa-replica-dns-provider/2026-10-16-b82a0c9.md)。
- **目前有效的實跑（issue #168，新增 C8，2026-11-16）**：candidate `02ee1f049a40`（tree `5e66c19d7d24`），
  `vm-target topology test --ephemeral`（`docs/topologies/freeipa-dns-client-effective-topology.yaml`：AlmaLinux 9
  FreeIPA server 兼自己的 consumer、Ubuntu 24.04 dns tier 兼 consumer、AlmaLinux 9 consumer）L1→L6 PASS：本檔
  C1–C8 24/0/0、L3 check mode 在全新主機上、L6 `changed=0`。另從同一份快照對 BASE 與 candidate 逐一注入故障
  （FreeIPA 在前、`1.1.1.1` 在後；`resolv.conf` 換回 systemd-resolved stub；EL 手改 `resolv.conf`；
  NetworkManager global-dns 蓋過 profile；只剩不認識 zone 的 DNS；第一台是黑洞；FreeIPA server 自己；
  `--tags C8`／`--tags C9`）：BASE 的 C1–C7 在「FreeIPA 在前、公共 DNS 在後」「EL 手改」「global-dns」三種都 PASS，
  EL 手改的 apply 是 `changed=0` 且手改留著；candidate 的 C8 都 FAIL，apply 修回；global-dns 那一種由新的
  gate 擋下，rescue 如實報告還原。見 [evidence](../evidence/freeipa-dns-client/LATEST.md)。
- Vault：只需要 `freeipa-server-apply.yml` 本身的 `ipa_admin_password`
  （沿用 `~/.vault/main.yaml` 慣例）；`freeipa-dns-client-apply.yml`
  **不需要任何 vault 密碼**——它只讀 inventory IP，不碰 FreeIPA LDAP/Kerberos。

## 1. 邊界與前置

- 前置：inventory 至少要有一台 `freeipa-server`（或 `freeipa_setup_dns` 不是
  `false` 的 `freeipa-server-replica`）已完成安裝並健康。
- 未設 `freeipa_setup_dns` 的 replica，自己沒有權威回答 FreeIPA 的 zone、FreeIPA 的 NS 紀錄也
  沒列出它（通常是還沒 promote）時會被略過，並印出 `WARNING: <host> … did not answer <domain>
  authoritatively and FreeIPA's NS records list only …`，列出 promote、改 `freeipa_replica_fqdn`、
  啟動 named、改設 `freeipa_setup_dns: false` 四個做法。自己權威回答 zone 的 replica（例如用
  另一個名稱安裝的）一律保留。明確設 `freeipa_setup_dns: true` 的 replica 不會被略過。
- 寫入前會逐一問每個要寫入的 nameserver（FreeIPA server 用 `+norec`，dns tier 與
  `freeipa_dns_client_servers` 用遞迴查詢）FreeIPA server 的 FQDN 的 A 與 AAAA
  （`+time=2 +tries=2`，`tasks/freeipa-dns-client-nameserver-check.yml`）。只有三種情況會在改
  任何檔案前失敗：有一台回答了卻沒有位址（NXDOMAIN、REFUSED，或 NOERROR 但 A/AAAA 都沒有，
  代表它不服務 FreeIPA 的 zone）；明確設 `freeipa_setup_dns: true`、FreeIPA 卻沒列為 DNS
  server 的 replica 沒有回答；沒有任何一台回答位址。此刻沒有回答（timeout、connection
  refused）但本來就該在清單裡的（FreeIPA 列出的 DNS server、dns tier、明確寫的項目）只印
  `WARNING`，依角色列出要檢查的地方，仍寫進 resolv.conf，由 resolver 換下一台。
  SERVFAIL 另外分類為暫時解析失敗：有健康備援時只警告並保留，否則仍擋下；dns tier 的
  診斷指向 FreeIPA upstream、named 與網路，不會要求重套 tier 的 dns-apply。另一個查詢的
  NXDOMAIN／REFUSED 等硬錯誤仍擋下。獨立 classifier harness 的實測結果見
  [2026-10-21 evidence](../evidence/freeipa-dns-client/2026-10-21-56dc024.md)，不代表整份
  resolver spec 在本輪重新驗證。
- **寫入前的報告與寫入後的 gate（issue #168，C8）**：共用檔在建立快照之前先唯讀印出主機現在實際使用的
  nameserver（`/etc/resolv.conf` 前 3 行；指向 systemd-resolved stub 時加讀 `resolvectl dns`）、不在這次要寫入
  清單裡的 server、這次要寫入的清單，並分辨「這台尚未由 pilot 管理」與「管理後又偏離」；`--check` 也會印，
  不需要 `dig`，不是 gate。寫入之後、functional proof 之前有一道 fail-closed 的 gate：生效的 nameserver 必須是
  這次寫入清單的子集（FreeIPA server 上 installer 的 `zzz-ipa.conf` 只留 `127.0.0.1` 是合法的子集）、不能為空、
  不能是 stub。EL 上不符時先 `nmcli general reload dns-rc`，最多 10 秒內重讀；仍不符就失敗，訊息列出完整清單
  與來源，由 rescue 還原（§3）。失敗時先看訊息裡「不在這次寫入清單」的 server 是誰、從哪來（NetworkManager 的
  `conf.d` `[global-dns*]`、別條 connection 或 IPv6 的 DNS、別的自動化），移除那個來源後重跑 apply。
  `internal-endpoint-apply.yml` 的 C9 baseline 用同一支共用檔，`--tags C9` 也會跑這兩步。驗收用 spec 的 C8。
- 本檔不建立/管理 FreeIPA server 本身，也不管理 DNS zone/record 資料
  （那是 `freeipa-dns-apply.yml` 的職責）。
- 套用範圍：任意主機，包含 FreeIPA server/replica 自己。opt-in、依主機角色套用：
  inventory 把 `freeipa-dns-client` 指定給某台主機，才會改寫那台的 resolver。
- **行為變更（2026-11-17，issue #362）**：`playbooks/site.yml` 現在會執行這支 playbook，
  緊接在 `freeipa-client` 之後、所有跨角色使用者之前（排在 `freeipa-server-replica` 與 `dns` 之後）。
  **已經把 `freeipa-dns-client` 指定給某些主機的既有 inventory，下一次全站 `pilot deploy`
  就會改寫那些主機的 resolver**；以前全站部署會靜默略過這個角色，要另外單獨跑。沒有主機被指定時，
  行為跟以前一樣。部分 `--limit` 的全站部署只會在被限定的主機上套用它，並依 `--limit` 的依賴展開
  帶進 FreeIPA server。不想讓某台主機被改寫，先把它從 `freeipa-dns-client` group 移除。
- **套用之後，這台主機解析外部名稱都經過 FreeIPA DNS（issue #362）**：同一次 `site.yml` 裡排在這支
  playbook 之後、在這台主機上的 play（apt 更新、`get_url` 下載、`docker pull` 等）解析外部名稱，走的是
  FreeIPA DNS：它的 forwarders，沒有 forwarders 時從 root 開始遞迴。隔離網路、或 FreeIPA 沒有可用對外 DNS 的環境，
  指定 `freeipa-dns-client` 給主機**之前**要先設好 `freeipa_dns_forwarders`（`group_vars/freeipa.example.yml`；
  `ipa_dns_forwarders` 以 `-e` 或 inventory 提供時優先，空值代表不帶 forwarder；primary 兩者都沒設時預設
  `8.8.8.8` 並成為 realm 的全域 forwarders，replica 兩者都沒設時沿用全域清單），或先有 `dns` 快取層（上游自己設定）。
  否則第一次套用後，後面的套件下載與映像拉取會因為解析不到名稱而失敗。
- 兩種 OS 路徑：
  - Debian/Ubuntu：`systemd-resolved.conf.d` drop-in（nss-resolve/`resolvectl`
    路徑）+ 直寫 `/etc/resolv.conf`（`dig`/傳統 glibc resolver 路徑，繞過
    nss-resolve）。
  - EL/RHEL：`community.general.nmcli` 設定作用中 connection 的
    `dns4`/`dns4_search`，再用 `nmcli device reapply` 套用到活動裝置
    （不斷線）。

## 2. 套用與驗證（真實輸出）

```bash
# 兩台 VM 各自起好之後,合成同一份 inventory 的 ansible group:
pilot vm-target run \
  --group freeipa-server=freeipa-dns-server --group dns-clients=freeipa-dns-ubuntu \
  --sandbox --sandbox-image pilot-cli:latest \
  playbooks/apply/freeipa-dns-client-apply.yml -e target_group=dns-clients

pilot vm-target verify --name freeipa-dns-ubuntu docs/verification/freeipa-dns-client.md
```

**Step 1 — Ubuntu（一般 client）apply 前的 negative-state verify**（證明
checklist 真的能抓到「尚未套用」的狀態，不是恆為 PASS 的假檢查）：

```
verdict: FAIL  (pass=3 fail=3 skip=0)
{"id":"C1","status":"pass","detail":"rc=0 matches expected 0","stdout":"/usr/bin/dig"}
{"id":"C2","status":"pass","detail":"rc=0 matches expected 0","stdout":"active"}
{"id":"C3","status":"fail","detail":"probe_status=module_error: rc=1: non-zero return code"}
{"id":"C4","status":"pass","detail":"rc=0 matches expected 0"}
{"id":"C5","status":"fail","detail":"probe_status=module_error: rc=1: non-zero return code"}
{"id":"C6","status":"fail","detail":"probe_status=module_error: rc=1: non-zero return code"}
```

（C1/C2/C4 剛好因 `dig` 已預裝、systemd-resolved 預設 active、DHCP 本來就給
了某個 nameserver 而 trivial pass；C3/C5/C6 正確 fail：沒有 pilot 標記、沒有
search domain、DNS 查詢還沒真的指向 FreeIPA。）

**Step 2 — Ubuntu apply 後 verify**：

```
verdict: PASS  (pass=6 fail=0 skip=0)
{"id":"C1","status":"pass","detail":"rc=0 matches expected 0","stdout":"/usr/bin/dig"}
{"id":"C2","status":"pass","detail":"rc=0 matches expected 0","stdout":"active"}
{"id":"C3","status":"pass","detail":"typed matcher matched","stdout":"# pilot-freeipa-dns-client: managed by playbooks/apply/freeipa-dns-client-apply.yml — DO NOT EDIT BY HAND"}
{"id":"C4","status":"pass","detail":"rc=0 matches expected 0"}
{"id":"C5","status":"pass","detail":"rc=0 matches expected 0"}
{"id":"C6","status":"pass","detail":"rc=0 matches expected 0"}
```

Apply PLAY RECAP：`freeipa-dns-ubuntu : ok=15 changed=5 unreachable=0 failed=0 skipped=9`。
實地確認 `/etc/resolv.conf`：`nameserver 192.168.122.2`、
`search ipa.pilot.internal`、pilot 標記存在；`resolvectl status` 顯示
`DNS Servers: 192.168.122.2`。

**Step 3 — Ubuntu idempotent 重跑（同一條 apply 指令）**：

```
PLAY RECAP *********************************************************************
freeipa-dns-ubuntu         : ok=14   changed=0    unreachable=0    failed=0    skipped=9    rescued=0    ignored=0
```

resolved.conf.d/resolv.conf 的兩個 mutate task 皆回報 `ok`（無 `changed`），
handler 未被觸發。

**Step 4 — AlmaLinux 9（FreeIPA server 自我指向）apply + verify + idempotent 重跑**：

```
freeipa-dns-server : ok=17 changed=3 unreachable=0 failed=0 skipped=6
```

（3 個 change：寫 `/etc/resolv.conf`、`nmcli` 設定 `dns4`/`dns4_search`、
`nmcli device reapply`。）實地確認自我指向：

```
/etc/resolv.conf: nameserver 127.0.0.1   (search ipa.pilot.internal)
nmcli connection show: ipv4.dns: 127.0.0.1   ipv4.dns-search: ipa.pilot.internal
```

Verify：

```
verdict: PASS  (pass=6 fail=0 skip=0)
{"id":"C1","status":"pass",...,"stdout":"/usr/bin/dig"}
{"id":"C2","status":"pass",...,"stdout":"inactive\nactive"}
{"id":"C3","status":"pass","detail":"typed matcher matched","stdout":"# pilot-freeipa-dns-client: managed by ... — DO NOT EDIT BY HAND"}
{"id":"C4","status":"pass",...}
{"id":"C5","status":"pass",...}
{"id":"C6","status":"pass",...}
```

（C2 的 `inactive\nactive`：EL9 上 `systemd-resolved` unit 不存在故
`inactive`，`NetworkManager` 才是實際管理 resolver 的服務、回 `active`——
playbook 用 `||` fallback 正確處理兩種 OS。）

Idempotent 重跑：`freeipa-dns-server : ok=16 changed=0 unreachable=0 failed=0 skipped=7`
——`nmcli device reapply` 那個 task 正確被 `when: ... is changed` 擋掉、顯示
`skipping`，證明 `community.general.nmcli` 本身是 idempotent 的，而且
reapply 的 gate 邏輯正確。

VM 收尾：兩台 `pilot vm-target down`，乾淨釋放，無殘留。

## 3. Rollback

套用前先把 resolver 會寫的東西存成快照（`/var/lib/pilot/freeipa-dns-client/pre-apply/`）：
`/etc/resolv.conf`、`resolved.conf.d` drop-in、`/etc/netplan/99-pilot-freeipa-dns-client.yaml`
用 `cp -a --no-dereference` 保存（symlink 保持 symlink；不存在就記成不存在），
EL 另外存作用中 connection 的 `ipv4.dns`／`ipv4.dns-search`／`ipv4.ignore-auto-dns`。
快照失敗時還沒有改任何東西，play 直接停止。

`block/rescue` 包住整個 resolver mutate 區塊（寫入後一致性 gate 也在區塊內，失敗走同一個 rescue）。任一步驟失敗時，rescue 會：

1. 把上述檔案還原成快照，這次才新建的檔案則刪掉。
2. Debian：重啟 systemd-resolved 並執行 `netplan apply`。EL：用 `nmcli connection
   modify` 還原 DNS 設定，再 `nmcli device reapply`。
3. 明確 fail，逐步列出做了什麼；有任何一步失敗時加上
   `Rollback incomplete: check the ROLLBACK tasks above before re-running.`

結果是主機回到「這次執行之前」的狀態：第一次套用失敗就回到原本的 DHCP DNS；
對已經套用過的主機換 server 失敗，就回到上一次成功的設定。實測見 §0.5 的
evidence；修正前（`583df40`）的 rescue 只還原 `/etc/resolv.conf`，Ubuntu 上 DNS
仍指向失敗的 server，EL 上 NetworkManager profile 也留著新值
（[舊 evidence](../evidence/freeipa-dns-client/2026-09-24-583df40.md)）。

## 4. 與 freeipa-client / freeipa-dns 的關係

- `freeipa-client-apply.yml`（AAA 身分納管）：完全獨立，互不相依。一台
  host 可以只跑本檔（只要 DNS 解析對，不需要身分納管），也可以只跑
  `freeipa-client`（繼續靠 `/etc/hosts`），或兩者都跑。
- `freeipa-dns-apply.yml`（FreeIPA 自己的 DNS zone/record reconciler）：
  本檔的前置——沒有先讓 FreeIPA server 把 zone/record 建好，client 端指過
  去也查不到真正想要的紀錄；但 C6（FQDN 能解析）只依賴 FreeIPA server 安裝
  時就自動建立的自身 host record，不需要額外跑 `freeipa-dns-apply.yml`
  才能驗證本檔本身的 6 個 row。

## 5. 踩過的雷

- **只看 pilot 寫了什麼，看不到主機實際用什麼**（issue #168）：C3／C4／C6／C7 讀 pilot 的設定、
  「至少一筆 nameserver」與 `dig +short` 的第一個答案，「FreeIPA 在前、`1.1.1.1` 在後」或 EL 上手改過
  `resolv.conf`（profile 沒變，apply 是 `changed=0`、手改留著）全部照樣 PASS。C8 與寫入前／後的兩個步驟
  改看 glibc 實際會問的每一台（§1）。EL 上用 `nmcli general reload dns-rc` 讓 NetworkManager 依 profile 重寫
  `resolv.conf`；NetworkManager 的 `[global-dns*]` 之類不由 pilot 管的來源蓋過 profile 時，reload 修不好，
  gate 會失敗（rescue 還原，主機維持原狀），要移掉那個來源。
- **`nmcli -g` 會跳脫冒號**（2026-10-01，NetworkManager 1.54.3）：`ipv4.dns-options` 設成
  `timeout:1,attempts:2` 之後，`nmcli -g ipv4.dns-options connection show <conn>` 印的是
  `timeout\:1,attempts\:2`。rescue 原本把這個值原封不動寫回去，結果存進了反斜線，
  NetworkManager 不再寫出 `options` 行，訊息卻說已還原。快照改用 `nmcli --escape no -g`
  讀取，寫回後與原值相同。
- **spec 的 3 個 vacuous check（C3/C4/C6）**：`\|` 跳脫寫在已經被單引號包住
  的 `sh -c '...'` 裡完全多餘、而且有害——parser 不會把它還原掉，反斜線會
  原封不動送進真正執行的 remote shell，被解讀成「跳脫過的字面 pipe」，讓
  `grep` 從未真的接在管線後面執行。C6 因此在完全沒套用 playbook 的乾淨主機
  上也會 PASS（`dig` 對不存在的紀錄仍回 rc=0，沒有 `grep` 把它轉成 fail）；
  C4 同理，「零筆 nameserver」的情況也會誤判成 PASS。**這正是 negative-state
  檢查（本檔 §2 Step 1）存在的理由**：第一次跑 Step 1 時就是靠著「乾淨主機
  上 C6 不該 PASS 卻 PASS 了」抓到這個 bug。C3 是另一個獨立問題：
  `~substring` 型 Expected 配 `grep -q` 是絕對不能共存的組合——`-q`
  本來就不輸出到 stdout，`~substring` 比對的正是 stdout，兩者連用等於
  「stdout 恆空」，成功狀態下也會誤判成 fail（跟 vacuous-PASS 方向相反，
  是 false-negative）；apply 明明已經正確寫入標記，`pilot vm-target verify`
  卻回報 C3 fail，用 `pilot verify --probe` 重現才確認是 `-q` 的問題。三者
  修法：C3/C4/C6 全部拿掉 `\` 跳脫符、C3 額外拿掉 `-q`。
- **playbook 縮排錯位讓所有主機都壞掉**：`pre_tasks` 裡一個
  `tags: [always]` 多縮排了一層，掉進 `ansible.builtin.assert:` 自己的參數
  區塊，ansible 直接報 `Unsupported parameters for (...assert) module: tags`。
  這個 gate 沒有 `when` 條件、每台主機都會跑到，所以第一次對任何目標
  `--check` 就會整支炸掉——不是邊界案例。
- **`vars:` 自我引用的 Jinja 預設值觸發 ansible-core 無窮遞迴**：
  `freeipa_domain: "{{ freeipa_domain | default(...) }}"` 這種寫法看起來像
  「允許 `-e` 覆寫、又提供內建預設」，但因為左邊的 key 跟右邊模板引用的是
  同一個名字，ansible-core 在 play-level `vars:` 這層會遞迴嘗試對它自己
  求值，直接丟出 `Recursive loop detected in template: maximum recursion
  depth exceeded`——同樣是每台主機都會炸，而不是特例。這與
  `freeipa-server-apply.yml` 已經證明可行的寫法（`ipa_domain: "{{
  freeipa_domain | default(...) }}"`，**左右兩邊刻意用不同名字**）長得很
  像但關鍵不同。修法：把這兩個變數的正規化從 `vars:` 移到 `pre_tasks` 的一個
  `set_fact` task,只在執行時求值一次，不再用會自我引用的 lazily-templated
  `vars:`。
- **`pilot-cli:latest` 缺 `community.general` collection**：本檔是本 repo
  第一支用到 `community.general.nmcli` 的 playbook，沙盒控制平面 image
  之前只裝了 `community.docker`/`community.postgresql` 等,従未需要過
  `community.general`。實跑對 EL9 目標套用時 ansible 直接報
  `couldn't resolve module/action 'community.general.nmcli'`。修法：
  把 `community.general` 列進 `images/ansible-collections.lock`(image 與 CI
  都由那個 lock 安裝 collections,不再以名稱從 Galaxy 安裝),本機重建 image
  後確認 `ansible-galaxy collection list` 看得到它。
- **建議的 sandbox image 選擇要注意**：`vm-target-spec-testing`/
  `pilot-trec-verification` 兩份 skill 過去建議過的
  `geerlingguy/docker-ubuntu2204-ansible:latest` 這顆 image **完全沒有
  `ssh` client 二進位檔**——它是設計給「被 ansible 控制的目標容器」用的,不是
  控制端。凡是需要 `vm-target run --sandbox` 對外連線的情境(包含本檔),
  一律要用本 repo 自己的 `pilot-cli:latest`(控制平面 image),不能用那顆
  image 頂替。
- **rescue 只還原 `/etc/resolv.conf` 等於沒有 rollback**（2026-09-24）：先是
  dash 不認得 `set -o pipefail`，rescue 在 Debian/Ubuntu 上從未執行；修好之後
  實測又發現只還原 resolv.conf 不夠——Ubuntu 的 resolved/netplan drop-in 與
  EL 的 NetworkManager profile 都留著失敗的 server。現在改成套用前快照、失敗
  時全部還原（見 §3）。
- **`dnsutils` 用 `ansible.builtin.apt` 直接裝，apt index 過期就 404**
  （2026-09-24，vm-target golden image）：主機其實已經有 `bind9-dnsutils`
  提供的 `dig`。改走 `tasks/apt-package-install.yml` 安裝 `bind9-dnsutils`，
  已安裝時完全不碰網路。
- **include 的 tags 沒有 `apply`，`--tags C3` 什麼都不做**（2026-09-24）：
  `freeipa-dns-client-apply.yml` 的 include 只在 include 那一行掛 tags，
  被 include 的 resolver task 全部被跳過，而且不報錯。已改成 `apply`。
- **EL 一般 client 的第二次 apply 永遠 `changed=1`**（2026-09-24）：
  NetworkManager 在 `nmcli device reapply` 時會依 profile 重寫
  `/etc/resolv.conf`，所以 playbook 自己寫的 resolv.conf 每次都被換掉又重寫。
  2026-07-31 的 EL 證據只測過 FreeIPA server 指向自己（profile 本來就一致、
  沒有 reapply），所以沒抓到。resolv.conf 的寫入改成只在 Debian 做。
