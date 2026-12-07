# Verification Spec — freeipa-identity（canonical identity primitives + legacy authorization reconciler）

> 本次變數契約修改（issue #81）的 tested revision、測試範圍與結果，見
> [2026-10-20 evidence](../evidence/spec-inventory-inputs/2026-10-20-e11fb44.md)。

> 版本：v1.16（2026-10-16 重跑不再發出已知是 no-op 的呼叫：以 `ipa user-find`／`group-find --pkey-only`
> 批次讀取，已存在的使用者與群組不再 `user-add`／`group-add`，已是宣告狀態的帳號不再
> `user-enable`／`-disable`，成員查詢已列出的直接成員不再 `group-add-member`；讀取不完整時在
> 該清單所保護的使用者或群組變更前失敗。成員比較改為不分大小寫（FreeIPA 把 group、hostgroup、host、netgroup 名稱存成小寫）。
> 外部可觀察的結果不變。2026-10-19 candidate `747d84c8e9ee959f6634b4d175253b33a286985e`
> （tree `afc92c07efb21a4dd90f90523ea9fe4e55d724dd`）整合 main 與 #109 後，在專屬 native
> vm-target 驗證小型 roster 的新增、啟停、大小寫成員增撤與四輪冪等，LDAP 讀回正確；
> image digest、external-state fingerprint、UTC、run IDs、CI 與範圍見
> [目前有效 evidence](../evidence/freeipa-identity/2026-10-19-747d84c.md) 與 §8 v1.16。
> 歷史 120-user 效能數據只屬原 candidate/date，本輪不是 C1–C24 全表重驗）
> 上一版：v1.15（2026-10-15 host decommission 的 HBAC／sudo 直接引用查詢改成列出全部規則再比對主機（issue #104）；
> 原本的 `--host=` 被 FreeIPA 當成 `--hostcat`，永遠回 0 筆。2026-10-19 candidate `e64cd44`（tree
> `554e4d1ed66b819c87ee4bb160eef7783fd949ba`）在隔離 native EL9 vm-target 完成 provider 矩陣與 identity
> preview/apply/idempotency，PASS；最後重跑 changed=0。image digest、external-state fingerprint、UTC 與 run IDs 見
> [目前有效 evidence](../evidence/host-decommission/2026-10-19-e64cd44.md)；驗證範圍為退役查詢與 tombstone reconcile）
> 上一版：v1.14（2026-10-15 `ipa` 失敗不再被當成成功或「不存在」（issue #102）：
> `ipa passwd` 失敗會讓 run 失敗並列出使用者；成員查詢失敗不再被讀成空集合；
> 存在性檢查只放行真實擷取的 not found；HBAC lockdown rollback 如實回報結果。
> candidate `ae8f276`（接上合併 main 後的 #103）在拋棄式 vm-target 實跑 PASS，見
> `docs/evidence/freeipa-identity/2026-10-16-ae8f276.md`）
> 上一版：v1.13（2026-10-15 密碼設定改依 roster schema：只在帳號還沒有密碼，
> 或 `preserve_existing: false` 要求重設且使用者已不在上次重設的密碼時執行
> `ipa passwd`，見 §7.4。candidate `d24a31c`（合併 main 後）已在拋棄式 vm-target
> 實跑 PASS）
> 上一版：v1.12（2026-10-15：netgroup 撤銷 SOP 步驟 1 改成 ldapi 寫入，不再依賴主機殘留的 admin ticket）
> 上一版：v1.11（2026-09-07 對真實 FreeIPA vm-target 重跑一次 static HBAC
> rule 刪除生命週期的完整驗證，並補上 Case C：v1.10 曾記錄「FreeIPA 對一般
> HBAC login rule 沒有內建的 referential-integrity 阻擋，找不到可重現的
> 觸發條件」——這個結論是錯的，已更正。用 `ipa selinuxusermap-add
> --hbacrule=<rule>` 建立一個引用該 rule 的 SELinux User Map 後，
> `ipa hbacrule-del` 真的會拒絕刪除；現有、未改動過的 `failed_when: rc
> != 0 and 'not found' not in stderr` 判斷邏輯正確地把這個真實錯誤分類為
> 「非 not-found」、整個 play fail closed，rule 未被刪除、無其他物件被
> 動到——零程式碼改動即通過。Case A/B/D/`allow_all` 同時重新驗證一遍，
> 數字與 v1.10 完全一致。見 §7.5 新增段落）
> 上一版：v1.10（2026-09-07 交付 static HBAC rule 刪除生命週期
> （`hbac.rules[].state: absent` → 真的 `ipa hbacrule-del`），對真實
> FreeIPA vm-target 完成 Case A（真實刪除）/Case B（冪等 no-op）/
> Case D（check-mode 預覽）/`allow_all` Ansible 層防護驗證，見 §7.5、
> 候選 row C30 見 §9.4。§2 的 24-row checklist PASS 狀態仍是 v1.6 那次
> 的既有基線，不含本次新增內容——併入需要 fixture roster 在兩態間切換，
> 留待下一輪）
> 上一版：v1.9（2026-08-27 v3.2 Identity & Credential Hardening 對真實
> FreeIPA vm-target 完成端對端驗證，見 §10）
> 上一個已實跑驗證的基線：v1.6（2026-08-11 roster-schema-v2 migration：
> netgroups 與 hostgroup 巢狀 membership 交付，新增 C19–C24，已在
> `freeipa-server` vm-target 上依序套用 legacy/canonical v1/schema-v2 三份
> fixture 後實跑 24/24 PASS，並實測 netgroup authoritative pruning，見
> §3、§7.1a）
> 前一版：v1.2（2026-07-22 delivery batch 1；已在獨立 AlmaLinux 9
> `freeipa-identity-v2` vm-target 上實跑 canonical apply、checklist 與冪等重跑）
> 相容基線：v1.1 已在 `pilot vm-target freeipa-server` 上實跑
> `playbooks/test/fixtures/freeipa-identity-fixtures.yml` 建立 fixture，
> §2 checklist 逐條實測，見 §3；v1.1 新增 §7.2a check-mode 安全性閘門）
> 對齊規範：本檔驗證的不是單一 host 的既定角色（如 freeipa-server/freeipa-client），
> 而是 `playbooks/apply/freeipa-identity-apply.yml` 這個**通用 reconciler**本身的正確性：
> 給它任何 roster（使用者/群組/HBAC/sudo 規則清單），套用後的即時狀態必須完全對應
> roster 宣告的內容——包含「roster 移除了什麼，live 狀態也要跟著移除」。
> 維護者：sre

> 對偶參照：**被授權的對象**（enrolled client 上的認證/授權接線）健康見
> `docs/verification/freeipa-client.md`；**目錄服務本身**健康見
> `docs/verification/freeipa-server.md`。本檔是**授權資料本身**（誰在哪個群組、
> 哪條 HBAC/sudo 規則授權了誰）是否確實反映 roster 的驗證。

> 2026-08-26 補充（HBAC 授權簡化，見 spec.md「Pilot HBAC Authorization
> Simplification」）：`freeipa-identity-apply.yml` 的 HBAC group 閘門已從
> 「僅接受 `category: access`」放寬為「接受 `team`/`role`/（相容）
> `access`」，`ipa_hbac_rules[].users`/`.hosts` 的直接 user/host 語意本來
> 就已支援，現在 `pilot edit`/structured actions/MCP 也能直接編輯它們（見
> §2 的 C13 行——目前該行驗證的仍是既有 legacy access-group 路徑）。這一批
> 變更本身已有 Go 單元測試與 driver 整合測試覆蓋
> （`internal/inventory/group_category_test.go`、
> `cmd/pilot/cmd/edit_tui_roster_hbac_test.go`、
> `cmd/pilot/cmd/edit_automation_driver_roster_access_test.go` 的
> `TestCreateHBACRule_*`/`TestSetHBACUsers_*`/`TestSetHBACTargets_*`），但
> **尚未**在真實 FreeIPA vm-target 上針對 team/role 直接引用或
> direct users/hosts 這幾條新路徑跑過 §0 要求的 actual-run 驗證；下面 §2
> 的 24-row checklist 仍是既有 legacy-access 基線，未包含這批新路徑。下一
> 輪對本檔做 vm-target 重跑時，應補上對應的 C25+ row 再據實記錄，不要用
> 這段說明頂替真正的 actual-run 證據。

## 0. 這份檔的狀態（先讀）

依 `AGENTS.md` §1「actual-run 規則」：寫進 `docs/verification/*.md` 步驟區塊的指令，
**必須先在對應目標環境實際跑過並截真實輸出**才算數。

本檔 **v1.6** 已交付 canonical `schema_version: 1` 與 `2` 的 users/groups/hosts/
hostgroups（含巢狀 membership）/HBAC/sudo/netgroups，以及 legacy `ipa_*`
compatibility。Canonical roster 必須透過 `freeipa_roster_file` namespaced
載入；直接 `-e @roster.yaml` 會讓 top-level `groups`/`hosts` 撞到 Ansible
magic variables，因此不受支援。schema_version: 1 或 2 的 roster 不需要手動轉
版——`pilot edit`/MCP roster driver/`pilot deploy`/`pilot reconcile` 的
preflight 都會在打開 roster 時自動呼叫 `EnsureRosterCurrent` 升級到目前的 v3
（已驗證、已備份、atomic），或用 `pilot roster migrate <file>` 明確觸發。
尚未交付的僅剩 `migration`（roster 內宣告式批次改名/刪除）這個獨立
fail-closed 工作流程——見 §5。

本檔 v1.0 的既有基線：`freeipa-identity-apply.yml` 在本次重新設計後（2026-07-16）新增了
三層能力——(1) 密碼自行變更保護（不覆蓋使用者已自行設定的密碼）、(2) 既有物件的
屬性 drift 修正（`*-mod` reconcile，取代原本 create-only 的 `*-add` no-op）、
(3) 成員/掛載關係的雙向 diff（roster 移除一筆，rerun 後 live 也真的移除）——
每一層都已對著本檔 §7 的 fixture 在活的 `freeipa-server` VM 上實測過。§2 的
checklist 驗證的是「套用 fixture 後的最終狀態」（單次快照，`pilot spec --generate`
的既定模型），§7 則是這幾層 reconciler 行為本身（roster 改了、rerun 之後會不會
真的生效）的可重現 SOP——這類「改 roster → rerun → 比較前後」的動態驗證天生不
適合塞進單指令一列的 checklist 格式，因此另立一節，不勉強塞進 §2。

## 1. 目標系統

| 項目 | 值 |
|------|----|
| Inventory group | `freeipa-server`（fixture 與 checklist 皆對 FreeIPA server 本機跑，vm-target 測試用 `-e target_group=all`）|
| OS / version | 與 `freeipa-server.md` 相同（native AlmaLinux 9 `ipa-server-install`）|
| 角色 | `freeipa-identity-apply.yml` 本身不含任何使用者/群組/規則資料——它是純粹的 reconciler，資料一律由 `-e @<roster>.yaml` 注入 |
| 套用範圍 | 對 FreeIPA server 本機跑（`ansible.builtin.command` 直接呼叫本機 `ipa` CLI，非透過 SSH 到別台）|
| 風險等級 | High（本 playbook 直接增減真實使用者的登入/sudo 權限；§7.3 的移除語意已刻意做成「roster 移除一筆＝立即撤權」，誤刪 roster 一行等於誤撤真實權限）|

## 1.5 依賴變數契約

在套用或驗證此 playbook 時，roster 必須嚴格遵守以下命名（完整 schema 見
`playbooks/apply/freeipa-identity.roster.example.yaml`），禁止擅自縮寫或發明新變數：

| 變數名稱 | 說明/用途 | 是否必填 |
|---------|----------|---------|
| `freeipa_roster_file` | canonical roster 檔路徑；以 `include_vars: name=freeipa_roster` 載入，避免 `groups`/`hosts` magic-variable collision | canonical 必填 |
| `ipa_admin_password` | vault 的 kinit 密碼；canonical roster 的 `freeipa.admin.password` 可作 fallback | legacy 必填；canonical 可從 roster 取得 |
| `freeipa_domain` / `freeipa_realm` | inventory 的 domain/realm；realm 預設由 domain 轉大寫 | 否 |
| `ipa_identity_ssh_cache_state_file` | provider 上持久化 SSH key 傳播待辦的 root 私有 JSON；預設 `/var/lib/pilot-identity/ssh-cache.json`，不可用暫存路徑或在各次 apply 間刪除 | 否 |

> Checklist §2 查的是 fixture（`playbooks/test/fixtures/freeipa-identity-fixtures.yml`）
> 套用後的 LDAP 狀態，走 **root 透過 ldapi unix socket 的 SASL EXTERNAL autobind**——
> 跟 `freeipa-server.md` 的 `dsconf`（走 ldapi、免 Directory Manager 密碼）同一個機制，
> 而不是 `ipa` CLI（那需要一張 Kerberos ticket，checklist 指令不能內嵌管理密碼）。
> Socket 路徑固定為 `/run/slapd-IPA-PILOT-INTERNAL.socket`（與 realm 對應）。

Inventory 輸入由各元件 contract 的 `groupVars` 檢查。

## 1.6 衍生值與檔案資料（非 inventory 輸入）

下列欄位屬於 canonical roster，或僅供 legacy `-e @roster` 相容；不宣告成 inventory `groupVars`。`ipa_domain` / `ipa_realm` 是 `freeipa_domain` / `freeipa_realm` 的內部別名。

| 欄位 | 說明 | 是否必填 |
|---|---|---|
| `freeipa.admin.principal` / `freeipa.admin.password` | canonical kinit principal/密碼；密碼由 vault 保護，禁止 hard-code | canonical 必填 |
| `schema_version` / `users` / `groups` | canonical identity primitives，`1`、`2` 或 `3`（目前版本 3；apply gate 接受這三個值）；支援 attributes、state、authoritative direct/nested membership | canonical 必填 |
| `hostgroups[].membership.hostgroups` | 巢狀 hostgroup 成員（v1/v2/v3 皆支援，authoritative，雙向 diff）；本檔 C19 驗證 | 否 |
| `netgroups` | schema v2 起（v2、v3）：可含 users/groups/hosts/hostgroups/nested netgroups，命名須符合 `^ng-[a-z0-9][a-z0-9_.-]*$`；`internal/inventory/roster_netgroup.go` 驗證 unique/collision/reference/cycle | 否（v1 roster 宣告此欄位會在 top-level-keys gate fail closed）|
| `ipa_domain` / `ipa_realm` | Kerberos/DNS domain/realm，預設 `ipa.pilot.internal` / `IPA.PILOT.INTERNAL` | 否（有預設）|
| `ipa_users` / `ipa_groups` / `ipa_hostgroups` / `ipa_hbac_rules` / `ipa_sudo_rules` | 五份資料清單，見 roster schema 檔 | 否（皆預設 `[]`，可只給其中幾份）|

## 1.6.1 永久退役與 SSH 傳播待辦契約（Issue #226）

- inventory 遺漏、optional、offline 或 deferred 都不代表退役；所有既有待辦（含本次 roster 省略的使用者）保留。任何會修改 identity 的 tag selection 都須在帳號、密碼、群組及金鑰 mutation 前，以唯讀方式檢查既有待辦及目前 enrolled targets 的 inventory/stage 邊界；新計畫仍保留後段防線。
- canonical `hosts[].state: absent` 是明確退役意圖。alias 只接受唯一實際 inventory `ipa_client_fqdn` 的完整 FQDN 對應、既有退役 receipt，或操作者明示的精確 alias/FQDN 授權；不從連線 IP、短名或 inventory 缺席猜測。
- 一次性授權資料 `ipa_identity_ssh_cache_retirements` 是 mapping 清單，每筆必有 `alias`、小寫完整 `fqdn`、`stage`、非空 `reason` 與 `origin`。FQDN 必須同時有 canonical absent tombstone，stage 必須等於本次授權範圍；仍在 inventory 的 alias 必須與實際身分及 stage 相符。此欄位屬於操作者的單次生命週期授權，非 inventory 預設值或新的 roster schema 欄位。
- 退役 alias 不加入新的 SSH 傳播計畫，也不接受 SSH 或 legacy sudo refresh。只有中央 host/DNS 清理與權威讀回成功，才可在既有 journal lock 下原子解除該 alias 的所有 pending pairs，包含省略的使用者；其餘 pending、desired keys、歷史 hosts 與 `auth_pending` 不變。Audit 保存 alias、FQDN、stage、原因、來源及解除數量，結果標記 `retired`，不冒充 verified propagation acknowledgement。
- 受影響 epoch 更新，舊 settle/ack 不可完成新狀態；持久退役 barrier 拒絕無聲重用 alias 或舊 prepare 復活。重試保留同一 receipt、結果為 no-op。最終 convergence 必須讀目前 journal，不能沿用退役前的 ack。
- journal 的每個成功 mutation（含無變更重試）都必須確認 journal file 與所在 directory 的 fsync；rename 後看得到 receipt 不等於持久化成功。`retirement_status` 在回報 settled 前，須取得既有 sidecar 的 shared lock、重讀並同步同一個開啟的 journal inode 與 directory；同步失敗會使 provider Inspect/Verify 失敗，不能跳過恢復或完成退役。此查詢不建立或改寫檔案，不更改 receipt、epoch、keys 或 pending；缺少 journal 只回 pending，已有 settled receipt 卻缺少／無法使用 sidecar 則拒絕。純 `inspect`／`plan` 仍是無鎖、無 fsync、無建立檔案的快照讀取。
- 正式 decommission 保存原始 inventory alias 與權威 FQDN/stage，中央步驟 Inspect 及獨立 Verify 同時檢查精確退役 receipt 與無殘留待辦。host 已刪除但 journal 尚未解除時，resume 仍須完成解除，inventory 最後才移除。舊 plan 沒有 alias metadata 時只可由原 plan 的可信 Host.Name 恢復；無法恢復時拒絕並要求重新 plan，或由操作者提供上述明示 mapping 執行 identity recovery。
- 實機驗收須同時保留 live 與 retiring client，證明 live client 的有效 key set、新 key SSH allow／舊 key SSH deny、誤漏 inventory/stage 的 mutation 前拒絕、退役中斷恢復及冪等性；helper／Ansible harness 不取代原生服務證據。當前驗證記錄見 [evidence](../evidence/freeipa-identity/LATEST.md)。

## 1.7 密碼傳輸契約（Issue #118）

- 管理員及使用者密碼中的 `$`、反引號、`$(...)`、引號、反斜線及空白須原樣保留，不能成為指令。
- 密碼僅透過 stdin 傳入，不得插入 shell、free-form command 或 process argv；敏感 task 保留 `no_log`。
- `ipa passwd` 的非 TTY prompt 會 `.strip()`，因此使用者密碼透過 stdin JSON 交給本機 FreeIPA Python API 的 `passwd`，沿用 admin reset 與必須變更密碼的語意。
- 密碼設定失敗須讓 run 失敗，診斷只包含使用者、退出碼及錯誤種類，不回傳可能含秘密的例外內容。
- 沿用 §7.4 的初始化／保留／要求重設條件；重跑不得重設已收斂的密碼。
- 成功、失敗及 tag-scoped 執行後均清除私有 Kerberos cache；不建立額外密碼暫存檔。

此契約的本機回歸使用真實 Ansible 與替代 KDC/API，不能代替 FreeIPA VM 的 apply／verify／idempotency 證據。

目前 live 驗收：2026-10-22，candidate `0a2e361`（tree `a4c60f0`），全新 AlmaLinux 9 FreeIPA provider；identity verify **24/24 PASS**，literal-secret、reset/preserve、check-mode、冪等、tagged 與失敗清理均通過。完整 revision、hash 與結果見 [live evidence](../evidence/freeipa-identity-secret-input/2026-10-22-0a2e361-live.md)。

上游介面依據：[非 TTY password prompt](https://github.com/freeipa/freeipa/blob/master/ipalib/cli.py)、
[passwd RPC 的 admin-reset 語意](https://github.com/freeipa/freeipa/blob/master/ipaserver/plugins/passwd.py)、
[Python API 連線範例](https://github.com/freeipa/freeipa/blob/master/doc/examples/python-api.py)。

sudo 快取更新（issue #214）最新 live 驗收：2026-10-31，candidate `0770521`（tree `71094bd`），全新主機的 `topology test --ephemeral`（identity verify **24/24 PASS**、冪等 changed=0）加一台 provider 與兩台 enrolled clients（Ubuntu 24.04／AlmaLinux 9.8）的 base 對照：授權變更後 exit 0 即時生效（新規則與主機加進 hostgroup 在 base 仍拒絕）、撤銷與規則刪除立即生效、client 無回應或 SSSD 連不上 FreeIPA 或 `restart` 失敗時 `PARTIAL` 並可重試，見 [live evidence](../evidence/freeipa-identity-sudo-cache/2026-10-31-0770521.md)。

SSH key cache live 驗收：2026-10-27（早於 #214 對 refresh task 的變更），candidate `2c35804`（tree `eba8be2`），一台 enrolled provider 與兩台 enrolled AlmaLinux 9 clients；tagged／中斷／skip-tags／option-off 的非 key 授權快取 recovery（16/16）、live SSH 新增／撤銷與 deferred 重試均通過，最後 topology test **24/24 PASS**、changed=0。完整 hashes、真實失敗與恢復見 [live evidence](../evidence/freeipa-identity-ssh-cache/2026-10-27-2c35804-live.md)；未在此 candidate 重跑的 SSH 失敗個案見 [e42f50c 紀錄](../evidence/freeipa-identity-ssh-cache/2026-10-22-e42f50c-live.md)。

## 2. Checklist

> 指令直接在 FreeIPA server 本機以 root 執行（`pilot verify` 走 ansible ad-hoc，
> `become: true`）。前置：先跑過 §7.1 的 legacy 與 canonical fixture。

| ID | Category | Check | Expected | Command |
|----|----------|-------|----------|---------|
| C1 | membership | `fixture-user-a` 是 `fixture-group-a` 成員（roster 宣告的正向 membership）| 0 | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=fixture-group-a,cn=groups,cn=accounts,dc=ipa,dc=pilot,dc=internal" member 2>/dev/null | grep -q "uid=fixture-user-a," |
| C2 | membership | `fixture-user-b` **不是** `fixture-group-a` 成員（負向案例：沒宣告就沒有）| 0 | ! ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=fixture-group-a,cn=groups,cn=accounts,dc=ipa,dc=pilot,dc=internal" member 2>/dev/null | grep -q "uid=fixture-user-b," |
| C3 | hbac | `fixture-hbac-a` 的 host category 正確套用 roster `hostcat: all` | ~hostCategory: all | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=hbac,dc=ipa,dc=pilot,dc=internal" "(cn=fixture-hbac-a)" hostCategory 2>/dev/null |
| C4 | hbac | `fixture-hbac-a` 掛載了 roster 宣告的 `groups: [fixture-group-a]` | ~memberuser: cn=fixture-group-a, | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=hbac,dc=ipa,dc=pilot,dc=internal" "(cn=fixture-hbac-a)" memberuser 2>/dev/null |
| C5 | sudo | `fixture-sudo-a` 沒有 `cmdCategory: all`（roster 給 `allow_commands`，證明「specific-list vs category 互斥」正確走 allow_commands 分支，沒被 cmdcat 蓋掉）| 0 | ! ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=sudorules,cn=sudo,dc=ipa,dc=pilot,dc=internal" "(cn=fixture-sudo-a)" cmdCategory 2>/dev/null | grep -q "cmdCategory: all" |
| C6 | sudo | `fixture-sudo-a` 掛載了 roster 宣告的 `groups: [fixture-group-a]` | ~memberuser: cn=fixture-group-a, | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=sudorules,cn=sudo,dc=ipa,dc=pilot,dc=internal" "(cn=fixture-sudo-a)" memberuser 2>/dev/null |
| C7 | drift | `fixture-hostgroup-a` 的 `desc` 與 roster 完全一致（證明 `hostgroup-mod` 屬性 reconcile 有跑）| ~description: freeipa-identity spec fixture hostgroup | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=fixture-hostgroup-a,cn=hostgroups,cn=accounts,dc=ipa,dc=pilot,dc=internal" description 2>/dev/null |
| C8 | drift | `fixture-user-a` 的姓名（`sn`）與 roster 完全一致（證明 `user-mod` 屬性 reconcile 有跑）| ~sn: A | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "uid=fixture-user-a,cn=users,cn=accounts,dc=ipa,dc=pilot,dc=internal" sn 2>/dev/null |
| C9 | canonical-user | canonical user 的 display name、email、shell 與 home 已收斂 | ~displayName: Canonical Alpha | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "uid=fixture-canonical-user-a,cn=users,cn=accounts,dc=ipa,dc=pilot,dc=internal" displayName mail loginShell homeDirectory 2>/dev/null |
| C10 | canonical-state | `state: disabled` / `enabled: false` 真的鎖住帳號 | ~nsAccountLock: TRUE | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "uid=fixture-canonical-user-b,cn=users,cn=accounts,dc=ipa,dc=pilot,dc=internal" nsAccountLock 2>/dev/null |
| C11 | canonical-membership | canonical team group 直接包含宣告的 user | ~member: uid=fixture-canonical-user-a, | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=team-fixture-canonical,cn=groups,cn=accounts,dc=ipa,dc=pilot,dc=internal" member 2>/dev/null |
| C12 | canonical-nesting | canonical filesystem group 直接包含宣告的 nested team group | ~member: cn=team-fixture-canonical, | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=data-fixture-canonical-rw,cn=groups,cn=accounts,dc=ipa,dc=pilot,dc=internal" member 2>/dev/null |
| C13 | canonical-hbac | canonical HBAC rule 掛載 access group 與 sshd service | ~memberUser: cn=access-fixture-canonical-ssh, | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=hbac,dc=ipa,dc=pilot,dc=internal" "(cn=fixture-canonical-hbac)" memberUser memberService 2>/dev/null |
| C14 | hbac-lockdown | break-glass enabled 且 `allow_all` disabled | ~ipaEnabledFlag: TRUE | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=hbac,dc=ipa,dc=pilot,dc=internal" "(cn=fixture-canonical-breakglass)" ipaEnabledFlag 2>/dev/null |
| C15 | canonical-sudo | canonical sudo command group 包含受限 command | ~member: ipaUniqueID= | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=fixture-service-read,cn=sudocmdgroups,cn=sudo,dc=ipa,dc=pilot,dc=internal" member 2>/dev/null |
| C16 | canonical-sudo | canonical sudo rule 掛載 role group 與 allow command group | ~memberUser: cn=role-fixture-canonical-ops, | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=sudorules,cn=sudo,dc=ipa,dc=pilot,dc=internal" "(cn=fixture-canonical-sudo)" memberUser memberAllowCmd 2>/dev/null |
| C17 | canonical-sudo | canonical sudo rule 含 specific run-as root 與 `!authenticate` | ~ipaSudoOpt: !authenticate | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=sudorules,cn=sudo,dc=ipa,dc=pilot,dc=internal" "(cn=fixture-canonical-sudo)" ipaSudoRunAsExtUser ipaSudoOpt 2>/dev/null |
| C18 | automount | FreeIPA indirect automount key 使用 FQDN 與 `sec=krb5i` | 0 | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=default,cn=automount,dc=ipa,dc=pilot,dc=internal" "(automountKey=fixture-alpha)" automountInformation 2>/dev/null | grep -Eq '^automountInformation: .*sec=krb5i.* [[:alnum:].-]+:/projects/fixture-alpha$' |
| C19 | hostgroup-nesting | `hostgroup-fixture-v2-parent` 直接包含宣告的巢狀 hostgroup（schema-v2 §8：`membership.hostgroups` 現在真的被 reconcile） | ~member: cn=hostgroup-fixture-v2-child, | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=hostgroup-fixture-v2-parent,cn=hostgroups,cn=accounts,dc=ipa,dc=pilot,dc=internal" member 2>/dev/null |
| C20 | netgroup | netgroup 直接包含宣告的 user（`memberUser`；netgroup 的 user 與 group 成員共用同一個 LDAP 屬性，不是分開的 `memberUser`/`memberGroup`——已對活體 server 查證，不是假設） | ~memberUser: uid=fixture-v2-user-a, | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=ng,cn=alt,dc=ipa,dc=pilot,dc=internal" "(cn=ng-fixture-v2-clients)" memberUser 2>/dev/null |
| C21 | netgroup | netgroup 直接包含宣告的 group（同一個 `memberUser` 屬性，見 C20 備註） | ~memberUser: cn=team-fixture-v2, | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=ng,cn=alt,dc=ipa,dc=pilot,dc=internal" "(cn=ng-fixture-v2-clients)" memberUser 2>/dev/null |
| C22 | netgroup | netgroup 直接包含宣告的 host（`memberHost`；host 與 hostgroup 成員也共用同一個屬性，同上已查證） | ~memberHost: fqdn=fixture-v2-host-a.ipa.pilot.internal, | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=ng,cn=alt,dc=ipa,dc=pilot,dc=internal" "(cn=ng-fixture-v2-clients)" memberHost 2>/dev/null |
| C23 | netgroup | netgroup 直接包含宣告的 hostgroup（同一個 `memberHost` 屬性，見 C22 備註） | ~memberHost: cn=hostgroup-fixture-v2-parent, | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=ng,cn=alt,dc=ipa,dc=pilot,dc=internal" "(cn=ng-fixture-v2-clients)" memberHost 2>/dev/null |
| C24 | netgroup-nesting | netgroup 直接包含宣告的巢狀 netgroup（`member`，一般 `member` 屬性，不是 `memberUser`/`memberHost`；netgroup-to-netgroup DN 一律是 `ipaUniqueID=<隨機值>`，不像其他型別有穩定的 `cn=` 形式，所以驗證存在性而非比對特定 UUID） | 0 | ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=ng,cn=alt,dc=ipa,dc=pilot,dc=internal" "(cn=ng-fixture-v2-clients)" member 2>/dev/null | grep -q '^member: ipaUniqueID=' |

> **C19–C24 沿用同一套 SASL EXTERNAL/ldapi 唯讀查詢**，fixture 是
> `playbooks/test/fixtures/freeipa-identity-v2.roster.yaml`（schema_version: 2，
> 獨立於 v1 canonical fixture，不共用物件）。**C20–C23 的屬性名稱刻意對活體
> FreeIPA server 查證過**，不是照 `ipa netgroup-show` CLI 的人類可讀欄位名稱
> （`Member User:`/`Member Group:`/`Member Host:`/`Member Hostgroup:`/`Member
> netgroups:`）類推：底層 LDAP schema 把 user 和 group 成員合併進同一個
> `memberUser` 屬性、host 和 hostgroup 成員合併進同一個 `memberHost` 屬性，
> 只有巢狀 netgroup 走一般的 `member` 屬性——這五個標籤在 CLI 上看起來分開，
> 在 LDAP 上其實只有三種屬性。這類「CLI 顯示欄位 ≠ 底層儲存屬性」的落差，
> 正是 `freeipa-dns.md` changelog 記載過的同一類風險（規則格式假設一旦猜錯，
> 檢查會靜默失敗或永遠讀到空值），此處查證方式：先在活體 server 上用
> `ipa netgroup-add-member` 建好每種成員，再直接 `ldapsearch` 讀原始屬性，
> 而非假設 CLI 標籤與 LDAP 屬性同名。

> **rc 型 expected（C1/C2/C5 = `0`）比對 process 退出碼**：C1/C2 直接對 `grep -q` 的
> rc；C2/C5 用 shell `!` 反轉（`grep` 找不到才是我們要的「pass」），跟
> `freeipa-server.md` C17/C18 的無狀態動態 skip 用同一招。
> **`~`（contains）型 expected（C3/C4/C6/C7/C8）**：ldapsearch 輸出直接 grep 該行；
> 用 `-o ldif-wrap=no -LLL` 關掉 78 欄自動換行，否則長 DN 被截斷換行會讓 `grep -q`
> 因為字串被行斷點切開而漏判（實測踩過：預設換行下 `memberuser: cn=fixture-group-a,...`
> 這行剛好卡在斷點附近，穩定性不能只靠運氣）。
> **為什麼不用 `ipa` CLI**：`ipa sudorule-show`/`hbactest` 等指令都需要先
> `kinit admin`，而 admin 密碼不能寫進這份會進 git 的 spec 檔——改走
> root 對 ldapi unix socket 的 SASL EXTERNAL autobind（跟 `freeipa-server.md`
> 的 `dsconf` 同一個「本機 root 免密碼」機制），純唯讀查詢，不會意外碰到真實資料。

## 3. 證據收集

- 工具：`pilot vm-target verify --name <server-vm> docs/verification/freeipa-identity.md`
  （真實主機：`pilot verify docs/verification/freeipa-identity.md -i inventory-freeipa.yaml`）
- 前置：先套用 legacy 與 canonical v1 fixture（見 §7.1），C19–C24 另外需要
  §7.1a 的 schema-v2 fixture
- 格式：`.verification/freeipa-identity-<UTC>.{ndjson,md}`
- 預期 row 數：24

**目前真實輸出摘要**（`freeipa-identity-v2` AlmaLinux 9 VM，2026-07-22 同時套用
legacy 與 canonical fixture 後實跑；完整 stdout/row payload 留在 raw artifact，正式
candidate 的 immutable revision 與 evidence link 見 runbook §0.5）：

```
$ pilot vm-target verify --name freeipa-identity-v2 docs/verification/freeipa-identity.md
✔ NDJSON:   .verification/freeipa-identity-20260722-032722.ndjson
✔ Report:   .verification/freeipa-identity-20260722-032722.md

verdict: PASS  (pass=12 fail=0 skip=0)
```

**Schema-v2 / C19–C24 真實輸出**（`freeipa-server` vm-target，2026-08-11 依序套用
legacy、canonical v1、schema-v2 三份 fixture 後實跑；C19–C24 首次加入時單獨驗證
`pass=6 fail=0`，此處是三份 fixture 都套用後的完整 24-row 結果）：

```
$ pilot vm-target run --name freeipa-server playbooks/test/fixtures/freeipa-identity-v2-fixtures.yml \
    -e fixtures_target_group=all -e ipa_admin_password=NewPass123!
freeipa-server             : ok=53   changed=13   unreachable=0    failed=0    skipped=80

# 立刻重跑一次：
freeipa-server             : ok=52   changed=0    unreachable=0    failed=0    skipped=81

$ pilot vm-target verify --name freeipa-server docs/verification/freeipa-identity.md
✔ NDJSON:   .verification/freeipa-identity-20260811-061431.ndjson
✔ Report:   .verification/freeipa-identity-20260811-061431.md

verdict: PASS  (pass=24 fail=0 skip=0)
```

> C19–C24 一開始單獨跑（尚未套用 legacy/canonical v1 fixture）時，其餘既有 row
> 如預期 `fail`（fixture 物件在這次全新 VM 狀態下還不存在）——這不是本次交付
> 的 regression，純粹是同一顆 VM 上 legacy/canonical fixture 沒重新套用過；
> 套用 §7.1 兩份既有 fixture 後同一份 spec 立刻變成 24/24 PASS，證明 C19–C24
> 與既有 18 row 彼此獨立、互不干擾。

> 這個 PASS 也順帶驗證了一個更大的發現：`pilot spec --generate` 過去有個
> dedup 邏輯錯誤（見 v1.0 changelog、`internal/spec/generator.go`），凡是
> Command 沒對到 Pattern A-F（`test -f`/`grep`/`sysctl -n`/`systemctl
> is-active`/`dpkg -s`/`awk print`）而落到 raw fallback 分支的 row，全部
> 會被錯誤地當成同一個 dedup key，只留下第一條的指令，其餘 row 的 ID 被
> 錯貼在那一個 task 上——本檔最初套用舊版產生器時，8 條就是活生生的例子
> （8 rows → 7 deduped，只剩 1 個 task）。修好後才重新產生本檔的
> `playbooks/verify/freeipa-identity.yml`，也連帶重新產生了本 repo受影響的
> 其他既有 spec（`freeipa-server`/`freeipa-client`/`core-infra*`/`docker`/
> `keycloak`/`os-patch-sla`/`seaweedfs-s3`/`freeipa-server-replica`）。

## 4. PASS / FAIL 規則

- C1–C24 全部 `status=pass` → **PASS**：reconciler 套用 legacy、canonical v1
  與 schema-v2 三份 fixture 後，LDAP 裡的成員關係、規則屬性、物件屬性完全對應
  roster 宣告的內容（C19–C24 額外驗證巢狀 hostgroup 與 netgroup 五種 membership
  型別）。
- 任一 `fail` → **FAIL**，常見修法：
  - C1/C2 fail → 確認 §7.1 fixture 已套用過、fixture 的 group/user 名稱沒被改過；
    若 C2 fail（fixture-user-b 意外變成員），檢查是不是誤把兩個 fixture 使用者的
    `groups:` 寫反了。
  - C3/C4/C5/C6 fail → 檢查 `freeipa-identity-apply.yml` 的
    "Ensure sudo/HBAC rules exist"、"Reconcile sudo/HBAC rule category attributes"、
    "Attach hostgroups/groups to sudo/HBAC rules" 這幾個 task 有沒有跑過、有沒有
    因為 "Gate: sudo rule category vs specific-list fields are mutually exclusive"
    擋下（fixture roster 本身不該觸發這個 gate，若觸發表示 fixture 檔被改壞了）。
  - C7/C8 fail → 檢查 "Reconcile IPA hostgroup descriptions"/"Reconcile user
    first/last names" 這兩個 `*-mod` task 有沒有跑、`changed_when`/`failed_when`
    是否誤判成 no-op。
  - Socket 路徑找不到（`ldap_sasl_interactive_bind: Can't contact LDAP server`）→
    確認 389-ds instance 名稱是否仍是 `slapd-IPA-PILOT-INTERNAL`
    （`find /run -iname '*slapd*sock*'` 確認實際路徑）。
  - C19 fail → 檢查 "Ensure nested hostgroup membership"（`tags: [identity,
    hostgroups]`）有沒有跑過；C20–C23 fail → 檢查 "Ensure netgroup direct
    user/group/host/hostgroup membership"（`tags: [identity, netgroups]`）；
    C24 fail → 檢查 "Ensure nested netgroup membership"。四者皆需先套用
    §7.1a 的 schema-v2 fixture。

## 5. 例外與已知偏差

| ID | 例外內容 | 適用環境 | 期限 |
|----|---------|---------|------|
| C1–C12 | 本 checklist 只驗證「套用 fixture 後的單次快照」，不驗證 reconciler 的 ADD/REMOVE/drift-correction 動態行為本身（roster 改了、rerun 之後真的生效）——那部分見 §7 的 SOP，不強塞進 `pilot spec` 的單指令快照模型 | 全部 | 永久 |
| — | `migration`（roster 內宣告式批次改名/刪除）仍是獨立的 fail-closed 工作流程，尚未交付；playbook 對非空值 fail closed，不把忽略欄位偽裝成成功。Users/groups/hosts/hostgroups（含巢狀）/HBAC/sudo/netgroups 皆已交付 | canonical roster | 待定 |
| — | netgroup 巢狀 cycle 偵測（`ng-a → ng-b → ng-a` 這類）只在 Go 層（`internal/inventory/roster_netgroup.go`、`pilot roster lint`）擋，**沒有**在 `freeipa-identity-apply.yml` 重複實作同一個檢查——刻意的設計決策：Jinja 沒有安全的方式走任意深度 graph traversal，硬做風險（見 `freeipa-dns.md` changelog 記載過的規則格式假設猜錯、靜默失效案例）大於效益。前提：roster 必須先過 `pilot roster lint`（或走 `pilot edit`/`EnsureRosterCurrent` 的自動升級路徑）才套用——繞過 `pilot` 直接手改 roster 再 `ansible-playbook` 套用的人，本來就已經在其他既有 gate（Go validator 完全沒跑到）的保護範圍之外 | 直接 `ansible-playbook`（不經 `pilot`）套用 netgroups 的情境 | 永久 |
| — | `password.force_change: false` 沒有作用：FreeIPA 對 `ipa passwd` 設定的密碼一律要求下次登入更改。`force_change` 只描述這件事，不決定要不要重設（見 §7.4） | 全部 | 待定 |
| — | 本 spec 不含密碼自行變更保護（§7.4）的 checklist row：該行為的證據（`krbLastPwdChange`/`krbPasswordExpiration` 前後比對）本質是「rerun 前後對比」，同樣不適合單指令快照——手動走 §7.4 的 SOP 驗證 | 全部 | 永久 |
| — | 本 spec 不含 netgroup authoritative pruning（roster 移除一個 netgroup 成員、rerun 後 live 真的移除）的 checklist row，理由同 C1–C12——這是「改 → rerun → 比較」動態行為，見 §7.1a 的 pruning 驗證記錄 | 全部 | 永久 |
| — | 沒有整合 DNS 的 FreeIPA server（`freeipa_setup_dns: false`）：roster `hosts` 的 A record 登錄（`ipa dnsrecord-add`）整批略過，run 以 `Report roster hosts whose DNS A record was skipped` 訊息列出略過的主機數與名稱，主機物件（`host-add`）、hostgroup 與 HBAC 照常 reconcile，C1–C24 的 Expected 不變。判斷依據是 server 實際回應（exit 2，stderr 整行為 `ipa: ERROR: DNS is not configured`），不是 `freeipa_setup_dns` 變數；zone 不存在、沒有 Kerberos ticket、API 連線失敗等其他錯誤仍讓 run 失敗。這些主機名稱需由使用者自己的 DNS 登錄（issue #155；candidate `93426ac`（tree `b6dac95`）在有／沒有整合 DNS 的兩台 vm-target 實跑 PASS，見 [evidence](../evidence/freeipa-identity/2026-10-28-93426ac.md)） | 沒有整合 DNS 的 server | 永久 |

## 6. Playbook 對應

對應的 verify playbook（`playbooks/verify/freeipa-identity.yml`）**已於 2026-07-17 棄用**
（僅存檔參考，見該目錄 README.md）；驗收直接 `pilot verify` 吃本 spec 執行。

對應手寫的 **apply** playbook：`playbooks/apply/freeipa-identity-apply.yml`

| Spec ID | Apply task（tag）| 備註 |
|---------|-----------------|------|
| C1/C2 | `Ensure user group membership` + `Remove stale group memberships`（`tags: [identity, users, groups]`）| 後者是本次新增的移除半邊 |
| C3/C5 | `Reconcile HBAC/sudo rule category attributes`（`tags: [identity, hbac]`/`[identity, sudo]`）| 本次新增：既有規則的 category 也會被 `-mod` 修正 |
| C4/C6 | `Attach groups to HBAC/sudo rules` + `Remove stale groups from HBAC/sudo rules` | 後者是本次新增的移除半邊 |
| C7 | `Reconcile IPA hostgroup descriptions`（`tags: [identity, hostgroups]`）| 本次新增 |
| C8 | `Reconcile user first/last names`（`tags: [identity, users]`）| 本次新增 |
| C9/C10 | `List existing IPA users`、`List disabled IPA users`、`Gate: the user listings were parsed completely`、`Ensure IPA users exist`、`Reconcile user first/last names`、`Reconcile canonical account enabled state`（`tags: [identity, users]`）| canonical attribute/state reconcile；已存在的使用者不再 `user-add`，已是宣告狀態的帳號不再 `user-enable`／`-disable`（v1.16） |
| C11/C12 | `List existing IPA groups`、`Gate: the group listing was parsed completely`、`Ensure IPA groups exist`、`Index canonical group direct members`、`Ensure/Remove stale canonical direct user/nested-group membership`（`tags: [identity, users, groups]`）| authoritative direct membership；已存在的群組不再 `group-add`，已是直接成員的不再 `group-add-member`（v1.16） |
| C19 | `Ensure nested hostgroup membership` + `Remove stale nested hostgroup memberships`（`tags: [identity, hostgroups, C19]`）| roster-schema-v2 migration spec §8；`membership.hostgroups` 從完全未 reconcile 變成 authoritative |
| C20/C21 | `Ensure netgroup direct user membership`（`C20`）+ `Ensure netgroup direct group membership`（`C21`）+ 對應的 `Remove stale netgroup direct user/group membership` | netgroup 的 user/group 成員在 LDAP 層共用 `memberUser`，Ansible 層仍是各自獨立的 task/roster 欄位 |
| C22/C23 | `Ensure netgroup direct host membership`（`C22`）+ `Ensure netgroup direct hostgroup membership`（`C23`）+ 對應的 `Remove stale netgroup direct host/hostgroup membership` | 同上，LDAP 層共用 `memberHost` |
| C24 | `Ensure nested netgroup membership` + `Remove stale nested netgroup membership`（`tags: [identity, netgroups, C24]`）| 建立順序：所有 `state: present` netgroup 物件先建完，才開始接 nested membership，YAML 宣告順序不影響結果 |

## 7. 把 FAIL 變 PASS 的 SOP（fixture 套用 + reconciler 動態行為驗證）

### 7.1 套用 fixture

```bash
pilot vm-target run --name <server-vm> playbooks/test/fixtures/freeipa-identity-fixtures.yml \
    -e fixtures_target_group=all -e @~/.vault/main.yaml
pilot vm-target run --name <server-vm> playbooks/test/fixtures/freeipa-identity-canonical-fixtures.yml \
    -e fixtures_target_group=all -e @~/.vault/main.yaml
```

冪等：重跑應只剩 `Kinit admin`/`Release the Kerberos ticket` 之外全部 `ok`
（實測：首次套用 `changed=10`，第二次重跑除既有的「密碼相關」/「disable allow_all」
兩個已知的非冪等雜訊外，其餘全 `ok`）。

### 7.1a 套用 schema-v2 fixture（netgroups + 巢狀 hostgroup，C19–C24 前置）

```bash
pilot vm-target run --name <server-vm> playbooks/test/fixtures/freeipa-identity-v2-fixtures.yml \
    -e fixtures_target_group=all -e @~/.vault/main.yaml
```

真實輸出（`freeipa-server` vm-target，2026-08-11）：

```
首次套用：ok=53  changed=13  failed=0  skipped=80
立刻重跑：ok=52  changed=0   failed=0  skipped=81
```

**Netgroup authoritative pruning 驗證**（本節是 roster-schema-v2 migration
spec §25 的即時驗證，跟 §7.3 的既有 user/group 撤銷驗證是同一類「改 →
rerun → 比較」動態行為，理由同樣不適合塞進 §2 單指令快照）：

```bash
# 1. 手動在 live 端幫 ng-fixture-v2-clients 加一個 roster 沒宣告的 member：
#    以 root 經 ldapi 的 SASL EXTERNAL 寫入（與步驟 3 的讀法相同）：不需要 kinit，也不留任何 ticket。
#    主機上不會有可用的 admin ticket（#69），所以不能直接 `ipa netgroup-add-member`。
#    FreeIPA 的 netgroup DN 是 `ipaUniqueID=...`，先查出來再修改。
pilot vm-target exec --name <server-vm> -- sudo sh -c 'u=ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket; \
    dn=$(ldapsearch -o ldif-wrap=no -LLL -Q -Y EXTERNAL -H $u -b cn=ng,cn=alt,dc=ipa,dc=pilot,dc=internal "(cn=ng-fixture-v2-clients)" dn | sed -n "s/^dn: //p"); \
    printf "%s\n" "dn: $dn" "changetype: modify" "add: memberUser" "memberUser: uid=admin,cn=users,cn=accounts,dc=ipa,dc=pilot,dc=internal" \
    | ldapmodify -Q -Y EXTERNAL -H $u'
# 2. 重新套用 fixture（roster 沒變，membership.users 仍只有 fixture-v2-user-a）：
pilot vm-target run --name <server-vm> playbooks/test/fixtures/freeipa-identity-v2-fixtures.yml \
    -e fixtures_target_group=all -e @~/.vault/main.yaml
# → changed=1（只有 "Remove stale netgroup direct user membership" 顯示 changed）
# 3. 確認 live 狀態真的撤銷了：
pilot vm-target exec --name <server-vm> -- \
    ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket \
    -b "cn=ng,cn=alt,dc=ipa,dc=pilot,dc=internal" "(cn=ng-fixture-v2-clients)" memberUser
#    → 只剩 uid=fixture-v2-user-a 與 cn=team-fixture-v2；uid=admin 已消失
```

實測於 2026-08-11：步驟 2 的 `changed=1` 與步驟 3 的 LDAP 查詢結果都與上述描述
一致——手動加的 `admin` 成員在下一次 apply 就被移除，且移除後同一份 spec 立刻
重驗（`pilot vm-target verify`）仍是 24/24 PASS，證明 pruning 不會誤刪
roster 本來就宣告的成員。

### 7.2 執行 checklist

```bash
pilot vm-target exec --name <server-vm> -- true   # 暖連線
pilot vm-target verify --name <server-vm> docs/verification/freeipa-identity.md
```

### 7.2a Check-mode 安全性閘門（`pilot deploy`／`pilot reconcile` 的 preview 也要跑過，不能只信 `pilot vm-target verify`）

**2026-07-16（v4.9 全新環境重跑）發現並修好**：`pilot vm-target verify`（§7.2）
從不用 `--check` 模式跑 Ansible，所以 v4.8 reconciler 改版加的 5 個
`set_fact`「算出待移除項目」任務——只要它們前面那個 `command`/`shell`
lookup 任務在 check mode 下被 Ansible 自動跳過（`ansible.builtin.command`/
`shell` 本來就不支援 check mode），accumulator fact 就完全沒被設過，後面
任何無條件引用它的任務就會直接爆 `'<name>' is undefined`——**這個 spec
之前的驗證從來沒抓到過**，是靠這次真的把 `pilot deploy` 的 mandatory
preview 開起來對一個全新環境跑才第一次踩到。已在
`playbooks/apply/freeipa-identity-apply.yml`加上`\| default(...)`修好
（`ipa_pwd_needs_reset`/`ipa_group_membership_removals`/
`ipa_hostgroup_membership_removals`/`ipa_hbac_removals`/
`ipa_sudo_removals`，共 12 處呼叫點）。**往後任何修改這支 playbook 的人，
在只跑完 §7.2 的 `pilot vm-target verify` 之後，還必須額外跑一次這個**：

```bash
ansible-playbook playbooks/apply/freeipa-identity-apply.yml \
    -i <inventory.yml> -e stage=sandbox -e @<roster.yaml> \
    --check --diff
# 對一台「從沒真的 apply 過」的全新主機跑，PLAY RECAP 必須 failed=0——
# 只對已經真的套用過一次的主機跑，看起來會綠燈但其實沒測到這個 class 的問題
# （跟 minimal-poc-architecture.md §3.2a 的 v4.1→v4.2 教訓一模一樣）。
```

### 7.3 驗證「roster 移除一筆＝立即撤權」（Phase 2 動態行為）

```bash
# 1. 把 fixture-user-a 從 fixture-group-a 移除（改 fixtures playbook 的
#    ipa_users[0].groups，或直接對某個真實 roster 做一樣的事），重跑：
pilot vm-target run --name <server-vm> playbooks/test/fixtures/freeipa-identity-fixtures.yml \
    -e fixtures_target_group=all -e @~/.vault/main.yaml
# 2. 確認 live 狀態真的撤權了：
pilot vm-target exec --name <server-vm> -- \
    ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket \
    -b "cn=fixture-group-a,cn=groups,cn=accounts,dc=ipa,dc=pilot,dc=internal" member
#    → 不應再看到 fixture-user-a
# 3. 加回去、重跑，確認又出現——完整往返，實測於 2026-07-16（本 session 用
#    demo 環境的 alice/sysops 做過同款往返，含 hbactest 從 granted→denied→granted）。
```

### 7.4 驗證密碼只在需要時設定（Phase 0 動態行為）

規則（`freeipa-config.md` §6.4）：帳號還沒有密碼時以 `password.initial` 初始化；
`preserve_existing: true`（預設）不動已有的密碼；`preserve_existing: false` 要求
重設，使用者還在用上次重設的密碼時不重複重設，使用者改過之後下一次 apply 再重設。
`force_change` 不決定要不要重設。判斷依據是 `ipa user-show --all --raw` 的
`krbLastPwdChange`／`krbPasswordExpiration`；查不到狀態時 apply 失敗，不設任何密碼。

roster 放五個使用者，`initial` 相同：`pwe-keep`（`force_change: true`、
`preserve_existing: true`）、`pwe-reset`（`true`、`false`）、`pwe-plain`
（`false`、`true`）、`pwe-nomax-keep`（`true`、`true`）、`pwe-nomax-reset`
（`true`、`false`）。另一份 roster 再多一個 `pwe-new`，用來驗證查詢失敗的路徑。

```bash
# 套用（R1 首次、R2 立刻重跑、R3 使用者改密碼後、R4 再重跑；R5 再加 --tags passwords）：
pilot vm-target run --name <server-vm> playbooks/apply/freeipa-identity-apply.yml \
    -e target_group=all -e freeipa_roster_file=<roster.yaml> -e @~/.vault/main.yaml
# 查狀態（先以 admin kinit；vm-target exec 一律回 0，要看輸出判斷）：
printf '%s\n' "<admin password>" | pilot vm-target exec --name <server-vm> -- kinit admin
pilot vm-target exec --name <server-vm> -- ipa user-show <user> --all --raw \
    | grep -E 'krbLastPwdChange|krbPasswordExpiration'
# R2 之後，模擬使用者自行改密碼（舊密碼、新密碼、新密碼再一次）；兩個 nomax 使用者
# 在 `ipa pwpolicy-mod --maxlife=0` 之下改，改完再設回 90：
printf '%s\n%s\n%s\n' "<initial>" "<new>" "<new>" \
    | pilot vm-target exec --name <server-vm> -- env KRB5CCNAME=FILE:/tmp/<user>.cc kinit <user>
```

最近一次驗證：2026-10-16，candidate `d24a31c`（tree `902922c3`，合併 `main` `afeacbd` 之後；
tasks 已在私有 Kerberos cache 的 block 內，R1、R8 之後 server 上 `klist -A` 都沒有任何
cache），拋棄式 AlmaLinux 9.8 + FreeIPA 4.13.4 vm-target，**PASS**，結果與 2026-10-15 的
`edc840f` 相同。證據：
[`docs/evidence/freeipa-identity/2026-10-16-d24a31c.md`](../evidence/freeipa-identity/2026-10-16-d24a31c.md)。

| Run | PLAY RECAP | `ipa passwd` 執行對象 |
|---|---|---|
| R0 `--check --diff`（使用者都還不存在） | `changed=0 failed=0` | 無 |
| R1 首次 | `changed=2 failed=0` | 五人（初始化） |
| R2 立刻重跑 | `changed=0 failed=0` | 無 |
| R3（五人自行改過密碼） | `changed=1 failed=0` | 只有 `pwe-reset`、`pwe-nomax-reset`；其餘三人 `krbLastPwdChange` 不變、用自己的密碼 kinit 成功 |
| R4 再重跑 | `changed=0 failed=0` | 無 |
| R5 `--tags passwords` | `changed=0 failed=0` | 無 |
| R6 加入 `pwe-new`，`--tags passwords`（帳號還不存在） | `failed=1`，停在查詢失敗的 gate | 無 |
| R7／R8 同一份 roster 完整套用、重跑 | `changed=2`／`changed=0` | `pwe-new`（初始化）／無 |

`maxlife=0` 時，使用者自行改密碼後 `krbPasswordExpiration` 不存在；舊條件把這種情況
當成「還沒改過」而每輪重設，現在當成已自行改過。四種狀態的真實 `user-show` 輸出存成
`internal/spec/testdata/freeipa-user-show-raw-*.txt`，由
`internal/spec/freeipa_identity_password_regression_test.go` 鎖住決策結果。

### 7.5 驗證「static HBAC rule 刪除」（`state: absent` → 真的 `ipa hbacrule-del`）

對應 `docs/superpowers/specs/2026-09-07-pilot-hbac-rule-deletion-spec.md` Phase 1。
`freeipa-identity-canonical.roster.yaml` 新增了永久 fixture rule
`fixture-hbac-delete-target`（固定 `state: present`），其 state 在下列
測試中被暫時改成 `absent`（用一份 scratch 副本，never 直接改動已提交的
fixture 檔）：

```bash
# 0. 先跑一次既有 §7.1/§7.1a SOP 建立 baseline（含 fixture-hbac-delete-target
#    state: present），再確認它活著：
pilot vm-target run --name <server-vm> playbooks/test/fixtures/freeipa-identity-fixtures.yml \
    -e fixtures_target_group=all -e @~/.vault/main.yaml
pilot vm-target run --name <server-vm> playbooks/test/fixtures/freeipa-identity-canonical-fixtures.yml \
    -e fixtures_target_group=all -e @~/.vault/main.yaml

# 1. 複製 canonical fixture roster 到 scratch，把 fixture-hbac-delete-target
#    的 state 改成 absent（其餘欄位、其他 rule 全部不動）：
cp playbooks/test/fixtures/freeipa-identity-canonical.roster.yaml /tmp/hbac-delete-test.roster.yaml
# (edit /tmp/hbac-delete-test.roster.yaml: fixture-hbac-delete-target state -> absent)

# 2. Case D — check-mode 預覽（不得真的刪除）：
pilot vm-target run --name <server-vm> playbooks/apply/freeipa-identity-apply.yml \
    -e target_group=all -e freeipa_roster_file=/tmp/hbac-delete-test.roster.yaml \
    -e @~/.vault/main.yaml --check --diff

# 3. Case A — 真實 apply（應該真的刪除）：
pilot vm-target run --name <server-vm> playbooks/apply/freeipa-identity-apply.yml \
    -e target_group=all -e freeipa_roster_file=/tmp/hbac-delete-test.roster.yaml \
    -e @~/.vault/main.yaml

# 4. Case B — 冪等重跑（roster 仍是 absent，live 已經不存在）：
pilot vm-target run --name <server-vm> playbooks/apply/freeipa-identity-apply.yml \
    -e target_group=all -e freeipa_roster_file=/tmp/hbac-delete-test.roster.yaml \
    -e @~/.vault/main.yaml
```

實測於 2026-09-07（拋棄式 AlmaLinux 9 `freeipa-server` vm-target）。
同日稍後在另一台獨立的拋棄式 vm-target（`hbac-delete-verify`）上完整重跑
一次 Case A/B/D/`allow_all`，數字與下列完全一致（無回歸），並新增 Case C
的真實重現與驗證（見下方 Case C 段落）：

- **Case D（check-mode）**：`PLAY RECAP freeipa-server: ok=61 changed=0 failed=0`。
  `"Delete static HBAC rules explicitly marked absent"` 該筆 `skipping`（真的沒執行），
  緊接的 `"Report pending static HBAC rule deletions in check mode"` debug task
  印出 `"would delete HBAC rule fixture-hbac-delete-target (check mode, not executed)"`。
  事後查 `ipa hbacrule-show fixture-hbac-delete-target --all` 仍 `rc=0`（活著）。
- **Case A（真實刪除）**：`PLAY RECAP freeipa-server: ok=101 changed=1 failed=0`
  （唯一 changed 就是這個 delete task）。事後查
  `ipa hbacrule-show fixture-hbac-delete-target` → `rc=2`，
  `stderr="ipa: ERROR: fixture-hbac-delete-target: HBAC rule not found"`，
  確認真的被刪除。
- **Case B（冪等重跑）**：`PLAY RECAP freeipa-server: ok=101 changed=0 failed=0`；
  delete task 該筆結果為 `ok`（非 `changed`），符合「已經不存在＝no-op 成功」。
- **`allow_all` 保護（Ansible 層 defense-in-depth，繞過 Go validator 直接對
  hand-edited roster 跑）**：另建一份 scratch roster，加入
  `{name: allow_all, state: absent}`。`PLAY RECAP freeipa-server: ok=76
  changed=0 failed=1`，play 在到達任何 delete task 之前就在
  `"Gate: refuse to delete allow_all via the static HBAC rule lifecycle"`
  assert 失敗：`"allow_all is a FreeIPA built-in safety rule and cannot be
  removed via hbac.rules[].state: absent. Use hbac.disable_allow_all
  instead."`；事後查 `ipa hbacrule-show allow_all` 確認 rule 仍存在
  （未被刪除）。
- **Case C（FreeIPA 因為被引用而拒絕刪除）：2026-09-07 重跑時已找到可重現
  的真實建構方式，v1.10 的「找不到可重現觸發條件」結論是誤診，已更正**。
  對既有永久 fixture rule `fixture-canonical-hbac` 先建一個引用它的
  SELinux User Map（`ipa selinuxusermap-add --hbacrule=fixture-canonical-hbac
  --selinuxuser=unconfined_u:s0-s0:c0.c1023 pilot-test-selinux-map`），
  再直接 `ipa hbacrule-del fixture-canonical-hbac` 探測：
  `rc=1`，`stderr="ipa: ERROR: fixture-canonical-hbac cannot be deleted
  because SELinux User Map pilot-test-selinux-map requires it"`——證實
  FreeIPA 確實有這條 referential-integrity 規則，只是先前只想到
  hostgroup/netgroup membership 這類依賴，沒試過 SELinux User Map。
  接著把同一個 rule 在 scratch roster 上設 `state: absent`，跑真正的
  `freeipa-identity-apply.yml`（未改動任何程式碼）：`PLAY RECAP ok=77
  changed=0 failed=1`，失敗 task 正是「Delete static HBAC rules
  explicitly marked absent」，`failed_when_result: true`（因為 stderr
  不含 "not found"，正確歸類為真實錯誤而非 no-op），play 在此 fail
  closed，事後 `ipa hbacrule-show fixture-canonical-hbac` 確認 `rc=0`
  仍存在——沒有其他任務被跑到、沒有部分 mutation，完全符合 §4.3/§15.2/
  §15.3 的要求。既有 `failed_when: rc != 0 and 'not found' not in
  stderr` 判斷邏輯**零修改**就正確處理了這個先前被認為「無法重現」的
  case。驗證後刪除探測用的 `pilot-test-selinux-map`（`ipa
  selinuxusermap-del`），`fixture-canonical-hbac` 恢復成單純的
  「未被刪除」狀態，無需其他復原動作。

過程中另外發現並修好兩個與本功能無關、影響任何 vm-target 真實測試的既有
pilot 缺陷：(1) `pilot vm-target run --sandbox` 對 `-e @~/.vault/...` 形式
的 extra-vars-file 引用不會展開 `~`（`cmd/pilot/cmd/vm_target.go` 的
`os.Stat`/`docker cp` 直接吃字面路徑），導致沙箱容器內的 ansible 把
`~` 解成容器自己的 `/root` 而找不到檔案；已加
`expandHomeDir`（`TestExpandHomeDir` 鎖回歸）。(2)
`playbooks/test/fixtures/freeipa-identity-canonical.roster.yaml` 的
`freeipa-nfs-v2.ipa.pilot.internal` fixture host 硬編碼 IP
`192.168.122.5`，撞上本次新建 vm-target 剛好被 DHCP 分到的同一個
IP（libvirt `default` network 的 dhcp-range 從 `.2` 遞增分配），
導致 `ipa host-add` 因 IP 衝突而失敗；已改為 `192.168.122.250`（同一
range 高位、與遞增分配序列碰撞機率低很多，見檔案內註解）。

## 8. 變更紀錄

| 日期 | 版本 | 變更 | 變更者 |
|------|------|------|--------|
| 2026-07-16 | v1.0 | 初版：`freeipa-identity-apply.yml` 從 create-only 重設計為真正的 infra-as-code reconciler（密碼自行變更保護、屬性 drift reconcile、成員/掛載關係雙向 diff），新增 `playbooks/test/fixtures/freeipa-identity-fixtures.yml` fixture，checklist C1–C8 全數對著活的 `freeipa-server` VM 實測。§7 記錄了 reconciler 動態行為（roster 增減、密碼保護）的可重現驗證 SOP，因其「改 → rerun → 比較」的本質不適合塞進 §2 的單指令快照模型 | pilot |
| 2026-07-16 | v1.1 | 全新 3-VM 環境（`docs/runbooks/minimal-poc-architecture.md` v4.9）重新走一遍完整 delivery-test 流程時，發現 v1.0 從未驗證過的一個真實缺口：`pilot vm-target verify`（§7.2）不會用 `--check` 模式跑 Ansible，所以 reconciler 自己的 5 個 `set_fact` 「算待移除項目」任務在 check mode 下全部因為前面 lookup 任務被跳過而拿到未定義變數，讓 `pilot deploy` 自己的 mandatory preview 直接崩潰——這正是本 spec 從未在意的一種行為，現已修好（`\| default(...)` 共 12 處）並新增 §7.2a 這道 SOP 閘門，往後任何人改這支 playbook 都必須額外對一台全新主機跑一次 `--check --diff` 確認 `failed=0`，不能只信 §7.2 綠燈。同一次重跑也順便再驗證了一遍 §7.3/§7.4 的動態行為（移除/恢復/密碼保護），結果與 v1.0 一致 | pilot |
| 2026-07-22 | v1.2 | 依 implementation plan 完成 delivery batch 1：canonical v1 users/groups normalization、validation、attributes、disabled state、direct/nested authoritative membership 與 legacy compatibility；新增 C9–C12。實測發現 canonical top-level `groups`/`hosts` 與 Ansible magic variables 衝突，正式入口改為 `freeipa_roster_file` namespaced load | pilot |
| 2026-07-22 | v1.3 | C18 移除舊 fixture host `freeipa-nfs-v2.ipa.pilot.internal` 的硬編碼，改以 rc matcher 同時驗證 `sec=krb5i`、合法 FQDN 與固定 remote path；新 matcher 已透過 `pilot verify --probe` 對 Nexus 的真實 IPA automount entry 實跑 PASS，evidence：`.verification/minimal-poc-update/2026-07-22-round-12/dev-probe-identity-c18/probe.cast` | pilot |
| 2026-07-30 | v1.4 | 修復真實 bug（`freeipa-dns` Phase 5 minimal-poc round-18 重建時發現）：「`Gate: canonical top-level and FreeIPA keys are known`」（~行 156-161）的 `freeipa.*` 允許清單硬寫成 `['server', 'admin', 'defaults', 'safety']`，遺漏 `domain`/`realm` —— 但 `internal/inventory/roster_validate.go` 的 `knownFreeIPAKeys` 明確允許這兩個欄位（其註解本身就寫著「the apply playbook deliberately ignores them」，即這兩個欄位存在時 apply 應該容忍、非拒絕）。`pilot edit`'s NFS-role-add bootstrap（`WriteMinimalNFSServerRoster`）本身就會在 roster 寫入 `freeipa.domain`，代表**任何透過官方 sanctioned 工具鏈建立的 roster，只要曾走過 NFS bootstrap，套用 `freeipa-identity` reconcile 就必定在第一個 gate 就 fail**——`pilot roster lint` 完全不會抓到（Go validator 本來就允許），只有真的跑 `ansible-playbook` 才會顯現。修法：把這兩個欄位加進 assert 的允許清單，使其與 Go-side schema 一致。 | pilot |
| 2026-07-30 | v1.5 | 修復真實 bug（使用者回報「`pilot edit` 裡新增的 user，`enabled` 欄位顯示 `false`，但 reconcile 之後卻登得進去」，兩台獨立 AlmaLinux 9 vm-target 上對活的 FreeIPA server 實測重現）：`freeipa-identity-apply.yml` 本身的 enable/disable 邏輯是對的——顯式 `enabled: false` 套用後 `ipa user-show --all --raw` 確認 `nsaccountlock: TRUE`，且 `kinit` 直接被 KDC 拒絕（`Client's credentials have been revoked`）；真正的 bug 在 `pilot edit` 的 roster manager：`internal/inventory/roster.go`'s `AppendRosterUser`（`rosterUserStub{Name, State}`）新增 user 時完全不寫 `enabled` 欄位，而 `cmd/pilot/cmd/edit_tui_roster.go` 的欄位清單畫面卻用 `rosterBoolDisplay`（缺欄位一律顯示 `false`）顯示這個欄位——但 playbook 對缺欄位的實際預設是 `item.enabled \| default(true)`（第 910、357 行）。結果：編輯畫面告訴使用者「這個帳號是 disabled」，reconcile 卻把它當 enabled 套用，activate 之後真的能 `kinit`/登入，兩邊完全對不上。連帶發現 `password.preserve_existing` 欄位有同一類 bug（顯示預設 `false`，playbook 實際預設 `true`，第 360 行）。修法：`AppendRosterUser`/`SimulateAddRosterUser` 新增 user 時明確寫入 `enabled: true`（比照既有 HBAC/sudo rule stub 建立時就明寫 `enabled: true` 的慣例），`enabled`/`password.preserve_existing` 兩處顯示欄位改用 `rosterBoolDisplayDefault(..., true)`，讓沒有這兩個欄位的既有/手改 roster 也能顯示與 playbook 一致的有效值。`go test ./internal/inventory/... ./cmd/pilot/cmd/...` 全綠(4 個既有無關失敗維持不變)。 | pilot |
| 2026-08-11 | v1.6 | Roster-schema-v2 migration 交付（spec.md 11-phase 實作全數完成）：schema v2 版本判定/驗證（`internal/inventory/roster_version.go`/`roster_validate.go`）、v1→v2 純 in-memory migration + semantic-equivalence fingerprint（`roster_migrate.go`）、mutation lock/backup/atomic write/rollback（`roster_migrate_file.go`）、`pilot roster migrate`/`pilot roster lint --upgrade`、TUI/MCP/`pilot deploy`/`pilot reconcile` preflight 全面自動升級（`EnsureRosterCurrent`）、netgroups 首次成為 first-class schema 物件（`roster_netgroup.go` + `freeipa-identity-apply.yml` 的 create/reconcile-membership/authoritative-prune/delete-absent 五種成員型別）、hostgroup 巢狀 membership 從完全未 reconcile 變成 authoritative（`membership.hostgroups`，本檔新增 §8 §6/§8 前身 issue，見 C19）、NFS export selector 新增 hostgroup/netgroup 型別（`@value` 渲染，`freeipa-nfs-exports.j2`）、ansible-vault 加密 roster 的 migration 支援（真實 `ansible-vault` binary，never 落地 plaintext temp file）。本檔新增 C19–C24（netgroup 五種 membership 型別 + hostgroup 巢狀 membership），與既有 C1–C18 一起在 `freeipa-server` vm-target 上依序套用 legacy/canonical v1/schema-v2 三份 fixture 後實跑 24/24 PASS；另外實測 netgroup authoritative pruning（手動加一個 roster 未宣告的 member、重新 apply 後確認被移除，見 §7.1a）。**兩個非顯而易見的真實 gotcha，皆已對活體 FreeIPA server 查證、非假設**：(1) `ipa netgroup-show --all` 的成員欄位標籤是單數且不一致——`Member User:`/`Member Group:`/`Member Host:`/`Member Hostgroup:`（均單數）但 `Member netgroups:`（小寫、複數），跟其他物件類型的慣例（如 `group-show` 的 `Member users:`，複數）都不一樣；(2) 同一組成員在底層 LDAP 完全是另一套屬性名稱——netgroup 的 user 與 group 成員共用 `memberUser`、host 與 hostgroup 成員共用 `memberHost`、nested netgroup 走一般的 `member`（不是 `memberGroup`/`memberHostgroup`/`memberNetgroup`），且 netgroup-to-netgroup 的 DN 一律是不可預測的 `ipaUniqueID=<uuid>`（不像其他物件類型有穩定的 `cn=` 形式）。netgroup 巢狀 cycle 偵測刻意只留在 Go 層（`pilot roster lint`），未在 Ansible 重複實作，理由與已知限制見 §5。`go test ./...`（1626 tests）、`ansible-playbook --syntax-check`、`go vet`、`gofmt`、`-race` 全綠。 | pilot |
| 2026-08-21 | v1.7 | 新增 `pilot roster remove-user`/`remove-group`（見 §9），roster-local「撤銷從未套用過的誤增紀錄」，非 FreeIPA 撤權。修復兩個既有 Go validator 缺口：`checkSudo` 從未驗證 `subjects.users` 是否為已知使用者（`checkHBAC` 早就驗證同類 group 引用，唯獨 sudo 的 user 引用缺）、`nfs.servers[].shares[].ownership.group`/`acl.{access,default}.named_groups[].name` 完全零驗證（`internal/inventory/roster_validate.go` 新增 `checkNFS`）。新增 `internal/inventory/roster_references.go`（inbound-reference 掃描，區分 removable/blocked）、`roster_remove.go`（`Simulate/RemoveRosterUser/Group`，沿用既有 yaml.Node surgery + mutation lock 慣例）、`roster_vault.go` 新增 `DecryptRosterToTempFile`/`MutateEncryptedRosterFile`（沿用 `pilot roster migrate` 既有的 `ansible-vault` 呼叫，未另立第二套 vault 實作）。新增 `internal/freeipa` 套件（`ProbeUserHistory`/`ProbeGroupHistory`，讀 §9.2 兩支新 check playbook 的機器可讀 JSON 結果，fail-closed）。`freeipa-identity-apply.yml` 新增 group 歷史 marker 機制（§9.1）：每個套用成功的 `state: present` group 都會建立對應的 `pilot-internal-history-g-<sha256>` non-POSIX 空 marker group，`state: absent` 刪除真正的 group 前一定先確保 marker 存在，marker 永不被刪除——這是 FreeIPA 沒有 preserved-group 生命週期時，讓 `remove-group` 的「曾套用過永遠擋刪」保證在真正的 group 被刪除後依然成立的唯一機制。**刻意的範圍決策**：user 側的 `state: absent` **沒有**改成 FreeIPA `--preserve` 語意（`ipa user-del` 維持永久刪除不變）——評估後於本次交付明確放棄，理由與後果見 §9.1。`go test ./...`（1902 tests，含 `-race`）、`go vet`、`gofmt`、`make playbook-lint`（新增 `playbooks/check/*.yml` 進掃描範圍）全綠；真實 FreeIPA vm-target 驗證**尚未執行**，見 §9 開頭狀態列與 §9.5——這是本次交付明確承認、非隱藏的待辦。 | pilot |
| 2026-08-21 | v1.8 | 對 v1.7 交付的 `pilot roster remove-user`/`remove-group` + group 歷史 marker 機制完成真實 FreeIPA vm-target 驗證（拋棄式 AlmaLinux 9 `freeipa-remove-test`），spec.md §22.5/§22.8 全部 mandatory 場景（never-applied user/group、applied active user/group 拒絕、out-of-band preserved user 拒絕、FreeIPA 探測失敗 fail-closed、historical_marker 拒絕、marker 驗證失敗保護 `group-del` 不被執行）與額外的 `--cascade-references`/NFS `ownership.group` 場景皆 PASS，證據見 §9.6。過程中發現並修好 2 個真實 bug：(1) 既有、非本次新增碼的 ansible-core 2.19 相容性缺口——`freeipa-identity-apply.yml` 的「Select legacy admin settings」`set_fact` 在 `when` 判斷前就試圖 resolve 完全未定義的 `ipa_admin_password`，讓任何 schema-v2 canonical roster 的 apply 直接炸掉，此環境相容性缺口先前從未被本 spec 抓到；修法 `\| default('')`。(2) 本次新增碼的 check-mode 缺口——`playbooks/apply/tasks/freeipa-group-history-marker.yml` 的唯讀查詢任務在 `--check` 下被自動跳過導致誤判成「marker 存在」，以及其 postcondition assert 在依賴任務被 check-mode 跳過後仍無條件執行導致誤判「驗證失敗」；修法分別是 `check_mode: false`（讀取安全）與 `when:` 加 `and not ansible_check_mode`，與本檔 §7.2a（v1.1）記載的既有 bug 同類。§9.4 的 C25/C26 由候選升級為已實測（尚未併入 §2）。`make playbook-lint`、`go test ./...` 全綠。 | pilot |
| 2026-08-27 | v1.9 | v3.2 Identity & Credential Hardening 交付（`password_policies`/`credential_policies`/`security.privileged_identity`/`users[].authentication` 四個新 roster 欄位）對真實 FreeIPA vm-target（拋棄式 AlmaLinux 9 `freeipa-v32-test`）完成端對端驗證，見 §10：privileged_identity fail-before-write gate、password_policy 建立/修改/刪除、user auth types 建立、兩者的冪等性、`pilot identity drift`/`--repair-managed`、`freeipa-capability-probe.yml`、`pilot identity hygiene` 全數 PASS。過程中發現並修好 3 個本次交付新增碼的真實 bug（單元測試用的假資料自洽但假資料本身錯，只有對真的 server 跑才會露餡）：(1) `freeipa-identity-apply.yml` 的 `ipa pwpolicy-add/-mod/-del` 三個 `changed_when` 字串比對全部落空（這三個指令成功時的真實輸出裡根本沒有被比對的字串），改用 `rc == 0`；(2) `freeipa-access-drift-probe.yml` 的 `max_life_days`/`min_life_hours` 漏了秒→天/小時換算，導致任何真的套用成功、毫無 drift 的 policy 都被永遠誤報成 drift；(3) `internal/accessgrants/hygiene.go` 把純資訊性的 `max_age_unknown` finding 誤算進 SSH compliance 判定，任何有設定 `ssh.max_age`（report-only）的 policy 底下的使用者都會被誤判 `ssh_key_compliance: fail`，即使金鑰完全乾淨。三者詳細修法與 §10.4 候選 checklist row（C27–C29）見 §10。`go test ./...`、`go vet`、`gofmt`、`ansible-playbook --syntax-check`、`ansible-lint` 全綠。 | pilot |
| 2026-09-07 | v1.10 | 交付 `docs/superpowers/specs/2026-09-07-pilot-hbac-rule-deletion-spec.md` Phase 1（static HBAC rule 刪除生命週期）：`freeipa-identity-apply.yml` 新增 `ipa_hbac_rules_absent` 分流 + 單一 task 刪除（複用既有 `netgroup-del`/grant-HBAC-prune 的 `failed_when` 慣例，見 spec §6.2）+ check-mode preview debug 訊息 + `allow_all` Ansible 層防護；Go validator（`checkHBAC`）新增拒絕 `allow_all` + `state: absent` 的違規。新增永久 fixture rule `fixture-hbac-delete-target`。真實 vm-target 驗證見 §7.5、候選 row C30 見 §9.4：Case A（真實刪除）/Case B（冪等 no-op）/Case D（check-mode 預覽）/`allow_all` 防護皆 PASS；Case C（FreeIPA 因引用拒絕刪除）查證後認為此資料模型下不可重現，未執行，見 §7.5 說明。過程中順手修好兩個既有、與本功能無關的 pilot 缺陷：`vm-target run --sandbox` 的 `-e @~/...` vault 檔案路徑未展開 `~`（`expandHomeDir`，`TestExpandHomeDir` 鎖回歸）、canonical fixture 的硬編碼 IP 撞上新建 vm-target 的 DHCP 分配。`go test ./...`、`go vet`、`make playbook-lint`（此次修改的檔案部分；既有 `audit-log-forwarding-apply.yml` 的 duplicate-key 問題與本次改動無關，未修）全綠 | pilot |
| 2026-09-07 | v1.11 | 對真實 FreeIPA vm-target（新建拋棄式 `hbac-delete-verify`，與 v1.10 是不同 VM）完整重跑 v1.10 交付的 static HBAC rule 刪除生命週期：Case A/B/D/`allow_all` 數字與 v1.10 完全一致（無回歸）。**更正 v1.10 的誤診**：v1.10 記錄「Case C（FreeIPA 因引用拒絕刪除）在目前資料模型下不可重現」，這次找到真實建構方式——用 `ipa selinuxusermap-add --hbacrule=<rule>` 建一個引用該 HBAC rule 的 SELinux User Map，`ipa hbacrule-del` 就會真的拒絕（`stderr="... cannot be deleted because SELinux User Map ... requires it"`）；透過 roster `state: absent` 走完整 apply playbook 觸發同一場景，`failed_when` 判斷邏輯**零程式碼改動**就正確 fail closed（`ok=77 changed=0 failed=1`，rule 未被刪除，無其他物件受影響）。§7.5、規格檔 `2026-09-07-pilot-hbac-rule-deletion-spec.md`（v1.6）與 §18 驗收準則同步更新 | pilot |
| 2026-10-15 | v1.12 | Netgroup authoritative pruning SOP 步驟 1 原本是 `sudo ipa netgroup-add-member`：#72 之後主機上沒有殘留的 admin ticket，這行會失敗（`did not receive Kerberos credentials`，2026-10-15 對拋棄式 FreeIPA 4.13.4 vm-target 實測）。改成以 root 經 ldapi 的 SASL EXTERNAL 先查出 netgroup 的 `ipaUniqueID` DN 再 `ldapmodify` 加入 `uid=admin`；同一台 VM 上依序跑完步驟 1–3：步驟 2 `changed=1`（只有 "Remove stale netgroup direct user membership"），步驟 3 只剩 `fixture-v2-user-a` 與 `team-fixture-v2`。另外 C1–C24 都經 ldapi 讀取，現在一律以 root 執行（`spec.NeedsBecome`，PR #89） | pilot |
| 2026-10-15 | v1.13 | 修正密碼重設條件（`freeipa-identity-apply.yml`）：原條件 `force_password or needs_reset` 讓 `force_change: true` 的使用者每次 apply 都被重設（含已自行改過密碼者，§7.4 自 `b425fb4`（2026-07-17）起不再成立）、還沒完成首次改密碼的使用者也每次被重設，且完全沒讀 `preserve_existing`。改依 `freeipa-config.md` §6.4：沒有 Kerberos key 時初始化；`preserve_existing: false` 才重設，使用者還在上次重設的密碼時不重複；`user-show` 失敗時 fail closed；`force_change`/`preserve_existing` 必須是 boolean（playbook gate 與 Go validator）。`maxlife=0` 時自行改密碼後沒有 `krbPasswordExpiration`，舊條件也會每輪重設。真實 `user-show` 擷取存為 fixture，新增 `freeipa_identity_password_regression_test.go`；candidate `edc840f` 在拋棄式 vm-target 實跑 PASS（R0–R8，`docs/evidence/freeipa-identity/2026-10-15-edc840f.md`）；2026-10-16 合併 main（私有 Kerberos cache 的 block）後，candidate `d24a31c` 重跑 R0–R8，結果相同（`docs/evidence/freeipa-identity/2026-10-16-d24a31c.md`）。main 的 netgroup SOP 變更先用了 v1.12，本項改為 v1.13 | pilot |
| 2026-10-15 | v1.14 | issue #102：`freeipa-identity-apply.yml` 不再把 `ipa` 失敗當成成功或「不存在」。`ipa passwd` 失敗時新的 gate 讓 run 失敗並列出使用者與 `ipa: ERROR:` 行（原本顯示 ok，帳號沒有密碼）；user/group/hostgroup/netgroup/HBAC/sudo 成員查詢失敗即失敗（原本讀成沒有成員，撤權被跳過）；刪除 group 前、canonical host、password policy、退役主機的 host／service 查詢只放行真實擷取的 not found／`Number of entries returned 0`（原本查詢出錯時 group 可能在沒有 history marker 的情況下被刪，退役主機的 unknown-service gate 被跳過而照樣 `host-del`）；HBAC lockdown rescue 的 rollback 依實際結果回報。新增 `freeipa_identity_ipa_failures_regression_test.go`（假 `ipa` 回放 FreeIPA 4.13.4 真實輸出）與 `failed_when: false` 白名單 lint；decommission 的 HBAC／sudo 引用查詢與 DNS 查詢另開 #104、#105。candidate `ae8f276`（接上合併 main 後的 #103）實跑 PASS（`docs/evidence/freeipa-identity/2026-10-16-ae8f276.md`） | pilot |
| 2026-10-15 | v1.15 | issue #104：host decommission 的 HBAC／sudo 直接引用查詢原本用 `hbacrule-find`／`sudorule-find --host=<fqdn>`，但這兩個指令沒有 host 篩選，`--host=` 被當成 `--hostcat`，永遠回 0 筆，檢查永遠 pass。改成 `--all --sizelimit=0` 列出全部規則，由 Go 端（`rulesNamingHost`）挑出 `Hosts:` 或 `External host:` 含該主機的規則；查詢失敗或結果被截斷時 run 失敗。Go 測試改用真實擷取的 ansible 輸出（`internal/decommission/providers/testdata/rule-references/`）。接上 #106 後，candidate `b27e3ab` 實跑 PASS（`docs/evidence/host-decommission/2026-10-16-b27e3ab.md`） | pilot |
| 2026-10-16 | v1.16 | 計畫文件 `2026-10-15-freeipa-go-ssh-reconcile.md` Phase −1 選做項與群組的延伸：`freeipa-identity-apply.yml` 在 `Ensure IPA users exist` 前以 `ipa user-find --pkey-only --sizelimit=0 --timelimit=0` 與 `--disabled=True` 讀出全部及停用的使用者，已存在的使用者跳過 `user-add`，已是宣告狀態的帳號跳過 `user-enable`／`-disable`；清單外的使用者照舊兩個呼叫都做。用 `--pkey-only` 是因為預設輸出含使用者可自行修改的姓名，含換行的姓名可偽造別人的 `Account disabled:` 行。查詢失敗或被截斷時失敗；`Gate: the user listings were parsed completely` 要求解析出的登入名數等於 FreeIPA 印出的筆數（例如輸出被翻成德文時失敗）。群組同樣以 `ipa group-find --pkey-only` 跳過已存在的 `group-add`（同樣的截斷檢查與筆數 gate）；`Look up canonical group direct membership` 已讀出的直接成員（`Member users:`／`Member groups:`，不含 indirect）不再 `group-add-member`，名冊列出的間接成員仍會加成直接成員。成員撤銷原本以大小寫敏感的差集計算：名冊寫 `team-Child`、FreeIPA 存的是 `team-child` 時，每輪先移除再加回，配合上述跳過則加回被略過、成員關係消失（PR #119 review）。canonical group、legacy group、hostgroup、netgroup 與 sudo（hosts、hostgroups、users、groups）的撤銷改為兩邊都轉小寫後比較，與 HBAC 既有的作法一致；sudo 指令路徑大小寫敏感（實測 `/usr/bin/P0CaseCmd` 以小寫查不到），維持原樣。C9–C12 的驗收不變。新增 `freeipa_identity_user_listing_regression_test.go`、`freeipa_identity_group_noop_regression_test.go`、`freeipa_identity_membership_case_regression_test.go`，fixture 為 FreeIPA 4.13.4 真實擷取（含德文輸出）；`freeipa-cli-options.txt` 補 `user-find`、`group-find` | pilot |
| 2026-10-27 | v1.17 | issue #105：host decommission 的兩個 `ipa dnsrecord-show` 查詢（decommission verify 的 `host_dns` 與 host-del 前的 surgical delete 檢查）原本是 `failed_when: false`，任何錯誤都被當成「沒有紀錄」：roster 宣告的 A record 不會被刪（host-del 不帶 `--updatedns`），run 回報成功，HD10 也 pass。現在只放行 FreeIPA 4.13.4 真實擷取、證明沒有紀錄的三種結果（皆 exit 2）：`<name>: DNS resource record not found`、`<zone>.: DNS zone not found`、`DNS is not configured`（`freeipa_setup_dns: false` 的 server，退役仍可進行），其他錯誤（例如 `did not receive Kerberos credentials`、`[Errno 111] Connection refused`）讓 run 失敗。`freeipa_identity_ipa_failures_regression_test.go` 新增兩組假 `ipa` 回放測試，`failed_when: false` 白名單移除這兩個 task；新增全 repo lint `TestRegression_DNSRecordQueriesFailOnErrors`（freeipa-dns、internal-endpoint 尚未修正的 DNS 查詢列在白名單並寫明原因） | pilot |
| 2026-10-28 | v1.18 | issue #155：`freeipa-identity-apply.yml` 的「Ensure canonical host DNS A records exist」在沒有整合 DNS 的 server 上讓整個 apply 失敗（`ipa dnsrecord-add` 回 rc 2、stderr `ipa: ERROR: DNS is not configured`，`failed_when` 只放行 `already exists`／`no modifications to be performed`）。現在依 server 實際輸出（rc 2 且 stderr 整行符合 `(?m)^ipa: ERROR: DNS is not configured$`）略過該主機的 A record，並由新的 report task 印出略過的主機數與名稱；zone not found（rc 2、不同訊息）、沒有 Kerberos ticket（rc 1）、API 連線失敗（rc 1）仍然失敗，沒有 `failed_when: false`。同一個 task 的 `changed_when` 找的 `Added record` 在真實輸出裡不存在（成功時 stdout 是 `Record name:`／`A record:`，rc 0），新增的 A record 一直回報 ok；改為 rc 0 即 changed。重複登錄的真實輸出是 rc 1、`ipa: ERROR: no modifications to be performed`，從未擷取到的 `already exists` 比對移除。所有 Expected 與 C1–C24 不變（第 13 列是 canonical-hbac 的 LDAP 讀取，不受影響），§5 新增沒有整合 DNS 的 server 的行為說明。`ipa dnsrecord-add` 真實輸出（FreeIPA 4.13.4，成功／重複／zone not found／無 ticket／API 無法連線／DNS 未設定）存為 `internal/spec/testdata/freeipa-ipa-cli/dnsrecord-add-*`，新增 `freeipa_identity_host_dns_regression_test.go`（假 `ipa` 回放，含 check mode 與無 hosts）。candidate `93426ac`（tree `b6dac95`）在有／沒有整合 DNS 的兩台全新 vm-target 實跑：`--check --diff`、apply、verify、`changed=0` 重跑與 `--tags hosts`／`C13` 皆 PASS（[evidence](../evidence/freeipa-identity/2026-10-28-93426ac.md)） | pilot |
| 2026-10-29 | v1.19 | issue #179：`pilot identity drift`、`pilot access drift`、`pilot access health` 共用的 `playbooks/check/freeipa-access-drift-probe.yml` 只從名冊讀 FreeIPA admin 密碼，名冊的 `freeipa.admin.password` 是 `'{{ ipa_admin_password }}'` 或沒有這個 key 時，即使 vault 有 `ipa_admin_password` 也失敗（apply 是 vault 優先）。probe 改成 vault 優先、名冊為後備（vault 有值就用它；沒有時才在 block/rescue 裡讀名冊，無法展開的模板視為沒有；vault 值本身是會報錯的模板時，第一個 `set_fact` 也在 block/rescue 裡，視為沒有，不再以被 `no_log` 遮住的失敗結束），並在 kinit 之前以不套 `no_log`、固定訊息的 gate（`tags: [always]`）要求至少 8 個字元，訊息同時指名 vault `ipa_admin_password` 與名冊 `freeipa.admin.password`，不含任何密碼。三個指令新增 `--vars-file`，預設載入 `<--inventory 目錄>/.vault/main.yaml`（存在才載入），以 `-e @file` 放在 params 檔之前傳給 probe（vault 不能覆蓋 `freeipa_roster_file`/`pilot_drift_*`/`target_group`），pilot 不讀它的內容；明確指定的 `--vars-file` 不存在、是目錄或加密卻沒有 `--vault-password-file` 時在 probe 之前報錯，自動偵測的預設 vault 若加密又沒有 `--vault-password-file` 則略過並在 stderr 印一行說明（不讓原本可用的名冊明文密碼流程失敗）；`--vault-password-file` 只有一個，同時解開名冊與 vars 檔。vars 檔整份載入，其中的 `freeipa_domain`/`freeipa_realm` 也會影響 probe 的 realm（與 apply 一致）。probe 失敗的訊息改為只取 ansible 的失敗訊息（`fatal:` 的 `msg` 加 task 名稱、no_log 的結果標示為被遮蔽、無 fatal 時取 `[ERROR]` 第一行，rescue 掉的失敗不算；v1.20 起不再轉貼 `msg`/`[ERROR]` 的文字，改為固定詞彙），不再轉貼 ansible 原始輸出：stderr 只有 `Invalid characters were found in group names` 這類警告而 gate 訊息在 stdout，原本操作者看到的是警告；vars 檔不是合法 YAML 時 ansible 會印出出錯的原始行（可能含密碼），現在只回報無法解析的檔案位置。`pilot access health` 仍把 probe 失敗報成 `unknown`，並多印 `probe_error`（單行、限長）。範圍只限 drift probe：capability probe、ever-applied 檢查、`--repair-managed` 的 reconcile 步驟與 `pilot roster remove-*` 仍只讀名冊。回歸測試：`internal/spec/freeipa_access_drift_probe_admin_password_regression_test.go`（真實 ansible-playbook + fake kinit）、`internal/accessgrants/drift_probe_real_ansible_test.go` 與 `internal/accessgrants/probe_failure_test.go`（真實 ansible 的失敗訊息與洩漏矩陣，以及從真實擷取的 stdout/stderr 重播的 fixture）、`cmd/pilot/cmd/drift_probe_real_ansible_cli_test.go`（三個指令的輸出）、`cmd/pilot/cmd/drift_vault_cli_test.go`，其中 spec 的 probe 測試、`drift_probe_real_ansible_test.go` 與 `drift_probe_real_ansible_cli_test.go` 納入 `make identity-secret-test`；已對 vm-target 上真實的 FreeIPA 實跑（candidate `5075282c`：vault 引用、名冊沒有密碼、加密 vault、`--vars-file`、兩個來源都沒有、損壞的 vault、vault 裡誤設 `ansible_connection: "{{ ipa_admin_password }}"` 的樣板洩漏案例〔`ab3d5334` 會把密碼印到錯誤訊息，`5075282c` 不會〕等情況，`access drift`、`access health` 同樣驗證，輸出都不含密碼；未涵蓋 drift 為正的情況與 `--repair-managed`），見 [docs/evidence/freeipa-identity/2026-10-30-5075282.md](../evidence/freeipa-identity/2026-10-30-5075282.md)。 | pilot |
| 2026-10-30 | v1.20 | issue #179 review（P2）：probe 失敗訊息不再轉貼 ansible 的 `fatal:` `msg` 或 `[ERROR]` 第一行。pilot 不讀 vault，無法知道哪些字串是密碼，而 ansible 會把任何 vault key 展開進任何訊息：vault 裡有 `ansible_connection: "{{ ipa_admin_password }}"` 時，ansible 回報 `the connection plugin '<密碼>' was not found`，`ansible_python_interpreter`、`ansible_host`（ssh 的 `Could not resolve hostname <密碼>`）也一樣；原本的密碼 key 樣式過濾（`redactSecretish`）擋不住句子裡的值，`pilot identity drift`/`pilot access drift` 的 stderr（rc 1）與 `pilot access health --format json` 的 `probe_error`（rc 0）因此帶出密碼（main `d013ed95` 對同樣輸入沒有這個洩漏）。改為只輸出 pilot 自己的文字：probe playbook 的固定 gate 訊息（`knownProbeMessages`，辨識後輸出 pilot 的那一份）、固定失敗類別詞彙（`failureClasses`：Connection refused/timed out、Could not resolve hostname、Permission denied、Host key verification failed、不存在的 connection plugin 或 interpreter、加密檔需要密碼／解密失敗、指令非 0、樣板無法展開，值不顯示）、解析錯誤的固定文字加 `Origin:` 位置，其餘一律是 `details withheld: ...` 固定句；`[ERROR]` 第一行與 `UNREACHABLE` 同樣處理；task 名稱只在屬於 probe 自己的 task（`probeTaskNames`）時顯示。缺密碼 gate（同時指名 `ipa_admin_password` 與 `freeipa.admin.password`）、YAML 解析錯誤位置、no_log 標示與 600 字元上限不變。回歸測試：`internal/accessgrants/probe_failure_test.go`（真實擷取 `vault_connection_template`/`vault_interpreter_template`/`vault_ssh_host_template`、放行與 withheld 兩種案例、`TestProbeMessagesMatchThePlaybook`/`TestProbeTaskNamesCoverThePlaybook` 對 playbook 雙向鎖住兩份清單）、`internal/accessgrants/drift_probe_real_ansible_test.go::TestRegression_IdentitySecretDriftProbeNeverEchoesExpandedVaultValues`、`cmd/pilot/cmd/drift_probe_real_ansible_cli_test.go::TestIdentitySecretDriftCommandsNeverEchoExpandedVaultValues`（真實 ansible，`identity drift`、`access drift`、`access health`、`access health --format json`，含有效 vault 與缺密碼的對照），後兩者都在 `make identity-secret-test` 內。範圍：只改 drift probe 的失敗訊息；capability probe 與 ever-applied 檢查（`internal/freeipa/probe.go`、`capabilities.go`）仍把 ansible 的 stderr 原樣放進錯誤，但它們不載入 vault vars 檔（main 上就是如此，本 PR 未改）。 | pilot |
| 2026-10-31 | v1.21 | 文件修正，不改 checklist row、playbook 或 fixture，未重跑目標環境：§0 的自動升級目標由 v2 改為目前的 v3（`EnsureRosterCurrent` 一律升到 `CurrentRosterSchemaVersion`，`internal/inventory/roster_version.go`）；§1.6 `schema_version` 的接受值由 `1`/`2` 改為 `1`/`2`/`3`（與 `freeipa-identity-apply.yml` 的 `schema_version | int in [1, 2, 3]` gate 一致），巢狀 hostgroup 與 `netgroups` 註明 v3 同樣支援（netgroup gate 為 `>= 2`）。§0 的「v1.6 已交付 1 與 2」與 §2 的 v1.6 基線維持原樣：那是當時實跑的範圍。範例名冊升為 v3 見 `docs/runbooks/freeipa-identity.md` v1.6 | pilot |
| 2026-10-31 | v1.22 | issue #178 Phase 1（users/groups 的唯讀比對，PR #204，尚未關閉該 issue）：`pilot identity drift` 新增 opt-in `--include-users-groups` 與 `--exit-code`；`freeipa-identity-apply.yml` 的 users/groups 正規化抽到 `playbooks/apply/tasks/freeipa-identity-normalize-users-groups.yml`，apply 與 drift probe 載入同一份（apply 行為不變：`pilot_identity_normalize_credentials` 預設 true；probe 設 false，密碼欄位根本不產生也不展開模板）。**輸出契約變更（對所有 `pilot identity drift` 使用者，不論有沒有旗標）**：(1) `--format json` 由 `{"Items": [...]}`（沒有 drift 時是 `null`）改為 v1 envelope `{"schema_version": 1, "complete": false, "covered": [...], "uncovered": [...], "items": [{"category","name","action","detail"}]}`，`items` 排序且空時是 `[]`，`complete` 在 phase 1 一律 false；用到舊 `Items` 的腳本要改讀 `items`（repo 內沒有其他讀取者）；(2) table 輸出多一行 `partial coverage; not inspected: [...]`，空報告的訊息改為 `no drift found within inspected scope`，每列多一欄 `action=`；(3) `--exit-code`（新）：0 完整涵蓋且乾淨（phase 1 不會發生）、1 錯誤、2 有可執行的 drift（任何 action 不是 `report`，含 `manual`）、3 只有 report-only 或涵蓋不完整。沒有旗標時行為與以前相同（有 drift 也回傳 0）。`--repair-managed` 的輸出與 `--format json` 的組合維持原狀（仍印出 apply 的 stdout），只拒絕與兩個新旗標併用。**比對語意**：SSH 公鑰以 FreeIPA 自己的正規化（`ipapython.ssh.SSHPublicKey(...).openssh()`，也就是 apply 的 `ipa user-mod --sshpubkey` 經過的 `normalize_sshpubkey`）後整串比對——options、type、blob、comment 都算，所以只改 comment 或只改 options 都是 apply 會 `Modified user` 的差異；只對 roster 有管理 `ssh_keys` 的使用者解析金鑰（未管理的使用者帶 options 的金鑰不再讓整個 observer 失敗）；輸出只有雜湊與數量。`email` 沒有 `@` 時補上 `config_show` 的 `ipadefaultemaildomain`（FreeIPA 的做法），否則 `email: alice` 會成為永遠不收斂的 `user_attribute`。preserved 使用者（`user-del --preserve`，`user_find` 預設看不到）另以 `user_find(preserved=True, pkey_only=True)` 讀取：roster `state: absent` 且為 preserved 回報 `user_should_be_absent`/`delete`（apply 會永久刪除）；roster `present` 且為 preserved 回報 `user_preserved`/`manual`（apply 無法建立，`group-add-member` 會失敗；需人工還原或刪除）；roster 沒有的 preserved 使用者是 report-only。Pilot 自己的 `pilot-internal-history-g-<sha256>` 歷史 marker group 不再被列為 `group_unexpected`。動作詞彙：create、delete、update、add_member、remove_member（apply 會做）、manual（apply 會失敗，需人工處理）、report（apply 不會碰）。**失敗回報**：observer 只印一個固定的錯誤類別（`bad_input`、`ipalib_unavailable`、`desired_key_invalid`、`kerberos`、`rpc_failed`、`incomplete_search`、`account_state_missing`、`invalid_response`），每個類別對應 probe 的一個 gate 與 `internal/accessgrants/probe_failure.go` 的一則固定訊息，其餘是 `unclassified`；不轉貼任何例外文字。observer 的 task 與 kinit 同樣是 `run_once`（多台 target 時 host 2 沒有 ticket），tag 與 kinit 相同（`identity`、`drift`）。**驗證**：`internal/accessgrants/identity_objects_probe_real_test.go`、`cmd/pilot/cmd/identity_drift_objects_cli_test.go`、`internal/spec/identity_drift_normalization_test.go` 以真實 `ansible-playbook`、真實 probe 與 observer 對 FreeIPA 4.13.4 擷取的回應（fake `ipalib`，見 `internal/accessgrants/fakeipatest`）執行，`make identity-secret-test`（`PILOT_REQUIRE_CONTAINER_TESTS=1`）會跑並在缺 Ansible 時失敗而非 skip；`config_show` 與 preserved 搜尋（無 preserved 使用者、一位 preserved 使用者）的回應已在真實 FreeIPA 4.13.4 vm-target 實機擷取（2026-10-31；`internal/freeiparpc/testdata/config-show`、`user-find-preserved-one`，無 preserved 使用者的回應與既有的 `user-find-no-match` 逐位元相同），不再有任何建構出來的回應；SSH 公鑰正規化的測試替身（`ipapython.ssh` 模型）以同一台 server 上真實 `SSHPublicKey(k).openssh()` 對 18 個輸入（含 3 個真實拒絕）的輸出釘住，替身與實機有任何差異測試即失敗（見該 package 的 README）。真實 FreeIPA vm-target 驗收由獨立的 evidence record 記錄。 | pilot |
| 2026-10-31 | v1.23 | issue #214：不改 checklist row 或 Expected。授權變更後 `freeipa-identity-apply.yml` 對 enrolled clients 只做 `sss_cache -E`，但 `-E` 只讓 client 已有的 sudo 規則過期，新套用的規則（新規則、主機加進規則引用的 hostgroup；使用者加進 client 已快取的規則 `-E` 就夠）要等 SSSD 的 smart／full refresh 或重啟才出現，`sudo -n` 因此在 reconcile 後仍用舊規則。refresh task 改為每台 client 執行 `sss_cache -E`、重啟 SSSD 並等到 client 自己的 `sudoLastFullRefreshTime` 變成重啟前沒有的新值、且晚於重啟完成的那一秒（每台上限 60 秒；舊 SSSD 實例在重啟當秒寫入的值與時鐘往回調後比重啟新的舊值都不算），未完成的 client 由新的 gate 以 `Authorization cache refresh PARTIAL` 列出且保留待更新狀態；`freeipa-client-apply.yml` 安裝 `ldb-tools` 讀這個 marker。Ubuntu 24.04／SSSD 2.9.4 與 AlmaLinux 9.8／SSSD 2.9.8 實跑（candidate `0770521`；先前的 `311af10` 紀錄測的是被取代的判斷規則），見 [evidence](../evidence/freeipa-identity-sudo-cache/2026-10-31-0770521.md)。FreeIPA server／replica 的 SSSD 不在這次更新範圍 | pilot |
| 2026-12-07 | v1.24 | issue #470:不改任何 checklist row 的 command 或 Expected。v1.23 的 refresh task 每台 client 只試一次:成為 root 逾時(Ansible 視為 unreachable,`until`/`retries` 不會重跑它)、或重啟後 60 秒內沒看到 `sudoLastFullRefreshTime`,都以 `Authorization cache refresh PARTIAL` 結束,要完整重跑才補得回,雖然前面的 FreeIPA 寫入已經成功。現在同一次 apply 內每台 client 有限次重試(`ipa_identity_sudo_refresh_attempts` 預設 3,範圍 1–10,1 等於舊行為;`ipa_identity_sudo_refresh_retry_delay` 預設 5 秒,範圍 0–60;兩者不是 inventory 輸入,與 `ipa_identity_sudo_refresh_timeout` 一樣只在 apply 讀取),已完成的 client 保留成功、不再連線,FreeIPA 寫入與使用者 reconcile 不重做。每一輪由同一份 helper 的 `plan` mode 依 Ansible 結果的結構(是否 unreachable、有沒有回傳碼、helper 的 JSON)分類:暫時性失敗再試;重啟之後刷新沒在時限內出現(`refresh-timeout`)時,下一輪以 `confirm` mode 只讀 marker(不再 `sss_cache -E`、不再重啟 SSSD),marker 已變成重啟前沒有、且晚於重啟那一秒的新值就算完成,沒有證據才整個重做;明確的拒絕(`sudo: a password is required`)、缺工具、`sss_cache -E` 或重啟失敗、helper 沒有輸出一律不重試,原始診斷保留。重啟被 helper 自己的逾時殺掉(`restart-timeout`)時 systemd 的 restart job 仍可能完成,所以它也走 `confirm` 而不是整個重做:helper 回報發出重啟的 CLOCK_MONOTONIC 微秒(`issued`),下一輪先以 `systemctl show` 證明發出之後有新的 SSSD instance 進入 active,marker 為新值且晚於它進入 active 的那一秒才算完成,證明不出新 instance 才整個重做(每台 client 的 task 上限同時由 `timeout + 30` 改為 `timeout + 45`)。全部 required client 驗證通過才算成功,否則保留 FreeIPA 變更與 journal 的待更新義務(不 ack),以 `Authorization cache refresh PARTIAL` 列出未完成的 client、嘗試次數與最後一次的原因。實作:`playbooks/apply/tasks/freeipa-identity-sudo-refresh-round.yml`(由 playbook 的 looped `include_tasks` 每輪執行一次)與 `playbooks/apply/files/freeipa-sssd-sudo-refresh.py` 的 `confirm`/`plan` mode;Go mixed engine 與 host decommission 執行同一支 playbook,沒有自己的刷新程式碼,所以同時涵蓋。同類:SSH 金鑰快取的 per-host 刷新有相同的單次嘗試形狀,不在這次修正,由 kjelly/pilot#526 追蹤。回歸測試:`internal/spec/freeipa_identity_sudo_refresh_retry_regression_test.go`(分類器對真實 ansible-core 2.19.2 結果形狀、每個 helper 原因碼被分類器讀到、`confirm` 只讀、以真實 ansible-playbook 加每台 client 一個假的 `sudo` 驗證的 AC1/AC2/AC3 情境)與全 repo lint `internal/spec/delegated_loop_retry_regression_test.go`。真實 ssh 路徑的結果形狀與 vm-target 實跑待 candidate 凍結後由 Root 產生,見 `docs/evidence/freeipa-identity-sudo-cache/LATEST.md` 與 `issue-470.md` | pilot |

## 9. `pilot roster remove-user` / `remove-group`（roster-local undo，非 FreeIPA 撤權）

> **狀態：已對真實 FreeIPA vm-target 實跑驗證**（2026-08-21，拋棄式
> AlmaLinux 9 `freeipa-remove-test` vm-target，native `ipa-server-install`，
> 完整證據見 §9.6）。spec.md §22.5/§22.8 列出的全部 mandatory 場景皆已
> 實測 PASS，過程中發現並修好 2 個真實 bug（1 個既有、非本次新增碼的
> ansible-core 2.19 相容性問題；1 個本次新增的 group-history-marker
> check-mode 缺口）——細節見 §9.6。§9.4 的 C25/C26 已從候選升級為真實
> 驗證過的 row（但尚未併入 §2 的 24-row `pilot verify` checklist，因為
> 那份 checklist 走的是既有 fixture 驅動的 `pilot spec --generate` 模型，
> 併入需要額外準備 marker fixture，留待下一輪一併處理，不影響本節證據
> 的有效性）。

### 9.1 這是什麼、不是什麼

`pilot roster remove-user <roster-file> <username>` / `pilot roster
remove-group <roster-file> <groupname>` 撤銷的是「roster 裡一筆從未套用
過 FreeIPA 的本地誤增紀錄」——操作者不小心加錯一行、roster 還沒 reconcile
過，想要撤銷這個本地編輯，而不是走 FreeIPA 撤權。

**這不是** `state: disabled` / `state: absent`（那兩者仍然是宣告式撤權，
由 `freeipa-identity-apply.yml` reconcile 落地，roster tombstone 永遠保
留）。一旦 FreeIPA 證明某 user/group 曾經進入過受管生命週期，這兩支指令
永遠拒絕硬刪除該筆 roster 紀錄——沒有 `--force` 逃生門。

**User 側刻意的範圍決策（spec.md §2.4/§11）**：`state: absent` 對 user
**沒有**改成 FreeIPA `--preserve` 語意，`ipa user-del <name>`（永久刪除）
維持現狀不變。這代表「一旦套用過就永遠擋得住誤刪」這個嚴格保證，只對
**從未 reconcile 過**的 roster 紀錄成立；一個使用者被 reconcile 後又被
`state: absent` 永久刪除，FreeIPA 就再也無法證明它的歷史存在，唯一剩下
的防線是本地 roster tombstone（`state: absent` 的紀錄本身永遠不會被
`remove-user` 接受，前提是這行 tombstone 沒被繞過 `pilot` 手改刪除）。

**Group 側則交付了 user 側沒有的機制**：FreeIPA 沒有對等於 preserved-user
的 preserved-group 生命週期，因此每個曾經 `state: present` 成功套用的
canonical group，`freeipa-identity-apply.yml` 現在都會額外建立一個
確定性、空的、non-POSIX 的歷史 marker group：

```
pilot-internal-history-g-<sha256(group 名稱)的小寫十六進位>
description: pilot.group-history/v1 name=<group 名稱>
```

`ipa group-del` 執行前一定先確認這個 marker 存在（不存在就先建立並驗證
postcondition），且這個 marker **永遠不會被 pilot 刪除**——即使之後
`state: absent` 把真正的 group 刪掉，marker 依然留著，讓
`remove-group` 的 FreeIPA 探測永遠能證明「這個名字曾經套用過」。手動刪除
`pilot-internal-history-g-*` 物件，等同於手動永久刪除一個 preserved
user——會讓這個嚴格保證失效，責任在操作者，不在 `pilot`。

### 9.2 新增的兩支唯讀探測 playbook

- `playbooks/check/freeipa-identity-user-ever-applied.yml`——`ipa
  user-show <name>` 存在（active 或 preserved）→ `ever_applied: true`；
  `not found` → `false`；任何其他錯誤（認證/網路/未知）一律 fail closed，
  絕不當成 `false`。
- `playbooks/check/freeipa-identity-group-ever-applied.yml`——同時查
  `ipa group-show <name>` 與 `ipa group-show pilot-internal-history-g-
  <hash>`，兩者任一存在即 `ever_applied: true`
  （`active_with_marker`/`active_without_marker`/`historical_marker`），
  兩者皆不存在才是 `not_found`。Marker 存在但 description 對不上預期值
  視為 marker 名稱碰撞/毀損，同樣 fail closed。

兩者都是純讀取，不會對 FreeIPA 做任何寫入；結果寫成 controller 端一支
mode 0600 的暫存 JSON 檔（`internal/freeipa` 讀完即刪），從不印出密碼或
roster 明文。

### 9.3 CLI 用法

```bash
pilot roster remove-user  <roster-file> <username>  -i inventory.yml [--vault-password-file <file>] [--dry-run] [--cascade-references]
pilot roster remove-group <roster-file> <groupname> -i inventory.yml [--vault-password-file <file>] [--dry-run] [--cascade-references]
```

執行順序（spec.md §16）：本地讀取檢查（唯一匹配、非 `state: absent`、
收集本地引用）→ 無 `--cascade-references` 且有引用就在此停下，完全不打
FreeIPA → FreeIPA 歷史探測（§9.2 的 playbook）→ ever_applied=true 或探測
失敗一律拒絕，roster bytes 不變 → 候選 roster 完整跑過
`inventory.ValidateRoster` → `--dry-run` 在此停下 → 落盤前對同一份
plaintext 再探測一次（TOCTOU 緩解）→ 用既有的 roster mutation lock +
yaml.Node surgery 寫入。加密 roster（`--vault-password-file`）全程走
`inventory.DecryptRosterToTempFile`/`MutateEncryptedRosterFile`，沿用
`pilot roster migrate` 既有的 `ansible-vault` 呼叫方式，從不把明文寫進
可預測的檔名，失敗一律讓原始加密檔完全不動。

`--cascade-references` 只會移除明確可 cascade 的直接引用（membership 清單
成員），絕不因此連鎖刪除變空的 HBAC/sudo 規則、NFS 分享等其他資源；一個
必要的純量引用（例如 NFS 分享的 `ownership.group`）永遠擋下移除，即使加
了 `--cascade-references` 也一樣，必須先手動改掉那個引用。

### 9.4 候選 checklist row（已實測，尚未併入 §2）

| 候選 ID | Category | Check | Expected | Command | 實測結果 |
|---------|----------|-------|----------|---------|---------|
| C25 | group-history-marker | canonical `state: present` group 對應的 `pilot-internal-history-g-<hash>` marker 存在、為 non-POSIX、且 description 與 group 名稱吻合 | ~pilot.group-history/v1 | `ipa group-show pilot-internal-history-g-<sha256("<group 名稱>")的小寫十六進位> --all --raw` | PASS——`team-applied-active` 對應 marker `pilot-internal-history-g-4ea471ef...c5a239e`，`Description: pilot.group-history/v1 name=team-applied-active`，無 `GID` 欄位（確認 non-POSIX），見 §9.6 |
| C26 | group-history-marker | 對某個 canonical group 執行 `state: absent` 並 reconcile 後，實際 group 已刪除、marker 依然存在 | 0 / 0 | 先確認 `ipa group-show <group>` 回傳非 0（已刪除），再確認 marker 的 `ipa group-show` 回傳 0（仍存在）| PASS——`team-deleted-marker` 刪除後 `ipa group-show team-deleted-marker` 回傳 `group not found`，其 marker `pilot-internal-history-g-b80be136...4c015bfd557` 仍可查得，見 §9.6 |
| C30 | hbac-rule-deletion | 對 `hbac.rules[]` 裡某條 rule 設 `state: absent` 並 reconcile 後，該 rule 真的從 FreeIPA 消失，且 roster 仍保留該筆宣告 | non-zero rc / not found | `ipa hbacrule-show <rule>` | PASS——`fixture-hbac-delete-target`：apply 前 `rc=0`（存在），apply 後 `rc=2` `stderr="...: HBAC rule not found"`；重跑冪等（`changed=0`）；`--check` 模式下不執行、僅印出 preview 訊息，見 §7.5 |

> 這三列已在真實 vm-target 上跑過並截到真實輸出（§9.6／§7.5），可信度
> 等同 PASS-verified；尚未併入 §2 是因為那份 checklist 走既有 fixture
> 驅動的 `pilot spec --generate` 模型，C25/C26 需要額外準備一份 marker
> fixture、C30 需要 fixture roster 在「本來就 present」與「先前已被本
> 檔驗證流程刪除」兩態間切換，才能納入自動化 `pilot verify` 流程，留待
> 下一輪處理。

### 9.5 目前的證據等級

- `go test ./internal/inventory/... ./internal/freeipa/... ./cmd/...`（含
  本次新增的 roster reference/remove/probe/CLI 測試，`-race` 全綠）。
- `go vet ./...`、`gofmt -l`、`make playbook-lint`
  （`ansible-playbook --syntax-check` 涵蓋新增的 `playbooks/check/*.yml`
  ——Makefile 的 glob 已從只掃 `playbooks/apply` + `playbooks/verify`
  擴大納入 `playbooks/check`）全綠；唯一既有失敗
  （`audit-log-forwarding-apply.yml` 的 duplicate `register` key）與本次
  交付無關，是既有已知技術債。
- 加密 roster 的端對端測試使用真實 `ansible-vault` binary（never mock），
  涵蓋 `remove-user`/`remove-group` 成功路徑與 `MutateEncryptedRosterFile`
  的失敗回滾路徑。
- FreeIPA 探測本身（`internal/freeipa`）用可注入的 fake runner 覆蓋了
  spec.md §20.3 列出的每個 parser 情境（schema 版本不符、kind 不符、
  name 不符、不可能的 ever_applied/freeipa_state 組合、結果檔遺失、JSON
  損毀、Ansible 非 0 結束碼）；CLI 層（`cmd/pilot/cmd`）用同一種 fake
  runner 覆蓋了 dry-run、cascade 有/無、applied 拒絕、`state: absent`
  拒絕、探測失敗拒絕、NFS ownership.group 永遠擋下等場景。
- spec.md §22.5/§22.8 要求的「對一台真的 FreeIPA server 跑」場景——group
  的 `present → marker → state: absent → 實際 group 消失 → marker 留存`
  完整生命週期，以及 marker 建立失敗時 `group-del` 確實不會被執行
  （§4.8 的 fail-closed 順序）——**已於 2026-08-21 對真實 vm-target 實測
  完成**，見 §9.6。

### 9.6 真實 FreeIPA vm-target 證據（2026-08-21）

拋棄式 vm-target：`freeipa-remove-test`（AlmaLinux 9，`pilot vm-target up
--base-image almalinux-9 --disk 30 --memory 4096`），native
`ipa-server-install` 透過 `playbooks/apply/freeipa-server-apply.yml` 套用
（`ok=35 changed=13 failed=0`），domain `ipa.pilot.internal`。所有
`ansible-playbook` 呼叫皆直接在本機執行（`--sandbox` 預設的
`geerlingguy/docker-ubuntu2204-ansible:latest` image 缺 `ssh` binary，
本環境無法使用，改用本機既有的 ansible-core 2.19.2 + 所需 collections
直接跑，不影響證據有效性——這是環境限制，非 pilot 本身的缺陷）。

**過程中發現並修好 2 個真實 bug**（皆已寫回 repo，`make playbook-lint`
與 `go test ./...` 全綠）：

1. **既有 bug，非本次新增碼**：ansible-core 2.19 對 `ansible.builtin.set_fact`
   的參數採更嚴格的即時 templating——`playbooks/apply/freeipa-identity-apply.yml`
   的「Select legacy admin settings」任務 `identity_admin_password: "{{
   ipa_admin_password }}"`，即使 `when: freeipa_roster.schema_version is
   not defined` 對 schema-v2 roster 評估為 false，仍會在 `when` 判斷前
   就試圖 resolve `ipa_admin_password`（一個完全未定義的變數名稱，非僅
   缺欄位），直接讓**任何** schema-v2 canonical roster 的 apply 在這個
   既有任務就整個炸掉。這代表 v1.6 changelog 宣稱的「24/24 PASS」評測
   時所用的 ansible-core 版本，行為與本環境的 2.19.2 不同——是一個先前
   從未被本 spec 抓到的環境相容性缺口。修法：`| default('')`（第 587
   行），與 v1.1 changelog 記載的既有 `| default(...)` 慣例一致；因為
   canonical 路徑本來就用另一個 `identity_admin_password`（第 423 行，
   `when: freeipa_roster.schema_version is defined`），legacy 路徑改成
   空字串不影響任何真實行為，只讓它在被跳過時不再提前炸掉。

2. **本次新增碼的 bug**：`playbooks/apply/tasks/freeipa-group-history-marker.yml`
   有兩個 check-mode 缺口，導致 `--check --diff` dry-run 對一台全新
   host 一律誤判：
   - 「Inspect Pilot group history marker」（`ansible.builtin.command`
     查 `ipa group-show <marker>`）在 `--check` 下被 Ansible 自動跳過
     （`command`/`shell` 本來就不支援 check mode），但被跳過的結果卻讓
     後續分類邏輯把 `rc` 當成 `0`（等同「marker 存在」），對一個從未
     套用過的全新 group 產生假的「marker 碰撞」錯誤。修法：加
     `check_mode: false`（這是純讀取查詢，跟現有 `freeipa-ca-trust.yml`
     的同類任務一樣，安全地在 check mode 下也真的執行）。
   - 「Fail closed if the newly-created marker does not verify」這個
     `assert` 任務，即使前面「Create」「Re-query」兩個真正會 mutate/
     查詢的任務都因 check mode 正確跳過了，`assert` 本身仍然無條件
     執行，對著未定義的查詢結果評估，把一個「本來就還沒建立」的
     postcondition 誤判成「驗證失敗」。修法：`when:` 加上
     `and not ansible_check_mode`。這與本檔 §7.2a（v1.1）記載的
     「accumulator fact 在 check mode 下未被設過」是同一個 bug 類別，
     只是這次是 assert 本身而非它引用的 fact。

**Scenario 1 — 從未套用過的 user（`never-applied-user`）**

```
$ pilot roster remove-user cli-roster.yaml never-applied-user -i cli-inventory.yaml --dry-run
Would remove roster-only user "never-applied-user".
FreeIPA history check: not found.
References removed: 0.

$ pilot roster remove-user cli-roster.yaml never-applied-user -i cli-inventory.yaml
Removed roster-only user "never-applied-user".
FreeIPA history check: not found.
References removed: 0.

$ ipa user-show never-applied-user
ipa: ERROR: never-applied-user: user not found
```

PASS：roster 移除、FreeIPA 從未被寫入。

**Scenario 2 — 已套用的 active user（`applied-active-user`）**

```
$ pilot roster remove-user cli-roster.yaml applied-active-user -i cli-inventory.yaml
refusing to remove roster user "applied-active-user":
FreeIPA reports an active or preserved user with this name.
```

PASS：拒絕，roster bytes 逐 byte 相同（`diff` 確認）。

**Scenario 3 — out-of-band preserved user（`drift-preserved-user`）**

```
# 不透過 pilot，直接手動：
$ ipa user-del drift-preserved-user --preserve
Preserved user "drift-preserved-user"
$ ipa user-show drift-preserved-user --all | grep -i preserved
  Preserved user: True

$ pilot roster remove-user cli-roster.yaml drift-preserved-user -i cli-inventory.yaml
refusing to remove roster user "drift-preserved-user":
FreeIPA reports an active or preserved user with this name.
```

PASS：roster 上這個 user 的 `state` 全程仍是 `present`（模擬「roster
忘記更新、FreeIPA 側已飄移」的情境），probe 正確靠 FreeIPA 本身而非
roster 本地欄位判斷，拒絕、roster bytes 不變。

**Scenario 4 — FreeIPA 探測失敗（錯誤的 Kerberos 密碼）**

```
$ pilot roster remove-user cli-roster-badpass.yaml applied-active-user -i cli-inventory.yaml
refusing to remove roster user "applied-active-user":
unable to prove that the user has never been applied to FreeIPA.

FreeIPA probe failed: ... probe playbook freeipa-identity-user-ever-applied.yml exited 2: ...
No roster bytes were changed.
```

PASS：kinit 失敗（密碼故意打錯）→ ansible-playbook 非 0 結束碼 → 一律
fail closed，never 誤判成 not_found；roster bytes 不變。

**Scenario 5 — 從未套用過的 group（`team-never-applied`）**

```
$ ipa group-show team-never-applied
ipa: ERROR: team-never-applied: group not found
$ ipa group-show pilot-internal-history-g-c9274ae9...5514a5969
ipa: ERROR: ...: group not found

$ pilot roster remove-group cli-roster.yaml team-never-applied -i cli-inventory.yaml
Removed roster-only group "team-never-applied".
FreeIPA history check: not found.
References removed: 0.
```

PASS：實際 group 與 marker 事前都確認不存在，移除成功。

**Scenario 6 — 已套用的 active group + marker（`team-applied-active`）**

```
$ ipa group-show pilot-internal-history-g-4ea471ef...c5a239e
  Group name: pilot-internal-history-g-4ea471ef...c5a239e
  Description: pilot.group-history/v1 name=team-applied-active
  (無 GID 欄位 — 確認 non-POSIX)

$ pilot roster remove-group cli-roster.yaml team-applied-active -i cli-inventory.yaml
refusing to remove roster group "team-applied-active":
FreeIPA history marker proves this group has entered the managed lifecycle.

marker:
  pilot-internal-history-g-4ea471ef...c5a239e
```

PASS：拒絕，訊息格式與 §7.5 範例一致（此處為 §9.3），roster bytes 不變。

**Scenario 7 — 已刪除但 marker 留存（`team-deleted-marker`，historical_marker）**

```
# 先用 freeipa-identity-apply.yml 把 state 改成 absent 並 reconcile：
freeipa-remove-test        : ok=42   changed=1    unreachable=0    failed=0    skipped=110

$ ipa group-show team-deleted-marker
ipa: ERROR: team-deleted-marker: group not found
$ ipa group-show pilot-internal-history-g-b80be136...4c015bfd557
  Group name: pilot-internal-history-g-b80be136...4c015bfd557
  Description: pilot.group-history/v1 name=team-deleted-marker

# (a) roster 端本地欄位還沒改成 absent（模擬 roster 沒同步）：
$ pilot roster remove-group cli-roster.yaml team-deleted-marker -i cli-inventory.yaml
refusing to remove roster group "team-deleted-marker":
FreeIPA history marker proves this group has entered the managed lifecycle.

# (b) roster 端也確實是 state: absent 的 tombstone：
$ pilot roster remove-group cli-roster.yaml team-deleted-marker -i cli-inventory.yaml
Error: ...: group "team-deleted-marker" is already state: absent: ...
```

PASS（兩種情境都驗證）：(a) 即使 roster 本地欄位還沒更新，FreeIPA 的
marker 依然正確擋下；(b) roster 一旦是合法 tombstone，本地檢查
（Phase A）直接擋下、連 FreeIPA 都不用打。兩種情境 roster bytes 皆不變。

**Scenario 8 — marker 驗證失敗保護刪除（`team-collision`）**

```
# 手動 corrupt marker description（out-of-band）：
$ ipa group-mod pilot-internal-history-g-80d1ed23...20c5a239e --desc='corrupted-not-matching-format'

# 把 team-collision 的 roster state 改成 absent 並 reconcile：
$ pilot vm-target run ... playbooks/apply/freeipa-identity-apply.yml -e ...
fatal: [freeipa-remove-test]: FAILED! => {
    "msg": "Pilot group history marker pilot-internal-history-g-80d1ed23...
            exists but its description does not match the expected
            \"pilot.group-history/v1 name=team-collision\" ..."
}
freeipa-remove-test        : ok=24 changed=0 failed=1 skipped=35

# 確認 "Delete canonical groups explicitly marked absent" 這個 task 從未出現在 transcript：
$ grep -c "Delete canonical groups explicitly marked absent" <transcript>
0

# 確認實際 group 依然存在：
$ ipa group-show team-collision
  Group name: team-collision
  GID: 351000005
```

PASS：play 在 `ipa group-del` 執行前就整個 fail，實際 group 完全未受
影響——`group-del` 這個 task 從未被觸及，不是「跑了但沒生效」，是真的
沒跑到。額外確認：對這個已損毀 marker 的 group 直接跑
`pilot roster remove-group`（不透過 apply），read-only 探測 playbook
自己的 marker 比對邏輯（§9.2）也同樣正確 fail closed
（`unable to prove that the group has never been applied to FreeIPA`），
證明兩處（apply 的 marker-ensure、check 的唯讀探測）各自獨立正確處理
碰撞情境。

**額外場景：`--cascade-references`**

```
# cascade-user 同時被 team-cascade-parent membership 與 hbac-cascade-test
# 的唯一 subject 引用；後者若移除 cascade-user 會變成零 subject：
$ pilot roster remove-user cli-roster.yaml cascade-user -i cli-inventory.yaml --cascade-references
cannot remove roster user "cascade-user": the candidate roster would be invalid
  [hbac subjects] hbac rule "hbac-cascade-test": needs at least one subject user or group
```

PASS：spec.md §18「cascade 不會為了讓 roster 通過驗證而連鎖刪除其他
資源」在真實場景下正確擋下，roster bytes 不變。補上第二個 hbac subject
後重跑，cascade 成功移除 2 個引用（group membership + hbac subject）、
不影響同一規則裡的另一個 subject。

```
$ pilot roster remove-group cli-roster.yaml data-nfs-blocked -i cli-inventory.yaml --cascade-references
cannot remove roster group "data-nfs-blocked": the group is required by a non-cascadeable reference

references:
  nfs.servers[nfs1.ipa.pilot.internal].shares[blocked-share].ownership.group
```

PASS：NFS `ownership.group` 即使加了 `--cascade-references` 也一樣擋下。

**收尾**：`pilot vm-target down --name freeipa-remove-test`。

## 10. v3.2 Identity & Credential Hardening — 真實 FreeIPA vm-target 證據（2026-08-27）

### 10.1 環境

拋棄式 vm-target：`freeipa-v32-test`（AlmaLinux 9 golden image，
`pilot vm-target up --ssh-user root --disk 30 --memory 4096`）。先跑
`playbooks/apply/freeipa-server-apply.yml`（native EL9 install，
`failed=0`）+ `playbooks/test/fixtures/freeipa-identity-fixtures.yml`
（baseline，`failed=0`），再用一份獨立測試 roster（`role-v32-privileged`
role group、兩個 user、`password_policies`/`credential_policies`/
`security.privileged_identity`/`users[].authentication` 四個 v3.2 欄位
都有內容）驗證。`pilot roster lint` 先過。

### 10.2 實測結果總覽

| 場景 | 指令 | 結果 |
|------|------|------|
| §9 privileged_identity fail-before-write | `pilot access reconcile` 對一個特權群組裡沒宣告 `authentication:` 的 user | **PASS**——`accessgrants: refusing to reconcile: privileged_identity: user "v32bob" does not allow any of the required strong authentication types otp/pkinit; ... violating require.no_password_only`，整個 reconcile 被擋下、零 mutation |
| §7 password_policy 建立 | 補上 `authentication:` 後重跑 reconcile | **PASS**——`ipa pwpolicy-add` 成功，`ipa pwpolicy-show --raw` 確認全部欄位（見 10.3） |
| §8 user auth types 建立 | 同一次 reconcile | **PASS**——`ipa user-mod --user-auth-type=otp` 套用，`User authentication types: otp` |
| 冪等性 | 立即重跑同一份 roster | **PASS**——`changed=0`（password_policy 與 user_auth_type 兩個 task 皆是） |
| §12 drift 偵測（policy 值 drift） | 手動 `ipa pwpolicy-del` 後跑 `pilot identity drift` | **PASS**——正確回報 `password_policy_missing` |
| §12 drift 偵測（user auth type drift） | 手動多加一個 `--user-auth-type=pkinit`（roster 只宣告 `otp`）後跑 `pilot identity drift` | **PASS**——正確回報 `user_auth_type` 欄位不符（`desired [otp], live [otp pkinit]`）|
| §13 explicit repair | `pilot identity drift --repair-managed` | **PASS**——兩項 drift 都被修回 roster 宣告的狀態，重跑 drift 顯示 `no drift found` |
| password_policy `state: absent` | reconcile | **PASS**——`ipa pwpolicy-del` 成功，`ipa pwpolicy-show` 確認 `password policy not found` |
| §13 capability probe | `ansible-playbook playbooks/check/freeipa-capability-probe.yml` | **PASS**——`group_password_policy`/`password_lockout_policy`/`user_auth_types`/`authentication_indicator`/`principal_expiration` 皆回報 `supported`；`sudo_not_before_after` 回報 `unknown`（尚無任何 sudo rule 設過 sudoNotBefore/After，屬正確的「無證據不猜」行為，非 bug） |
| §14 hygiene 報告 | `pilot identity hygiene --inventory ...` | **PASS**——per-user 報告、SSH finding、capability 區塊皆正確反映活體狀態 |

### 10.3 真實 LDAP 屬性值（供 checklist 候選列引用）

```
$ ipa pwpolicy-show role-v32-privileged --raw
  cn: role-v32-privileged
  krbmaxpwdlife: 7776000
  krbminpwdlife: 3600
  krbpwdhistorylength: 5
  krbpwdminlength: 12
  cospriority: 10
  krbpwdmaxfailure: 5
  krbpwdfailurecountinterval: 900
  krbpwdlockoutduration: 900
```

roster 宣告 `max_life: 90d` / `min_life: 1h` / `lockout.failure_reset_interval: 15m` /
`lockout.lockout_duration: 15m`；**`krbmaxpwdlife`/`krbminpwdlife` 這兩個屬性是用「秒」儲存**
（90d = 7776000 秒、1h = 3600 秒），不是 `ipa pwpolicy-add --maxlife`/`--minlife`
CLI flag 本身接受的天/小時單位——這兩者不是同一個單位，只是巧合地都叫「life」。
`krbpwdfailurecountinterval`/`krbpwdlockoutduration` 則本來就是秒，與
`internal/inventory.CompiledPasswordPolicy` 的 `LockoutFailureResetSeconds`/
`LockoutDurationSeconds` 直接一致，不需要轉換。

透過 root SASL EXTERNAL bind（`ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket`）
直接查 pwpolicy 物件時，DN 是
`cn=<group>,cn=<REALM>,cn=kerberos,dc=ipa,dc=pilot,dc=internal`——注意 REALM
容器名稱用的是**帶點**的完整 realm 字串（如 `cn=IPA.PILOT.INTERNAL`），不是本檔
其他 rows 慣用的、SASL socket 路徑那種帶橫線寫法（`IPA-PILOT-INTERNAL`）。
這個 DN 下可直接讀到 `krbMaxPwdLife`/`krbMinPwdLife`/`krbPwdHistoryLength`/
`krbPwdMinLength`/`krbPwdMaxFailure`/`krbPwdFailureCountInterval`/
`krbPwdLockoutDuration`；**`cospriority` 這個透過 `ipa pwpolicy-show --raw`
（經由 IPA API／Kerberos 驗證的連線）看得到的欄位，透過純 SASL EXTERNAL
ldapsearch 對同一個 DN 直接查詢卻讀不到**——尚未查出根本原因（可能是
COS/virtual-attribute 需要走 IPA framework 本身的存取路徑才能算出，不是這個
entry 上的一般靜態屬性），因此本節候選 checklist row 刻意不含 priority 驗證，
避免用未查證清楚的機制寫進 spec。

```
$ ldapsearch ... -b "uid=v32alice,cn=users,cn=accounts,dc=ipa,dc=pilot,dc=internal" ipauserauthtype
ipauserauthtype: otp
```

### 10.4 候選 checklist row（已實測，尚未併入 §2 ── 理由同 §9.4：目前用一份獨立測試
roster 而非 `freeipa-identity-fixtures.yml` 既有 fixture，需要先把
`password_policies`/`credential_policies`/`security.privileged_identity`/
`users[].authentication` 併入該 fixture 才能納入 `pilot spec --generate` 的
自動化 `pilot verify` 流程，留待下一輪處理）

| 候選 ID | Category | Check | Expected | Command | 實測結果 |
|---------|----------|-------|----------|---------|---------|
| C27 | password-policy | canonical `password_policies[]` 的 `max_life`/`lockout.*` 已收斂到即時 pwpolicy 物件 | ~krbMaxPwdLife: 7776000 | `ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "cn=<group>,cn=<REALM>,cn=kerberos,dc=ipa,dc=pilot,dc=internal" krbMaxPwdLife` | PASS，見 §10.3 |
| C28 | password-policy | 同上，`lockout.max_failures` 已收斂 | ~krbPwdMaxFailure: 5 | 同上，查 `krbPwdMaxFailure` | PASS，見 §10.3 |
| C29 | user-auth-type | canonical `users[].authentication.allowed` 已收斂到 `ipaUserAuthType` | ~ipauserauthtype: otp | `ldapsearch -o ldif-wrap=no -LLL -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-PILOT-INTERNAL.socket -b "uid=<user>,cn=users,cn=accounts,dc=ipa,dc=pilot,dc=internal" ipauserauthtype` | PASS，見 §10.3 |

### 10.5 過程中發現並修好的真實 bug（本次交付新增碼，非既有技術債）

三個都是「單元測試用假資料自洽但假資料本身錯」的類型——canned `LiveState`/
手寫的預期字串都是我自己編的，只有對著真的 FreeIPA server 跑才會露餡：

1. **`playbooks/apply/freeipa-identity-apply.yml` 的 `changed_when`
   字串比對全部落空**：`ipa pwpolicy-add`/`-mod` 成功時只印欄位表
   （`Group: <name>` 開頭），從來沒有 "Added policy"/"Modified policy"
   這種字串；`ipa pwpolicy-del` 成功時完全不印任何東西。三個 task 原本
   都因為字串比對不到而被 Ansible 標成 `ok`（非 `changed`），冪等性/稽核
   追蹤會失準（功能本身沒錯——policy 真的有建立/修改/刪除，只是
   changed-tracking 錯）。修法：三個都改成 `changed_when: <register>.rc
   == 0`，配合各自的 `when:`/`failed_when:` 已經確保只有「真的需要且
   真的成功」時才會走到這行。
2. **`playbooks/check/freeipa-access-drift-probe.yml` 的
   `max_life_days`/`min_life_hours` 單位換算缺漏**：即時 `krbmaxpwdlife`/
   `krbminpwdlife` 是用秒儲存（見 §10.3），但 desired 值
   （`CompiledPasswordPolicy.MaxLifeDays`/`MinLifeHours`）是天/小時，drift
   probe 原本直接拿秒數去比對天數/小時數，**任何真的套用成功、完全沒有
   drift 的 policy 都會被永遠誤報成 drift**（`max_life_days: desired 90,
   live 7776000`）。修法：正規化那一步除以 86400/3600 換回天/小時再比較。
3. **`internal/accessgrants/hygiene.go` 把 `max_age_unknown` 這個純資讯性
   finding 誤算進 SSH compliance 判定**：只要一個 credential_policy 設了
   `ssh.max_age`（report-only，永遠回報 unknown，見 spec.md §10），該
   policy 涵蓋到的每個使用者都會被判定 `ssh_key_compliance: fail`，即使
   他的金鑰完全乾淨、演算法在允許清單內、有 comment。修法：`hygiene.go`
   聚合時明確排除 `SSHFindingMaxAgeUnknown`，只有真正的 hygiene 違規
   （blank/malformed/disallowed_algorithm/missing_comment/
   duplicate_material）才算進 compliance 判定。已補回歸測試
   （`TestEvaluateIdentityHygiene_MaxAgeUnknownNeverCountsAsSSHFailure`）。

### 10.6 已知、非本次範圍的既有缺口（觀察到但未修）

`--check --diff` 模式下，對一個「roster 裡全新、FreeIPA 上還不存在」的
role group 跑 `freeipa-identity-apply.yml`，`freeipa-group-history-marker.yml`
的 marker 探測任務回報 `unknown` 導致整個 play fail closed——這與 v1.8
（§8 changelog）記載過的 check-mode gap 是同一類問題，但這裡命中的是
role-category group 而非 v1.8 當時測的情境，判斷是既有機制在 check-mode
下的殘餘限制，與 v3.2 新增碼（password_policies/credential_policies/
privileged_identity/user auth types）無關，未在本輪修復；真正的
（非 `--check`）apply 完全不受影響（見 §10.2）。

**收尾**：`pilot vm-target down --name freeipa-v32-test`。

