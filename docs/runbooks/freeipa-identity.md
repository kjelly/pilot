# Runbook — FreeIPA 使用者 / 權限管理（名冊與機密不進 git）

> 撰寫日期：2026-07-02 (UTC)；v1.1（2026-07-17）併入主機分權驗證演練
> （見 §5.3，原 `docs/runbooks/freeipa-hostauthz-test-plan.md`，該檔已歸檔）
> 對齊規範：`playbooks/apply/freeipa-identity-apply.yml`、`playbooks/apply/freeipa-identity.roster.example.yaml`
> 維護者：sre

---

## 0. 一句話目標

> **Git 放邏輯，repo 外放資料。** 使用者、群組、sudo 權限的「怎麼做」寫在 git 裡一支
> generic playbook；「是誰、什麼密碼、給什麼權限」放在 repo 外、用 `ansible-vault`
> 加密的名冊檔。任何人 clone 這個 repo 都拿不到你的真實帳號與密碼。

跟 `freeipa-server-apply.yml` 是同一套慣例（gate、`no_log`、冪等、stage gating），也
沿用 repo 既有的 `~/.vault/` 機密模式（見 `freeipa-server-apply.yml` 的 `-e @~/.vault/…`）。

## 0.5 目前有效的事實快照

- 最新驗證（2026-10-31，issue #214 clients 的 sudo 快取更新）：candidate
  `077052112eb306ca3cd9ce6a502789e0b657f1ff`，tree `71094bda565ddb56c9a4493c717f76d9d53ef08b`；
  在乾淨、隔離的 `git archive` 複本執行。AlmaLinux 9.8 provider，兩台 enrolled clients（Ubuntu
  24.04／SSSD 2.9.4、AlmaLinux 9.8／SSSD 2.9.8），另有一組以 `pilot reconcile` 執行的 entry point 拓樸。
  `topology test --ephemeral`（全新主機，apply 為 dirty）identity verify **24/24 PASS（fail=0 skip=0）**，
  冪等 `changed=0`；同一個 snapshot、同一份名冊透過 playbook 比對 base 與 candidate：新規則與
  主機加進 hostgroup 在 base 仍拒絕（25 秒後也是）、candidate 立即允許，撤銷與規則刪除兩邊都立即
  拒絕（使用者加進既有規則在 `sss_cache -E` 就會生效，兩邊都允許）。SSSD 啟動後約 10 秒才寫
  `sudoLastFullRefreshTime`，28 次重啟中有 27 次剛好是重啟後第 10 秒，所以新規則（嚴格晚於
  重啟完成那一秒）不會與重啟同一秒競爭；舊規則（`>=` 重啟前取的秒）在同一秒競爭與時鐘調回時
  誤判完成 6/6，candidate 兩者都 fail closed。client 無回應、被暫停、SSSD 連不上 FreeIPA、`restart`
  失敗與卡住都以 `PARTIAL` 列出並可重試；`pilot reconcile` 帶 deferred optional client（別名互為前綴）
  時略過它並保留待更新狀態；`--check`、`--tags sudo`／`client-cache`、`refresh=false`、沒有 `ldb-tools`
  的舊 client 皆通過。未涵蓋：非 root 的 `become`、超過兩台 client、replica 延遲、自然（非注入）
  故障、marker 欄位不存在的原生狀態、FreeIPA server／replica 不更新。見
  [evidence](../evidence/freeipa-identity-sudo-cache/2026-10-31-0770521.md)。
- SSH key 快取驗證（2026-10-27，PR #138 review 修正；其後 refresh task 已由 #214 變更）：candidate `2c35804fe552188f881496abe8ca4aeca1816f89`，
  tree `eba8be23b181597da990e1517c35d28c525a464e`；在乾淨、隔離 checkout 執行。
- 實際目標為三台拋棄式 AlmaLinux 9.8／FreeIPA 4.13.4 VM：`freeipa-server` group
  一台 provider，`freeipa-client` group 兩台已 enroll clients（`ansible-inventory --graph`
  讀回）。identity apply 走 playbook 預設的 `freeipa-server` group，target 是 provider。
- 外部輸入：vault 檔已確認有 `ipa_admin_password` key；測試名冊為 schema-v2 canonical
  roster（`schema_version`、`freeipa`、`users`、`groups`），管理密碼以 template 引用 vault。
  只記 key，不顯示密碼、名冊或私鑰內容。
- 非 key 授權快取：`--tags users`、`--tags C9`（含 IPA 已變更後 SIGKILL）、
  `--skip-tags client-cache` 與 `ipa_identity_refresh_sssd_cache=false` 的變更都留下待更新，
  兩台 client 實際仍回傳舊快取；之後相同名冊的完整 apply 或 `--tags client-cache`
  在 IPA 已無變更時仍更新兩台 clients，無變更 apply 不操作 clients（16/16 步驟）。
  Live SSH 新增／撤銷（撤銷後 0.19 秒兩台皆拒絕）、相同名冊零操作，以及 deferred 配對
  PARTIAL→重試皆通過。最後 topology test：syntax、dry-run、三機 snapshot、apply、
  identity verify **24/24 PASS（fail=0 skip=0）** 與冪等，apply／reapply 皆 `changed=0 failed=0`。
- 未在此 candidate 重跑的 SSH 失敗個案（timeout、unreachable、crash、ABA、historical scope）
  見 [e42f50c 紀錄](../evidence/freeipa-identity-ssh-cache/2026-10-22-e42f50c-live.md)。
  驗收後本次三台 disposable VM 已清理，非現存部署 inventory。Image digest、執行輸入
  hashes、真實失敗與恢復見
  [目前有效 evidence](../evidence/freeipa-identity-ssh-cache/2026-10-27-2c35804-live.md)。
- 範例名冊 `freeipa-identity.roster.example.yaml` 目前為 schema v3（2026-10-31 由 v2 升級：
  只改版本號並加上空的 `grants: []`，與 `pilot roster lint --upgrade` 的結果相同）。§3 第 5 步
  `pilot roster lint --vault-password-file` 同日只在本機對該範例的加密副本實跑（`ok: schema v3;
  no issues found`），不涉及目標主機；上方的 apply 驗證未因此重跑。

已部署 FreeIPA 的日常 roster 調和入口是 **`pilot reconcile`**，不是全站 `pilot
deploy`：兩者同樣會先做 preflight、stage gate、preview 與人工確認，但前者只顯示
contract-backed 的 day-2 reconciler。其他設定型角色必須先具備自己的 contract、
apply playbook、schema 與 verification evidence，才可加入這個入口。

---

## 1. 檔案分工

| 檔案 | 進 git？ | 內容 |
|------|:---:|------|
| `playbooks/apply/freeipa-identity-apply.yml` | ✅ | Generic reconciler；canonical users/groups + legacy `ipa_*` authorization compatibility，**本身不含任何真名字** |
| `playbooks/apply/freeipa-identity.roster.example.yaml` | ✅ | 只有 schema、無真資料，文件化名冊格式 |
| `~/.vault/ipa-identity.yaml` | ❌ | 你的 canonical **真實名冊 + `freeipa.admin.password`**，`ansible-vault` 加密，永不進 repo |
| `~/.vault/vault-pass` | ❌ | vault 解密密碼（`.gitignore` 已擋 `*vault-password*`；放 repo 外更保險） |

> ⚠️ 真名冊放 `~/.vault/`（repo 外）。**不要** copy 進 repo 根目錄命名成
> `ipa-identity.yaml`——那個路徑沒被 `.gitignore` 擋（只擋 `*.vault`、`inventory*.yaml`）。

---

## 2. 前置需求

```bash
# 一台已裝好的 FreeIPA server（native EL9），例如 alma-vm（.5）。
# 見 docs/runbooks/... 的 freeipa-server 流程，或既有的 alma-vm。

ansible-vault --version    # ansible 內建
```

---

## 3. 一次性設定：建立加密名冊

```bash
mkdir -p ~/.vault

# 1. 從 example 複製 schema
cp playbooks/apply/freeipa-identity.roster.example.yaml ~/.vault/ipa-identity.yaml

# 2. 填入真實 users / groups / sudo rules 與真的 ipa_admin_password
$EDITOR ~/.vault/ipa-identity.yaml

# 3. 就地加密
ansible-vault encrypt ~/.vault/ipa-identity.yaml

# 4.（選）把 vault 密碼寫進檔案，之後免手打
printf '%s' 'YOUR-VAULT-PASSWORD' > ~/.vault/vault-pass
chmod 600 ~/.vault/vault-pass

# 5. 在 repo 根目錄驗證加密名冊（記憶體內解密，不寫出明文檔）
go run ./cmd/pilot roster lint --vault-password-file ~/.vault/vault-pass ~/.vault/ipa-identity.yaml
```

第 5 步要求 exit 0 與 `ok: schema v3; no issues found`。2026-10-31 在本機照第 1、4、5 步
實跑（HOME 指向拋棄式目錄、拋棄式 vault 密碼；第 2 步略過，直接驗證未修改的 example；
第 3 步改用 `--vault-password-file` 非互動加密）的真實輸出：

```text
$ go run ./cmd/pilot roster lint --vault-password-file ~/.vault/vault-pass ~/.vault/ipa-identity.yaml
ok: schema v3; no issues found
```

不帶 `--vault-password-file` 時，加密名冊會 exit 1：`<file> is ansible-vault encrypted;
rerun with --vault-password-file <path>`。lint 通過只代表名冊結構正確，不取代 §4.2 的
`--check --diff` 與實際 apply／verify。

#### 名冊裡的 `{{ 變數 }}` 引用：`--vars-file` 與 deploy／reconcile 的前置檢查（issue #165）

名冊的密碼欄位可以引用變數，例如 `password.initial: '{{ ipa_default_initial_password }}'`，
值放在 `.vault/main.yaml`（apply 時的 `-e @.vault/main.yaml`）。那個 key 不存在時，只帶名冊的
`pilot roster lint` 仍印 `ok`，apply 才在 no_log 的 task 因 `undefined variable` 失敗。那個
task 的 `fatal:` 結果行被 no_log 遮蔽，所以失敗發生在執行到一半：前面的相依元件（例如
`freeipa-server`）已經套用完才失敗（identity playbook 自己是在 pre_tasks 失敗，它自己的任務還沒
改動 FreeIPA）。兩個入口把失敗移到任何東西執行之前，只列變數名稱，不印任何值：

- `pilot roster lint <名冊> --vars-file <變數檔>`：列出 `freeipa.admin.password` 與每個
  `users[].password.initial` 裡變數檔沒有定義的引用，跟其他結構問題一起算在 `N issue(s) found`
  （exit 1）。變數檔是明確指定的，所以必須存在、不是目錄、讀得到；加密的變數檔要帶
  `--vault-password-file`（記憶體內解密，與名冊共用同一個密碼，不寫出明文檔）。不帶
  `--vars-file` 時不會自己去找 `.vault/main.yaml`，輸出與以前完全一樣。lint 不知道哪支
  playbook 會套用這份名冊，所以每個 admin 與 user 引用都報；deploy／reconcile 只判斷那支
  playbook 這次真的會展開的欄位（見下），所以 lint 對一個這次不會展開的欄位的 finding，
  可能是 deploy 不會拒絕的 finding。
- `pilot deploy`／`pilot reconcile` 對 `freeipa-identity` 與 `freeipa-nfs-server`：只要這次有
  vault 變數檔（`-e @file`），就在顯示計畫、問授權、預覽或連任何主機**之前**做同樣的檢查，沒定義就拒絕。
  判斷用的是這次執行實際生效的變數（`ansible-inventory --list` 帶著這次的 `-e`／vault 參數：
  inventory 的 group_vars／host_vars、變數檔與 `-e` 合併後的結果），而且只看該 playbook 真的會
  展開的欄位：`freeipa-identity` 一律展開每位使用者（含 `state: absent`）的
  `password.initial`；`freeipa.admin.password` 只在 `ipa_admin_password` 沒定義或是空的、或名冊沒有
  宣告 `freeipa.server`（playbook 會替它補值，補值時連 admin 密碼一起展開）時才展開——空字串
  或只有空白（Python `str.strip` 算的空白）不算宣告，`null` 算（Ansible 的條件是
  `server | default('') | string | trim | length == 0`，`None | string` 是文字 `None`）；沒有
  `schema_version` 的名冊 identity playbook 整份忽略（每個展開名冊字串的 task 都有
  `freeipa_roster.schema_version is defined` 條件），什麼都不展開；`freeipa-nfs-server` 只展開
  `freeipa.admin.password`。沒有 vault 變數檔、`--ask-vault-pass`、`ansible-inventory` 讀不出
  變數、名冊加密又沒給 `--vault-password-file`、名冊讀不出來、`freeipa_roster_file` 不是字串時，
  檢查會跳過並印一行 `roster 變數引用檢查已略過：<原因>`，不算失敗。
- **Go engine（`pilot reconcile --engine golang`）對 `password.initial` 的範本（issue #394）**：
  Go engine 不會展開 Jinja。`password.initial` 寫成單獨的一個 `{{ 變數 }}`（`{{- 變數 -}}` 也算）時，
  它從這次 Ansible engine 會用的 run 變數取值：`ansible-inventory --list` 帶著 `.vault/main.yaml`
  （加密的檔用環境的 vault 密碼）與 playbook 目錄，對 `freeipa-server` 主機列出的有效變數，連續的
  單純引用最多 8 層；值必須是非空字串。其他一律以 `password_value_unsupported` 擋下，結束碼 3、
  零寫入：filter、`lookup`、前後有文字或屬性存取的範本、roster 裡的行內 `!vault`、變數未定義、
  是空字串、不是字串（數字、布林、list、`null`）、值本身是行內 `!vault` 或不是單純引用的範本、
  值（或引用鏈的結尾）是 vars 端的 `!unsafe` 字串，或是只有 `__ansible_unsafe` 這一個 key 的字面
  mapping（原因 `unsafe-marker`，見下）、值（或引用鏈的結尾）含 ansible-core 2.22 以後取代 vault 值的
  遮罩字樣 `$REDACTED$`，整個或一部分都算，列出變數的 `ansible-inventory` 因遮罩而無法解析，或這台主機
  的名稱、變數名稱被遮蔽，而讀不到那個名稱（原因 `ansible-masked`，見下）、循環或更長的引用鏈（Ansible 解得開遠長於 8 層的鏈，pilot 在 8 層之後就拒絕）、以及這支 playbook 在
  讀密碼之前自己定義的名稱（例如 `identity_admin_password`、`ipa_domain`）或 pilot 自己用 `-e` 傳的
  名稱（例如 `freeipa_roster_file`、`target_group`），因為 inventory 裡同名的值不是 playbook 會送的值；
  Ansible 保留給自己的名稱（magic 變數、`ansible_*`、`role_*`、Jinja 的全域）也不解，訊息說的是
  Ansible 保留這個名稱，不是有人定義了它。`item`（loop 變數）同樣被拒，但那只是保守：名冊的範本在
  loop 變數存在之前就 render，Ansible 送的其實是 inventory 的 `item`。訊息點名使用者、`password.initial`、原因，以及
  單純引用的變數名稱，不含任何值。`!unsafe` 標在 roster 裡的 `password.initial`（或它之上的 mapping、
  list、文件）時送字面文字，與 Ansible 一致；被 alias 或 merge key 在 `!unsafe` 與一般 YAML 之間共用的
  值不送。**vars 端**（`.vault/main.yaml`、group_vars 等）的 `!unsafe` 字串不送：`ansible-inventory --list`
  把真正的 `!unsafe "x"` 與字面的 `{__ansible_unsafe: x}` mapping 都印成 `{"__ansible_unsafe": "x"}`，
  Ansible 對前者送文字 `x`、對後者送那個 dict 的 JSON，從列出來的結果分不出是哪一個，所以兩者（含引用鏈
  的結尾）都以 `unsafe-marker` 擋下，訊息點名使用者、變數與 `__ansible_unsafe`；要用的話把密碼寫在 roster 裡
  （加引號，或在 roster 裡標 `!unsafe`），或改用 Ansible engine。**遮罩（issue #456）**：ansible-core
  2.22 起，Ansible 印出的所有東西（含 `ansible-inventory --list`）把每個 vault 解出來的值、以及整個
  加密 vars 檔裡每個字串與數字，換成 `$REDACTED$`（沒有開關可關）。遮罩是對整份輸出的子字串取代，所以
  值可能只被遮蔽一部分（`Welcome-$REDACTED$-1`，剩下的是密碼的真實片段）、主機與變數的名稱也會被遮蔽
  （vault 裡的 domain 是主機名稱的一部分時，連 `hostvars` 的 key 與群組的主機清單都是遮罩過的），被遮罩的
  數字不加引號印出，整份 JSON 因此無法解析。這樣的輸出裡沒有 playbook 會送的值，所以含 `$REDACTED$` 的
  值、因遮罩而無法解析的列表、名稱被遮蔽的主機（或變數）上讀不到的名稱，都以 `ansible-masked` 擋下
  （結束碼 3、零寫入），訊息點名使用者、`password.initial`、變數與原因（ansible-core 2.22 與它的遮罩字樣），
  不含任何值（部分遮罩的值仍含密碼的真實片段，所以一律不顯示）；解法是改用 Ansible engine、在 ansible-core
  2.19 的 controller 上執行（pilot-cli image 釘 `2.19.*`），或把密碼寫在 roster 裡。真的含有 `$REDACTED$`
  字樣的密碼，經引用取得時也一樣被擋。同一個原因也讓 identity lock
  與 Go engine 的 preflight 對遮罩過的連線設定直接拒絕：`ansible_host`、`ansible_user` 等 ssh 連線變數含
  `$REDACTED$`、`target_group` 被遮蔽、要鎖的主機名稱或它的變數名稱被遮蔽（找不到它的 hostvars 就不是
  「沒有變數」）都明確拒絕並指名原因，不再靠 sshdial 擋下 `$` 的偶然，也不再用 inventory 名稱當鎖的目標。
  **結構被遮蔽**：遮罩是對整份輸出的子字串取代、沒有最短長度或字界，所以 vault 值如果剛好是（或是其中一段）
  列表本身用的字（`meta`、`_meta`、`_`、`hostvars`、`vars`、`host`、`hosts`、`children`），列表的 `_meta`、
  `_meta.hostvars`、群組的 `hosts` 或 `children` 這些 key 本身就被遮蔽。找不到 key 不等於容器是空的
  （沒有 `hostvars` 不是「沒有主機有變數」，沒有 `_meta` 不是「extra vars 沒設 `target_group`」），所以含
  `$REDACTED$` 的列表，只要 `_meta`（要是 object）、`_meta.hostvars`（每台主機的條目要是 object）、
  每個群組只有 `hosts` 與 `children` 兩種 key 而且都是名稱的 array 其中之一沒有原樣在，整份列表就以
  `ansible-masked` 擋下（lock 與 Go engine 都是；訊息只指名是哪個結構，不印被遮蔽的 key 或任何值）。
  只有群組**名稱**被遮蔽（例如 vault 值是 `ungrouped` 的一部分，印成 `un$REDACTED$ed`）不擋：群組是整個走訪的，
  名稱是什麼不影響結論。群組的 `hosts` 或 `children` 被遮蔽時一律拒絕，是保守的：被遮蔽的 key 底下
  原本有什麼無從得知。沒有 `$REDACTED$` 的列表不受影響，照舊讀取。
  只含遮罩值、但鎖不讀的變數（例如 `ipa_admin_password`）不會被拒絕。**不在這個變更**：deploy 的 preflight、
  verify 的 `--one-line` 與 `--host` 解析、gateway-scope、診斷工具等其他讀 Ansible 輸出的地方在 2.22 上
  仍會讀到遮罩字樣，2.22 是否支援是 #455 待人決定的事。沒有密碼操作的使用者（已經有密碼、
  `preserve_existing` 預設）不會因為它的引用解不出而被擋。`ansible-inventory` 讀不出 run 的變數時，
  錯誤文字不顯示（它可能引用 vault 檔的內容）。混合 run（`--scope full`）走同一個 preflight，
  但 Ansible engine 的引用檢查（上一點）先拒絕沒人定義的名稱，結束碼 1。這條路徑的 live 驗證
  （`TestLiveGoApplyDriver` 的 arm A23）的紀錄見 evidence 索引
  [LATEST](../evidence/freeipa-go-reconcile/LATEST.md)，這份 runbook 不記結果。已知限制：
  (a) 送不送的判斷是對 ansible-core 2.19.2 驗證的，
  那是 pilot-cli image 釘住的版本（`2.19.*`），原生 controller 上的其他 ansible-core 版本沒有驗證；
  在 2.22 以後，遮罩（上一點）讓這條路徑不送任何經引用取得的值，只拒絕，不是在 2.22 上驗證過會送對；
  (b) 這台主機的 run 變數（解密後的值）在整次執行期間留在記憶體裡，所有 formatter 都不印它們。
- 判斷優先順序是「寧可不判斷，也不拒絕一個能跑的 run」：拒絕的集合必須是 Ansible 會因 undefined
  失敗的集合的子集。`freeipa.server` 或 `ipa_admin_password` 如果剛好是單獨一個 `{{ name }}`
  （含 `{{- name -}}`，沒有屬性、filter 或前後文字），就用這次執行實際生效的變數（
  `ansible-inventory --list` 的原始值）解開：連續的 `{{ name }}` 最多追 8 層，結尾是字面值（空字串
  或空白 → 沒宣告／沒提供；`null`、數字、布林、list、mapping → 照 Ansible 的字串化與真值規則）、
  `!unsafe` 值（照字面）或沒有人定義的名稱（`default('')` 讓它變空）。結尾是別的東西——filter、
  前後有文字、行內 `!vault`、playbook 自己定義的名稱（`stage`…）、魔術變數、只用 `-e` 傳入而看不到值、
  循環、超過 8 層——這個 fact 就是「無法判斷」：依賴它的 admin 密碼引用不拒絕，只印一行
  `roster 變數引用檢查已略過：roster … 的 freeipa.admin.password 引用 <name>，但這次是否會展開它取決於 …`
  （只有欄位與變數名稱）。

只檢查單純的 `{{ name }}`（含 `{{- name -}}`、`{{ name.attr }}`，混在字面字串裡也算）。帶 filter
（例如 `| default('')`）、運算子、函式呼叫、`{% %}` 區塊的值，或行內 `!vault` 值，
都不判斷也不報，而且每個這樣的欄位會印一行 `roster 變數引用檢查已略過：…`（lint 在判定之後印，
deploy／reconcile 在顯示計畫之前印），只有名冊路徑與欄位標籤，沒有值。`!unsafe` 標在值本身、
或標在任何包住它的 mapping／list 上（`users:`、某位使用者、`password:`、`freeipa:`、`admin:`，
連整份名冊 `--- !unsafe` 都算），那個值就是字面文字，不是引用。同一個值如果經 alias 或 merge key
（`<<: *x`）同時被 `!unsafe` 的部分與一般部分共用，Ansible 展不展開取決於載入器建構文件的順序
（錨點建在較深處、merge 在較淺處時會展開；反過來不會，對 ansible-core 2.19.2 與 2.19.15 實測，
`TestAnsibleTagsMatchTheClassifier` 的 unsafe scope 子測試鎖住這兩個方向都存在），文字無法決定，
所以這種值不判斷，也印一行略過。Jinja／Ansible 自己提供的名稱（`inventory_hostname`、`ansible_*`、`true`、`none`…）
不算缺。兩支 playbook 自己在展開名冊字串之前就定義好的名稱也不算缺（`stage`、`confirm_staging`、
`ipa_domain`、`ipa_realm`…，即 play 的 `vars:` 與前幾個 pre_task 的 `freeipa_roster` 等；lint
把兩支 playbook 的聯集都當成已定義，deploy／reconcile 只算該元件自己那支）。名冊字串看不到
identity playbook 的「Normalize canonical FreeIPA settings」才設的名稱（`ipa_hbac_services`、
`identity_admin_principal`、`ipa_active_users`…）：對 Ansible 那些是 undefined，這個檢查也照報。
這份名單是從真的 playbook 讀出來的（`TestRosterPlaybookNamesMatchThePlaybooks`），playbook 改了
測試就會失敗；task 層級的變數（`item` 等）不在其中。

2026-11-16 在本機（ansible-core 2.19.2，拋棄式目錄與拋棄式變數檔，不連任何主機）實跑：

```text
$ pilot roster lint .vault/ipa-identity.yaml
ok: schema v3; no issues found
$ pilot roster lint .vault/ipa-identity.yaml --vars-file .vault/main.yaml
[roster-reference] users[alice].password.initial references ipa_default_initial_password, which .vault/main.yaml does not define
1 issue(s) found
(exit 1；把 ipa_default_initial_password 加進 .vault/main.yaml 後)
$ pilot roster lint .vault/ipa-identity.yaml --vars-file .vault/main.yaml
ok: schema v3; no issues found
$ pilot reconcile --dir . --component freeipa-identity --preview-only
...
roster 變數引用檢查沒有通過(1 項)：roster 的密碼欄位引用了下列變數，但這次執行沒有任何地方定義它們。apply 會在 playbook 的 no_log task 因 undefined variable 失敗(該 task 的 fatal 結果被遮蔽)，所以是執行到一半才失敗，那時前面的相依元件(例如 freeipa-server)已經套用完；這個檢查把失敗移到任何東西執行之前：
  - .vault/ipa-identity.yaml: [roster-reference] users[alice].password.initial references ipa_default_initial_password, which .vault/main.yaml (or the inventory, for ipa-1) does not define
請把這些 key 加進 .vault/main.yaml(或 inventory)，或改正 roster 的引用。...
(exit 1，沒有任何 ansible-playbook 或 ssh)
```

reconcile 那段在 `freeipa-server` 主機 `ipa-1`（TEST-NET 位址，沒有真的連線）上實跑，只證明拒絕發生在連線之前；沒有對 vm-target 的 apply 做重跑，
因為這個檢查不改變任何 playbook 的行為。

Canonical schema（完整範例見 `freeipa-identity.roster.example.yaml`）：

```yaml
schema_version: 3
freeipa:
  server: ipa1.ipa.pilot.internal
  admin:
    principal: admin
    password: "..."               # vault secret

users:
  - name: alice
    state: present
    first: Alice
    last: Wang
    enabled: true
    ssh_keys:
      authoritative: true
      values: ["ssh-ed25519 AAAA... alice@laptop"]

groups:
  - name: team-developers
    state: present
    category: team
    type: posix
    membership:
      authoritative: true
      users: [alice]
      groups: []

hosts: []
hostgroups: []    # membership.hostgroups (nested) is authoritative too
hbac: {}
sudo: {}
netgroups: []     # optional (schema v2 and later) — see freeipa-identity.roster.example.yaml
grants: []        # schema v3 access grants (pilot edit → Access governance)
```

新的 roster 直接寫 `schema_version: 3`；既有的 `schema_version: 1` 或 `2` roster
不需要手動改版本號——`pilot edit`/MCP roster driver/`pilot deploy`/`pilot
reconcile` 的 preflight 一開啟 roster 就會自動呼叫 `EnsureRosterCurrent`
升級（已驗證、有備份、atomic），或用 `pilot roster migrate <file>`
（加密 roster 補 `--vault-password-file <path>`）手動觸發。

`freeipa_domain` 唯一設定於 inventory 的 `group_vars/freeipa.yml`；roster
只保存 FreeIPA 身分、群組與授權規則（新 roster 不要再寫
`freeipa.domain`/`freeipa.realm`——那兩個欄位只為了相容舊 v1 roster 保留）。
`realm` 由 domain 大寫推導，server FQDN 由 inventory/target facts 或 roster
的驗證欄位提供。

> Canonical roster 不可用 `-e @~/.vault/ipa-identity.yaml` 直接注入：top-level
> `groups`/`hosts` 是 Ansible magic variables。必須用下方的
> `-e freeipa_roster_file=/absolute/path`，讓 playbook namespaced 載入。

相容期 legacy schema 仍可使用（HBAC/sudo 目前也仍走這個模型）：

```yaml
ipa_admin_password: "..."          # REQUIRED：kinit admin 用

ipa_groups:
  - { name: developers, desc: "Application developers" }

ipa_users:
  - name: alice
    first: Alice
    last: Wang
    password: "initial-pw"          # 初始密碼；可省略（改用 OTP 帶外設定）
    force_password: true            # 預設 false；只有刻意重設已有的密碼才要加這行（新帳號不需要）
    groups: [developers]
    ssh_keys:                       # 選填；宣告式（見 §5.1）。密碼＋金鑰可並存
      - "ssh-ed25519 AAAA... alice@laptop"
  - name: carol                     # 純金鑰、無密碼帳號（省略 password:）
    first: Carol
    last: Chen
    ssh_keys:
      - "ssh-ed25519 AAAA... carol@workstation"

ipa_sudo_rules:
  - name: sysops-systemctl
    hostcat: all
    allow_commands: [/usr/bin/systemctl]
    groups: [sysops]                # 也可用 users: [alice]
  - name: developers-restart-web    # 主機分權：省略 hostcat，改用 hostgroups
    hostgroups: [webhosts]
    allow_commands: [/usr/bin/systemctl]
    groups: [developers]
  - name: devops-sudo               # 全指令：省略 allow_commands，改用 cmdcat: all
    hostcat: all
    cmdcat: all
    groups: [sysops]

ipa_hostgroups:
  - name: webhosts
    desc: "Front-end / web tier"
    hosts: [web1.ipa.pilot.internal, web2.ipa.pilot.internal]

ipa_hbac_rules:                     # 控制「誰能登入哪些主機」，見 §5.2
  - name: developers-login-web
    hostgroups: [webhosts]
    services: [sshd]
    groups: [developers]

# 待 ipa_hbac_rules 涵蓋所有需要的登入路徑後才設 true（見 §5.2）
# ipa_hbac_disable_allow_all: true
```

---

## 4. 日常操作：改權限就編輯名冊再套用

### 4.1 編輯名冊（不落地明文）

```bash
ansible-vault edit ~/.vault/ipa-identity.yaml
```

改完先跑 §3 第 5 步的 `pilot roster lint --vault-password-file`，再做 §4.2。

### 4.2 先 dry-run 看差異（強烈建議）

```bash
ansible-playbook -i inventory-freeipa.yaml \
    playbooks/apply/freeipa-identity-apply.yml \
    -e freeipa_roster_file=/home/operator/.vault/ipa-identity.yaml \
    --vault-password-file ~/.vault/vault-pass \
    --check --diff
```

### 4.3 套用

透過 `pilot vm-target`（host 在 group `all`，非 `freeipa-server`）：

```bash
pilot vm-target run --name alma-vm \
    playbooks/apply/freeipa-identity-apply.yml \
    -e target_group=all \
    -e freeipa_roster_file=/home/operator/.vault/ipa-identity.yaml \
    --vault-password-file ~/.vault/vault-pass
```

或直接對真 inventory 跑：

```bash
ansible-playbook -i inventory-freeipa.yaml \
    playbooks/apply/freeipa-identity-apply.yml \
    -e freeipa_roster_file=/home/operator/.vault/ipa-identity.yaml \
    --vault-password-file ~/.vault/vault-pass
```

> 管權限 = 改 `~/.vault/ipa-identity.yaml` 再跑一次。Repo 永遠只有「怎麼做」，
> 沒有「是誰、什麼密碼」。

**pilot 自己的入口會先取 FreeIPA server 的 `/etc/ipa` 遠端鎖**（Phase 2 P2-2 的行為契約；
這一段是程式碼的行為說明，已在 P2-2 的 live arm（L1–L11）對真實 sshd 實跑驗證，結果在該 PR 的 evidence
record，不在這裡累積）：`pilot deploy`／`pilot reconcile` 選到 freeipa-identity、`pilot access
reconcile --once`、`pilot access breakglass activate`／`deactivate`、`pilot access drift`／`pilot
identity drift` 的 `--repair-managed`、`pilot edit` 的 break-glass，都在最後一個確認之後、送出
playbook 之前取鎖，playbook（含冪等性再套用）結束才放；`pilot host decommission` 的鎖屬於整輪，
在 approval 之後、第一個步驟（client 的 uninstall）之前取，整輪結束才放（見下面第 9 點）。別的 pilot 執行持有鎖時 CLI 最多等 30 分鐘（`pilot reconcile --lock-wait` 可調，`0` 是忙碌
就立即失敗；`pilot edit` 的 TUI 不等待，訊息會指向 `pilot access breakglass activate`）。
freeipa-server 主機若用 docker／local connection、ProxyCommand、密碼 SSH、`ansible_ssh_executable`
或不在 allowlist 的 `-o`，這些入口會拒絕並指出是哪個 hostvar，**不會無鎖執行**；而且是在任何
ansible-playbook、ssh、approval 紀錄與入口自己的步驟之前拒絕（見下面第 1 點），不是取鎖時才拒絕。鎖只約束 pilot 自己的程式碼路徑：上面
的 `ansible-playbook` 手動執行與 `pilot vm-target run`／`test` 不取鎖，也不會被鎖擋住。

操作者要知道的行為與限制（同一份說明在各指令的 `--help`）：

1. **拒絕發生在任何 ansible-playbook、ssh、approval 紀錄與入口自己的步驟之前。** 每個入口先用取鎖本身
   那一套規則做一次不啟動 ssh 的檢查（`pilot deploy`／`pilot reconcile` 在顯示計畫與依賴 apply 之前，`--preview-only` 與
   `--force` 的結果一致；access、breakglass、drift 修復在探測之前；`pilot host decommission apply`／
   `resume` 在記錄 approval 與第一個步驟之前，所以 client 不會在拒絕之前被解除安裝）。
   `--repair-managed` 即使沒有 drift 也會被拒絕（檢查在探測之前）。`resume` 即使 converge 步驟已經做完，
   inventory 後來變成不支援也會被拒絕。`pilot host decommission plan` **不拒絕**：它在 stderr 印警告，
   plan 照存、結束碼 0；之後的 apply 才會被拒絕。取鎖時仍會再檢查一次。
   **不是在所有事情之前**：只整理 workspace 的事仍在檢查之前——精靈的問題、從 `hosts.yml` 重新產生
   `inventory.yml`、roster 的 schema 自動升級（會留備份），decommission 的 stage 確認與 `inventory.yml`
   的重新產生。**webhook**：互動式單一元件 `pilot deploy`（沒有 `--component`）無論錯誤出在哪個階段都會發
   一個 `failure` 事件，所以被拒絕也會發一個（沒有元件被執行）；`pilot reconcile`、`pilot deploy
   --component`、`pilot access …`、breakglass 的 CLI 在拒絕時不發事件。
2. **這些入口現在用 `ansible-inventory --list` 讀 inventory。**（行為變更）
   `pilot access`、breakglass、drift 修復與 `pilot host decommission` 原本不經過這一步：group_vars／
   host_vars 裡有 contract 宣告為 `secret: true` 的明文輸入、或整份 group_vars 被 ansible-vault 加密
   （`ansible-inventory` 沒有密碼讀不了，錯誤是 `Attempting to decrypt but no vault secrets found.`），
   現在這些指令在取鎖前就失敗。處理：secret 放 `.vault/main.yaml`，group_vars 不要整份加密。
3. **鎖取在 playbook 實際會執行的那台主機，用它實際會用的連線**（issue #319）。Ansible 的優先序是
   `-e`（key=value、JSON、`@file`）高於 inventory 的 host／group 變數，高於 `ansible.cfg` 與 `ANSIBLE_*`
   環境變數；取鎖的推導照這個順序向 Ansible 本身問答，而不是自己重寫：`ansible-inventory` 帶著 playbook
   會拿到的 `-e` 與 vault 參數（deploy／reconcile 是 `--extra` 與 vault 檔，decommission 是
   `.vault/main.yaml`），`ansible-config` 讀 `ansible.cfg` 與環境變數的連線設定。所以：
   - `-e @file` 把 `ansible_host`／`ansible_port`／`ansible_user` 改成別的值是合法的，鎖會跟著取在那裡
     （含 `.vault/main.yaml` 這種加密檔，前提是 `ansible-inventory` 讀得到 vault 密碼：
     `--vault-password-file` 或 `ANSIBLE_VAULT_PASSWORD_FILE`；讀不到就在取鎖前拒絕）。
   - pilot 的 ssh 不能照做的連線設定，不管來自 inventory、`-e`、`ansible.cfg` 還是環境變數，一律拒絕並指出
     變數與來源：`ProxyCommand`、`ssh_executable`、非 ssh 的 `transport`、`ask_pass`、`-o` 不在
     allowlist 的選項、`ssh_args` 裡 `ControlMaster`／`ControlPath`／`ControlPersist` 以外的選項。
     訊息範例：`… ansible_ssh_args <- env: ANSIBLE_SSH_ARGS`。處理：改成 pilot 的 ssh 接受的寫法
     （`ansible_ssh_common_args` 的 `-o ProxyJump=…` 可以），或移除設定。
   - `target_group` 讓 playbook 去的主機，要包含這輪要鎖的主機，否則拒絕（`鎖與 playbook 的目標會不同台`）。
     **只有 `-e` 那一層算**（`-e target_group=…`、JSON、`-e @file`，含 vault 檔）：Ansible 只用 extra vars
     展開 play 的 `hosts:`，寫在 inventory 的 `target_group`（`all: vars:`、host_vars、group_vars）會出現在
     每台主機的 `ansible-inventory --list`，但不會改變 playbook 的目標（`ansible-playbook --list-hosts`
     實測），所以鎖也不跟它走；兩邊都有時以 `-e` 為準。deploy 的 scope（`resolveDeploymentScope`）仍然
     只讀 `-e key=value` 形式的 `target_group`，看不到 `-e @file` 或 vault 檔裡的；現在改變的是取鎖那一層：
     它讀 extra vars 那一層，scope 交給它的主機不在 `-e @file`／vault 檔的 `target_group` 所指的主機內時，
     取鎖前檢查與取鎖都以 `鎖與 playbook 的目標會不同台` 拒絕，不會悄悄取在別台。
   - `ansible.cfg`／環境變數的 `remote_user`、`remote_port`、`private_key_file`、`ssh_common_args`、
     `ssh_extra_args`，在主機與 `-e` 都沒設定時，鎖的 ssh 也採用，與 playbook 一致。
   - 仍然看不到：只影響檔案傳輸的 `sftp_extra_args`／`scp_extra_args`／`ansible_ssh_transfer_method`；
     `~/.ssh/config` 對 Ansible 的 ssh 與鎖的 ssh 同樣生效，不用比對；Go engine 自己的 tunnel（見下一點）。
   - **`pilot reconcile --engine golang --scope full`（混合執行）：取鎖跟著 `-e @file`／vault 檔的覆寫，Go 的 tunnel
     不會。** 鎖取在有效的位址（例如 `-e @file` 把 `ansible_host` 改了），Go 的 tunnel 只讀 inventory，
     所以兩者可能連到不同的主機；這個 PR 沒有處理，另由 kjelly/pilot#322 追蹤。`--scope users-groups --force` 沒有 `-e`／vault 檔的輸入，所以
     沒有這個差異，但取鎖讀 `ansible.cfg` 與 `ANSIBLE_*`（`remote_user`、`remote_port`、`private_key_file`、
     `ProxyJump` 等），tunnel 不讀，兩者在這些設定上仍可能不同，也由 #322 追蹤。要讓兩者一致，連線變數
     （`ansible_host`、`ansible_port`、`ansible_user`）寫在 inventory，不要只靠 `-e @file`、vault 檔、
     `ansible.cfg` 或環境變數提供。
   `ansible_connection` 接受 `ssh` 與 `ansible.builtin.ssh`（同一個外掛），其他（`paramiko`、`smart` 等）一律拒絕。
4. **`--ask-vault-pass`／`--ask-become-pass`（deploy／reconcile 精靈的答案）在 ansible-playbook 裡的密碼提示
   發生在取鎖之後**：輸入密碼的時間算在持鎖時間裡，別的 pilot 執行要多等。互斥本身不受影響。
   這是已知限制，不是拒絕；要避免就用 `--vault-password-file`。另外，選 `--ask-vault-pass` 時，為了讀
   `-e` 檔裡的連線變數與 `target_group`，每一次取鎖目標的推導都跑兩次 `ansible-inventory`（讀 inventory 的有效
   變數、只讀 `-e` 的 `target_group`），每次各問一次 vault 密碼，所以一次推導問兩次。推導的次數依入口而定：
   單一元件 `pilot deploy`（沒有 `--component`）是兩次（執行開頭的取鎖前檢查、取鎖時），共多問 4 次；批次
   （`pilot reconcile`、`pilot deploy --component …`）是三次（顯示計畫之前的批次檢查、該項目執行開頭的檢查、取鎖時），
   共多問 6 次；`--preview-only` 不取鎖，各少一次推導（單一元件多問 2 次、批次多問 4 次）。這些 `ansible-inventory` 不寫
   `ansible.log`：帶 `-e`／vault 參數時它印出每台主機解密後的變數值，寫進 log 會把值明文留在控制端。
5. **掉鎖（網路中斷約 45 秒、ssh 結束）時 pilot 只殺 ansible-playbook 的主行程**，不殺它的 process
   group：ansible 的 fork worker 可能在掉鎖**之後**把正在執行的那一個 task 做完，那個 task 沒有鎖的保護
   （之後不會有新的 task）。掉鎖後整個 run 一律回報失敗、要重跑。
6. **breakglass `activate`／`deactivate` 在掉鎖時會在記錄 activation 之前回傳錯誤**，即使 playbook 已以 0
   結束：規則可能已在 FreeIPA 啟用（或已被收掉），而 `breakglass-activations.json` 沒有這筆紀錄（或仍是
   active）。處理：重跑同一個指令（`activate` 的 apply 是冪等的）；要收掉就跑 `deactivate`。
7. **`pilot edit --actions`、scenario 與 MCP apply 的 `activate_breakglass`／`deactivate_breakglass` 失敗就是
   步驟失敗**：預檢查拒絕、鎖忙碌（TUI 不等待）、掉鎖、playbook 失敗時，`--actions` 結束碼非 0、stderr 是
   `step N (activate_breakglass): break-glass <name>: activation failed: <原因>`（停用是 `deactivation failed`；
   之前的步驟保留），apply 整個 rollback、MCP 回 `apply_failed`。訊息只說操作失敗，不說啟用的狀態，因為失敗可以
   發生在 FreeIPA 已改動之後：原因寫 `activation applied to FreeIPA but recording state failed`（或停用的
   `deactivation applied to …`）時規則已在 FreeIPA 生效（或已被收掉）、本機紀錄卻沒寫進去，要用
   `pilot access breakglass status` 檢查，再重跑或 `deactivate`。FreeIPA 還沒改動之前就失敗的（預檢查拒絕、鎖忙碌、
   playbook 失敗）不留紀錄，失敗的停用不改紀錄。（修正之前這些情況回報成功，結束碼 0 而沒有任何緊急存取生效。）**plan 不執行這兩個步驟**：它回 warning「沒有執行 …」，不是失敗；要實際
   啟用請 apply，或用 `pilot access breakglass activate`。
8. **apply 的 rollback 收不回已生效的 breakglass 啟用**：scenario 裡 `activate_breakglass` 之後的步驟失敗時，
   workspace 的檔案會還原，但啟用已在 FreeIPA 生效、也已記錄。把 breakglass 步驟放在 scenario 最後，或失敗後
   用 `pilot access breakglass status` 檢查並 `deactivate`。
9. **`pilot host decommission apply`／`resume` 在第一個步驟之前取鎖**（有 FreeIPA client 的 converge 步驟的 plan；
   TUI 的下架流程是同一個函式）。順序是：stage 確認、provider 的建立與取鎖前檢查、記錄 approval、**取鎖**（最多等
   30 分鐘）、client 的 uninstall、roster 的 tombstone、identity 收斂、驗證與 finalize，最後才放鎖。鎖忙碌、等待逾時、
   或被拒絕時，**沒有任何步驟執行**：client 仍 enrolled、roster 與 `hosts.yml` 不變、server 不變，approval 保留，錯誤訊息寫明
   `was not started`。**等待中按 Ctrl-C 或收到 SIGTERM 時沒有訊息**：`apply`／`resume` 沒有安裝訊號處理，行程直接結束，
   不會印 `was not started`，也沒有任何其他輸出；狀態同樣沒有改變（client 仍 enrolled、roster 與 `hosts.yml` 不變、approval
   保留、plan 可 resume），看狀態、不要等訊息。鎖空出來之後，用同一份 plan 跑 `pilot host decommission resume
   --id <plan>` 或再跑一次 `apply --confirm-host <host>` 都能繼續，不必重新 plan。（修正之前鎖取在最後的 identity 收斂
   步驟：被中斷的 apply 已經先把 client 解除 enrollment。這個修正改的是鎖何時取；一個 workspace 若沒有設選用的
   `ipa_client_fqdn`，uninstall 之後的 SSH 快取退役檢查會失敗，那是另一個既有缺口〔issue #303〕，與鎖無關，這個修正
   也沒有改變它。）**TUI 的下架不等鎖**：它在終端機裡同步執行，沒有進度畫面也無法取消，所以鎖忙碌時立即失敗並顯示
   「尚未開始」（沒有任何步驟執行、approval 保留），用 `pilot host decommission resume --id <plan>`（會等鎖，最多 30
   分鐘）或重新進入畫面繼續。一輪開始之後掉鎖（網路中斷約 45 秒、ssh 結束）：執行中的 playbook 被殺，這一輪以 `lock lost`
   結束、不啟動下一個步驟；client 可能已部分或全部解除 enrollment，要重跑，之後能不能 `resume` 取決於 workspace 是否
   有效（`ipa_client_fqdn`）。掉鎖若發生在 finalize 之後（receipt 已記錄），這一輪仍以非 0 結束，因為它沒有持有鎖到結束；
   但訊息寫的是「下架已完成」，並說明同時執行的 identity 作業可能讓 client 的授權快取沒被刷新（client 在 SSSD 快取過期前
   可能仍沿用被下架主機的授權），不會叫你重跑。已完成的 plan 重跑只重播 receipt，不取鎖。

### 4.3.1 Go engine 的混合執行：roster 的 HBAC 由 Go 寫入（`--engine golang --scope full`）

`pilot reconcile --dir <workspace> --component freeipa-identity --engine golang --scope full [--preview-only | --force] [--result-out <檔>] [--plan-out <檔>]` 是 Ansible engine 的 reconcile 流程（依賴、availability、預覽、stage、冪等性檢查），只是 identity 這一步改成：

```
Go(users/groups) → identity playbook 第 1 次 → Go(HBAC) → identity playbook 第 2 次（--tags client-cache）
```

- **HBAC 在 playbook 之後**：rule 引用的 host、hostgroup 由 playbook 建立，所以同一輪建 hostgroup 與引用它的 rule 會收斂。第 1 次 playbook 帶 `-e pilot_identity_users_groups_engine=go`、`-e pilot_identity_hbac_engine=go`（略過 roster 的 users/groups 與 HBAC，SSH key、hosts、hostgroups、sudo、NFS 與 `pilot access` 編譯出的 rule 照常）與 `-e pilot_identity_cache_settle=defer`；第 2 次只刷新授權快取並確認義務。這幾個變數是 pilot 自己帶的，不要手動帶：playbook 的 gate 會擋下沒有 users/groups engine 的 `hbac_engine=go`、沒有 `hbac_engine=go` 的 `cache_settle=defer`、以及不認得的值。
- **Go(HBAC) 管的**：`hbac.services`、`hbac.rules`（建立、成員增減、`hostcat`／`all` 與指定 host／hostgroup 之間的切換、`enabled`、`state: absent` 的刪除）與 `hbac.disable_allow_all`。比對一律小寫（rule 名稱與 host；host 的短名稱補上 server 的 domain），所以大小寫或短名稱不同不會來回變動。
- **寫入順序（收窄存取在放寬之前）**：HBAC 階段的順序是 service 建立（H1）→ rule 建立（H2）→ **宣告 `enabled: false` 的 rule 先停用（H3，含剛建立的 rule；與成員移除同一階段，停用自成一批、排在移除之前）**→ 分類更新（H4）→ 成員附加（H5）→ **宣告 `enabled: true` 的 rule 最後才啟用（H6）**→ 刪除（H7）→ `allow_all` lockdown（H8）。所以 roster 宣告停用的 rule 不會在失敗的那一輪停在「已啟用、已有成員」：它先被停用，之後才附加成員；宣告啟用的 rule 要等它的成員與分類都成功才生效。
- **不會做的**：roster 沒有提到的 rule 不會被刪（preview 會列出「FreeIPA 有、roster 沒有提到的 HBAC rule」，內建的 rule 不列）；要刪就在 roster 把它寫成 `state: absent`。`allow_all` 不能用 `state: absent` 刪（roster 驗證器直接拒絕），要用 `hbac.disable_allow_all: true`。
- **lockdown**：停用 `allow_all` 之前與之後各用 `hbactest` 證明 admin 仍能以 `sshd` 登入這台 server；停用之後的證明失敗就把 `allow_all` 重新啟用，結果檔的 `hbac.result.lockdown.rollback` 只在 enable 被 server 回答之後才寫 `re-enabled`。lockdown 之前的寫入不回滾。
- **預覽**（`--preview-only`，不取鎖）：Go 的唯讀 plan 含 HBAC（roster 宣告而 FreeIPA 還沒有的 host、hostgroup、service 視為 playbook 會建立）加 Ansible 的 `--check --diff`。plan 有被阻擋的物件（`reference_unresolved`、`lockdown_no_break_glass`、`user_category_all`、`case_collision`、`duplicate_rule`、`name_collision_with_grant`）就在 playbook 開始之前結束碼 3、零寫入；套用時同樣的 plan 也是結束碼 3、不執行 playbook。
- **被阻擋的原因**：`reference_unresolved`（rule 引用的 host、hostgroup、service 在 FreeIPA 與 roster 宣告都沒有；user／group 只對 roster 的宣告檢查，不看 FreeIPA）、`lockdown_no_break_glass`、`user_category_all`（live 的 rule 有 user category `all` 而 roster 給了具名成員）、`case_collision`／`duplicate_rule`（rule 名稱只差大小寫或完全重複）、`allow_all_delete`（roster 驗證器通常先拒絕）、`name_collision_with_grant`（roster 的 rule 名稱——`present` 或 `absent`，大小寫不分——以 `pilot-grant-login-` 開頭：那個名稱空間屬於 `pilot access` 的 grant 編譯，由 playbook 管理，Go 不 reconcile 也不刪；被擋的 rule 不產生任何操作，改名即可，live 上同名前綴的 rule 不會被動到）。
- **不要手動帶 `-e ipa_hbac_*`**：go 模式下 roster 的 HBAC 屬於 Go 階段，playbook 在任何變更之前會拒絕 `-e`／vault 檔裡的 `ipa_hbac_disable_allow_all`、`ipa_hbac_services`、`ipa_hbac_rules`、`ipa_hbac_rules_absent`（訊息指名變數）；只有 HBAC（admin break-glass rule 加 `disable_allow_all`）的 roster 照常通過「至少一個資料清單」的檢查。
- **已知限制（第二次 Ctrl-C）**：第一次 Ctrl-C 讓 pilot 走完回滾與記錄；第二次 Ctrl-C 立刻結束行程（`golangSignalContext` 的 `AfterFunc(stop)`）。若第二次剛好落在 `allow_all` 停用之後、停用後的 `hbactest` 證明之前，回滾不會執行：最後的狀態是 roster 想要的（`allow_all` 已停用），但缺少「admin 仍能登入」的證明——請用 `ipa hbactest --user=admin --host=<server FQDN> --service=sshd` 自己確認，必要時 `ipa hbacrule-enable allow_all`。
- **結束碼**：0 全部完成、驗證，義務已結清；1 失敗（含部分套用：Go 已寫入的不回滾）；3 plan 被阻擋（零寫入）；4 只剩授權快取義務未結清。第 1 次 playbook 失敗：HBAC 階段與第 2 次都不執行（結果檔 `hbac.skipped`）；HBAC 階段失敗（例如 rule 名單列了同一份 roster 刪除的使用者，該成員是 `conflict-failed`）：第 2 次仍會執行，整輪是結束碼 1；第 2 次失敗（例如 client 失聯）：結束碼 1，義務維持未結清，下一次選到 identity 或 client-cache 的 apply 會重做刷新。client 在這一輪開始前就失聯，pilot 的套用前可用性檢查會以結束碼 1 中止，什麼都沒套用。
- **讀回對不對**：用 server 自己的話，不要用 pilot 的輸出：`ipa hbacrule-find --all`、`ipa hbactest --user=<使用者> --host=<client FQDN> --service=sshd`；結果檔（`--result-out`）的 `hbac` 物件有每個操作的結果、讀回驗證與 lockdown 報告。client 的登入跟著 rule 變（以 ssh 登入探測，不清 SSSD 快取）。
- **還沒有的**：`--scope users-groups` 與預設的 Ansible engine 不讀 HBAC、不帶上面的變數；正式規模的 rule 數與多台 client 的結算成本沒有量過。實跑紀錄與未涵蓋項目見 [驗收紀錄](../evidence/freeipa-go-reconcile/LATEST.md)。

### 4.4 只跑一部分（tags）

```bash
# 只同步 sudo 權限，不動 users/groups
... playbooks/apply/freeipa-identity-apply.yml --tags sudo ...
# 只重新推 SSH 金鑰（換金鑰、撤金鑰時很方便）
... playbooks/apply/freeipa-identity-apply.yml --tags sshkeys ...
# 只同步主機分權（hostgroups + HBAC 登入規則）
... playbooks/apply/freeipa-identity-apply.yml --tags hostgroups,hbac ...
# 可用 tags：identity(全部)、groups、users、passwords、sshkeys、hostgroups、hbac、sudo
```

非金鑰的授權變更（使用者資料、群組、HBAC、sudo…）要等 client 的 SSSD 快取更新才生效。
只有選到 `identity` 或 `client-cache` 的 run（含不帶 tags 的完整 apply）會對 enrolled
clients 執行快取更新：`sss_cache -E`、重啟 SSSD，並等到該 client 自己的
`sudoLastFullRefreshTime` 變成一個重啟前沒有的新值、且晚於重啟完成的那一秒（每台上限 60 秒，
`ipa_identity_sudo_refresh_timeout`；只有 `sss_cache -E` 不會讓新套用的 sudo 規則出現，見
issue #214。舊的 SSSD 實例在重啟當秒寫入的值、或時鐘往回調之後比重啟時間還新的舊值，都不算完成）。
同一次 apply 裡，每台
client 最多嘗試 `ipa_identity_sudo_refresh_attempts` 次（預設 3，有效範圍 1–10；設成 1 就是只試一次的舊行為）。
超出範圍的值會被截進範圍而不是報錯：設 0 或負數跑 1 輪，設 99 跑 10 輪；寫成字串的數字（`"7"`）照數字讀；
不是數字的值（`abc`、空字串、`null`）一律讀成 0，所以也只跑 1 輪。每輪之間等
`ipa_identity_sudo_refresh_retry_delay` 秒（預設 5，有效範圍 0–60，同樣截進範圍：設 99 等 60 秒，
負數與不是數字的值等 0 秒）；只在「有 client 要再試的下一輪」之前等一次，第一輪之前、以及沒有 client
要再試的輪都不等。只有暫時性的失敗才會再試：
成為 root 逾時（`Timed out waiting for become success`，Ansible 把它當成 unreachable，`until`／`retries`
不會重跑它）、連不上、task 逾時、`sss_cache -E`／讀 marker 逾時、重啟逾時，以及重啟後 60 秒內沒看到刷新。
已完成的 client 保留成功、不再被連線；FreeIPA 的寫入與使用者 reconcile 也不會因為重試而重做。重啟之後
「刷新沒在等待時間內出現」時，下一輪先只讀 marker 確認，不再 `sss_cache -E`、也不再重啟 SSSD：那次
刷新已經完成就算成功；讀不到任何證據才整個重做一次（含重啟）。`systemctl restart sssd` 被 helper 自己的
逾時殺掉時也是同樣處理，不是重做：systemctl 被殺掉不會取消 systemd 裡的 restart job，新的 SSSD instance
（與它啟動時的 full refresh）可能在 helper 離開之後才出現，這時直接再重啟一次會讓同一台 client 連續
重啟兩次。helper 在發出重啟前記下當下的 CLOCK_MONOTONIC 微秒（`issued`，與 systemd 的時間戳同一個時鐘），
下一輪的確認用 `systemctl show -p ActiveState -p ActiveEnterTimestampMonotonic sssd` 證明「發出重啟之後
有一個新的 instance 進入 active」，之後 marker 必須是新值、而且晚於那個 instance 進入 active 的那一秒才算
（和重啟有回傳時用 `restarted` 的規則相同）；證明不出新的 instance（重啟根本沒生效，或 job 還排在佇列裡
遲遲沒開始）時，確認失敗、整個重做一次，所以只要 marker 有變、卻沒有新 instance，也不會被算成完成。確認那一輪本身也可能連不上或逾時
（成為 root 逾時、task 逾時）：這時刷新有沒有完成仍然未知，下一輪繼續只讀 marker 確認，不重啟 SSSD；
這同樣受嘗試次數限制，所以一台確認一直連不上的 client 只會用完剩下的嘗試，最後列為 PARTIAL，
不會被再重啟。明確的拒絕不重試，原始診斷原樣留在訊息裡：
`sudo: a password is required`、找不到 `sss_cache` 或 `ldbsearch`、`sss_cache -E` 或重啟失敗、輸入無效、
helper 沒有輸出（例如 sudo 在 helper 開始前就結束：Ansible 回報
`Module result deserialization failed`，訊息會一併附上它收到的 `module_stdout`／`module_stderr`，
如 `sudo: sorry, you are not in the sudoers file`）。嘗試用完或不可重試的 client 讓 apply 以
`Authorization cache refresh PARTIAL` 失敗，訊息列出尚未完成的 client、嘗試次數與最後一次的原因；
FreeIPA 的變更保留，journal 的待更新義務不 ack，下一次相同的 apply 補做。
client 需要 `ldb-tools`（`freeipa-client-apply.yml` 安裝；較舊的 client 沒有它時，這一步會以
`ldbsearch not found; … re-run freeipa-client-apply.yml` 失敗並列為 PARTIAL，重跑一次 client apply 即可）。
成本：clients 是逐台序列處理，每台約 10 秒（SSSD 啟動後約 10 秒才做 sudo full refresh）；一台無回應
最多 105 秒、SSSD 連不上 FreeIPA 最多 60 秒。每多一輪重試，那些還沒完成的 client 最多再多一次這個
時間，再加上輪與輪之間的等待；已經完成的 client 沒有額外成本，所以一台持續逾時的 client 最壞約
`attempts` 倍（預設 3 倍）的單台時間，加上 `attempts - 1` 次等待。最壞執行時間的上限：一台每一輪都
`refresh-timeout` 的 client，每輪以 task 自己的上限 `ipa_identity_sudo_refresh_timeout + 45` 計，約
`attempts × (timeout + 45) + (attempts - 1) × delay`；用預設值（3 輪、`timeout` 60 秒、`delay` 5 秒）是
3 × 105 + 2 × 5 = 325 秒（約 5 分 25 秒）。clients 是逐台序列處理、等待只在輪與輪之間發生一次，所以
N 台都這樣時約 N × 3 × 105 + 2 × 5 秒（N = 3 是 955 秒）。這是用 task 上限算出的上界，不是實測值：
helper 自己的等待上限是 `timeout`，`refresh-timeout` 通常在大約 `timeout` 後就回報，task 上限多出的 45 秒
只在 client 沒有回應時才會用到。多出的 45 秒是這樣來的：重啟被逾時殺掉時，helper 還要用最多 10 秒檢查 SSSD
狀態、最多 10 秒把它啟動（共 `timeout + 20`），再加上連線最多 5 秒與成為 root 最多 7 秒（共 `timeout + 32`）；
舊的 30 秒不夠，helper 的 JSON（下一輪確認要用的證據）會先被 task 逾時蓋掉。
`sss_cache -E` 或重啟失敗（含逾時）時，helper 會再用
`systemctl is-active sssd` 檢查 SSSD 的實際狀態，沒在跑就啟動它，並把結果寫進錯誤訊息
（`SSSD is active`、`SSSD was inactive and was started`、`… could not be started`）；該 client 仍然列為
PARTIAL，不會因此被當成已完成。每次有授權變更的 apply 都會重啟每台 client 的 SSSD。重啟期間實測
（Ubuntu 24.04、AlmaLinux 9.8，各約 1 200 次對已快取使用者的 `getent`／`id`）沒有失敗；SSH 金鑰登入、
root 的 `sudo -l -U` 與第一次對尚未快取使用者的 `getent` 在 SSSD 重啟前後約 0.2 秒內各有 1–3 次失敗，
之後全部成功（密碼登入沒有測），clients 很多時仍請避開尖峰。範圍只有 `freeipa-client` 群組：
FreeIPA server 與 replica 不會被重啟（它們的 sudo 快取仍照 SSSD 自己的週期）。
其他 tags（例如 `--tags sudo`、`--tags C9`）或
`--skip-tags client-cache` 仍會先在 provider 的 journal 記下「待更新」，不會連到 clients，
並印出 `Report deferred authorization cache refresh` 提示；下一次選到 `identity`/
`client-cache` 的 apply 即使 IPA 已無變更也會更新全部 clients。`-e
ipa_identity_refresh_sssd_cache=false` 時同樣只記錄、不更新，改回 `true` 後的下一次 apply
會補做。要立即生效（`client-cache` 也選到 SSH 金鑰 tasks，會一併以名冊調和金鑰並驗證
各主機快取，因此仍要帶同一份名冊）：

```bash
... playbooks/apply/freeipa-identity-apply.yml --tags client-cache ...
```

### 4.5 更換 FreeIPA admin 密碼

admin 密碼存在兩個地方，兩份必須相同：

- vault vars 檔（例如 `.vault/main.yaml`）的 `ipa_admin_password`：`pilot deploy`、`pilot reconcile` 載入它；
  `pilot identity drift`、`pilot access drift`、`pilot access health` 的 drift probe 也載入它（vault 優先，
  跟 `freeipa-identity-apply.yml` 相同）：預設讀 `<--inventory 所在目錄>/.vault/main.yaml`（存在才載入），
  或用 `--vars-file <檔案>` 指定。pilot 只把檔案交給 `ansible-playbook`，不會讀它的內容。
  `--vault-password-file` 只有一個，同時用來解開加密的名冊與加密的 vars 檔，所以兩者必須用同一個 vault 密碼。
  明確指定的 `--vars-file` 不存在、是目錄、讀不到（權限等）、或加密卻沒帶 `--vault-password-file`，會在執行 probe 之前就報錯；
  自動偵測到的預設 `.vault/main.yaml` 若是加密的、又沒帶 `--vault-password-file`，或讀不到（例如 `chmod 000`），則略過它並在 stderr 印一行
  `skipping encrypted <路徑>: pass --vault-password-file or --vars-file ...` 或
  `skipping unreadable <路徑>: permission denied (pass --vars-file ...)`，改用名冊的密碼（跟這個功能出現之前相同，
  `access health` 也照常回報）。vars 檔是整份載入的（跟 apply 一樣），所以裡面的 `freeipa_domain`/`freeipa_realm`
  也會決定 probe 登入的 realm，`identity_admin_password`、`ipa_realm` 這類 key 同樣會蓋掉 probe 自己算出的值
  （跟 apply 相同）；ansible 自己的錯誤訊息可能把 vault 裡任何 key 展開後的值（包括密碼）寫進去，
  例如 vault 裡誤寫 `ansible_connection: "{{ ipa_admin_password }}"`，ansible 會回報
  `the connection plugin '<密碼>' was not found`，所以 pilot 完全不轉貼 ansible 的訊息文字（見下）。
  probe 固定以 `ANSIBLE_STDOUT_CALLBACK=default`、`ANSIBLE_CALLBACK_RESULT_FORMAT=json`、`ANSIBLE_NOCOLOR=1`、
  `ANSIBLE_FORCE_COLOR=0` 執行（環境變數優先於 ansible.cfg），不受操作者環境裡其他 callback 或顏色設定影響。
  probe 失敗時的訊息完全由 pilot 自己的固定文字組成，不轉貼任何 ansible 的訊息文字（`msg`、`[ERROR]` 的行、原始輸出）：
  pilot 不讀 vault，無法知道哪些字串是密碼，而 ansible 會把任何 vault key 展開進任何訊息，密碼 key 的樣式過濾擋不住
  句子裡的值。可能出現的只有：(1) probe playbook 自己的固定 gate 訊息（缺少 `ipa_admin_password`／名冊密碼時同時指名兩個來源，
  以及名冊 gate），輸出的是 pilot 自己那一份文字；(2) 少數固定的失敗類別，由 ansible 的穩定用語辨識、輸出 pilot 自己的措辭
  （`Connection refused`、`Connection timed out`、`Could not resolve hostname`、`Permission denied`、`Host key verification failed`、
  `ansible_connection` 指到不存在的 connection plugin、`ansible_python_interpreter` 指到不存在的 interpreter、
  加密檔需要 `--vault-password-file`／解密失敗、指令回傳非 0、樣板無法展開，值一律不顯示）；(3) vars 檔不是合法 YAML 時，
  ansible 會印出出錯的那一行，所以只回報「ansible 無法解析 <檔案:行:欄>，請確認是合法 YAML」；(4) `no_log` 的結果標示為被遮蔽；
  (5) 其他一切都是固定句「details withheld: ansible messages can echo values expanded from the vault vars file」。
  失敗的 task 名稱只在它是 probe 自己的 task 時才會顯示。要看被隱藏的細節請直接以 `ansible-playbook` 跑
  `playbooks/check/freeipa-access-drift-probe.yml`（輸出可能含 vault 的值，勿貼到工單）。`pilot identity drift`、
  `pilot access drift` 的錯誤與 `pilot access health` 的 `probe_error` 都用這個訊息。
  實跑摘要（vm-target 上的 FreeIPA，candidate `5075282c`）：[docs/evidence/freeipa-identity/2026-10-30-5075282.md](../evidence/freeipa-identity/2026-10-30-5075282.md)。
- 名冊的 `freeipa.admin.password`：`pilot roster remove-*`、`pilot access` 的其他子指令、drift probe 以外的檢查
  playbook（例如 capability probe、ever-applied 檢查）與 `--repair-managed` 的修復步驟（reconcile）只載入名冊，
  用它登入 FreeIPA；`freeipa-nfs-server-apply.yml` 的 gate 會檢查它等於 `ipa_admin_password`。
  drift probe 在 vault 沒有 `ipa_admin_password`（沒有這個 key、值是空的、或根本沒有 vault 檔）時才讀名冊的值；
  名冊的值若是 `{{ ipa_admin_password }}` 這類模板，沒有 vault 就無法使用，probe 會以固定訊息失敗並同時指名兩個來源
  （各至少 8 個字元）。vault 有值就一律用它，即使太短也不會改用名冊（跟 apply 一致）。
  已知限制：`--repair-managed` 的 reconcile 步驟、`pilot roster remove-*` 與上述檢查 playbook 尚未讀 vault，
  所以名冊的密碼是模板時它們仍然不能用。

在 FreeIPA 改完密碼後，用 `pilot edit` → `.vault/` → `main.yaml` → `ipa_admin_password` → 修改值 → 存檔。
存檔時，名冊裡仍是舊密碼的 `freeipa.admin.password` 會一併改成新密碼，畫面會列出每份名冊的結果。
只會自動改這個 workspace `.vault/` 目錄裡（不含子目錄）的 `*.yml`、`*.yaml` 名冊：預設的
`.vault/ipa-identity.yaml`，以及 `hosts.yml`、`group_vars/`、`host_vars/`（含子目錄裡的檔案）的
`freeipa_roster_file` 指到這裡的名冊；`pilot_edit_plan` 看到的名冊跟 apply 相同。名冊若是 symlink，
改的是它指向的檔案，link 本身保留。

下列名冊不會自動改，畫面會列為「未同步」；用 MCP 的 `pilot_edit_plan`／`pilot_edit_apply` 時，
同樣的內容會出現在結果的 warnings（只列路徑，不含密碼）：

- `.vault/` 以外或 `.vault/` 子目錄裡的名冊（例如 `~/.vault/ipa-identity.yaml`）；
- ansible-vault 加密的名冊或 `!vault` 加密值；
- 原本就跟舊密碼不同的名冊；
- 密碼沒加引號、而 YAML 可能把它讀成數字、日期或布林值的名冊（例如 `12345678`、`012345678`、
  `1e10`、`190:20:30`、`2024-01-01`、`yes`）：YAML 1.1（Ansible 載入 vars 檔所用）與 YAML 1.2 對這些值
  的判斷不一致，比對時可能不等於 vault 的字串。請把名冊與 vault 兩邊都寫成加上引號的值。`pilot edit`
  存進 vault 的新值一律是加引號的字串；vault 原本的值沒加引號時，pilot 無法判斷哪些名冊用的是它，同樣不會同步，
  畫面會提示逐一確認；
- 密碼經 YAML alias／merge key 取得，或寫成 flow mapping、多行 scalar（包括跨到下一行的加引號字串）的名冊；
  alias／merge key 自己指回自己的名冊（例如 `freeipa: &f` 底下 `<<: *f`）也一樣列為「未同步」，原因寫「YAML aliases or merge keys
  refer to themselves」，要手動修改；deploy／reconcile 的 preflight 讀不了這樣的名冊，會略過它、不比對；
- 新密碼含 `{{`、`{%`、`{#`：Ansible 會當成模板展開，pilot 無法得知實際密碼，所有名冊都不會改。
  vault 的值標成 `!unsafe` 時 Ansible 不展開它，pilot 會照常同步，名冊寫成 `!unsafe` 加引號的字串；
- 原本或新的 `ipa_admin_password` 是 `!vault` 加密值，或原本的值含 `{{`、`{%`、`{#`：pilot 不知道舊密碼，
  無法判斷哪些名冊用的是它，所有名冊都不會改，畫面會提示逐一確認。

**要跟著改的名冊正被另一個 `pilot` 名冊操作（`pilot roster remove-*`、schema 升級等）鎖住、lock 檔（名冊旁的
`*.pilot-migrate.lock`、`*.pilot-remove.lock`）不能用（這個使用者打不開或建不出來、是目錄或其他非一般檔案，
或因唯讀檔案系統、磁碟已滿、讀寫錯誤、不支援 flock 等原因開不了或鎖不了），或名冊本身這個使用者不能寫（例如
`0400`，root 除外）、不是一般檔案時，這次存檔會被拒絕**：vault 與名冊都不寫入，因為先存 vault 會讓名冊留在舊密碼，
而之後再存也不會補同步。pilot 會先鎖住每一份要跟著改的名冊並確認寫得進去，全部沒問題才寫 vault，再寫名冊。
在終端機會顯示「未存檔 …（修改還在）」與是哪一份名冊，畫面留在 vault 編輯器、修改沒有遺失，等那個操作結束
（或修好 lock 檔、名冊的權限）後再存一次即可。自動化時那一步會失敗，見下面的說明。只有上面清單裡的名冊
（加密、讀不懂、密碼形式 pilot 改不了、原本就不同）會列為「未同步」而讓存檔照常進行；要跟著改的名冊因為其他
任何原因寫不進去，存檔都會被拒絕。寫名冊時才發生的錯誤（例如磁碟已滿）無法事先知道：那時 vault 已經存好，
那份名冊會列為「未同步」。

**pilot edit 只在 `ipa_admin_password` 改變的那次存檔同步名冊。** 之後再存一次 vault 不會補同步，
所以名冊一旦跟 vault 不一致（上面列出的名冊、在 pilot edit 以外改了 vault，或加密的 `.vault/main.yaml`），
修正方式只有手動改名冊：把它的 `freeipa.admin.password` 改成 vault 的 `ipa_admin_password`
（明文名冊直接編輯該行；加密名冊用 `ansible-vault edit <名冊>`）。

只有 `.vault/main.yaml`（deploy 預設載入的 vault）會觸發同步；改其他 vault 檔的 `ipa_admin_password` 時只會提示。
`.vault/main.yaml` 本身是 ansible-vault 加密檔時，pilot 讀不到密碼：不會同步，preflight 也不會警告，名冊要自己更新。

lock 檔只由能寫這份名冊的使用者建立：不能寫名冊的使用者在建立 lock 檔之前就被拒絕，不會留下擋住別人的
lock 檔。pilot 建立的 lock 檔（只記錄 pid）讓所有能寫名冊的人都能開啟：名冊的 group 能讀或寫時 group 可讀，
other 能讀或寫、名冊帶 ACL，或 lock 檔擁有者不是名冊擁有者時 other 可讀（名冊還不存在時，看誰能在目錄裡建立
它）；只有擁有者能寫的名冊，lock 檔維持 `0600`。這個使用者擁有的既有 lock 檔若少了這些讀取權限（例如舊版 pilot 留下的 `0600`），會在下次取鎖時補上。
名冊旁的 lock 檔若是舊版 pilot 以 root（例如在 docker 裡）或其他使用者留下、這個使用者打不開，任何會寫名冊的
操作都會停下並說明是哪個 lock 檔：確認沒有 pilot 正在執行後，刪掉它或把它改回這個使用者擁有。
名冊被另一個 pilot 操作鎖住時，會先等最多約 0.25 秒再回報（plan 檢查真實名冊時只會短暫碰一下 lock 檔，
這段等待讓它不會害正在寫名冊的操作失敗）。
在終端機操作 `pilot edit` 時，遇到這種名冊、被鎖住的名冊或不能寫的名冊只顯示提示，不會結束編輯，稍後可以再試。
自動化時寫不進名冊的那一步會失敗，錯誤訊息列出名冊路徑與原因（被鎖住、lock 檔不能用或名冊不能寫，不含密碼），
不會回報成功；之後的處理依入口而不同：

- `pilot edit --actions`：停在失敗的那一步，之後的步驟不執行；**之前的步驟已寫入的內容保留，不會 rollback**。
- MCP `pilot_edit_apply`：整個 apply rollback，回傳錯誤而不是 `applied`。
- MCP `pilot_edit_plan`：plan 失敗。plan 在暫存複本上執行；存 vault 時會另外檢查要跟著改的真實名冊（鎖、
  能不能寫），所以這種 apply 會被拒絕的情況 plan 也會失敗。其他名冊寫入（例如新增使用者）plan 不檢查真實名冊，
  apply 時才會發現被鎖住或不能寫，並 rollback。

lock 檔是 symlink、FIFO 或另有其他名字（hard link）時一律拒絕使用。名冊本身有其他 hard link 時（例如備份工具留下的），
pilot 在 lock 檔之外再鎖名冊的 inode，所以經任何一個名稱寫入的 pilot 彼此互斥，檢查（plan 的探測）也一樣；
只有一個名稱的名冊不需要這把鎖。取鎖之後才多出 hard link 的名冊，這次寫入會被拒絕，請重試。

存檔留下的「未同步」名冊，`--actions` 會在 stderr 印成 `warning: …`（成功或之後某一步失敗都會印，因為
那次存檔已經保留下來）；`pilot_edit_plan`／`pilot_edit_apply` 放在結果的 warnings。都只列路徑，不含密碼。

MCP 的 `pilot_edit_plan`／`pilot_edit_apply` 只會寫這個 workspace `.vault/` 目錄裡的名冊（從其他地方以 symlink
指進 `.vault/` 的也算）：plan 無法預覽、apply 的 rollback 也無法還原 `.vault/` 以外的檔案。`freeipa_roster_file`
不論寫成絕對或相對路徑，plan 都照 apply 的方式解讀（相對於真實 workspace）。`freeipa_roster_file` 指到 `.vault/`
以外時，pilot 先在
暫存複本上試做那一步：真的要改名冊（例如啟用 freeipa-nfs-server 時補上還沒有的 `nfs.servers`、建立名冊）
就失敗並列出路徑，請改在終端機用 `pilot edit` 或手動修改；名冊已經是要的樣子（例如 `nfs.servers` 已有這台
主機）就照常通過，那份名冊只會被讀取，旁邊也不會留下 lock 檔。終端機與 `--actions` 不受這個限制。
plan 的暫存複本保留 `.vault/` 檔案之間的別名結構：指向同一個檔案的名稱（symlink、symlink 鏈、指向 workspace 外的
同一個檔案，或 hard link）在複本裡也是同一個檔案，寫其中一個名稱，plan 與 apply 列出的 `AffectedFiles`、diff 與
warnings 都包含它的所有名稱；複本裡的別名是指向複本內檔案的相對 symlink，不會指向複本以外，plan 仍然不會寫到任何真實檔案。
plan 的錯誤訊息、warnings 與檢查結果列的都是真實 workspace 的路徑，跟 apply 一樣，不會出現 plan 的暫存複本路徑。`hosts.yml` 記錄的 `freeipa_roster_file` 是
絕對路徑，plan 的 diff 顯示的也是真實 workspace 的路徑。

`pilot_edit_apply` 的某一步失敗而 rollback 時，名冊只還原「這次 apply 自己的寫入」蓋掉的內容。apply 開始前，
pilot 開始記錄這個 workspace `.vault/` 名冊（含 `.vault/` 裡 symlink 指到的檔案）的每一次寫入：在寫名冊的地方、
持有名冊鎖時記下寫入前與寫入後的內容。rollback 依這份紀錄逐一處理每份名冊（同一個檔案有兩個以上名字，例如
`.vault/` 裡的 symlink 或 hard link，只處理一次）。

哪些 `.vault/` 檔案算「名冊」，只看 apply **開始前**的狀態與這份紀錄，不看 apply 之後檔案裡有什麼內容（vault 編輯
可以讓任何檔案長得像名冊）：apply 開始前就存在，而且是 ansible-vault 加密檔、或名冊專屬的頂層 key（`schema_version`、
`freeipa`、`users`、`groups`、`hbac`、`sudo`、`nfs`）的值是 mapping 或 list（vault 編輯只寫 scalar，所以一般的 vault
檔不會這樣）、或是這個 workspace 指定的名冊（預設的 `.vault/ipa-identity.yaml` 與每個 `freeipa_roster_file`
指到的檔案，內容可以只有 scalar）；或者這次 apply 的紀錄裡有對它的寫入（這次建立的名冊也在內）。其他 `.vault/`
檔案（例如 `main.yaml`，即使這次 apply 加了 `groups` 之類的 key）不是名冊，一律還原成 apply 前的內容；這次建立、
紀錄裡沒有寫入的 `.vault/` 檔案，如果是別的 `pilot` 操作（`pilot roster add-user`、`pilot access`、decommission）在 apply 期間
建立的名冊，就**不移除**：依現在的內容判斷（加密、名冊專屬 key 是 mapping/list、或是 workspace 現在指定的名冊，
含預設 `.vault/ipa-identity.yaml`），保留並列入 warnings，在某一步執行期間出現的則留給人工檢查；只有 scalar-only、
非指定名冊的新檔案（vault 編輯唯一能建立的）直接移除。保守的邊界：vault 編輯以預設名稱 `ipa-identity.yaml` 建立只有
scalar 的檔案，與別人建立的名冊無法區分，也會保留。加密的非名冊檔（例如 `keycloak.yaml`）照名冊的方式處理，因為這次 apply
不會寫它：它在某一步執行期間被其他操作改過就保留給人工檢查。

名冊依下列規則處理：

- 已經是 apply 前的內容：不動。
- 這次沒寫過，而且不是在某一步執行期間被改的（在第一步之前、兩步之間或最後一步之後被其他 `pilot` 操作改過）：保留那個
  修改，不算 rollback 失敗。
- 這次寫過：還原成這次第一次寫入前的內容（這次建立的名冊則刪除），而且只在名冊仍是這次最後一次寫入的內容、
  沒被鎖住時才還原。其他操作在這次寫入**之前**存的修改（例如在 `save_vault` 之前，或同一步裡在同步寫入名冊
  之前）因此會保留。

保留了其他操作修改的名冊會列在結果的 warnings：MCP 回傳的錯誤訊息（`rollback kept: …`）與 audit 目錄的
`validation.json`，只列路徑，不含密碼。下列情況 pilot 不動那份名冊，改為回傳錯誤，逐一列出路徑與原因（不含密碼）：

- 這次寫過之後又被其他操作改過或刪掉，或正被鎖住、lock 檔不能用；
- 其他操作在這次的兩次寫入之間改過它：還原會連那個修改一起蓋掉；
- 這次的寫入是原地覆寫，而且中途失敗：名冊的內容不明；
- 它在某一步執行期間被改過，但這次沒有任何寫入紀錄：pilot 無法分辨是誰改的，所以不還原。

這些檔案可能同時有這次 apply 與其他操作的修改，請手動檢查；其中是明文名冊的，也要確認它的
`freeipa.admin.password` 跟 vault 的 `ipa_admin_password` 相同（加密檔沒有這項提示）；其他檔案照常 rollback。
上面定義之外的 `.vault/` 檔案（例如 `main.yaml`）與其他 managed files 照舊一律還原成 apply 前的內容。

同一個 `pilot mcp` process 裡兩個 apply 的名冊重疊時（例如一個 workspace 的 `.vault/` 名冊是 symlink，指到另一個
workspace 正在 apply 的名冊，或兩個 workspace 的名冊是同一個檔案的 hard link），後來的 apply 在寫入任何東西之前
就被拒絕，MCP 回傳 `workspace_locked`，等前一個結束後再試。這段保護涵蓋整個 apply，包括失敗時的 rollback：
rollback 開始時 pilot 只是停止記錄寫入（rollback 自己的還原寫入不算這次 apply 的），名冊仍保留給這次 apply，
rollback 做完才放掉，所以另一個 apply 不會在這段期間登記進來、把還原寫入當成自己的。

pilot 寫名冊的方式：

- 通常在名冊所在目錄建一個暫存檔（`.<名冊檔名>.pilot-tmp-*`），先設成名冊原本的擁有者與權限、確認它的延伸屬性
  （POSIX ACL、SELinux label、`user.*` 等）跟名冊相同，才寫入內容並換名取代名冊，其他程式不會讀到寫到一半的檔案。
- 名冊另有 hard link、帶 POSIX ACL、這個使用者不能在目錄裡建立暫存檔、暫存檔無法設成原本的擁有者（例如
  非 root 使用者寫別人的名冊），或暫存檔的延伸屬性跟名冊不同（例如目錄有 default ACL，新檔案會繼承它而讓更多人
  讀得到名冊；或名冊帶有新檔案沒有的 SELinux label、`user.*` 屬性）時，改為直接覆寫原檔：inode、權限、擁有者、
  hard link、ACL 與其他延伸屬性都不變，但沒有取鎖的讀者可能短暫讀到寫到一半的內容。換名本身因為名冊位置而被拒
  （`EBUSY`：名冊是單一檔案的 bind mount，例如 `docker run -v <名冊>:<名冊>`；`EXDEV`；`EPERM`／`EACCES`：例如別人
  擁有的 sticky 目錄）時也改為直接覆寫。直接覆寫會讓名冊變大時，先預留空間，磁碟或配額已滿會在改動任何內容前
  失敗、名冊保持原樣；寫入中途失敗時錯誤會說明名冊可能只寫了一部分，請手動檢查。暫存檔因為其他原因（磁碟或配額
  已滿、檔案描述子用完）建不出來或寫不進去，或換名因其他原因失敗時，寫入失敗、名冊保持原樣，不會改為直接覆寫。
- 這個使用者沒有寫入權的名冊（例如 `0400`）或不是一般檔案的名冊拒絕寫入（root 可以寫 `0400`）。
  schema 自動升級也一樣：在建立備份之前就拒絕，不留下備份檔；`pilot deploy`、`pilot reconcile` 印出
  warning 後繼續，要升級請先讓這個使用者可以寫名冊（或用 root 執行）。
- 寫入失敗時名冊保持原樣，只有直接覆寫原檔寫到一半時例外，錯誤訊息會說名冊可能只寫了一部分；
  schema 升級遇到這種情況會改回原本的內容（備份檔照樣保留）。
- 新建立的名冊權限是 `0600`；以 root 執行（例如 `docker run` 裡的 pilot-cli）時，擁有者跟所在目錄相同，
  schema 升級的備份檔則給名冊的擁有者。
- pilot 被中斷而留下的暫存檔，會在下一次有 pilot 取得這份名冊的鎖時清掉（只清超過兩分鐘的）。
- 含密碼的暫存副本——plan 的暫存複本（含 `.vault/` 檔案）、試做外部名冊時的副本、加密名冊（`pilot roster remove-*`
  等）解密後的明文——都放在系統暫存目錄下一個只有這個使用者能進入（權限 `0700`）的新目錄裡（`pilot-edit-plan-*`、
  `pilot-roster-scope-*`、`pilot-roster-decrypt-*`），用完連同 lock 檔整個刪掉（加密名冊 schema migration 的明文候選檔不在這些目錄裡，是名冊旁的 `0600`
  暫存檔，由上一點的兩分鐘規則清掉）；pilot 被中斷而留下時，下一次建立同類目錄時清掉（只清這個使用者、已經
  結束的 pilot 留下的）。「已經結束」不以 pid 判斷：每個目錄裡有 `.pilot-alive` 標記檔，建立它的 pilot 持有該檔
  的 flock 直到結束，清理者只有拿得到這把鎖才刪，所以在別的 PID namespace（bwrap 沙箱、掛載同一個 `/tmp` 的
  容器）裡的 pilot 不會刪掉還在使用的目錄。被殺掉的 pilot，kernel 會放掉它的鎖，目錄在下一次建立時才清掉；
  沒有標記檔的目錄（舊版 pilot 留下的）要超過 10 分鐘、且名稱的 pid 在清理者自己的 namespace 也不存在才刪。

已知限制：

- rollback 的寫入紀錄記的是 pilot 這個 process 寫名冊的動作，不是哪個操作寫的：同一個 `pilot mcp` process 裡
  另一個工具在 apply 期間寫了同一份名冊，會被當成這次 apply 的寫入。
- 有 hard link 的名冊一律直接覆寫原檔（上面第二點），改的是同一個檔案：它的其他名稱（例如備份工具留下的 hard
  link）也會看到新內容，pilot 無法只改其中一個名稱。
- 名冊以單一檔案 bind mount 進容器時，容器裡的 pilot 把 lock 檔建在容器裡那個目錄，主機上的 pilot 建在主機的
  目錄，兩者不會互相排斥。不要讓容器內外的 pilot 同時寫同一份名冊（或改為 mount 整個 `.vault/` 目錄）。

不要把名冊的密碼改成 `"{{ ipa_admin_password }}"`：上面那些只載入名冊的指令會因變數未定義而失敗。
明文 vault 與名冊不一致時，`pilot deploy`、`pilot reconcile` 開始前會印出 warning；vault 的
`ipa_admin_password` 含 `{{`、`{%`、`{#` 或是 `!vault` 加密值時，warning 改為列出無法比對的名冊；vault 或名冊的密碼
沒加引號、YAML 可能把它讀成數字、日期或布林值時，warning 會說明要加引號。這個 preflight 一律拿名冊跟 inventory
旁的 `.vault/main.yaml` 比對：它在詢問這次要用哪個 vault 檔之前執行，所以這次改用別的 vault 檔時，它比對的不是那份檔案。
freeipa-nfs-server 的 gate 也會擋下，並指出是哪一份名冊。三者都不會顯示密碼，修正方式都是上面的手動修改；
例外是 Ansible 無法展開的值：vault 的 `ipa_admin_password` 或名冊的密碼含不成對的 Jinja 符號（例如
`Vault{{Secret9`）時，gate 展開它就失敗，ansible-core 2.19 會在錯誤的 Origin 段落印出那個檔案的那一行，密碼也在其中，
`no_log` 也擋不住（它只隱藏 task 的結果）。pilot edit 不會同步含 `{{`、`{%`、`{#` 的 vault 值，preflight 也會警告。

最新實機驗證（2026-10-29，candidate `09119dd`，兩台全新 VM）：site chain 通過（L1–L6，`freeipa-server.md` 20/20），
gate 的通過、失敗與手動修正後的復原都已驗證；`pilot edit --actions` 輪替成功，名冊被持有時拒絕存檔，
以 hard link 共用 inode 的名冊在被持有時也拒絕存檔、釋放後兩個名字都拿到新密碼；名冊的 YAML alias 有環
或是 40 層 merge fan-out 時，`pilot edit --actions` 不當機也不卡住（約 0.2 秒），vault 照存、名冊原樣；
有環時警告指名「alias 或 merge key 指向自己」；fan-out 且名冊裡有 admin 密碼時，警告帶的是 YAML 函式庫自己的
`excessive aliasing` 上限（不是 pilot 的守衛）；fan-out 且名冊沒有 admin 密碼時沒有東西要同步，也就沒有警告。見[實跑紀錄](../evidence/freeipa-nfs-server/2026-10-29-09119dd.md)。這份紀錄的受測樹是 `09119dd`
的 Go 程式碼與 playbook；之後只加了測試、`.github/workflows/ci.yml`（`playbook-lint` 的逾時）、文件與這份紀錄，
沒有改任何正式程式碼、playbook、spec 或 fixture（可用 `git diff 09119dd HEAD --stat` 驗證）。實機只走了
`pilot edit --actions` 的存檔路徑、hard link 名冊的 inode 鎖、循環／fan-out YAML 的守衛（`pilot edit` 同步與
`pilot deploy --preview-only` 的名冊 migration 步驟）與 playbook chain。下列程式碼沒有實機觸發，只有本機單元與整合測試：

- apply rollback 的還原路徑（journal 記錄、保留別的 process 的修改）：`--actions` 不會 rollback，MCP apply 才會。
- plan 的探測（`ProbeRosterWrite`）與 plan 的暫存複本，以及 MCP plan/apply：實機只用了 `--actions`。
- `PrivateTempDir` 以持有的 flock 判斷建立者是否還在（含跨 PID namespace）的清掃。
- deploy preflight 的 `warnFreeIPARosterAdminDrift` 對循環名冊做出判斷：preflight 在那之前就把解析不了的名冊略過了。

較早的紀錄仍保留：[22cad092](../evidence/freeipa-nfs-server/2026-10-28-22cad09.md)（hard link 名冊的 inode 鎖）與
[3b4bdb1](../evidence/freeipa-nfs-server/2026-10-28-3b4bdb1.md)。`playbooks/apply/freeipa-nfs-server-apply.yml` 的
sha256 在 `3b4bdb1` 是 `88247b6e…`，之後是 `945657769b99…`，差別只在 no_log 名冊 gate 的 `fail_msg` 文字與註解。

### 4.6 比對名冊與 FreeIPA 現況：`pilot identity drift`

`pilot identity drift <名冊> -i <inventory>` 唯讀地比對名冊與 FreeIPA 現況，涵蓋 HBAC/sudo grants、`auth_policies`、
`account_policies`、`password_policies`、使用者驗證類型；加上 `--include-users-groups` 後另外比對名冊的 users/groups
（見下）。admin 密碼的來源與失敗訊息見 §4.5。它不會修改 FreeIPA（`--repair-managed` 除外，且不併用下面兩個新旗標）。

輸出（**這一節描述目前有效的契約；`--format json` 的形狀對所有使用者都變了**）：

- table：每列 `<category>\tname=<名稱>\taction=<動作>\tdetail=<說明>`，開頭一行
  `partial coverage; not inspected: [...]` 列出尚未涵蓋的項目；沒有差異時印 `no drift found within inspected scope`
  （不是「完全一致」：未涵蓋的項目沒有被檢查）。
- `--format json`：版本化 envelope
  `{"schema_version": 1, "complete": false, "covered": [...], "uncovered": [...], "items": [{"category","name","action","detail"}]}`。
  `items` 依 category、name、action、detail 排序，沒有差異時是 `[]`（不是 `null`）；`complete` 在 phase 1 一律是 `false`
  （還有手寫 HBAC/sudo 規則附件、hosts/hostgroups/netgroups、密碼動作沒有比對）。這取代了舊的 `{"Items": [...]}`
  （沒有差異時是 `{"Items": null}`）：讀舊形狀的腳本要改讀 `items`。
- `--exit-code`（CI 用）：`0` 完整涵蓋且沒有差異（phase 1 還到不了：涵蓋不完整，所以乾淨的執行也回傳 `3`）、`1` 錯誤、`2` 有 apply 會處理或需要人工處理的差異
  （任何 action 不是 `report`）、`3` 只有 report-only 的差異，或涵蓋不完整。沒有這個旗標時，有差異也回傳 `0`。
- action 詞彙：`create`、`delete`、`update`、`add_member`、`remove_member` 是 apply 會做的事；`manual` 是 apply 會失敗、
  要人工處理的狀態；`report` 是 apply 不會碰的物件（只報告）。

`--include-users-groups`（opt-in）比對的範圍與語意：

- user：不存在（`user_missing`）、roster `state: absent` 但還在（`user_should_be_absent`）、停用/啟用（`user_enabled`）、
  屬性（`user_attribute`，只列欄位名稱）、SSH 公鑰集合（`user_ssh_keys`，只列數量）、roster 沒有的使用者
  （`user_unexpected`，report-only）。
- SSH 公鑰以 FreeIPA 自己的正規化後整串比對（options、type、blob、comment 都算）：只改 comment 或只改 options，
  apply 也會改寫該使用者，drift 同樣報告；只有 roster 管理 `ssh_keys` 的使用者才會解析金鑰。輸出只有雜湊與數量，
  不含金鑰內容。
- `email` 沒有 `@` 時，比對前先補上 FreeIPA 的預設 e-mail domain（FreeIPA 也是這樣儲存）。
- preserved 使用者（`ipa user-del --preserve`，`user-find` 預設看不到）：roster `state: absent` 的會被 apply 永久刪除
  （`user_should_be_absent`/`delete`）；roster `present` 的 apply 無法建立（`user-add` 回 already exists，之後
  `group-add-member` 失敗），回報 `user_preserved`/`manual`，要先還原（`ipa user-undel`）或刪除；roster 沒有的只報告。
- group：不存在（`group_missing`）、成員缺少（`group_member_missing`）、成員多出（authoritative 群組是
  `group_member_extra`，apply 會移除；累加式群組是 `group_member_unmanaged`，只報告）、roster 沒有的群組
  （`group_unexpected`，report-only）。只看直接成員，不看 `memberof`（巢狀間接成員）。Pilot 自己的
  `pilot-internal-history-g-<sha256>` 歷史 marker group 不列入。
- 需要探測主機（預設 `freeipa-server` 群組的第一台）上有 FreeIPA Python client（`ipalib`、`ipapython`）與
  `/usr/bin/python3`。observer 失敗時錯誤訊息是固定文字，指名哪一類失敗（缺 Python client、沒有 Kerberos 憑證、
  API 呼叫失敗、搜尋被截斷、roster 的公鑰無效…），不含例外文字；失敗是錯誤，不是空報告。

`--repair-managed` 的行為不變（印出 apply 的輸出，可搭配 `--format json`），但不能與 `--include-users-groups` 或
`--exit-code` 併用：repair 只修 grants 時代那幾類，不修 users/groups。

實跑摘要（2026-10-30，candidate `3a40ee11`，tree `4056b686`，單台拋棄式 vm-target 上的 FreeIPA 4.13.4）：從安裝後 snapshot 還原的 realm 上（先套用 legacy 與 v2 fixture，再跑 `vm-target test`）identity apply 的 `vm-target test` verify **24/24 PASS**、冪等 `changed=0`；tag-scoped apply 皆 `failed=0`；drift 的 perturb → drift（exit 2）→ apply → drift（exit 3、0 個 actionable）→ 重跑 `changed=0` 全部通過，含 preserved 使用者、沒有 `@` 的 e-mail、只改 comment／options 的公鑰；drift 前後 FreeIPA 狀態相同；drift 輸出（含 `-vvv`）沒有任何密碼或 sentinel。observer 自己的失敗類別都沒有在實機觸發（只有 fake ipalib 的 real-Ansible 測試涵蓋）；實機走過的失敗只有名冊公鑰 gate 與既有 probe task。見 [evidence](../evidence/identity-drift-178/2026-10-30-3a40ee1.md)。

---

## 5. 冪等性

每個 task 都把「already exists / already a member」當 no-op（`changed_when` /
`failed_when` 對齊 `freeipa-server-apply.yml`）。重跑同一份名冊 → `PLAY RECAP`
的 `changed=0`。

例外：密碼沒有可 diff 的 read-back，且 `ipa passwd` 是 admin reset，不管密碼值
有沒有變都會把帳號重新標成「下次登入強制改密碼」。所以 apply 只在下列情況執行
`ipa passwd`（並因此 `changed`）：

- 帳號在 FreeIPA 還沒有密碼（沒有 Kerberos key）：用 `password:` 初始化，不看
  `force_password`。
- `force_password: true`（canonical roster 是 `password.preserve_existing:
  false`）：要求重設已有的密碼。使用者還在用上次重設的密碼時不會重複重設；使用
  者自己改過之後，下一次 apply 會再重設一次，所以重設完成後把這行拿掉（或設
  `false`）。

判斷依據是 `ipa user-show --all --raw` 的 `krbLastPwdChange` 與
`krbPasswordExpiration`。查不到某個使用者的狀態時，apply 直接失敗，不會把它
當成「還沒有密碼」而重設。`ipa passwd` 本身失敗時，apply 也會失敗，並列出使用者
與 `ipa: ERROR:` 訊息（不含密碼）；其他使用者的密碼仍會先處理完。（2026-10-15 之前，`force_password: true` 的使用者每
次 apply 都會被重設，即使已經自己改過密碼；還沒完成首次改密碼的使用者也每次
都會被重設。）

2026-10-16 起，apply 不再發出已知是 no-op 的呼叫：
- 先用 `ipa user-find --pkey-only` 讀出全部使用者與停用的使用者。已存在的不再 `user-add`；已是名冊狀態的不再 `user-enable`／`user-disable`。
- 先用 `ipa group-find --pkey-only` 讀出全部群組，已存在的不再 `group-add`。
- 成員查詢已列出的直接成員不再 `group-add-member`。

成員比較不分大小寫：名冊寫 `team-Child`，FreeIPA 存成 `team-child`，兩者視為同一個成員，不會被撤銷再加回。sudo 指令路徑例外：FreeIPA 保留它的大小寫、也只認原本的寫法，所以名冊與 FreeIPA 的寫法要一致。

讀不完整時，apply 會在該清單所保護的使用者或群組變更前失敗：查詢被截斷，或
`Gate: the user listings were parsed completely`／`Gate: the group listing was parsed completely`
讀不懂輸出。後者通常是 `ipa` 輸出被翻成其他語言：ssh session 的 `LANG` 來自 server
的系統語系（`/etc/locale.conf`），不是英文且裝了該語言時，`ipa` 就印那個語言。這支
playbook 只認英文輸出。

120 位使用者、40 個群組的穩態重跑從 1,189 次 API 呼叫降到 642 次；交錯實測 base
為 812.0 秒，candidate 兩輪為 524.3／554.7 秒。混合大小寫的 nested-group 關係不再
被移除或重加；首次可能新增該 roster 寫法的 group-history marker，第二輪 `changed=0`。
見 candidate `d874c3f` 的[實跑摘要](../evidence/freeipa-identity/2026-10-19-d874c3f.md)。

---

## 5.1 SSH 公鑰管理（免每台機器維護 authorized_keys）

在 user 底下加 `ssh_keys:`（一串完整公鑰行：type + base64 + 選填註解）。原理與注意事項：

- **集中存放**：金鑰寫進 IPA 的 `ipaSshPubKey` 屬性；**已 enroll 的 client** 上的
  sshd 透過 `AuthorizedKeysCommand /usr/bin/sss_ssh_authorizedkeys` 由 SSSD 動態取用。
  `ipa-client-install` 預設就設好 sshd + SSSD 這段，**不需要**在每台主機維護
  `~/.ssh/authorized_keys`。
- **宣告式（重要）**：`ssh_keys:` 列的就是該帳號**完整**的金鑰集合。playbook 用
  `ipa user-mod --sshpubkey=...` **整組取代**。所以：
  - 換金鑰 → 改 list 內容再套用。
  - **撤銷金鑰 → 從 list 拿掉再套用**（不是留著不管）。撤銷最後一把時寫成空 list
    （`ssh_keys: []`；canonical roster 是 `ssh_keys: {authoritative: true, values: []}`），
    playbook 會送 `--sshpubkey=` 清空。2026-10-15 之前空 list 不會清除任何金鑰
    （issue #113）。整個省略 `ssh_keys` 則表示不管理該帳號的金鑰，既有金鑰保持不變。
  - **主機端的生效時間（#114 已通過多主機 VM 驗收，2026-10-22）**：apply 在變更前
    將待辦寫入 provider 的 `/var/lib/pilot-identity/ssh-cache.json`，針對 inventory
    的 enrolled client/server/replica 與 provider 本身逐使用者失效快取，再比對
    SSSD 回傳的完整 key set。每個配對最多 45 秒；N 個待辦循序執行，不能承諾
    整個 fleet 固定 60 秒內完成。成功 apply 才表示全部 scope 已收斂；SSH 登入
    驗收要求完成後 10 秒內新連線拒絕舊 key。既有 session 不會被終止。
    失敗、離線或 deferred 主機保留待辦，apply 非零回報 PARTIAL；重跑同一份 roster
    僅重試待辦。首次採用會驗證所有 managed 配對，並對 enrolled clients 做一次非金鑰
    授權快取更新（journal 還沒有紀錄可證明先前的 run 已更新全部 clients）；完成後
    無變更 apply 不操作 clients。
    勿刪除 journal，也勿平行對同一 provider 執行 identity apply。完整邊界與驗收矩陣見
    [已驗收契約](../superpowers/specs/2026-10-22-ssh-key-cache-convergence.md) 與
    [目前有效 evidence](../evidence/freeipa-identity-ssh-cache/2026-10-27-2c35804-live.md)。
    `ipa_identity_refresh_sssd_cache` 僅控制既有非金鑰授權更新；SSH 流程不受它停用。
    原 #115 實測的約 60 秒至超過 16 分鐘延遲仍是歷史基線，不能當作本次修正的驗收證據。
  - **永久退役主機（#226）**：保留 canonical host entry，明確設為 `state: absent`；正常路徑使用 host decommission 的 plan/apply/resume。alias 由實際 inventory 的唯一 `ipa_client_fqdn` 或既有退役 receipt 綁定。已移除 inventory 的舊待辦必須提供單次精確 alias/FQDN/stage、原因與來源 mapping；缺席本身不授權丟棄。中央 host/DNS 清理確認後，journal 才記錄獨立的 `retired` audit 並解除該 alias 的待辦；離線與 deferred 主機繼續保留。退役 alias 不接受兩種 cache refresh，最終 gate 讀回最新 journal。舊 plan 無 alias 時只能由可信原 Host.Name 恢復，否則重新 plan 或明示 mapping recovery；不猜 FQDN 為 alias。欄位與完整 acceptance 邊界見 [退役契約](../verification/freeipa-identity.md#161-永久退役與-ssh-傳播待辦契約issue-226)。
  - 一次多把金鑰 → list 放多行即可。
  - journal 的 I/O 錯誤必須修復後重試；已看得到退役 receipt 時仍不能略過持久化確認。無變更重試會同步既有 file/directory，退役狀態查詢也會在既有鎖下確認同步，失敗就拒絕完成。這些確認不改寫 receipt、epoch、金鑰或待辦。
- **純金鑰帳號**：省略 `password:`、只給 `ssh_keys:`，就是完全 key-based、無密碼登入
  （對齊 FreeIPA workshop 的 SSH key-management 流程）。
- 金鑰走 `argv`（非 shell）傳入，內含空格/base64 不會被 shell 破壞。

```bash
# 只推金鑰、不動其他
pilot vm-target run --name alma-vm \
    playbooks/apply/freeipa-identity-apply.yml \
    -e target_group=all \
    -e @~/.vault/ipa-identity.yaml \
    --vault-password-file ~/.vault/vault-pass \
    --tags sshkeys
```

> 產生新金鑰對：`ssh-keygen -t ed25519 -C 'alice@laptop'`，把 `*.pub` 內容整行貼進
> 名冊的 `ssh_keys:`。私鑰留在使用者自己機器上，**絕不**進名冊。

---

## 5.2 主機分權：不是每個人都能碰每一台主機

「權限」在 FreeIPA 裡分兩層，兩層都要設對，缺一層就不是真的分權：

| 層 | 管什麼 | 預設行為（不設規則時） |
|----|--------|----|
| **HBAC**（`ipa_hbac_rules`） | 能不能**登入**某台主機（SSH/PAM） | IPA 內建 `allow_all` 規則放行**所有已 enroll 使用者登入所有已 enroll 主機** |
| **sudo**（`ipa_sudo_rules`） | 登入後**能執行什麼** | 每條 rule 若沒給 `hosts:`/`hostgroups:`，預設 `hostcat: all`（套用到所有主機）；同理，沒給 `allow_commands:` 時預設 `cmdcat: all`（套用到所有指令） |

也就是說：只把 sudo rule 改成 host-scoped 是不夠的——沒關掉 `allow_all`，任何
enrolled 帳號還是能直接 SSH 到不該碰的主機（雖然到了那台可能沒有 sudo 權限，
但一般帳號本身的操作範圍就已經不該開放）。

### 5.2.1 先分組：`ipa_hostgroups`

```yaml
ipa_hostgroups:
  - name: webhosts
    desc: "Front-end / web tier"
    hosts: [web1.ipa.pilot.internal, web2.ipa.pilot.internal]
  - name: dbhosts
    hosts: [db1.ipa.pilot.internal]
```

`hosts:` 填的是**已 enroll**的 client FQDN（先跑過 `freeipa-client` 的 apply
把主機 enroll 進 IPA，這裡才有東西可分組；用 `ipa host-find` 確認名稱）。

### 5.2.2 控制登入：`ipa_hbac_rules`

```yaml
ipa_hbac_rules:
  - name: developers-login-web      # developers 只能 SSH 進 webhosts
    hostgroups: [webhosts]
    services: [sshd]
    groups: [developers]
  - name: sysops-login-all          # sysops 沒給 hosts/hostgroups → 全主機皆可登入
    services: [sshd]
    groups: [sysops]
```

- 省略 `hostgroups:`/`hosts:` → 該規則 `hostcat: all`（比照 sudo rule 的慣例）。
- 省略 `services:` → `servicecat: all`（不限存取方式）；通常明確給
  `services: [sshd]` 較安全、範圍清楚。
- 規則建好、涵蓋所有你要的登入路徑後，**務必**在名冊頂層（跟
  `ipa_admin_password` 同層）加：

  ```yaml
  ipa_hbac_disable_allow_all: true
  ```

  不然內建 `allow_all` 仍然放行所有人登入所有主機，前面的規則形同虛設。

  > 分階段上線建議：先加 HBAC 規則、`--check --diff` 確認涵蓋到位、實際登入
  > 測試沒問題，**最後一步**才把 `ipa_hbac_disable_allow_all` 設 `true` 套用，
  > 避免中途把自己鎖在門外。

  > **`services:` 只給 `sshd` 是不夠的，一旦真的關掉 `allow_all`。** SSSD 的
  > `access_provider = ipa` 對**每一個** PAM service 都各自做一次 HBAC 檢查，
  > 不是只在登入時檢查一次。內建的 `allow_all`（以及 `allow_systemd-user`，
  > 它自己的 `HBAC Services` 也含 `sshd`）平常會順便涵蓋 `sudo` 這個 PAM
  > service，讓人誤以為「登入規則對了、sudo 就會對」。實際關掉 `allow_all`
  > 後，只列 `services: [sshd]` 的規則仍然讓使用者登入成功，但主機上任何
  > `sudo` 呼叫都會失敗：`sudo: PAM account management error: Permission
  > denied`，即使 `ipa sudorule-show`/`ipa hbactest --service=sshd` 都顯示
  > 正常（2026-07-16 全新 3-VM 環境實測重現；`ipa hbactest --service=sudo`
  > 對同一個使用者/主機回報 `Access granted: False`，加上 `sudo`/`sudo-i`
  > 到 `services:` 後才變成 `True`，即時生效不需要重開機）。**只要規則需要
  > 讓使用者在該主機上執行 `sudo`，就把 `sudo`（用 `sudo -i` 就再加
  > `sudo-i`）一起列進 `services:`**，不要只靠 `sshd`。

### 5.2.3 控制主機上的權限：host-scoped `ipa_sudo_rules`

```yaml
ipa_sudo_rules:
  - name: developers-restart-web    # 省略 hostcat，改用 hostgroups
    hostgroups: [webhosts]
    allow_commands: [/usr/bin/systemctl]
    groups: [developers]
```

跟既有 `hostcat: all` 的寫法並存：一份名冊裡有些 rule 全主機適用（保留
`hostcat: all`），有些只在特定 hostgroup/host 生效（給 `hostgroups:`/`hosts:`）
即可，不用整批改。

---

## 5.3 主機分權驗證演練（實測，2026-07-17）

> 本節原為獨立文件 `docs/runbooks/freeipa-hostauthz-test-plan.md`
> （2026-07-03 首次撰寫），2026-07-17 整併進本檔並用當次整併驗證的環境
> **重新實跑**，下方為該次真實輸出。目的：證明 §5.2 定義的 hostgroup /
> HBAC / host-scoped sudo 三個資料維度組合起來，真的能做到「不同使用者在
> 不同主機擁有不同權限，且不是所有人都能碰所有主機」，並且驗證
> **infra-as-code reconciler 的撤銷語意**——從名冊移除一項、重新 apply，
> live state 必須真的被撤銷，不是留著不管。

### 5.3.0 拓撲

一台 server + 兩台 client（本次重測用既有 pool 中的 `freeipa-server`、
`client-vm`〔角色 webhosts〕、`nexus`〔角色 dbhosts，重測時把它從
Workstream A 的 S3 目的地重置後重新 enroll 成第二台 FreeIPA client〕）：

| 角色 | target 名稱 | FQDN |
|---|---|---|
| server | `freeipa-server` | ipa1.ipa.pilot.internal |
| webhosts client | `client-vm` | client-vm.ipa.pilot.internal |
| dbhosts client | `nexus` | nexus.ipa.pilot.internal |

測試名冊 `~/.vault/ipa-identity-test.yaml`（假帳號、repo 外，跟正式名冊分開）：

```yaml
---
ipa_groups:
  - { name: hz-web, desc: "TEST — web-tier access" }
  - { name: hz-db,  desc: "TEST — db-tier access" }

ipa_users:
  - { name: hz_web, first: Hz, last: Web, password: "TestWebPass123", groups: [hz-web] }
  - { name: hz_db,  first: Hz, last: Db,  password: "TestDbPass123",  groups: [hz-db] }

ipa_hostgroups:
  - { name: webhosts, desc: "TEST — web tier", hosts: [client-vm.ipa.pilot.internal] }
  - { name: dbhosts,  desc: "TEST — db tier",  hosts: [nexus.ipa.pilot.internal] }

ipa_hbac_rules:
  - { name: hz-login-web, hostgroups: [webhosts], services: [sshd, sudo, sudo-i], groups: [hz-web] }
  - { name: hz-login-db,  hostgroups: [dbhosts],  services: [sshd, sudo, sudo-i], groups: [hz-db] }

ipa_sudo_rules:
  - { name: hz-web-systemctl, hostgroups: [webhosts], allow_commands: [/usr/bin/systemctl], groups: [hz-web] }
  - { name: hz-db-systemctl,  hostgroups: [dbhosts],  allow_commands: [/usr/bin/systemctl], groups: [hz-db] }
```

> 跟 2026-07-03 原始名冊的差異：HBAC rule 的 `services` 這次直接帶
> `[sshd, sudo, sudo-i]`，不是只有 `[sshd]`——這是套用 §5.2.2 已經記載的
> gotcha（關掉 `allow_all` 後，只列 `sshd` 的規則會讓登入成功但 `sudo`
> 全部失敗）預先修正，不是本次演練才發現的新問題。

### 5.3.1 T1 — Dry-run

```bash
go run ./cmd/pilot vm-target run --name freeipa-server playbooks/apply/freeipa-identity-apply.yml \
    -e @~/.vault/main.yaml -e @~/.vault/ipa-identity-test.yaml --check --diff
```

真實輸出：所有 `command`/`shell` 類 task 在 `--check` 下如預期 `skipping`，
每個 loop item 的 label 正確印出（`hz-web-systemctl hostgroup webhosts` 等）；

```
PLAY RECAP *********************************************************************
freeipa-server             : ok=4    changed=0    unreachable=0    failed=0    skipped=51   rescued=0    ignored=0
```

### 5.3.2 T2 — 實際套用 + 冪等性

```bash
go run ./cmd/pilot vm-target run --name freeipa-server playbooks/apply/freeipa-identity-apply.yml \
    -e @~/.vault/main.yaml -e @~/.vault/ipa-identity-test.yaml
```

```
PLAY RECAP *********************************************************************
freeipa-server             : ok=36   changed=15   unreachable=0    failed=0    skipped=19   rescued=0    ignored=0
```

立刻重跑一次：

```
PLAY RECAP *********************************************************************
freeipa-server             : ok=36   changed=1    unreachable=0    failed=0    skipped=19   rescued=0    ignored=0
```

`changed=1` 只是密碼 task（`ipa passwd` 無法 diff，每次都視為 changed，
已知行為，見 §5）；hostgroup/HBAC/sudo 相關 task 全部 `ok`。

### 5.3.3 T3 + T4 — 結構驗證 + HBAC 決策引擎測試

```bash
go run ./cmd/pilot vm-target run --name freeipa-server playbooks/test/fixtures/freeipa-hostauthz-demo.yml \
    -e fixtures_target_group=all -e @~/.vault/main.yaml \
    -e webhost_fqdn=client-vm.ipa.pilot.internal -e dbhost_fqdn=nexus.ipa.pilot.internal \
    --tags fixtures,t3,hbactest
```

> **`webhost_fqdn`/`dbhost_fqdn` 這兩個 `-e` override 是本次整併新增的**：
> 本次重測用 `client-vm`/`nexus` 而非原始文件的 `freeipa-client`/
> `freeipa-client-2` 命名，`freeipa-hostauthz-demo.yml` 的 T3 結構驗證原本
> 有兩行把這兩台主機的 FQDN **寫死成字串**（`'freeipa-client.ipa.pilot.internal'
> in ...`），沒有走 `webhost_fqdn`/`dbhost_fqdn` 這兩個既有變數，導致當初
> 直接套用會在 T3 assert 卡住。已修正 `freeipa-hostauthz-demo.yml`，把這兩行
> 改成用變數比對（跟同檔案 T4 hbactest 的既有寫法一致），這是本次整併重測
> 發現並修好的真事故，不是繞過。

**T3 結構驗證**（三個 assert 全部通過）：

```
TASK [T3 — assert hostgroup membership matches the roster] ok: All assertions passed
TASK [T3 — assert HBAC rules reference the right hostgroup/service/group] ok: All assertions passed
TASK [T3 — assert sudo rules reference the right hostgroup/command/group] ok: All assertions passed
```

**T4 HBAC 決策引擎測試**（`ipa hbactest` 逐規則比對，真實輸出）：

```
TASK [T4 — assert HBAC decisions match expected host-scoping] ok: All assertions passed
TASK [T4 — summary] =>
  hz-login-web rule, hz_web -> client-vm.ipa.pilot.internal : MATCHED (expected MATCHED)
  hz-login-web rule, hz_web -> nexus.ipa.pilot.internal     : NOT MATCHED (expected NOT MATCHED)
  hz-login-db rule,  hz_db  -> nexus.ipa.pilot.internal     : MATCHED (expected MATCHED)
  hz-login-db rule,  hz_db  -> client-vm.ipa.pilot.internal : NOT MATCHED (expected NOT MATCHED)

PLAY RECAP *********************************************************************
freeipa-server             : ok=19   changed=2    unreachable=0    failed=0    skipped=0    rescued=0    ignored=0
```

（`allow_all` 此時仍啟用，`hbactest` 整體 `Access granted` 一律 `True`，
host-scoping 的證據要看每條規則的 `Matched rules:`/`Not matched rules:`，
不是整體 granted/denied——跟 §5.2.2 的說明一致。）

### 5.3.4 T5 — 單機真實登入 + sudo 驗證（正向）

四組 SSH key 建立（含刻意的「錯主機」組合，負向測試會用到）：

```bash
go run ./cmd/pilot vm-target run --name client-vm playbooks/test/fixtures/freeipa-hostauthz-user-setup.yml -e target_group=all -e hostauthz_user=hz_web
go run ./cmd/pilot vm-target run --name client-vm playbooks/test/fixtures/freeipa-hostauthz-user-setup.yml -e target_group=all -e hostauthz_user=hz_db
go run ./cmd/pilot vm-target run --name nexus     playbooks/test/fixtures/freeipa-hostauthz-user-setup.yml -e target_group=all -e hostauthz_user=hz_db
go run ./cmd/pilot vm-target run --name nexus     playbooks/test/fixtures/freeipa-hostauthz-user-setup.yml -e target_group=all -e hostauthz_user=hz_web
```

四次都 `ok=2 changed=2 failed=0`。讓 SSSD 拿到剛設好的 `!authenticate`：

```bash
go run ./cmd/pilot vm-target exec --name client-vm -- sudo systemctl restart sssd
go run ./cmd/pilot vm-target exec --name nexus     -- sudo systemctl restart sssd
```

正向情境（真實輸出）：

```bash
go run ./cmd/pilot vm-target run --name client-vm playbooks/test/fixtures/freeipa-hostauthz-sim.yml \
    -e target_group=all -e sim_local_user=hz_web -e sim_local_password=TestWebPass123 -e sim_foreign_user=hz_db \
    --tags positive
```

```
TASK [Sim[+] — positive-phase summary] =>
  Host: client-vm
  hz_web login    : OK (expected OK)
  hz_web sudo     : OK (expected OK)
  hz_db sudo   : DENIED (expected DENIED)

PLAY RECAP *********************************************************************
client-vm                  : ok=10   changed=0    unreachable=0    failed=0    skipped=0    rescued=0    ignored=0
```

```bash
go run ./cmd/pilot vm-target run --name nexus playbooks/test/fixtures/freeipa-hostauthz-sim.yml \
    -e target_group=all -e sim_local_user=hz_db -e sim_local_password=TestDbPass123 -e sim_foreign_user=hz_web \
    --tags positive
```

```
TASK [Sim[+] — positive-phase summary] =>
  Host: nexus
  hz_db login    : OK (expected OK)
  hz_db sudo     : OK (expected OK)
  hz_web sudo   : DENIED (expected DENIED)

PLAY RECAP *********************************************************************
nexus                       : ok=10   changed=0    unreachable=0    failed=0    skipped=0    rescued=0    ignored=0
```

> **`target_group=all` 這兩次都必要**——playbook `hosts:` 預設群組名是
> `freeipa-client`，本次重測用的是 `client-vm`/`nexus` 兩個名稱，第一次沒帶
> 這個 override 時真的撞到 `skipping: no hosts matched`（見 §5.3.6 gotcha
> 表最後一列）。

### 5.3.5 T6 — 雙機交叉驗證（負向：錯主機登入必須被拒）+ reconciler 撤銷驗證

**T6.1 關閉 `allow_all`**：

```bash
go run ./cmd/pilot vm-target run --name freeipa-server playbooks/apply/freeipa-identity-apply.yml \
    -e @~/.vault/main.yaml -e @~/.vault/ipa-identity-test.yaml -e ipa_hbac_disable_allow_all=true
```

只有 `Disable the default allow_all HBAC rule` 顯示 `changed`，其餘 `ok`。

**T6.2 刷新兩台 client 的 SSSD**，**T6.3 負向情境**（真實輸出）：

```
TASK [Sim[-] — negative-phase summary] => Host: client-vm / hz_db login (wrong host) : DENIED (expected DENIED)
TASK [Sim[-] — negative-phase summary] => Host: nexus     / hz_web login (wrong host) : DENIED (expected DENIED)
```

**T6.4 立刻恢復 `allow_all`**：

```bash
go run ./cmd/pilot vm-target run --name freeipa-server playbooks/test/fixtures/freeipa-hostauthz-demo.yml \
    -e fixtures_target_group=all -e @~/.vault/main.yaml --tags restore
```

`ok=4 changed=1 failed=0`（`Restore — re-enable the default allow_all HBAC
rule` 顯示 `changed`）。恢復後重驗三份 spec 皆 PASS（server pass=18、兩台
client 各 pass=10），確認未受影響。

**Reconciler 撤銷語意驗證**（本節是 2026-07-17 整併時新增的演練步驟，原始
2026-07-03 測試計畫沒有這一段；補上的原因：`freeipa-identity-apply.yml`
的 reconciler 設計核心賣點就是「名冊移除一項，live state 真的被撤銷」，
之前只驗證過新增/修改路徑，沒驗證過移除路徑）：

1. 先確認 `hz_web` 目前 sudo 正常（`sudo -n systemctl status sssd` → rc=0）。
2. 把測試名冊 `hz_web` 的 `groups: [hz-web]` 改成 `groups: []`，重新 apply：

   ```
   TASK [Remove stale group memberships] changed: [freeipa-server] => (item=hz_web -/-> hz-web)
   ```

3. `ipa group-show hz-web` 確認 `hz_web` 真的不在成員清單裡了（只剩
   `Member of Sudo rule`/`Member of HBAC rule`，沒有 `Member users:` 那行）。
4. client 刷新 SSSD 後，`hz_web` 的 `sudo -n systemctl status sssd` 真的變成
   `sudo: a password is required`（rc=1）——**live 權限被真的撤銷了**，不是
   名冊改了但 server 端沒反應。
5. 把 `groups: [hz-web]` 加回去、重新 apply（`Ensure user group membership
   changed: [freeipa-server] => (item=hz_web -> hz-web)`），刷新 client SSSD
   後 `sudo -n systemctl status sssd` 恢復 rc=0——確認撤銷是可逆的，不是單向
   壞掉。

### 5.3.6 收尾：清掉測試資料

```bash
go run ./cmd/pilot vm-target run --name freeipa-server playbooks/test/fixtures/freeipa-hostauthz-demo.yml \
    -e fixtures_target_group=all -e @~/.vault/main.yaml --tags cleanup
```

真實輸出：第一次 `ok=9 changed=6`（sudo rule ×2、sudocmd ×1、HBAC rule
×2、hostgroup ×2、user ×2、group ×2 全部刪除，數字加總對得上）；重跑一次
`ok=9 changed=0`，確認 delete 本身冪等。

client 端清 home 目錄：

```bash
go run ./cmd/pilot vm-target exec --name client-vm -- sudo rm -rf /home/hz_web /home/hz_db
go run ./cmd/pilot vm-target exec --name nexus     -- sudo rm -rf /home/hz_web /home/hz_db
```

> **Cleanup 驗證本身又踩到跟 `restic-backup.md` §6.6、
> `freeipa-389ds-audit-log.md` §6.6 同一種 SSSD 快取陷阱**：`user-del` 後
> 沒清 client SSSD 快取就查 `id hz_web@ipa.pilot.internal`，一樣會先命中
> 舊快取。清掉 `/var/lib/sss/db/{cache,timestamps}_ipa.pilot.internal.ldb`
> 並 `systemctl restart sssd` 後才能正確觀察到 `no such user`。

清理後重驗三份 spec，確認未受影響（server pass=18、兩台 client 各
pass=10）。`~/.vault/ipa-identity-test.yaml` 可以留著（repo 外、假帳號，
下次重跑整套測試可直接重用）。

### 5.3.7 已知 gotcha 一覽（DR/audit 章節已有的 SSSD 快取類 gotcha不重複列，只列本演練專屬的）

| 症狀 | 原因 | 解法 |
|---|---|---|
| `sudo -n systemctl ...` 回 `a password is required` | server 端剛加的 `!authenticate` 選項還沒被 client SSSD 快取刷新 | `sudo systemctl restart sssd`（§5.3.4/§5.3.5） |
| `hbactest` 的 `Access granted` 每個組合都是 `True` | IPA 內建 `allow_all` 還開著，會蓋掉個別規則的效果 | 正常現象；看 `Matched rules:`/`Not matched rules:` 才準，或走 T6 把 allow_all 關掉測真正的登入 deny |
| `pilot vm-target run --name <非 freeipa-client 命名的 target> ...` 顯示 `no hosts matched` | playbook `hosts:` 預設群組名是 `freeipa-client`，target 名稱只要不叫這個就不會自動比對到 | 一律加 `-e target_group=all`（本次重測用 `client-vm`/`nexus`，兩個都需要） |
| `freeipa-hostauthz-demo.yml` 的 T3 assert 卡住，即使 `-e webhost_fqdn=...`/`-e dbhost_fqdn=...` 都給了 | T3 assert 原本兩行把 FQDN 寫死成字串，沒有真的讀 `webhost_fqdn`/`dbhost_fqdn` 變數（2026-07-17 整併重測時發現的真事故） | 已修：改成 `webhost_fqdn in ...`/`dbhost_fqdn in ...`，走變數比對 |
| §4（T3/T4）跑完後，T5.3 sudo 才在下游失敗，`sudorule-show` 顯示 hostgroup/選項不見了 | 命令沒帶 `--tags fixtures,t3,hbactest`，連同檔案裡的 `restore`/`cleanup` task block 一起跑了 | 一律加 `--tags fixtures,t3,hbactest` |
| 移除 roster 裡使用者的 `groups:` 項目後，`id <user>@<domain>` 查詢一時看不出變化 | 那是 client SSSD 身分快取，不是權限撤銷失敗；本演練驗證的是 **sudo**（無 allow_all 後備）而非整體身分解析 | 用 sudo 結果判斷撤銷是否生效，或先清 client SSSD 快取再查身分 |

更完整的技術細節見 memory `freeipa-hbac-sudo-cli-gotchas`。

---

## 6. 驗證套用結果

```bash
# 在 server 上（或透過 vm-target exec）
kinit admin
ipa user-find --all | grep -E 'User login|Member of groups'
ipa sudorule-show sysops-systemctl --all   # --all 才會列出 Command/Host/RunAs category
# 確認金鑰已寫進帳號（SSH public key: / fingerprint 應列出）
ipa user-show alice --all | grep -iE 'sshpub|fingerprint'
kdestroy
```

在**已 enroll 的 client** 上，確認 SSSD 真的吐得出金鑰（sshd 就是靠這支）：

```bash
sss_ssh_authorizedkeys alice     # 應印出 alice 的公鑰行
ssh alice@<enrolled-host>        # 無需該主機上有 authorized_keys 即可登入
```

**手動在 server 上下 `ipa` 指令一定要先 `kinit admin`**——任何 `ipa` CLI 呼叫都需要一個
有權限的 Kerberos ticket；沒有 ticket 會報 `did not receive Kerberos credentials`，
有 ticket 但權限不夠（例如剛好還留著一般使用者的 ticket）會報
`Insufficient access: Insufficient 'add' privilege ...`——這是 FreeIPA RBAC 本身的
正常行為，不是 playbook 的 bug（apply playbook 自己開頭就有一個 `Kinit admin` task，
同一次 play 內所有後續 `ipa` 指令都用這個 ticket，不受影響）。

**改完 sudo rule 的屬性（host/cmd/runas category、attach 的 host/command/使用者）後，
已經 enroll 過的 client 的 SSSD sudo 快取不會自己馬上更新**（smart refresh 15 分鐘、
full refresh 6 小時）。不需要手動清快取：選到 `identity` 或 `client-cache` 的 apply 在結束前
會對每台 enrolled client 做完上面的 sudo full refresh，exit 0 之後 `sudo -n` 就反映新規則
（新增與撤銷都是）。若 apply 因 `--tags` 縮小而只印出 `Report deferred authorization cache
refresh`，或以 `PARTIAL` 失敗，重跑相同的 apply（或 `--tags client-cache`）即可，不要手動
`sss_cache -E && systemctl restart sssd` 然後把結果記成通過。

---

## 7. Stage gating

跟 `freeipa-server-apply.yml` 同一套：

| stage | 條件 |
|-------|------|
| `sandbox`（預設） | 直接跑 |
| `staging` | `-e confirm_staging=true` |
| `prod` | `-e confirm_prod=true` 且 `staging_attested_within_hours<=168` |

---

## 8. 安全備註

- Canonical roster 的 `groups`/`hosts` 會撞 Ansible magic variables；必須用
  `freeipa_roster_file` namespaced loader。症狀是 validation loop 收到 inventory dict
  而非 roster list；根因不是 roster YAML 型別錯誤。
- vm-target inventory 若替同一台 VM 加了 role alias，`target_group=all` 會讓同一 play
  平行命中兩次。本次第一次 server bootstrap 因此出現 DNF cache race；正式 evidence
  改用精確 target name，避免重複 mutation。

- 名冊與 `ipa_admin_password` 全程只存在 `~/.vault/`（repo 外）且加密；`kinit` /
  `ipa passwd` 相關 task 都 `no_log: true`，不會出現在 ansible 輸出。
- 名冊改動要留版本歷史／多人審查時，可再開一個**獨立 private repo** 存加密名冊
  （密碼欄仍用 `ansible-vault`），本 repo 保持乾淨。
- 密碼想完全不落檔，可改用 IPA 的 OTP / 首次登入強制改密：名冊裡省略 `password:`，
  帶外發 enrollment token。

---

## 9. 變更紀錄

| 日期 | 版本 | 變更 | 變更者 |
|------|------|------|--------|
| 2026-07-02 | v1.0 | 初版：roster 驅動的 users/groups/sudo/SSH 金鑰管理，`ipa_hostgroups`/`ipa_hbac_rules`/host-scoped `ipa_sudo_rules` 擴充（§5.2） | sre |
| 2026-07-17 | v1.1 | 文件整併：`freeipa-hostauthz-test-plan.md` 併入 §5.3（該檔已歸檔）。用整併驗證環境重新實跑 T1–T7 全部步驟，新增 reconciler 撤銷語意驗證（roster 移除 `hz_web` 的 group membership，重新 apply 後 live sudo 權限真的被撤銷，恢復後再確認可逆）。重測中發現並修好 `freeipa-hostauthz-demo.yml` T3 assert 寫死 FQDN 字串、沒有走 `webhost_fqdn`/`dbhost_fqdn` 變數的真事故 | sre |
| 2026-07-22 | v1.2 | Delivery batch 1：canonical v1 users/groups、legacy compatibility、12-row verification 與 immutable candidate evidence；新增 `freeipa_roster_file` namespaced 入口及 Ansible magic-variable/duplicate-alias gotcha | pilot |
| 2026-08-11 | v1.3 | Roster schema v2 交付：schema v1/v2 版本判定與自動升級（`pilot roster migrate`、`EnsureRosterCurrent`，含 ansible-vault 加密 roster 支援）、netgroups 首次成為 first-class 物件、hostgroup 巢狀 membership（`membership.hostgroups`）從完全未 reconcile 變成 authoritative、NFS export selector 新增 hostgroup/netgroup 型別（`@value` 渲染）。§0.5 快照更新、§3 canonical schema 範例改為 v2 並補上 netgroups/巢狀 hostgroup 說明。完整逐項證據、LDAP schema gotcha 見 `docs/verification/freeipa-identity.md` v1.6；`freeipa-identity.roster.example.yaml` 與 `.agents/skills/freeipa-roster-authoring/SKILL.md` 同步更新為 v2 | pilot |
| 2026-10-15 | v1.4 | §0.5 加上 `freeipa-identity.md` v1.12 的最新驗證（PR #89，candidate `decc613`）：ldapi row 以 root 執行、netgroup SOP 步驟 1 改走 ldapi | pilot |
| 2026-10-28 | v1.5 | 新增 §4.5 更換 FreeIPA admin 密碼（issue #146）：`pilot edit` 改 `.vault/main.yaml` 的 `ipa_admin_password` 時同步名冊、哪些名冊不會同步（含沒加引號、YAML 可能讀成數字／日期／布林值的密碼，打不開的 lock 檔）、名冊與 vault 不一致時只能手動修改名冊（再存一次不會補同步）、舊版 root 留下的 lock 檔如何處理、要跟著改的名冊被鎖住或不能寫時整次存檔拒絕、自動化遇到寫不進的名冊時該步失敗（MCP apply 會 rollback，`--actions` 停在那一步、保留之前的步驟，plan 失敗）、plan／MCP apply 只在真的要改 `.vault/` 以外的名冊時失敗、apply rollback 保留被其他操作改過的名冊、名冊的寫入方式；review 後修正：同一個名冊的多個 hard link 名稱共用 inode 鎖與同一個 journal 身分、plan 的暫存複本保留 `.vault/` 別名結構、rollback 以 apply 前的狀態與寫入紀錄判斷哪些檔案是名冊（一般 vault 檔一律還原）、rollback 期間保留對名冊的登記直到還原結束；暫存目錄以持有的 flock 判斷建立者是否還在（不以 pid）；`RemoveRosterFile` 的呼叫端要先停掉 journal（candidate `3b4bdb1`、`22cad092` 與 `09119dd` 都曾對兩台全新 VM 實跑，見 §4.5 末段；rollback 的還原路徑、plan 的探測、MCP plan/apply 與暫存目錄清掃沒有實機觸發） | pilot |
| 2026-10-31 | v1.6 | §3 名冊範例與說明改為 schema v3（`schema_version: 3`、`grants: []`，netgroups 註明 v2 起支援），新增第 5 步 `pilot roster lint --vault-password-file`（加密名冊在記憶體內解密），附本機實跑輸出；§4.1 編輯後先跑該步；§0.5 補上範例名冊與該步的事實。未重跑目標主機：v2 → v3 只改版本號並加空的 `grants: []`，與 `EnsureRosterCurrent` 載入時套用的升級相同，apply playbook 對 v2/v3 的差別只在允許的頂層 key | pilot |
| 2026-11-16 | v1.7 | §3 新增「名冊裡的 `{{ 變數 }}` 引用」（issue #165）：`pilot roster lint --vars-file` 與 `pilot deploy`／`pilot reconcile` 對 `freeipa-identity`、`freeipa-nfs-server` 的前置檢查，名冊密碼欄位引用的變數沒有任何地方定義就在計畫、預覽與連線之前拒絕（只列名稱，不印值）。apply 對這類引用是在 no_log task 失敗、`fatal:` 結果行被遮蔽，所以是執行到一半、前面的相依元件已套用完才失敗；這個檢查把失敗移到任何東西執行之前。判斷只看 playbook 真的會展開的欄位（`freeipa.server: null` 算已宣告、空字串不算）、兩支 playbook 自己定義的名稱（`stage`、`ipa_realm`…）算已定義，lint 對每個 admin／user 引用都報、deploy／reconcile 只判斷這次會展開的欄位；以上都對 ansible-core 2.19.2 實跑 oracle 驗證，附本機實跑輸出。沒有對 vm-target 重跑 apply：檢查不改變 playbook 的行為 | pilot |
| 2026-11-17 | v1.8 | §3「名冊裡的 `{{ 變數 }}` 引用」修正 PR #341 review 的兩個 P2（原則：寧可不判斷，也不拒絕一個能跑的 run）。(1) `!unsafe` 標在包住值的任何 mapping／list 上（`users:`、使用者、`password:`、`freeipa:`、`admin:`、整份名冊 `--- !unsafe`）時值是字面文字，原本只看值自己的 tag，會誤擋；經 alias 或 merge key 被 `!unsafe` 與一般部分共用的值，Ansible 展不展開取決於載入器建構文件的順序（對 2.19.2 與 2.19.15 實測兩個方向都存在），改為「不判斷」並印一行略過（`internal/inventory/roster_yaml_trust.go` 的信任圖，每份文件算一次、線性時間；單純沿查找路徑往下傳 `!unsafe` 不夠，`TestRosterUnsafeScopeMatchesAnsible` 有分開兩種作法的列）。(2) identity 是否展開 admin 密碼取決於兩個 fact，現在是三態（是／否／無法判斷）：`freeipa.server` 是單獨的 `{{ name }}` 時，與 `ipa_admin_password`（`default(x, true)` 的真值規則）一樣，用這次執行實際生效的變數（`ansible-inventory --list` 的原始值）解開，連續 `{{ name }}` 最多 8 層，結尾是字面值、`!unsafe` 值或沒人定義的名稱；其他（filter、前後有文字、行內 `!vault`、playbook 自己定義的名稱、只用 `-e` 傳入、循環）是「無法判斷」，不拒絕，印一行 `roster 變數引用檢查已略過：…` 只列欄位與變數名稱。原本把任何樣板都當成「已宣告」、把原始值的樣板字串當成「有提供」，會漏掉 `{{ srv }}` 展開成空字串、`ipa_admin_password: '{{ empty }}'` 這類 apply 會失敗的 run；blank 改用 Python `str.strip` 的空白定義。同一批也處理：沒有 `schema_version` 的名冊 identity playbook 整份忽略（oracle 實測 PASS，原本誤擋使用者密碼引用）、無法判斷的欄位（filter、區塊、被共用的值）與 `freeipa_roster_file` 不是字串現在都印略過行（原本靜默）。oracle 對 ansible-core 2.19.2 與 2.19.15 實跑：inventory 套件的 `TestRosterUnsafeScopeMatchesAnsible`（鑑別性列：certain 列與 Ansible 完全一致，ambiguous 列只可能是 Ansible 失敗集合的子集）、`TestAnsibleTagsMatchTheClassifier` 的 unsafe scope 子測試（用載入器本身驗證分類，並證明兩種結果都存在）、cmd 的 `TestPrecheckRosterReferencesFactsMatchAnsible`（真的 `ansible-inventory` 加 `precheckRosterReferences`，對同一組檔案跑真的 playbook pre_tasks；共用 harness 抽到 `internal/rosteroracletest`）；這三個都進了 `make identity-secret-test`。未動 playbook、contract、spec；沒有對 vm-target 重跑 apply（檢查不改變 playbook 的行為）；其他只看葉節點的呼叫端（名冊 admin 密碼的比對、同步、使用者初始密碼檢查等八處）維持原行為 | pilot |
| 2026-12-07 | v1.9 | §4.4（issue #470）：clients 的 sudo 快取更新在同一次 apply 內對每台 client 有限次重試（`ipa_identity_sudo_refresh_attempts`，預設 3，範圍 1–10；`ipa_identity_sudo_refresh_retry_delay`，預設 5 秒，範圍 0–60），原本每台只試一次，成為 root 逾時（Ansible 視為 unreachable）或重啟後 60 秒內沒看到刷新就以 `Authorization cache refresh PARTIAL` 結束，要完整重跑才補得回。只有暫時性的失敗才重試；已完成的 client 不再連線、FreeIPA 寫入與使用者 reconcile 不重做；重啟後刷新沒在時限內出現時，下一輪先只讀 marker 確認，不再重啟 SSSD（確認那一輪連不上或逾時時繼續確認，同樣受嘗試次數限制）；明確的拒絕、缺工具、`sss_cache -E` 或重啟失敗不重試且保留原始診斷（helper 沒有輸出時附上 Ansible 的 `module_stdout`／`module_stderr`）。嘗試次數與等待秒數超出範圍時截進範圍，不是數字的值讀成 0（§4.4）。全部 client 驗證才算成功，否則保留 FreeIPA 變更與待更新義務並列出未完成的 client 與最後的原因。vm-target 實跑待 candidate 凍結後由 Root 產生，見 `docs/evidence/freeipa-identity-sudo-cache/LATEST.md` 與 `issue-470.md`；§0.5 的快照仍是 issue #214 的那一次實跑，沒有更新 | pilot |
| 2026-12-07 | v1.10 | §4.4（issue #470，merge review 的 P2）：重啟被 helper 自己的逾時殺掉（`restart-timeout`）原本被當成「什麼都沒做完」而整個重做，但 systemctl 被殺掉不會取消 systemd 裡的 restart job，新的 SSSD instance 與它的 full refresh 可能在 helper 離開之後才出現，下一輪就連續重啟兩次，違反「已經發出的重啟要先確認再重做」。改成確認：helper 回報發出重啟的 CLOCK_MONOTONIC 微秒（`issued`），下一輪用 `systemctl show` 證明發出之後有新 instance 進入 active、marker 為新值且晚於它進入 active 的那一秒才算完成，證明不出新 instance 就整個重做（重啟根本沒生效時正確地再試一次）。確認那一輪只讀 `systemctl show` 與 marker。每台 client 的 task 上限由 `timeout + 30` 改為 `timeout + 45`（逾時的重啟路徑最壞 `timeout + 20`，再加連線 5 秒與成為 root 7 秒），最壞執行時間的算式同步更新（預設 280 秒變 325 秒）。上一個 candidate 的 vm-target 實跑因此失效，新 candidate 的實跑待 Root 產生，§0.5 的快照仍是 issue #214 的那一次實跑，沒有更新 | pilot |
