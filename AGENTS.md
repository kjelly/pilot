# AGENTS.md — pilot 工具 repo 對 AI agent 的硬規則

> **TL;DR** — 寫進 `docs/runbooks/*.md` 或 `docs/verification/*.md` 的每一條
> `bash` / `go run` / `ansible-playbook` 指令，**寫進文件前**必須在
> **對應的目標環境**（vm-target / docker-target / 本地 / 真實主機）實際跑過一次
> 並把真實輸出保存成可追溯的 evidence artifact。runbook/spec 只保留目前有效的
> 操作契約、短摘要與 evidence 連結，不累積完整 transcript。沒跑過的 SOP 是負債，
> 不是文檔。
>
> 本檔的規則以「host / inventory」為核心，一律指**你這一步實際要執行的那份
> inventory**——不管它來自拋棄式測試 VM 還是真實主機。讀它的事實，不要照
> spec 設計意圖腦補（見 §0.1 的讀法對照）。
>
> **本 repo 的實際 authoring model**：使用者提供自然語言需求，Codex/Claude
> 這類外部 coding agent 直接撰寫 spec、apply playbook 與 regression test；
> pilot runtime 不呼叫 LLM，只負責確定性的 lint、target test、deploy、verify
> 與證據。`pilot spec --generate` 不是正式 apply playbook 的來源。

---

## GitHub Issue 標籤

建立本 repo 的 Issue（包含其他 skill 建立的 follow-up）前，必須依照
`.agents/skills/issue-filing/SKILL.md` 查詢現有 labels、選擇適用標籤，
並在建立後讀回驗證。無法選擇或驗證時須明確回報，不可假稱完成。

---

## 0. 為什麼有這份檔

2026-07-01 這個 repo 出了一次 spec-vs-inventory 不一致的事故：

- `docs/verification/core-infra-provider-db.md` §1 目標系統表寫了 `keycloak-db` group
- 但當下 `pilot vm-target up` 帶的是 `--hosts core,dns,ntp,keycloak,db`，**沒有** `keycloak-db`
- runbook 步驟寫 `-e infra_role=db -l core`，照跑就 `skipping: no hosts matched`
- AI agent 寫 SOP 時沒實際執行、沒看 `show-inventory` 真實輸出，憑 spec 設計意圖腦補

修法見 §1 / §2 / §3。所有後續 PR 都要符合這三條。

### 0.1 名詞：「目標 inventory」與怎麼讀它的事實

本檔說的「inventory」「host」「group」，一律指**你這一步實際要執行的那份
inventory**。事故的教訓與所有規則都與它的來源無關——同一條紀律適用於拋棄式
測試 VM，也適用於真實主機。讀它的**事實**（不是 spec 說「應該」有什麼）：

| 目標環境 | 讀 group→host 事實的指令 |
|----------|--------------------------|
| vm-target（拋棄式 KVM VM） | `go run ./cmd/pilot vm-target show-inventory --name <n>` |
| docker-target（拋棄式容器） | `go run ./cmd/pilot docker-target show-inventory --name <n>` |
| 真實主機 / 任意 inventory 檔 | `ansible-inventory -i <inventory> --graph`（或 `--list`） |

下文出現 `show-inventory` 之處，若你的目標是真實主機，一律換成
`ansible-inventory -i <inventory> --graph`——規則不變，只是讀事實的工具不同。

### 0.2 Authoring model：需求由 coding agent 落成，pilot 做確定性證明

本 repo 不把 LLM 放在 pilot runtime 裡。正常功能開發是：

1. 使用者以自然語言描述需求、限制與想要的架構。
2. Codex/Claude 先把需求整理成 `docs/verification/<feature>.md` acceptance
   contract；spec 定義「完成後外部可觀察到什麼」，不是 playbook 實作的逐行翻譯。
3. spec 經 lint、review、驗收方法確認後，coding agent 才直接撰寫
   `playbooks/apply/<feature>-apply.yml` 與 regression test。
4. pilot 用 docker/vm target 真跑 apply → verify → idempotency；完整結果與失敗
   寫入獨立 evidence artifact，spec/runbook 只保留目前有效摘要與連結。

**Spec v2 定義**（目前是產品 / authoring contract，不是 parser schema version）：

- 流程是 `Requirement Brief → Delivery Bundle`。bundle 至少含 verification
  spec、apply playbook、regression test 與 actual-run evidence 計畫。
- coding agent 必須把需求中的假設、未知項、風險與 destructive boundary 明列；
  不准在 spec/playbook 中自行填空後假裝是使用者已確認的需求。
- 人負責確認 intent、acceptance criteria、風險與上線授權；不要求人從空白頁
  手寫完整 spec 或 playbook。
- 在 parser 與相容性測試真正加入版本支援前，不准自行新增 `version: 2` 或其他
  尚未實作的 spec 語法。authoring model 與檔案格式版本必須分開演進。

**責任邊界**：

- 自然語言需求是工作的起點；spec 是 acceptance 的 source of truth；apply
  playbook 是 mutation 實作。三者不可混成同一份「看起來一致」的文字。
- 同一個 coding agent 可以同時產出 spec 與 playbook，但必須分兩階段：
  **先確定 spec，再實作 playbook**。不准為了讓已寫好的 playbook PASS 而靜默
  放寬 Expected；若需求或驗收方法確實錯了，必須明說原因並同步更新變更紀錄。
- spec 優先驗證**外部行為 / effective state**，不要只重讀 playbook 剛寫入的
  檔案。例如服務要測有效設定或真實連線，權限要測 allow/deny，reconciler 要測
  新增與撤銷；避免 spec 與實作由同一個 agent 寫出相同盲點。
- `pilot spec --generate` 只供 parser/generator 開發與診斷性人工檢視；不得拿來
  取代 `playbooks/apply/*.yml`，也不得把「generator 有產出」當作功能已交付。
- 除非使用者另開明確需求，不要把 model/provider、prompt orchestration 或
  agent loop 重新塞回 pilot runtime；pilot 保持 provider-independent、deterministic。

---

## 1. 寫「可執行的步驟」之前 — actual-run 規則

> **硬規則**：任何要寫進 `docs/runbooks/*.md` 或 `docs/verification/*.md` 步驟區塊
> 的指令，寫進文件前必須符合下面三件事，缺一不可。完整 evidence 的保存與
> candidate revision 規則見 [`docs/actual-run-evidence.md`](docs/actual-run-evidence.md)。

### 1.1 自己跑過一次

不是「照經驗寫下來」或「照 README 抄」，是**在當下這個 repo 的環境跑出來**。
具體動作：

```bash
# 1. 跑前先讀「你這一步要執行的那份 inventory」的事實（見 §0.1）
#    拋棄式測試 VM：
go run ./cmd/pilot vm-target list
go run ./cmd/pilot vm-target show-inventory --name core
#    真實主機 / 任意 inventory 檔：
ansible-inventory -i <inventory> --graph

# 2. 對「同一個」環境跑指令
go run ./cmd/pilot vm-target run --name core \
    playbooks/apply/...yml -e ... --check --diff
#    真實主機等價（playbook 的 hosts 是變數，inventory 是外部參數）：
ansible-playbook -i <inventory> playbooks/apply/...yml \
    -e target_group=<group> --check --diff

# 3. 截真實輸出（PLAY RECAP / 退出碼 / PASS FAIL 數字）
```

### 1.2 真實輸出與操作文件分開保存

不是「預期 PLAY RECAP: changed=8..12」，而是保存**這次真的跑出來**的完整輸出。
原始 stdout/stderr、逐 row 結果與失敗紀錄放在 `.verification/` 或 pilot append-only
evidence store；需要提交的 sanitized 摘要放在
`docs/evidence/<feature>/<change>.md`（一個變更一份，例如 `issue-214.md`；同一變更的
每個 candidate 就地覆寫，舊 candidate 由 Git history 保存），由 `pilot vm-target test
--evidence-record` 產生機器部分、操作者只補失敗路徑與未涵蓋範圍兩段
（`docs/actual-run-evidence.md` §3.1）；pilot 在鏈成功時同步改寫
`docs/evidence/<feature>/LATEST.md`。

runbook/spec 只保留一份「目前有效」摘要：測試日期、tested revision、tested tree、
target/inventory、PASS/FAIL 數字，以及指向 `docs/evidence/<feature>/LATEST.md` 的
連結（evidence-only 路徑；重新驗證只改 evidence 目錄，不再為了換 link 而改
spec/runbook）。不把新一輪 transcript 追加到原文件。歷史過程由 evidence record 的
Git history 保存。

如果跑了但失敗，完整失敗輸出也要進 artifact；只有仍會影響目前操作的症狀、原因與
修法，才濃縮成 runbook 的 gotcha。不得把失敗隱藏成成功摘要。

### 1.3 spec / playbook / inventory 寫的 host alias 要對得起

寫 `-e target_group=keycloak-db` 或 `-l <group>` 之前，先讀**你要執行的那份
inventory**（§0.1）確認該 group / host 真的存在——vm-target 用 `show-inventory`，
真實主機用 `ansible-inventory -i <inv> --graph`。對不上就是 `skipping: no hosts
matched`（或更糟，打錯機器）。**不要**從 spec 設計意圖推斷它「應該」在。

**沒有測試會替你抓這種不一致。** 本檔先前寫的
`internal/spec/core_infra_provider_db_regression_test.go::TestRegression_SpecAndInventoryAgree`
從來不存在（2026-10-31 查過 Git 全部歷史，這個名字只出現在文件與測試註解），「不一致
CI 會 fail」也不成立。CI 也做不到：vm-target 的參考 inventory 要有 VM 在跑才讀得到。
spec 跟 inventory 對齊只能靠上面這一步：執行前讀 inventory 的事實，對不上時依 §2.1
做 A/B 決定，並記在 §2 事實快照。

### 1.4 首選：用 `vm-target test` 一次跑完 fresh → verify → idempotency

不要再手動一步一步跑「apply → verify → 再 apply 檢查 changed=0」。
`pilot vm-target test` 就是為了產出 §1.2 要的證據而存在的——它一口氣做：

1. `ansible-playbook --syntax-check`（L1）
2. **`ansible-playbook --check --diff`（L3 dry-run，對 target 當下狀態；2026-07-23 新增）**
   ——在任何 mutation 之前跑，抓 check-mode/全新主機的排序 bug（見 §4.0 的
   round-13 教訓）。合法無法 check-mode 的 playbook 用 `--skip-checkmode` 跳過。
3. 自動 snapshot（失敗會 auto-rollback 回 pre-test）
4. apply playbook（L4）
5. `pilot verify`（L5）
6. **再 apply 一次並斷言 `changed=0`**（L6 冪等）

playbook 需要的變數放在 `--` 之後，會**原封不動**轉給 apply 與冪等兩次 run
（`-e target_group=<g>` 時比照 `run`，自動放掉 `-l <name>` 限制）：

```bash
pilot vm-target test --name <vm> \
    --playbook playbooks/apply/<role>-apply.yml \
    --spec docs/verification/<role>.md \
    --verify-timeout 40 \
    -- -e target_group=all -e <var>=<val> -e @~/.vault/<secrets>.yaml
```

加上 `--evidence-record docs/evidence/<feature>/<change>.md`，pilot 會把兩次 PLAY
RECAP、verify verdict、tested revision、執行閉包的檔案 hash、target 與 redaction 掃描
寫進 record（`docs/actual-run-evidence.md` §3.1），你只補失敗路徑與未涵蓋範圍兩段，
spec/runbook 連到 `LATEST.md` 即可，就滿足 §1.2。

多機情境（site.yml、FreeIPA primary+replica+client 這類跨 host playbook）用
**`vm-target topology test`**（2026-07-18 新增，同日以 site.yml + 2-node smoke
拓樸實跑通過、並實測 auto-rollback，證據見 `docs/runbooks/vm-target.md` §3.7）
——對整個 topology spec 做同一條鏈：**對 rendered inventory 當下狀態跑 `--check --diff`（2026-07-23
新增，任何 mutation 之前）** → 全 cluster 一鍵 snapshot → 用 render 出的 grouped inventory apply →
逐份 `--verify <spec.md>=<group>` 驗收 → 再 apply 斷言 `changed=0` → 失敗時
**每個 node** 自動 rollback + re-wire。**多 playbook 交互的排序 bug（例如 site.yml 裡
一支 playbook 的 check-mode-gated 真實動作，是另一支 playbook 稍後斷言的前提）只有在
`--ephemeral` 對全新 VM 跑過這條鏈才會現形**——對已經 apply 過的既有 topology 跑
`--check --diff` 不會抓到，見 §4.0 的 round-13 教訓：

```bash
pilot vm-target topology test --topology docs/topologies/freeipa-ha-topology.yaml \
    --playbook playbooks/site.yml \
    --verify docs/verification/freeipa-server.md=ipa_masters \
    --verify docs/verification/freeipa-client.md=ipa_clients \
    -- -e stage=sandbox
```

> 拿不準某條 checklist 的 expected 怎麼寫？先用 `pilot verify --probe '<cmd>'
> [--probe-expected '<v>'] -i <inv> -l <host>` 把候選指令丟進**與 verify 完全相同**的
> 管線，看它實際回的 rc / stdout / clean / verdict，再決定 expected 的寫法——不要用猜的。
> 三個 matcher 陷阱（反邏輯 grep、`^` 錨點、`~active`）見 `docs/verification-spec-template.md`，
> `pilot spec --lint` 也會對它們 warn。

### 1.5 正式 evidence run 使用不可變 candidate，不要求日常 worktree 永遠乾淨

- 開發期間可以在 dirty worktree 跑快速測試；「乾淨」不是日常迭代的前置條件。
- 完整 target test 前，先把本次功能內容凍結成**本地 candidate commit**。正式測試
  必須從該 revision 的乾淨、隔離 checkout 執行，並記錄 commit ID 與 tree ID。
- candidate 測試失敗後的任何修正都形成新 candidate，舊 evidence 立即失效；不得把
  舊結果套到新 tree。
- candidate 測試成功後，不得再修改會影響執行結果的 spec、playbook、fixture、Go code、
  inventory contract 或依賴鎖檔。完整 evidence 與 sanitized 摘要用後續
  **evidence-only commit** 引用 tested revision/tree。
- 若 PR 最後 squash/rebase，evidence record 仍須保存 tested tree 與 execution-affecting
  file hashes；CI/ reviewer 必須能證明最終功能內容與被測 candidate 相同。

---

## 2. 「事實快照」段是 runbook 的一部分

每份 `docs/runbooks/*.md` 在 §0 一句話目標之後、§1 為什麼之前，**必須有**
「目前有效的事實快照」段（推薦編號 §0.5 或 §0.b）。這一段只保留最新摘要與
evidence link，不累積歷次輸出；完整 snapshot 留在對應 evidence artifact。內容至少含：

| 必含項 | 範例指令 |
|--------|---------|
| 目標環境當下狀態 | `go run ./cmd/pilot vm-target list`（真實主機：你的 inventory 檔路徑 + 來源） |
| inventory 當下 host 集合 | vm-target：`… show-inventory --name core \| grep '^    [a-z]'`；真實主機：`ansible-inventory -i <inv> --graph` |
| vault / spec 依賴的外部 state | `~/.vault/keycloak-sandbox.yaml` 的 key 列表（不印密碼） |
| 對齊決定 | spec 跟 inventory 不一致時走 A 還是 B（見下） |

### 2.1 對齊決定 A vs B

當 spec §1 目標系統表裡的 group 在當下 inventory 找不到時，**必須**明確二選一：

| 選項 | 動作 | 適用 |
|------|------|------|
| **A. 改 inventory** | vm-target：`down` + `up --hosts <包括 spec 提到的全部 alias>`；真實主機：編輯你的 inventory 檔，把該 group / host 補上（或加到既有 group） | 願意動環境讓它符合 spec（測試 VM 是 reprovision，真實主機是改 inventory 定義） |
| **B. 改 spec** | 把 spec §1 目標系統表對齊 inventory 當下 host 集合 | 不想動環境，spec 跟現實妥協 |

> **不準**「假裝對齊」 — 兩邊都寫一點、看起來一致但其實沒跑過。沒有測試會抓出來
> （見 §1.3），所以 A/B 決定與當時讀到的 inventory 事實一定要寫進 §2 事實快照。

---

## 3. 寫新 spec 時 — 範本

### 3.0 Coding agent 的 spec-first 順序

收到新功能需求時，coding agent 必須依下列順序工作：

1. 先列出可觀察的 acceptance criteria、目標 inventory、支援平台、必要變數與
   failure/rollback 行為，再寫 spec。
2. lint spec 並確認 matcher 在真實 verify pipeline 的語意；拿不準就用既有的
   `pilot verify --probe` 流程，不可猜 Expected。
3. spec 確定後才寫 apply playbook；task tag 必須回指 spec row。
4. 同步寫 regression test，鎖 row、變數契約、tag coverage 與 cross-row
   invariant。新增 component 時也要同步既有 inventory role contract、
   deploy catalog、`site.yml`/`DELIVERY.md`（若適用）及 §4.2 備份範圍。
5. 最後依 §1.4 真跑 target test；只有 spec + playbook「看起來互相對得上」
   不算完成。

每份 `docs/verification/<feature>.md` 寫完**至少**要附：

1. **lint clean**：`go run ./cmd/pilot spec docs/verification/<feature>.md --lint` 0 errors
2. **bash -n 過**：`go test -count=1 -run TestShellSyntax ./internal/spec/` PASS
3. **regression test**：`internal/spec/<feature>_regression_test.go` 至少鎖：
   - row ID 連號、無 vague expected
   - cross-row invariant（哪個 row 必含 `$KEYCLOAK_ISSUER` 之類）
   - **若 spec §1 有 Targets table**：spec 跟目標 inventory 的對齊無法用測試鎖住（見 §1.3）；執行前讀 inventory（vm-target：`show-inventory`；真實主機：`ansible-inventory`），並在事實快照記下 §2.1 的對齊決定

> **例外（單一 host + `target_group` 型 spec）**：若這份 spec 的 §1 宣告的 group（如
> `freeipa-server` / `freeipa-client`）刻意**不等於** vm-target 參考環境的 group（測試時 host
> 落在 `all`，靠 `-e target_group=all` override），就**不要**把 §1 的 group 拿去跟參考 inventory
> 的 group 比對——「spec 宣告的 group == inventory 的 group」在這種 spec 會恆假。改在 regression
> test 註解寫清楚「對齊責任在 `-e target_group=` override」，並把其餘結構鎖好（row 連號、lint、
> apply playbook 的 row-ID tags 覆蓋每個 row、AAA/cross-row invariant）。範本見
> `freeipa_client_regression_test.go`。

範本：`core_infra_provider_db_regression_test.go`（一般情形：row 連號、無 vague expected、
cross-row invariant）與 `freeipa_client_regression_test.go`（單一 host + `target_group` 的例外
情形）。新 spec 照對應的結構抄。

---

## 4. 寫 playbook 時

### 4.0 資料夾配置：測試 playbook 與真實 playbook 分開放

`playbooks/` 底下依「用途」分資料夾，新增 playbook 一律放對位置，不准散在 `playbooks/` 根目錄：

| 路徑 | 放什麼 | 性質 |
|---|---|---|
| `playbooks/apply/*.yml` | coding agent 依已確認 spec 直接撰寫、經 review 的真實安裝/設定 playbook（含 snapshot→rollback 安全網；不是 pilot generator 產物） | **真實** |
| `playbooks/apply/<component>-<purpose>.yml`（檔名**不是** `-apply.yml`；例：`freeipa-identity-auth-cache.yml`、`wazuh-fim-agent-skew-hotfix.yml`——後者由 `pilot hotfix wazuh-agent-skew` 呼叫） | 只由 pilot 的 Go 程式碼呼叫的**內部入口**：沒有 contract、catalog 項目與 `site.yml` 條目（不是 component），不准 operator 直接跑；仍在 `playbooks/apply/` 底下，所以適用 `playbooks/apply/*.yml` 的全 repo lint，而且一律帶完整的 §4.3 gate——它寫的是 apply playbook 讀的同一份狀態（docs/superpowers/specs/2026-11-06-freeipa-go-reconcile-phase2-spec.md §5.1） | **真實** |
| `playbooks/decommission/*.yml` | 單一元件的 host decommission 清理 playbook（例：`freeipa-client-decommission.yml`）——one host at a time、idempotent、decommission 專用的 mutation playbook，只由 `internal/decommission/providers` 呼叫，不准 operator 直接跑；不准把每個元件的 product-specific 行為塞進單一 monolithic `host-decommission.yml`（docs/superpowers/specs/2026-09-02-host-decommission-spec.md §15） | **真實** |
| `playbooks/verify/*.yml` | **已棄用（2026-07-17，見該目錄 README.md）**：舊 generator 產物，僅存檔參考。**不要新增、更新或執行**；驗收一律 `pilot verify docs/verification/<x>.md`，`--generate` 也已拒絕輸出到這裡 | **棄用** |
| `playbooks/site.yml`、`playbooks/preflight.yml` | 全站入口與前置檢查 | **真實** |
| `playbooks/test/fixtures/*.yml` | 跨 host 前置狀態、demo / sim / user-setup 等測試前置（見 §4.1） | **測試** |
| `playbooks/test/*.yml` | smoke test / 範例 playbook（如 `hello-localhost.yml`） | **測試** |

- 判準是**用途**不是機制：fixtures 雖然會對 FreeIPA 下真實設定指令，但建的是 demo/測試帳號
  （`pilotuser`/`audituser`/`hz_*`），所以歸測試側。真正的營運身分/權限走
  `playbooks/apply/freeipa-identity-apply.yml`（資料驅動、吃真實 vault roster）。
- `pilot hotfix <子指令>` 不一定有自己的內部入口 playbook：`wazuh-manager-upgrade`（issue #488）直接執行一般的
  `playbooks/apply/wazuh-manager-apply.yml`，單次升級授權 `wazuh_upgrade`、目標版本與 rsyslog 重送確認由 `internal/hotfix` 固定帶入的
  `-e` 提供（固定值排在操作者 vars 檔的 `-e @file` 之後，Ansible 以最後一個為準），**不應是** inventory／contract／範例的變數：`wazuh_upgrade` 不得出現在 contract `groupVars`、任何 `group_vars` 範例
  （含被註解、像 key 的行）、playbook 變數，或 `internal/hotfix` 以外的 Go 程式
  （`internal/spec/wazuh_manager_upgrade_regression_test.go::TestRegression_WazuhUpgradeAuthorizationIsNeverPersisted`）。
- 同資料夾內的 `import_playbook` 用**裸檔名相對路徑**（如 `import_playbook: freeipa-client-fixtures.yml`），
  搬動整個資料夾時才不會斷；跨資料夾引用才寫完整 `playbooks/<dir>/<file>.yml`。
- 搬動或改路徑時，全庫（Go、scripts、docs/runbooks、`TESTING.md`、`AGENTS.md`）的引用要一起更新，
  改完 `git grep 'playbooks/<舊路徑>'` 必須為空。

- `playbooks/apply/*.yml` 動 `/etc/xxx` 之前**先 snapshot** 為 `.pre-<role>.bak`
- 用 `block/rescue` 把 snapshot → mutate → verify 包成一個區塊；任何 mutate
  task fail → rescue 自動還原
- 任何 host-specific 值走 `-e key=value`，**不準 hard-code** 套到哪個 host
- **變數命名一致性**：變數名稱必須與 Spec 中定義的命名一字不差（例如使用 `keycloak_db_password`），禁止擅自發明新變數、縮寫（如將 `password` 改成 `passwd`）或拼寫錯誤。
- `infra_role=...` 之類的多合一 playbook，pre_tasks 用 `ansible.builtin.assert`
  fail-closed 守住 stage gate
- **每個對應到 spec check 的 task 必須帶 `tags:`**（讓開發時能 `--tags C3` 只重跑
  一條，不必整本 playbook 重跑）。命名慣例：
  - **單一 spec 的 playbook**（如 `pam-oidc-sshd-apply.yml`）：裸 `tags: [C3]`，
    tag 名 = spec row ID，一字不差。
  - **多 spec / 多 role 的 playbook**（如 `core-infra-provider-apply.yml`，一個檔涵蓋
    docker / db / dns / ntp / keycloak 各自的 spec）：裸 `Cx` 會跨 spec 撞號
    （docker 的 C1 ≠ db 的 C1），**必須**用 role 粗標籤 + `<role>-Cx` 命名空間細標籤，
    例如 `tags: [db, db-C3]`、`tags: [dns, dns-C2]`。
  - 對應關係要對得起 spec 的 command 欄（例如 `ports 127.0.0.1:5432:5432` → `db-C3`），
    **不準憑 task 名稱腦補**；對不上就先讀 spec checklist。
  - **機器強制（2026-07-18 起）**：`cmd/pilot/cmd/tag_coverage_test.go::TestSpecPlaybookTagAlignment`
    鎖兩個方向——playbook 有 spec 沒有的 row-shaped tag（孤兒 tag）、spec row 沒有
    對應 tag 的 task 又不在豁免表。新增 spec/playbook 必須進該測試的 `specTagMap`
    （或豁免表附理由）：每個 spec 一個檔案 `cmd/pilot/cmd/tag_coverage_spec_<spec 名>_test.go`
    （spec 檔名的 `-` 寫成 `_`），在 `init()` 呼叫 `registerSpecTag`（沒有 apply playbook 的
    spec 用 `tag_coverage_exempt_<spec 名>_test.go` 與 `registerTagExemptSpec`），不要改
    `tag_coverage_test.go` 本身（`TestSpecTagMappingRegistryIsOneFilePerSpec` 鎖住）；
    刻意不用 row tag 的 playbook 用 `noRowTags` 寫明原因。
  - `pilot spec --generate` 的診斷產物即使自動帶 tag，也**不算**正式 apply
    traceability；`playbooks/apply/*.yml` 的 tag 必須由 coding agent 對照 spec
    實際補齊並由 regression test 鎖住。
- **repo 級設計決策要一次系統性套用到所有相關指令，不要遇到一個修一個**：例如
  「這個 topology 不管理 DNS」這個決策，`ipa host-add` 早就用 `--ip-address`
  處理過，但 `ipa service-add` 沒有對應的 `--force`，直到 round 13 才在 apply 時
  才發現。做這類決策時，先 `grep -rn "ipa .*-add\|ipa .*-mod"` 過全部
  `playbooks/apply/*.yml`，把每一支隱含依賴 DNS（或該決策影響的其他前提）的
  指令列成清單、逐一確認，而不是等某個元件真的跑到才發現漏掉。
- **task 的 `vars:` 蓋不掉同名的 `set_fact`/`register` 變數**：Ansible 變數
  precedence 裡 `set_fact`/registered 變數的順位高於 task-level `vars:`，所以想用
  `vars: some_fact: "{{ some_fact | combine(...) }}"` 動態縮小或覆寫一個「早就被
  `set_fact` 設過」的同名變數的視圖，這個覆蓋會被靜默忽略（不報錯，值也不變）。
  2026-07-23 在 item-3（NFS share group-ownership 自我修復）的第一版修法上踩過：
  `freeipa-nfs-server-apply.yml` 的「Render the isolated managed exports
  fragment」task 想用 task-level `vars: nfs_selected_server: {{ ... | combine({'shares':
  nfs_shares_ready}) }}` 把已延後（roster 群組尚不存在）的 share 從匯出清單排除，
  但 `nfs_selected_server` 早被前面的 `set_fact` 設過，覆蓋沒生效，範本仍然把該
  share 的路徑寫進 exports fragment，`exportfs -rav` 在那個目錄根本沒建立時直接
  炸掉——check-mode 測不出來（command 模組在 check mode 下整段被跳過，`nfs_shares_ready`
  變成空清單，兩邊剛好都是空的所以測不出差異），只有對一台全新 host 真的跑一次
  apply（`pilot vm-target test`，帶一個群組故意不存在的測試 roster）才抓到。
  正確作法：要覆寫的話對該變數本身**再下一次 `set_fact`**（而不是用 task `vars:`
  蓋同名字），讓新值成為之後所有 task 看到的事實。
- candidate 凍結前先跑 `ansible-playbook --syntax-check` + `ansible-playbook --list-tags <file>`
  （確認 tag 齊全無撞號）+ 對目標環境（vm-target / docker-target；上真實主機前
  至少對一台 staging）跑一次 `--check --diff`；完整 evidence run 則依 §1.5 對本地
  candidate commit 執行。真實主機沒有
  snapshot→rollback 安全網，`--check --diff` 與 §4 開頭的 `block/rescue` 備份更不能省。
  **這個 `--check --diff` 必須對一台真正全新、從未 apply 過的 target 跑**，不是重複
  用一台早就 apply 過的 dev VM——2026-07-23 的教訓（`docs/runbooks/minimal-poc-architecture.md`
  round 13）：`freeipa-nfs-server-apply.yml`/`freeipa-nfs-client-apply.yml` 的多個 gate
  在全新主機上必掛（因為它們斷言的真實狀態，是另一支 playbook 裡正確地被
  `when: not ansible_check_mode` 擋掉的動作才會產生的），但因為之前只在已經
  apply 過的主機上測過 `--check --diff`，這個 class 的 bug 睡了很久才被抓到——跟
  docker_container/-image 之前修過的同類 bug 一模一樣。`pilot vm-target test` /
  `pilot vm-target topology test`（含 `--ephemeral`）自 2026-07-23 起**內建**這一步
  （L3，snapshot 之前、任何 mutation 之前），對一支多 playbook 交互（例如
  site.yml 裡 freeipa-client 影響 freeipa-nfs-server 那種跨 playbook 依賴）**必須**
  用 `--ephemeral` 對全新 VM 跑過，不能只測單一 playbook。合法無法 check-mode
  的 playbook 才用 `--skip-checkmode` 跳過，並在 spec/runbook 寫明原因。
  便利入口：`make poc-checkmode-test VAULT=<path>`（見 `scripts/topology-checkmode-test.sh`）。

### 4.1 跨 host 前置狀態走 `playbooks/test/fixtures/<spec>-fixtures.yml`

有些 spec 的 check 依賴**別台 host** 上的狀態（例：`freeipa-client` 的 C8「中央 sudo 規則對
IPA 帳號生效」需要 FreeIPA **server** 上先有帳號 + sudo 規則）。這種前置**不要**用手打的
`exec` 指令當口耳相傳的知識——固化成 fixtures playbook：

- 路徑慣例：`playbooks/test/fixtures/<spec-stem>-fixtures.yml`（對應 `docs/verification/<spec-stem>.md`）。
- 跑在提供前置狀態的那台 host 上（通常是 server，不是被測的 client）。
- 必須**冪等**（重跑 `changed=0`）；密碼一律走 vault，敏感 task 加 `no_log: true`。
- 在 spec §7 SOP 明確寫出「先跑 fixtures，再 apply + verify」。

範本：`playbooks/test/fixtures/freeipa-client-fixtures.yml`（kinit 走 vault、`ipa user-add` /
`sudorule-add` 用「rc≠0 且 stderr 沒有 already exists 才算失敗」做冪等）。

**FreeIPA 的 demo / 測試建立使用者只准走這一支**——其他 fixtures 不准自己手刻
`ipa user-add`，一律在檔案開頭用 `import_playbook` 引入並參數化：

```yaml
- name: Ensure the demo IPA user exists (canonical user fixtures)
  ansible.builtin.import_playbook: freeipa-client-fixtures.yml
  vars:
    ipa_fixture_user: "{{ audit_demo_user | default('audituser') }}"
    ipa_fixture_user_first: Audit
    ipa_fixture_user_last: Demo
    ipa_fixture_manage_sudorule: false   # 只建 user；demo 自帶（更嚴格的）sudo 規則
```

- `ipa_fixture_manage_sudorule: false` 很重要：預設的 `pilot-all` 規則是
  hostcat=all + cmdcat=all + `!authenticate`，把 demo 帳號掛上去會讓「預期 sudo
  被拒」的斷言直接破功。
- vm-target 的 inventory 一次只有一台 VM：import 進來的 play 目標是
  `freeipa-server` 群組，對 client VM 跑時該 play 會因比對不到 host 自動 skip
  （反之亦然），所以同一支 wrapper 對 server、client 各跑一次即可，不用拆檔。
  現成範例：`freeipa-audit-user-setup.yml`、`freeipa-hostauthz-user-setup.yml`、
  `freeipa-audit-demo.yml`。

### 4.2 新增或移除「會產生資料/設定檔的軟體角色」時 — 同步 restic-backup 備份範圍

新增一支 apply playbook（`playbooks/apply/<role>-apply.yml`）如果那個角色會
在目標主機上留下**值得復原的資料或設定**（資料庫、目錄服務資料、收到的日誌、
規則檔、憑證…），或是**移除**一個既有角色，**必須**同步檢查/更新下列位置——
不要只顧著讓新角色自己的 spec/playbook 過關就收工：

1. **`group_vars/restic-backup.example.yml`** — 這份檔案底部列了「本專案既有
   角色」的建議 `restic_backup_paths`/`restic_backup_pre_hook` host_vars 範例
   （目前有 FreeIPA server、Keycloak DB、log-server、Wazuh manager 四組）。
   新增角色時補一段對應範例；移除角色時刪掉對應範例，不要留下指向已不存在
   的 playbook/spec 的殘留說明。
   判斷「值得備份」的粗略標準：這個角色的 apply playbook 有沒有寫入 `/etc`
   以外、重開機/重裝會遺失的資料（資料庫 data 目錄、收到的日誌、簽出的憑證
   …）——只裝套件、只改 `/etc` 設定檔的角色通常已被 `restic-backup` 預設的
   `["/etc"]` 涵蓋，不必特別加範例。
2. 需要「先 dump 再備份」的軟體（尤其是資料庫類：直接複製執行中的 data 目錄
   不安全）要在範例裡示範對應的 `restic_backup_pre_hook`（例：`pg_dumpall`、
   `ipa-backup`），不要只給路徑清單、漏掉這一步。
3. 若新角色的主機通常也會需要備份，評估是否要把它加進
   `inventory.example.yml` 的 `restic-backup:` group（比照現有的
   `wazuh-fim`/`audit-log-forwarding` 疊加型 group 慣例——同一台主機同時屬於
   多個角色 group 是常態，不衝突）。
4. `docs/verification/restic-backup.md` 本身**不需要**因為新增/移除軟體而
   改動——它的 checklist（C1–C12）刻意設計成跟具體備份路徑無關（見該 spec
   §1.5 的設計說明：路徑是逐主機變數，spec 只驗證「有沒有快照、完整性過不
   過」這類通用條件）。上面 1–3 點的「範例/文件」才需要同步，**不要**誤以為
   要改 spec 本身的 row 或 regression test。

範本：`group_vars/restic-backup.example.yml` 現有的四個範例區塊
（`host_vars/ipa-1.yml`、`host_vars/keycloak-db-1.yml`、
`host_vars/log-server-1.yml`、`host_vars/wazuh-manager-1.yml`）；設計脈絡見
`docs/verification/restic-backup.md` §1、`docs/runbooks/restic-backup.md`。

### 4.3 stage gate 必須跟 inventory 的環境 group 對齊(cross-check assert)

`playbooks/apply/*.yml` 的**每一個 play** 都要有 `stage`/`confirm_staging`/
`confirm_prod` 的 confirm gate、下面的環境 group cross-check 與 prod attestation
gate(第 5 點),規則一致:一般元件的 `<component>-apply.yml`、§4.0 的內部入口
(`<component>-<purpose>.yml`)與 hotfix 都算在內,一個檔案有多個 play 時每個 play
各自要有(例如 `internal-endpoint-apply.yml` 的 fleet-wide baseline play、
`wazuh-fim-agent-skew-hotfix.yml` 的唯讀判定 play)。本節刻意不列總數與元件清單:
先前寫死的「全部 41 支」是照 deploy catalog 的元件數手動更新,漏算了沒有 catalog
項目的內部入口(`freeipa-identity-auth-cache.yml`、`wazuh-fim-agent-skew-hotfix.yml`),
而且沒有任何測試要求每個 play 都帶 gate(issue #315)。唯一的例外是純唯讀、不
mutate 任何東西的 play:在檔頭註解寫明為什麼不需要 gate,並登記在
`everyApplyPlayStageGateAllowlist`(每筆附理由;目前一筆:`wazuh-manager-migrate-hotfix.yml` 的第一個 play,只在 controller 上 assert 兩個 host 輸入,見 §8 v1.96)。
`internal/spec/tagged_run_gates_regression_test.go::TestRegression_EveryApplyPlayHasAStageGate`
對每個 play 檢查:沒有 confirm gate 或沒有 prod attestation gate、又不在 allowlist
的 play 讓測試失敗並指名檔案與 play;allowlist 裡的 play 已經有 gate 或已經不存在時,
測試要求刪掉那一筆。環境 group cross-check 由第 6 點的
`TestRegression_ApplyPlaysWithConfirmGateHaveCrossCheck` 檢查(對每個有 confirm gate
的 play)。兩者以 `assert` 的 `that:` 文字判斷(`when:` 不會被求值,寫成 `fail` 的
gate 不算,gate 與第一個 mutation 的先後不檢查)。
**不要因為一支 playbook 單獨執行、或「角色感覺不重要」就假設它可以不用 gate**,新增任何 apply
playbook 一律要帶。

寫或改任何一支 apply playbook,`pre_tasks` 除了既有的「staging/prod 需要
confirm 旗標」assert,**必須**同時帶這一道 cross-check(新增同類 playbook 照抄,
變數名依 playbook 自身命名替換):

```yaml
- name: "Gate: stage must match this host's inventory environment group"
  ansible.builtin.assert:
    that:
      - not ('prod' in group_names and stage != 'prod')
      - not ('staging' in group_names and stage != 'staging')
      - not (stage in ['staging', 'prod'] and stage not in group_names)
    fail_msg: >-
      stage={{ stage }} 與 {{ inventory_hostname }} 的 inventory 環境 group 不一致
      (group_names: {{ group_names }})。
```

背景:2026-07-09 發現 `-e stage=` 跟 inventory 的 `staging`/`prod` 環境 group
(純粹給 `target_group` 篩選用的標籤)完全沒有連動——整個 repo 沒有任何
playbook 讀 `group_names` 去反推 `stage`,導致「機器已經歸進 `staging` group,
但指令沒帶 `-e stage=staging`」會靜默用 `sandbox` 的寬鬆門檻套用,沒有任何
警告(等同繞過 confirm gate)。

**寫 runbook / spec / 對外文件描述 stage 行為時,一律照下面這個講,不要簡化成
「要套用就要指定 stage」——那是錯的**:

1. 服務角色 group 有填這台機器,是永遠必要的條件,跟 stage 無關。
2. 這台機器**沒**被歸進 `staging`/`prod` 環境 group → 不用帶 `-e stage=`,
   預設 `sandbox` 直接套用。
3. 這台機器被歸進 `staging`/`prod` → 必須帶對應的 `-e stage=` + confirm 旗標,
   帶錯或漏帶都被上面的 assert 擋下來,不會套用。
4. 新增一支全新的 apply playbook 時,**一律要帶這套 gate,沒有預設豁免**
   (vars 區塊加 `stage: sandbox` / `confirm_staging: false` /
   `confirm_prod: false` / `staging_attested_within_hours: 168`,pre_tasks
   加上面三道 assert,放在該 playbook 既有的其他 gate/pre-flight 檢查**之
   前**)。2026-07-09 之前先漏了 6 支、又漏了另外 5 支尚未接進 `site.yml`
   的可觀測性角色,兩輪才補齊——教訓是「規則要對所有 `playbooks/apply/*.yml`
   一致套用,不要因為某支還沒接進 site.yml、或角色看起來次要,就假設它可以
   例外」。真的有理由不需要 gate 的 playbook(純唯讀、不 mutate 任何東西的
   inspect playbook),在檔頭註解寫清楚原因,並登記在
   `everyApplyPlayStageGateAllowlist`,不要沉默省略。
5. prod attestation gate 一律寫成
   `that: [(staging_attested_within_hours | int) <= 168]` + `when: stage == 'prod'`。
   **不要**在 `that:` 裡再放 `stage != 'prod'`:`that:` 的每一項都要成立,
   而 `when:` 已經限定只在 prod 執行,多這一項會讓 stage=prod 永遠失敗
   (2026-09-24 修正 9 支 playbook 共 10 道 gate;最早的 core-infra-provider
   `2c25c9d` 一開始就這樣寫,之後被照抄,包括 `pilot deploy` 選 prod 並填了
   有效時數的情況也一樣失敗)。
   `internal/spec/assert_negates_when_regression_test.go::TestRegression_AssertNeverNegatesItsOwnWhen`
   對全部 `playbooks/**` 檢查「assert 的 `that:` 不准是自己 `when:` 的反面」。
6. stage gate(confirm、上面的 cross-check、prod attestation,以及其他只在
   prod 才檢查的 assert)**一律標 `tags: [always]`**。沒標的話,帶 `--tags <row>`
   時 gate 被跳過、帶 tag 的變更照跑。`pilot deploy` 單一元件精靈會把「要只跑
   某幾個檢查項目嗎？」的答案原樣傳給 `--tags`,所以一台已經歸進 `prod` group
   的主機、用預設 stage(sandbox)加上 row tag 部署時,cross-check 不會執行,
   主機就在沒有任何確認下照 sandbox 規則被改(2026-09-25 修正 core-infra-provider、
   docker、keycloak、keycloak-db、reverse-proxy、seaweedfs-s3;同時補上
   freeipa-ca-trust、internal-endpoint 兩個 play、reverse-proxy 缺少的 cross-check——
   在那之前本節「全部都有」的說法並不成立)。唯讀查詢若刻意用 action tag 避開
   gate(`wazuh-manager-agent-deregister.yml`),或像 internal-endpoint 只在
   decommission 唯讀查詢時跳過 cross-check,要在 gate 旁註明原因並登記 allowlist。
   `internal/spec/tagged_run_gates_regression_test.go` 的
   `TestRegression_StageGatesAlwaysRunInTaggedPlays` 與
   `TestRegression_ApplyPlaysWithConfirmGateHaveCrossCheck` 對全 repo 鎖住這兩件事。
7. pilot 自己呼叫 playbook 的地方也要帶 stage:`-e stage=` 必須等於那次 run 的
   目標主機在 inventory 裡的環境 group,staging/prod 還要帶操作者給的確認。
   `pilot host decommission` 原本完全不帶,staging/prod 主機一律卡在
   cross-check(2026-09-25 重現);現在由 `internal/decommission/stage.go` 的
   `StageScope` 依「每次 run 的目標主機」決定 stage——退役主機用它自己的,
   FreeIPA identity reconcile 用 freeipa-server 主機的,Wazuh deregistration
   用 wazuh-manager 主機的——`apply`/`resume` 收 `--confirm-staging`、
   `--confirm-prod`、`--staging-attested-within-hours`(TUI 問同樣的問題),
   缺確認時在任何步驟前拒絕。一次 run 的目標主機跨不同 stage 時直接報錯。
   唯讀查詢(`freeipa_host_absent_inspect`,`plan` 階段就會跑;
   `iep_decommission_verify`)不帶 stage,對應 playbook 只在「這個 tag 是唯一
   的 tag」時跳過 cross-check(`(ansible_run_tags | list) != [...]`——
   ansible-core 2.19 的 `ansible_run_tags` 是 tuple,直接跟 list 比永遠不相等),
   由 `TestRegression_DecommissionQueryCrossCheckExemptions` 鎖住。
   新增會呼叫 playbook 的 pilot 功能時照這個模式做,不要只帶 sandbox。

另外,`playbooks/site.yml` 開頭有一道獨立的安全閥(`hosts: localhost` 的
`assert target_group is not defined`),擋下「全站入口誤帶 `-e target_group=`
同時覆寫全部子 playbook 目標,讓『空 group 自動跳過』的保護失效」的事故——
這道閥**不要**移除或繞過。新增 import 進 `site.yml` 的 playbook,若它的
`hosts:` 也走 `target_group` 覆寫慣例,要確保它只在「單獨執行」時被 override,
不依賴 site.yml 幫忙擋。

#### 4.3.1 哪些元件放進 `playbooks/site.yml`(issue #362)

不是所有 apply playbook 都該放進 `site.yml`。一個元件要**同時符合下面四點**,才 import 進去,並由
inventory 的主機角色決定要不要執行(`site.include: false`、`optIn: true` 的元件由既有的 opt-in
篩選依主機角色納入,沒有主機被指定時行為不變):

1. **由主機角色表達**:inventory 把角色指定給主機,代表「這台主機應該長這樣」。
2. **可以重複執行**:第二次 apply 是 `changed=0`,每次部署都跑也安全。
3. **第一次套用可以自動進行**:角色一被指定就該直接執行;前置條件不滿足時要明確失敗並說明原因,
   不能卡住,也不能回報成功。
4. **不需要額外的單次授權**:例如 `-e wazuh_upgrade=true`,或需要人確認某個不可逆的步驟。

符合的放進 `site.yml`:inventory 是唯一的期望狀態來源,主機重建後一次全站部署就能全部補回來,
冪等性檢查和 staging 驗證也都涵蓋得到。不符合的維持單獨執行(reconcile、hotfix、decommission、CLI),
避免每次例行部署都可能觸發不可逆或影響全組織的變更。

目前的歸類:`freeipa-server-replica` 與 `freeipa-dns-client` 符合,2026-11-17 起已 import 進
`site.yml`(replica 在 `freeipa-server` 之後、`dns` 與 `freeipa-client` 之前;`freeipa-dns-client` 在
`freeipa-client` 之後、所有跨角色使用者之前;順序的理由寫在 `site.yml` 的註解)。已經把這兩個角色指定給主機的
既有 inventory,下一次全站部署就會把那些主機升級成 replica、改寫 resolver;以前全站部署會靜默略過它們,
而且 run 仍回報成功。replica 的 play 帶 `serial: 1`:`site.yml`(`forks = 20`)一次只升級一台 replica,不會同時對
同一個 primary 跑多個 `ipa-replica-install`(replica spec §5、issue #110);任何一台失敗或連不上,後面的
replica 與 `site.yml` 後面的 play 都不會跑(ansible-core 2.19.2 的 `playbook_executor.py`:serial 批次全部失敗就
中斷整份 playbook 的所有 play;`ansible-playbook` 失敗時結束碼 2、連不上時 4,已升級的 replica 不還原)。這兩件事由
`internal/spec/freeipa_server_replica_site_gates_regression_test.go::TestRegression_SiteDay2RolesReplicaPlayIsSerial`
與 `::TestRegression_SiteDay2RolesReplicasPromoteOneAtATime` 鎖住。`restic-maintenance`(kjelly/pilot#473,共用 restic repository 的集中 forget/prune)符合四點,已 import 進 `site.yml`,緊接在 `restic-backup` 之後:由 `restic-maintainer` group 表達(1)、第二次 apply `changed=0`(2)、前置條件(該主機不是 `restic-backup` member、restic 或 env 檔不在、同一個 repository 有兩台以上 maintainer)不滿足時明確失敗,而對全新主機的 `--check` 預覽則提早結束該主機而不失敗(3)、不需要額外單次授權(4);沒有主機被指定時 `hosts:` 空 group 自動跳過。`agent-controller` 原本不符合第 2 點(它的 `always` 備份步驟每次執行都回報
changed),kjelly/pilot#195 已修掉這個障礙;#362 剩下的範圍(2026-12-17,v1.113)把它放進 `site.yml`,在
`host-monitoring` 之後(它的 `always` gate 要求 host-monitoring 的 textfile 目錄,順序由
`internal/spec/host_monitoring_textfile_checkmode_regression_test.go` 與 `siteYMLOrderRules` 鎖住)、
`log-shipping` 之後、`os-patch-sla` 之前,import tags `[observability, agent-controller]`(含元件 ID,
與 contract `site.tags` 相同)。四點:由 `agent-controller` group 表達(1)、第二次 apply `changed=0`(2)、
前置條件(`agent_controller_artifact_path`／`_webhook_secret` 沒給;沒設 `agent_controller_artifact_sha256` 又沒有
`<binary>.sha256` sidecar、或值不是 64 個小寫十六進位字元、或 binary 的 SHA256 與明確設定的 pin／sidecar 不符;
textfile 目錄不在;不是 Ubuntu 24.04 amd64)不滿足時在任何變更之前明確失敗(3)、不需要額外單次授權(4)。
`agent_controller_artifact_sha256` 是選填:沒設時讀 `<binary>.sha256` sidecar,比照 detection-engine 與 login-probe
(pilot-cli image 內的 binary 以 image 自己的 git sha 建置,靜態 pin 在每次 image build 都失效,否則例行全站部署會在
這個 play 失敗);明確設定的 pin 仍受支援,不會被 sidecar 取代,仍嚴格比對。它仍是 `experimental: true`:**「inventory 把 agent-controller 角色指定給某台主機」就是操作者的
明確核准**,所以全站部署不帶 `--show-experimental` 也會套用被指定的主機
(`optInRolesAssignedInScope` 本來就不看 `experimental`,deploy.go 沒有修改);只有單一元件
`pilot deploy --component agent-controller` 仍受 `--show-experimental` 閘門限制。行為變更:已經把
`agent-controller` 角色指定給主機的既有 inventory,下一次全站部署就會在那台主機套用它(以前只在結果旁列出
「site.yml 不會執行的主機角色」)。它的 gate 標 `always`:任何涵蓋被指定主機的全站 run(包含任何 `--tags`,`--tags`
避不開 always gate;`--limit` 或其他元件的依賴展開剛好涵蓋它的 run 也一樣;detection-engine 同樣)都會在那台主機檢查,
缺必填值、明確設定的 pin 與 binary 不符、沒有 pin 又沒有可用的 sidecar、沒有 host-monitoring 的 textfile 目錄,都會讓
那台主機在這個 play 失敗(帶 row tag 的變更 task 只在選到的 run 執行)。每次全站部署都會選到 Step 6,所以
#395(Step 6 之後失敗時 rescue 仍會停用健康的服務)每次全站部署都適用,`apply-*` 備份目錄不會自動清除(已記錄的限制,
沒有專屬 Issue)。contract 沒有宣告 `host-monitoring` 的 `sameHosts` 依賴(detection-engine 有),追蹤:kjelly/pilot#616。
這個 PR 沒有修 #395。
其餘刻意單獨執行:`freeipa-identity`(名冊驅動,不是主機角色,
影響所有使用者)、`freeipa-dns`、`internal-endpoint`(manifest 驅動的 reconciler,角色與 `freeipa-server`
共用)、`freeipa-realm-replacement`(一次性、不可逆)、`pilot-gateway-scope`(`pilot gateway-scope` CLI 的後端)、
`pilot-access-target-policy`(刻意收緊 transport target 的 sshd,要由人主動觸發,見
`docs/superpowers/specs/2026-09-23-pilot-access-gateway-captive-ssh-transport-spec.md` §13)、
`freeipa-ca-trust`(role 是 `all`,沒有可指定的主機)、`host-firewall`(第 4 點:預設拒絕的政策要先由人確認主機需要的服務
都已列出。它只由 `pilot reconcile --component host-firewall` 套用,先預覽、確認後才套用;`pilot deploy` 沒有這個元件,
見 `docs/verification/host-firewall.md`)。

`cmd/pilot/cmd/site_yml_consistency_test.go::TestSiteYMLHostRolesAreImportedOrStandalone` 把這份歸類鎖住:
role 不是 `all` 的 contract,apply playbook 要嘛在 `site.yml`,要嘛列在 `siteYMLStandaloneComponents` 並寫明
違反第幾點;過時的項目(已經 import、已移除)會讓測試失敗;每個 import 的 tags 要帶元件 ID(`--limit`
的依賴展開會把 ID 當 `--tags` 交給 ansible);replica、dns-client 與 agent-controller 的順序也鎖住,這三個元件的 contract `site.tags`
要等於 import tags(`TestSiteYMLIssue362ImportTagsMatchContractSiteTags`;其餘元件的同類不一致是 kjelly/pilot#368)。**新增元件的 PR 必須
依這四點說明它為什麼放進或不放進 `site.yml`**,並同步更新這個測試。「主機有被指定某個角色、全站部署卻
不會執行它」的結果(目前是 `pilot-access-target-policy`;`agent-controller` 在 v1.113 已 import)現在由 `pilot deploy` 全站部署
列出(issue #367):套用前與結果旁(含 `--preview-only` 的 ✅ 行)各印一次主機、角色、元件與要套用它的既有
指令(`pilot deploy --component <id>`,experimental 的加 `--show-experimental`;只能 `pilot reconcile` 的
day-2 reconciler 用 `pilot reconcile --component <key>`),run 紀錄的 metadata 多一個 `site_roles_not_run`
(`<host>:<role>:<component>`,算不出來時是 `site_roles_not_run_error`),**不**放進 run 的 Components/Hosts,
所以 `pilot runs last-success --host <host>` 不會把沒套用的角色當成已部署。範圍是操作者自己的 `--limit`,不是
依賴展開後的範圍;選擇結果、tags、`--limit` argv 與結束碼都不變。程式在 `cmd/pilot/cmd/deploy_site_not_run.go`,
只讀 `optInRolesAssignedInScope` 讀的同一組原語,不動 §5.5 的任何函式;清單與 `siteYMLStandaloneComponents`
同源(role 不是 `all`、apply 不在 `site.yml`、而且沒有任何 import 進去的元件用同一個 role——所以 `freeipa-server`
的 day-2 reconciler 不會被列成「被跳過的角色」),由
`cmd/pilot/cmd/deploy_site_not_run_test.go::TestSiteRolesNotRun_HasOneSource` 鎖住,印出的指令也用真正的
`selectDeployComponents`/`reconcileComponentIndexes` 驗證;contract `site.tags` 與 `site.yml` import tags 在 8 個元件上不一致(含 `os-patch-sla`
的 import 沒帶元件 ID tag,以及已 import 的 opt-in 元件沒有主機被指定時,訊息把「沒有主機被指定」說成「沒有
import」),由 kjelly/pilot#368 追蹤。

### 4.4 `always` tag 的前置探測/set_fact task 要跟著標 `always`

Site-wide deploy 在 operator 沒帶 `--tags` 時,`effectiveDeploymentTags` 仍會
合成內部依賴 tags 餵給 Ansible;即使如此,一支 playbook 裡 `tags: [always]`
的 task **永遠會跑**,但它讀取的前置 fact/探測 task 如果沒有同樣標 `always`,
在 tag-scoped apply 下會被跳過——結果是 `always` task 在讀一個從沒被設過的
變數,要嘛 undefined-variable 崩潰,要嘛靜默吃到預設值、漏資料。

2026-09-03 這個模式在同一天連續咬了三支 playbook:`prometheus-apply.yml`
(外部 scrape target 編譯任務,commit `2abb6fd`)、`dcgm-exporter-apply.yml`/
`host-monitoring-apply.yml`(GPU/port 探測 pre_tasks,commit `dada083`)。
`af239e3` 已加入 repo 全域 regression lint 鎖住這個不變量,但第一版**只掃了
`tasks:` 區塊,漏掃 `pre_tasks:`**,導致同一天又多抓到 2 個真 bug 才補齊。

新增或修改任何一支 `playbooks/apply/*.yml`:

- 只要某個 task 標了 `tags: [always]`,**回頭檢查它讀的每一個變數**是從哪個
  task 的 `set_fact`/`register` 來的,那個來源 task 也必須標 `always`(跨
  `tasks:` 與 `pre_tasks:` 都要檢查)。
- 對「`--tags` 留空」與「只給該元件自己的單一 tag」兩種情境各跑一次該
  playbook(見 §4.0 的 `--check --diff` 要求),不要只驗證「有帶完整 tags」
  的那條路徑。
- 跑 `internal/spec` 裡名稱含 `AlwaysTagPrerequisite` 的 regression lint,
  確認新 task 沒有漏掛。
- 檢查(assert/fail)本身也一樣:放在 `pre_tasks` 的輸入檢查,或跟帶 row tag
  的步驟放在同一個 task 清單裡的檢查,沒有 tag 就會在任何 `--tags` run 被跳過,
  而它要擋的步驟照跑。輸入檢查一律標 `always`(它讀的 fact 也要 `always`,
  見上一點);流程中間驗證某一步結果的 assert 標那一步的 row tag。2026-10-01
  修正 10 支 playbook 共 20 個沒有 tag 的檢查(必填變數、secrets、S3 位址、
  alertmanager 設定、detection-engine feature profile,以及 detection-engine/
  agent-controller 複製 binary 後的 SHA256 與 status 檢查),
  `internal/spec/tagged_run_gates_regression_test.go::TestRegression_NoUntaggedChecksInTaggedPlays`
  對全 repo 鎖住。跟沒有 tag 的步驟放在一起的檢查不受影響(decommission
  playbook 的移除與驗證都只在完整 run 執行)。
- rescue 也一樣會被 `--tags` 篩選:帶 tag 的 run 失敗時,只有 `--tags` 也選得到
  的 rescue task 會執行(ansible-core 2.19.2 實測)。rescue task 沒有 tag,
  `--tags <row>` 失敗就不會回滾;rescue 只剩一部分 task 有 `always`、最後的
  `fail` 卻沒有,rescue 會「成功」,整個 run 反而回報成功。規則:block 裡有帶
  tag 的 task,rescue 每個 task 都標 `always`;rescue 讀的 snapshot/fact(備份檔、
  `*_is_upgrade` 這類升級判斷、備份目錄)也要標 `always`(上面第一點,
  `AlwaysTagPrerequisite` lint 會抓;備份/升級偵測本身是例外,見本節最後一點)。
  只還原「這次 run 改過的東西」的 rescue
  可以改用 `x is defined` 檢查 setter 有沒有跑(audit-log-forwarding 的
  audit.rules 還原),lint 接受這種寫法,但不接受單純的 `| default`。
  block 的 `always:` 區段同理。
  `internal/spec/rescue_tags_regression_test.go::TestRegression_RescueRunsWheneverItsBlockDoes`
  對全 repo 鎖住;2026-10-01 修正 8 支(agent-controller、alertmanager、
  dashboard、detection-engine、pam-oidc-sshd、prometheus、restic-backup、
  thanos-query),同日再修正其餘 12 支,`rescueTagGapAllowlist` 清空。
- 刻意的例外:跨檔的「本次執行是否會做 X」標記。`always` 的讀取者用
  `x is defined` 讀另一支 playbook 的 setter,而 setter **不能**標 `always`:
  `docker-apply.yml` 在安裝 docker 的 task 前,用和安裝 task 完全相同的 tags
  設 `pilot_docker_install_planned`,`dcgm-exporter-apply.yml` 的
  `--check` 預覽只在看到它時才延後 docker 相關步驟。標記若是 `always`,
  `--tags dcgm-exporter` 這種不會安裝 docker 的執行也會設,預覽就假綠
  (見 kjelly/pilot#184)。`AlwaysTagPrerequisite` lint 只看單一檔案,看不到
  這種跨檔 setter,所以別把標記「修」成 `always`;
  `internal/spec/dcgm_exporter_preview_defer_test.go` 鎖住 tags 相等、
  不是 `always`、`is defined` 讀法與完整的 selector 矩陣。
- 不只 `always` task:帶 row tag 的 task 讀的 `register`/`set_fact`,setter 也
  要在同樣的 `--tags` 下執行(setter 標 `always`,或帶 reader 的每個 tag),
  不然就用 `| default(...)`/`is defined` 讀。最常見的是 container task 的
  `restart: "{{ x_result is changed }}"`:render task 是別的 row tag,
  `--tags <container row>` 每次都在 container task 報 undefined。rescue 會在
  `--tags` 下回滾之後,這種必然失敗會連帶刪掉設定檔或停掉服務,所以要一起修。
  `restart:` 這類「這次有沒有改」的判斷用 `(x_result | default({})) is changed`
  (render 沒跑就是沒改,不重啟)。`include_tasks` 檔案裡設的 fact 也算:
  wazuh-manager C10、wazuh-fim C7 的 `/etc/hosts` pin 讀
  `tasks/resolve-hosts-alias-target.yml` 設的 `hosts_alias_resolved_ip`,但那個
  include 沒有 tag,這兩列每次都失敗,rescue 會在 `--tags` 下跑之後就把部署好的
  設定刪掉(2026-10-01 實跑抓到;audit-log-forwarding C15、log-shipping C5、
  restic-backup C10 同樣)。只讀的共用 include 用
  `tags: [always]` + `apply: {tags: [always]}`;lint 會展開 include 檔案檢查。
  `internal/spec/tagged_prerequisite_regression_test.go::TestRegression_TaggedTasksReadOnlyWhatTheirTagsSet`
  對全部 `playbooks/apply/*.yml` 檢查;2026-10-01 修了上面 8 支裡的 6 支,
  同日再修 rescue 那 12 支裡的 8 支,最後修其餘 7 支(freeipa-client、
  freeipa-identity、gateway-scope、pilot-access-directory、pilot-access-gateway、
  pilot-session-store、seaweedfs-s3),`taggedPrerequisiteAllowlist` 清空。
  Kerberos ticket 也是前置:跑 `ipa` 指令的 task,同一個 play 裡前面的 kinit
  要標 `always` 或帶它的 row tag——playbook 在完整 run 結尾會 `kdestroy`,
  沒有快取的 ticket 可以撐。freeipa-identity 的 admin kinit 原本只有群組 tag
  (每個 C<n> row 都報 `did not receive Kerberos credentials`),
  pilot-access-directory AD_service、pilot-session-store SS_service 也一樣;
  `internal/spec/ipa_kinit_regression_test.go::TestRegression_IpaCommandsHaveAKinitForTheirTags`
  對全部 `playbooks/apply/*.yml` 檢查(對應的 kdestroy 也要帶同樣的 tag)。
- 反方向也一樣:mutation **之前**必須先跑的 task,即使 mutation 不讀它的結果,
  也要帶齊 mutation 的每一個 tag——例如把 mutation 會毀掉的資訊先記下來的
  task、擋降級的 assert。反過來,只該在 restart/health 之後才做的清理,在
  `--tags` run 裡要自己確認前提成立(沒有待生效的重啟、health 此刻通過),不能
  假設完整 run 裡排在前面的步驟這次也跑過。2026-10-02 PR #19 review:
  pilot-access-gateway 的 Step 11 帶 AG01/AG41/AG42/AG94,記下舊 token 路徑的
  AG82 task 只帶 `AG_config`/`AG82`,`--tags AG01` 換掉唯一記錄自訂 token 路徑的
  config,之後的完整 apply 再也找不到那個 token;`--tags AG_config`/`AG82` 則在
  舊 gateway 還在跑時就刪掉它;錄影政策的降級檢查也少了 AG94、AG81。這種前後
  關係無法從 YAML 推導,逐一用測試鎖住
  (`internal/spec/pilot_access_gateway_ag82_regression_test.go::TestRegression_GatewayWritesFollowTheirChecks`,
  另有對每個 tag 實際跑一次的行為測試)。
- 備份/快照/升級偵測要跟著「真正換掉東西」的 task 的 tag,不是 `always`;
  `always` 的 task 也不准每次 run 都回報 changed。`pilot deploy --limit` 把只因
  依賴展開才進來的主機也交給每個被 import 的 play,沒選到的元件的 `always`
  task 在那台主機上照樣會跑,第二次 apply 的 `changed=0` 檢查就永遠過不了。
  detection-engine 的 Step 3–5(state.db 備份、舊 binary 快照、
  `detection_engine_is_upgrade`)曾標 `always`(v1.41,為了讓 rescue 讀得到):
  it-core 只是 provider host,Step 6 沒被選到、binary 沒換,`is_upgrade` 永遠為真,
  Step 4 的 `changed_when: true` 讓每一次 apply 都 changed(kjelly/pilot#189,
  #190 修正)。現在 Step 3–5e 與 Step 6 帶同一組 tag(`detection-engine-C1`),
  備份恰好在 Step 6 會跑的 run 才跑。`always` 的 rescue 不靠備份 task 的 tag
  決定能不能還原:授權還原的 fact(`detection_engine_rollback`)由 `always` 的
  Step 0e 先重設(fact 會活過 play,不准繼承上一個 play 的授權),帶 Step 6 tag
  的 Step 4f/5d/5e 在快照驗證過之後才授予,rescue 以 `is defined` 讀它(#203)。
  規則:`always` 的 command/shell/raw/script 必須有不是 `true` 的 `changed_when`
  (沒寫也算違規:預設每次都 changed),tempfile 必須 `changed_when: false`;
  block 的 `always:` 區段要檢查,`rescue:` 不用(只在失敗後才跑)。這條 lint 只涵蓋
  上面這幾個模組:`file`/`copy`/`service`/`systemd`/`docker_container` 等其他模組若每次
  run 都 changed,它不檢查(審查掃過 882 個 always 的 task,沒有現成的案例)。
  `internal/spec/always_tag_convergence_regression_test.go::TestRegression_AlwaysTaggedTasksConverge`
  對全部 `playbooks/apply/*.yml` 與它們 include 的 task 檔鎖住。#190 之前的 tag
  放回去時,前面幾條 `always`/tag lint 全部仍然通過,因為沒有一條看 `always` task
  回報什麼。ratchet allowlist 剩一筆,不再違規的 task 會讓測試要求刪掉那一筆:
  freeipa-realm-replacement 的 trust snapshot(一次性遷移,prior-state 檔存在就
  拒絕重跑,也不在 `site.yml`)。agent-controller 的 Step 4 原本也在清單上(跟
  #190 之前的 detection-engine 同型),kjelly/pilot#195 比照 detection-engine 修掉備份部分:
  Step 3–5 帶 Step 6 的 tag、每次升級用自己的 `apply-*` 目錄、`always` 的
  Step 0e 重設還原授權,快照驗證過才授權,rescue 只還原這次驗證過的素材
  (`cmd/pilot/cmd/agent_controller_backup_tags_test.go`)。只有在 Step 6 之前失敗時,
  rescue 保證不動服務;沒選到 Step 6 的 run 在失敗前改過的 config/unit/env 與重啟不會還原,
  最後的訊息會列出。detection-engine 的「記錄服務原狀、還原 config/unit/env、重啟後
  確認可用性」沒有移植:選到 Step 6 但沒換 binary 的 run 在 Step 6 之後失敗,仍會停止並停用
  服務(kjelly/pilot#395,未修)。這一點原本由 #190 寫進本節,
  #203 合併時被刪掉,v1.58 補回並改寫成 class 層級的規則。

### 4.5 Ansible 語意陷阱:語法合法、執行不報錯,結果卻是錯的

§4.0 已經記過一個(task `vars:` 蓋不掉同名的 `set_fact`)。2026-08-24~09-24
的 fix 又踩到同一類的另外幾個;其中第 2、3、7 點都是修過之後又在別處重犯
(見 §5.10)。它們全部通過 `--syntax-check`、執行時也不報錯,只有在真機上看
結果才會發現:

1. **block 的 `when:` 會在 block 內每個 task 各自重新判斷**,不是進 block 時
   判斷一次。如果 block 的條件是一個會被 block 內 task 改掉的 fact,條件一翻,
   block 後半段的 task 就被靜默跳過。`5b735ee`:apt refresh block 以
   `not _pilot_apt_has_candidate` 當條件,block 內的 re-check 一成功,後面的
   task 就全被跳過。**規則**:block 的條件只能用進 block 前就固定、block 內
   不會再被改動的 fact;需要時先 `set_fact` 一個專用的 gate fact。
2. **同一支 task 檔被 include 多次時,前一次 include 設的 `set_fact` 仍然有效**。
   `6a32a00`(08-28)先在 `tasks/resolve-hosts-alias-target.yml` 修過一次:
   第二次 include 沿用第一次留下的 `hosts_alias_resolved_ip`,detection-engine
   的 Alertmanager alias 被釘成 Thanos 節點的 IP。`5b735ee`(09-23)又在
   09-14 新增的 apt framework 修一次:`freeipa-client` 把它 include 兩次,
   第二次安裝 `sssd-tools` 時讀到第一次留下的 `stale_metadata=True`。
   **規則**:會被重複 include 的 task 檔(`playbooks/apply/tasks/*.yml`),
   開頭必須重置自己的 per-include 狀態 fact。
   2026-10-28 第三次(issue #157):fact 也會活過 play,`site.yml` 對同時在
   `dns` 與 `freeipa-client` 的主機先從 `dns-apply.yml`、再從
   `freeipa-client-apply.yml` include `tasks/freeipa-server-pool.yml`,第二次
   的 replica 迴圈接在第一次的清單後面,duplicate-FQDN gate 讓整個 run 失敗。
   `internal/spec/loop_accumulator_reset_regression_test.go::TestRegression_LoopAccumulatorsAreResetBeforeTheirLoop`
   對全部 `playbooks/**` 檢查:在 loop 裡讀自己前值的 `set_fact`,同一個 task
   清單(task 檔,或 play 的 pre_tasks→tasks→post_tasks)前面要有不帶 loop、
   不讀自己的 `set_fact` 重置它,`when:` 不比 loop 窄,tag 是 `always` 或涵蓋
   loop 的 tag(既有 20 處單一 play 的案例列在 ratchet allowlist)。
3. **play 層級的 `vars:` 優先順序高於 inventory 的 `group_vars`/`host_vars`**。
   `360c6f2`(09-11)先修過 `internal-endpoint-apply.yml` 與
   `detection-engine-apply.yml`(空字串預設值蓋掉 operator 在 inventory 設好的值);
   4 天後 `81f7090` 又在 09-14 新增的 `pilot-access-gateway-apply.yml` 修一次:
   它在 play `vars:` 把 `gateway_id`/`freeipa_servers`/`ipa_realm` 等寫成
   字面值,contract-driven inventory 提供的值全部被蓋掉,不報錯。
   **規則**:應該由 inventory 提供的
   變數,不准在 play `vars:` 宣告;必填的讓既有 assert 擋,選填的用
   `_effective_` 別名加 `default()`。(§4.3 的 `stage`/`confirm_*` 預設值不在
   此限:它們由 `-e` 提供,而 `-e` 的優先順序高於 play vars。)
   2026-10-13 第三次:15 支 playbook 在 play `vars:` 宣告了 60 個 contract
   `groupVars` 或 `group_vars/<role>.example.yml` 記載的變數(snmp-exporter
   的 group_vars 範本整份沒有效果),`pilot deploy` 的 preflight 讀到 inventory
   的值,Ansible 實際用的卻是 play 預設值。現在改在 stage gate 之後用一個標
   `always` 的 `set_fact`(`x: "{{ x | default(...) }}"`)補預設值,並由全 repo
   lint `internal/spec/play_vars_inventory_precedence_regression_test.go::TestRegression_ApplyPlayVarsDoNotShadowInventoryInputs`
   鎖住:任何一份 contract 的 `groupVars` 與 example 的 key,都不准出現在任何
   apply playbook 的 play `vars:`,不只是它自己 contract 的那支——同一台主機上
   一個變數只有一個值,兩支 playbook 必須讀到同一個值(只修 log-shipping 時,
   log-server 仍用 play vars 的 `siem_log_root`,Promtail 會 tail 一個 rsyslog
   沒寫入的目錄)。刻意由其他變數推導的(FreeIPA playbook 的 `ipa_realm`)列在
   該測試的 `playVarsInputAllowlist` 並寫明理由。spec 變數契約表(標題含「變數契約」
   的 `##` 段落,例如 §1.5 依賴變數契約、dns.md §3 Apply 變數契約)第一欄列出的變數
   也必須宣告在 contract `groupVars`:只寫在 group_vars example 不算,因為 preflight
   只讀 `groupVars`(`TestRegression_SpecInputsAreDeclaredContractInputs`;issue #81
   的待處理清單已清空,不再接受 allowlist)。衍生別名、單次 `-e` 授權與 roster 欄位
   另列非 inventory 的段落,不得冒充 inventory 輸入。log-server 的
   `siem_receiver_tcp_port` 只寫在 spec,play vars 一直蓋掉 inventory,client 改送
   2514 時 rsyslog 仍聽 514。宣告成 `integer` 的 input,preflight 與 repair 都接受
   整數、整數值的 float(`ansible-inventory --list` JSON 的數字)與十進位字串
   (`contract.ValueMatchesType`),port 一律宣告成 `integer`。
   新增 groupVars 或 example key 時,預設值寫在這個 `set_fact`。
4. **check mode 下被跳過的 task,register 出來的結果沒有 `stdout`**。直接對它做
   `from_json` 或取 `.stdout`/`.json`,在 `--check --diff` 會崩潰(`81f7090`
   Step 17/18)。依賴同一次 run 裡只被「模擬」的前置動作(建使用者、enroll)
   的 task 也一樣(`4675b6b`)。**規則**:讀取「check mode 下可能被跳過的 task」
   結果的 task,要加 `when: not ansible_check_mode` 或先判斷 `is skipped`。
   全新主機的 preview 需要提早結束時,印明確訊息再 `meta: end_host`;真實 run
   仍然 fail closed。
5. **只為安裝器準備的 task 沒加條件,每次 apply 都把狀態重設回去**。
   `875066d`:`freeipa-server-apply.yml` 預建 installer 目錄時強制
   `root:root 0755`,但 installer 跑完後就接手了這些路徑的 owner(例如
   `/var/lib/ipa/pki-ca/publish`)。全新安裝後的第一次重跑就 `changed=1`,還
   改掉了 installer 設的權限;之後幾次看起來冪等,只是因為破壞已經發生過了。
   **規則**:只為 installer 或一次性流程準備的 task,必須用「安裝已完成」的
   marker(例如 `ipa_cfg`)擋住。驗證冪等要看「全新安裝**之後的第一次**重跑」,
   不是對一台已經重跑過很多次的主機再跑一次。
6. **同一個 task 裡重複的 YAML key(例如兩個 `register:`)只有最後一個生效**
   (`c0890f6`)。`make playbook-lint` 會跑 `scripts/check-yaml-duplicate-keys.py`
   抓這類錯誤,凍結 candidate 前要跑過。
7. **`shell` 模組預設用 `/bin/sh`;在 Debian/Ubuntu 上那是 dash,不認得
   `set -o pipefail`**:它會印出 `Illegal option -o pipefail` 並以 rc=2 結束,
   後面的指令完全不會執行(2026-09-24 在本機 dash 0.5.12 + ansible 實測)。
   `869f164` 修過 decommission 的一處;2026-09-24 全 repo 掃描又找到 5 處,
   最嚴重的是 `tasks/freeipa-dns-client-resolver.yml` 的 rescue ROLLBACK:它設了
   `failed_when: false`,所以在 Debian/Ubuntu 上 `/etc/resolv.conf` 從來沒被
   還原,下一個 task 卻印出「was restored」。**規則**:用到 bash 語法
   (`pipefail`、`[[`、`<<<`、陣列)的 shell task 必須加
   `args: {executable: /bin/bash}`。`internal/spec/shell_pipefail_regression_test.go`
   對全部 `playbooks/**` 檢查 `pipefail` 這一項。rescue 裡的 rollback 如果用
   `failed_when: false`,要 register 結果,並在後續訊息如實說明有沒有還原,
   不准寫死「已還原」。
   設了 `pipefail` 之後,也不准 pipe 進會提早結束的 reader(`head`、
   `grep -q`/`-m`、`sed …q`、`awk …exit`):reader 先結束時 writer 收到
   SIGPIPE,整條 pipeline 以 rc=141 結束,搭配 `set -e` 就直接中止,即使
   reader 已經拿到要的資料。2026-09-24 `tasks/freeipa-dns-client-resolver.yml`
   的 snapshot 用了 `nmcli … | head -n1`,讓
   `TestFreeipaDNSClientRollback_ELRestoresNetworkManagerSettings` 約 1% 機率
   失敗,main CI 因此兩度變紅。改成讀完整個輸出(`sed -n 1p`、`grep -c`)或在
   bash 裡取第一行(`${out%%$'\n'*}`);
   `TestRegression_PipefailShellTasksHaveNoEarlyExitReader` 對全部
   `playbooks/**` 檢查。
8. **`include_tasks` 的 `tags:` 只作用在 include 那一行,不會傳給被 include
   進來的 task**。`374780b`:帶 `--tags C1` 時 apt framework 什麼都沒裝,也
   不報錯。要讓 `--tags` 篩選生效,寫成
   `include_tasks: {file: ..., apply: {tags: [...]}}`。2026-09-24 已用
   ansible-core 2.19.2 實測確認。全 repo 由
   `internal/spec/include_tasks_apply_tags_regression_test.go::TestRegression_TaggedIncludeTasksUseApply`
   鎖住（2026-09-24 已全部遷移，allowlist 為空）。加上 `apply` 之後，被
   include 的 task 可能讀到同一次 `--tags` run 沒設過的 fact（§4.4），也可能
   繞過沒帶 tag 的安全 gate：前置 fact 要跟著帶對應 tag，只讀的載入/正規化
   pre_tasks 標 `always`，mutation 安全 gate 標它保護的 row tag（範例：
   `internal-endpoint-apply.yml`）。遷移要對該 playbook 跑 tag-scoped 的
   vm-target 測試。被多個 caller 共用的 task 檔裡再 include 別的檔案時，無法寫出
   caller 的 row tag，用 `apply: {tags: [always]}`（代表「這個 include 有跑就跑」，
   例：`tasks/freeipa-dns-client-resolver.yml` 的 dig 安裝）。
   安全 gate 的 tag 要涵蓋它保護的**每一個** mutation 的 row tag，不只是 gate
   自己那一列：PR #10 的 review 抓到遷移後的兩個繞過——`freeipa-ca-trust` 的
   stage gate 沒帶 tag，`--tags C2 -e stage=prod` 沒帶 `confirm_prod` 也照樣
   裝 CA；`internal-endpoint` 的 C7/C8 DNS gate 只標 `[C7]`/`[C8]`，`--tags C4`
   就能在不檢查 zone/collision 的情況下改 DNS record。有 `apply` include 的
   play，pre_tasks 裡的 assert/fail 一律標 `always`（或帶齊該 play 所有 include
   apply 的 tag），由
   `internal/spec/tagged_run_gates_regression_test.go::TestRegression_PreTaskGatesRunUnderApplyTags`
   鎖住（allowlist 只剩 core-infra-provider 的 `infra_role` 與 restic-backup
   的兩道輸入檢查，留給後續修正；stage gate 已全部是 `always`，見 §4.3 第 6 點）；`tasks:` 裡的 gate 對 mutation 的對應無法從 YAML
   推導，要像 `TestRegression_InternalEndpointGatesCoverTaggedMutations` 那樣
   逐一鎖住。
9. **`ansible.builtin.apt`/`package` 直接裝套件、不走 apt framework，會吃當下
   主機上的 apt index**：index 過期時下載 404，apply 在真正要做的事之前就失敗
   （2026-09-24，`tasks/freeipa-dns-client-resolver.yml` 在 vm-target golden
   image 上）。Debian 路徑一律用 `tasks/apt-package-install.yml`；
   `cmd/pilot/cmd/apt_policy_test.go::TestAptDirectInstallAllowlist` 鎖住
   （2026-09-24 已全部遷移，allowlist 為空）。
10. **free-form `shell:`/`command:` 字串會先經過 Ansible 的 `split_args`,
   連 shell 註解裡的引號也算**:註解寫了一個 apostrophe(`test's`),整支 task
   檔載入失敗(`failed at splitting arguments, either an unbalanced jinja2
   block or quotes`)。bash 看不到註解,所以直接跑腳本的 unit test 會過;
   `--syntax-check` 不載入 `include_tasks` 的檔案,也抓不到,只有真的跑才會
   現形(2026-09-24,`tasks/freeipa-dns-client-resolver.yml`)。free-form
   字串裡(含註解)的引號與 Jinja `{{ }}`/`{% %}`/`{# #}` 都要成對;
   `internal/spec/freeform_args_regression_test.go::TestRegression_FreeFormCommandsSplitInAnsible`
   用與 `split_args` 相同的規則檢查全部 `playbooks/**`。
11. **在 loop 裡累加的 fact,loop 沒有任何 item 時就不會被設定**:
   `x: "{{ (x | default([])) + [item] }}"` 這種寫法,清單是空的時候 `x` 仍然
   undefined,之後任何不帶 default 的讀取都會失敗。2026-09-25
   `internal-endpoint-apply.yml` 的 `internal_endpoint_normalized` 在
   `endpoints: []` 時讓 decommission verify 查詢直接報
   `'internal_endpoint_normalized' is undefined`。累加前先用 `set_fact` 設成
   空值(`[]`/`{}`);或確保每個不帶 default 的讀取都被檢查過它的 `when:` 擋住,
   或跟累加的 task 用同一個 loop。
   `internal/spec/loop_accumulator_regression_test.go::TestRegression_LoopAccumulatorsAreInitializedOrGuarded`
   對全部 `playbooks/**` 檢查。
12. **`{{ }}` 模板裡字串字面值的 `\\` 不會被還原成 `\`**(ansible-core 2.19.2,
   2026-10-02 實測):YAML 不是雙引號字串時,`regex_replace('/\\.', '')` 找的是
   「反斜線 + 任意字元」,永遠比對不到,也不報錯。裸的 `when:`/`that:` 運算式
   兩種寫法都會還原,所以同一個 regex 在 `that:` 裡有效、在同一個 task 的
   `fail_msg` 裡卻失效:AG82 的 `..` 檢查會擋下路徑,訊息卻列出空清單;路徑
   正規化的 `/./` 也從來沒有生效,測試只是靠另一道 inode 比對過關(PR #19)。
   模板裡一律寫單一個反斜線(`'/\.(?=/|$)'`、`'\1'`),兩種情境都正確;或改用
   雙引號 YAML 字串,讓 YAML 先吃掉一層。
   `internal/spec/template_backslash_regression_test.go::TestRegression_JinjaTemplatesUseSingleBackslashes`
   對全部 `playbooks/**` 檢查(`freeipa-dns-apply.yml` 的 `[ \\t]` 列在 allowlist:
   `ipa` 輸出只用空白縮排,結果正確,修正要另外對 freeipa-dns 實跑),
   `TestJinjaTemplateBackslashSemantics` 對本機 ansible-core 鎖住這個前提。
13. **被 `when:` 跳過的 task 仍然會 register,值是 `{changed: false, skipped: true}`**:
   用 `combine()` 合併兩個互斥 task 的 register 結果,最後合併的那個決定
   `changed`。`prometheus-apply.yml` 這樣合併兩個 prometheus.yml render,
   有 Alertmanager 時被跳過的「無 alerting」版本蓋掉 `changed: true`,設定
   變更從未重啟 container(2026-10-12 正式環境:新的 dcgm-exporter target
   寫進主機檔案好幾週,Prometheus 都沒 scrape)。**規則**:每個 register
   結果各自用 `(x | default({})) is changed` 檢查再 `or`,不准合併;
   `internal/spec/registered_result_combine_regression_test.go::TestRegression_RegisteredResultsAreNeverCombined`
   對全部 `playbooks/**` 檢查。
   同一次事故的另一半:**單檔 bind mount 在 `copy` 換掉檔案後仍指向舊 inode**。
   `copy` 用 rename 寫檔,主機路徑換成新 inode,沒重啟的 container 繼續讀
   舊檔,reload(Prometheus `/-/reload`、SIGHUP)也只重讀舊檔。只靠「這次
   render 有沒有 changed」決定重啟,一旦某次 run render 了檔案卻沒走到重啟
   (失敗、`--tags`、條件寫錯),之後每次 run 都看到檔案沒變,container 永遠
   讀舊檔。container task 前 include `tasks/container-file-mount-drift.yml`
   (比對 container 實際看到的檔案與主機檔案,不同就重啟),include 標
   `always`、`when:` 跟 container task 相同,`restart:` 加上
   `or container_mount_drift_stale | default(false) | bool`。目前 8 支
   playbook 的 11 個 container 都已接上(prometheus、thanos-sidecar、
   alertmanager、teams-proxy、loki、dcgm-exporter、promtail、seaweedfs、
   snmp-exporter、thanos-store、thanos-compact);
   `internal/spec/container_file_mount_regression_test.go::TestRegression_FileMountedContainersRestartOnStaleMounts`
   對全部 `playbooks/**` 檢查:掛單一檔案的 docker_container 前面必須有
   同一個 container 的檢查,`when:` 要相同,且 `restart:` 要讀它的結果。
   這個檢查讀的 inspect 結果含 container 的 `Config.Env`,單獨掛載的密碼檔
   hash 出來就是密碼的 SHA-256,所以它的 task 都是 `no_log`
   (`TestRegression_ContainerFileMountDriftHidesWhatItReads`)。
   **目錄掛載不在 drift 檢查範圍**:它只比對單檔掛載。程式只在啟動時讀的內容(例如 Thanos 的 `ca_file`,已實測)放在目錄裡,
   換掉檔案不會讓任何容器重啟;要把內容的指紋寫進某個單檔掛載的設定(Thanos 的 CA sha256 是 objstore.yml 的第一行註解),
   或另有機制讓程式重讀。`TestRegression_DirectoryBindMountsDeclareHowTheirContentRestarts` 要求每個唯讀目錄掛載登記它靠什麼生效(PR #611)。

14. **`kinit` 沒帶 `KRB5CCNAME` 就寫進執行帳號的預設 credential cache**,playbook
   結束後 ticket 一直留在主機上,之後任何用預設 cache 的程式(其他自動化、操作者
   手動的 `ipa`、診斷工具)都在不知情下以那個身分執行。2026-10-13(issue #69)全新
   部署的 FreeIPA server 上 root 的 `KCM:0` 就留著 `admin@REALM`。只在成功路徑最後
   `kdestroy` 不夠:失敗、`--tags`、以及 `KCM:`/`KEYRING:` collection(之後另一個
   principal 的 kinit 會切換 primary cache,裸 `kdestroy` 只刪掉那一個)都會留下 ticket;
   pilot-access-gateway 甚至從來不 `kdestroy`(PR #72 review)。**規則**:
   - 把用到 ticket 的 task 包進一個 block,block 的 `environment:` 設
     `KRB5CCNAME: "{{ pilot_krb5ccname | default('FILE:/nonexistent/pilot-krb5cc-not-open') }}"`,
     第一個 task include `tasks/freeipa-private-ccache-open.yml`、`always:` include
     `tasks/freeipa-private-ccache-close.yml`,兩者都標 `always` 並帶
     `apply: {tags: [always]}`。block 裡(含 include 進來的檔案)的 kinit/ipa 都用這個
     私有 cache,成功、失敗、`--tags` 都會清掉。kinit 以 `become` 執行時,block 也要
     `become`,cache 才會屬於同一個帳號。
   - close 會把 `pilot_krb5ccname` 設回不存在的路徑:fact 會活過 block 與 play,不重設的話,
     之後的 kinit 會寫進已刪除的路徑,重新建出沒人清的 cache。被 SIGKILL 留下的 cache 由
     同一個執行帳號下次執行時清除,而且只清自己的:共用 sticky `/tmp` 裡別的帳號的 cache
     刪不掉,刪了會讓整個 run 在 kinit 之前 EPERM 失敗。`--check` 時只回報、不刪。
   - 會被別處 include 的 task 檔裡的 kinit 自己寫 `environment: {KRB5CCNAME:
     "{{ pilot_krb5ccname }}"}`,在 block 外被 include 時直接失敗,不會退回預設 cache。
   - 也接受:`ansible.builtin.tempfile` 註冊的 cache,且外層 block 的 `always:` 對它
     `kdestroy`,tag 涵蓋 kinit 的每一個 tag(`freeipa-dns-apply.yml` 的寫法);只需要
     kinit 結果碼時用 `-c MEMORY:<name>`。字面值(`KCM:`、`""`、固定的 `/tmp` 路徑)不算私有。
   - 不要用 play 層級的 `environment:`:它也會套到 `ipa-server-install`/`ipa-client-install`
     這類安裝程式。
   - `ipa` 指令要跟 kinit 用同一個 cache:放在同一個 block 裡;放在 block 後面就沒有 ticket。
   - spec 的 checklist row 不能依賴 playbook 留下的 ticket:`pilot-gateway-scope.md`、
     `internal-endpoint.md` 原本直接跑 `ipa`,能通過只是因為 #69 的 ticket 一直留著。
     需要讀 FreeIPA 的 row 用 root 經 ldapi 的 SASL EXTERNAL(`freeipa-identity.md` 的寫法)。
     這類 row 一定要以 root 執行:`spec.NeedsBecome` 看到 `ldapi://` 或 `-Y EXTERNAL` 就會 become
     (非 root 的 SASL EXTERNAL 只會以該 uid 或匿名綁定,讀到的比較少,verdict 取決於誰連線),
     `internal/spec/needs_become_ldapi_regression_test.go` 對全部 spec 鎖住。
     server 的 host keytab 不能代替:FreeIPA 對 host principal 靜默隱藏部分屬性
     (例如 `txtrecord`)。
   - `vm-target run --sandbox` 會把整個 `playbooks/` 複製進 container,跨目錄的 include
     (`playbooks/check/*` include `../apply/tasks/...`)才找得到。
   - lint:`internal/spec/kinit_private_ccache_regression_test.go::TestRegression_KinitUsesAPrivateCredentialCache`
     對全部 `playbooks/**`(`.yml` 與 `.yaml`)檢查每一個 kinit,沒有 allowlist;
     `internal/spec/ipa_kinit_regression_test.go::TestRegression_IpaCommandsHaveAKinitForTheirTags`
     檢查 `ipa` 跟 kinit 用同一個 cache;
     `internal/spec/spec_probe_split_args_regression_test.go::TestRegression_SpecProbesSplitInAnsible`
     檢查 spec row 能通過 Ansible 的 `split_args`(row 的註解裡有 `'` 會讓 `pilot verify`
     在 shell 執行前就失敗)。
15. **密碼插進 shell 或 free-form `command:` 字串,會被 shell 展開或斷詞改寫**:
   Ansible 先把值代入指令字串,shell 才解析,所以密碼裡的 `$`、反引號、`$(...)`
   會被展開,甚至被執行;引號則會讓整行解析失敗。free-form `command:` 會先斷詞,
   空白和引號一樣會改變內容。`no_log: true` 只隱藏輸出,擋不住這些。
   2026-10-16 PR #92 review:replica forwarder 的
   `printf %s "{{ ipa_admin_password }}" | kinit` 在既有 DNS replica 上重跑時,
   `demo$x` 讓 kinit 收到 `demo`;實跑時密碼裡的 `$(touch …)` 在 replica 上以 root
   執行。同一支 playbook 的 self-register kinit 與 primary 的 dnsconfig-mod kinit
   也是同樣寫法。**規則**:密碼用 `ansible.builtin.command` 的 `stdin` 傳入
   (`argv: [kinit, …]` 加 `stdin:`),task 一律 `no_log: true`。`stdin` 是唯一逐 byte
   原樣送達的路徑。argv 元素也不安全(issue #118 review 更正本條原本「argv 元素不會被改寫」
   的說法):`ansible.builtin.command` 預設 `expand_argument_vars: true`,argv 裡的
   `$HOME`、`$name` 會在 exec 前被展開(ansible-core 2.19.2 實測:`$(…)` 不會被執行),
   而且任何本機使用者都能從 `/proc/<pid>/cmdline` 讀到,所以 argv 只用在沒有其他輸入方式的程式(FreeIPA installer:`ipa-server-install`、
   `ipa-replica-install`、`ipa-client-install` 只收選項),而且那個 task 必須同時設
   `expand_argument_vars: false` 與 `no_log: true`(issue #359)。沒設的話,module 的
   `run_command` 對每個 argv 元素套用 `os.path.expandvars` 與 `os.path.expanduser`
   (free-form 字串與 `cmd:` 先斷詞,再同樣處理):`$NAME`、`${NAME}` 只要是 module 環境裡
   有設的變數(含 task/play 的 `environment:`)就被換成它的值,整個元素以 `~`、`~/`、`~user`
   開頭時,開頭被換成家目錄;沒設的名稱、`$$`、`$(…)`、反引號不動,stdin 完全不展開
   (ansible-core 2.19.2 與 2.20.1 實測)。installer 收到的因此不是宣告的密碼(`$HOME-` 變成
   家目錄加 `-`),controller 上沒有任何錯誤。選項從 ansible-core 2.16 起存在(CI 與
   pilot-cli image 釘 2.19.*),要寫成 YAML 布林 `false`,放在 module 參數(`argv:` 旁)或
   task 的 `args:` 下,兩處都有時以 module 參數為準;字串 `"false"` 與模板,lint 不接受。
   `TestRegression_NoSecretInCommandText` 檢查這兩個條件,非 installer 的 argv 秘密仍然
   一律違規(旗標擋不住 `/proc/<pid>/cmdline`);
   `internal/spec/freeipa_installer_argv_regression_test.go::TestRegression_FreeIPAInstallerArgvPassesPasswordUnchanged`
   自動找出所有 argv 帶秘密的 task(沒有 row 就失敗),用真實 `ansible-playbook` 與假 installer
   餵 21 個敵意值,要求 installer 收到的 argv 等於 Ansible 渲染的 argv;
   `TestRegression_InstallerArgvHarnessDetectsExpansion` 證明這個 oracle 看得出沒設旗標的寫法。
   `kadmin.local cpw` 用 `argv: [kadmin.local, -q, "cpw <principal>"]` 加兩行 `stdin`,
   不用 `cpw -pw`(argv);它在錯誤時仍以 rc=0 結束(實測),成功與否要從輸出判斷。
   `internal/spec/secret_command_text_regression_test.go::TestRegression_NoSecretInCommandText`
   對全部 `playbooks/**` 檢查:shell/command/raw/expect/script 的指令文字與 command 的 argv
   (含 `vars:` 間接引用的)不准出現秘密(上面的 installer 例外除外),有 `stdin` 帶秘密的 task 必須 `no_log: true`。
   指令文字的 allowlist 現在只剩三個 htpasswd task(記錄每個 `<檔案>::<task 名稱>` 的 task 數:
   同名 task 被複製一份也會失敗,遷移後不調低數字也會失敗;第 3 批遷移由 #118 追蹤);
   argv 與 stdin 沒有 allowlist。`TestRegression_FreeIPAKinitTasksPassPasswordUnchanged`
   自動找出全部以 `stdin` 帶秘密的 task(新增的沒有對應 row 就失敗),用真實 `ansible-playbook`
   與 fake kinit/kadmin.local/ipa 餵入敵意值(`$name`、`$HOME`、反引號、`$(…)`、引號、`\`、
   `%`、tab、前後空白),確認 stdin 逐 byte 相同、秘密不在 argv、沒有指令被執行;
   `TestRegression_StdinHarnessDetectsAShellSpelling` 證明這個 oracle 看得出舊的 shell 寫法。

16. **`ipa` 的長選項接受唯一前綴**:`ipa` CLI 用 Python optparse,一個不存在的選項只要是
   另一個選項的唯一前綴,就被靜默當成那個選項。`hbacrule-find`/`sudorule-find` 沒有 host 篩選,
   host decommission 查詢用的 `--host=<fqdn>` 一直被當成 `--hostcat`,永遠查到 0 筆,HBAC/sudo
   直接引用的檢查因此永遠 pass(issue #104,2026-10-15)。**規則**:playbook 裡每個
   `ipa <子指令> --選項` 都要是該子指令 `--help` 列出的完整選項名稱;
   `internal/spec/ipa_cli_options_regression_test.go::TestRegression_PlaybookIPAOptionsExistInIPAHelp`
   對全部 `playbooks/**` 檢查,選項清單在 `internal/spec/testdata/freeipa-cli-options.txt`
   (FreeIPA 4.13.4 擷取)。新增子指令時,在 FreeIPA server 跑 `ipa <cmd> --help` 補進清單。

17. **task 結果會把名冊憑證印出來:`set_fact` 的 facts 與迴圈的 `item`**:Ansible 在 `-v` 以上印
   每個 task 的結果與 loop 的整個 `item`(`loop_control.label` 只改每行開頭的 `(item=...)`);
   預設 verbosity 下只有**失敗**的 loop 項目印整個 `item`,成功與被跳過的項目只印 label,但
   `-v`、JSON callback、`ANSIBLE_LOG_PATH` 都印(ansible-core 2.19.2 實測);`set_fact` 在 `-v`
   印它設的 facts。
   JSON/YAML stdout callback 與 `ANSIBLE_LOG_PATH` 保留全部(`pilot vm-target run --json`
   的 transcript 就是原文,中間沒有遮罩)。所以載入正規名冊(`freeipa_roster`)或 legacy
   `ipa_users` 的 playbook,不准讓憑證——`freeipa.admin.password`、`users[].password.initial`,
   以及正規化後的 `password`/`force_password`/`preserve_existing`——出現在不是 `no_log` 的
   task 的 facts 或 loop item 裡。issue #142:名冊沒寫 `freeipa.server` 時,
   `Fill canonical roster freeipa.server` 把**整份**名冊 `set_fact`,沒有 `no_log`;issue #216:
   走訪 `ipa_active_users` 的 task 每個 loop 都印出使用者與初始密碼(實際是 8 個 loop 加
   `Select active identity objects`,issue 列的 7 個之外,legacy 路徑的
   `Ensure user group membership` 與 `Delete canonical users explicitly marked absent` 也是)。
   **規則**:
   - 只有真正需要憑證的 task(kinit、設密碼、查密碼狀態、決定密碼動作)可以持有它,而且一律
     `no_log: true`;其餘 task 迭代**不含憑證的投影**,這樣 task 失敗時看得到 `ipa` 的原因與使用者名稱
     (只加 `no_log` 會讓每個失敗都變成 "output hidden")。identity playbook 的投影:
     `ipa_active_users`、`ipa_absent_users`(去掉 `ipa_identity_credential_keys`),要密碼的兩個 task
     走 `ipa_active_user_credentials` 且 `no_log`。key 清單與
     `freeipa-identity-normalize-users-groups.yml` 寫入憑證時的 key 是同一件事記兩處,
     `TestRegression_IdentityCredentialKeysHaveOneSource` 鎖住兩邊(§5.7)。
   - 投影在收斂點做一次,**不要** `set_fact ipa_users`:`-e ipa_users`(legacy 名冊)的優先順序高於
     set_fact(第 3 點的同一個陷阱)。
   - 需要整份名冊當 fact 的 task(例如補 `freeipa.server`)用 `no_log: true`,不要另設一個 fact 繞過:
     `internal/inventory/roster_playbook_names.go` 把它當作名冊欄位的 render 點。代價:這個 task
     自己的失敗結果被遮蔽(名冊沒寫 `freeipa.server` 且密碼的範本引用未定義變數時,原本 Fill
     就在這裡失敗並在結果裡指名變數,現在結果只剩 "output hidden";與有 `freeipa.server` 時
     `Gate: canonical user objects are structurally valid` 的行為一致)。Ansible 2.19 對 `no_log` 的
     失敗 task 仍印 `[ERROR]: Task failed … '<var>' is undefined` 橫幅與 origin,所以變數名稱與出處還在;
     橫幅附的原始碼片段可能帶到名冊檔相鄰的字面行,這條外洩路徑另由 kjelly/pilot#381 追蹤。
     `pilot deploy` 的名冊引用 preflight(issue #165)也會在 Ansible 之前指名未定義的引用。
   - lint:`internal/spec/roster_secret_task_result_regression_test.go::TestRegression_RosterCredentialsStayOutOfTaskResults`
     對全部 `playbooks/**` 以結構(plays 的 pre_tasks/tasks/post_tasks/handlers、block/rescue/always、
     include 的 task 檔)與 Jinja 運算式的語法樹讀每個 task 的 loop(`loop`、`with_*`)、`set_fact`
     值、module 參數(`that`/`fail_msg` 不算),追蹤憑證經 `set_fact` 與 loop 的 `register` 傳遞,並且依路徑
     判斷(`freeipa_roster.groups`、`freeipa_roster.freeipa.server`、`users | map(attribute='name')`
     是乾淨的;`freeipa_roster`、`.freeipa`、`.freeipa.admin`、`.users` 不是)。allowlist 空。
     自測 `TestRegression_RosterCredentialLintFlagsWhatItMustFlag`(必須抓到與必須放行的案例,
     §5.12)。限制:經 `hostvars[...]`/`vars[...]`/`lookup('vars')` 取得的憑證、非 loop 的 `register`
     不追蹤;另外不追蹤的形式:assert 的 `msg`/`fail_msg`/`success_msg`、`loop_control.label`、
     play 層級 `vars:` 對憑證根的別名(play 的 `vars:` 不會蓋掉也不會加入汙染;task、block、include 的
     `vars:` 會讀)、以 `freeipa_roster` 以外的名字 `include_vars` 載入的名冊、自由格式的
     `action: set_fact ...` 寫法(只讀 `set_fact:` 與 `ansible.builtin.set_fact:`),新寫法要靠 review。
     `RedactSecrets` 對巢狀 mapping 的遮罩是另一個缺陷(#378)。
   - 行為測試用真實 `ansible-playbook` 跑**整支** playbook,只 fake FreeIPA 邊界(`ipa`、`kinit`、
     `hostname`、SSSD 工具與 ipalib 的密碼 RPC),sentinel 每次執行以 `crypto/rand` 隨機產生,只寫進
     測試的暫存目錄,不進任何 commit 的檔案:
     `TestRegression_IdentitySecretFillResultStaysOutOfOutput`(#142)、
     `TestRegression_IdentitySecretUserLoopsStayOutOfOutput`(#216);`-v`、`-vvv`、JSON callback 與
     `ANSIBLE_LOG_PATH` 各讀一次,並確認密碼原樣到達 passwd API(`make identity-secret-test`)。
18. **寫進「之後會被 shell `.`/`source` 的檔案」的值,要依 shell 的語法編碼**:Ansible 把值
   代入檔案時不會替 shell 跳脫,`export NAME='{{ x }}'` 這種在 template 裡手動加引號的寫法,
   值裡只要有一個 `'` 就提早結束字串:輕則語法錯誤,值經過設計時會在 source 它的 shell 裡
   執行指令。`no_log`、`0600` 都擋不住(第 15 點是同一類:秘密在送到程式之前先經過 shell
   解析)。issue #360:`restic-backup-apply.yml` 的 `/etc/pilot/restic-env` 以 root 被備份腳本、
   Step 10/10a 與 spec C4–C6 source,`RESTIC_PASSWORD` 等值全部用單引號包住。**規則**:這種
   檔案的值一律寫成 `export NAME={{ x | quote }}`(Ansible `quote` = `shlex.quote`,None 會變成
   空字串;不要先接 `| string`,那會把 None 變成字串 `None`)。
   `internal/spec/restic_env_quoting_regression_test.go::TestRegression_ShellExportsOfJinjaValuesAreQuoted`
   對全部 `playbooks/**` 檢查 `export NAME=` 行;`TestRegression_ResticEnvFileReadsBackEveryValueUnchanged`
   用真實 `ansible-playbook` 產生檔案,再由 sh/dash/bash source 回來比對每個值,並確認沒有執行
   任何嵌入的指令。這個 lint 只看以 `export NAME=` 開頭的行,看不到 `declare -x`、`readonly`、
   `set -a` 之後的裸 `NAME=`、寫在 YAML 字串或 `echo … >> file` 裡的 export,以及
   `{{ prefix ~ x | quote }}` 這種只對部分值 quote 的寫法,這些要靠 review。限制:`quote` 只處理
   shell;值本身含 `{{`、`{%`、`{#` 時,Ansible 在 `quote` 之前就先把它當模板展開(整份 vault 檔
   與 `-e` 的值也一樣;inline `!vault` 字串不會),這不是 shell 的問題,`quote` 擋不住。systemd `EnvironmentFile=` 的解析規則
   不同(不是 shell),不適用 `quote`。

19. **失敗的 task 回報 `changed=false`,rescue 用 `is changed` 判斷「這次 run 動過服務沒有」會漏掉最需要處理的情況**
   (kjelly/pilot#399,2026-12-01,ansible-core 2.19.2 實測):`ansible.builtin.systemd`、`copy` 失敗時結果是
   `{failed: true, changed: false}`,`command`/`shell` 失敗卻是 `changed: true`。`systemd` 的 `enabled: true` +
   `state: started` 是先 `enable` 再 `start`,`start` 失敗時 timer 已經被啟用;`state: restarted` 失敗時舊 process
   已經被停掉。只寫 `x is defined and x is changed` 的 rescue 把這兩種情況都當成「沒動過」,於是不停、不還原,
   把服務留在 apply 之前沒有的狀態。**規則**:rescue 判斷「這次 run 是否動過 process 或它的啟用狀態」時用
   `x is defined and (x is changed or x is failed)`;只有純檔案的還原才可以只看 `changed`(還原一個沒動過的檔案是
   no-op)。同一輪修正 `restic-backup-apply.yml`(timer 的四個結果)、`restic-maintenance-apply.yml`(兩個結果)與
   `host-monitoring-apply.yml`,各有一個「enable 成功、start 失敗」或「restart 失敗」的行為測試,突變驗證:改回只看
   `changed`,測試看到 timer 仍然是 enabled、或服務沒有被重新啟動。同類掃描(2026-12-02 以 Python/yaml 走訪 `playbooks/**` 每個 `rescue:` 區段,讀完整的 `when:` 條件;含
   `changed` 的共 13 個 rescue task):(a) 判斷「動過 process 或啟用狀態」卻只算 `changed`:目前 0 個。這個類別是實作 restic-backup 的 timer rescue 時由真實 ansible 的行為測試(「`enable` 成功、`start` 失敗」)發現的,這個 PR 的三個 rescue(`restic-backup-apply.yml` 與 `restic-maintenance-apply.yml` 的 `stop the timer this run touched`、`host-monitoring-apply.yml` 的 `stop the service this run touched`)commit 時都已經是 `changed` 或 `failed`(restic-backup 與 host-monitoring 在 base 上是無條件停用,restic-maintenance 是這個 PR 新增的 component);(b) 已經同時算
   `failed` 共 4 個:上述 3 個加 `audit-log-forwarding-apply.yml` 的 `validate the restored rsyslog configuration`
   (`siem_forward_rsyslog_start_result`/`_restart_result` 在 base 就是 `is changed` 或 `is failed`,所以本 PR 不需要改它;
   它的其餘條件是還原檔案的結果,見 (c));(c) 只決定要不要還原、移除、重新載入或驗證檔案與設定、不是 process 的啟用狀態,
   共 9 個:`audit-log-forwarding-apply.yml` 的 audit.rules 還原與移除、siem forward 設定還原與移除共 4 個,
   `host-monitoring-apply.yml` 的 `reload systemd after putting the unit file back`,`log-server-apply.yml` 的兩個
   AppArmor reload,`wazuh-manager-apply.yml` 的 AppArmor reload 與 `validate the restored rsyslog configuration`。
   (c) 只看 `changed` 是對的:還原一個沒動過的檔案是 no-op。這個類別目前**沒有**全 repo lint
   (判斷「這個 register 的 task 是 systemd/service」需要追蹤 register 來源),新的 rescue 要靠 review 與每個
   playbook 自己的行為測試。
   另一個容易漏掉的邊界:rescue 為了還原而 slurp 的憑證檔內容(base64)與還原 task 只靠 `no_log` 保護,
   `restic-backup-apply.yml` 與 `host-monitoring-apply.yml` 的行為測試
   (`TestRegression_ResticBackupCredentialsStayOutOfOutput`、`TestRegression_HostMonitoringCredentialsStayOutOfOutput`)
   對整份 callback 輸出檢查合成 sentinel 的明文與 base64,四個 `no_log` 各自移除時指定的斷言會失敗。

20. **Jinja 的 `unique`、`sort`、`groupby` 預設不分大小寫,而 `selectattr('x', 'equalto', …)`、`==`、`in`、`intersect` 分大小寫**(kjelly/pilot#473 PR 2,round 5,ansible-core 2.19.2 實測):把一組身分用預設的 `unique` 收斂成集合、再用相等去挑成員,只差大小寫的成員會少掉一個,而且不報錯。S3 的 key 分大小寫,所以 prefix `Data` 與 `data` 是兩個 repository,access key id `AbC` 與 `abc` 是兩個 identity,inventory 的 `Web1` 與 `web1` 是兩台主機;收斂後 `restic init`、identity 與 maintainer 都漏掉其中一個。**規則**:`playbooks/**` 裡每個 `unique` 與 `groupby` 都要寫 `case_sensitive=`(明寫 `false` 也接受,那是決定,不是預設);身分的收斂寫 `case_sensitive=true`,`sort` 一併寫(讓順序等於 Go 與 `slices.Sort` 的 byte 順序,`s3.json` 逐 byte 穩定)。同一類的第二個根因:**對整個 URL 做 `replace()` 會改到 bucket 與 prefix**——repository 身分 = (scheme, 正規化後的 authority, 路徑原樣),只准正規化 authority。`internal/spec/collapsing_filters_case_regression_test.go::TestRegression_CollapsingFiltersStateCaseSensitivity` 對全部 `playbooks/**` 的 YAML(讀解析後的字串,不讀 Marshal 文字)檢查;既有 40 處不在 restic／seaweedfs 的身分收斂裡(多為 `unique | length` 唯一性 gate,其餘是主機、名稱、命令與雜湊清單的去重,沒有逐一審查大小寫依賴),登記在 ratchet allowlist(`<檔案>::<處數>`,過期或處數改變都失敗);`TestCollapsingFilterLintFires` 以真實 YAML 寫法給通過與觸發的案例。URL 那一半由 `TestRegression_S3StoreResolutionIsOneDefinition` 鎖住(§5.7)。

21. **ansible-core 2.22 起,Ansible「顯示」的輸出把每個 vault 解出的值換成 `$REDACTED$`;pilot 從顯示輸出讀 count、host 名稱、marker 或 rc,讀到的就是 placeholder**
   (kjelly/pilot#455,class `masked-output-read-as-value`,2026-12-04 以 ansible-core 2.19.15、2.22.0、2.22.1 實測;#456/#466 是同一個 class 在 `ansible-inventory --list` 的讀取者):
   - **事實**:2.22 對 Ansible 印出的所有東西做 substring 取代——PLAY RECAP、task 結果、`debug` 訊息、JSON 與 one-line callback、`ansible-inventory` 的終端機輸出——被取代的是每個 vault 解出的值,以及每個 vault 加密的 vars 檔裡的字串與數字。
     取代是局部的:vault 值 `2` 讓 `h1` 變成 `h$REDACTED$`、`changed=12` 變成 `changed=1$REDACTED$`;被遮蔽的數字不加引號,所以 JSON 不合法、recap 那一行不再符合任何 pattern。
     **欄位名稱也會被遮蔽,欄位本身就從 result 消失**(2.22.1 實測全部情形,2.22.0 的 `stdout` key 與 `(stdout)` 標籤擷取相同):vault 值剛好是 `stdout`、`stderr`、`failed`、`unreachable` 這類 callback 欄位名(或其一部分,例如 `std`、`out`)時,JSON result 的 key 變成 `$REDACTED$`(部分遮蔽時是 `std$REDACTED$`),`stdout_lines` 變成 `$REDACTED$_lines`,兩個 key 撞名時第二個變成 `$REDACTED$ (2)`;one-line callback 的 `(stdout)` 標籤同樣變成 `($REDACTED$)`,而且該行 `(stdout)` 之後的值不見了。
     按名字讀欄位又忽略不認得的名字的 decoder(Go 的 typed decode),看到的是欄位缺席:stdout 是空字串、`failed`/`unreachable` 是 false、`rc` 是 nil。2.19.15 對同樣的 12 個 vault 值(`a`、`e`、`end`、`failed`、`msg`、`out`、`rc`、`start`、`std`、`stderr`、`stdout`、`unreachable`)的 JSON 與 one-line 擷取都不含 placeholder,2.19 的行為與以前逐 byte 相同(`TestPerHostVerifyReadsTheSameResultsWhenNothingIsMasked`)。
     沒被遮蔽的 channel:`ansible-inventory --output /dev/stdout`(三個版本都實測)、`pilot_result` stats 檔、module 寫的檔案。
   - **真實擷取的假 PASS**:`cmd; echo $?` 這種 row 的 rc 被遮蔽時,讀不到整數就退回程序 rc(這個寫法永遠是 0),命令以 2 結束的 row 通過 `Expected 0`;check-mode 預覽的 `skipped=` 被遮蔽時被讀成「沒有被跳過」而信任預覽;recap 的 `changed=` 被遮蔽時,讀得到的行加起來是 0,冪等檢查通過。
     欄位名稱被遮蔽的假 PASS(第一次修正只看讀出來的值,沒有看到名稱):per-host verify 的 `stdout`/`out`/`std` key 被遮蔽時 stdout 是空字串,`Expected 0` 與 `notContains` 都通過;`stderr` key 被遮蔽,stderr 的 `notContains` 通過;`unreachable` key 被遮蔽,連不上的主機回報 `probe_status=ok`;`failed` key 被遮蔽,`chdir` 失敗的 probe 通過;one-line 與 `--probe` 的 `(stdout)` 標籤被遮蔽時 `unwrapAdhocOneline` 回空字串,`Expected 0` 通過;`diagnose.DecodeAdHocResult` 回 `err=nil`、`CommandSucceeded()` 為 true、stdout 為空,host_health 把 `failed-units` 讀成空清單而回報 healthy。
   - **規則**:pilot 只從沒被遮蔽的 channel 讀「值」。從顯示輸出讀出來的東西(count、host 名稱、marker、echo 出來的 rc)若含 placeholder,要 fail closed,錯誤說明是 `$REDACTED$`、原因與處理方式(`ansible.MaskedRemedy`:把會出現在輸出裡的值放到不在這次 run 的 vault,或在不遮蔽的 Ansible 上執行),
     不得變成 PASS、`changed=0`、host 名稱、變數值或 rc。`ansible-inventory` 的每個啟動都經 `ansible.InventoryArgs`(`--output /dev/stdout`),#466 的 `MaskedCause` 拒絕留作第二道。
     讀 callback 的 host result 一律經 `ansible.DecodeResult`:result 物件的任何 top-level key 含 placeholder 就回 `ansible.ErrMaskedResultKey`,不看那個 key 會不會是 decoder 要讀的欄位。**key 的規則是嚴格的,value 的規則不是**:被遮蔽的 key 無法分辨(vault 值 `end` 與 vault 值 `stdout` 產生的 key 都剛好是 `$REDACTED$`,實測),讀的人也不知道掉了什麼,所以 vault 值恰好是 `start`、`end`、`delta` 這類 key 名稱的子字串時,
     DecodeResult 也拒絕(這是行為變更,見 §8 v1.89);而 key 沒被遮蔽、只有 value 被遮蔽的時間戳與 id(vault 值 `2` 遮蔽日期裡的 2)不是拒絕,判決用不到的 value 照常判斷(`TestMaskedTimestampValuesAreStillJudged`)。one-line 的 `adHocOutputMasked` 檢查 `| rc=N` 之後整段(含 `(stdout)`/`(stderr)` 標籤與文字),host 欄、狀態字與 deprecation 警告維持容忍。
   - **修正的點(同類掃描 `git grep` `PLAY RECAP`、`changed=`、`STDOUT_CALLBACK`、`ansible.posix.json`、`--one-line`、`PILOT_*` marker 與每個 `ansible-inventory` 啟動,`cmd/` 與 `internal/`)**:
     `idempotencyChangedCount`(`vm-target test`/`topology test` 的 L6 與 deploy 的冪等步驟)、`evidence.ParseRecap`(evidence record 的表,`stepStreams` 讓該步驟失敗)、repair 的 `parseRecapChanged`(`ReapplyExecuteResult.ChangedNote`、MCP 的 `changed_note`)與 `previewSkippedCount`(預覽標為 unsupported 並附原因)、
     `checkAppliedHosts`(訊息說明 recap 被遮蔽)、verify 的 rc echo 回退(`per-host`、one-line 與 `--probe`:被遮蔽的 row 是 `runner_error`,不是 PASS)、`pilot hotfix wazuh-agent-skew` 的 `PILOT_HOTFIX_*` marker(`maskedMarkerError`)、`diagnose.DecodeAdHocResult`(被遮蔽的 step 是 run error)。
     欄位名稱的修正(同一個 class 的第二輪,`git grep` `json:"plays"`、`ansible.posix.json`、`--one-line`、`(stdout)`,`cmd/` 與 `internal/`):共用的 `ansible.DecodeResult`/`ErrMaskedResultKey`(`internal/ansible/output_mask.go`)、per-host verify 的 `decodeAnsibleCallbackSpike`(該主機是 `runner_error`,原因說明 stdout、stderr、rc、failed 或 unreachable 可能不在 result 裡)、`diagnose.DecodeAdHocResult`(回 error,`RunSteps` 的 `RunErr`)、
     `deploy_facts.go` 的 `extractAdHocStdout`(原本會擋下,但訊息是誤導的 "unexpected facts probe output" 或 "probe failed (rc=0)")、one-line 與 `--probe` 共用的 `adHocOutputMasked`(`(stdout)` 標籤被遮蔽時不再讀成空 stdout)。
     `pilot hotfix wazuh-manager-upgrade` 與 `wazuh-agent-skew` 的讀取者(`cmd/pilot/cmd/hotfix_wazuh_manager_upgrade.go`、`internal/hotfix`:coordinator 的 `PILOT_WAZUH_CENTRAL` 與 `PILOT_HOTFIX_*` marker、PLAY RECAP 的 manager 與 `changed=0`、callback 的 host result)走同一組 choke point(`ansible.DecodeResult`、`ansible.RecapMasked`/`ansible.LocateRecap`、`ansible.Masked`、`markerLineMasked`),被遮蔽時 fail closed 並說明 `$REDACTED$`,都分類在 `displayedOutputReaders`,由同一個守衛要求它們呼叫那些檢查。
     分類但不需要改:decommission 的 `PILOT_COMPONENT_DECOMMISSIONED=true` 與 `PILOT_SSH_RETIREMENT_V1`(被遮蔽的 marker 不符合,讀成「還需要清理」或錯誤)、`probeHostFacts`(被遮蔽的數字解析失敗,等於沒有 facts)、`ParseControllerVerifyDiagnostics`(pilot 自己的 frame)、drift probe 的 `runProbe`(讀檔)。
   - **守衛**:`TestRegression_DisplayedOutputReadersAreClassifiedAgainstMasking` 要求每個讀取顯示輸出的函式分類(`refuses` 要列出必須呼叫的檢查與測試,拿掉檢查就失敗);新測試的 fixture 是 2.19 與 2.22 對同一份 playbook 的真實擷取,只含 placeholder 與編造的值,每個 reader 有「通過」與「觸發」兩種案例,並在 base 的 `git archive` 複本上失敗。
     守衛也把 `json:"plays"`(解碼 callback 文件最上層的 struct tag)當作 trigger,package 層級的 TYPE 與 const/var 一樣建索引:提到那個 type 的函式就是 reader,所以不含任何 callback 字樣、只按名字解 JSON 的 decoder(`decodeAnsibleCallbackSpike`、`diagnose.DecodeAdHocResult`、`extractAdHocStdout`)現在要分類並呼叫 `DecodeResult`;自測 `TestRegression_DisplayedOutputReaderGuardFiresOnWhatItMustCatch` 有未分類與缺 call 的案例。
     CI:`test-ansible-22` 在 2.22 跑整個 Go test matrix(§5.7 表的 multi-series 那一列),`pilot doctor` 對不支援的 series 警告;支援的 series 與預設只在 `internal/ansible.SupportedSeries`/`DefaultSeries` 寫一次。
   - **未涵蓋**:(a) 一個 vault 值剛好是 diff 標記字(例如 `before`)時,2.22.1 印出的 task 完全沒有 diff 也沒有 placeholder,讀 diff 的 `renderDiffSummary` 無法偵測(寫在它的 doc comment);
     (b) deploy 的 apply 與冪等路徑、`vm-target test` 的 L6 仍讀 recap 文字(現在拒絕被遮蔽的 recap,所以在 vault 值會出現在 recap 的環境,`vm-target test` 會失敗而不是通過);改讀 `pilot_result` stats 檔另案(kjelly/pilot#519);
     (c) accessgrants 的 `summarizeAnsibleFailure` 用 recap 丟掉已復原主機的 `fatal:` 行,被遮蔽時只會讓說明文字變短(失敗仍由結束碼決定),列為 follow-up(kjelly/pilot#520);(d) 預設 series 仍是 2.19,pilot-cli image、evidence controller image(釘 2.21.5,不遮蔽)沒有改;
     (e) guard 看不到字串在執行時組出來的 reader、template 檔裡的 marker 與 Python helper 的輸出,也看不到不宣告 `plays` 外層的 decoder:`internal/networkcheck/probe.go` 讀 `host | STATUS => {...}` 的結果行、`internal/sandbox/ssh.go` 讀 slurp 的 `content`,兩者都沒有分類,也沒有檢查過遮蔽的欄位名稱或值(follow-up);另外 `pilot_result` stats 檔的 `msg` 是否會被遮蔽沒有驗證;(f) 2.22 lane 第一次在 CI(run 47390063511)失敗了兩類(Wazuh harness 的前置檢查、restic reader 讀 loop item 的 `failed`),修正見第 22 點,修正後的 CI 結果尚未知;(g) `ansible <pattern> --list-hosts` 在 2.22.1 也會被遮蔽,目前唯一的呼叫端(`deploy.go`)沒有帶 vault 值、`hostVarsOf` 拒絕被遮蔽的主機名,所以沒有改,decommission 的 `HOST_INSPECT[...]` 逐欄位讀取也尚未分類,兩者與 (c) 一起由 kjelly/pilot#520 追蹤。

22. **ansible-core 2.22 的 JSON callback 不再在 loop item 印 `failed` 與 `skipped`**(kjelly/pilot#455,2.22 lane 的第一次 CI,run 47390063511;2026-12-05 以 2.19.15、2.22.0、2.22.1 實測):
   - **事實**:2.19 的每個 loop item 帶 `"failed": true|false`;2.22 不把 item 的 `failed` 匯出給 callback(`ansible/_internal/_task.py`:`_failed` 是 `Destination.NOT_CALLBACK`),失敗的 item 只帶 `exception`(assert 是 `(traceback unavailable)`),沒失敗的 item 沒有這個 key。task 層級的 `failed: true` 與摘要 `msg: "One or more items failed"` 兩個版本相同。
     被 `when` 跳過的 loop item 也一樣:2.19 帶 `"skipped": true`,2.22 只帶 `skip_reason` 與 `false_condition`(沒有 `skipped`),`_ansible_no_log` 也不見;task 層級的 `skipped` 兩個版本相同(2.22.1 實測,review 補查)。
     讀 `results[].failed` 的 reader 在 2.22 把失敗的 item 當成沒失敗,item 的 `fail_msg` 讀不到,剩下的只有摘要;讀 `results[].skipped` 的 reader 把被跳過的 item 當成有執行(`TestRegression_BucketExistsTestMatchesWholeListingLines` 在 2.22.1 的 `create("abc")=true, want false`)。
   - **規則**:從 JSON callback 讀 loop item 狀態的 reader 一律經 `callbackLoopItem`(`internal/spec/restic_apply_testlib_test.go`,唯一定義;以泛型 map 讀的用 `callbackLoopItemOf`),不自己讀 `item.failed`/`item.skipped`:`failed()` 在 key 存在時看 `failed`,不存在時看 `exception`;`skipped()` 在 `skipped` 為 true、或 item 帶 `skip_reason` 或 `false_condition` 時為真(`resticTasksFromCallback` 用 `failed()`)。
     測試要同時有「失敗／被跳過的 item 被讀到」與「全部通過／有執行的 item 沒有被誤讀」兩種案例,並對真實擷取(`internal/spec/testdata/ansible-loop-items`:assert loop 的 `assert-loop-*`〔2.19.15 與 2.22.1〕與 debug loop 加 `when` 的 `debug-loop-skipped-*`〔2.19.2 與 2.22.1〕)與目前安裝的 ansible 各跑一次(`restic_callback_loop_items_test.go`);拿掉 `skip_reason`／`false_condition` 的判斷時,2.22.1 的案例與 `TestRegression_BucketExistsTestMatchesWholeListingLines` 失敗。
   - **修正的點**:`TestRegression_ResticMaintenanceGates`(3 個子測項)與 `TestRegression_ResticMaintenanceDecommissionVerifiesQuiescenceAfterStop` 的 reader。同類掃描(`git grep` 全 repo 的 `json:"results"`、`"skipped"` 與 `One or more items failed`,`cmd/` 與 `internal/`):讀 loop `results[]` 的 `skipped` 或 `failed` 的 reader 共六個,全部改經 `callbackLoopItem`:`restic_per_host_repository_test.go` 的 `evalWhen`(`failed` 以外的第二個 reader,2.22.1 上測試失敗)、`freeipa_identity_secret_results_regression_test.go` 的 `ran` 與 `iterated`(以 map 讀)、`freeipa_identity_users_groups_engine_regression_test.go`、`pilot_access_gateway_ag82_regression_test.go`(這兩個原本只是因為被跳過的 item 沒有 `msg`、或那個 loop 沒有 per-item `when` 而結果相同,是巧合不是保證)與 `freeipa_identity_ssh_cache_live_test.go` 的 no-op 檢查(live-driver,以 `PILOT_SSH_CACHE_LIVE_CONFIG` 閘控、預設 skip,不在 CI;沒有真實 topology 可驗證,只有對同一個 helper 的單元與擷取測試)。`dns_regression_test.go` 只讀 item 的 `ansible_facts`、`snmp_exception_expiry_regression_test.go` 讀整份 raw 文字,不需要改;task 或 host 層級的 `failed`/`skipped`(不在 `results[]` 裡,兩個版本相同)也不受影響。
   - **相關**:Wazuh harness 的前置檢查原本寫死「只接受 2.19.x」,在 2.22 lane 讓約 20 個測試在 harness 啟動前就失敗(訊息「ansible-core 2.22.1 found; the Wazuh harnesses are written against ansible-core 2.19.x」)。對 2.22.1 放寬後,這些 harness 與 `AptExact` 的測試全部通過(`-run 'Wazuh|AptExact'`),所以前置檢查改成跟 `internal/ansible.SupportedSeries`(單一來源,訊息列出受支援的系列;2.17/2.20/2.21/2.23 與沒有版本號的輸出仍失敗並指名);`TestCIProvisionsWazuhHarnessPrerequisites` 對每個跑 `make test-race` 的 job 要求 Python 3.11+、PyYAML 與受支援系列的 pin,且每個受支援系列都有 job 安裝。

23. **systemd 的實時時間戳要在 UTC 下讀;SHA-256 釘住的 helper 不能改位元組時,由「呼叫端」負責**(kjelly/pilot#408、#534,class `local-zone-timestamp-read-by-date`):`systemctl show --timestamp=us -p ActiveEnterTimestamp --value rsyslog` 印的是本地時區文字(`Mon 2026-12-07 10:00:00.123456 CST`),再交給 `date -d`。uutils `date`(Ubuntu 25.10/26.04 的預設)不看 `TZ`,把結尾的 `CST` 讀成 US Central(UTC-6),在 Asia/Taipei 差 14 小時:「設定檔比執行中的服務新」判斷失靈,rsyslog 沒有重啟,apply 回報成功(fail-open)。GNU `date` 則依 `TZ` 讀,所以只在 uutils 主機上現形。
   - **規則(#408,讀的地方)**:讀 systemd 實時時間戳的指令一律在 `TZ=UTC` 下執行(`systemctl show` 在每個 systemd 版本都因此印 `… UTC`;`--timestamp` 只在 systemd 251 起、或 249.11/250.4 的 backport 起生效,所以不依賴它),文字不以 ` UTC` 結尾就當作讀不到;空字串也算讀不到,因為 `date -d ''` 是「今天 00:00」(GNU 與 uutils 都是,rc 0)。`TestRegression_SystemdRealtimeTimestampsAreReadInUTC` 對 `playbooks/**`、`scripts/**`、`docs/verification/*.md` 與非測試 Go 鎖住。
   - **規則(#534,呼叫端)**:`playbooks/files/pilot-siem-relp-check`(`service_state()`)、`pilot-wazuh-delivery`(`check_local`)、`pilot-wazuh-heartbeat`(`inspect_reader`)自己讀 rsyslog 的啟動時間,但它們的 SHA-256 被釘住(`TestRegression_WazuhJournalPinnedHelpersKeepTheirBytes`,#502):`pilot-wazuh-heartbeat` 與 `pilot-siem-relp-check` 的位元組不能動,`pilot-wazuh-delivery` 只能搭配 coordinator 的 `HELPER_SUCCESSORS`(舊 digest 對應目前 digest 的一對一 successor)改變,#593 加了第一筆,只改預覽清理的 census,沒有動 `check_local`,所以這條 TZ 規則仍由呼叫端負責。它們繼承呼叫者的環境,所以每個呼叫端必須在 `TZ=UTC` 下執行它們讀時間戳的模式,而且在呼叫端自己先確認 rsyslog 的啟動時間讀得到、是 UTC(讀不到就 fail closed 或回 `pending`,不刪金鑰、不放行):`audit-log-forwarding-apply.yml` Step 9a 與 `log-server-apply.yml` Step 6a/Step 7(`TZ=UTC …pilot-siem-relp-check pending|receiver`,UTC 探測排在 `profile.json` 分支之前)、`tasks/rsyslog-relp-retire.yml`(先檢查再以 `environment: {TZ: UTC}` 呼叫 helper;讀不到就在刪金鑰之前失敗)、`wazuh-transaction.py`(`PINNED_HELPER_ENV`,只在三個呼叫 helper 的地方傳 `env=`,`Runner.run` 其餘呼叫不變)、`pilot-siem-queue-check`(在行程內以 `run_under_utc` 呼叫 `transport['check_config']`,之後還原 `TZ`)、spec row audit-log-forwarding C22、log-server C4、wazuh-manager C11(`TZ=UTC` 寫在指令裡,Expected 不變)與 `scripts/siem-relp-*-test.py`(`env TZ=UTC`)。
   - **鎖法**:`internal/spec/pinned_helper_callers_utc_regression_test.go::TestRegression_PinnedStartTimeHelpersAreCalledUnderUTC` 對 `playbooks/**` 與 `scripts/**` 的每一個「helper 加讀時間戳的模式」呼叫要求 `TZ=UTC` 證據(逐檔的處數表,過期或處數改變都失敗;只有 `pilot-wazuh-delivery` 內部呼叫 `pilot-siem-relp-check sender-config wazuh-sender` 那一處登記為例外並附理由,它繼承 `local` 模式的環境);`TestPinnedHelperCallerLintFires` 以真實文字形狀給觸發與通過案例;`TestRegression_SiemQueueCheckRunsThePinnedTransportCheckUnderUTC` 與 `TestRegression_WazuhCoordinatorRunsPinnedHelpersUnderUTC` 鎖住通用 lint 看不到的兩個呼叫端(行程內 `runpy`、per-call 環境)。行為測試(`pinned_helper_callers_utc_behavior_test.go`)以真實 helper 位元組(只把 `/etc/rsyslog.d/pilot-relp-` 搬進測試目錄,逆向代換證明沒有別的差異)、假 `systemctl`(honour/backport/ignore)、`TZ=Asia/Taipei` 與 uutils 風格的 `date` 驗證:舊寫法讓過期設定被判成已載入,新寫法不會。
   - **未涵蓋**:(a) helper 內部對「空時間戳」的處理(`date -d ''` = 今天 00:00)只在呼叫端先確認讀得到;呼叫端的檢查與 helper 內部的讀取之間有一個很小的 TOCTOU 視窗。改 helper 位元組(選項 b)是 #502 的範圍,這個變更沒有做;(b) AG97 的 `ExecMainStartTimestamp` 是 #535;(c) systemd 239(`--timestamp` 被拒絕)上,被釘住的 helper 自己的 `--timestamp=us` 沒有退路而失敗,既有行為,本變更不處理;(d) `wazuh-transaction.py` 另加「呼叫前先確認 UTC 時間戳可讀」的檢查因風險大而沒有做,只有 `TZ=UTC`;(e) `scripts/siem-relp-*-test.py` 是 VM 專用,沒有在本機執行,只有靜態與 lint 檢查;(f) retire 與 queue-check 與 Step 7 的行為測試對需要真實 rsyslogd 的 helper 模式用 stub(記錄 `$TZ` 與參數),`pending` 模式則執行真實的 helper 位元組。
24. **`ignore_unreachable` 不等於「這個 task 的失敗不影響這個 play」:在 `any_errors_fatal` 的 play 裡,連不上的主機仍會結束整個 play**
   (kjelly/pilot#532,class `bookkeeping-failure-or-unreachable-changes-the-outcome-of-a-finished-step`,2026-12-08 以 ansible-core 2.19.2、2.20.1、2.22.1 實測):
   - **事實**:task 只寫 `ignore_unreachable: true` 時,連不上的主機被當成 play 的失敗:`any_errors_fatal` 的 play 立刻結束、每台還在跑的主機進入 block 的 rescue,
     而 `ignore_unreachable` 讓 task 本身顯示 `...ignoring`,看起來像是被忽略了。要讓連不上的主機不影響 play,task 還要有**字面**的 `ignore_errors: true`
     (模板 `"{{ true }}"` 在 2.19.2 與 2.22.1 的讀法不同,不可用)。反方向:any_errors_fatal 的 play 因連不上的主機而失敗時,**下一個 play 仍會執行**
     (不同的主機集合,例如 agent),所以後面的 play 不能假設前面的 play 做完了;連不上的主機不在失敗的主機清單裡,`hostvars` 保留它被丟掉之前的事實(reset 值),
     `run_once` 的 `set_fact` 也到不了已被丟掉的主機。
   - **這個 PR 的後果**:`wazuh-manager-migrate-hotfix.yml` 在切換點(`migrated-away.json` 寫成)之後的 clear-journal 與 key-remove 只有 `ignore_unreachable`,
     一台之後連不上的來源會讓已完成的搬移進入 rescue;Play C 沒有任何 gate,在 Play B 被截斷時仍會把 agent 的別名改到沒有資料的 B;釋放決定讀每台主機自己的
     `migrate_in_rescue`,對在 rescue 之前掉線的主機讀到 reset 值;CLI 與 run 紀錄把 rescue 的決定 `claims_kept` 當成釋放的結果;helper 的 `read_journal` 把讀不到、不是 JSON 的 journal 當成沒有。
   - **規則**:(1) 切換點之後的善後(清 journal、移除暫時金鑰、釋放 claim)是 bookkeeping,每一步都用字面 `ignore_errors: true` 加 `ignore_unreachable: true`、`register` 結果,
     由 `always` 區段的單一判斷(只憑回傳碼 0 才算做完,連不上、失敗、沒有結果是 `left`)寫成一行 `PILOT_MIGRATE_CLEANUP`,最後一個 play 指名還留著的主機並讓 run 失敗;
     (2) 會動到主機的 play 只在前一個 play 證明做完時才執行(Play C 讀 Play B 在 finish-source 之後才設的 `migrate_move_completed`,沒有就拒絕);
     (3) 釋放決定只有一個來源,由 run_once 的執行者讀自己的事實(`migrate_release_decision`),不讀可能在 rescue 之前掉線的主機的事實;
     (4) CLI、run 紀錄與 runbook 只說 marker 證明的事:`claims_kept` 是決定,結果看 `PILOT_MIGRATE_CLEANUP`;(5) 讀持久狀態的 helper 不把讀不到、格式錯誤或記得不完整當成「沒有」:
     `read_journal` 在檔案不存在(或內容是 `{}`)時回空,讀不到、不是合法 JSON、不是物件一律 `Refused`;「讀得到也要完整才採用」只有 `resume-source` 做(這次 run 的 source journal 必須剛好記錄三個容器的 policy,見 v1.101),`stop-target`、`cleanup-target`、`clear-journal` 只比對 owner 與 role。
     (6) 兩台以上主機在同一個 task 各自取得的狀態(writer claim),不准由「之後的 task」記錄:any_errors_fatal 的 play 在那個 task 一台失敗時,已成功的主機直接進 rescue、不會執行它後面的任何 task,
     它真實存在的 claim 就被當成沒有而不釋放(見 v1.102)。取得 claim 的 task 自己用字面 `ignore_errors: true` 加 `ignore_unreachable: true`,每台主機依自己的回傳碼 0 記錄(沒有 rc 的連不上不算),緊接著一個與它同 tags 的 task 讓失敗的主機失敗並指名原因。
   - **守衛**:全 repo lint `internal/spec/ignore_unreachable_errors_regression_test.go::TestRegression_IgnoreUnreachableAlsoIgnoresErrors`:`playbooks/**` 裡
     any_errors_fatal 的 play 或 block、與任何 task 檔(包含它的 play 未知)裡,任何 `ignore_unreachable` 不是字面 false 的 task,必須有字面 `ignore_errors: true`(自己的或外層 block、play 的);
     HEAD 上指名兩個 task(migrate 的 clear-journal 與 key-remove),修正後 0 筆,沒有 allowlist;`TestIgnoreUnreachableLintFires` 給九種寫法的觸發與通過案例。
     行為由 `internal/spec/wazuh_manager_migrate_bookkeeping_test.go` 以真實 `ansible-playbook`(連不上的主機以 ssh 連到關閉的連接埠重現)鎖住:切換點之後來源連不上、
     善後步驟回傳碼非 0、搬移沒完成時不動 agent、釋放決定不讀沒被 rescue 到的主機、連不上的 agent 主機被指名、容量 gate 的通過與觸發;ansible-core 2.19.2、2.20.1、2.22.1 都跑過。
   - **未涵蓋**:rescue 本身的 task 在連不上的主機上不會執行(`run_once` 與 `delegate_to` 的對象是執行者與來源;來源連不上時 `cutover=unknown`,什麼都不動);
     lint 只看 `ignore_unreachable` 加 any_errors_fatal 的 task,看不到執行時才決定的 `any_errors_fatal`、`include_tasks` 的 play 層級繼承以外的 `ignore_errors` 來源;
     這些路徑未在 vm-target 實跑,實機的 ssh 連線形狀(timeout 與 unreachable 的訊息)只有本機的 ssh 連到關閉的連接埠重現過。

25. **`ipa <x>-find` 沒有符合時以 rc 1 結束:當成錯誤、或把錯誤當成「沒有資料」都是錯的**
   (kjelly/pilot#75,class `ipa-find-empty-result-misclassified`;擷取是 FreeIPA 4.13.4,在 `internal/spec/testdata/freeipa-ipa-cli/`):
   - **事實**:沒有任何符合時 rc 是 1、stdout 有獨立一行 `Number of entries returned 0`、stderr 是空的(`sudorule-find-no-rules`、`hbacrule-find-no-rules`、`service-find-no-match`;`sudorule-find-raw-some` 是 `--raw` 有符合時的 rc 0 清單、`cn:` 行);
     沒有 Kerberos ticket 時 rc 同樣是 1,但 stdout 是空的、stderr 是 `ipa: ERROR ...`(`no-kerberos-ticket`);清單被 size limit 截斷時 rc 是 0、
     stderr 有 `Search result has been truncated`(`hbacrule-find-truncated`)。所以只看 rc 分不出「沒有符合」與「出錯」,`failed_when: false` 也把錯誤讀成「沒有資料」。
   - **後果**:`freeipa-access-drift-probe.yml` 的 `List live HBAC rule names` 與 `List live sudo rule names` 沒有 `failed_when`,沒有 sudo rule 的 realm
     (新 realm 的常態)讓整個 probe 失敗:`pilot access drift`、`pilot identity drift` 什麼都拿不到,`pilot access health` 回報 `unknown`。
   - **規則**:每個執行 `ipa <x>-find` 的 task 都用 `failed_when` 區分:rc 非 0,而且不是「rc 恰好 1、stdout 有獨立一行 `Number of entries returned 0`、stderr 沒有
     `ipa: ERROR`」就失敗;要完整清單的加 `--sizelimit=0 --timelimit=0`,並在 stderr 有 `Search result has been truncated` 時失敗;`LC_ALL: C` 讓 footer 與警告保持英文。
     範本是 drift probe 的兩個 task(`freeipa-identity-apply.yml` 的 decommission 查詢與 `List disabled IPA users` 是較寬鬆的同類寫法:rc 非 0 且 stdout 沒有 footer 才失敗)。
   - **守衛**:`internal/spec/ipa_find_zero_result_regression_test.go::TestRegression_IPAFindTasksClassifyZeroResults` 對全部 `playbooks/**`(含 block、rescue、always 與
     include 的 task 檔)檢查:執行 `ipa <x>-find` 的 command/shell task,`failed_when` 必須存在、不是 `false`,而且同時提到 `.rc` 與 `Number of entries returned 0`,
     否則要登記在 ratchet allowlist `ipaFindZeroResultAllowlist`(`<檔案>::<task 名稱>`,每筆附理由;任務已經分類或已不存在的項目讓測試失敗);`TestIPAFindZeroResultLintFires`
     給觸發與通過的 YAML 寫法。這個 lint 只讀文字,不證明運算式正確;運算式由 `internal/accessgrants/drift_probe_ipa_find_test.go` 以真實 `ansible-playbook`、
     只回答確切 argv 的假 `ipa`(其他呼叫 exit 99)與真實擷取鎖住,對 HBAC 與 sudo 兩個 task 各驗證:空 realm(sudo 與 HBAC 各一個擷取)通過並給出空清單(不是 null),有符合的 `--raw` 清單照常列出名稱;沒有 ticket、rc 2、
     footer 只在 stderr、截斷、footer 加 `ipa: ERROR` 都讓 probe 失敗並指名 task,`access health` 是 `unknown`。
   - **allowlist(9 筆)**:`freeipa-dns-apply.yml` 的 dnszone-find(有 DNS 的 server 一定有自己的 zone,非 0 一律失敗)與 dnsrecord-find(`failed_when: false`,#151);
     `freeipa-identity-apply.yml` 的 group-find、user-find(`--pkey-only` 清單永遠含受保護的 `admins` 與 `admin`)與 server-find(回答的 server 列出自己);
     `pilot-access-directory-apply.yml` Step 9 的 hostgroup-find、`pilot-access-gateway-apply.yml` Step 3b 與 3d 的 hostgroup-find(`failed_when: false`)——另開 follow-up:Step 9 是 kjelly/pilot#623(未實機確認)、Step 3b 與 3d 是 kjelly/pilot#624;
     `freeipa-capability-probe.yml` 的 sudorule-find(`failed_when: false`,錯誤與沒有 sudo rule 都對應 `unknown`,答案正確)。
   - **未涵蓋**:lint 看不到執行時才組出子指令名稱的 `ipa {{ x }}-find`、不經 `ipa` 的 LDAP 查詢,也不判斷 task 之後有沒有讀 rc;drift probe 的 `*-show` loop 以 `failed_when: false`
     把讀取錯誤當成「不存在」是另一個缺陷(kjelly/pilot#625);截斷時 Ansible 的失敗訊息只指名 task、沒有說明原因。

驗證方式:改完依 §4.0 對**全新** target 跑 `--check --diff`,再依 §1.4 用
`vm-target test`/`topology test --ephemeral` 確認 L6 冪等檢查是接在一次
from-scratch install 之後。

### 4.6 `pilot hotfix` 子指令:目標是完成任務,不要過度設計

`pilot hotfix <子指令>` 是替操作者處理**一個已知的環境問題**:在操作者確認過的情境下把事情做完,
讓環境回到可以繼續用一般流程(`pilot deploy`)的狀態。它不是通用的遷移或復原框架。

1. **只處理題目寫明的情境**。超出的狀態(版本不在轉換表、資源不是預期的形狀、前一次中斷留下的未知殘留)
   **明確拒絕並說明原因與操作者要做什麼**(fail closed),不要為每一種中間狀態各做一套自動處理或自動復原。
   拒絕是完成任務的一部分;更多分支不是。
2. **安全只保留保護資料與避免無法回頭的步驟**:操作者確認、預覽(`--check`/`--preview-only`)、重跑冪等、
   會遺失資料或讓環境進入無法人工收拾的狀態之前先驗證。其餘的防護(逐欄位比對、額外的 journal、跨主機鎖、
   一個步驟的每一種失敗各有專屬復原)只在**不做就會遺失資料**時才加;否則寫進 runbook 的「已知限制」,
   由操作者重跑或手動處理。
3. **不新增機制就能解的不新增**:不新增 inventory 變數、contract 欄位、catalog 項目、`site.yml` 條目、
   persistent 狀態檔或新的共用 helper,除非沒有它就無法完成題目(新增前依 §5.7 說明為什麼)。
   優先重用既有 playbook(例如 `wazuh-manager-apply.yml`)與既有檢查。
4. **spec 只寫會影響成敗的 acceptance**:正向主流程,加上「做錯會遺失資料或把環境留在無法自動復原的狀態」
   的負向演練。邊角的拒絕分支由單元測試與 native-tool 測試鎖住,不要求每一個都在 target 上演練
   (§1.4 的 target run 照舊要求主流程與資料相關的失敗路徑;spec 寫多少,就要實跑多少,所以不要多寫)。
5. **review 發現的處理**:會遺失資料、回報假成功或繞過確認的,修;只是題目以外的邊角狀態,改成「拒絕並說明」
   加一行限制,或另開 follow-up Issue,不要為它加新的狀態機。同一個 PR 連續兩輪退回都是新的邊角案例時,
   先停下來檢查範圍(§5.10 先掃同類),必要時把 PR 拆開,而不是繼續加防護。
6. **PR 的大小是範圍的訊號**:一個 hotfix PR 若超過一次 review 看得完的量,先問「題目是不是被做大了」,再問怎麼測。

---

## 5. 寫 / 改 Go code 時

- 凍結 candidate 前先跑 `go build ./...`，以及 diff 觸及的 package（含 import
  到被改 shared helper 的 package）與新增 regression 的 `go test`；**完整的
  `go test ./...` 交給 CI 的 `Go test` job**，不要在本機重跑，除非使用者要求或
  CI 不可用（2026-11-01 起：本機全套在同機多個 agent session 下要 35–60 分鐘，
  每個 HEAD 重跑一次是 pr-ready 一輪要半天的主因，見
  `.agents/skills/pr-ready/SKILL.md`「Pilot: cycle-time rules」）。`tmp/go.mod`
  把 gitignored 的 `tmp/` 隔成另一個 module，`./...` 不會掃到裡面的 scratch
  checkout 與零散測試程式（會 import pilot 套件的 scratch 程式要放在
  `tmp/<repo 複本>/` 裡，`TestTmpScratchIsNotPartOfTheModule` 鎖住）；`make lint`
  要 golangci-lint v2（CI 釘 v2.12.1）。
  正式 evidence run 依 §1.5 對不可變 candidate 執行
- **`go test -race ./...` 也必須綠**（CI 就是跑這個；本機只在懷疑 race 時對
  相關 package 跑 `-race`）。不要在測試裡對共用
  slice / map 做「goroutine 寫 + 主 goroutine 讀」而沒有同步——用 channel
  關閉或 `sync` 建立 happens-before。race gate 紅掉，等於後面每個 agent 都
  失去「測試綠 = 安全」這個判準。
- 新增 public symbol 寫一行 doc comment
- 任何改 spec parser / generator / verifier 行為的 PR，必須把對應的 regression
  test 一起改（不要在 regression 失敗時 revert parser；先想 spec 為什麼這樣寫）
- 改完跑 `gofmt -w`（或 `make lint`）；不要留下手縮排。

### 5.1 target backend（docker / vm）是「兩份平行實作」——一起改

`internal/dockertarget` 與 `internal/vmtarget` 是刻意平行的兩個 backend，
**沒有**共用 interface（`Target`/`Options`/`Exec` 回傳型別各自不同，硬抽
interface 是 speculative generality）。因此：

- 動到 target 生命週期（`Up`/`Down`/staging inventory/旗標）時，**先問這個行為
  是不是兩個 backend 都該有**。是的話兩邊一起改，或把共用部分下沉到共用層，
  **不要只改一邊**（`--ssh-timeout` 失效、docker 有 `--check` 而 vm 沒有，都是
  只改一邊造成的漂移）。
- 狀態持久化**一律**走 `internal/statefile.Store[T]`（版本化 + 原子寫入 +
  跨行程 flock，已測）。不要再手寫 temp-file+rename。
- **任何 state 的 read-modify-write 一律走 `Store.Mutate(fn)`**，不准
  `Load()` → 改 → `Save()` 分開做——那正是 2026-07-06 兩個 `vm-target up`
  並行時 last-writer-wins、一台 VM 的 state 條目消失變孤兒 domain 的事故
  根因（`Save` 只保證「單次寫入原子」，不保證「讀改寫整段原子」）。長時間
  操作（建 VM、teardown）放鎖外，只有比對/改 slice 的那一小段放進 Mutate
  的 fn。回歸測試：`statefile_test.go::TestStore_ConcurrentMutateLosesNoEntries`、
  `vmtarget_test.go::TestUp_ConcurrentDifferentNames_BothPersist`。
- CLI 端把 inventory 寫到暫存檔一律用 `writeTempInventory`（`cmd/pilot/cmd`）。

### 5.2 長生命週期物件不要把 per-call option 寫回自身欄位

`Manager` 這種跨多次呼叫重用的物件，per-call 的選項（timeout、旗標）要用
**區域變數**傳進去，不可寫回 `m.xxx` 欄位——否則一次呼叫的 override 會外洩到
之後每一次操作（vmtarget 的 `m.sshTimeout` 就中過這個雷）。

### 5.3 Coding agent 是開發介面，不是 pilot runtime dependency

- Codex/Claude 可以讀 repo、改檔、跑測試並依本檔產出 feature bundle；這是
  repo 開發流程，不是 pilot binary 的一部分。
- 新功能若需要可重用的確定性能力，優先做成一般 Go package / CLI subcommand，
  由 spec 與 test 鎖行為；不要為了讓 coding agent 能呼叫，就先發明 LLM tool
  registry、prompt schema 或 agent loop。
- `internal/tools` 目前留下的確定性 helper 依一般 Go code 規則維護；目錄名稱
  不代表要恢復已退役的 LLM runtime。

### 5.4 三種輸出管道分清楚（error / 診斷 / 使用者 UX）

pilot 有三種輸出，**不要混用**：

1. **回傳的 error** — 主要控制流。用 `%w` 包裝往上回傳。**不要對同一個 error
   又 log 又 return**（log XOR return）；由最上層決定怎麼呈現。
2. **診斷（diagnostics）** — 「復原型」警告（"index 找不到，繼續"）、內部
   debug trace。一律走 **`log/slog`**（`slog.Warn/Debug/Error(msg, "key", val)`）。
   由 `internal/logx` 設定：分級（預設 WARN）、結構化 k/v、可被 `--log-level`
   /`$PILOT_LOG_LEVEL` 調整、TUI 啟動時自動改寫到 `pilot.log` 不污染畫面。
   **新的內部診斷寫 `slog`，不要再 `fmt.Fprintf(os.Stderr, "warning: …")`。**
3. **使用者 UX** — TUI wizard、預覽、確認、進度與結果（含 emoji 狀態行）。
   走 CLI writer（`cmd.OutOrStdout()`/`ErrOrStderr()`）或 TUI。這是產品介面，
   **不是 log**，不要塞進 slog（會被分級藏掉、破壞 UX）。

判斷：**使用者為了完成任務需要看到的 → UX；操作者 debug 時才需要的 → slog。**

### 5.5 site-wide `--limit` / 依賴展開 / tags 篩選是目前最高風險的核心邏輯

`cmd/pilot/cmd/deploy.go` 裡「`--limit` 如何展開 `sameHosts`/`providerEndpoint`
依賴主機、opt-in component 要不要自動納入、apply 用的 tags 跟 verification
用的 tags 該不該共用」這一整塊,2026-09-02~09-04 三天內連續修了 6 次
(`4920694`、`2d5cedb`、`e22907c`、`394fa77`、`e75c321`,加上多跳 provider
chain 那個真因見 [[pilot-deploy-limit-sameHosts-dependency-not-autocascaded]]
的 `1f4f77d`)。每一次都是「單元測試綠燈」之後才在更複雜的真實 topology
(多跳依賴、opt-in component、`--limit` 只框一部分主機)上現形——其中一次
甚至是使用者在正式 infra-deploy 環境自己撞到、自己修的。

已經沉澱成規則的具體不變量:

- `sameHosts` 依賴的 host 解析要跟著 **consumer 自己解析出來的 host** 走,
  不能沿用最外層原始的 `--limit` 字串重查一次(多跳 provider chain 會失真)。
- opt-in(`Site.Include: false`)component **只要有 inventory host 落在
  `--limit` 的解析範圍內就要納入**,不能因為它是 opt-in 就整批排除;
  `'all'` 這個 pseudo-role 本身不算「有指定 opt-in component」,不能觸發
  納入。
- apply 用的 tags(給 Ansible 篩選任務)跟 verification 用的 tags(給
  `pilot verify` 篩選驗收行)是**兩件事**,依賴帶進來的 provider 可能有
  apply tag 但不該被拉進 verification 篩選範圍。

改動這塊邏輯(`resolveDeploymentScope`/`addDependencies`/
`effectiveDeploymentTags`/`effectiveDeploymentLimit`/`componentsForPlaybook`
任一個)**不能只跑 `deploy_test.go` 既有的 mock 案例**:至少要新增一個涵蓋
「跨兩跳依賴 + `--limit` 只框其中一段」的 regression test(範本見
`TestResolveDeploymentScope_LimitFollowsProviderSameHostsDependency`),且
合併前對一個真的有多跳依賴的 topology(`vm-target`/`docker-target` 皆可)
跑一次真實 `--limit` 部署,不能只憑 mock 通過就當作驗證完成。

### 5.6 解析外部 CLI(`ipa`/`dig`/`docker` 等)輸出的 fixture 必須來自真實擷取

2026-08-27~09-03 這一週,FreeIPA/identity/decommission 相關程式碼在真實
vm-target 上跑出至少 11 個之前所有單元測試都是綠燈的真 bug(`0bb39cc`、
`f05bb01`、`783a6cd`、`3b4ef4d`、`3f29243`、`b2425e0`)。commit message 原話:
「單元測試裡手寫的 expected string 是 self-consistent 但錯的,剛好跟 bug
本身互相印證」。具體踩過的坑:

- `ipa host-show` 對已刪除主機印 "not found" 在 **stderr**,程式只掃了
  stdout,永遠比對不到。
- `ansible.builtin.debug` 印出字面兩個字元 `\n`,不是真正的換行 byte;用
  `^`/`(?m)$` 錨定的 regex 對這種文字永遠比對不到,卻不會報錯,靜默變成
  假陽性 PASS。
- `dig +short` 在 UDP timeout/communication error 時仍以 rc=0 印一段診斷
  字串到 stdout,跟「查無紀錄」的空字串無法用 rc 區分——必須改用
  `+noall +comments +answer` 並顯式解析 `;; Got answer:`/NOERROR 狀態。
- `changed_when` 用字串比對 `ipa pwpolicy-add`/`-mod`/`-del` 的輸出,但那些
  字串在真實輸出裡根本不存在(add/mod 只印欄位 dump,del 什麼都不印),
  永遠回報 `ok` 而非 `changed`。
- FreeIPA 的 `krbmaxpwdlife`/`krbminpwdlife` 在 LDAP 裡存的單位是秒,
  `ipa pwpolicy-add --maxlife`/`--minlife` 的 CLI 輸入單位是天/小時——drift
  probe 兩邊沒換算直接比較,永遠誤判成 drift。

**新規則**:任何 Go 程式碼或 Ansible task 需要解析外部 CLI 的輸出(比對
字串、用 regex 抓欄位、判斷 changed/failed)時:

1. 先在一台真實 vm-target(或等效環境)上實際跑一次那個外部指令,把
   **真實的 stdout 和 stderr 都存下來**,fixture/expected string 只能從
   這份真實擷取轉錄,不准手寫猜測格式。
2. 特別檢查:訊息是印在 stdout 還是 stderr?印出來的換行是不是字面
   `\n`?單位是什麼(秒/天/相對值)?「沒有變化」跟「操作失敗」的輸出
   是否可以用 rc 以外的東西區分?
3. 這類程式碼的驗收不能只靠 unit test 過就算數,必須有一次對應的
   `pilot vm-target test`/`topology test` 真實執行證據(見 §1.4),理由是
   這批 bug 全部是「unit test 早就綠燈」但真機執行才現形。
4. 真實擷取寫進 `testdata/`、golden file、`docs/evidence/**` 或 GitHub 文字
   之前,必須先遮罩秘密(issue #283:PR #255 照第 1 點把 admin `user_find`
   的完整回應寫進 `internal/freeiparpc/testdata/`,裡面有 lab 使用者的
   `ipanthash`,推上了公開 repo)。只請求測試需要的欄位;需要整筆回應時,
   原始擷取只放 `.verification/` 或 `/tmp`,寫進 repo 的副本把每個含秘密的
   值換成固定 placeholder,保留欄位與形狀,讓 parser 仍讀得到。會回傳秘密的
   新擷取來源,要在該 package 加 guard test(範本:
   `internal/freeiparpc/fixture_secrets_test.go`;範本裡的負向對照值靠
   `.github/secret-scan.json` 的路徑條目才過 secret scan,新 package 照抄會被
   拒絕,guard 要用的對照值在執行時組出來,不寫成字面值,見下面
   `committed-secrets.md` 的「Writing tests that carry trigger shapes」一節)。
   什麼算秘密(含 disposable lab 帳號的密碼與 hash、Kerberos key 等衍生值)、
   提交與 push 前怎麼檢查,
   見 [`.agents/skills/_shared/committed-secrets.md`](.agents/skills/_shared/committed-secrets.md),
   這裡不另列清單。

**測試共用狀態的附帶教訓**:同一時期有 3 個獨立 commit 專門修測試間互相
污染的 package-level 變數(如 `dataDir` 沒有在測試間重置,見
[[pilot-cobra-pflag-changed-state-persists-test-hazard]])。任何會被
`t.Setenv`/命令列旗標覆寫的 package-level 變數,新測試都要直接設該
package 變數本身並掛 `t.Cleanup` 復原,不能只 `t.Setenv` 就假設下個測試
看不到殘留。

> §5.7~§5.15 是回顧 fix commit 歸納出的重複模式:§5.7~§5.9 來自 2026-09-23
> 回顧的最近 20 個(`9550b38`~`5b735ee`,09-15~09-23),§5.10~§5.15 來自
> 2026-09-24 再往前回顧的 50 個(`27ec586`~`81f7090`,08-24~09-15)。它們不只
> 適用於 Go:playbook、測試、Dockerfile、contract 都適用。

### 5.7 同一件事記在兩個以上的地方時,必須有一致性測試或改成單一來源

這是那 20 個 fix 裡最常見的一類(8 個)。新增一個元件要改 N 個地方,漏改的那一處
要嘛靜默失效,要嘛之後才在正式環境爆開。其中 `9550b38`(contract
`site.include` 與 `site.yml` 的 import 清單不同步,deploy 記錄「成功」,其實
什麼都沒套用)與 `c58d63a`(teatest 的固定終端高度被新 role 擠爆)都是
**同一類問題第二次發生**。

目前已有的一致性測試(新增同類配對時照抄):

| 配對 | 測試 |
|---|---|
| contract `site.include`/`site.tags` ↔ `playbooks/site.yml` 的 `import_playbook`(host role 要 import 或附理由單獨執行、import tags 帶元件 ID、replica 與 dns-client 的順序,見 §4.3) | `cmd/pilot/cmd/site_yml_consistency_test.go::TestSiteYMLImportsEveryReachableComponent`、`::TestSiteYMLHostRolesAreImportedOrStandalone` |
| `group_vars/*.example.yml` 期待的 `dist/` artifact ↔ `images/Dockerfile.pilot-cli` | `cmd/pilot/cmd/dockerfile_artifact_consistency_test.go::TestDockerfileBakesEveryDistArtifactGroupVarsExpects` |
| Go 常數 `pilotSSHConfig` ↔ `pilot-access-gateway-apply.yml` Step 12 的 ssh_config | `cmd/pilot/cmd/portal_ssh_config_sync_test.go::TestPilotSSHConfigMatchesApplyPlaybook` |
| `docs/verification/*.md` 的 row ↔ apply playbook 的 tag | `cmd/pilot/cmd/tag_coverage_test.go::TestSpecPlaybookTagAlignment`(見 §4.0) |
| 任何 contract 的 `groupVars` 與 `group_vars/<role>.example.yml` 的 key ↔ 每一支 apply playbook 的 play `vars:`(不准宣告,見 §4.5 第 3 點) | `internal/spec/play_vars_inventory_precedence_regression_test.go::TestRegression_ApplyPlayVarsDoNotShadowInventoryInputs` |
| spec 變數契約表列出的變數 ↔ contract `groupVars` | `internal/spec/play_vars_inventory_precedence_regression_test.go::TestRegression_SpecInputsAreDeclaredContractInputs` |
| log-server 的 `siem_log_root`/`siem_receiver_tcp_port` ↔ log-shipping 的 `siem_log_root`、audit-log-forwarding/wazuh-manager 的 `siem_forward_port` | `internal/spec/siem_shared_inputs_regression_test.go::TestRegression_SIEMSharedInputsResolveTheSameOnEverySide` |
| audit-log-forwarding client 的 `siem_forward_port` ↔ inventory log-server 的 `siem_receiver_tcp_port`(apply 時的 gate) | `internal/spec/siem_shared_inputs_regression_test.go::TestRegression_AuditForwardPortMatchesTheLogServerReceiver` |
| `pilot deploy` preflight ↔ `pilot repair` 對 contract input 型別的判斷(單一來源 `contract.ValueMatchesType`) | `internal/repair/reapply_plan_test.go::TestBuildReapplyPlan_IntegerInputFormsMatchPreflight`、`cmd/pilot/cmd/deploy_input_types_test.go::TestDeployPreflightAcceptsInventoryNumbers` |
| ci.yml 每個 job 的 `timeout-minutes` ↔ 該 job `run: make <target>` 各步驟的 Makefile target 內 Go `-timeout`(`-test.timeout`)總和(這些 `-timeout` 是單步的卡死上限,加總超過 job 預算時,卡住的步驟會被沒有名字的 job 取消打斷,看不到 go test 點名測試的 stack dump;沒有明確 `-timeout` 的 target 不計) | `cmd/pilot/cmd/ci_timeout_consistency_test.go::TestCIJobTimeoutCoversMakeTargetCaps`(`playbook-lint` 目前 53m 對 60m);`Go test` job 的單一 `-timeout` 另要求 job 預算至少高出 10m(setup 與編譯 -race binary):`TestCIGoTestTimeoutFiresBeforeJobLimit`(目前 `-timeout 45m` 對 job 60m) |
| canonical roster 的 `freeipa.admin.password` ↔ vault 的 `ipa_admin_password`(操作者資料;只載入名冊的 `roster remove-*`、capability probe、`--repair-managed` 需要前者,所以不能改成參照;`identity drift`/`access drift`/`access health` 以 vault 為先、名冊為備援) | `pilot edit` 改後者時同步前者:`cmd/pilot/cmd/edit_tui_vault_roster_sync_test.go::TestEditAutomationDriverVaultAdminPasswordSyncsRosters`(只認 `.vault/main.yaml`:`::TestEditAutomationDriverSecondaryVaultLeavesRostersAlone`);preflight warning:`::TestWarnFreeIPARosterAdminDrift`;apply gate:`internal/spec/freeipa_nfs_admin_password_regression_test.go::TestRegression_FreeIPANFSServerAdminPasswordDriftGate`;已不一致時的修正(手動改名冊):`cmd/pilot/cmd/edit_tui_vault_roster_guidance_test.go::TestFreeIPARosterDriftRecoveryIsAHandEdit`;名冊要跟著改卻被鎖住時整次存檔拒絕,終端機、`--actions`、plan、apply 的結果與 warnings 一致:`cmd/pilot/cmd/edit_vault_save_parity_test.go::TestVaultSaveRosterSyncParity`;兩邊對密碼值的判斷(單一來源 `inventory.ansibleScalarKind`,含 `!unsafe`、`!vault`、模板、沒加引號的非字串):`internal/inventory/roster_admin_password_test.go::TestAdminPasswordFormsAreJudgedAlikeOnBothSides`,對真實 Ansible loader 驗證:`internal/inventory/roster_yaml_types_test.go::TestAnsibleTagsMatchTheClassifier`(`make identity-secret-test`) |
| freeipa-identity playbook 在**捕捉**使用者 `password.initial`（`Normalize canonical users and groups` include）那一刻已定義、因此不是 inventory 的值的名稱(`inventory.passwordCaptureNames`:play vars、前面的 pre_tasks、settings `set_fact` 的四個名稱、normalize task 的 `vars:` 與 loop 變數、pilot 自己的 `-e` 名稱;比第一次 render 的集合 `playbookDefinedNames` 大)↔ 真的 playbook 與那個 include | `internal/inventory/roster_playbook_names_test.go::TestPasswordCaptureNamesMatchThePlaybook`(讀真的 playbook:捕捉點之前新增一個 `set_fact`、include 新增一個 task var 都會失敗),對真實 ansible-core 驗證:`internal/inventory/roster_user_password_oracle_test.go::TestRosterUserPasswordValuesMatchAnsible`(`make identity-secret-test`;issue #394) |
| Go engine 為 `password.initial` 的 bare `{{ name }}` 讀 run 變數時給 `ansible-inventory` 的 vault 參數(`golangRunVarsInput`:`.vault/main.yaml` 的絕對路徑,加密檔用環境的 vault 密碼;`--playbook-dir`)↔ Ansible engine 在 defaults driver(`--force`/`--preview-only`,Go engine 唯一的入口)下由 `promptVault` 交給 playbook 的 vault 輸入 | `cmd/pilot/cmd/reconcile_golang_password_ref_test.go::TestGolangRunVarsInputIsTheAnsibleEnginesDefaultsVaultInput`(plain/加密 × 兩個 driver;改壞任一邊都會失敗)、`::TestGolangRunVarsListsWithTheDefaultsVaultInput`(真的 `ansible-inventory` 呼叫的參數)、`::TestGolangRunVarsAreThePlaybookRunsVariablesNotTheWorkingDirectorys`(`ansible-inventory` 載入工作目錄的 `group_vars`、`ansible-playbook` 載入 playbook 目錄的,`--playbook-dir` 讓兩者一致;`make identity-secret-test`;issue #394) |
| coordinator 的中央升級轉換表 `CENTRAL_TRANSITIONS`(`playbooks/apply/files/wazuh-transaction.py`,唯一來源)↔ 它的 typed 拒絕文字、`internal/hotfix` 的目標與來源常數、`docs/verification/wazuh-manager.md` 與 `docs/runbooks/hotfix-wazuh-manager-upgrade.md` 的轉換表、`group_vars/wazuh-manager.example.yml` 的註解;另鎖 hotfix 與 playbook 共用的名稱(coordinator 安裝路徑、三個 `-e` 變數) | `internal/spec/wazuh_manager_upgrade_regression_test.go::TestRegression_WazuhManagerUpgradeTransitionsAgree`、`::TestRegression_WazuhManagerUpgradeHotfixNamesMatchThePlaybook`(從語法樹讀表,不執行;解析器的 `::TestWazuhManagerUpgradeTransitionParsersFire` 證明漂移會 fail;coordinator 本身的 `test_the_transition_table_is_well_formed_and_the_refusal_names_exactly_its_pairs`) |
| 每個 Go test group(`scripts/ci-go-test-shards.json` 的 spec、cmd、rest)用的 Ansible 工具鏈,以及支援的 ansible-core series(單一來源 `internal/ansible.SupportedSeries`:預設 `DefaultSeries` 2.19,加上 2.22;每個非預設 series 要有一個 lane,見下):ci.yml `test` 與 `mcp-remote` 兩個 job 的安裝步驟(沒有 `if:`、`ansible-core==2.19.*`、collections 由 `scripts/install-ansible-collections.sh images/ansible-collections.lock /usr/share/ansible/collections` 安裝,不再以名稱執行 `ansible-galaxy collection install`,見下一個配對;installer 步驟與 ansible-core 的安裝步驟受同樣的 `if:`、順序、`continue-on-error` 與 `env: PATH` 檢查)與在安裝之後、第一個跑 Go test 的步驟之前、沒有 `if:` 的斷言步驟 `Assert the pinned Ansible toolchain`(六個 entry point 都要是同一個 series,並以隔離的 `ANSIBLE_HOME` 加 `ansible.posix.json` callback 跑 `ansible localhost -m ping`;這個步驟的文字不准出現 `ansible-core`,否則 `checkAnsibleCorePins` 會把它算成第二個安裝;安裝與斷言步驟和它們所在的 job 都不准有 `continue-on-error`(除了字面的 `false`)或在 `env:` 設 `PATH`) ↔ `images/Dockerfile.pilot-cli` 的 pin 與 collections 路徑(跑 Go test 卻不裝這個工具鏈的 job 要列在 `ansibleToolchainNotNeededByGoJobs` 並寫理由,目前只有 `root-tests`、`skills`,過時的項目讓測試失敗;`playbook-lint`/`playbook-integration` 的安裝只受 pin、installer 呼叫與 `if:` 檢查,見 v1.72 的未涵蓋項;image 的 pin 必須是 `internal/ansible.DefaultSeries` 的 `==X.Y.*`,每個 CI job 的 pin 等於 image 的,唯一的例外是 `ansibleSeriesLaneJobs` 宣告的 lane:`test-ansible-22` 是 2.22 的 lane(`ansible-core==2.22.*`、Python 3.13,collections 的 lock 與目的地同 `test`,斷言步驟同名但接受的是 `[core 2.22.`),跑同一個生成的 Go test matrix 與 `make test-race`,但只在每晚排程 run、手動觸發與 release tag 上跑(`if:` 是 `ciAnsible22Guard`,不在 PR 與 main push 上跑),證據上傳為 `go-shard-ansible-22-<attempt>-<shard>`(開頭不是數字,所以 `test` 的 weights 更新與 rerun 診斷把它當雜訊),由自己的 result job `go-test-results-ansible-22` 以 `--artifact-prefix "go-shard-ansible-22-${GITHUB_RUN_ATTEMPT}-"` 驗證,沒有 stale-weights 步驟;`image` 與 `ci-results` 都 needs 這兩個 job;`pilot doctor` 對不在 `SupportedSeries` 的 series 顯示 WARNING) | `cmd/pilot/cmd/ansible_core_pin_consistency_test.go::TestAnsibleToolchainIsPinnedForEveryGoTestGroup`(install 不跳過任何 group、install 與斷言在第一個 Go test 之前、斷言沒有 `if:`、每個跑 Go test 的 job 有工具鏈或理由、installer 的 lock 與目的地和 image 相同)、`::TestAnsibleToolchainAssertionRejectsOtherSeries`(以假的 `ansible*` 執行真實 ci.yml 的斷言文字:pin 的 series 通過,任一工具在 2.22.0/2.21.6/2.20.1 或不在 PATH 都失敗並指名工具,`-m ping` 失敗也失敗)、`::TestAnsibleToolchainGuardCatchesDrift`(負向對照:`if: matrix.group == 'spec'`、`spec \|\| cmd`、第四個 group、斷言被移除/加 `if:`/移到 go test 之後/只 echo/少一個工具/沒有 ping、`continue-on-error` 與 `env: PATH`、新 job 沒有 pin 就跑 go test、`mcp-remote` 少了安裝或斷言、installer 的目的地不同、換了 lock、少了或多了一次呼叫、installer 自成一步時的 `if:`/順序/`continue-on-error`)、`::TestAnsibleToolchainStepConditionEvaluator`;multi-series:`::TestAnsibleCorePinMatchesBetweenImageAndCI`(image 的 pin 是 `DefaultSeries`、其他 job 的 pin 等於 image 的或是自己 lane 的 series)、`cmd/pilot/cmd/ansible_series_lanes_test.go::TestAnsibleSeriesLanes`(每個支援的非預設 series 剛好一個 lane,lane 跑同一個 matrix、`if:` 是 lane 的條件、證據名稱不會被讀成 `test` 的、剛好一個 result job 以同一個 prefix 驗證)與`::TestAnsibleSeriesPolicyGuardCatchesDrift`(負向對照:支援的 series 沒有 lane、兩個 lane、lane 被刪、lane 宣告給預設或不支援的 series、image 改成 lane 的 series、lane pin 預設/2.21/整個 release/沒 pin、非 lane 的 job pin 2.22、lane 的斷言接受兩個 series 或只認預設、matrix/`if:`/`go test` 步驟/`continue-on-error`、上傳名稱與 `test` 相同或以數字開頭或與 `go test` 的目錄不同、result job 被刪/prefix 不對/下載所有 attempt/不 need lane 或 changes/verify 加 `if:`)、`internal/ansible/series_test.go`;`cmd/pilot/cmd/ci_needs_test.go` 的 `conditional` 與 needs 清單、`scripts/ci-impact.py` 的 `HEAVY_JOBS` 一併包含兩個 lane job;`internal/spec` 的 Wazuh/AptExact Python harness 前置檢查跟著 `SupportedSeries`(`wazuh_version_transaction_test.go::TestWazuhHarnessPrerequisitesFailLoudly` 的負向對照:2.17/2.20/2.21/2.23 與沒有版本號被拒、每個受支援系列通過;`::TestCIProvisionsWazuhHarnessPrerequisites`:每個跑 `make test-race` 的 job 都有 Python 3.11+、PyYAML 與受支援系列的 pin,每個受支援系列都有 job 安裝) |
| Ansible「顯示」的輸出(PLAY RECAP、task 結果、JSON 與 one-line callback、playbook 印出的 `PILOT_*` marker)的每個讀取者 ↔ ansible-core 2.22 起對每個 vault 值的遮蔽(`$REDACTED$`):讀取者要拒絕被遮蔽的輸出(`ansible.Masked`/`RecapMasked`/`ErrMaskedRecap`/`MaskedDisplayCause`)、或改讀沒被遮蔽的 channel(`ansible-inventory --output`、`pilot_result` stats 檔、module 寫的檔案)(§4.5 第 21 點) | `cmd/pilot/cmd/ansible_masked_output_guard_test.go::TestRegression_DisplayedOutputReadersAreClassifiedAgainstMasking`(`cmd/` 與 `internal/` 的 Go code 裡,名稱含 `PLAY RECAP`、recap 欄位、stdout callback 名稱、`json:"plays"` 的 struct tag(解碼 callback 文件的 type)或 playbook/image 印的 `PILOT_*` marker 的每個函式,要在 `displayedOutputReaders` 有 class、理由、必須呼叫的檢查與存在的測試;過時的項目失敗)、`::TestRegression_DisplayedOutputReaderGuardFiresOnWhatItMustCatch`、`cmd/pilot/cmd/ansible_masked_listing_guard_test.go::TestRegression_ListingReadersAreClassifiedAgainstMasking`(`ansible-inventory` 的每個啟動都經 `ansible.InventoryArgs`,即 `--output /dev/stdout`)、`internal/ansible/inventory_output_test.go` |
| 每個 `restic-backup` member 的 repository 位置與「哪些主機共用同一個 repository」(`restic-backup-apply.yml` 的 bucket 建立與 `restic init`、`restic-maintenance-apply.yml` 的維護對象、`seaweedfs-s3-apply.yml` 的 S3 identity 與 bucket)→ 單一來源 `playbooks/apply/tasks/restic-repositories.yml`(`restic_repo_members`〔含 `url_host`、`selfhosted`、`store_host`、`store_id`:member 用哪一台 S3 只在這裡決定〕/`restic_repo_s3_names`/`restic_repo_groups`,也是 G1–G4 gate 所在;三個 playbook 與 consumer gate 以 `include_tasks` 取用,不各自重算,`TestRegression_S3StoreResolutionIsOneDefinition` 對 `playbooks/apply/**` 鎖住:讀 `groups['seaweedfs-s3']`、以 `selfhosted` 篩 member 卻不讀 `store_host`、`alias in` 子字串,以及對整個 URL 做的 `replace()`〔第一個參數帶 alias〕、解析器內第二次切 s3 URL、以 `replace()` 組 `repo_key`／`store`／`store_id`,除了附理由且會過期的登記例外都是違規;解析器本身也掃這三條。repository 身分 = (scheme, 正規化的 authority, 路徑原樣),只正規化 authority;它看不到執行時才組出來的字串與變數間接引用,見 v1.87) | `internal/spec/restic_per_host_repository_test.go::TestRegression_ResticRepositoryLocationHasOneSource`(三個 playbook 都 include 共用檔、maintenance 與 seaweedfs 沒有自己的 `hostvars[item].restic_repository` 計算、共用檔先重設累加器;突變驗證:拿掉 include、放回舊計算、不重設各自失敗)、`::TestRegression_ResticSiteRunKeepsRepositoryAnInputNotADerivedFact`(三個 play 的共用計算串在同一次 ansible 執行,member 只設 prefix 時全部通過:restic-backup 不得把推導出的位置存成操作者的輸入 `restic_repository`;突變驗證:改回舊的 set_fact 名稱時 G3 誤觸發而失敗)、`::TestRegression_ResticRepositoryLayoutGates`(G1–G4 每個 gate 的觸發與不觸發案例共 31 個,真實 ansible;突變驗證 7 項各自失敗)、`::TestRegression_ResticBackupCoversEachRepositoryOnce`/`::TestRegression_ResticBackupLimitCoversOnlyItsOwnRepositories`(init/bucket 的對象)、`::TestRegression_BucketExistsTestMatchesWholeListingLines`(bucket 存在判斷對真實 `s3.bucket.list` 擷取:`testdata/seaweedfs-bucket-list/`)、`internal/spec/seaweedfs_s3_identities_test.go`(legacy 逐 byte、per-repository 範圍與無 Admin、共用 key 聯集與警告、撤銷、重啟) |
| S3 使用者登記表 `playbooks/apply/tasks/seaweedfs-s3-consumers.yml`(`_registry`,目前 `prometheus`、`thanos-query`;seaweedfs-s3 的 per-repository gate 用它判斷「還有誰在用這台 S3」)↔ contracts 裡有 binding `from: {component: seaweedfs-s3, endpoint: s3}` 的 role 集合(= 登記表 ∪ `restic-backup`)、那些 contract 的 `groupVars`(登記表讀的變數名)、`prometheus-apply.yml`／`thanos-query-apply.yml` 的 alias／port／endpoint 預設與 alias 模式判斷式(漏登記一個使用者,per-repository 模式就會悄悄讓它 `Access Denied`) | `internal/spec/seaweedfs_s3_consumers_registry_test.go::TestRegression_SeaweedS3ConsumerRegistryMatchesTheContracts`、`::TestRegression_SeaweedS3ConsumerRegistryDefaultsMatchThePlaybooks`、`::TestRegression_SeaweedS3ConsumerGateIsBeforeAnyRender`、`::TestRegression_SeaweedS3ServerNamesAreReadFresh`(「這台的位址」只來自此刻的 `setup` 結果,不讀快取的裸 fact)、`internal/spec/seaweedfs_s3_consumers_test.go::TestRegression_SeaweedS3ServerNamesAreComplete`(這台的名稱集合 = `restic_repo_s3_names`〔單一來源:inventory 對每台 seaweedfs-s3 的稱呼,`store_host` 的解析與 consumer gate 共用〕加 `setup` 重讀;`::TestSeaweedS3ConsumerRegistryChecksFire` 證明漏登記與改名會 fail);判斷式副本在 `internal/spec/container_host_alias_gate_regression_test.go` 的 `aliasModeSites`(`TestRegression_S3AliasModeIsOneDefinition`);行為由 `seaweedfs_s3_consumers_test.go` 以真實 ansible 鎖住。未涵蓋:`cmd/pilot/cmd/workspace_completeness.go` 的 `groupVarsEitherOrRequirements` 是另一份 consumer 清單(不同 package,沒有鎖) |
| restic 備份腳本的 `restic backup --host`(`restic-backup-apply.yml`)↔ maintainer 腳本的 `restic forget --host`(`restic-maintenance-apply.yml`):兩邊都是 inventory 名稱轉小寫;不一致時 maintainer 比對不到 client 記錄的快照,那台主機永遠不會被修剪(舊腳本沒有 `--host`,也就是 #473:每台主機修剪全部主機的快照) | `internal/spec/restic_retention_scope_test.go::TestRegression_ResticClientAndMaintainerAgreeOnTheSnapshotHostName`(兩份腳本都由真實 ansible 渲染,取出 `--host` 的值比對;突變驗證:client 拿掉 `lower` 會失敗)、`::TestRegression_ResticMaintenanceNeverTrimsAnotherHostsSnapshots`(真實 restic、兩個主機名稱共用暫存 repository,較短保留的主機不會修剪另一台;拿掉 `--host` 得到 host-a=3、host-b=3,即 #473 的原始症狀) |
| prometheus 與 thanos-query 對 S3 的 TLS 設定:`thanos_s3_insecure`/`thanos_s3_ca_file` 的閘門(布林、CA 存在/一般檔案/PEM/symlink、`--check` 的預覽例外)、objstore.yml 的渲染(`insecure`、`http_config.tls_config.ca_file`、第一行 CA sha256 指紋)、`s3-ca` 目錄的掛載與重啟條件,兩支 playbook 逐字相同(同一台主機兩個角色共用 `thanos_config_dir`,任何一邊與另一邊不同,輪替 CA 時會被另一邊改回去或漏掉重啟) | `internal/spec/thanos_objstore_tls_ca_regression_test.go::TestRegression_ThanosObjstoreFingerprintFollowsTheCA`(同輸入兩支 playbook 渲染逐位元相同)、`::TestRegression_ThanosObjstoreCARotationChangesObjstoreOnAHostWithBothRoles`、`::TestRegression_ThanosObjstoreTLSCABundleGates`、`::TestRegression_ThanosObjstoreTLSInsecureIsStrict`、`internal/spec/thanos_objstore_tls_regression_test.go::TestRegression_ThanosObjstoreTLSMountsAndContracts`(兩支 playbook 的閘門與渲染 task 逐項相同、每個掛 objstore.yml 的容器也掛 CA 目錄)、`directory_bind_mount_regression_test.go`(唯讀目錄掛載登記表) |
| coordinator 的已知唯讀觀察者登記 `KNOWN_OBSERVERS`(`playbooks/apply/files/wazuh-transaction.py`,唯一來源,不是 inventory 輸入;kjelly/pilot#559)↔ log-shipping 的 `pilot-promtail` 容器(`log-shipping-apply.yml`:容器名稱、`grafana/promtail` image 倉庫、以同一個變數寫兩次且結尾 `:ro` 的 Wazuh logs bind mount、沒有 `privileged: true`),以及全 repo「`playbooks/apply/**` 裡任何掛載 Wazuh logs(`/var/ossec/logs` 的 Destination)的 `docker_container`/`docker run` 都必須是登記的觀察者」 | `internal/spec/wazuh_known_observers_regression_test.go::TestRegression_WazuhKnownObserversMatchLogShipping`(從語法樹讀登記,不執行)、`::TestRegression_ContainersMountingWazuhLogsAreKnownObservers`(新增一個沒登記的掛載者就失敗)、`::TestWazuhKnownObserverParsersFire`(改名、改 image、`:ro` 變 `:rw`、Source 不等於 Destination、新容器各自失敗);行為由 `internal/spec/testdata/wazuh_known_observer_test.py`(`TestWazuhKnownObserverBehavior`)鎖住:每個身分檢查有通過與拒絕案例,拒絕案例包含 Issue 指定的對照組(主機上的 `tail -F`)與 `docker exec` 進同一個 cgroup 的 process,pause/cold_ready/resume 不放寬。 |
| 等剛啟動的 stack 恢復健康的共用規則(`playbooks/apply/files/wazuh-transaction.py` 與 `wazuh-manager-migrate.py` 之間逐字相同的區塊,以 `# --- BEGIN shared health wait (kjelly/pilot#579)` 與 `# --- END shared health wait` 標記;每個 helper 各自被送到主機,沒有模組可以 import;常數 `HEALTH_CEILING_SECONDS`、`HEALTH_STALL_SECONDS`、`HEALTH_POLL_SECONDS`、`shard_state`、`HealthProgress`、`wait_with_progress`)↔ `pilot hotfix wazuh-manager-upgrade` 的 `--timeout` 預設(`hotfixMgrUpDefaultTimeout`,一次套用最多等兩次上限)與 `pilot hotfix wazuh-manager-migrate` 的預設(`hotfixMigrateDefaultTimeout`,最壞失敗路徑兩個上限加一個無進展上限) | `internal/spec/testdata/wazuh_health_wait_test.py::SharedBlockTests`(兩份區塊的文字與每個名稱的 `ast.dump` 相同、沒有區塊外的第二個定義,`test_the_comparison_fires_on_every_kind_of_drift_it_exists_to_catch` 以改動其中一份的八種寫法與兩種區塊外的第二個定義證明比對會失敗)、`::HealthWaitGuardTests`(區塊之外任何讀 `_cluster/health` 又輪詢的函式失敗,YAML 的固定重試登記在 ratchet,每個呼叫者與標籤是審查過的字面值)、`internal/spec/wazuh_health_wait_regression_test.go::TestRegression_HealthWaitCeilingFitsTheHotfixTimeouts`(上限與兩個 Go 預設的關係,`TestHealthWaitBudgetFires` 給觸發與通過案例) |
| Ansible collections 的版本(`images/ansible-collections.lock`,唯一來源,不是 inventory 輸入:每行 `<collection> <release> <git URL> <完整 40 位小寫 hex commit>`,commit 才是被安裝的內容,release 由 installer 對照安裝後的 `MANIFEST.json`;依賴也要列,installer 以 `--offline` 執行,缺的依賴讓安裝失敗並被指名)↔ ci.yml 的四個安裝步驟(`test`、`test-ansible-22`、`playbook-lint`、`mcp-remote`,都是 `scripts/install-ansible-collections.sh images/ansible-collections.lock /usr/share/ansible/collections`,每個 job 剛好呼叫一次)、`detection-engine-rollback.yml`(同一個 lock,目的地 `.verification/collections`)、`images/Dockerfile.pilot-cli`(把同一個 lock 與 script `COPY` 進一個目錄,對複本執行,在 ansible-core 的 RUN 之後、revision ARG 之前,目的地與 CI 相同),以及「除了 installer 與一個有理由的例外,`.github`、`images`、`scripts`、Makefile 裡沒有任何 `ansible-galaxy … install`」(installer 的預設是 3 次嘗試、每次 `timeout --kill-after=30s 180s`、中間停 15 與 45 秒、每次一個空的 `ANSIBLE_HOME` 與只含目的地的 `ANSIBLE_COLLECTIONS_PATH`、不用 `--no-deps`,結束後驗證目的地剛好是 lock 的集合與版本,不信任結束碼 0;kjelly/pilot#457,class `unpinned-network-build-input`) | `cmd/pilot/cmd/ansible_collections_installer_test.go::TestAnsibleCollectionsLockIsImmutableAndComplete`(40 位 commit、`https://github.com/ansible-collections/` 的 URL、每個 collection 一次、四個必要的 collection 都在)與 `::TestAnsibleCollectionsLockGuardCatchesDrift`(tag、branch、短 hash、大寫、39/41 位、http/ssh/其他 host/其他組織、欄位數、重複、缺必要項各自失敗)、`::TestAnsibleCollectionsAreInstalledFromTheLockEverywhere` 與 `::TestAnsibleCollectionsInstallGuardCatchesDrift`(對真實 ci.yml、Dockerfile 與 rollback workflow:四個 job 各自少了呼叫、換 lock、換路徑、少目的地、多一次呼叫,Dockerfile 的 COPY/RUN 各種錯誤)、`::TestNoAnsibleGalaxyInstallOutsideTheInstaller`、`::TestNoAnsibleGalaxyInstallGuardCatchesDrift` 與 `::TestNoAnsibleGalaxyInstallGuardCatchesWrappedInstallsInTheRealFiles`(例外只有 `images/evidence-controller/Dockerfile` 那一行離線安裝 sha256 釘住的 tarball,過期的例外失敗;判斷「程式名稱之後、`role` 之前出現 `install`」,所以 `bash -c '…'`、絕對路徑、加引號的程式名稱、exec 形式與帶值的 option 都找得到,在真實的 ci.yml 與 Dockerfile 上逐一驗證)、`::TestInstallerScriptGuardCatchesDrift`、`::TestInstallerWorstCaseFitsEveryJobBudget` 與 `::TestInstallerBudgetCheckCatchesDrift`(installer 的最壞時間 690 秒加 3 分鐘餘裕在每個呼叫它的 job 的 `timeout-minutes` 之內);installer 的行為由 `ansible_collections_installer_script_test.go` 鎖住(以 PATH 上的 `ansible-galaxy`、`timeout`、`sleep` 替身:失敗兩次再成功、永遠失敗剛好 3 次、124 與 137 重試、部分安裝的樹、結束碼 0 但版本/缺少/多出/沒有 manifest/名稱不符一律失敗、非法的 lock 結束碼 2 且沒有呼叫任何東西〔與 policy 共用同一張 lock 變體表〕、argv 與環境;`TestInstallerWithTheRealAnsibleGalaxy` 以本機 git repository 和真的 `ansible-galaxy` 驗證封閉集合通過、缺依賴失敗並指名它、只存在於預設 collections 路徑的依賴不算,CI 缺工具時失敗,本機缺工具時 skip;隔離只在單獨安裝 ansible-core 時成立,社群 `ansible` 套件在 site-packages 內附的 collections 仍會滿足 lock 漏列的依賴,見 script 的標頭) |
| apply playbook 寫的 listener 與發布的 port ↔ contract `endpoints`(哪個元件在哪個 port 提供服務,以及連線到它的元件);防火牆只開 contract 說的,所以 playbook 啟動一個 listener 或建立主機對主機的連線,contract 就要宣告它:`endpoints` 宣告 port 與 `audience`,連線的一方在自己的 `connects` 寫那個 endpoint 與理由(不是 `dependencies`:反向的依賴會成為部署順序的環)。`pam-oidc-sshd` 的 keycloak-ssh-monitor 監聽 0.0.0.0:7291、Keycloak 回呼,原本沒有任何 contract 宣告,只有 management-SSH 的政策會把回呼擋掉(kjelly/pilot#660 merge gate P1) | `internal/hostfirewall/listeners_test.go::TestRegression_EveryNativeListenerIsADeclaredEndpoint`(掃 `playbooks/apply/**` 的 yml、task 檔與 `*.j2` template:config 鍵 `listen_address`/`listen_addr`/`listenAddr`/`listen-address`/`bind_address`/`http_listen_port`/`grpc_listen_port`、旗標 `--web.listen-address=` 等、nginx `listen`、rsyslog `input(type="im…" port=)`、systemd `ListenStream=`/`ListenDatagram=`、sshd `Port`;略過 loopback、port 0、不是 host network 的 docker_container 與註解;擁有檔案的每個元件都要有同協定的非 unix endpoint,port 來自元件的 groupVar 時 endpoint 的 `portVar` 要是那個變數;ratchet allowlist `nativeListenerAllowlist` 附理由,過期的項目失敗:internal-endpoint nginx template 的 tcp/80 與 tcp/443〔擁有者是 internal-endpoint,宣告在 reverse-proxy,給人的〕、log-server 外部設備 syslog 的 tcp 與 udp 埠〔操作者政策〕)、`::TestRegression_NativeListenerAllowlistHoldsOnlyLiveEntries`、自測 `TestNativeListenerScanFires`(每種寫法的觸發與通過案例);`::TestRegression_EveryPublishedContainerPortIsADeclaredEndpoint`(docker_container 的 `ports`);`::TestRegression_EveryCrossRoleGroupReadIsAContractConnection`(`coveredRoles` 只算網路關係:providerEndpoint 依賴、binding、`connects`,`sameHosts`/`planOnly` 不算);`internal/hostfirewall/flows_test.go::TestFlowTableCarriesTheConnectionsAPlaybookMakesNatively`(四條由 playbook 建立的連線在流量表裡)、`internal/spec/host_firewall_auto_input_test.go::TestRegression_HostFirewallOpensTheBackchannelLogoutPortOnlyToKeycloak`;看不到的見 `internal/hostfirewall/coverage_test.go` 檔頭 |
| login-probe 選目標的規則(`login-probe-apply.yml` 的 `login_probe_targets`／`login_probe_target_group`／`login_probe_exclude_targets`／`login_probe_ssh_port`／`freeipa_domain`／各主機 `login_probe_host` 與兩個 entry gate)↔ host-firewall 對 login-probe 到目標 tcp/22 的選擇(`pilot-host-firewall.py` 的 `probe_targets`,以 contract 的 `firewall.scope: login-probe-targets` 與流量表的 `selector` 帶預設值):兩份實作的選擇漂移,往寬的方向會開 tcp/22 給沒人探測的主機(PR #662 merge gate 第三輪 P2-A) | `internal/spec/host_firewall_login_probe_targets_test.go::TestRegression_FirewallLoginProbeSelectionMatchesTheProbe`(14 個案例:真實 login-probe task 算出的目標清單當 oracle,對每台主機經真實 pre_tasks、template、helper 比對:防火牆的集合不得大於 probe 的、能對應時兩者相等且 port 一致、不一致時每台主機的預覽有警告、probe 自己拒絕時什麼都不推導);`internal/hostfirewall/flow_condition_defaults_test.go::TestRegression_LoginProbeSelectorUnsetValuesMatchThePlaybook`(selector 的未設值對 playbook 的 `default(x, true)` 文字);突變驗證見 PR |
| contract 條件的「沒設」值與模式(`firewall.when`、`group-input` 的 `unsetWhen`/`unsetValue`/contract 預設)↔ 消費者或提供者 playbook 自己的 `default(x)`／`default(x, true)` 與它的封閉集合 gate(例如 `freeipa_client_topology_mode` 的 `auto/single/ha`):helper 不猜預設,猜錯就是「開了不存在的連線」或「漏開真的連線」 | `internal/hostfirewall/flow_condition_defaults_test.go::TestRegression_FirewallUnsetValuesMatchThePlaybooks`(註冊表 `playbookUnsetReadings` 與 `closedSetGates`,表裡的值與模式、playbook 的文字三者一致,過期的項目失敗)、`::TestFirewallUnsetValueCheckFires`(改表值、翻模式、改 playbook 預設、缺註冊項、過期項各一個觸發案例);同一個檔案的 `internal/hostfirewall/flow_scope_decision_test.go::TestRegression_EveryFlowHasAnExactScopeOrADecision` 另要求每個 flow 有精確的 scope 或記錄的決定 |

規則:

1. 新增一組「A 改了、B 就要跟著改」的配對時(Go 常數對 template、contract 對
   `site.yml`、`deployCatalog` 對 MCP prompt schema(`a520bdc`)、config struct
   對產生的設定檔……),同一個 PR 必須二選一:由單一來源產生另一邊,或加一個
   一致性測試。一致性測試要**故意把 regression 放回去,確認它真的會 fail**
   (`9550b38` 就用 reverse-proxy 的案例這樣驗過);沒驗過的測試只是另一份會
   drift 的清單。
2. 能從既有事實推導的值,不要要求操作者手抄到第二個地方。`b1e4349`:replica
   的 `freeipa_roster_file` 改從同一份 `hosts.yml` 裡的 primary 推導;
   `00cc3b3`:`ipa_realm`/`freeipa_servers` 改從 `freeipa_domain` 推導。明確
   覆寫永遠優先,推導不出來時 fail closed。`*.example.yml` 不准帶「生效中的空值
   覆寫」(例如 `freeipa_servers: []`),它會靜默蓋掉推導;要示範就寫成註解。
3. 如果測試 fixture 的大小取決於一個會成長的 registry(role contract 數、
   catalog 項目數),要依 registry 長度計算,不要寫死。已知欠債:
   `cmd/pilot/cmd/edit_tui_role_presets_test.go` 的 teatest 終端高度仍寫死
   52 列;下次新增 role 又被擠出畫面時,改成依 role 數量計算,不要再手動加大。
   `edit_tui_flows_test.go` 的 `…PrometheusForcesHostVarsPrompt` 已在新增 `restic-maintainer` 時改成依 `inventory.Roles()` 計算高度、並從 role catalog 讀 prometheus 的列索引(原本手動數「往下按 23 次」,在 prometheus 之前插入任何 role 都會悄悄選到別列)。
4. 新增 component、spec 或 role 後,一定要讓**完整的** `go test ./...` 跑過（CI 的 `Go test` job；本機至少跑 `cmd/pilot/cmd`
   與 `internal/spec`，全 repo 的一致性 lint 都放在這兩個 package），不能只看自己的 package。`e238964`(新 spec 沒登記進
   `tagCheckExemptSpecs`)與 `c58d63a` 都只在全量測試時才現形。
5. 元件的 `site.include` 從 `false` 改成 `true` 時,要對 vm-target/docker-target
   跑一次真實的全站 deploy。`a52e32a`:`pilot-access-gateway` 改成
   `site.include: true` 當天,第一次全站 deploy 就在正式環境中斷,因為
   Dockerfile 從沒 bake 它需要的 binary——這條路徑之前從來沒被走到過。

### 5.8 沒有 error 不等於成功

失敗被回報成成功,是最貴的一類 bug:操作者和下游 webhook 訂閱者都會以為事情做完了。

1. `internal/ansible.Runner` 的 `Run`/`RunWithTimeout`/`RunWithExtraEnv` 在
   playbook 失敗(結束碼非 0)時,回傳的 `err` 是 **`nil`**,失敗只記在
   `Result.ExitCode`。每個呼叫點都必須檢查 `ExitCode`,不准用 `_` 丟掉
   `*Result`。`df31248`:`runGatewayScope` 只看 `err`,真實的
   `ipa hostgroup-add-member` 失敗被當成成功,還發出了
   `operation.result:"success"` webhook。新增呼叫點時,照
   `cmd/pilot/cmd/gateway_scope_test.go::TestRunGatewayScopeSurfacesAnsiblePlaybookFailure`
   寫 regression test:在 `PATH` 放一個 `exit 1` 的假 `ansible-playbook`,確認
   指令回傳 error。(2026-09-23 盤點過,當下所有呼叫點都有檢查。)
2. delivery record、webhook 等「成功」紀錄只能根據實際執行結果產生,不能根據
   執行計畫產生。`9550b38`:元件被排進全站 deploy 的 `--tags` 就被記成成功,
   但它的 playbook 根本不在 `site.yml` 裡,從來沒執行過。
3. 會碰網路的外部指令(`apt-get update`、下載探測等)一定要有時間上限。
   `5b735ee`:`apt-get update` 卡在 caching proxy 的半關閉(CLOSE-WAIT)連線上,
   整個 play 無限期卡住。現在一律包 coreutils `timeout`(先 TERM,30 秒後 KILL),
   rc 124 或 -9 都視為失敗。
4. 修復步驟失敗後,不准拿修復前的舊資料繼續往下做。`5b735ee`:refresh 失敗了,
   舊 index 仍列著舊 candidate,re-check 因此通過,install 又撞上同樣的 404。
   修復失敗要明確 fail(例如 `FATAL(stale_metadata_unrecovered)`)。
5. 工具的設定或過濾也可能靜默失效。`c0890f6`:`.golangci.yml` 的
   `exclude-functions` 還寫著舊的 module 路徑,排除規則全部失效,卻沒有任何
   警告。golangci-lint 預設每個 linter 最多顯示 50 筆、相同訊息最多 3 筆,
   畫面顯示 87 筆,實際有 276 筆。盤點 lint 問題數量時要加
   `--max-issues-per-linter=0 --max-same-issues=0`;更改 module 路徑後,
   `git grep` 舊路徑必須為空,`.golangci.yml` 這類設定檔也要算在內。

### 5.9 決策要讀權威來源,不要讀快取或快照

授權、信任與 mutation 的判斷,要讀「此刻真正生效的狀態」。快取和快照只能拿來
顯示,不能拿來下決定。

1. 授權判斷要讀 kernel 實際使用的憑證,不讀目錄服務快取的成員列表。`f1d1552`:
   舊的 `internal/identity.IsMemberOfGroup` 掃 `getent group` 的成員列表,而
   SSSD 會對整個 group 快取(`entry_cache_timeout` 預設 5400 秒)。結果新加入的
   使用者最多被拒絕 90 分鐘,被移除的使用者也能繼續通過。現在改用
   `identity.PeerInGroup`:從 `SO_PEERCRED` 取 pid/uid,讀 `/proc/<pid>/status`
   的 GID,並確認該 `/proc` 條目仍屬於 peer uid(防止 pid 重用)。新增的
   group-gated API 一律用它。
2. 會隨時間變動的信任資料,不要在 apply 當下抓一次就存成快照。`c084b71`:
   gateway 的 ssh_config 原本在 apply 時用 `ssh-keyscan` 產生
   `GlobalKnownHostsFile`,apply 之後才加入 scope 的主機一律被
   `StrictHostKeyChecking` 拒絕,而且 `ssh-keyscan` 是不經驗證就信任的 TOFU。
   現在改成用 `sss_ssh_knownhostsproxy`,每次連線時向 SSSD/FreeIPA 查主機在
   enrollment 時登記的 host key。
3. 快取裡「看起來有」不等於「現在真的能用」。`ad6d552`:apt index 仍列著
   Candidate,但它指向的 .deb 在 mirror 上已經被取代,下載會 404。現在 cache
   hit 時會先用 `apt-get install --download-only` 探測一次。
4. 長時間運作的服務要以自己的持久狀態為準,不以「這一輪外部查詢剛好回傳了
   什麼」為準。`30d6b92`:detection engine 的 refresh 原本只處理當輪 Prometheus
   還有回傳的 subject,短暫的資料缺口就讓 Alertmanager alert 自然過期;重啟後
   也沒把 SQLite 裡的 active episode 載回記憶體。現在 refresh 掃描 SQLite 中
   全部的 active episode,啟動時也會 hydrate。
5. 在 evidence 或排錯過程中,如果要「清快取、重啟、手動同步」才能讓結果正確
   (例如跑 `sss_cache`),那是 bug 的症狀。要開成 bug 追根本原因,不准只把
   workaround 寫進 evidence 就收工。`f1d1552` 的根本原因,在 2026-09-18 的
   session-store evidence 裡就已經出現過(空的 member list),當時用
   `sss_cache` 繞過去,直到 2026-09-23 新使用者在全新 topology 上被拒絕才修掉。
   SSSD 的這一類(授權與撤銷多久才在 client 生效)統一在 #291 追蹤;在它決定
   時間保證之前,`playbooks/**` 不准新增清 SSSD 快取的 workaround(`sss_cache`、
   刪 `/var/lib/sss/{db,mc}`),只有 `sssdCacheClearAllowlist` 列出的已驗證 helper
   例外(`internal/spec/sssd_cache_workaround_regression_test.go::TestRegression_SSSDCacheClearsOnlyInVettedHelpers`;
   改 `sssd.conf` 後重啟 SSSD 是設定生效的正常做法,不在檢查範圍)。
   這個 lint 讀文字:`sss_cache`、`sssctl cache-expire/cache-remove`(單行 argv list 如
   `[sssctl, cache-expire]` 也算)、shell 的 `rm`/`unlink`/`truncate`/`shred` 加上
   `/var/lib/sss/{db,mc}`,以及 `file` 模組的 `path` + `state: absent`;說明文字不算:
   YAML 的 `name:`,以及 Python 的 docstring,也就是自己單獨成為一個陳述式、結尾引號後只剩
   空白或註解的三引號字串(`pythonProseLines` 以字串狀態掃描整份檔案判斷,不是看行首)。
   賦值、當參數傳給呼叫、後面接 `.format()`/`%`、放在括號裡的三引號字串是程式碼,內容與結尾那一行
   照樣掃描;`TestSSSDPythonProseLinesMatchPythonAST` 用 Python 的 `ast` 對 `playbooks/**/*.py` 交叉檢查。
   它看不到 `find -delete`、`mv`、`os.remove`/`shutil.rmtree`、拆成多行或多個 list 項目的
   argv、由變數或 loop 組出的路徑,這些要靠 review。

6. hotfix 的「確認過的狀態」與 Play A 觀察到的來源狀態,要由**持鎖執行的程式碼**(helper 或 coordinator)在
   writer claim 之下、第一個變更之前重讀並比對,不符以 typed 文字在任何變更之前拒絕;只有 playbook 在 claim
   之前做的比對不算(class `confirmed-state-not-rechecked-under-lock`,同一個 class 出現三次:v1.85
   `wazuh-manager-upgrade` 的 coordinator `--upgrade-only-from`、v1.90 `wazuh-agent-skew` 的 helper
   `--confirmed-*`、本次 `wazuh-manager-migrate`〔PR #532 的 merge-gate P2:受支援的 manager 升級在 Play A 與
   migration claim 之間完成並釋放 A,`stop-source` 只看 running 與容量,從不看 native 版本,所以 migration
   改 restart policy、停止已升級的來源、複製與還原,並以過期的 plan 啟動 B,B 端的版本 guard 在停機與還原之後
   才拒絕〕)。**migrate 的修正**:`stop-source` 收 `--confirmed-version` 與 `--images`(Play A 記錄的
   `migrate_info.images`,`pull-images` 讀同一個字串,不各自拼),在持有 claim 的 helper 裡、寫 journal、
   `docker update --restart=no` 與 `docker stop` 之前,依序重讀並比對:`migrated-away.json`、三個容器在跑、冷備份
   容量(`du` 可能要數分鐘,所以排在身分檢查之前,讓讀到身分與動手之間的視窗最短)、三個容器各自的
   `Config.Image` 與 `Image`、A 的 native 版本(helper 自己的 `native_version()`,不是 coordinator 的
   `manager-version`:它在本次 run 持有 claim 時拒絕讀取)、host rsyslog reader;不符以
   `its state changed after the plan was shown`(單一定義 `SOURCE_CHANGED`,Play A 的 gate、runbook、spec 引用同一句)
   拒絕。守衛:`cmd/pilot/cmd/hotfix_confirmed_state_family_test.go` 對每個 `pilot hotfix` 子指令要求新的義務
   (5):拒絕文字必須出現在 claim 之下執行的程式碼(`underLock`,一個 `.py` 檔),只有 playbook 與 runbook 不算,
   `TestHotfixConfirmedStateGuardFires` 有觸發與通過案例;`internal/spec/wazuh_manager_migrate_confirmed_state_test.go`
   (參數契約、images 單一定義、claim 之下拒絕後的 rescue、Play A gate 的觸發與通過)與
   `internal/spec/testdata/wazuh_manager_migrate_test.py`(每個拒絕案例斷言沒有 `docker update`／`stop`／`start`、
   沒有 journal、policy 與 running 不變,以及通過的對照組)。掃描範圍:SA 的掃描表對 migrate 列出的 17 項狀態,本次修其中 A 側的 M1(native 版本)、M2(三個容器的 image 身分)、M3(host rsyslog reader)、M5(`migrated-away.json`)。**不在本次**:B 的「全新」、port、容量在 claim 之下重判
   (M4,後續工作,記在 spec §5 與 runbook §5.4,傷害是白白停機或 A 維持停止、要手動收尾)與其餘 P3
   (版本 `(null)` 的 agent、SIEM pin、compose 位置)。剩下的視窗:`stop-source` 的比對與第一個變更之間仍有數秒,
   docker 沒有鎖,非 pilot 的手動 `docker compose` 擋不住。

### 5.10 修 bug 時先掃同類;會在新程式碼重犯的,做成全 repo 檢查

回顧 70 個 fix 時最重要的發現:好幾類 bug 修過之後,又在**新寫的程式碼**裡重犯,
原因都是當初只修了發現的那一處。

| 同類 bug | 第一次修 | 第二次修 | 為什麼重犯 |
|---|---|---|---|
| play `vars:` 蓋掉 inventory 的值(§4.5 第 3 點) | `360c6f2`(09-11,2 支 playbook) | `81f7090`(09-15) | 只有鎖住單一 playbook 的測試;09-14 新增的 `pilot-access-gateway-apply.yml` 照舊寫法 |
| 同一支 task 檔 include 兩次,fact 殘留(§4.5 第 2 點) | `6a32a00`(08-28) | `5b735ee`(09-23) | 沒有規則;09-14 新增的 apt framework 又踩到 |
| `dig` 的錯誤診斷被當成 DNS 紀錄 | `131ae5a`(08-25,依猜測加 rc 檢查) | `0bb39cc`(08-31,同一個檔案) | 第一次修沒有先擷取真實輸出:`dig` 出錯時 rc 也是 0 |
| validator 要求目標已在 roster 的 `hosts:` 裡 | grants 的版本 | `687205f` | 新增 auth_policies validator 時照抄舊寫法 |
| `/bin/sh` 下的 `pipefail`(§4.5 第 7 點) | `869f164`(09-13) | 2026-09-24 全 repo 掃描再修 5 處 | 只修了發現的那一個 task |

對照組:`always` tag 這類 bug 在 09-07 寫進 §4.4、並有全 repo lint 之後,最近
20 個 fix 裡就沒有再出現。

規則:

1. 修一個 bug 時,先用 `git grep` 找出同樣寫法在全 repo 的其他出現處並一起修;
   commit message 寫出搜尋範圍與結果(例如「掃過 `playbooks/**`,另有 N 處,
   一併修正」)。
2. 如果這類 bug 會在**新寫的**程式碼裡再犯(某種 Ansible 寫法、共用 helper 的
   誤用、某種 validator 形狀),就加一個**全 repo** 的 lint/regression test,
   不要只加鎖住單一檔案的測試。範本:
   `internal/spec/always_tag_prerequisite_regression_test.go`、
   `internal/spec/shell_pipefail_regression_test.go`。新 lint 要先對修正前的程式碼
   跑一次,確認它真的抓得到(§5.7 第 1 點)。
3. 第一次修如果是依據「猜測的輸出格式」,就等於還沒修;依 §5.6 先擷取真實輸出。

### 5.11 路徑在入口處轉成絕對路徑一次,不要讓不同執行環境各自解析

7 個 fix 都是「在開發機上正常,到 pilot-cli 容器、全新 runtime 或換個工作目錄
就壞」:

- 路徑被接兩次:`a0a8375`(`--dir` 的預設值已經接過 dir,validator 和實際載入
  又各接一次,變成 `dir/dir/inventory.yml`)、`db36b85`
  (`.vault/.vault/main.yaml`)。
- 相對路徑的基準不同:`0174f81`(Ansible 的 `lookup('file', ...)` 相對的是
  playbook 所在目錄,不是 repo root 或 cwd)、`eaab7bd`(`--sandbox` 只複製
  playbook 本身,同目錄的 `include_tasks`/template 全部找不到)。
- `~` 沒被展開:`6eff4bf`(參數沒經過 shell,`@~/.vault/main.yaml` 的 `~` 在
  容器裡變成 `/root`)。
- 以為目錄存在、路徑夠短:`b7b2ecb`(全新容器裡沒有 ControlPath 目錄,
  UNREACHABLE 又被 `no_log` 藏成看不懂的訊息)、`f469407`(ControlPath 超過
  Unix socket 的 108 bytes 上限)、`374780b`(`ansible.builtin.tempfile` 不會
  建立上層目錄)。

規則:

1. 使用者或設定檔給的路徑,在 CLI 入口處**只正規化一次**(展開 `~`、轉成絕對
   路徑、canonicalize),之後一律傳絕對路徑。預設值、validator、實際載入不准
   各自再 join 一次。
2. 傳給 Ansible 的檔案路徑一律用絕對路徑。playbook 不准用 repo-relative 的預設值
   去 `lookup('file')`;沒有值就明確跳過(`0174f81` 的作法)。
3. 會在 pilot-cli image 或 `docker run --rm` 這類全新 runtime 執行的指令,要在
   那個環境實際跑過一次,不能只在開發機驗證。需要的目錄(ControlPath、
   tempfile 的上層目錄)由程式自己建立。
4. 用路徑組 Unix socket 時要算 108 bytes 上限(`f469407` 改成
   `/tmp/pilot-<scope>-%C`)。
5. 檔案鎖要鎖「實際會被改的那個檔案」,不是呼叫者給的路徑寫法。名冊寫入一律先
   `lockRosterFile(path)`(`internal/inventory/roster_lock.go`):它用
   `secretpath.Canonical` 解析 symlink 鏈,在真實檔案旁取 migrate 與 remove 兩組
   sidecar lock,之後只讀、只判斷、只寫 `lk.target`(symlink 保留為 link)。名冊另有 hard link
   (`Nlink>1`)時,sidecar 之後還要以 `openRosterForWrite` 開啟名冊本身並對那個 inode
   `flock(LOCK_EX)`(`rosterLock.identity`,`release` 時關閉):sidecar 以路徑命名,同一個 inode 的兩個
   hard link 名稱各有自己的 sidecar,只有 inode 上的鎖能讓兩邊互斥;被持有回傳 `ErrMutationLocked`,
   其他失敗回傳 `ErrRosterLockFile`(fail closed)。只有一個名字的名冊不取 inode 鎖(名字就是它的身分,
   rename 會換 inode;名冊本身不能 flock 的檔案系統也照常靠 sidecar 運作);取鎖時只有一個名字、
   之後才多出 hard link 的名冊,寫入時以 `ErrMutationLocked` 拒絕(重試即可)。
   `inventory.RosterFileKey` 是「哪個檔案」的唯一判斷:一個名字的檔案是它的 canonical path,有 hard link
   的一般檔案是 `inode:<dev>:<ino>`;鎖、`RosterJournal`(記錄與 `ErrRosterJournalBusy`)、apply rollback
   的分組與 `rosterCandidates` 的去重都用它,不准各自再算一套(§5.7)。這個鎖
   不可重入:已持有 lock 的函式要把 `*rosterLock` 傳給 `*Locked` helper,不准再呼叫
   另一個會取鎖的 writer。PR #148 review:同步經 symlink 寫入真實檔案,鎖卻取在
   symlink 的路徑上,`pilot roster remove-*` 以真實路徑持有的鎖擋不住它;同一類問題
   遍及所有名冊 writer(各自鎖自己拿到的路徑、migrate 與 remove 互不排斥、十幾個
   writer 完全沒鎖)。
   - 建立任何 lock 檔之前,`lockRosterFile` 先用 writer 自己的判斷(`checkRosterWritable`,即
     `openRosterForWrite`)確認這個使用者能寫名冊:不能寫的回傳 `ErrRosterNotWritable`,不建立 lock 檔,
     所以只有能寫名冊的人會留下 lock 檔。PR #148 review(P2-1):lock 檔原本一律 `0600`、而且在檢查名冊
     之前就建立,同 group 第一個寫入 `0660` 名冊的人會把其他成員鎖在外面,只能讀名冊的人失敗後留下的
     lock 檔也會把擁有者鎖在外面。取鎖順序與取鎖後重新 resolve 不變,`writeLockedRoster` 在鎖內仍會再判斷
     一次;失敗後**不刪** lock 檔(刪掉別人正 flock 的檔案會讓第三者鎖到同名的新檔案,互斥失效)。
     `ProbeRosterWrite` 照同樣順序檢查(先名冊、再 lock 檔,名冊有其他 hard link 時最後對它的 inode 短暫取
     shared flock)。dry-run 的 `MigrateRosterFile` 不取鎖
     (`planRosterMigration` 只算結果),只能讀的名冊也能預覽。
   - lock 檔的權限:以 `O_EXCL` 建立,才知道是不是這次建的;`keepOwner` 之後,這次建的設成 `0600`,
     名冊的 group 能讀或寫時加 group 讀,other 能讀或寫、名冊帶 access ACL,或 lock 檔擁有者不是名冊擁有者
     時加 other 讀(名冊還不存在時看誰能在目錄裡建立它:目錄的 w 位元);這個使用者擁有(root 則任何)的
     既有 lock 檔只補上缺的讀取位元,舊版留下的 `0600` 因此會被修好。lock 檔只記錄 pid,flock 只需要讀取權
     (唯讀開啟的 fallback 早就存在)
     (`internal/inventory/roster_lock_mode_test.go::TestRosterLockFilesLetTheRostersWritersIn`、
     `roster_root_users_test.go::TestRosterWritersSharingAGroupDoNotLockEachOtherOut` 以兩個同 group 的
     使用者實際驗證)。
   - lock 檔本身不跟隨 symlink:以 `O_NOFOLLOW|O_NONBLOCK` 開啟(FIFO 不會卡住
     open),必須是只有一個名字的一般檔案,chown 一律對 fd 做(以 root 執行時,跟隨
     symlink 會截斷並 chown 別的檔案);只能讀的既有 lock 檔照樣可以 flock(例如舊版
     root 留下的,或在唯讀檔案系統上:`EROFS` 跟 `EACCES` 一樣改以唯讀開啟),完全打不開時回傳 `ErrRosterLockFile`
     並說明要修什麼,跟「被持有」(`ErrMutationLocked`)分開。lock 檔的 open/fstat/flock 失敗只要不是「被持有」
     (EWOULDBLOCK),不論原因(symlink、目錄、FIFO、`EROFS`、`EIO`、`ENOSPC`、`ENOLCK`…)一律回傳包著原因的
     `ErrRosterLockFile`,writer 與 probe 一致,`pilot edit` 的 vault 存檔因此會拒絕,而不是存了 vault、名冊留在舊密碼
     (`roster_lock_mode_test.go::TestRosterLockFileFailuresAreErrRosterLockFile`)。罕見的檔案系統錯誤以
     `inventory.InjectFileFault`(`fileFault`,只給測試用;lock 檔與名冊的 open、flock、路徑解析的故障注入點,
     package 內外的測試共用)模擬。它不是 package 唯一的測試接縫:其他只給測試用的 package 變數各管一件事
     (`createRosterTemp`、`fchownRosterTemp`、`renameRosterTemp`、`fallocateRoster`、`writeRosterAt`、
     `lockContentionWait`、`afterRosterLockHook`、`afterRosterAdminLookHook`)。不需要寫入的情況(schema 已是最新、沒有缺的 host)不取鎖。
     lock 被持有時 `flockMutationLock` 以短暫 backoff 重試最多 `lockContentionWait`(250ms)才回傳
     `ErrMutationLocked`,讓 plan 探測時一瞬間的 shared flock 不會害 writer 失敗
     (`internal/inventory/roster_lock_file_test.go::TestRosterLockContentionIsBriefAndBounded`)。
   - 持有鎖之後一律用 `writeLockedRoster`(`internal/inventory/roster_write.go`,名冊寫入
     primitive 的唯一位置)寫,寫法只有一套:先以不截斷的方式開啟名冊寫入(`openRosterForWrite`,
     「哪些名冊拒寫」只在這裡決定,拒絕一律包 `ErrRosterNotWritable`:workspace 不准用的路徑、這個使用者
     不能寫(`0400`,root 除外)、symlink、不是一般檔案);通常以同目錄暫存檔(`.<名冊>.pilot-tmp-*`)
     設好原本的權限與擁有者後 rename 取代,不取鎖的讀者(同步的預查、唯讀指令、playbook)不會讀到
     寫到一半的檔案;暫存檔依序 fchown → fchmod → 比對延伸屬性,之後才寫入內容並 sync。名冊另有 hard link、
     帶 POSIX ACL、這個使用者不能在目錄建暫存檔(EACCES/EPERM)、暫存檔給不了原本的擁有者(非 root 寫別人的
     名冊),或暫存檔與名冊的延伸屬性(經 fd 的 `Flistxattr`/`Fgetxattr` 比對完整 name→value,在 chmod 之後
     才比,ACL mask 已定;略過 `security.ima`/`security.evm`;沒有 xattr 支援的檔案系統兩邊都視為沒有)不同時
     (`errRosterAttrsDiffer`:目錄的 default ACL 被暫存檔繼承會讓更多人讀得到名冊,換名也會丟掉名冊的
     SELinux label 或 `user.*` 屬性,PR #148 review P2-3)改為原地覆寫,inode、擁有者、link、ACL 與延伸屬性
     都不變。換名(`renameRosterTemp`)回傳 `EBUSY`(單一檔案的 bind mount,pilot-cli 的 `docker run -v`)、
     `EXDEV`、`EPERM`、`EACCES` 時也改為經已開啟的 fd 原地覆寫(PR #148 review P2-2:main 原本就原地覆寫,
     #148 一度讓每個 writer 在 bind mount 上失敗);其他換名錯誤寫入失敗、名冊不變。原地覆寫會變大時先
     `fallocate(FALLOC_FL_KEEP_SIZE)` 預留空間(不用 mode 0:那會先把檔案補上 NUL、讀者看得到,pilot 中途死掉
     還會留著),`ENOSPC`/`EDQUOT` 在改動任何 byte 之前失敗,`EOPNOTSUPP`/`ENOSYS` 直接寫;之後才失敗的錯誤
     會說名冊可能只寫了一部分,不准再說「original untouched」。
     暫存檔因其他原因建不出來(ENOSPC、EDQUOT、EMFILE)時寫入失敗、名冊不變,不改走原地覆寫
     (`internal/inventory/roster_lock_test.go::TestWriteLockedRosterFallsBackInPlaceOnlyOnPermission`、
     `roster_write_test.go::TestWriteLockedRosterWritesInPlaceWhenTheRenameIsRefused`、
     `::TestWriteLockedRosterKeepsTheRostersExtendedAttributes`、`::TestWriteRosterInPlaceReservesRoomFirst`、
     root 才能跑的 `roster_root_mount_test.go::TestRosterSyncThroughASingleFileBindMount` 實際 bind mount)。
     所有名冊 byte 的寫入(換名、原地覆寫、新建)都只在 `writeLockedRoster` 裡發生。寫入失敗時只有原地覆寫
     寫到一半可能改到名冊,錯誤包 `errRosterPartlyWritten`——這是「可能寫到一半」唯一的訊號,journal 據此記成
     `Failed`(§5.14 第 7 點);其他失敗名冊不變。schema 升級在建立備份之前以 `checkLockedRosterWritable` 在鎖內
     再確認一次能寫(`lockRosterFile` 取鎖前已擋過:不留 lock 檔、不留備份、不回報 rollback),寫入失敗時只在
     `errRosterPartlyWritten` 時經 `writeLockedRoster` 寫回原內容(journal 一樣記下這次 rollback),其他失敗回報
     「left unchanged」(`internal/inventory/roster_migrate_file_test.go::TestMigrateRosterFileRollsBackOnlyAWriteThatChangedTheRoster`、
     `roster_journal_test.go::TestRosterJournalRecordsAMigrationsPartWayRollback`)。新名冊 `0600`,root 執行時
     擁有者跟目錄相同,migration 的備份給名冊的擁有者;取得鎖之後清掉超過兩分鐘的殘留暫存檔。加密名冊解密後的
     明文放在 `secretpath.PrivateTempDir` 建的 `0700` 私有目錄(`pilot-roster-decrypt-<pid>-*`),清理時整個目錄
     刪掉,pilot 在清理前被殺掉留下的目錄由下一次建立時清掉(§5.14 第 5 點);writer 的暫存檔清理只掃那個目錄、
     不掃整個 `$TMPDIR`。`PrivateTempDir` 涵蓋 plan 的暫存 workspace、試做名冊寫入的副本、加密名冊解密後的明文;
     schema migration 的明文候選檔不在其中,仍是名冊旁的 `0600` 暫存檔(`.<名冊>.pilot-tmp-*`),被殺掉留下的
     由 `sweepRosterTemps` 在下一次取得該名冊的鎖時清掉(只清超過兩分鐘的)。admin 密碼同步只改「整個值都在那一行」的 scalar(`scalarOnItsLine`:把那行剩下的
     文字單獨 parse 必須得到同值同 tag),跨行的加引號或 plain 密碼一律拒絕,否則舊密碼的下半段會以註解留在檔案裡。
     有 hard link 的名冊一律原地覆寫,所有名字都看到新內容,且所有名字共用同一把 inode 鎖
     (`internal/inventory/roster_lock_hardlink_test.go::TestHardLinkedRosterNamesShareOneLock`、
     `::TestPreparedAdminSyncHoldsEveryNameOfAHardLinkedRoster`、`::TestRosterInodeLockOnlyWhenTheRosterHasAnotherName`;
     PR #148 review:鎖只以路徑命名時,經另一個 hard link 名稱的 writer 能在 Prepare 與 Commit 之間寫入而被蓋掉)。
     已知限制:名冊以單一檔案 bind mount 進容器時,lock 檔建在容器裡那個
     目錄,容器內與主機上的 pilot 不互斥(要共用鎖就 mount 整個目錄)。
     預查讀到空檔時改在鎖內重讀(空不空依預查讀到的內容判斷,不再讀第二次)。
     `TestRosterWritersRefuseALockedRoster` 對每個 writer 驗證這套寫法(唯讀時回傳 `ErrRosterNotWritable`、
     不建立 lock 檔、旁邊不留任何檔案、錯誤不提 rollback,root 則寫入並保留 `0400`;hard link、殘留暫存檔、
     root 時保留擁有者)。
   - 要跟其他檔案一起改的名冊寫入分成兩步:`inventory.PrepareRosterAdminSync` 在鎖內決定要寫的
     內容並**持有鎖**,`Commit` 寫入後放鎖、`Release` 只放鎖(`SyncRosterAdminPassword` 就是
     Prepare + Commit)。Prepare 在鎖內呼叫 `checkLockedRosterWritable`(同一個 `checkRosterWritable`/`openRosterForWrite`
     判斷,另外要求名冊仍在),`writeLockedRoster` 會拒絕的名冊在這裡就拒絕;只有執行時才會發生的 I/O 錯誤(寫暫存檔時磁碟滿、rename 失敗)留到 Commit。
     `pilot edit` 存 `.vault/main.yaml` 時先 Prepare 每一份要跟著改的名冊,任何一份被持有、lock 檔
     不能用或名冊不能寫就全部 Release、整次存檔拒絕(vault 也不寫),否則寫 vault 再 Commit:先存
     vault 會讓名冊留在舊密碼,而之後再存不會補同步。plan 在暫存複本(永遠可寫、沒人鎖)上執行,另以
     `inventory.ProbeRosterWrite`(跟 `lockRosterFile` 同順序:先 `checkRosterWritable`、再檢查 lock 檔,不建立 lock 檔)檢查真實名冊,
     apply 會被拒絕時 plan 也失敗(`cmd/pilot/cmd/edit_vault_save_parity_test.go::TestVaultSaveRosterSyncParity`)。
     Prepare 讀取與判斷時的錯誤(加密檔或 inline `!vault`、讀不到或不是合法 YAML、alias、flow mapping、
     多行 scalar、改寫後自我檢查失敗)都包 `ErrRosterNeedsHandEdit`,只有這些讓存檔照常進行並列為「未同步」;
     其他任何錯誤(已分類或沒分類)都經 `rosterRefusal` 拒絕存檔(fail closed),plan 的探測解析不到真實名冊
     也一樣(`internal/inventory/roster_refusal_matrix_test.go::TestRosterRefusalsAgreeAcrossPrepareProbeAndWriter`、
     `cmd/pilot/cmd/edit_vault_save_refusal_matrix_test.go::TestVaultSaveRefusesEveryRosterWriteRefusal`,
     每個拒絕原因 × 四個入口)。每一行提示依它談的那個值判斷:「請加引號」看新存的值,「pilot 不知道舊密碼」
     看舊值(inline `!vault`、模板、沒加引號、list/mapping)(`edit_vault_value_kinds_test.go::TestVaultSaveLineForEveryValueKindPair`),
     deploy preflight 對 inline `!vault` 也列出無法比對的名冊。
     暫存複本只有 `group_vars/`、`host_vars/` 最上層的檔案,plan 從真實 workspace 讀子目錄裡 vars 檔的
     `freeipa_roster_file`,跟 apply 看到同一組名冊
     (`cmd/pilot/cmd/edit_tui_vault_roster_scope_test.go::TestEditPlanAndApplyAgreeOnNestedVarsRosterReferences`)。
   - package 以外寫名冊的地方也要經過這個鎖:`pilot edit` apply 失敗的 rollback 用
     `inventory.RestoreRosterFile`/`RemoveRosterFile`,只還原這個 session 自己的寫入蓋掉的內容
     (`inventory.RosterJournal` 在 `writeLockedRoster` 記下的紀錄,見 §5.14 第 7 點),且只在名冊仍是
     這個 session 最後寫入的內容時才還原,否則留下並在錯誤裡列出路徑與原因(`cmd/pilot/cmd/edit_tui_vault_roster_scope_test.go::TestEditApplyRollbackLeavesARosterAnotherProcessTouched`);
     `pilot edit` 對 workspace 名冊(`rosterCandidates`:預設 `.vault/ipa-identity.yaml` 與每個
     `freeipa_roster_file` 指到的檔案)執行 `ansible-vault edit` 時以 `inventory.HoldRosterLock` 持有鎖
     (`edit_tui_vault_roster_lock_test.go::TestAnsibleVaultEditHoldsTheRosterLock`);不是名冊的加密檔
     (`keycloak.yaml` 等)不取鎖、不留 lock 檔(`edit_tui_vault_lock_scope_test.go::TestAnsibleVaultEditLocksOnlyRosters`)。
     `ansible-vault edit` 的鎖只在 editor 執行期間持有(`rosterEditCommand.Run`),
     自動化丟掉這個指令時不會留下鎖(`::TestEditApplyLeavesNoRosterLockAfterAnEncryptedFileStep`)。
     rollback 對同一個檔案的多個名字(symlink 或 hard link,以 `inventory.RosterFileKey` 分組)只還原一次,
     已回到原內容的算完成,這個 session
     沒寫過、被別人改過的名冊不算失敗(`edit_tui_vault_roster_scope_test.go::TestEditApplyRollbackRestoresARosterWithTwoNames`、
     `::TestEditApplyRollbackRestoresARosterWithTwoHardLinkedNames`、
     `::TestEditApplyRollbackKeepsARosterTheSessionNeverWrote`)。plan 的暫存複本保留 `.vault/` 名字之間的別名
     結構(指向同一個檔案的 symlink、鏈、指向 workspace 外的 link、hard link 在複本裡是指向同一個一般檔案的
     相對 symlink,不離開複本),所以 plan 與 apply 的 `AffectedFiles`、diff、warnings 一致
     (`cmd/pilot/cmd/edit_plan_alias_parity_test.go::TestEditPlanMatchesApplyForAliasedVaultFiles`)。
   - 名冊被持有、lock 檔不能用或名冊不能寫(`ErrRosterNotWritable`)時,`pilot edit` 在終端機顯示 banner、不結束 session;
     自動化則讓那一步失敗(錯誤列出名冊路徑與原因):MCP apply 整個 rollback 並回傳錯誤而不是
     "applied",`--actions` 停在那一步、保留之前的步驟(不 rollback)——banner 只是給人看的,
     不能讓自動化把沒寫入當成功(§5.8)。`editAgentSession.Run` 回傳
     `(editRunResult{Warnings}, error)`,失敗時也帶 warnings,呼叫端不能漏掉:`--actions`
     印到 stderr(`warning: …`),plan/apply 放進結果。
   - plan 與 MCP apply 只寫 session 自己的 `.vault/` 檔案(`editWriteScope`):plan 的複本沒有、
     apply 的 rollback 也還原不了其他檔案。`mutateRosterSource` 在 plan/apply 下對 `.vault/` 以外的
     名冊先在暫存目錄的副本上執行那次寫入(`simulateRosterWrite`,真實檔案只讀、不留 lock 檔):副本會
     被改動才回傳 `errRosterOutsideEditScope`(經 `rosterBusyBanner` 讓那一步失敗),不需要寫入就照常
     通過、回傳模擬的結果(`cmd/pilot/cmd/edit_write_scope_test.go::TestEditPlanAndApplyAcceptAnExternalRosterThatNeedsNoWrite`)。
     為此每個寫入 closure 都以參數接收要寫的路徑,且參數名必須遮蔽被檢查的路徑變數,寫入不會碰到外層
     的真實路徑(`TestConfigSecretPaths_AllRosterSourceWritesCarryWorkspace` 檢查)。終端機與 `--actions` 不受限。
     「session 自己的 `.vault/` 檔案」以 `vaultSpelling` 判斷:名稱在 `.vault/` 裡,或是從別處指進 `.vault/` 的
     symlink。plan 裡的 `freeipa_roster_file` 不論相對或絕對,都相對於真實 workspace 解讀(`rosterWritePath`),
     `.vault/` 檔案對應到複本、其他檔案用真實檔案(只讀或在副本上試做);plan 的錯誤、warnings 與檢查結果
     的路徑對應回真實 workspace(`cmd/pilot/cmd/edit_roster_ref_matrix_test.go::TestEnableNFSRosterRefMatrix`、
     `::TestVaultRotationRosterRefMatrix`,寫法 × 名冊狀態 × 四個入口)。plan 的暫存 workspace 與試做用的副本
     含 secret,跟加密名冊解密後的明文一樣以 `secretpath.PrivateTempDir`(cmd 裡的 `privateTempDir`;`<prefix>-<pid>-*`、`0700`)
     建立,下次建立時清掉這個使用者已結束 pilot 留下的(§5.14 第 5 點,「已結束」以持有的 flock 判斷、不看 pid;`cmd/pilot/cmd/private_temp_dir_test.go`、
     `internal/inventory/roster_lock_test.go::TestDecryptedScratchFileSweepsWhatADeadPilotLeft`)。`hosts.yml` 裡指到真實 workspace `.vault/` 的絕對路徑,在 plan 的複本上
     由 `r.rosterWritePath` 對應到複本,寫進 `hosts.yml` 的路徑由 `r.recordedPath` 決定(plan 記錄
     真實路徑);`edit_tui*.go` 不准直接 `resolveRosterPath(`/`filepath.Abs(filepath.Join(dir`
     (`cmd/pilot/cmd/edit_write_scope_test.go::TestEditorResolvesRosterReferencesThroughItsScope`、
     `::TestEditPlanAndApplyRefuseAnExternalRosterWrite`、`::TestEditPlanEnablingNFSLeavesRealRostersAlone`)。
     兩者都經過 `rosterBusyBanner`,它把拒絕記在 router 上,driver 每一步檢查
     (`edit_tui_vault_roster_lock_test.go::TestEditApplyFailsOnABusyRoster`、
     `::TestApplyHandler_BusyRosterIsAnErrorNotApplied`、`::TestEditTUIBusyRosterKeepsTheSessionOpen`);
     `edit_tui_roster_busy_guard_test.go::TestRegression_EditRosterWritesReportABusyRoster`
     對 `cmd/pilot/cmd` 每一個 `mutateRosterSource(Value)` 找出它綁定的 error(if-init、
     `x, err :=`、`err =`),要求同一個函式在下一個名冊寫入綁定同名變數之前把它傳給
     `rosterBusyBanner`,否則要在 `busyReportExemptions` 以「函式|inventory API」(或 deploy、
     inventory generate 的檔名)登記理由;丟掉、`_` 或直接 return 結果一律失敗。
     `::TestRegression_BusyRosterErrorsGoThroughRosterBusyBanner` 禁止其他函式自行處理這兩個
     錯誤(只豁免 rollback)。
   `internal/inventory/roster_lock_guard_test.go::TestRegression_RosterWritersLockCanonicalTarget`
   對 `internal/inventory` 鎖住:`acquireMutationLock` 只能出現在 `roster_lock.go`;`rosterLock` 只能在
   `roster_lock.go` 建立;會寫檔或刪檔(含 `os.OpenFile`/`openLockFile` 寫入／建立、`os.Create`、
   `os.Rename`/`renameRosterTemp`、`os.Remove`/`os.RemoveAll`)的函式與 method 必須呼叫
   `lockRosterFile` 或接收 `*rosterLock`,並寫該 lock 的 target 或由它衍生的路徑(`a, err := f(<衍生>)`
   的第一個結果也算;只豁免寫入 primitive、lock 檔本身、vault 檔與 freeipa-dns/internal-endpoints manifest,
   以及只刪自己檔案的 `sweepRosterTemps`、`decryptedScratchFile`);`RemoveRosterFile` 因此刪 `lk.target`
   而不是 `lk.path`(經 symlink 時原本刪掉的是 link);`renameRosterTemp` 跟 `os.Rename` 一樣只能出現在
   `roster_write.go`;持有
   lock 的函式不准再走到另一個 `lockRosterFile`;接收者持有 `*rosterLock` 的 method(例如
   `PreparedRosterAdminSync.Commit`)視同持有鎖。`TestRosterWritersRefuseALockedRoster`
   對每一個 exported 名冊 writer 實際驗證(新增 writer 沒有對應 case 就 fail)。
   需要 root 的擁有者測試以 `requireRoot` 標記:一般使用者執行時 skip,
   `make root-test` 以使用者身分編譯、經 `sudo -n` 以 root 執行並設
   `PILOT_REQUIRE_ROOT_TESTS=1`(skip 變 fail),CI 的 "Root-only ownership tests" job 跑這個
   target;`cmd/pilot/cmd/root_test_consistency_test.go::TestRootOnlyTestsRunInCI` 鎖住
   Makefile 的 `ROOT_TESTS` 等於所有會走到 `requireRoot` 的測試、CI 確實執行它。
   `image` job(發佈 `:sha-` image,`promote` 再把 `:latest` 指向它)的 `needs` 必須包含這個
   job 與其餘每一個驗證 job——否則 main push 在 root 測試紅燈時仍會發佈 image、移動 `latest`;
   `cmd/pilot/cmd/ci_needs_test.go::TestCIImageWaitsForEveryValidationJob` 依 `promote`/`image`
   的角色(不寫死 job 名稱)對 `needs` 做遞移檢查,新增 job 漏接也會 fail(也擋下驗證 job 的
   `if:`/`continue-on-error`)。
6. 解析成 `yaml.Node` 的文件(名冊、vault)在任何走訪之前只驗證一次 alias 圖:`inventory.parseYAMLDocument`
   = `yaml.Unmarshal` 進 Node + `checkAliasGraph`(線性 DFS,只拒絕真正的環;菱形、共用 anchor 合法)。
   原因:解進 `yaml.Node` 不展開 alias,yaml.v3 的 "anchor contains itself"/"excessive aliasing" 檢查
   從不執行,`freeipa: &f {<<: *f}` 讓 merge key 走訪遞迴到 stack overflow(fatal,`recover` 接不到),
   而無環但每層 merge 兩次的 40 層 fan-out 需要 2^40 步(PR #148 round 11)。走訪 alias/merge 的函式
   (`mappingValue` 等)不准自己 `yaml.Unmarshal`(`TestAliasWalkersNeverParseYAMLThemselves`),
   `mappingValue` 另帶 visited 集合,即使呼叫端漏掉驗證也只走訪每個 mapping 一次。循環的名冊在每個入口
   (終端機、`--actions`、plan、apply)都是同一種「未同步、請手動修改」的回報(`ErrRosterNeedsHandEdit`),
   不拒絕存檔,preflight 跟無效 YAML 一樣略過;循環的 vault 讀起來就是沒有密碼。會因輸入而 stack overflow 或卡住的
   測試一律在子行程(重新執行測試 binary + timeout)跑,不能讓失敗的一次拖垮整個 package。
7. 外部輸入決定寫入路徑時,先用目標服務自己的解析語意把它濾成單一路徑元件,再用真實服務做反向測試。
   issue #363:log-server 的 rsyslog 路徑 template 寫 `%HOSTNAME%`,這個值取自 sender 的訊息,沒有 option 時
   rsyslog 原樣接進路徑。Ubuntu 24.04.4(rsyslog 8.2312.0,AppArmor enforce,rsyslogd 降權成 `syslog`)實測:
   RFC 5424 的 HOSTNAME 為 `..` 時,`local6` 訊息寫到 `/var/log/audit.log`,`auth` 訊息寫進這台自己的
   `/var/log/auth.log`(`syslog:adm 640`);`a/../../x` 走出落地根目錄;沒有 tag 的 RFC 3164 裸訊息(hostname 之後
   什麼都沒有)跳過 hostname 檢查,`..` 一樣逃出;`.` 與空名稱寫到根目錄本身;`../../tmp` 被擋下的是 AppArmor,
   不是 rsyslog,而且被拒的那次寫入讓同一條 TCP 連線上的下一則合法訊息一起遺失。
   - 過濾用服務自己的機制,不自己寫 regex 去猜它怎麼解析:三個路徑 template 都寫
     `%HOSTNAME:::secpath-replace%`(`/` 換成 `_`,`.` 換成 `_`,`..` 換成 `_.`,每個來源恰好是根目錄底下一層)。
     **只用這一個 option**:8.2312 併用時有 bug(`lowercase,secpath-replace` 把 `a//b` 變成 `a_/b`,又是兩層),
     `secpath-drop` 把 `a//b` 併成 `ab`,不同來源共用一個目錄。合法名稱(`host1.example.com`、
     `HOST2.EXAMPLE.COM`、`-`)的路徑不變,改名只影響惡意輸入。
   - 讀這個路徑字串的地方一起改(§5.7):spec row 用 sed 從接收設定讀根目錄(`log-server.md` C6、C7、C8、C12、C13,
     `log-shipping.md` C3)、rescue 解析還原後接收設定的 Python(還原的可能是修正前的檔案,兩種拼法都要認,
     其他拼法 fail closed)、測試裡手寫的 template 複本。`TestRegression_SiemRootReadersAgree` 鎖住所有 row 讀同一個 sed
     並對真實的 template 行驗證;測試 fixture 改由 `siemReceiverTemplate` 從 playbook 取出 template 行,不再手抄。
   - 反向測試要對真的服務做,不只比對文字:把 `..`、`.`、空名稱、`a/../../x`、`../../log/…`、RFC 3164 裸訊息、
     auth facility 送進真的 rsyslogd 跑 production 的 Step 3(Ansible 渲染),從檔案系統讀每一行落在哪
     (`TestRegression_LogServerReceiverKeepsHostnamePathsUnderTheRoot`)。**oracle 要求訊息落在根目錄底下恰好一層**:
     只檢查「根目錄外沒有新檔案」,服務什麼都沒收到時也會通過。同一組 frame 對舊寫法必須逐個逃出,證明 oracle 看得到
     缺陷;spec row(C13)用同樣的判斷,rsyslog 停掉或沒有寫入時回 1。
   - 全 repo lint:`internal/spec/rsyslog_dynafile_secpath_regression_test.go::TestRegression_RsyslogDynaFilePathsAreSecpathReplaced`
     對 `playbooks/**` 每個被 `dynaFile=`(含舊式 `$template` 加 `?Name`)引用的 template,要求路徑裡每個 `%property%`
     的 option 恰好是 `secpath-replace`(list 型 template 要求 `securePath="replace"`)。它讀文字:Jinja 組出來的
     template、`omfile file=` 的靜態路徑、`playbooks/**` 以外的 include 看不到;`TestRsyslogDynaFileLintCases`
     給通過與觸發兩種案例。對修正前的程式碼跑,會指名 `SiemAuditPath`、`SiemAuthPath`、`SiemWazuhPath`。
   - 已知限制:`.` 開頭的名稱(`.hidden`)會建出隱藏目錄,logrotate 的 `*/*.log` 不會輪替;修正不會移除修正前已經
     寫到根目錄外的檔案(`/var/log/audit.log` 等),要操作者自己檢查。

### 5.12 每個 gate、matcher、`changed_when` 都要證明它會觸發

8 個 fix 是「檢查從一開始就比對不到任何東西」,等於沒有檢查,結果永遠 PASS 或
永遠 `ok`:

- `3b4ef4d`:比對的 FreeIPA 屬性名稱(`managedby_service:` 等)在真實的
  `ipa host-show --all --raw` 輸出裡根本不存在,HD11/HD12 gate 永遠關閉;用
  `^`/`(?m)$` 錨定的 regex 碰上 `debug` 印出的字面 `\n`,永遠比對不到。
- `3f29243`:Verify 送出 `host_dns`/`hbac_references`/`sudo_references` 查詢,
  playbook 卻從沒處理,HD10/HD11 永遠 pass。
- `b2425e0`:`changed_when` 比對的 "Added policy" 等字串不存在,真的變更永遠
  回報 `ok`。
- `6a32a00`:`failed_when` 比對不含空白的 `"resultType":"vector"`,真實的
  `json.dumps` 輸出從不這樣印。
- `869f164`:`/bin/sh` 下 `pipefail` 沒有生效(§4.5 第 7 點)。
- `374780b`:`include_tasks` 的 `tags:` 沒傳下去,`--tags C1` 時什麼都沒裝也
  不報錯(§4.5 第 8 點);`apt-cache policy pkg1 pkg2` 對完全不認識的套件直接
  略過不印,聯合查詢時誤判「有 candidate」。
- `131ae5a`/`0bb39cc`:`dig` 的錯誤診斷被當成 DNS 紀錄。

§5.6 規定 fixture 要來自真實擷取;這裡再加四條:

1. 新增或修改任何 gate、matcher、`failed_when`、`changed_when`、verify regex 時,
   regression test 要**同時**有「應該通過」和「應該觸發」兩種案例,兩者都用
   真實擷取的輸出。只有一種案例的測試證明不了什麼。
2. 對 vm-target 實跑時,只要能製造出 gate 要擋的狀態,就讓每個新 gate 真的
   觸發一次,確認它會 fail,不是只看到它 PASS。
3. 送出去的查詢或參數,要確認接收端真的有處理(`3f29243`)。接收端沒有對應
   分支時要 fail,不能回傳空結果。
4. verify 讀 row 自己印出的結果(`cmd; echo $?`、`cmd && echo 0 || echo 1` 印出的
   整數)時,只從 stdout 讀,而且每條 runner 路徑讀法相同:同一份結果在 local、
   one-line、per-host 路徑上的數值 verdict 必須相同。issue #332:`pilot verify --local`
   把 stdout 和 stderr 合在一起找這個整數,工具不存在時 shell 的 `not found` 混在
   裡面,整數讀不到,就退回 `&& echo 0 || echo 1` 永遠為 0 的程序 rc,缺工具的 row
   一律 PASS;現在 local 路徑跟 inventory 路徑一樣只從 stdout 讀
   (`internal/tools/verify_local_missing_tool_test.go`)。仍未解決(#385):stdout 在整數
   之前還印了別的文字時,三條路徑都讀不到整數而退回程序 rc,所以這種 row 要把整數以外的
   stdout 導到 `/dev/null`。

### 5.13 主機身分統一用小寫 FQDN,在邊界轉換一次

- `33f0b94`:`hosts.yml` 的 key 是短名稱(`client-vm`),跟 FreeIPA 回傳的 FQDN
  永遠比對不到:每台主機都被誤判成有未知的 service principal,roster 條目也不會
  收斂成 absent。
- `3b4ef4d`:`firstNonEmpty(host.AnsibleHost, host.Name)` 優先用 SSH 連線位址
  (通常是 IP)當主機身分,FreeIPA 操作全部打到 IP。
- `0bb39cc`:HBAC 成員比對分大小寫,造成先移除再加回的來回變動。
- `2a97765`:roster 自動補上的 FQDN 保留了大寫,產生重複條目。

規則:

1. `ansible_host`/`AnsibleHost` 是**連線位址**,永遠不是主機身分。主機身分用
   inventory 名稱,或 FreeIPA 解析出的 FQDN(`internal/decommission/planner.go`
   的 `providerFQDN`)。
2. 跟 FreeIPA 互動前,先用權威來源(例如 `ipa host-show` 的結果)解析出完整
   FQDN,後續所有比對與 roster 操作都用這個值
   (`internal/decommission/providers/freeipa_client.go` 的
   `resolveAuthoritativeFQDN`)。
3. FQDN,以及 FreeIPA 的 user/group/host/hostgroup 名稱,比對前一律先轉小寫;
   送給指令時可以保留原始拼法。
4. 測試要涵蓋「inventory key 是短名稱」「大小寫混用」「`ansible_host` 是 IP」
   三種輸入。

### 5.14 移除、撤銷、清理的路徑要跟新增路徑一樣測

§0.2 已經要求「reconciler 要測新增與撤銷」,但這 50 個 fix 裡仍有 5 個出在這一側
(再加上最近 20 個裡的 `f1d1552`:被移除的使用者還能通過授權):

- `5306f53`:indicator 清單為空時省略了參數,而不是送出清除參數,舊值留著;
  主機從 `auth_policies` 移除後,永遠不會被清掉(後來加了本地 statefile,
  記錄 Pilot 設定過哪些主機)。
- `fde40f7`:`Down` 對已經刪除的 target 報錯,重試迴圈因此失敗。
- `34a43ce`:process 被 SIGKILL 時 `defer` 不會執行,留下孤兒暫存檔。
- `3b4ef4d`:cleanup 步驟本來就會改 live state,Finalize 卻拿清理前的 hash
  比對,永遠回報 `plan_stale`。
- `b7b2ecb`:只從 decommission 目標自己的變數找 roster 路徑,一般 client 永遠
  找不到,`apply` 永遠卡在 `active_residue`。

規則:

1. reconciler 要有「從 desired state 移除 → live state 被清掉」的 regression test
   與實跑證據;只測新增的 reconciler 不算完成。
2. 「空清單」必須明確代表「清除」,不能等同「不處理」;兩種語意都需要時,用
   不同欄位表示。
3. 要清掉「Pilot 曾經設定、現在已從 desired state 消失」的東西,必須記錄 Pilot
   設定過什麼;沒有記錄就無法 prune(`5306f53` 用 statefile 追蹤)。
4. teardown、`Down`、cleanup 必須冪等:目標已經不存在就視為成功。要偵測打錯的
   名字,放在 CLI 層處理(`fde40f7` 的作法)。
5. 可能被 timeout 或 SIGKILL 中斷的程式,不能只靠 `defer` 清理;暫存檔要能在
   下次執行時被辨識並清掉(`34a43ce` 用 PID 命名,`sweepStaleLogTemp` 只清
   已結束 PID 的檔案)。plan 的暫存 workspace、試做名冊寫入的副本與加密名冊解密後的明文放在
   `secretpath.PrivateTempDir` 建的目錄(`<prefix>-<pid>-*`、`0700`);建立時清掉這個使用者已結束的 pilot
   留下的同 prefix 目錄。「已結束」**不能**用 pid 判斷:另一個 PID namespace 的 pilot(bwrap 沙箱的 agent、
   掛載同一個 `/tmp` 的容器)看不到這個 pid,會把還在用的目錄刪掉(plan 的 `hosts.yml` 憑空消失,
   `label "nexus" not found`)。每個目錄裡有 `.pilot-alive` 標記檔,建立者在整個生命週期持有它的獨佔 flock
   (kernel 在 process 結束時放掉,不論怎麼結束);清理者只有拿得到這把鎖才刪,`EWOULDBLOCK` 或任何其他錯誤
   一律視為仍在使用(寧可留下也不刪)。沒有標記檔的目錄(舊版 pilot 留下的,或 mkdir 與建標記之間)只有在
   mtime 超過 10 分鐘且名稱的 pid 在清理者自己的 namespace 也不存在時才刪,所以舊版 pilot 在別的 namespace
   超過 10 分鐘的目錄仍然擋不住。已知限制:被殺掉的 pilot 的鎖由 kernel 釋放,它的目錄在下一次建立時才清掉;
   不支援 flock 的 `$TMPDIR` 只留下沒有標記的目錄(記一筆 slog warning),退回上述 age + pid 規則。呼叫端自己
   `os.RemoveAll` 目錄,持有鎖的 fd 在下一次 `PrivateTempDir` 時才放掉
   (`internal/secretpath/private_temp_dir_test.go::TestAPilotInAnotherPIDNamespaceDoesNotSweepALiveDirectory`
   用真正的 bwrap PID namespace 鎖住這件事,沒有 bwrap 時 skip)。
6. 自己會改 live state 的步驟之後,後續的 freshness/drift 檢查要以改完之後的
   狀態為基準。
7. rollback 只還原「這個 session 自己的寫入」蓋掉的內容,而且這份紀錄要在**寫入的地方**
   產生,不准事後比對檔案在步驟前後的差異去推斷是誰寫的:有別的 writer 不受同一把鎖管的
   檔案(名冊),別人在快照之後、session 寫入之前存的修改會被當成 session 的而被還原掉,
   rollback 還回報成功(PR #148 review P2:`pilot edit` apply 的 rollback 原本這樣推斷)。
   `inventory.JournalRosterWrites` 開啟後,`writeLockedRoster`(唯一寫名冊 byte 的地方)在鎖內
   記下每次寫入前與寫入後的內容,原地覆寫中途失敗(錯誤包 `errRosterPartlyWritten`,同一個訊號也決定
   schema 升級要不要 rollback;那次 rollback 也經 `writeLockedRoster`,一樣被記下)記為 `Failed`;
   apply 在 rollback 前 `Stop` 它(不再記錄,rollback 自己的還原寫入不算 session 的,但仍保有對名冊的
   claim,別的 apply 在這段期間註冊不進來,否則會把這次的還原寫入記成它自己的),rollback 做完才由
   `defer` 的 `Close` 放掉 claim
   (`cmd/pilot/cmd/edit_workspace_rollback_journal_test.go::TestEditApplyKeepsItsRosterClaimThroughTheRollback`);
   rollback 依紀錄:沒寫過且不是在某一步執行期間被改的名冊保留,沒寫過卻在某一步執行期間被改的
   名冊無法歸屬、留給人工檢查且不還原,寫入不成鏈(前一次寫入後的內容 ≠ 下一次寫入前的內容)
   或有 `Failed` 也留給人工檢查,否則在名冊仍是最後一次寫入的內容時還原成第一次寫入前的內容
   (`cmd/pilot/cmd/edit_workspace_rollback_attribution_test.go`)。哪些 `.vault/` 檔案算名冊同樣只看
   **執行前**的狀態與 journal,不看 session 留下的內容(PR #148 review:一個 plain 的 `main.yaml` 被 session
   加上 `groups`/`users`/`freeipa` 等 key 就被當成名冊,rollback 回報「留給人工檢查」,與 runbook 說非名冊檔一律還原
   相矛盾):執行前就存在,且是 ansible-vault 加密、或名冊專屬的頂層 key 是 mapping/list(vault editor
   只寫 scalar)、或是 workspace 指定的名冊(預設 `.vault/ipa-identity.yaml` 與 `freeipa_roster_file`,
   可能只有 scalar),或 journal 記錄過對它的寫入。執行前不存在、journal 也沒有紀錄的 `.vault/` 檔案
   (`pilot roster add-user`、`pilot access`、decommission 等另一個 process 在 apply 期間建立的名冊也是這種)
   改看**現在**的內容:加密、名冊專屬 key 是 mapping/list、或是 workspace 現在指定的名冊(含預設
   `.vault/ipa-identity.yaml`),就是別人的名冊,保留並列入 warnings(在某一步執行期間出現的留給人工檢查),
   絕不移除(PR #148 review of 374a7ca:新建的名冊曾被靜默刪除,與「rollback 不還原不是自己寫的名冊」相矛盾);
   只有 scalar-only、非指定名冊、未加密的新檔案(vault editor 唯一能建立的)才是一般檔案,直接移除。保守的邊界:
   vault editor 以預設名稱 `ipa-identity.yaml` 建立只有 scalar 的檔案,與別人建立的名冊無法區分,一律保留
   (`rosterNamesBeforeApply`、`foreignNewRosters`、`edit_workspace_rollback_classification_test.go`、
   `edit_workspace_rollback_foreign_new_test.go`)。加密的非名冊檔
   (`keycloak.yaml`)走同樣的保留/留給人工路徑,但只有留下明文名冊時才印 `freeipa.admin.password` 的提示。
   journal 與 rollback 以 `inventory.RosterFileKey` 辨識檔案,同一個檔案經不同 hard link 名稱的寫入記在
   同一個 key 下。沒有寫入紀錄就無法 rollback
   的寫入一律拒絕(讀不到寫入前內容的名冊不寫);同一 process 裡兩個 journal 不能看同一份名冊
   (名字不同但是同一個檔案也算,例如 hard link;`ErrRosterJournalBusy`,MCP 回 `workspace_locked`)。
   `inventory.RemoveRosterFile`(rollback 移除 session 新建的名冊)是對鎖住的檔案直接 `os.Remove`,不經
   `writeLockedRoster`,**不寫進任何 journal**;前提是呼叫端已經 `Stop`/`Close` 所有看著這個檔案的 journal,
   否則 journal 看到檔案消失卻沒有紀錄(`pilot edit` 的 rollback 在 `Stop` 之後才呼叫它;新的呼叫端照做)。新的寫入路徑若繞過 `writeLockedRoster`,
   `internal/inventory/roster_journal_guard_test.go::TestRegression_RosterBytesAreWrittenOnlyByWriteLockedRoster`
   會失敗。

### 5.15 功能要從真實入口一路測到,不是只測函式

6 個 fix 是「程式碼寫好了,卻沒有任何路徑會走到它」:

- `06131ff`:SNMP catalog/credentials 畫面從 Monitoring 選單進不去;畫面每次
  切換都從磁碟重讀 vault,之前加的內容被丟掉。
- `a01e094`:`baseline_samples` 表從沒被寫入。預設部署下 baseline 永遠暖不起來
  (`Observe` 要等 `Valid`,`Valid` 又需要 `Observe` 累積的歷史),之前所有的
  告警其實都是 log hard-trigger 觸發的。
- `3f29243`:Phase 3a 的註解寫著「Phase 3b contract」,playbook 卻從沒實作。
- `4443269`:prompt-id 只串到一半,completeness 檢查卻無條件啟用,讓既有的
  自動化情境全部失敗。
- `bbaa4ba`:`Render()` 少了 `DeploymentAvailability` 欄位,TUI 存檔後值就
  消失;Parse → Render → Parse 沒有 round-trip 測試。
- `cd407d5`:git stash 失誤,commit 只包含新檔案,單獨 build 不過。

規則:

1. 新增 TUI 畫面、CLI 參數或設定欄位時,至少要有一個測試從真實入口(router、
   cobra 指令、磁碟上的檔案)一路走到新功能,再把結果讀回來。範本:
   `cmd/pilot/cmd/edit_automation_driver_test.go::TestEditAutomationDriver_HostSettingsRoundTrip`
   (驅動真實 router,再從磁碟重新 parse `hosts.yml`)。
2. 會序列化的 struct 新增欄位時,要有 Parse → Render → Parse 的 round-trip 測試。
3. 程式碼註解裡「之後的 Phase 會補」的 contract,要寫進 spec 或 runbook 的已知
   缺口;實作之前,對應的檢查要 fail 或標示「未實作」,不能回傳 pass。
4. 每個 commit 都要能單獨 build。用過 `git stash` 或部分 staging 之後,commit 前
   要在乾淨 checkout 對 staged 內容跑一次 `go build ./...`。
5. 有「暖機」或啟動條件的狀態機,要有一個從冷啟動開始、不依賴其他觸發來源的
   測試(`internal/detection/engine_test.go::TestEngine_RunCycle_BaselineWarmsUpWithoutCohortOrLog`)。

---

## 6. 不要做的事

- ❌ 不要把中間產物、原始測試輸出、臨時檔或 scratch data 放到 repo 其他路徑；
  原始輸出只准進 gitignored `.verification/`、pilot evidence store、`./tmp`、`/tmp`
  或系統暫存目錄。唯一可提交的例外是刻意產出的 sanitized
  `docs/evidence/<feature>/<change>.md` record 與 `LATEST.md`。
- ❌ 不要從「spec 設計意圖」推「inventory 應該有的 host」 — 從**你實際要執行的那份 inventory** 讀事實（vm-target：`show-inventory`；真實主機：`ansible-inventory -i <inv> --graph`，見 §0.1）
- ❌ 不要在 runbook 寫「預期 PASS 11/11」沒實際跑過；只可寫真實 verdict 摘要與
  evidence link，完整 transcript 不得持續追加到 runbook/spec
- ❌ 不要把硬規則繞過（「這次特例」是滑坡的開始）
- ❌ 不要把秘密或由秘密衍生的值（例如密碼、NT hash、`userpassword` hash、Kerberos key、token、cookie、private key）寫進任何 Git 追蹤檔或 Issue／PR／review 文字——包括 disposable lab 帳號的密碼、真實擷取的 fixture 與 evidence 的手寫段落；命令列一律寫 `-e @~/.vault/...yaml`（見 §5.6 第 4 點、`.agents/skills/_shared/committed-secrets.md`）
- ❌ 不要擅自縮寫、拼錯或發明新變數名稱（例如把 `keycloak_db_password` 寫成 `keyclack_db_passwd`），必須完全依據 Spec 與既有變數命名。
- ❌ 不要讓 coding agent 先寫完 playbook，再反過來放寬 spec Expected 讓它 PASS；需求或驗收方法真的要改時，必須明說並記錄原因
- ❌ 不要把 `pilot spec --generate` 的 heuristic output 當正式 apply playbook、actual-run evidence 或交付完成證明
- ❌ 不要因為 Codex/Claude 是主要 authoring 介面，就把 LLM provider / prompt orchestration / agent loop 重新加回 pilot runtime
- ❌ 新增或移除會產生資料/設定檔的軟體角色時，不要漏改 `group_vars/restic-backup.example.yml` 的對應備份範例（見 §4.2）
- ❌ 新增/改 stage gate 時，不要只做「confirm 旗標」檢查而漏掉「host 的環境 group 是否與 stage 一致」的 cross-check（見 §4.3）——否則機器已歸類進 `staging`/`prod`，但指令忘了帶 `-e stage=`，會靜默用 `sandbox` 門檻套用
- ❌ 新增 apply playbook 時，不要沒有依 §4.3.1 的四點說明它為什麼放進或不放進 `playbooks/site.yml`——放不進去的元件被指定給主機時，全站部署不會套用它而 run 仍回報成功（issue #362）；全站部署現在會列出那些主機、角色與套用指令（issue #367，見 §4.3.1），但選擇結果不變，也不會把它們記成已部署
- ❌ 不要移除或繞過 `playbooks/site.yml` 開頭的 `target_group` 安全閥（見 §4.3）——它擋的是「全站入口誤帶 `-e target_group=` 同時覆寫全部子 playbook 目標」的事故
- ❌ 新增/改 `playbooks/apply/*.yml` 的 task 標 `tags: [always]` 時，不要漏查它依賴的前置 fact/探測 task 是否也標了 `always`（見 §4.4）——`pre_tasks:` 跟 `tasks:` 都要檢查
- ❌ 改動 `deploy.go` 的 `--limit`/依賴展開/tags 篩選邏輯時，不要只憑既有 mock 測試綠燈就合併；至少要有一個跨兩跳依賴的 regression test + 一次真實 topology 部署證據（見 §5.5）
- ❌ 撰寫解析外部 CLI 輸出的程式碼或 task 時，不要手寫猜測的 expected string 當 fixture——必須來自真實 vm-target 擷取的 stdout/stderr（見 §5.6）
- ❌ 不要在 play 層級 `vars:` 宣告應由 inventory 提供的變數，也不要讓 block 的 `when:` 依賴 block 內會被改動的 fact（見 §4.5）
- ❌ 新增「A 改了 B 就要跟著改」的配對時，不要既沒有一致性測試、也沒有改成單一來源（見 §5.7）——這類 drift 已經兩度造成「deploy 記錄成功，其實什麼都沒套用」
- ❌ 呼叫 `internal/ansible.Runner` 時不要只檢查 `err`；playbook 失敗記在 `Result.ExitCode`（見 §5.8）
- ❌ 授權、信任、mutation 的判斷不要讀快取或 apply 當下抓的快照（見 §5.9）；要清快取才會正確的結果是 bug，不是可以寫進 evidence 的 workaround
- ❌ shell task 用了 `pipefail` 或其他 bash 語法時，不要漏掉 `args: {executable: /bin/bash}`（見 §4.5 第 7 點）——Debian/Ubuntu 的 `/bin/sh` 是 dash，會以 rc=2 直接結束
- ❌ 不要把密碼、token 這類秘密值插進 shell 或 free-form `command:` 字串（見 §4.5 第 15 點）——用 `stdin` 傳入；`no_log` 只隱藏輸出，擋不住 shell 展開；只能放在 argv 的 FreeIPA installer 密碼要設 `expand_argument_vars: false` 與 `no_log: true`
- ❌ 修 bug 時不要只修發現的那一處；先 `git grep` 同類寫法，會在新程式碼重犯的要做成全 repo lint（見 §5.10）
- ❌ 不要讓預設值、validator、實際載入各自 join 同一個路徑，也不要把 repo-relative 路徑交給 Ansible `lookup('file')`（見 §5.11）
- ❌ 新增 gate、matcher、`changed_when` 時，不要只寫「應該通過」的測試；也要有用真實輸出證明它會觸發的案例（見 §5.12）
- ❌ 不要把 `ansible_host` 當成主機身分，也不要分大小寫比對 FQDN 或 FreeIPA 名稱（見 §5.13）
- ❌ reconciler 不要只測新增；「從 desired state 移除 → live state 被清掉」與冪等 teardown 都要有測試（見 §5.14）
- ❌ 新增畫面、參數、欄位時，不要只測函式本身；至少要有一個從真實入口走到底、再讀回結果的測試（見 §5.15）
- ❌ `kinit` 不要寫進預設 credential cache；用 `tasks/freeipa-private-ccache-open.yml`/`-close.yml` 的私有 cache（見 §4.5 第 14 點）
- ❌ 在 `any_errors_fatal` 的 play 或 task 檔裡，不要只寫 `ignore_unreachable: true` 就當成「這個 task 不影響 play」——連不上的主機仍會結束整個 play 並讓所有主機進 rescue；要同時有字面的 `ignore_errors: true`，並以 register 的結果判斷、如實回報（見 §4.5 第 24 點）；後面的 play 也不能假設前面的 play 做完了，要有 gate

---

## 7. Patch and workspace rules

在套用任何 patch 前，先確認 shell 所在 workspace 與 Git root 一致：

```bash
pwd
pwd -P
git rev-parse --show-toplevel
git status --short
```

後續檔案路徑一律相對於 `git rev-parse --show-toplevel` 的 repo root。

若 `apply_patch` 回報檔案不存在：

1. 先以 repo-root 相對路徑重試一次。
2. 再執行下列唯讀確認，不能只靠猜測路徑：

   ```bash
   git ls-files | rg -i '<basename>'
   ls -la <parent-directory>
   pwd -P
   git rev-parse --show-toplevel
   ```

3. 若 shell 能讀到精確檔案、`apply_patch` 仍回報不存在，視為 patch backend 與
   workspace 的檔案系統 namespace 不一致；要明確回報此限制。

只有在上述確認完成後，才可用直接內容替換作 fallback。替換必須：

- 只針對一個明確檔案；
- 使用一個精確錨點，且在錨點出現零次或多次時失敗；
- 禁止 broad replacement、`cat` 或未驗證的 base64 覆寫；
- 立即執行：

  ```bash
  git diff --check
  git diff -- <path>
  ```

---

### Evidence recordings are disposable

- `trec` recordings and cast files are disposable evidence artifacts and are not
  committed to Git. Do not put cast filenames, cast paths, or recording-file
  inventories in committed runbooks. Runbooks may describe that a command was
  executed and include its real sanitized output, but the evidence file itself
  must remain outside the document.
- Keep raw `trec`/Ansible stdout and stderr only while the one-time acceptance
  run or its diagnosis is active. Once a truthful sanitized candidate summary
  has been committed, successful raw artifacts may be deleted. A failed run may
  be deleted after its fix has been verified by a newer candidate; do not turn
  disposable recordings into a permanent archive by default.
- **Summary-first reading rule:** agents must first read the command result or
  compact summary (exit code, duration, `PLAY RECAP`, verify verdict counts,
  candidate/tree). A zero-exit run with `failed=0` and passing verdicts does not
  justify opening the full transcript. On failure, search raw output for
  `FAILED!`, `fatal:`, `unreachable`, and `PLAY RECAP`, then read only the
  affected task and its bounded context. Read an entire recording only for an
  audit, baseline comparison, TUI replay, or an explicit user request.
- A committed sanitized evidence record must stand on its own after
  `.verification/` cleanup: it contains truthful candidate/tree, target
  summary, real verdicts, and redaction facts, but never a raw artifact path,
  filename, inventory, or required archive ID.
- **Committed-document link rule:** every repository-relative Markdown link in
  a tracked document must resolve to a tracked repository file at commit time.
  Do not link to `.verification/`, `tmp`/`/tmp`, vaults, generated local-only
  files, an ignored path, or a file that does not exist in Git. If the target
  is one-time operational evidence, replace the link with its sanitized
  candidate/tree, target summary, and real verdict; never leave a dead local
  evidence link behind.

### Per-run wizard drivers and path removal

- A `trec drive` script or other wizard driver is derived from the current
  inventory, environment, and live UI. Unless the user explicitly asks to
  maintain one as a product fixture, create it per run under `tmp/`, `/tmp`,
  `.verification/`, or the evidence store; do not commit it or describe it as
  a reusable operational contract.
- Runbooks and evidence records may state that a wizard was driven, but must
  not link to, require, or preserve a per-run driver. Record the tested
  candidate/tree, target facts, and actual verdict instead.
- Before deleting or moving a tracked path, run
  `git grep -nF '<old-path>' -- .` and resolve every match. After the change,
  the same search must have no matches, and `git diff --check` must pass.

### Trec-related issues never go in runbooks

- Any issue discovered while driving a wizard via `trec` — `EXPECT`/`SELECT`/
  `TOGGLE`/`CHOOSE`/`CHECKLIST_DOWN`/`DOWN` opcodes misbehaving, the `Bubble
  Tea`/promptui prompt pre-fill surprising a text input, MCP-vs-CLI recording
  fallbacks diverging, `PILOT_DEBUG_MENU` interacting badly with `SELECT`,
  `EXPECT_QUIET` being misused as a child-exit signal, the `vault`/`extra -e`/
  `vars 檔路徑` prompt chain for `freeipa-identity`'s roster turning out to
  require `vars 檔路徑` and not `extra -e`, host-key churn during `ssh`
  recording, the `BACKSPACE <n>` then `TEXT` pre-fill rule, etc. — is a
  **trec / wizard-driving** issue, not an operational / playbook issue.
  The canonical home for such issues is `.agents/skills/pilot-trec-verification/SKILL.md`
  (plus `~/.agents/skills/trec-mcp/SKILL.md` and `~/.agents/skills/trec-tui-drive/SKILL.md`
  for the tool layer itself). Operational runbooks (`docs/runbooks/*.md`)
  may describe **what** the operator did (which `trec drive --script` was
  used, what `Y` was pressed, what the output was), but never the
  *operational finding* that came from a `trec` recording session —
  not in the §0.5a fact snapshot, not in the changelog, not in a "Real
  bugs #N" row. The §0.5a timestamp + the changelog are for *what this
  pass actually deployed / verified*, not for *how the recording driver
  behaved*. If a `trec`-discovered finding also turns out to be a real
  bug in `pilot` or a playbook (not just in the driver), record the bug
  in the appropriate place (Go source / playbook / spec) — but
  categorize the entry as *bug* not *trec issue*.

## 8. 變更紀錄

版本號依合併到 main 的順序遞增,日期是該列撰寫的日期;平行 PR 合併時兩者可能不同序。

| 日期       | 版本 | 變更 | 變更者 |
|------------|------|------|--------|
| 2026-07-01 | v1.0 | 初版（spec-vs-inventory 事故後寫的硬規則）| sre |
| 2026-07-01 | v1.1 | §4 加 apply playbook `tags:` 硬規則（對齊 spec ID / 多 role 命名空間 / `--list-tags` 驗證）| sre |
| 2026-07-02 | v1.2 | §5 大幅擴充 Go 架構約定（`-race` gate、target 兩份平行實作、`statefile`/`writeTempInventory` 共用層、per-call option 不寫回欄位、加 tool 步驟 + schema/struct 同步、Interceptor 雙路徑、`handleToolCall` pipeline）| sre |
| 2026-07-02 | v1.3 | §5.5 三種輸出管道約定（error / `slog` 診斷 / 使用者 UX）；導入 `internal/logx` 結構化 logging，`--log-level`/`$PILOT_LOG_LEVEL`| sre |
| 2026-07-02 | v1.4 | inventory 規則改為**來源中立**：新增 §0.1「目標 inventory」名詞與讀法對照（vm-target `show-inventory` / 真實主機 `ansible-inventory --graph`）；§1.1/§1.3/§2/§2.1/§3/§4/§6 一併泛化，同一套紀律適用測試 VM 與真實主機 | sre |
| 2026-07-06 | v1.5 | 新增 §4.2：新增/移除會產生資料的軟體角色時，必須同步更新 `group_vars/restic-backup.example.yml` 的備份範圍範例（起因：`restic-backup` 上線後，既有角色清單容易在新增/移除軟體時漏改）；§6 補一條對應的 ❌ 提醒 | sre |
| 2026-07-06 | v1.6 | §5.1 新增「state RMW 一律走 `Store.Mutate`」硬規則（起因：兩個 `vm-target up` 並行時 Load→改→Save 的 last-writer-wins 讓一台 VM 的 state 條目消失變孤兒 domain；`statefile` 已加跨行程 flock + `Mutate`，vmtarget `Up` 改名額預約制，dockertarget 同步） | sre |
| 2026-07-09 | v1.7 | 新增 §4.3:stage gate 必須跟 inventory 的環境 group 對齊(起因:`-e stage=` 跟 `staging`/`prod` 環境 group 完全沒有連動,機器已歸類進 `staging` 卻沒帶 `-e stage=staging` 會靜默用 sandbox 門檻套用;8 支 apply playbook 已補上 `group_names` cross-check assert,`site.yml` 也加了 `target_group` 安全閥擋全站入口誤用);§6 補兩條對應的 ❌ 提醒 | sre |
| 2026-07-09 | v1.8 | 補齊 v1.7 遺留的 6 支缺 gate playbook(`pam-oidc-sshd`、`log-server`、`audit-log-forwarding`、`wazuh-manager`、`wazuh-fim`、`restic-backup`);同時發現另有 5 支尚未接進 `site.yml` 的可觀測性 playbook(`prometheus`/`thanos-query`/`alertmanager`/`dashboard`/`log-shipping`)也沒有 gate,記錄在 §4.3 留待下一輪 | sre |
| 2026-07-09 | v1.9 | 補齊 v1.8 記錄的 5 支可觀測性 playbook——`playbooks/apply/*.yml` 現在**全部 19 支**都有 stage/confirm/cross-check gate,規則一致無例外;§4.3 第 4 點改寫為「新增 playbook 一律要帶,沒有預設豁免」 | sre |
| 2026-07-09 | v1.10 | 新增第 20 支 apply playbook `freeipa-server-replica-apply.yml`(FreeIPA multi-master HA replica,對應 spec `docs/verification/freeipa-server-replica.md` v0.1 草稿、尚未實跑);§4.3 playbook 清點更新為 20 支,並記錄它刻意不接進 `site.yml`(day-2/opt-in,比照 `freeipa-identity`) | pilot |
| 2026-07-17 | v1.11 | 把 `docker` 角色從 `core-infra-provider-apply.yml`(`-e infra_role=docker`)拆成獨立的第 21 支 apply playbook `playbooks/apply/docker-apply.yml`,理由與 2026-07-01 拆 `keycloak-db` 相同(見 `docs/runbooks/docker.md`);`core-infra-provider-apply.yml` 現在只剩 `dns`/`ntp` 兩個 `infra_role`;`site.yml`、`deployCatalog`、`inventory` role contract、`DELIVERY.md` playbook 對照表一併更新;§4.3 playbook 清點更新為 21 支 | pilot |
| 2026-07-18 | v1.12 | 對齊實際 authoring model：使用者寫自然語言需求，外部 Codex/Claude 先確定 spec、再直接撰寫 apply playbook/regression test，pilot runtime 專注確定性 lint/test/deploy/verify/evidence；明定 generator 非正式 apply 來源，移除已退役 LLM tool/agent loop 規則 | pilot |
| 2026-07-18 | v1.13 | 新增 §7 patch/workspace 規則：套用 patch 前確認 Git root；patch backend 找不到檔案時先重試相對路徑並驗證追蹤檔與父目錄，fallback 必須採精確錨點與 diff 驗證 | pilot |
| 2026-07-20 | v1.14 | 明定 trec cast 為不可提交的暫存證據；committed runbook 不得記錄 cast 檔名、路徑或錄影檔清單，只保留實際執行輸出 | pilot |
| 2026-07-22 | v1.15 | 新增「Trec-related issues never go in runbooks」：任何 trec 驅動 wizard 過程中發現的 issue（opcodes 行為、MCP/CLI 差異、wizard prompt chain、host-key churn、預填行為等）一律記錄在 `.agents/skills/pilot-trec-verification/SKILL.md` 及其同層 tool-driver skills；operational runbook 只記錄「這次 pass 做了什麼/驗證了什麼」，不記錄「trec 驅動時踩了什麼坑」。原因：v11.0 重新驗證時把 wizard banner 的 UI 落差誤列為「Real bugs #27」，實際是 trec 驅動時的 prompting 路徑問題，應該留在 trec skill 的 §7 gotcha list 而非 runbook 的 bug table | pilot |
| 2026-07-22 | v1.16 | actual-run evidence 與操作文件分離：runbook/spec 只留目前有效摘要與連結，完整輸出進獨立 artifact；正式完整測試改為先凍結本地 candidate commit，再從乾淨隔離 checkout 驗證，後續 evidence-only commit 引用 tested revision/tree。日常 dirty worktree 仍可跑快速測試 | pilot |
| 2026-07-23 | v1.17 | 新增 committed-document link rule：tracked 文件的 repository-relative Markdown link 必須指向 Git 追蹤檔；不得連到 `.verification/`、暫存、vault、generated local-only、ignored 或不存在的檔案。一次性驗收改以 sanitized candidate/tree、target 與 verdict 摘要表達 | pilot |
| 2026-07-31 | v1.18 | 新增第 25 支 apply playbook `freeipa-dns-client-apply.yml`(目標主機把 DNS resolver 指向已經在跑 DNS 的 FreeIPA server/replica;與 `freeipa-client` AAA 納管互不相依,day-2/opt-in,不接進 `site.yml`,比照 `freeipa-server-replica`/`freeipa-dns`);§4.3 playbook 清點更新為 25 支,補上先前清點漏掉的 `freeipa-dns` | pilot |
| 2026-08-03 | v1.19 | 新增 per-run wizard driver 與路徑刪除規則：agent 依當前環境產生暫存 driver，不提交、不當作 runbook 契約；刪除／搬移 tracked path 前後必須盤點並清除引用 | pilot |
| 2026-08-24 | v1.20 | 新增 `dcgm-exporter` apply playbook(GPU 主機的 NVIDIA dcgm-exporter 監控 agent,獨立於 `host-monitoring` 之外的 component,依賴 `docker`;已接進 `site.yml`);§4.3 playbook 清點更新為 31 支 | sre |
| 2026-08-28 | v1.21 | Stage A-2:新增 `detection-engine` apply playbook(中央 Detection Engine,從 Thanos metrics 建立 adaptive SignalEvent,依賴 host-monitoring/thanos-query/alertmanager,已接進 `site.yml`,見 `docs/superpowers/specs/2026-08-28-detection-engine-spec.md`);§4.3 playbook 清點更新為 32 支 | sre |
| 2026-09-01 | v1.22 | Agent Monitoring Phase 1:新增 `agent-controller` apply playbook(observe-only incident controller,接收 Alertmanager webhook、正規化成 incident、派送唯讀診斷請求給外部 Agent Runtime,零 mutation 權限,不依賴其他 component,experimental/day-2 opt-in,不接進 `site.yml`,見 `docs/superpowers/specs/2026-09-01-agent-monitoring-phase-1-observe-only-controller-spec.md`、`docs/architecture/agent-monitoring.md`);§4.3 playbook 清點更新為 33 支 | pilot |
| 2026-09-01 | v1.23 | SNMP Monitoring Integration Phase 0:新增 `snmp-exporter` contract/verification skeleton 與 apply playbook(只有 stage/confirm/inventory-group gate,`tasks: []`,尚無任何部署邏輯;day-2/opt-in,不接進 `site.yml`,見 `docs/superpowers/specs/2026-09-01-snmp-monitoring-integration-spec.md`、`docs/architecture/snmp-monitoring.md`);§4.3 playbook 清點更新為 34 支 | pilot |
| 2026-09-07 | v1.24 | 兩週 22 個 fix commit 回顧後新增三條硬規則:§4.4(`always` tag 前置任務要跟著標,起因 `2abb6fd`/`dada083` 連續咬 3 支 playbook,`af239e3` lint 第一版還漏掃 `pre_tasks`)、§5.5(`deploy.go` 的 `--limit`/依賴展開/tags 篩選是高風險核心邏輯,3 天內修 6 次)、§5.6(解析外部 CLI 輸出的 fixture 必須來自真實擷取,起因 FreeIPA/decommission 一週內抓到 11 個「unit test 早就綠燈但真機才現形」的真 bug,附帶 package-level 測試狀態污染的教訓);§6 補三條對應 ❌ 提醒 | pilot |
| 2026-09-14 | v1.25 | pilot-access-gateway Phase 6:新增 `gateway-scope` apply playbook(`pilot gateway-scope plan/reconcile` CLI 的後端,把一個 scope 的目標主機清單發布成 FreeIPA hostgroup `pilot-target-<scope>`,day-2/opt-in、not per-host role,見 `docs/superpowers/specs/2026-09-14-pilot-access-gateway-stateless-freeipa-portal-spec.md` §9.6/§57、`docs/verification/pilot-gateway-scope.md`);§4.3 playbook 清點更新為 35 支;活體 vm-target 測試發現 `-e gateway_scope_hosts=[...]` 這種寫法會被 Ansible 當純字串(逐字元跑 diff),必須用 `-e '{"gateway_scope_hosts": [...]}'` 的 JSON 物件形式 | pilot |
| 2026-09-14 | v1.26 | pilot-access-gateway Phase 7:新增 `pilot-access-gateway` apply playbook(裝 stateless FreeIPA-backed SSH/sudo 存取閘道到單一 gateway 主機,含 reader service principal/keytab、systemd socket-activated API、`pilot portal` 前端;ForceCommand 步驟預設關閉,留給 Phase 8,見 `docs/superpowers/specs/2026-09-14-pilot-access-gateway-stateless-freeipa-portal-spec.md` §55/§0 G4、`docs/verification/pilot-access-gateway.md`);§4.3 playbook 清點更新為 36 支,登記為一般 per-host 角色(`internal/inventory` topLevelOrder/roleContracts,比照 `agent-controller`/`freeipa-server-replica`,而非像 `gateway-scope` 那樣豁免);活體 vm-target 測試抓到並修正 4 個真 bug:`ipa service-add` 要求正向 DNS record 先存在、`/usr/local/libexec` 在 Ubuntu 上不存在、local fallback group 會被 nsswitch `files` 來源永久遮蔽同名 FreeIPA 群組(已改成 fail-closed 檢查,不再建 local 群組)、`RuntimeDirectory=` declare 在錯的 systemd unit(`.service`)上會讓重啟 service 把 `.socket` 建立的 socket 檔一併刪掉(已搬到 `.socket` unit);另外在定位這組 bug 過程中先誤判成「systemd 無法可靠解析 SSSD 群組」,實際重跑驗證後已回頭修正相關文件註解為正確成因(local group shadowing) | pilot |
| 2026-09-14 | v1.27 | pilot-access-gateway Phase 8(收尾):在人員明確核准後(啟用 ForceCommand、模擬 FreeIPA 斷線皆被 auto-mode classifier 攔下要求人工確認)對 disposable vm-target 完整跑過 §55.1 三步鎖定回歸測試(AG20/21/25)+ 新增第二台 gateway 對 AG26/27 同/異 scope 隔離做強驗證(含同一使用者對兩個 scope 都有真實 HBAC 權限但互不外溢的案例)+ FreeIPA 斷線 fail-closed 活體驗證(AG16);過程中意外發現並修正一個真的 process-crash 可用性 bug:`internal/freeipaaccess.NewClient` 原本同步載入 keytab,缺檔會讓整個 process exit,因為服務是 socket-activated 很快撞上 systemd start-rate-limit 讓**整個 socket 單元**卡死、修好 keytab 也不會自動恢復——已改成跟既有 session 建立一樣 lazy + per-call retry(`internal/freeipaaccess/kerberos_test.go` 新增兩個回歸測試);也補上 playbook 原本只能開、不能透過旗標關閉 ForceCommand 的對稱性 gap。至此 8 個 Phase(§60)全數完成 | pilot |
| 2026-09-18 | v1.28 | Pilot Access Directory/Gateway Handoff/Session Recording delivery(`docs/superpowers/specs/2026-09-16-pilot-access-directory-session-routing-recording-spec.md`)Phase 8(收尾):新增 `pilot-session-store` apply playbook(terminal recording 的獨立 stateful persistence,加密 index + TLS ingest API + 獨立 Unix socket read/replay API;從不是 SSH portal ingress,無 ForceCommand/HBAC;依賴 freeipa-client 取得機器 keytab 走 `ipa-getcert` 核發 ingest TLS 憑證,不需要 admin 密碼;已接進 `site.yml`,見 `docs/verification/pilot-session-store.md`);§4.3 playbook 清點更新為 38 支;順手補上 `internal/sessionstore.LoadMasterKeyFile` 原本完全沒有單元測試涵蓋的缺口(`internal/sessionstore/encryption_test.go`);read socket 權限設計刻意不沿用 Gateway/Directory 共用的 `/run/pilot`(該目錄的決定性權限來自 systemd `.socket` unit 的 `SocketUser`/`SocketGroup`/`SocketMode`,而這個元件的 read API 是 process 自己 `net.Listen`,沒有 socket activation),改用專屬 `RuntimeDirectory=pilot-session-store` + `UMask=0007` + `Group=role-pilot-session-auditor` 三者搭配才能讓 auditor group 成員真的連得上 | pilot |
| 2026-09-23 | v1.29 | Captive SSH transport(`docs/superpowers/specs/2026-09-23-pilot-access-gateway-captive-ssh-transport-spec.md`)Phase 4:新增第 39 支 apply playbook `pilot-access-target-policy-apply.yml`(transport target 端的 sshd 政策:以 `Match Address <gateway 位址>` 對 Gateway 來的每個 session 拒絕 sshd forwarding——刻意不用 `Match Group`,因為 opaque transport 無法強制 inner username;驗證通過後才加入 FreeIPA hostgroup `pilot-transport-ready`,gateway 只對這個 hostgroup 開 `pilot-transport-v1`;`absent` 先移出 hostgroup 再移除 drop-in;day-2/opt-in,不接進 `site.yml`,與 `pilot-access-gateway`/`pilot-access-directory` 互斥);§4.3 清點更新為 39 支;§4.2 不需新增 restic 範例(只寫 `/etc`,已被預設 `["/etc"]` 涵蓋) | pilot |
| 2026-09-23 | v1.30 | 回顧最近 20 個 fix commit(`9550b38`~`5b735ee`,2026-09-15~09-23)後新增四條規則:§4.5(Ansible 語意陷阱:block `when:` 在每個 task 各自重新判斷、重複 include 的狀態外洩、play `vars:` 蓋掉 inventory、check mode 被跳過的 register、installer 準備 task 每次重設 owner、重複 YAML key)、§5.7(同一件事記在兩處時必須有一致性測試或單一來源,列出現有的四個一致性測試;起因:20 個 fix 裡 8 個屬於這類,`9550b38`/`c58d63a` 是同類第二次)、§5.8(沒有 error 不等於成功:`ansible.Runner` 失敗只記在 `Result.ExitCode`、網路步驟要有 timeout、修復失敗不准沿用舊資料、lint 設定/輸出上限會靜默失效)、§5.9(決策讀權威來源不讀快取/快照:SSSD member list、apply 時的 `ssh-keyscan`、過期 apt index、detection refresh;需要清快取才正確的結果要當 bug 處理);§6 補四條對應 ❌ 提醒 | pilot |
| 2026-09-24 | v1.31 | 再往前回顧 50 個 fix commit(`27ec586`~`81f7090`,2026-08-24~09-15)後新增 §5.10~§5.15:§5.10(修 bug 先掃同類,會在新程式碼重犯的做成全 repo lint;起因:play `vars:` 覆蓋、include 兩次 fact 殘留、`dig` 診斷、validator 形狀、`pipefail` 都是修一處後在別處重犯)、§5.11(路徑在入口正規化一次,7 個 fix 是容器/全新 runtime/不同 cwd 下路徑解析不同)、§5.12(gate/matcher/`changed_when` 要有證明會觸發的測試,8 個 fix 是永遠比對不到的檢查)、§5.13(主機身分統一用小寫 FQDN,`ansible_host` 不是身分)、§5.14(移除/撤銷/清理路徑與冪等 teardown)、§5.15(從真實入口測到底、round-trip、每個 commit 單獨可 build);§4.5 補第 7 點(`shell` 預設 `/bin/sh`=dash 不認得 `pipefail`,新增全 repo lint `internal/spec/shell_pipefail_regression_test.go`,同時修正它抓到的 5 個 task,含 `tasks/freeipa-dns-client-resolver.yml` 在 Debian/Ubuntu 上從未生效的 rescue ROLLBACK)與第 8 點(`include_tasks` 的 `tags:` 不會傳給被 include 的 task),並在第 2、3 點補上第一次修的 commit;§6 補七條對應 ❌ 提醒 | pilot |
| 2026-09-24 | v1.32 | §4.5 第 8 點改寫：`include_tasks` 帶 tags 卻沒有 `apply` 的寫法改由全 repo lint `TestRegression_TaggedIncludeTasksUseApply` 鎖住（17 處尚未遷移的列入 ratchet allowlist），並補上共用 task 檔巢狀 include 用 `apply: {tags: [always]}` 的寫法；新增第 9 點（直接用 `ansible.builtin.apt`/`package` 裝套件會吃過期的 apt index，`TestAptDirectInstallAllowlist` 鎖住，4 處列入 allowlist）。起因：`freeipa-dns-client` 的 vm-target 實跑（`docs/evidence/freeipa-dns-client/2026-09-24-583df40.md`） | pilot |
| 2026-09-24 | v1.33 | §4.5 第 8、9 點：帶 tags 沒 `apply` 的 17 組 `include_tasks` 與 4 個繞過 apt framework 的套件安裝全部遷移，兩個 ratchet allowlist 清空；補上遷移時的規則（前置 fact 帶對應 tag、只讀 pre_tasks 標 `always`、mutation 安全 gate 標它保護的 row tag） | pilot |
| 2026-09-24 | v1.34 | §4.5 第 8 點：安全 gate 的 tag 要涵蓋它保護的每一個 mutation。修正 PR #10 review 抓到的兩個 `--tags` 繞過（`freeipa-ca-trust` stage gate 改 `always`；`internal-endpoint` C7/C8 gate 補 C4–C6、C12 preflight 補 C13/C15，fleet-wide baseline play 補上 stage gate），新增全 repo lint `TestRegression_PreTaskGatesRunUnderApplyTags`（allowlist 列 4 支既有、留給後續 repo-wide stage gate 修正的 playbook） | pilot |
| 2026-09-24 | v1.35 | §4.5 第 7 點：`pipefail` 下不准 pipe 進 `head`/`grep -q` 這類提早結束的 reader（SIGPIPE → rc=141）。修正 `tasks/freeipa-dns-client-resolver.yml` snapshot 的 `nmcli … \| head -n1`（讓 main CI 偶發紅燈），新增全 repo lint `TestRegression_PipefailShellTasksHaveNoEarlyExitReader`；新增第 10 點：free-form shell 字串（含註解）的引號要成對，否則 `split_args` 讓整支 task 檔載入失敗，新增 `TestRegression_FreeFormCommandsSplitInAnsible` | pilot |
| 2026-09-24 | v1.36 | §4.3 新增第 5 點：prod attestation gate 的 `that:` 不准放 `stage != 'prod'`（搭配 `when: stage == 'prod'` 會讓 prod 永遠失敗）。修正 9 支 playbook 共 10 道 gate，新增全 repo lint `TestRegression_AssertNeverNegatesItsOwnWhen` | pilot |
| 2026-09-25 | v1.37 | §4.3 新增第 6 點：stage gate 一律標 `always`，否則 `--tags`（包括 `pilot deploy` 單一元件精靈的 tags 欄位）會跳過 cross-check，讓 prod group 主機以 sandbox 規則被改。6 支 playbook 的 18 道 gate 改標 `always`，freeipa-ca-trust、internal-endpoint（兩個 play）、reverse-proxy 補上 cross-check；新增 lint `TestRegression_StageGatesAlwaysRunInTaggedPlays`、`TestRegression_ApplyPlaysWithConfirmGateHaveCrossCheck` | pilot |
| 2026-10-01 | v1.38 | §4.3 新增第 7 點：pilot 呼叫 playbook 時，stage 要依每次 run 的目標主機的環境 group 決定，staging/prod 要帶操作者的確認。修正 `pilot host decommission` 完全不帶 stage、staging/prod 主機無法下架的問題（`StageScope`、`apply`/`resume` 的 `--confirm-staging`/`--confirm-prod`/`--staging-attested-within-hours`、TUI 確認畫面） | pilot |
| 2026-10-01 | v1.39 | §4.5 新增第 11 點：loop 累加的 fact 在空 loop 時不會被設定。修正 `internal-endpoint-apply.yml` 的 `internal_endpoint_normalized`（`endpoints: []` 時 decommission verify 查詢報 undefined），新增全 repo lint `TestRegression_LoopAccumulatorsAreInitializedOrGuarded` | pilot |
| 2026-10-01 | v1.40 | §4.4 補一點：assert/fail 檢查本身也要能在 `--tags` run 執行——輸入檢查標 `always`，流程中間的驗證標所屬步驟的 row tag。修正 10 支 playbook 共 20 個沒有 tag 的檢查，新增全 repo lint `TestRegression_NoUntaggedChecksInTaggedPlays`；`preTaskGateNotAlwaysAllowlist` 清空 | pilot |
| 2026-10-01 | v1.41 | §4.4 補兩點：(1) rescue 與 block `always:` 區段在 `--tags` 下一樣會被篩選，帶 tag 的 run 失敗時不會回滾。8 支 playbook 的 rescue 改標 `always`，連同它們讀的 snapshot/升級判斷（pam-oidc-sshd Step 1、agent-controller/detection-engine Step 3–5 與新增的 Step 3d 備份目錄；其中 detection-engine 的 Step 3–5 已在 #190 改標 Step 6 的 tag、agent-controller 的待 #195，見 v1.58）；新增全 repo lint `TestRegression_RescueRunsWheneverItsBlockDoes`，其餘 12 支列入 ratchet allowlist。(2) 帶 row tag 的 task 讀的 register/set_fact，setter 也要在同樣的 `--tags` 下執行，否則用 default 讀；修正其中 6 支的 17 處（container `restart:` 判斷、pam-oidc-sshd Step 4、agent-controller listen address），新增 lint `TestRegression_TaggedTasksReadOnlyWhatTheirTagsSet`，其餘 15 支列入 allowlist | pilot |
| 2026-10-01 | v1.42 | §4.4：其餘 12 支 playbook 的 rescue 改標 `always`，連同 rescue 讀的 snapshot/inspect（freeipa-nfs-server 的 exports 快照、freeipa-realm-replacement 的 tar 快照、pilot-access-target-policy 讀現有 drop-in），`rescueTagGapAllowlist` 清空；其中 8 支的 32 處 row-tag 前置讀取一起修（`restart:`/`when:` 的 `is changed` 改讀 default、只讀的偵測 task 標 `always` 或 reader 的 tag），`taggedPrerequisiteAllowlist` 剩 7 支；`AlwaysTagPrerequisite` lint 接受 `x is defined` 檢查；兩支前置 lint 都會展開 `include_tasks`/`import_tasks` 檔案裡設的 fact，抓到並修正 5 支 playbook 的 `/etc/hosts` pin 讀未標 tag 的 resolver include（wazuh-manager C10、wazuh-fim C7、audit-log-forwarding C15、log-shipping C5、restic-backup C10） | pilot |
| 2026-10-01 | v1.43 | §4.4：修正其餘 7 支 playbook 的 17 處 row-tag 前置讀取（`is changed`/`.changed` 改讀 default；freeipa-identity 的 HBAC/sudo lookup 補 C14/C17；gateway-scope 的計算與 kinit 標 `always`；pilot-access-gateway 的 Step 13 與 admin kinit 補 AG12/AG_service），`taggedPrerequisiteAllowlist` 清空；freeipa-identity 的 admin kinit/kdestroy 改 `always`、pilot-access-directory/pilot-session-store 的 kinit/kdestroy 補 AD_service/SS_service，新增 lint `TestRegression_IpaCommandsHaveAKinitForTheirTags` | pilot |
| 2026-10-01 | v1.44 | 新增第 40 支 apply playbook `dns-apply.yml`:`dns` role 從 `core-infra-provider-apply.yml -e infra_role=dns` 拆出,改成 FreeIPA 前的第一層 unbound 快取 DNS(inventory 有 FreeIPA DNS 時內部網域自動送到 FreeIPA,其餘送到使用者設定的 upstream;spec `docs/verification/dns.md`);`site.yml` 順序移到 freeipa-server 之後;`core-infra-provider` 只剩 NTP(row 重新編號 C1–C3)。同時修掉三個既有 bug:play `vars:` 的 `dns_zones: []` 蓋掉 group_vars、`group_vars/dns/` 目錄讓 `group_vars/dns.yml` 整個失效、scaffold 把範例的假 zone 複製成真設定;`pilot inventory lint`/`generate`/`pilot edit` 加上 group_vars/host_vars 遮蔽偵測;§4.3 清點更新為 40 支;§4.2 不需新增 restic 範例(只寫 `/etc`) | pilot |
| 2026-10-02 | v1.45 | §4.5 新增第 12 點：`{{ }}` 模板裡的 `\\` 不會被還原成 `\`，regex 靜默失效。修正 pilot-access-gateway AG82 的 `..` 拒絕訊息與路徑正規化，新增全 repo lint `TestRegression_JinjaTemplatesUseSingleBackslashes`（allowlist 一處：`freeipa-dns-apply.yml` 的 `[ \\t]`）與語意測試 `TestJinjaTemplateBackslashSemantics` | pilot |
| 2026-10-02 | v1.46 | §4.4 補一點：mutation 之前必須先跑的記錄/檢查 task 要帶齊 mutation 的每一個 tag，只該在 restart/health 之後做的清理在 `--tags` run 要自己確認前提。修正 pilot-access-gateway：AG82 的舊 token 路徑記錄補上 Step 11 的 AG01/AG41/AG42/AG94，刪除改成等沒有待生效重啟、config 不再指向 token、health 通過；錄影政策降級檢查補 AG94、AG81（PR #19 review）| pilot |
| 2026-10-12 | v1.47 | §4.5 新增第 13 點:互斥 task 的 register 結果不准用 `combine()` 合併(被跳過的 task 帶 `changed: false`),單檔 bind mount 在檔案被換掉後要比對 container 實際看到的內容再決定重啟。修正 `prometheus-apply.yml`(有 Alertmanager 時設定變更從未重啟 container),新增共用 `tasks/container-file-mount-drift.yml`、全 repo lint `TestRegression_RegisteredResultsAreNeverCombined`、`prometheus.md` C20;同一個檢查接上其餘 7 支 playbook 的 9 個掛單檔的 container,新增 lint `TestRegression_FileMountedContainersRestartOnStaleMounts`(也檢查 include 與 container 的 `when:` 相同);檢查的 task 一律 `no_log`(inspect 含 env、密碼檔的 hash),由 `TestRegression_ContainerFileMountDriftHidesWhatItReads` 鎖住 | pilot |
| 2026-10-13 | v1.48 | §4.5 第 3 點、§5.7:15 支 apply playbook 把 60 個 contract `groupVars` 或 `group_vars/<role>.example.yml` 記載的變數宣告在 play `vars:`,蓋掉 inventory 的值(agent-controller、dashboard、dcgm-exporter、detection-engine、freeipa-client、gateway-scope、host-monitoring、log-shipping、pilot-session-store、prometheus、restic-backup、snmp-exporter、thanos-query、wazuh-fim、wazuh-manager);改用 stage gate 之後的 `always` `set_fact` 補預設值(必填 secret 與已在讀取處 `default()` 的變數只移除),預設值不變。新增全 repo lint `TestRegression_ApplyPlayVarsDoNotShadowInventoryInputs` 與在 localhost 實際跑 Ansible 的 `TestRegression_InventoryInputsReachThePlay` | pilot |
| 2026-10-14 | v1.49 | §4.5 新增第 14 點：`kinit` 一律寫進私有 credential cache（`tasks/freeipa-private-ccache-open.yml`/`-close.yml`），不准寫進預設 cache 後留著。修正 issue #69 列出的 10 個檔案（freeipa-server、gateway-scope、internal-endpoint、4 支 `playbooks/check/*`、NFS server decommission、dns fixture），新增全 repo lint `TestRegression_KinitUsesAPrivateCredentialCache`（已會 `kdestroy` 的 13 個檔案列入 ratchet allowlist）；被中斷的 run 留下的 cache 只由同一個執行帳號清除，別的帳號的 cache 不碰（`TestRegression_PrivateCcacheOpenLeavesOtherUsersCaches`） | pilot |
| 2026-10-14 | v1.50 | §4.5 第 3 點、§5.7:play-vars lint 改成對每支 apply playbook 檢查所有 contract 的 input(log-server 的 `siem_log_root` 是 log-shipping 的 input,log-server 卻仍用 play vars,Promtail 找不到可 tail 的檔案、apply 失敗);新增 `TestRegression_SpecInputsAreDeclaredContractInputs`:spec 變數契約表列出的變數必須宣告在 contract `groupVars`(尚未處理的 15 個元件列在 `undeclaredSpecInputsAllowlist`,見 issue #81)。log-server、audit-log-forwarding、log-shipping 的變數契約表變數從 play vars 移到 `always` `set_fact`,並宣告進各自 contract;共用的 `siem_log_root`、SIEM 埠與 logrotate 次數的空值/null 一律回到預設,由 `TestRegression_SIEMSharedInputsResolveTheSameOnEverySide` 鎖住兩邊一致;audit-log-forwarding 在 client 的 `siem_forward_port` 與 inventory log-server 的 `siem_receiver_tcp_port` 不一致時 fail;log-server 拒絕系統或共用目錄當 `siem_log_root`(寫出的路徑與 `realpath` 解析後的真實路徑都檢查),既有目錄必須已是本角色建立的狀態(只有 `lost+found` 的新掛載檔案系統根目錄例外);SIEM port 與 `loki_port` 必須是 1–65535 的十進位整數;logrotate 設定檔的 `validate` 只在 `logrotate -d` 回報這個檔案本身的錯誤時失敗,並先安裝 logrotate;SELinux 主機上 rsyslogd(`syslogd_t`)只能用 `syslogd_port_t`/`rsh_port_t` 的 TCP port,非預設的 SIEM port 由 `tasks/rsyslog-selinux-tcp-port.yml` 標成 `syslogd_port_t`(被其他服務占用的 port 直接 fail),audit-log-forwarding spec 新增 C22 檢查 rsyslogd 對轉送埠的連線真的建立。preflight 與 repair 共用 `contract.ValueMatchesType`:`integer` 接受 `ansible-inventory` JSON 的 float 與十進位字串,修正既有 integer input(例如 `dns_cache_max_ttl`)寫在 group_vars 時 preflight 一律失敗的問題;port 一律宣告成 `integer` | pilot |
| 2026-10-14 | v1.51 | §4.5 第 14 點改寫（#72 合併後的 follow-up）：原本列在 allowlist、宣稱「已會 `kdestroy`」的 13 個檔案其實在失敗、`--tags`、`KCM:`/`KEYRING:` collection 時留下 ticket，pilot-access-gateway 根本沒有 `kdestroy`——全部改用私有 cache，lint 不再有 allowlist，並且也接受 tempfile/`MEMORY:` cache；close 重設 `pilot_krb5ccname`、`--check` 不刪過期 cache；`ipa` lint 檢查 cache 一致；`pilot-gateway-scope.md` C1–C3 與 `internal-endpoint.md` 六列改用 ldapi 讀 LDAP（原本靠洩漏的 ticket 才通過）；新增 `TestRegression_SpecProbesSplitInAnsible`；`vm-target run --sandbox` 複製整個 `playbooks/`; `spec.NeedsBecome` 把 `ldapi://`、`-Y EXTERNAL` 視為需要 root:`pilot-gateway-scope.md` C1–C3、`freeipa-identity.md` C1–C24、`freeipa-server-replica.md` C14/C15、`freeipa-dns.md` C1 原本以 SSH 使用者身分執行,只因 vm-target 的 SSH 使用者是 root 才通過(`TestRegression_LdapiExternalRowsRunAsRoot`);`freeipa-identity.md` netgroup 撤銷 SOP 的手動加成員改用 ldapi `ldapmodify`。#79 也新增 v1.50,後合併者重新編號 | pilot |
| 2026-10-14 | v1.52 | 新增 `login-probe-apply.yml`（GitHub issue #11：每站外部 SSH/PAM 登入探測；以 FreeIPA canary 帳號經系統 OpenSSH 真實登入，並經 node_exporter textfile collector 發布狀態）；同時新增 host-health / login-probe 告警與 Alertmanager inhibit 規則、topology fixtures、decommission target reconciliation 與 regression coverage。Prometheus spec 保留主線 C20–C22，login-probe 驗收項目編為 C23–C24 | pilot |
| 2026-10-16 | v1.53 | §4.5 新增第 15 點：密碼不得插進 shell 或 free-form `command:` 字串。PR #92 的 3 個 FreeIPA kinit task（replica forwarder、replica self-register、primary dnsconfig-mod）改用 `argv` + `stdin`；新增全 repo lint `TestRegression_NoSecretInCommandText`（既有 33 處列入以 task 數計算的 ratchet allowlist，#118 追蹤）與行為測試 `TestRegression_FreeIPAKinitTasksPassPasswordUnchanged`。#79（v1.50）、#80（v1.52）也新增列，後合併者重新編號 | pilot |
| 2026-10-15 | v1.54 | §4.5 新增第 16 點:`ipa` 的長選項接受唯一前綴,不存在的選項會被靜默當成另一個選項。修正 host decommission 的 HBAC/sudo 直接引用查詢(`--host=` 被當成 `--hostcat`,永遠 0 筆,issue #104),新增全 repo lint `TestRegression_PlaybookIPAOptionsExistInIPAHelp` | pilot |
| 2026-10-28 | v1.55 | §4.5 第 2 點：fact 也會活過 play。`site.yml` 對同時在 `dns`、`freeipa-client` 的主機 include `tasks/freeipa-server-pool.yml` 兩次，replica 清單重複、duplicate-FQDN gate 失敗（issue #157）；該檔開頭重置 `freeipa_server_pool_replicas`。新增全 repo lint `TestRegression_LoopAccumulatorsAreResetBeforeTheirLoop`（既有 20 處列入 ratchet allowlist）、runtime 測試 `make freeipa-server-pool-test`（CI Playbook lint job） | pilot |
| 2026-10-27 | v1.56 | §5.7 一致性表新增「名冊 `freeipa.admin.password` ↔ vault `ipa_admin_password`」(issue #146):只改 vault 會讓 freeipa-nfs-server 的 no_log gate 失敗且看不出原因。`pilot edit` 改 `.vault/main.yaml` 的 `ipa_admin_password` 時同步 workspace 名冊(只認 deploy 預設載入的這份、只寫這個 workspace `.vault/` 目錄裡的名冊,plan 不碰真實檔且與 apply 預覽相同的寫入、失敗的 apply 會一併 rollback、原子寫入)、未同步的名冊列在 banner 與 plan/apply 的 warnings、deploy/reconcile preflight 對不一致發 warning、nfs-server 的密碼一致性拆成不加 no_log、排在 stage gate 之後的獨立 gate;三者都指向唯一有效的修正:手動改名冊(pilot edit 只在密碼改變的那次存檔同步,再存不會補)。名冊不能改成 `{{ ipa_admin_password }}`:`pilot access`/`identity drift`/`roster remove-*` 只載入名冊。同一 PR 的 review 修正:§5.11 新增第 5 點,所有名冊 writer 改用 `lockRosterFile` 鎖 canonical 檔案(`secretpath.Canonical`),修掉 symlink 繞過鎖、migrate/remove 互不排斥、migrate 把 symlink 換成一般檔案、十幾個 writer 沒鎖的問題,新增全 package lint `TestRegression_RosterWritersLockCanonicalTarget`。Re-review 第二輪:lock 檔以 `O_NOFOLLOW` 開啟並對 fd chown(root 執行時不會截斷或 chown symlink 指向的檔案)、只能讀的 lock 檔照樣上鎖、打不開時回傳說明修法的 `ErrRosterLockFile`、不需寫入時不取鎖,`pilot edit` 對被持有的名冊顯示 banner 而不結束 session;名冊密碼只認 YAML 字串(沒加引號的數字跟 Ansible 一樣視為不一致);plan 透過被複製的 workspace 辨識名冊;apply rollback 只還原仍是本 session 寫入內容的名冊;guard 涵蓋 `os.OpenFile`/`os.Create` 寫入、method 與真正的 lock target,`ansible-vault edit` 執行期間持有名冊鎖。第三輪:自動化／MCP 遇到被持有或 lock 檔不能用的名冊時該步失敗並 rollback(MCP 回傳錯誤),終端機仍只顯示 banner;`ansible-vault edit` 的鎖只在 editor 執行期間持有;名冊寫入改為原子替換;lock 檔以 `O_NONBLOCK` 開啟;rollback 對同一檔案只還原一次、不把別人改過的名冊算成失敗;沒加引號、YAML 1.1 或 1.2 可能讀成非字串的密碼(名冊與 vault 兩邊)一律提示加引號,YAML 1.1 的判斷以 `make identity-secret-test` 對真實 Ansible loader 驗證。第四輪:名冊寫入只剩一套寫法 `writeLockedRoster`(拒寫不可寫的名冊;hard link、ACL、給不了擁有者時原地覆寫,否則同目錄暫存檔 rename;root 執行時新名冊與 migration 備份的擁有者正確;取鎖後清殘留暫存檔);密碼值的判斷收斂成 `ansibleScalarKind`(`!unsafe` 視為字串並在同步時保留,`vaultfile.Set` 寫入時改成字串 tag,沿用 vault 密碼建立名冊時不沿用模板、`!vault` 或非字串);vault 存檔改為 Prepare → 寫 vault → Commit,要跟著改的名冊被鎖住時整次存檔拒絕(每個入口一致,plan 以 `ProbeRosterWrite` 檢查真實名冊),`Run` 回傳 warnings、`--actions` 印到 stderr;plan/MCP apply 不寫 `.vault/` 以外的名冊(`errRosterOutsideEditScope`),plan 啟用 freeipa-nfs-server 時改寫複本並記錄真實路徑;busy lint 涵蓋所有綁定形式與 `cmd/pilot/cmd` 全部檔案;gateway 測試 harness 一併掃 stderr;新增 `make root-test` 與 CI job "Root-only ownership tests"。第五輪:plan/MCP apply 對 `.vault/` 以外的名冊先在副本上試做,只在真的要改時拒絕(啟用 freeipa-nfs-server 而外部名冊已有 `nfs.servers` 時不再失敗,與 main 相同);Prepare 與 plan 的探測(`ProbeRosterWrite`)檢查 `writeLockedRoster` 會拒絕的名冊(`openRosterForWrite`/`ErrRosterNotWritable`:不能寫、不是一般檔案、symlink),不能寫的名冊也讓存檔拒絕、plan 失敗;writer 碰到被持有的 lock 重試最多 250ms,plan 的探測不會害它失敗;暫存檔只在權限錯誤時改走原地覆寫;vault 舊值或新值是 inline `!vault`、舊值是模板時提示手動確認,preflight 一致。第六輪(獨立 review 對照 main 的回歸;兩條平行修正合併成同一套機制):`lockRosterFile` 在建立 lock 檔之前先確認能寫名冊(不能寫的不留 lock 檔),lock 檔以 `O_EXCL` 建立並依名冊的 group/other/ACL/擁有者給讀取權(既有的 `0600` 會補上);lock 檔任何非「被持有」的開啟/fstat/flock 失敗都是 `ErrRosterLockFile`(`EROFS` 跟 `EACCES` 一樣改以唯讀開啟既有 lock 檔),罕見的 open/flock/路徑解析錯誤以測試用的 `InjectFileFault` 注入(其他測試接縫見 §5.11 第 5 點);probe 與 writer 同順序(先名冊、再 lock 檔),dry-run migration 不取鎖;Prepare 只把讀取/判斷的錯誤(`ErrRosterNeedsHandEdit`)列為「未同步」,其他錯誤一律拒絕存檔(四個入口一致,以每個拒絕原因 × 入口的矩陣測試鎖住);換名遇 `EBUSY`/`EXDEV`/`EPERM`/`EACCES`(單一檔案 bind mount)改原地覆寫,原地變大前先 `fallocate`;暫存檔先 fchown、fchmod、比對延伸屬性才寫入內容,屬性不同(目錄 default ACL、SELinux label、`user.*`)改原地覆寫;跨行的 admin 密碼拒絕同步;plan 對相對路徑的 `freeipa_roster_file` 依真實 workspace 解讀,指進 `.vault/` 的 symlink 算 session 的檔案(寫法 × 名冊狀態 × 入口的矩陣測試),plan 的錯誤與 warnings 用真實路徑;含 secret 的暫存副本(plan 的暫存 workspace、試做副本、加密名冊解密後的明文)都放在 `secretpath.PrivateTempDir` 建的 pid 命名 `0700` 目錄(migration 的明文候選檔不在其中,仍是名冊旁的暫存檔),下次建立時清掉已結束 pilot 留下的;「請加引號」只看新存的值;`RemoveRosterFile` 刪 `lk.target`,guard 涵蓋刪檔、`renameRosterTemp`、`rosterLock` 字面值;已知限制:hard link 各自有 lock 檔、單一檔案 bind mount 的容器內外不互斥。第七輪:apply 的 rollback 不再以步驟前後的檔案差異推斷誰寫了名冊(別人在快照之後、session 寫入之前存的修改會被還原掉並回報成功),改由 `inventory.RosterJournal` 在 `writeLockedRoster` 記錄每次寫入前後的內容,rollback 只還原 session 自己的寫入蓋掉的內容,無法歸屬、寫入不成鏈或中途失敗的名冊留給人工檢查(§5.14 第 7 點),新增全 package lint `TestRegression_RosterBytesAreWrittenOnlyByWriteLockedRoster`;rollback 結果的 `After` 改為 rollback 後的實際狀態;寫入失敗時只有原地覆寫寫到一半可能改到名冊,錯誤包 `errRosterPartlyWritten`(journal 的 `Failed` 也以它判斷);schema 升級在建立備份之前拒絕不能寫的名冊(原本留下 `.bak` 並回報「rollback failed」),只在原地覆寫寫到一半時經 `writeLockedRoster` rollback(journal 一併記下);預查以讀到的內容判斷空檔;plan 讀子目錄裡 vars 檔的 `freeipa_roster_file`;plan 拒絕存 vault 時的錯誤與 banner 不再列出暫存複本的路徑;`freeipa_roster_file: ~/…` 展開 `~`(§5.11 第 1 點);`ansible-vault edit` 只對名冊取鎖;freeipa-nfs-server 的 no_log gate 訊息列出檢查條件,並註明 Ansible 無法展開的密碼值會在錯誤的 Origin 段落印出。第八輪(review of 3a4d4a3,兩個 P2、兩個 P3):(1) hard link 不再繞過鎖:`lockRosterFile` 在兩組 sidecar 之後,名冊有其他 hard link 時再 flock 名冊自己的 inode(`rosterLock.identity`;被持有 `ErrMutationLocked`、其他失敗 `ErrRosterLockFile`,`ProbeRosterWrite` 取 shared;只有一個名字的名冊不取;取鎖後才多出 hard link 的寫入被拒絕),新增 `inventory.RosterFileKey`(canonical path 或 `inode:<dev>:<ino>`)作為鎖、journal(記錄與 `ErrRosterJournalBusy`)、apply rollback 分組與 `rosterCandidates` 去重共用的唯一檔案身分,§5.11 第 5 點「已知限制」只剩 bind mount;(2) plan 的暫存複本保留 `.vault/` 名字之間的別名結構(複本內的相對 symlink),`.vault/ipa-identity.yaml` 與 `.vault/group-roster.yaml` 都連到 `.vault/actual.yaml` 時 plan 與 apply 的 `AffectedFiles`/diff/warnings 一致;(3) rollback 判斷哪些 `.vault/` 檔案是名冊只看執行前狀態與 journal,不看 session 留下的內容,plain 的 `main.yaml` 被加上 `groups` 等 key 不再被當成名冊(runbook §4.5「非名冊 `.vault/` 檔一律還原」因此成立),加密的非名冊檔留給人工但不印密碼提示;(4) apply 的 journal 在 rollback 前 `Stop`(不再記錄、保留 claim)、rollback 後才 `Close`,另一個 workspace 的 apply 在 rollback 期間註冊不進來(`workspace_locked`),不會把還原寫入記成自己的;第九輪(review of bb3d18e,P3):`PrivateTempDir` 清掃「已結束」的 pilot 時不再以 pid 判斷(別的 PID namespace 共用 `/tmp` 的 pilot 看不到 pid,刪掉還在用的 plan 暫存目錄,`label "nexus" not found` 的 flake):每個目錄有 `.pilot-alive` 標記檔,建立者持有它的 flock 直到結束,清理者只在拿得到鎖時刪(§5.14 第 5 點);沒有標記檔的舊目錄要超過 10 分鐘且 pid 不在自己的 namespace 才刪;`InjectFileFault` 與 `PrivateTempDir` 的涵蓋範圍改寫成實際範圍(§5.11 第 5 點);`RemoveRosterFile` 不經 journal,呼叫端要先 `Stop`/`Close` journal(§5.14 第 7 點)。實跑狀況:candidate `3b4bdb1` 曾對兩台全新 VM 實跑(`docs/evidence/freeipa-nfs-server/2026-10-28-3b4bdb1.md`);之後併入的 Go 程式碼與 `freeipa-nfs-server-apply.yml` 的 gate 訊息文字都變了,所以對 candidate `22cad092` 重跑了一次(`docs/evidence/freeipa-nfs-server/2026-10-28-22cad09.md`:L1–L6 通過、gate 的通過/失敗/復原、`pilot edit --actions` 輪替、名冊被持有時拒絕、hard link 名冊被持有時拒絕、secret scan 0 筆)。第十一輪的程式碼(循環 YAML 守衛、CI 接線、併入較新的 main)之後又對 candidate `09119dd` 重跑一次(`docs/evidence/freeipa-nfs-server/2026-10-29-09119dd.md`:同樣的 L1–L6、gate、輪替、busy 與 hard link 檢查,另加循環與 40 層 fan-out 名冊:`pilot edit --actions` 不當機不卡住、vault 照存、名冊原樣;有環時警告指名「alias 或 merge key 指向自己」,fan-out 時警告是 YAML 函式庫的 `excessive aliasing` 上限、名冊沒有 admin 密碼則沒有警告;secret scan 470 個檔案 0 筆,過程中的一次歸檔錯誤〔第一次掃描命中的是操作者存在 log 目錄的四份「前」副本〕與重跑都記在紀錄裡)。實機只走了 `pilot edit --actions` 的存檔路徑、hard link 名冊的 inode 鎖、循環/fan-out YAML 守衛(`pilot edit` 同步與 `pilot deploy --preview-only` 的 migration 步驟)與 playbook chain;apply rollback 的還原路徑、plan 的探測(`ProbeRosterWrite`)、MCP plan/apply 與暫存目錄的 flock 清掃沒有實機觸發,只有本機單元與整合測試。第十輪(review of 374a7ca):(1) rollback 不再移除別的 process 在 apply 期間建立的名冊:快照沒有、journal 也沒記錄的 `.vault/` 檔案依現在的內容分類(加密、名冊 key 是 mapping/list、或 workspace 指定的名冊就保留並列入 warnings;在某一步執行期間出現的留給人工),只有 scalar-only 的新檔案才移除(§5.14 第 7 點);(2) `PrivateTempDir` 測試的 held-marker 計數不再依賴測試順序,sweep 測試涵蓋 marker 是 symlink/目錄/mode 0000/他人擁有的情況;(3) `ProbeRosterWrite` 的 shared inode 鎖改用可讀的 fd(以 fcntl 模擬 flock 的 NFS 對 write-only fd 的 shared lock 回 EBADF;可寫不可讀的名冊仍用 write-only fd)。第十輪的程式碼只有 `--actions` 存檔路徑走到的部分經過實機驗證,其餘(見上)只有本機測試。第十一輪(review of 8a5062a9,兩個 P2):(1) 名冊/vault 的 YAML alias 圖有環(`freeipa: &f {<<: *f}`)讓 `mappingValue` 遞迴到 stack overflow(fatal),無環的 40 層 merge fan-out 要 2^40 步而卡住,`pilot deploy`/`reconcile` preflight 與 `pilot edit` 同步都會碰到;改以 `parseYAMLDocument`/`checkAliasGraph` 在走訪前驗證一次、`mappingValue` 帶 visited、`resolveAlias` 設上限,循環的名冊回報為需手動修改(§5.11 第 6 點);(2) CI 的 `image` job 沒有 `needs: root-tests`,main push 可在 root 測試紅燈時發佈 image 並移動 `latest`,補上並新增 `TestCIImageWaitsForEveryValidationJob`(§5.11 第 5 點);已併入 main。這輪的程式碼已對 candidate `09119dd` 實跑(見上)。第十二輪(review of 09119dd7,三個 P3,只改測試、`ci.yml` 與文件,正式程式碼與實機驗證的 `09119dd` 相同):(1) `resolveAlias` 的 16 層上限(`maxAliasHops`)新增 `TestResolveAliasHopBound`(自己指向自己的 alias、17 層與剛好 16 層的手建 alias 鏈,每個案例在 `runIsolated` 子行程跑,拿掉上限會卡住而失敗);(2) `TestVaultSaveRosterSyncParity` 的 `notEditable` 分支除了錯誤指名 `main.yaml`,也斷言拒絕原因(`複雜 YAML`),別的錯誤不再冒充編輯器的拒絕;(3) `playbook-lint` job 的 `timeout-minutes` 從 30 改 40:它跑的 Makefile target 的 Go `-timeout`(identity-noop 5m、identity-ssh-cache 10m、identity-secret 10m+5m、freeipa-server-pool 5m)加總 35m,這個 PR 多加的 5 分鐘讓總和超過原本的 30(main 上剛好 30);這些 `-timeout` 是單步卡死上限,job 平常約 20 分鐘,新增 `TestCIJobTimeoutCoversMakeTargetCaps`(§5.7 一致性表),job 預算低於所跑 target 的 `-timeout` 總和就失敗。alert-rules-test 的 go test 沒有明確 `-timeout`(沿用預設 10m/package),不計入這個總和。第十三輪(只改 CI 預算,沒有正式程式碼、playbook、spec 變更):`Go test` job 的 go test per-package `-timeout` 由 30m 改 45m(`make test` 與 `make test-race`)、job `timeout-minutes` 由 45 改 60,因為 `internal/spec` 已長到超過 30 分鐘:CI 在 `panic: test timed out after 30m0s` 失敗,`main` 最近三次 push 也一模一樣(runs 40802511042、40802136845、40793595116),所以這與本 PR 的內容無關,只是這個 PR 要能顯示綠燈就得一起修。餘裕:`448cf330` 上 `internal/spec` 本機約 1760 s(29.3 分鐘),45m 約為其 1.5 倍,CI runner 與 `-race` 更慢,餘裕比這個數字小,套件再成長時要重新評估(拆套件或平行化)。`TestCIGoTestTimeoutCheckCatchesDrift` 的案例改用 45m/60m,並新增剛好等於 45m+10m 通過、舊的 45m job 預算(對 45m go timeout 不足)與少一分鐘會失敗的案例 | pilot |
| 2026-10-31 | v1.57 | §1.3、§2.1、§3：移除 `TestRegression_SpecAndInventoryAgree` 的引用。這個測試在 Git 歷史裡從未存在（名字只出現在文件與測試註解），§1.3「spec 與 inventory 不一致 CI 會 fail」並不成立；vm-target 的參考 inventory 要有 VM 在跑才讀得到，CI 也無法比對。改為寫明沒有測試會抓這件事，對齊靠執行前讀 inventory 與事實快照裡的 A/B 決定；範本檔名更正為 `core_infra_provider_db_regression_test.go`；`internal/spec` 七個測試的註解、`core-infra-provider-db` runbook 與 freeipa-client HA 設計文件一併更正 | pilot |
| 2026-11-01 | v1.58 | §5：凍結 candidate 前本機只跑 diff 觸及的 package 與新增 regression，完整 `go test ./...` 與 `-race` 交給 CI 的 `Go test` job；§5.7 第 4 點同步改寫。起因：回顧 10-28～11-01 的 13 個 pr-ready session，一輪約半天，時間花在每個 HEAD（含 evidence-only commit 與 merge main）重跑本機全套（同機 3–17 個 session 時 35–60 分鐘）、CI（30–47 分鐘）與 reviewer，以及 P3/P4 polish 輪與過夜等待的提問；pr-ready skill 新增「Pilot: cycle-time rules」，`pr_gate.py` 比照 `issue_gate.py` 接受 evidence-only delta 上的 receipt 與 review（`receipt_reuse`），`tmp/go.mod` 把 gitignored `tmp/` 隔成另一個 module 讓 `./...` 不再編譯 scratch checkout，`make lint` 拒絕 golangci-lint v1 | pilot |
| 2026-11-01 | v1.59 | §1.2、§1.4、§6：evidence record 改為 pilot 產生機器部分——`pilot vm-target test`／`topology test` 加 `--evidence-record`，寫出 tested commit/tree、執行閉包（playbook、include、template/copy/script、vars、spec、contract、repo 內 `-e @file`）的 Git blob id 與 SHA-256、target 與 rendered inventory、每步 PLAY RECAP、verify verdict、secret 掃描；操作者只補「失敗路徑」與「未涵蓋」兩段。record 改成一個變更一份（`docs/evidence/<feature>/<change>.md`）、每個 candidate 就地覆寫，手寫段落自動帶到新 candidate；pilot 同步改寫 `LATEST.md`，spec/runbook 改連 `LATEST.md`（evidence-only），重新驗證不再動 spec/runbook。新增 `pilot evidence closure` 單獨印閉包；`internal/evidence` 套件。起因：10-28～11-01 的 record 全部手寫（7–38KB、一支 PR 3–4 份），reviewer 要對 raw artifact 核數字，PR 204 為修 record 數字多兩個 commit。v1.58 是 PR #223 的列 | pilot |
| 2026-11-01 | v1.60 | §4.4 補回 #190 寫進來、在 #203 合併時連同它的 changelog 列(當時編號 v1.57)一起被刪掉的規則:備份/快照/升級偵測要跟著替換 task 的 tag,不是 `always`,而且 `always` 的 task 不准每次 run 都回報 changed;改寫成 class 層級(kjelly/pilot#189),並依 #203 之後的現況說明 rescue 靠 `always` 的 Step 0e 重設、Step 6 tag 的 Step 4f/5d/5e 授予的 `detection_engine_rollback` fact 還原。新增全 repo lint `TestRegression_AlwaysTaggedTasksConverge`(`internal/spec/always_tag_convergence_regression_test.go`):`playbooks/apply/*.yml` 與 include 的 task 檔裡,`always` 的 command/shell/raw/script 要有不是 `true` 的 `changed_when`、tempfile 要 `changed_when: false`,rescue 除外;ratchet allowlist 兩筆:agent-controller 的 Step 4(待 #195)與 freeipa-realm-replacement 的 trust snapshot(一次性遷移)。既有五個 `always`/tag lint 在 #190 之前的 tag 放回去時都仍通過。順手修 `detection_engine_rollback_tags_test.go` 三處測不到問題的地方:沒選到 Step 6 的 run 沒有斷言 `changed=0`、備份檢查找舊路徑 `backups/pre-upgrade.db`(Step 4 現在寫在 `backups/apply-*/`)、Step 3–6 的 regex 漏掉 3e/4e/4f/5e。agent-controller 的同型寫法仍待 #195,沒有改 playbook | pilot |
| 2026-11-06 | v1.61 | §5.9 第 5 點:新增全 repo lint `TestRegression_SSSDCacheClearsOnlyInVettedHelpers`,`playbooks/**` 內清 SSSD 快取(`sss_cache`、刪 `/var/lib/sss/{db,mc}`)只允許 allowlist 內附理由的三個檔案(`freeipa-sssd-sudo-refresh.py`、`freeipa-ssh-key-cache.py`、`tasks/freeipa-client-server-failover.yml`),allowlist 項目不再清快取時要求移除。起因:SSSD 快取造成授權與撤銷生效時間不一致的 8 個 issue 各自調查,歸納在 umbrella #291(#214 已查明 `sss_cache -E` 不足以套用新 sudo 規則,避免之後又有人用新的 flush 繞過)。lint 先以暫時加入的 `sss_cache` playbook 驗證會 fail,移除後通過 | pilot |
| 2026-11-06 | v1.62 | `docs/actual-run-evidence.md` §4、`.agents/skills/_shared/target-evidence-reuse.md`:合入 main 後的 target evidence 改看 main 帶進來的檔案(kjelly/pilot#304)。`.github/pr-evidence.json` 新增 `non_execution_paths`(`.agents/**`、最上層與 `docs/` 的 Markdown 但不含 `docs/verification/**`、Go test、`.github/**`),只帶進這些且 machine record 的 closure 觸及不到時,gate 自動沿用 target record,pr-ready 也沿用 independent review(check receipt 不沿用);target-run 項目新增 `rerun_paths`,讓 closure 含 unresolved/external 的 machine record 可由 reviewer 以 `unrelated_runtime_changes` 逐檔說明 closure 外的 runtime import,`rerun_paths`(編譯進 pilot 的 Go、contracts、group_vars、共用 task/template/files 等)與 closure 觸及的檔案一律重跑。pr-ready rule 5 改為 Ready 前對齊一次,並依 main 帶進的內容走 align-only 路徑。起因:PR #259 合入只含 skill/文件/一個 lint test 的 main 後,三份 ambient record 因 100+ 個 unresolved fail closed,每次對齊要重跑 2–3 小時;`--evidence-controller=pinned` 只清掉 ambient 那 1–2 項 | pilot |
| 2026-11-06 | v1.63 | Merge train(kjelly/pilot#307):`pr-review-merge` 的 actor 在 MERGE 時不再直接合併,改為保存 evidence 並加 `merge-queue` label;`pr-review-merge/scripts/merge_train.py` 是每個 repo 每台主機唯一的 consumer,依 label 加上的時間處理,HEAD 不含 live main 而 GitHub 試合併乾淨、兩邊沒改到同一檔案時,把 live main 合併進 PR 分支(唯一允許的 PR 分支寫入,不 force)、在合併結果上等 CI、重跑 gate 後合併;衝突或重疊才打回 Draft。`pr-ready` 的 Ready 不再要求 HEAD 含 live main,wait 期間 main 前進不擋。獨立 review 跨越純 base import 沿用(local receipt 不沿用),target evidence 以 HEAD 已整合的 base 判斷、manifest 讀 live main。起因:10/23 起 9 次純因 main 前進被打回 Draft,打回到重新 Ready 合計 60 小時(中位數 3 小時),而 9 次試合併全部乾淨。獨立 review 沿用另要求 HEAD 帶著 base 自 fork 以來的每個變更(`merge -s ours`、衝突解成 PR 那一側都會被拒絕:`base change not carried into HEAD`),train 只處理 gate 當時決定的 HEAD 與自己推的 commit,每次處理先 fetch PR head 與 base,移除 label 在每一步都撤回該 PR,GitHub 失敗讓 PR 留在佇列而不是 dequeue/Draft,需要人處理的 WAITING 讓 PR 離開佇列、run 繼續處理下一個,連續 3 次 ERROR 同樣離開佇列(kjelly/pilot#308) | pilot |
| 2026-11-07 | v1.64 | Merge train 在無人值守前的加固(kjelly/pilot#310,同 class 第四次:「基礎設施失敗被當成 PR 自己的判決」,前三次是 R1-F3、busy lock、`_track_errors`,都只修了呼叫點)。(1) actor 以 `gh pr view` 的 labels 驗證 label(最多讀 6 次、間隔 5 秒,共 25 秒,期間持有 mutation lock),不再讀會落後寫入數秒的 issues listing,否則 #271 上 label、entry、comment 都在,actor 卻回報 `ERROR`;label 之後的 "enqueued" comment 失敗只是 warning,Draft 的確認同樣重讀。(2) train 在 `MERGED` 讀回後、仍在 guard 內,先 drop entry 再移除 `merge-queue` label,兩者失敗只進 warnings,不改變 merge 結果。(3) `Train.git` 每個指令都有時限(`--fetch-timeout` 300 秒、`--push-timeout` 120 秒、`--git-timeout` 120 秒),在獨立 process group/session 執行並設 `GIT_TERMINAL_PROMPT=0`,逾時先對整個 group 送 SIGTERM(git 會自己清 lock 檔)、30 秒後 SIGKILL,結果是 `GitTimeout`;push 失敗或逾時時 commit 留在 `train_commits`,離開 lock 後以 `git ls-remote` 判斷是否已落地。(4) `process_one` 不再把例外轉成會被計數的 `ERROR`:只有 `Train._pr_error` 能產生(merge 或 Draft 已被 GitHub 接受卻讀不到,連讀 3 次),其餘一律停止 run,狀態 `INFRA`、exit code 2、指名 PR 與錯誤、不計數、不 dequeue、不丟 saved review;別的 actor 持有的 lock 仍是 WAITING(exit 0),lock 目錄不能用才是 INFRA;`repo_mutation_lock` 只翻譯取得 lock 的錯誤(先前 lock 內的 `OSError`,例如磁碟滿,被回報成 "Cannot acquire GitHub mutation lock");`load_entry` 只有檔案不存在或 schema 不符才回 None(無權限讀取不再被當成沒有 evidence 而 dequeue);`main` 攔 `Exception`(`KeyError` 不再是 traceback 加 exit 1,與「某 PR ERROR」撞碼);`gh pr merge` 失敗改依 PR 讀回的狀態分流(已 MERGED、PR 變了、merge state 不是 CLEAN、其餘為 INFRA),不依 stderr 字串分類(沒有真實擷取)。全 repo 掃描範圍:`class Train` 每個 `except`、lock、entry 讀寫、`main`;`tests/test_merge_train_infra.py` 的 lint 保證計數結果只在 `_pr_error` 產生(並證明它會拒絕先前 `process_one` 的寫法),注入矩陣讓每個呼叫在第一個寫入之前以五種例外各失敗三次,都不計數、不 dequeue。已知未涵蓋(後續):merge 後下一個 PR 的 `branch_head` 讀取落後、`--pr` 模式在 listing 落後時的 `NOT_AT_HEAD`、push 後 20 秒的等待、GitHub Actions 中斷被當成需要人處理(#309)、timer 與 actor 的 `PRM_STATE_DIR` 不一致、真實 GitHub 的讀取落後時間無法在 CI 重現 | pilot |
| 2026-11-09 | v1.65 | §5.9 第 5 點:更正 v1.61 對 `TestRegression_SSSDCacheClearsOnlyInVettedHelpers` 的描述並補強 lint。v1.61 寫「allowlist 項目不再清快取時要求移除」,但 allowlist 三個檔案中的兩個(`freeipa-sssd-sudo-refresh.py`、`tasks/freeipa-client-server-failover.yml`)的 docstring 或 task `name:` 仍提到 `sss_cache`,真正的呼叫拿掉後 stale 檢查不會觸發(獨立 review 對暫存複本實測)。現在 Python docstring 與 YAML `name:` 不算命中,並新增 `TestSSSDStaleEntryFiresWhenTheRealCallIsRemoved`(對三個真實檔案各拿掉真正的呼叫,要求掃描結果為空)與 `TestSSSDAllowlistProblemsFireBothWays`(未列入與 stale 兩個分支);另擋 `sssctl cache-expire/cache-remove`,單行 argv list(`[sssctl, cache-expire]`、`["sssctl", "cache-expire"]`)也算。偵測不到的寫法(`find -delete`、`mv`、Python 刪除 API、拆成多行或多個 list 項目的 argv、變數組路徑)寫進 §5.9 與測試註解。第一版判斷 docstring 的方式(只看每一行的行首)本身就是 regression:賦值字串(`X = '''…'''`)結尾的 `'''` 被當成 docstring 開頭,之後的程式碼整段不再被掃描(`playbooks/apply/files/wazuh-transaction.py` 約 700 行,對它附加一個真的 `subprocess.run(["sss_cache","-E"])` 仍然通過,獨立 review 實測),base 反而每個非註解行都掃。同 class 的修法不再補字串特例:`pythonProseLines` 以字串狀態掃描整份檔案(單行字串與跳脫、三引號字串、`#` 註解、括號深度、反斜線續行),只在開頭引號決定是不是說明文字(是該邏輯行的第一個 token、結尾引號後只剩空白或註解、不是 f-string);賦值、當參數、接 `.format()`、放在括號裡的三引號字串,連同它結尾那一行,照樣掃描。新增 `TestSSSDPythonProseLines`(精確的行號)、偵測案例的反例(賦值字串、`""", shell=True)`、獨立成行的引數、反斜線續行後的真呼叫)與 `TestSSSDPythonProseLinesMatchPythonAST`(對全部 `playbooks/**/*.py` 以 Python 自己的 `ast` 交叉檢查:被跳過的行必須落在 docstring 內、三引號 docstring 的每一行都必須被跳過、語料必須有非 docstring 的多行字串;沒有 python3 時 skip)。負向證明(暫存的 `git archive` 複本):把兩個跳過函式(HEAD 的 `skipPythonDocstringLine`/`isYAMLNameLine`,現在的 `pythonProseLines`/`isYAMLNameLine`)改成永遠不跳過,`TestSSSDStaleEntryFiresWhenTheRealCallIsRemoved` 與 docstring/`name:` 偵測案例(HEAD 版五個)失敗;關掉 `sssdAllowlistProblems` 任一個分支,`TestSSSDAllowlistProblemsFireBothWays` 失敗;換回舊的行首判斷,新增的反例與 `ast` 交叉檢查在 `wazuh-transaction.py` 失敗,對它附加真呼叫則 `TestRegression_SSSDCacheClearsOnlyInVettedHelpers` 指名該檔案失敗 | pilot |
| 2026-11-06 | v1.66 | §4.0 資料夾表新增一列：`playbooks/apply/<component>-<purpose>.yml`（檔名不是 `-apply.yml`）是只由 pilot 的 Go 程式碼呼叫的內部入口，沒有 contract，仍適用 `playbooks/apply/*.yml` 的全 repo lint 與完整的 §4.3 gate。第一個是 `freeipa-identity-auth-cache.yml`（FreeIPA Go reconcile Phase 2 P2-3：入口 `prepare`／`probe` 兩個模式，把授權快取義務寫進或唯讀探測 FreeIPA 主機的 journal，結果寫成 controller 端的 JSON 結果檔；helper 新增唯讀動作 `auth_inspect`；identity playbook 為 ack task 加 `register` 並在 block 結尾加 `always` 的觀察 task，只在被給了 `pilot_identity_auth_cache_output` 時寫檔）；規格 §5，實跑紀錄 `docs/evidence/freeipa-go-reconcile/pr-284.md` | pilot |
| 2026-11-13 | v1.67 | 新增 `pilot hotfix <子指令>`（容器指令，每個「修正已知環境問題」的情境一個子指令，旗標與 `pilot deploy` 同語意並重用它的 inventory／stage／limit 實作）與第一個子指令 `wazuh-agent-skew`：移除版本比 Wazuh manager 新的 agent，讓之後的 `pilot deploy` 能重裝正確版本（`wazuh-fim-apply.yml` 對 V > M 一律拒絕、沒有降級路徑；既有 `wazuh-agent-decommission.yml` 只刪 `client.keys`、保留套件與 hold，所以救不了）。內部入口 playbook `playbooks/apply/wazuh-fim-agent-skew-hotfix.yml`（§4.0；完整 §4.3 gate，另對被 deregister 的 manager 做環境 group cross-check）、helper `playbooks/apply/files/wazuh-agent-hotfix.py`（版本比較**只在這裡做一次**，Go 只讀 playbook 的 marker；不修改 `wazuh-transaction.py`，重複的常數由 `TestWazuhAgentHotfixConstantsMatchTheTransactionCoordinator` 鎖）、`internal/hotfix`、spec `docs/verification/wazuh-fim-agent-skew-hotfix.md`。設計決定由使用者確認：完整移除（停服務、解 hold、卸載、刪 `client.keys`、manager 取消登記）、以 agent 主機實際安裝版本為準、任何無法判定即整次 fail closed（read-only play `any_errors_fatal` 先判定全部主機，之後才逐台 `serial: 1` 變更；所有不需要先變更才能判斷的拒絕——stage／confirm／環境 group／prod attestation、確認過的主機清單、manager 登記表與 `client.keys` 的比對、做不完的 skewed 主機〔EL 沒有 auditd legacy restart action、`ss` 不能用〕——都在這個唯讀 play，因為 `serial: 1` 的 play 對第二台主機的 gate 會在第一台已被卸載之後才跑；移除順序是解除 policy → 移除 `client.keys` → 卸載 → 清 audit plugin，卸載最後，所以卸載之前的中斷會讓套件仍在、重跑選得到，卸載之後唯一可能殘留的 audit plugin 以 `residue` 狀態〔沒有套件且 plugin 孤立〕被重跑選到；卸載本身被殺掉與 controller 被殺後殘留的 writer marker 不在這個保證內，見 runbook）。順帶發現的 matcher 陷阱：`sh -c '<缺少的 binary> … && echo 0 \|\| echo 1'` 在 `pilot verify --local` 下，shell 自己印的 `not found` 併在 `echo` 前面，讓輸出不是單獨整數，`rc-from-stdout` 抽不出來而退回程序 rc=0，**缺 binary 也 PASS**；inventory 路徑（`ansible --one-line`，ansible-core 2.20.1 的 `(stdout) 1 (stderr) …` 格式）實測不受影響（#332 追蹤，`wazuh-manager.md` C11/C12、`wazuh-fim.md` C10、`wazuh-alert-delivery.md` C1 是同形寫法，未在本變更修）；本 spec 的 C6 加 `test -x` 與 `2>&1`，並由 `TestWazuhAgentHotfixSpecRowsPrintALoneIntegerEvenWhenToolsAreMissing` 對每個 row 鎖「輸出只有單獨的 0 或 1」 | pilot |
| 2026-11-17 | v1.68 | `playbooks/site.yml` 依主機角色 import `freeipa-server-replica`(`freeipa-server` 之後、`dns` 與 `freeipa-client` 之前)與 `freeipa-dns-client`(`freeipa-client` 之後、所有跨角色使用者之前),部分解決 issue #362(`Refs`;`agent-controller` 等 #195)。§4.3 取代原本「不是每個部署都要的穩態角色」的理由(同時也過時:那段把已 import 的可觀測性元件說成還沒接進 `site.yml`),改寫成四點標準(由主機角色表達、可重複執行 `changed=0`、第一次套用可自動進行且前置條件不滿足時明確失敗、不需要額外的單次授權)與目前的歸類,新增元件的 PR 要依這四點說明放進或不放進;這段放在 §4.3 底下自己的小節 §4.3.1,與 stage gate 清單分開(§4.3 的引用不變)。起因:`optInRolesAssignedInScope` 對 `site.yml` 沒有 import 的 opt-in 元件靜默略過(9550b38a 正確地不把它記成已部署),某個 staging 環境重建 replica 主機後,全站 Deploy 回報成功(`failed=0`、第二次 `changed=0`)但那台主機沒有 FreeIPA。真正的原因是缺 import,不是 9550b38a 的篩選。因為這個 playbook 現在是例行執行,`freeipa-server-replica-apply.yml` 在任何變更之前新增三道 fail-closed 檢查(命名為 `G-ip`、`G-pool`、`G-resolve`,不是該 playbook 的 R1/R2/R3 row tag):`G-ip`:`ipa_server_ip` 與 `freeipa-client-apply.yml` 相同的推導(原本預設成這台自己的位址);`G-pool`:多台 replica 要各自設 `freeipa_replica_fqdn` 且不重複(`tasks/freeipa-server-pool.yml` 的同一組規則,原本排在它之後才擋);`G-resolve`:primary 沒有原生 DNS 時 primary 要解析得到這台的 FQDN(`getent ahostsv4` 的位址清單包含 `ipa_replica_ip`,每次 apply 都跑,已 promote 的 replica 也一樣;原本是檔頭的手動前置步驟,沒做會在 `ipa-replica-install` 才失敗且原因被 `no_log` 藏起來)。同一個 play 加上 `serial: 1`(獨立 review 指出 `site.yml` 與 `forks = 20` 會同時升級所有 replica,replica spec §5 禁止,issue #110 的 self-register 失敗也是兩台同時跑):一次升級一台,任何一台失敗或連不上,後面的 replica 與 `site.yml` 後面的 play 都不跑(ansible-core 2.19.2 實測:失敗 exit 2、連不上 exit 4,停下的方式相同,已升級的不還原;refs #110,沒有兩台 replica 的 VM run,所以不宣稱已修);兩個 contract 的 `site.tags` 補成與 import 相同,讓 `--tags freeipa` 會記錄與驗證它們。新增全 repo 守衛 `TestSiteYMLHostRolesAreImportedOrStandalone`(`cmd/pilot/cmd/site_yml_consistency_test.go`)與 `site_yml_day2_roles_test.go`(真實 contracts 與真實 `site.yml` 的選擇、部分 `--limit`,以及用真實 `ansible-playbook --list-tasks` 確認 tags 選得到 tasks),replica 的 `serial: 1` 由 `internal/spec/freeipa_server_replica_site_gates_regression_test.go` 的 `TestRegression_SiteDay2RolesReplicaPlayIsSerial`(結構)與 `TestRegression_SiteDay2RolesReplicasPromoteOneAtATime`(真實 `ansible-playbook`:第一台失敗時第二台不啟動、後面的 play 不跑,拿掉 serial 的對照組則照跑)鎖住。後續 issue:全站部署要列出「inventory 有指定、`site.yml` 不會執行」的主機角色(`agent-controller`、`pilot-access-target-policy`)是 #367;contract `site.tags` 與 import tags 在 8 個元件上不一致(含 `os-patch-sla`)是 #368。行為變更:已把這兩個角色指定給主機的既有 inventory,下一次全站部署就會升級 replica、改寫 resolver | pilot |
| 2026-11-17 | v1.69 | §4.5 第 15 點(issue #118 第 2 批):26 個把密碼插進 shell 指令文字的 task 改成 `ansible.builtin.command` 的 `argv` + `stdin` + `no_log: true`——22 個 kinit(freeipa-dns、internal-endpoint ×3、pilot-access-directory/gateway/session-store、freeipa-client-host-dns ×2、4 支 `playbooks/check` probe、9 個 test fixtures)、3 個 `kadmin.local cpw`(audit-demo、hostauthz-demo ×2)、1 個 389-ds audit 寫入的 `ldapmodify -w`(改成 root 經 ldapi SASL EXTERNAL,不需要 Directory Manager 密碼,寫入失敗會讓 task 失敗;原本 `echo INITIALIZED` 無論 ldapmodify 結果都回報 changed);指令文字 allowlist 從 29 筆降到只剩三個 htpasswd task(第 3 批)。更正本條原本「argv 元素不會被改寫」的說法:`ansible.builtin.command` 預設 `expand_argument_vars: true`,argv 的 `$HOME`/`$name` 會被展開(ansible-core 2.19.2 實測),argv 只留給 FreeIPA installer。開發階段在一台拋棄式 FreeIPA server 上的檢查(FreeIPA 4.13.4、krb5 1.21.1、389-ds-base 2.9.0,BASE 與 HEAD 從同一個 snapshot 起跑;這是 dev-level 檢查,不是 candidate-bound 的正式 evidence,下面的結果只代表這一台 server 當時的狀態):含 `$(touch …)` 與反引號的 admin 密碼讓 BASE 的 `freeipa-client-fixtures.yml` kinit 失敗,而且兩個指令在 server 上以 root 執行,HEAD 同一密碼完成、沒有指令被執行;`kadmin.local cpw` 無論成功、密碼不一致、不存在的 principal、太短、`Too soon to change password`、stdin 提早結束都以 rc=0 結束,失敗原因在 stderr,成功是 stdout 的 `Password for "<principal>" changed.`,所以三個 cpw fixture 改成先用 `kinit -c MEMORY:` 探測宣告的密碼是否已經有效、才 `cpw`,再由一個 `assert` gate 以 kadmin 自己的 stderr 失敗(BASE 的 `printf` 會把 `%s%d` 改寫成別的密碼卻回報 changed,這台 server 上 kinit 以宣告的密碼得到 `Password incorrect`)。candidate 凍結後的六節點 topology run 記錄在 `docs/evidence/secret-stdin/issue-118.md`。guard(`internal/spec/secret_command_text_regression_test.go`):command 的 argv(含 task `vars:` 間接引用,FreeIPA installer 例外)與 `script` 的文字也檢查、`stdin` 帶秘密的 task 必須 `no_log: true`、`secretIdentRe` 加 passphrase/credential/private·signing·master_key/otp;`TestRegression_FreeIPAKinitTasksPassPasswordUnchanged` 改成自動找出全部以 `stdin` 帶秘密的 task(46 個,沒有 row 就失敗),對每個餵 13 個敵意值並檢查 stdin 逐 byte、argv 不含秘密、沒有指令被執行,`TestRegression_StdinHarnessDetectsAShellSpelling` 證明這個 oracle 看得出舊寫法;新增 `internal/spec/secret_stdin_outcomes_regression_test.go`(真實擷取的 kadmin.local 與 ldapmodify 輸出,見 `internal/spec/testdata/kadmin-cpw/`、`ldapmodify-ldapi/`)。`TestRegression_PipefailShellTasksHaveNoEarlyExitReader` 的下限 20 降為 10(pipefail shell task 從 27 降到 13)。不在本批:三個 htpasswd task、FreeIPA installer 的 argv(`expand_argument_vars`)、restic-env 引號、transport fixture 的 `ipa user-mod --password` 空白、docs SOP(#97)。#370（v1.68）也新增列，後合併者重新編號 | pilot |
| 2026-11-18 | v1.70 | §4.5 新增第 17 點:task 結果(`set_fact` 的 facts、loop 的 `item`)不准帶名冊憑證。issues #142/#216(umbrella #354,class `secret-bearing-task-result`):`freeipa-identity-apply.yml` 的 `Fill canonical roster freeipa.server for this reconcile` 把整份名冊(admin 密碼與每個 `users[].password.initial`)`set_fact` 且沒有 `no_log`,另有 8 個走訪 `ipa_active_users` 的 loop 與 `Select active identity objects` 在 `-v`、JSON callback、`ANSIBLE_LOG_PATH`,以及預設 verbosity 下失敗的項目印出每個使用者的 `password`/`force_password`/`preserve_existing`。修法:Fill 加 `no_log: true`;使用者在收斂點分成 `ipa_active_user_credentials`(要密碼的兩個 task,`no_log`)與去掉 `ipa_identity_credential_keys` 的 `ipa_active_users`、`ipa_absent_users`(其餘 loop,失敗時仍看得到 `ipa` 的原因與使用者),不改寫 `ipa_users`(`-e` 優先於 set_fact);`playbooks/test/fixtures/freeipa-identity-fixture-reset.yml` 同步重設新 facts。同類掃描:`playbooks/**` 以 `git grep` 與結構化的汙染分析(路徑敏感,追蹤 `set_fact`/loop `register`)掃過 3,454 個 task;候選 = Fill 與 identity playbook 的 9 個 task(`Select active identity objects` 與 8 個 loop),全部修正;約 30 個命中是誤報(只讀 `freeipa_roster.hosts`/`nfs`/`groups` 或使用者名稱);`RedactSecrets` 對巢狀 mapping 的遮罩是另一個缺陷(#378)。新增全 repo lint `TestRegression_RosterCredentialsStayOutOfTaskResults`(在修正前的 base 的 `git archive` 複本上抓到 Fill 與那 9 個 task,不抓 `Remove stale group memberships`)、自測、`TestRegression_IdentityCredentialKeysHaveOneSource`,以及用真實 `ansible-playbook` 跑整支 playbook 的行為測試 `TestRegression_IdentitySecretFillResultStaysOutOfOutput`(#142)與 `TestRegression_IdentitySecretUserLoopsStayOutOfOutput`(#216)。legacy 的 `-e ipa_users` 密碼若是 Jinja 範本:範本只在設密碼的 `no_log` task 與 `Select active identity objects` 的投影被展開,輸出不帶值;未定義的變數仍在同一個可見的 task 以同樣的訊息失敗。 | pilot |
| 2026-11-19 | v1.71 | §5.7 一致性表新增兩列(issue #394):Go engine 對 `password.initial` 的單純 `{{ 名稱 }}` 引用現在能送出:`pilot reconcile --engine golang` 原本把所有範本都擋成 `password_value_unsupported`(roster 用 `'{{ ipa_default_initial_password }}'` 引用 `.vault/main.yaml` 是文件化的慣例)。受限範本:`password.initial` 剛好是一個 `{{ 名稱 }}`,由**一個** resolver(`inventory.RosterRunVars.UserInitialPassword`)從 `ansible-inventory --list -e @<.vault/main.yaml 絕對路徑> --playbook-dir <root>/playbooks/apply` 對 `freeipa-server` 主機列出的有效變數取值(加密的 vault 檔用環境的 vault 密碼),只在有使用者用到時才列一次(`golangPreflightFor`,預覽、users-groups apply 與混合 run 的三次 preflight 共用);值必須是非空字串,其他一律 `password_value_unsupported`,訊息點名使用者、`password.initial`、原因與(只有 bare reference 時)變數名稱,不含值、也不含非 bare 範本的文字。四個已查證、會悄悄送錯密碼的陷阱各有鑑別性測試:(a) 值在 `Normalize canonical users and groups` include 才被捕捉,在 settings `set_fact`(`identity_admin_principal`、`identity_admin_password`、`ipa_hbac_services`、`ipa_sudo_command_groups`)之後,`set_fact` 優先於 inventory 變數,所以名稱集合不是第一次 render 的 `playbookDefinedNames`(實驗 E3:inventory 的 `identity_admin_password` 被 `ansible-inventory` 列出,playbook 送的是 vault 的 admin 密碼);(b) `!unsafe` 在值之上時 playbook 送字面文字(原本被擋成範本),被 alias/merge 在 `!unsafe` 與一般 YAML 之間共用的值是 `PasswordAmbiguous`(`newYAMLTrust`,與 #341 同一個信任圖);(c) pilot 自己的 `-e` 名稱(`freeipa_roster_file`、`target_group`、`pilot_deferred_hosts`、`pilot_identity_users_groups_engine`、`pilot_identity_auth_cache_output`);(d) normalize task 的 vars。實測更正(`TestRosterUserPasswordValuesMatchAnsible` 對 ansible-core 2.19.2):`item` 不是陷阱——名冊的範本在 loop 項目被展開時(loop 變數還不存在)就 render,`item` 是 inventory 的值,所以拒絕它只是保守,不是防止送錯;`pilot_identity_roster_user` 與 `pilot_identity_with_credentials` 是真的陷阱(task 變數蓋掉 inventory 的同名值)。ansible-inventory 與 ansible-playbook 載入的 `group_vars` 不同(前者載入工作目錄的、後者載入 playbook 目錄的,對 2.19.2 用同樣三個目錄實測),所以列變數時帶 `--playbook-dir`。`ansible-inventory` 的錯誤文字一律不顯示(帶 vault 參數時它可能引用檔案內容)、原始列表不保留;`DesiredUser` 只帶形態、讀過旗標、不含值的原因碼與變數名稱(`DesiredRevision` 是 `fingerprint(Desired)`,會公開在 plan JSON);plan 與密碼來源問同一個 `inventory.PasswordSendable`,沒有計畫的密碼操作的使用者不會被未解析的原因擋下。測試:inventory 單元表(`TestUserInitialPasswordResolvesOnlyWhatTheRunDecides` 等)、對真的 ansible-core 的 oracle(兩種 vault 模式,每個 Go 解出的列 Ansible 送出同樣的位元組,每個拒絕的列記錄 Ansible 做了什麼,`make identity-secret-test`)、cmd 層從 cobra 指令到 FreeIPA 的列(真的 `ansible-inventory`/`ansible-vault`、plain 與加密 vault、hostile 值、server 收到的就是 vault 的值恰好一次、輸出/plan/結果檔/journal/資料目錄都沒有值、假的 `ansible-inventory` 失敗並在 stderr 放 sentinel 時不外洩、混合 scope)。下列單點 mutation 各自在 `git archive` 的暫存複本讓指定的測試因指定的 invariant 失敗:第一次 render 的名稱集合(oracle 的 12 個陷阱列)、拿掉信任圖、inline `!vault` 當文字、空值照送、數字轉成字串、改壞 vault 輸入的配對(兩個 engine 各改一邊)、拿掉 `--playbook-dir`、plan 與密碼來源各自判斷、值進 `Desired`、列變數的輸出進 `ansible.log`、`golangPrep` 印出欄位;例外:引用鏈的上限 8 是 pilot 保守的設計常數,不是 oracle 的 invariant(Ansible 解得開遠長於 8 的鏈:oracle 的 30 個名稱解得開,100 個名稱時 Ansible 自己的範本遞迴上限讓 play 失敗、什麼都不送;Go 超過 `maxRunVarHops` 就拒絕),由單元測試的「九個名稱／十個名稱」字面列釘住。**實跑狀態**:live arm A23(a)–(f) 在 `TestLiveGoApplyDriver`(Ansible engine 由同一種範本建立使用者的 (f) 與 Go engine 的 (a) 一起比較兩個 engine 的密碼),實跑的紀錄見 `docs/evidence/freeipa-go-reconcile/LATEST.md`,這裡不記結果;playbook、contract、spec row 都沒改。Ansible 保留的名稱(magic 變數、`ansible_*`、`role_*`、Jinja 全域)有自己的原因碼 `Reserved`,訊息不說「有人定義了它」。同類掃描(base `90a2249b`):同一 invariant 在範圍內的點已修(`RosterUserPasswords`、兩個 `NewRosterPasswords` 呼叫端、單一 choke point `golangPreflightFor`);其餘是另案:F1(Go engine 把非秘密 roster 字串、`freeipa.server`、`freeipa.admin.principal`、vault 的 `ipa_admin_password` 裡的 Jinja 當字面值或拒絕)、F2(Go engine 讀 `freeipa_roster_file` 與 `ipa_admin_password` 時沒有套用 run 的 `-e`/vault 層,與 #322 同類);另外觀察到 vars 檔若把 `pilot_identity_normalize_credentials` 設成 false,playbook 對字面值密碼也不送(同 F2 類,沒有動)。merge-gate review 之後補:vars 端的 `!unsafe` 字串與字面的 `{__ansible_unsafe: x}` mapping 在 `ansible-inventory --list` 裡一模一樣、Ansible 送的卻不同(文字與 dict 的 JSON),原本是已知限制,現在以新原因碼 `unsafe-marker`(附在 `Reserved` 之後)擋下;`ServerDeclared`、`AdminPasswordProvided` 讀 marker 的行為沒有改(另案)。Refs #358、#322 | pilot |
| 2026-11-26 | v1.72 | §5.7 一致性表新增一列(issue #455,class `ci-toolchain-from-runner-image`:CI job 執行的工具,版本來自 runner image 而不是 repo 的 pin)。`Go test` job 只在 spec group 安裝 `ansible-core==2.19.*`,cmd 與 rest 用 runner image 附的 pipx Ansible,跟著 image 浮動。runner image 20261122.9 帶 2.22.0(2026-11-02 發行):新增 secret masking,所有被 Ansible 顯示的 vault 解出值與 vault 加密 vars 檔的字串、數字值都變成 `$REDACTED$`(含 `ansible-inventory --list/--host`,沒有開關可關),而且 image 是每個 job 各自分配,同一次 run 的 shard 混用 2.21.x 與 2.22.0:兩個 cmd 測試(Go engine 送出的密碼不是 vault 的值,fake server 收到的就是 `$REDACTED$`)與 `internal/inventory` 的 `TestRosterUserPasswordValuesMatchAnsible`(被遮蔽的數字值讓 JSON 變成 `invalid character '$'`)失敗,同一批測試在 2.21.6、2.19.15、2.19.2 通過。第一次獨立 review 又找到 `mcp-remote` job:它的 `pilot_diagnose_delivery` 測試會啟動 `ansible` 與 `ansible-inventory`,卻先被當成「不啟動 Ansible」列入 allowlist,實際上同樣用 runner image 的 Ansible。`pilot` 既有的 pin 測試看不到這件事:它只讀安裝指令,不看步驟的 `if:`、步驟順序與 collections 路徑,拿掉 `if:` 之前的 base 也通過。修法:`test` job 的安裝步驟拿掉 `if:`(三個 group 都裝),`mcp-remote` job 比照(setup-python 3.11,因為 runner 的系統 Python 可能是 externally managed,再接同一份安裝與斷言文字);collections 裝到 `/usr/share/ansible/collections`(與 image 相同,因為 pilot 每次 run 設獨立的 `ANSIBLE_HOME`,看不到 `~/.ansible/collections`,`internal/identityreconcile` 與 `TestDiagnoseRunWire_*` 在只裝到 home 預設路徑時失敗);在安裝之後、第一個跑 Go test 的步驟之前,一個沒有 `if:` 的斷言步驟,逐一檢查六個 entry point 的 series,並以隔離的 `ANSIBLE_HOME` 呼叫 JSON callback;`internal/spec` 的 `usersAnsibleCollectionsPath()` 補上同一個系統路徑(`ANSIBLE_COLLECTIONS_PATH` 取代預設清單,不是延伸它)。守衛(`cmd/pilot/cmd/ansible_core_pin_consistency_test.go`,見 §5.7 表):在解析後的 workflow 上檢查每個 group 都有 install、install 與斷言在第一個跑 Go test 的步驟之前、斷言沒有 `if:`、install 與斷言步驟和它們的 job 沒有 `continue-on-error`(字面 `false` 除外)也沒有在 `env:` 設 `PATH`、每個跑 Go test 的 job 有工具鏈或列在 allowlist 並附理由(只剩 `root-tests`、`skills`)、每個 `ansible-galaxy collection install` 的 `-p` 與 image 相同,並以假的 `ansible*` 工具執行斷言步驟自己的文字(從 image 的 pin 推出 series);負向對照每一項各自失敗並指名原因,在 base 的 `git archive` 複本上也會失敗。**沒有涵蓋**:Galaxy collections 的版本沒有 pin;`ansible-lint` 沒有 pin;`ansible-galaxy` 沒有重試也沒有快取;`playbook-lint`、`playbook-integration` 兩個 job 有 pin 但沒有執行期斷言,collections 也裝在 home 的預設路徑,後者以 `make "$TARGET"` 跑 Go test,測試不會跟進這個變數;`detection-engine-rollback.yml` 另外 pin `ansible-core==2.19.2`(exact),不在這個測試範圍;`root-tests`、`skills` 沒有工具鏈,靠 allowlist 的理由(root-tests 只用 `ansible-vault` 加解密與檢視名冊檔,skills 不啟動 Ansible);Go engine 看到 `$REDACTED$` 仍會當成密碼送出,另案 kjelly/pilot#456;產品是否支援 ansible-core 2.22 還沒決定。Refs #455 | pilot |
| 2026-11-18 | v1.77 | §5.6 新增第 4 點、§6 改寫秘密那一條(issue #283):真實擷取寫進 `testdata/`、golden file、`docs/evidence/**` 或 GitHub 文字前必須先遮罩,只請求需要的欄位,原始擷取只放 `.verification/`／`/tmp`,寫進 repo 的副本用固定 placeholder 保留欄位形狀,新的擷取來源要帶 guard test(範本 `internal/freeiparpc/fixture_secrets_test.go`)。§6 從「密碼／token 不寫進 spec、playbook、runbook」擴大到任何 Git 追蹤檔與 Issue／PR／review 文字,涵蓋衍生值(NT hash、Kerberos key 等)、disposable lab 帳號的密碼與 evidence 的手寫段落。詳細規則與檢查方式只留在 `.agents/skills/_shared/committed-secrets.md`(PR #280),AGENTS.md 只連過去。起因:PR #255 照 §5.6 第 1 點把含 lab 使用者 `ipanthash` 的完整 `user_find` 回應寫進公開 repo | pilot |
| 2026-11-19 | v1.78 | §4.3:「全部 41 支都有 stage gate」改成集合規則(issue #315)。41 是照 deploy catalog 的元件數手動更新,漏算沒有 catalog 項目的 §4.0 內部入口(`freeipa-identity-auth-cache.yml`、`wazuh-fim-agent-skew-hotfix.yml`;實際是 43 個檔案、45 個 play),`TestDeployCatalog_PlaybooksExistAndAreWellFormed` 的註解還把這個數字寫成「AGENTS.md §4.3 tracks this count」。而且沒有任何測試要求每個 play 都有 gate:`TestRegression_ApplyPlaysWithConfirmGateHaveCrossCheck` 只檢查已經有 confirm gate 的 play,所以一支沒有 gate 的新 apply playbook,或只被拿掉 prod attestation gate 的 play,通過所有既有 lint。現在 §4.3 不再列總數與清單,改成「每一個 play(元件、內部入口、hotfix 都算,多 play 的檔案逐 play)都要有 confirm gate、環境 group cross-check 與 prod attestation gate」,例外只有檔頭註明原因、登記在 `everyApplyPlayStageGateAllowlist` 的純唯讀 play(目前是空的)。新增全 repo lint `TestRegression_EveryApplyPlayHasAStageGate`(`internal/spec/tagged_run_gates_regression_test.go`;與 `TestRegression_ApplyPlaysWithConfirmGateHaveCrossCheck` 共用 `playGates`,「什麼算 confirm gate」只有一份定義;`TestEveryApplyPlayStageGateDetection` 用合成 YAML 鎖住通過與觸發的案例,含兩種過期 allowlist),`TestDeployCatalog_PlaybooksExistAndAreWellFormed` 寫死的數字改成 deployCatalog 與 `playbooks/apply/*-apply.yml` 的集合比對,`DELIVERY.md` 的「全部 20 支」改成指向 §4.3,§6 的「依 §4.3 的四點」更正為 §4.3.1。§8 加一句版本號與日期的說明,並把 v1.19、v1.18 兩列對調回版本順序(只移動、文字不變);版本號依合併順序遞增、日期是撰寫日期,所以 v1.53/54、v1.55/56、v1.66 的日期也不同序。掃描範圍:`playbooks/apply/*.yml`、`*.yaml` 頂層共 45 個 play,目前全部帶有 confirm 與 prod attestation gate,沒有 playbook 需要修改。未處理(另列 follow-up):§4.3 第 4 點「gate 放在其他 gate/pre-flight 檢查之前」的先後沒有 lint(部分 play 先跑唯讀檢查);`playbooks/decommission/wazuh-manager-agent-deregister.yml` 沒有 cross-check,decommission 目錄不在這個 lint 的範圍;§4.2 的「四組/四個範例」restic 範例數已過時 | pilot |
| 2026-11-18 | v1.79 | §5.12 新增第 4 點(issue #332):verify 的 PASS 要建立在檢查真的執行過。`pilot verify --local` 與 `--local --probe` 對 v1 row 把 stdout 和 stderr 合在一起找 `cmd; echo $?`／`cmd && echo 0 \|\| echo 1` 印出的整數;工具不存在時 shell 的 `sh: 1: <tool>: not found` 混在裡面,整數讀不到,matcher 退回程序 rc(這個寫法永遠是 0),缺工具的 row 一律 PASS(`wazuh-manager.md` C11/C12、`wazuh-fim.md` C10、`wazuh-alert-delivery.md` C1 都是這個形狀)。inventory 路徑本來就只從 stdout 讀(`pilot verify -i` 走 per-host 的 `ansible.posix.json`,以 `(rc=N) <stdout>` 判斷;`(stdout)` 段只出現在 `--probe -i` 的 one-line 輸出),判斷正確。`internal/tools/verify_spec.go` 的 local 路徑(`runLocal` 的 v1 分支與 `Probe`)改成只從 stdout 讀這個整數(`evaluateV1LocalExpected`),`Probe` 不再用 `CombinedOutput`,改跟 `runLocal` 一樣先 stdout 再 stderr;文字比對的內容不變(local 的文字比對仍看 stdout 加 stderr,inventory 路徑只看 stdout,兩者不同由 #386 追蹤,`TestVerifyLocal_TextMatchersStillSeeStdoutThenStderr` 鎖住目前行為);只印在 stderr 的整數不再當成 rc(與 inventory 路徑相同);整數的讀取只有一處(`legacyRCEcho`/`extractRC`,§5.7),local 與 per-host 路徑餵它同一種 `(rc=N) <stdout>` 文字。stdout 在整數之前還有其他文字時,三條路徑仍退回程序 rc,未修(#385)。`internal/tools/verify_local_missing_tool_test.go` 以真實 `sh -c` 鎖住:缺工具 FAIL、工具在或 stderr 只有警告時照常判斷、同一份結果 local、one-line 與 per-host 的數值 verdict 相同、issue 列出的四個 row 在沒有工具的機器上經 local 路徑 FAIL;把修正拿掉時四個測試都失敗 | pilot |
| 2026-11-18 | v1.80 | §4.5 新增第 18 點(issue #360):`restic-backup-apply.yml` Step 4 把 `/etc/pilot/restic-env` 的每個值寫成 `export NAME='<值>'`,這個檔以 root 被備份腳本、Step 10/10a 與 spec C4–C6 source,值裡有 `'` 時語法錯誤,特製的值會在 root shell 執行指令。改成 `export NAME={{ x \| quote }}`(`shlex.quote`;None 仍渲染成空字串,所以不接 `\| string`)。保留 shell 格式而不改用 `RESTIC_PASSWORD_FILE`:同一個檔的 AWS 金鑰、repository、備份路徑與 pre-hook 也一樣要安全地送進 shell,而 spec C4–C6 與腳本都以 source 讀它。新增全 repo lint `TestRegression_ShellExportsOfJinjaValuesAreQuoted`(`export NAME=` 行的 Jinja 值必須是單一 `{{ … \| quote }}`),以及真實 `ansible-playbook` 的 `TestRegression_ResticEnvFileReadsBackEveryValueUnchanged`(10 種值:引號、`$(…)`、反引號、`'; touch …; '`、成對引號包住的 `x'$(…)'y`、換行、tab、空值;sh/dash/bash source 回來逐值相同,沒有指令被執行)、`TestRegression_ResticEnvFileKeepsTypedInputs`(整數 retention、路徑清單、null pre-hook 讀回原意)與 `TestRegression_ResticUsesTheConfiguredPasswordThroughTheEnvFile`(真實 restic 經 source 的檔案 init、backup、restore,再以原密碼直接開 repository)。換回原本的 Step 4 時,lint、讀回與真實 restic 三個測試都失敗(typed-inputs 測試在 base 上本來就通過,用來擋 `| string | quote` 這種改法) | pilot |
| 2026-11-18 | v1.81 | §4.4(kjelly/pilot#195):`agent-controller-apply.yml` 比照 detection-engine 的 #190/#203 修正備份部分。Step 3–5(升級偵測、state.db 備份、舊 binary 快照)從 `always` 改帶 Step 6 的 `agent-controller-C4`,沒選到 Step 6 的 run 不再備份、也不因 Step 4 的 `changed_when: true` 讓第二次 apply changed;每次升級用 `tempfile` 建自己的 `apply-*` 目錄,state.db 快照要通過 `db check` 與 checksum、binary 快照要與安裝中的 binary checksum 相同(Step 5 拿掉 `failed_when: false`,快照失敗就不換 binary);`always` 的 Step 0e 重設 `agent_controller_rollback`,Step 4f/5d/5e 驗證後才授權。rescue 只還原這次驗證過的素材,還原前重驗 checksum、還原後驗 binary checksum 與 SQLite,還原失敗時服務維持停止並在訊息中說明;不再讀備份目錄最上層的固定檔名。`TestRegression_AlwaysTaggedTasksConverge` 的 allowlist 刪掉 agent-controller Step 4(剩一筆)。新增 `cmd/pilot/cmd/agent_controller_backup_tags_test.go`(真實 ansible-playbook):9 種 tag 選擇下備份恰好在 Step 6 執行時發生、沒選到時 `changed=0`、升級後第二次 apply `changed=0`;Step 6 之後失敗會還原 binary 與 state.db、舊固定檔名的快照不會被還原、沒選到 Step 6 的 run 不還原、驗證後被改的快照拒絕還原。三個針對性突變(tag 改回 `always`、拿掉還原條件、拿掉 checksum 重驗)各自讓對應測試失敗。獨立 review 後補強:rescue 只在 Step 6 已開始換 binary 時才停止服務(之前在 Step 6 前失敗會把健康的服務停止並停用,比修正前更差;保證服務不動的只有「在 Step 6 之前失敗」,沒選到 Step 6 的 run 在失敗前改過的 config/unit/env 與重啟不還原),重啟結果與「停止失敗」都如實寫進最後的錯誤訊息;最後的訊息只描述實際發生的事:沒選到 Step 6 的 run 改過 config/unit/env 或重啟過服務時列出改了什麼(`--skip-tags agent-controller-C4` 原本寫「服務維持原狀」,實際已重啟),第一次安裝在 unit 建立前失敗時說 systemd 沒有這個 unit、沒有服務可停(原本寫「無法停止」),狀態查詢本身失敗時不當成 unit 不存在,`--check` 不報任何變更,由 `TestAgentControllerRescueMessageSaysWhatHappened` 的 7 個案例鎖住;Step 12/14 讀 register 結果改用 `(x \| default({})) is changed`(§4.4,`--skip-tags agent-controller-C4` 原本在 Step 14 報 undefined),由 `TestAgentControllerRestartDecisionReadsOnlyWhatTheSelectionRegistered` 對 4 種 tag 選擇用真實 Step 6/8/9/11–14 鎖住(沒變就不重啟、config/unit/secret 變了就重啟);已知限制 kjelly/pilot#395 未修:選到 Step 6 但沒換 binary 的 run 在 Step 6 之後失敗仍停止並停用服務,rescue 不還原 config/unit/env;agent-controller 的 criterion-2 障礙(`always` 備份步驟每次回報 changed,§4.3.1)已由本修正解除,但仍未 import `site.yml`(import 決定與全站部署實跑是 #362 剩下的範圍,§4.3.1、`site.yml` 註解、`siteYMLStandaloneComponents` 的理由、`minimal-poc-configuration.md` 同步更正);測試改用真正的 rescue stop/restart task 加 fake systemctl,並補上 `db backup` 失敗、快照 `db check` 失敗、沒有 state.db、DB 快照被改、WAL/SHM、跨 play 授權重設與 `--check` 的案例 | pilot |
| 2026-11-20 | v1.82 | §4.5 第 15 點(issue #359):FreeIPA installer 的 argv 秘密被 `ansible.builtin.command` 的 `expand_argument_vars`(預設 true)改寫。`run_command` 對每個 argv 元素套用 `os.path.expandvars` 與 `os.path.expanduser`(free-form 字串與 `cmd:` 先斷詞再處理):`$NAME`、`${NAME}`(module 環境裡有設的變數,含 `environment:`)與開頭的 `~`、`~/`、`~user` 被換掉;沒設的名稱、`$$`、`$(…)`、反引號不動,stdin 不展開(ansible-core 2.19.2 與 2.20.1);installer 因此收到另一個密碼,controller 上沒有錯誤。5 個 task 加 `expand_argument_vars: false`(`freeipa-server-apply.yml` 的 `ipa-server-install` `-p`/`-a`、`freeipa-client-apply.yml` 的 `ipa-client-install` `--password=`、`freeipa-server-replica-apply.yml` 的 `ipa-client-install` 與 `ipa-replica-install`、`freeipa-realm-replacement-apply.yml` 的新 realm enroll;這些 task 的非秘密 argv 元素都沒有依賴 `$`/`~` 展開),其餘 playbook 不動。`TestRegression_NoSecretInCommandText` 把 installer 的 argv 例外改成有條件:程式是三個 installer 之一、`expand_argument_vars` 是 YAML 布林 `false`(module 參數或 `args:`,module 參數優先)、`no_log` 是 `true`,缺一項就失敗並指名缺的選項;非 installer 的 argv 秘密即使設了旗標仍然違規(`TestSecretCommandTextScanClassifiesSites` 的旗標缺、`true`、字串 `"false"`、模板、`args:` 下、經 task `vars:`、沒有 `no_log`、非 installer 設旗標各一列)。新增 `internal/spec/freeipa_installer_argv_regression_test.go`:`TestRegression_FreeIPAInstallerArgvPassesPasswordUnchanged` 用 lint 自己的 `argvSecrets` 找出所有 argv 帶秘密的 task(沒有 row 或 row 沒有對應 task 都失敗),以真實 `ansible-playbook` 跑從真實 playbook 依名稱抽出的 task(秘密合併進 task 自己的 `vars:`、`!unsafe`、`creates:` 指向不存在的路徑),假 installer 逐 byte 記錄 argv,要求等於前一個 task 以同一個 argv 運算式與同一組 vars 渲染出的 argv(沒有手寫元素位置),21 個敵意值含 `$HOME-`、`${HOME}`、`${PATH}`、play `environment:` 的變數、開頭的 `~`、`~/`、`~root`、引號、空白、換行、`%`、`\`、反引號、`$(touch …)`、`{{ not_jinja }}` 與沒設的 `$name`(對照組);`TestRegression_InstallerArgvHarnessDetectsExpansion` 對移除旗標的 server task 要求偵測到會被展開的值、且不誤報不會被展開的值。`make identity-secret-test` 一併執行這兩個測試(`PILOT_REQUIRE_CONTAINER_TESTS=1`)。掃描範圍:`playbooks/**` 全部 YAML 的 command argv 秘密,只有上述 5 個 installer task,非 installer 的 argv 秘密 0 個;其他 installer 呼叫(`ipa-client-install --uninstall -U`、realm 救援 re-enroll 的 `--keytab=<tmp path>`)沒有秘密。沒有做:非秘密的 argv 元素同樣會被展開(沒有掃描,也沒有改);`args:` 下的 `argv` lint 不讀(repo 裡沒有);installer 的 argv 密碼仍可從 `/proc/<pid>/cmdline` 讀到(installer 不收 stdin);三個 htpasswd free-form task(#118 第 3 批);realm-replacement 的新 realm enroll 只有 runtime test(harness 的 installer 是假的),沒有在 VM 實跑;server、replica、client 的 installer 由 3 台全新 VM 的 `site.yml` topology run 實跑(`docs/evidence/freeipa-server/LATEST.md`) | pilot |
| 2026-11-20 | v1.83 | §5.11 新增第 7 點(issue #363):外部輸入決定寫入路徑時,先用目標服務自己的解析語意濾成單一路徑元件,並以真實服務做反向測試。起因:`log-server-apply.yml` Step 3 的 `SiemAuditPath`、`SiemAuthPath`、`SiemWazuhPath` 三個 dynaFile template 寫 `%HOSTNAME%`,值取自 sender 的訊息;Ubuntu 24.04.4/rsyslog 8.2312.0 實測,RFC 5424 HOSTNAME 為 `..` 時 `local6` 寫到 `/var/log/audit.log`、`auth` 寫進這台自己的 `/var/log/auth.log`(`syslog:adm 640`),`a/../../x` 走出根目錄,沒有 tag 的 RFC 3164 裸訊息跳過 hostname 檢查,`.` 與空名稱寫到根目錄本身,`../../tmp` 只是被 AppArmor(不是 rsyslog)擋下,且被拒的寫入讓同一條 TCP 連線上的下一則合法訊息一起遺失。修法:三個 template 都寫 `%HOSTNAME:::secpath-replace%`(只用這一個 option:8.2312 併用時 `lowercase,secpath-replace` 把 `a//b` 變成 `a_/b`,`secpath-drop` 把 `a//b` 併成 `ab`),合法名稱的路徑不變。讀這個 template 字串的地方一起改:`log-server.md` C6、C7、C8、C12 與 `log-shipping.md` C3 的 sed 改成同時接受兩種拼法(Expected 不變),rescue 的 Python 解析器兩種拼法都認、其他 fail closed,三份測試 fixture 改從 playbook 取 template。新增 `log-server.md` C13(security,送 hostname `..` 的 nonce 訊息,要求落在根目錄底下恰好一層、不在上一層,什麼都沒收到也回 1)、全 repo lint `TestRegression_RsyslogDynaFilePathsAreSecpathReplaced`、`TestRegression_SiemRootReadersAgree`,以及對真實 rsyslogd 的 `TestRegression_LogServerReceiverKeepsHostnamePathsUnderTheRoot`(production Step 3 經 Ansible 渲染;同一組 frame 對舊寫法逐個逃出)。掃描範圍:全 repo `git grep -i dynafile`,只有 `playbooks/apply/log-server-apply.yml` 的三處,全部修正。已知未涵蓋:`.hidden` 這類 `.` 開頭名稱建出的隱藏目錄不被 logrotate 輪替(待 follow-up),修正前已寫到根目錄外的檔案不會被移除。 | pilot |
| 2026-12-01 | v1.84 | `restic-backup` 與新 component `restic-maintenance`(kjelly/pilot#473,一併處理 #399;#360 已由 #392 併入 main,本變更只配合它)。(1) #473:共用 repository 時,每台 client 的備份腳本都跑 `restic forget --keep-* --prune` 且沒有 `--host`,每台用自己的保留數修剪全部主機的快照。client 腳本現在只做 `restic backup --host <inventory 名稱小寫>`;保留與修剪由 inventory 裡唯一一台 `restic-maintainer` 主機負責(新 contract `restic-maintenance`、`playbooks/apply/restic-maintenance-apply.yml`、`playbooks/decommission/restic-maintenance-decommission.yml`、`docs/verification/restic-maintenance.md`),對每個 member 各跑一次 `restic forget --host <member>`(套用該 member 自己的 `restic_retention_*`),最後只 `restic prune` 一次;多於一台 maintainer 時 fail(`FATAL(restic_multiple_maintainers)`),沒有 maintainer 而有主機在跑排程時只警告(`WARN(restic_no_maintainer)`)。(2) 備份 timer 預設不安裝:`restic_backup_timer_enabled` 未設定時只裝 restic、env 檔、腳本與 service;`true` 才安裝,明確 `false` 移除,未設定而既有 timer 啟用時警告並保留(`WARN(restic_legacy_timer_untouched)`);該變數刻意沒有 default,值不是布林時在任何變更前 fail。spec 的 C5/C6 只在宣告啟用時要求,C7 改為「client 腳本沒有 forget/prune」,C8/C9 兩個方向比對宣告的意圖與實際狀態,新增 C11/C12。(3) #360(env 檔每個值改用 `quote` filter、`TestRegression_ResticEnvFileReadsBackEveryValueUnchanged` 與全 repo lint,見 v1.80 與 §4.5 第 18 點)已由 #392 併入 main,本變更不重做;只因 client 的 env 檔不再需要 `RESTIC_RETENTION_*`(保留數改由 maintainer 讀各 member 自己的值)而從 env 檔拿掉它們、新增 `RESTIC_TIMER_ENABLED`,並同步調整那支測試的變數清單(合併時 Step 4 的衝突以這個形狀解決,rescue 的測試不依賴它)。(4) #399(restic 部分):rescue 不再無條件停用 timer 並刪除 env 檔,改成在 block 外以 `always` 的唯讀任務記錄 timer 原本的 enabled/active 狀態與四個檔案的原內容(env 檔內容 `no_log`、只放記憶體),rescue 只還原這次 run 改過的東西:檔案回到記錄的內容(執行前不存在就移除,所以全新主機的失敗不留憑證),timer 只在這次 run 動過它時才還原;沒改到任何東西的失敗(例如 S3 暫時連不上)完全不動健康主機。env 檔的處理選了「還原」而不是「一律移除」:一律移除會讓暫時性錯誤無聲地停掉一台健康主機的備份;全新主機仍然不會留下憑證。systemd `EnvironmentFile=` 的同類問題(#390)與 S3 秘密寫進手寫 JSON/YAML(#391)不在本變更。同類掃描:`git grep` 全 repo 的 `export .*='{{`,只有 restic env 一處;`stop and disable` 的無條件 rescue 另有 host-monitoring,在同一個 PR 處理(見下面的 (5))。測試(`internal/spec/restic_*_test.go`)以真實 restic(暫存 repository)與真實 ansible(假 `systemctl`、其餘路徑導到暫存目錄)執行 production 的 block 與 rescue,並做突變驗證:拿掉 `--host` 得到 host-a=3、host-b=3(#473 原始症狀)、改回無條件停 timer 的 rescue 讓「健康主機」案例失敗、拿掉 maintainer 條件讓警告矩陣失敗。CI:`Go test` job 新增安裝 restic 的步驟(沒有 `if:`),真實 restic 的測試在 CI 缺 binary 時失敗而不是跳過(`requireRestic`,看 `CI` 環境變數),避免 #473 的保證變成靜默 skip。新增 role 還需處理 `edit_role_catalog_coverage_test.go`(role 名稱 `restic-maintainer` 與 contract ID `restic-maintenance` 不同,比照 `pam-oidc-sshd` 登記豁免)與上述 teatest 的列索引。(5) #399 的 host-monitoring 那一半:`host-monitoring-apply.yml` 的 rescue 同樣改成只還原這次 run 改過的東西——block 外 `always` 的唯讀 `Step 0`/`0b`/`0c` 記錄服務原本的 enabled/active 與 unit、`web-config.yml`、credential fingerprint 的內容(`no_log`),二進位檔太大不進記憶體,改在 Step 4 以 `backup: true` 保留舊檔(Step 14 在 apply 成功後移除,且不會讓 apply 失敗);rescue 只在這次 run 啟動、啟用或重啟過服務時才停它,還原檔案與二進位後依記錄的狀態重新啟用與啟動;這些探測在 port 已被別的程式佔用的主機(Kubernetes DaemonSet,可能沒有 systemd)整段跳過。新增三個路徑變數(`node_exporter_binary_path`、`node_exporter_unit_path`、`node_exporter_download_dir`)只為了讓測試能導向暫存目錄,預設值就是原本寫死的路徑。(6) 實作時發現的同類缺陷(§4.5 第 19 點):失敗的 systemd task 回報 `changed=false`,只看 `changed` 的 rescue 會漏掉「enable 成功、start 失敗」與「restart 失敗」;restic-backup、restic-maintenance 與 host-monitoring 的 rescue 都改成 `changed` 或 `failed`;全 repo 的 rescue `when:` 掃描結果(13 個含 `changed` 的 task,修正後沒有剩下只算 `changed` 的 process 判斷;`audit-log-forwarding-apply.yml` 在 base 就已算 `failed`)與「沒有全 repo lint」寫在 §4.5 第 19 點。host-monitoring 的測試(`internal/spec/host_monitoring_rescue_test.go`,8 個案例)以同一套 harness 執行 production 的 block 與 rescue,突變驗證 5 項:無條件停用(健康主機兩個案例失敗)、只看 `changed`(重啟失敗與全新主機兩個案例失敗)、拿掉 `backup: true`、探測沒有跳過被佔用的 port、拿掉 Step 14。(8) merge-gate round 3(退回 Draft 的兩個 P2 加上 SA 的兩個 P2,class `consumer-gate-reads-a-different-view-than-the-writer` 與 `substring-instead-of-parse`):**P2-A**:consumer gate 的「這台的位址」讀 `ansible_all_ipv4_addresses` 等 gathered fact,而 repo 的 Ansible 設定是 `gathering = smart` 加一小時 jsonfile 快取(`ansible.cfg`),快取寫入之後才出現的位址(docker bridge、第二張網卡)不在其中,已經用那個位址的 consumer 被放行、gateway 重啟後靜默失去存取。現在名稱 = `restic_repo_s3_names[inventory_hostname]`(inventory 資料)加上 `tasks/seaweedfs-s3-consumers.yml` 一開始的 `ansible.builtin.setup`(`gather_subset: ['!all','!min','network','platform']`,filter 四個 fact,`always`,不加 `cacheable`、不設 `check_mode: false`)的 registered 結果,只讀 registered 結果、不讀裸 `ansible_*`(setup 會覆寫整個 play 的裸 fact,所以另有一個放在 pre_tasks 最前面的探測,在 setup 之前讀快取當對照);重讀得到的 IPv4／IPv6 清單未定義或兩者皆空時 `FATAL(seaweedfs_s3_server_names_unreadable)`(空集合會讓每個 consumer 通過);loopback endpoint(`127.0.0.0/8`、`::1`、`localhost`)在 consumer 就是這台機器時也算使用這台;不清快取、不改 `ansible.cfg`。**P2-B**:identity 渲染把每個 alias member 都算進來,包含實際指到另一台 gateway 的 member,兩台 server 用同一個 bucket 與 prefix 時,外部 member 的 credential 在這台 `s3.json` 得到同樣的授權。**P2-C**:G2 比較 `store` 原始字串,同一台 server 的另一種寫法(IP、短名、FQDN、`ipa_client_fqdn`)繞過它。**P2-D**:`selfhosted` 是 `alias in repository` 子字串,`s3:https://s3-backup-server.corp.example/ext` 這類外部 URL 被當成自建,所有 playbook 都 `FATAL(restic_repository_unparsable)`(相對 base 的回歸)。**一個解析器**(§5.10;不是各自修一處):`tasks/restic-repositories.yml` 的 `restic_repo_members` 對每個 member 只算一次 `url_host`(同一個 URL 主機解析器,含 IPv6 括號)、`selfhosted`(`url_host` 等於 alias,是等式不是子字串)、`store_host`(自建 member 用的 seaweedfs-s3 inventory host;沒有 `restic_s3_target_host` 時是第一台,有的話是名稱之一等於它的那台,不是任何一台或是兩台的名稱就是 `''`;只讀 inventory 資料)、`repo_key`／`store`／`store_id`(repository 身分 = scheme、正規化後的 authority、路徑原樣;只正規化 authority,bucket 與 prefix 不改,見 round 5)。G1／G2／G4 分組、restic-backup 的 init 與 bucket 分組、maintainer 分組、seaweedfs-s3 的模式／identity／scope／bucket、consumer 判斷都只讀這些欄位;「這台 gateway 的 member」= `selfhosted` 且 `store_host == inventory_hostname`。per-repository 模式下自建 member 的 `store_host` 是 `''` → `FATAL(seaweedfs_s3_member_unresolved)`;別台 gateway 的 member 其 target 同時是這台此刻的位址 → `FATAL(seaweedfs_s3_member_ambiguous)`;legacy 模式不評估(`s3.json` 與重啟行為逐 byte 不變,連 setup 都不跑)。restic-backup 的目的地自動偵測與 gate 讀同一個 `selfhosted`(原本各用 `alias in repository`)。原 P3「`restic_s3_target_host` 指到另一台 S3 的 member 其 key 會寫進這台 `s3.json`」隨之修正。**測試與突變**(真實 ansible-playbook;每個突變在 `git archive` 複本實際跑過,指定的測試因指定的 invariant 失敗):`TestRegression_SeaweedS3ServerNamesComeFromAFreshRead`(過期 cache 的過渡:快取只有一個 sentinel 位址、主機現在有真實位址,cache 確實被 play 讀到〔對照案例,不是空過〕,plain、`--check`、`--tags s3-C1` 都拒絕;突變:拿掉重讀、名稱改讀裸 fact → 4 個子測試全失敗)、`::ServerNamesUnreadableFailsClosed`(假的失敗 `ip` 讓主機沒有位址;突變:拿掉 assert → 失敗)、`::ServerNamesAreReadFresh`(結構:setup 與 gate 是前兩個 task、`always`、狹窄 subset 與 filter、沒有 `cacheable`／`check_mode`／`when`,沒有任何 task 讀裸 `ansible_*` 位址或名稱 fact)、`internal/spec/seaweedfs_s3_store_resolution_test.go`(`OnlyItsOwnMembersGetIdentities` 突變:identity 納入所有 alias member → 失敗;`ForeignMembersDoNotFlipTheMode` 突變:模式的投票者納入別台的 member → 失敗;`ResticG2ComparesCanonicalStores` 突變:G2 改回比對操作者寫的 target → 6 個寫法案例失敗;`UnplacedMemberFailsClosed` 突變:拿掉 unresolved gate → 2 個案例失敗;`ResticExternalUrlContainingTheAliasIsNotSelfHosted` 對 restic-backup/restic-maintenance/seaweedfs-s3 三支 playbook,突變:`selfhosted` 改回子字串 → 失敗;`ResticBackupAutoDetectReadsSelfhosted` 突變:自動偵測改回子字串 → 失敗;`OneRepositoryWrittenTwoWaysIsOne`;`MemberAmbiguousBetweenGatewaysFailsClosed`)、`TestRegression_SeaweedS3LoopbackEndpointIsThisServerOnlyOnThisMachine`(突變:拿掉 loopback 規則 → 4 個案例失敗)、`TestRegression_SeaweedS3ResticMemberByBracketedIPv6`(突變:URL 解析退回不認方括號的舊 regex → 失敗)、`TestRegression_S3StoreResolutionIsOneDefinition`(對 `playbooks/apply/**/*.yml` 每個 task、block 與 play〔含沒有 name 的 task〕從解析後的 YAML 節點取每個字串值與 key,不再 `yaml.Marshal`:第一版先 Marshal,以 `{{` 開頭的單行字串會被輸出成單引號純量並把 `'` 變成 `''`,`selectattr('selfhosted')` 與 `groups['seaweedfs-s3']` 的單行寫法因此比對不到,而 lint 的負向對照餵手寫字串,證明不了真實掃描會觸發〔merge-gate round 5 P2-1〕;單行引號、folded `>-`、literal `|`、`when:`、block 裡沒有 name 的 task 現在讀到同樣的文字)。三條規則:(1) 以 `selectattr/rejectattr('selfhosted')` 篩 member 卻沒讀 `store_host`;(2) 讀 `groups['seaweedfs-s3']` 或 `groups.get('seaweedfs-s3'`;(3) `alias in …` 子字串(`_alias`/`restic_s3_alias`/`thanos_s3_alias`/`restic_repo_alias`)。解析器 `tasks/restic-repositories.yml` 本身不檢查。附理由的例外各是 ratchet,過期的項目讓測試失敗:讀 group 的 4 個(prometheus 與 thanos-query 的建 bucket、restic-backup 的 Step 2b〔D10〕與自動偵測),篩 `selfhosted` 不讀 `store_host` 的 2 個(restic-backup 的 `Resolve the self-hosted buckets this run covers`〔D10 建 bucket 清單〕、consumers 的 `rejectattr('selfhosted')` 補集)。`TestS3StoreResolutionCheckFires` 把真正的 YAML 片段〔單行雙引號、單行單引號、folded、literal、`when:`、block 內無 name〕餵給真正的掃描,每種寫法 × 7 種違規都要被找到,合法寫法與解析器本身不觸發,過期與有效的例外各一案。**看不到**:Jinja 在執行時才組出來的字串(`'seaweed' ~ 'fs-s3'`)、經 `include_vars`/變數間接引用的群組名稱(`groups[_g]`)、`hostvars[...]` 取到的別台資料、`playbooks/apply` 以外的目錄、`.yaml` 副檔名、不是 Ansible 能解析的 YAML 的檔案(會被略過),這些要靠 review;對 76e9c157 的 playbook 跑它,會指名 `Decide the S3 identity mode`、`Derive one S3 identity…`、`Resolve the buckets the members need`、restic-backup 的自動偵測與 destination gate)。「這台機器此刻有什麼位址」的 oracle 是直接呼叫 ansible 的 `setup`,不經被測的 playbook:第一版的 helper 走被測的 gate,突變後 helper 讀不到位址,測試變成 skip 而不是 fail(獨立檢查出來的空過)。同類掃描:`git grep` `playbooks/**` 的 `groups.get('seaweedfs-s3'` 與 `alias in` 子字串,命中的 prometheus/thanos-query 建 bucket 與 restic-backup 的 Step 2b 是登記的例外(D10:Step 2b 委派給第一台,另案)。`pilot deploy` preflight 的 Go 鏡像(`cmd/pilot/cmd/workspace_completeness.go`)跟著改:restic-backup 的項目從 `alias in restic_repository` 子字串改成 `URLHost`(URL 主機部分等於 alias,與解析器的 `selfhosted` 同一個定義);`TestGroupVarsEitherOrMirrorsThePlaybookGate` 的 harness 改成執行真正的 `tasks/restic-repositories.yml` 再執行 gate(不再手抄預設位置,`resticDefaultRepository` 與只鎖它的測試因此移除),新增含 `.corp.example`、無 port、IPv6 的 URL 列;`TestCheckWorkspaceCompleteness_ResticRepositoryThatContainsTheAliasStillNeedsATarget`(它鎖住的正是 P2-D 的錯誤行為)改為 `…ContainsTheAliasIsExternal`。已知未涵蓋:兩台 gateway 的 VM 實跑由 Root 負責;audit-log-forwarding、wazuh-manager、dns 的同型解析(P3)。 **實跑狀態**:本機行為測試通過;vm-target 實跑證據見 `docs/evidence/restic-maintenance/LATEST.md` 與 `docs/evidence/host-monitoring/LATEST.md`,該檔不存在代表尚未實跑。 | pilot |
| 2026-12-02 | v1.85 | issue #488(#476 的根因修正):新增 `pilot hotfix wazuh-manager-upgrade`,把 Wazuh manager 從 4.14.1 受控升級到 4.14.11,不需要 Deploy workflow 傳 `-e`。(1) coordinator(`playbooks/apply/files/wazuh-transaction.py`)的中央升級許可從寫死的 `(4.14.1, 4.14.9)` 改成單一對照表 `CENTRAL_TRANSITIONS`(既有 4.14.1 → 4.14.9 維持、新增 4.14.1 → 4.14.11;agent 側升級目標仍只有 4.14.9),升級許可、升級後重跑可接受的 Compose 目錄(目標自己的目錄加上對照表中來源版本的目錄:4.14.11 的 stack 可以仍在 `wazuh-docker-4.14.1`)與 compose 改寫的來源 image selector(原本寫死 `:4.14.1`)都由它推導,typed 拒絕文字改成字面值 `only explicit central 4.14.1 -> 4.14.9 and 4.14.1 -> 4.14.11 upgrades are supported`。同一個 coordinator 新增 `central --upgrade-only-from S`(hotfix 專用的 version-only 模式):在 host writer lock 之內、任何變更與 #491 的 reader 資格化之前,重新比對 manager 的原生版本:等於目標(R==T)回 `already-target` 並結束這台主機;不等於 S 或目標、全新安裝、`--recover`、沒有 `--upgrade`、格式不是 4.14.x、(S, 目標) 不在轉換表,一律 typed 拒絕(`manager release changed since it was confirmed` 等),所以偵測、預覽與套用之間 manager 被別的執行升級或改動時,不會對另一個版本升級(第一版只在偵測時讀一次版本,有 TOCTOU,被獨立 review 抓到)。結果多帶 `version_only`、`outcome`(`upgraded`、`already-target`、`planned-upgrade`)與 `source`。(2) 授權傳遞:issue 內文把 `lifecycle.upgrade` 當成授權欄位是錯的(`pilot deploy --action upgrade` 讀的是 contract 的 `playbooks.upgrade`,目前沒有任何 contract 宣告它,這條路徑從未端到端跑過),本變更不用它;目標版本、`wazuh_upgrade=true`、`wazuh_ack_rsyslog_downtime_and_replay=true` 是 `internal/hotfix` 的常數,沒有任何旗標或答案可以改變;唯一不是常數的是偵測到並經操作者確認的來源版本 `wazuh_upgrade_only_from=<來源>`(`ManagerUpgradeExtraVars(source)` 只接受轉換表列出的來源),另外把 break-glass 的 `wazuh_writer_resume_owner`(空值)與 `wazuh_confirm_previous_operation_stopped=false` 也固定在尾端,vars 檔不能把這個指令變成 writer 接管;`wazuh_upgrade` 與 `wazuh_upgrade_only_from` 都不得持久化(見 §4.0;`TestRegression_WazuhUpgradeAuthorizationIsNeverPersisted` 對兩個名稱各掃全 repo 的範例、playbook、contract 與 Go 程式);操作者的 vars 檔仍會被載入(`--force` 自動採用 `.vault/main.yaml`),但固定值(上述六個加 stage 與 `confirm_*`)排在 `-e @file` 之後、優先序最高(`hotfixManagerUpgradeArgs` 刻意不用把 vars 檔放最後的 `ansibleExtraVarArgs`;第一版順序相反,vars 檔的 `wazuh_docker_version=4.14.9` 或 `wazuh_upgrade: false` 會勝過固定值,被獨立 review 抓到),由 `TestHotfixMgrUpFixedValuesWinUnderRealAnsible` 以真實 ansible-playbook 讀回有效值(含 vars 檔裡的 `wazuh_upgrade_only_from=4.14.9` 會輸)並附相反順序的對照。stage 在第一個 Ansible 呼叫(含唯讀偵測)之前決定,但不從 manager 的環境 group 推導(同 skew),環境 group 與 stage 不符由 playbook 預覽的 cross-check 在沒有 mutation 時拒絕。(3) 子指令先以 coordinator 的唯讀 `manager-version` 讀原生版本(已是 4.14.11 就什麼都不做,連 playbook 都不跑,避免一般 apply 帶著重送確認執行;其他版本整次拒絕),再對一般的 `wazuh-manager-apply.yml` 以 `--check --diff` 預覽、確認(預設 No)、套用;成功的條件是整條鏈:套用後再讀一次原生版本必須是 4.14.11、`docs/verification/wazuh-manager.md` 的 C1、C2、C3、C12 全部 pass(missing、skip、not_applicable 都不算)、以完全相同的參數再套用一次必須結束碼 0、PLAY RECAP 有 manager、`changed=0` 且 coordinator 回報 `already-target`,任何一項沒過都是失敗,不自動回復(套用已完成)。這條鏈是一個 `delivery.Transaction`,從 stage 決定之後起,每次執行(含 `--preview-only`、在確認時選 No、被拒絕與失敗的;stage 提示被拒絕或取消、或更早的失敗不留紀錄)在 pilot 的 history.db 留下一筆 run(stage、manager、版本、各步驟與 coordinator 回報的 outcome;不含 vars 檔的值),預覽、套用與重跑的結果以 playbook 印出的 `PILOT_WAZUH_CENTRAL outcome=… source=… target=…`(`always` 的 debug task,只含版本)為準,沒有這一行(結束碼 0 也一樣)即失敗。這次重跑只走 version-only 路徑,**不會**移除舊版遺留的轉送設定區塊:那由之後一般的 `pilot deploy` 處理,見 runbook §4.3;ansible-playbook 結束碼 0 但 PLAY RECAP 沒有 manager(`skipping: no hosts matched`)不算成功(§5.8、§1.3),預覽回報的是「coordinator 在預覽階段的判斷(轉換表、登記表、reader 資格、容量、compose 版本一致性)都沒有拒絕」(canary、image 下載與 provenance 檢查在套用時才執行),reader 是否存在由計畫畫面對兩種情況各說明,不是偵測結果。`--timeout` 預設 2h(每次 ansible 呼叫的上限;vm-target 上升級約 7 分鐘,正式環境資料量更大,逾時會殺掉 ansible-playbook 並把 coordinator 留在交易中途,所以寧可寬鬆)。internal/hotfix/testdata 的 manager-version 與 coordinator 拒絕 fixture 是在真實 Wazuh 4.14.1 manager 上擷取的輸出;marker 的三個 fixture 是真實 `ansible-playbook` 對 production marker task 的渲染(輸入是 coordinator 結果的 stand-in,不是 VM 擷取;來源都寫在該目錄的 README.md)。(4) 一致性(§5.7):`TestRegression_WazuhManagerUpgradeTransitionsAgree` 鎖住 coordinator 的對照表(從語法樹讀,不執行)、typed 拒絕文字、Go 的目標與來源常數、spec 與 runbook 的轉換表、`group_vars/wazuh-manager.example.yml` 的註解;`TestWazuhManagerUpgradeTransitionParsersFire` 與 Python 的 `test_the_transition_table_is_well_formed_and_the_refusal_names_exactly_its_pairs` 證明漂移會 fail;version-only 路徑由 `TestRegression_WazuhManagerVersionOnlyPath`(central 呼叫帶 `--upgrade-only-from`、outcome gate、marker 與 finish 的順序、`always` tag、finish 條件讀 `version_only`)與 `TestWazuhVersionOnlyPathInvariantsFire`(每個違反都會被抓)鎖住,playbook 行為由 `wazuh_manager_gate_test.py` 的真實 ansible 案例鎖住。同類掃描:`git grep` 全 repo 的 `4.14.9`、`only explicit central`、`:4.14.1`、`wazuh-docker-4.14.1`,central 側的寫死點(許可、目錄、selector、拒絕文字、docstring)全部改由對照表推導,agent 側與 agent-skew hotfix 的 4.14.9 意思是「比 manager 新的版本」,不動;另案:`wazuh_ack_rsyslog_downtime_and_replay` 仍是 contract 宣告的 inventory 變數(預設 false),寫成 true 會讓之後每次部署都帶著重送確認,與 `wazuh_upgrade` 同類,但不在本 issue 範圍(#496)。review 另指出 `ansibleExtraVarArgs` 的順序讓 vars 檔蓋掉 `pilot deploy` 與 `wazuh-agent-skew` 的 stage／確認類 `-e`(#494),以及 `pilot deploy --action upgrade` 沒帶 `--component` 時 action 被靜默忽略(#495);兩者都是 base 就有的,本變更只修自己的子指令。已知未涵蓋:`wazuh-agent-skew` 有同型的偵測與執行之間的 TOCTOU,沒有在這裡修;最終的 coordinator outcome 記在 run 的 step events,不在不可變的 run metadata;Docker 模型跑不了真的升級,`upgraded` 與 `planned-upgrade` 經 playbook 的路徑只用 coordinator 結果的 stand-in 驗證,真實結果由 VM 實跑負責。實機驗證:本變更與 #491(reader 資格化,同一個 coordinator)合併後,在新的 candidate 上以 vm-target 重跑主鏈 L1–L6 與失敗路徑,目前有效的結果、涵蓋範圍與未涵蓋項目以 `docs/evidence/wazuh-manager/LATEST.md` 與 `docs/runbooks/hotfix-wazuh-manager-upgrade.md` 為準。實機過程中發現自己的注入器用錯行程名稱(`pilot-wazuh-transaction` 與 Ansible 暫存目錄裡的 `wazuh-transaction.py` 都要比對),已寫進 runbook §5 | pilot |
| 2026-11-20 | v1.86 | §4.3.1、§6(issue #367):全站部署(`pilot deploy` 的 `playbooks/site.yml`)現在列出「inventory 有指定、`site.yml` 不會執行」的主機角色(目前是 `agent-controller`、`pilot-access-target-policy`),不再靜默略過。新增 `cmd/pilot/cmd/deploy_site_not_run.go`:`siteRolesNotRun`(純函式:role 不是 `all`、apply 不在 `site.yml`、沒有任何 import 進去的元件用同一個 role、role group 在範圍內有主機;`Site.Include` 不列入判斷)、`siteRolesNotRunInScope`(用操作者的 `--limit`,不是依賴展開後的範圍)、`standaloneApplyCommand`(從 `deployCatalog` 與 contract 的 `Experimental` 推導 `pilot deploy --component <id> [--show-experimental]` 或 `pilot reconcile --component <key>`,沒有新的 contract 欄位)。`runSiteDeploy` 在最後一個提問之後、套用之前印一次,結果之後、`publishTerminalWorkflow` 之前再印一次(經 CLI writer,不是 slog;包含 `--preview-only` 的 ✅ 行之前),算不出來時各印一行警告並照常進行,不改結束碼;同一份結果經 ctx 交給 `executeRecordedDeploymentCore`,只對 `playbooks/site.yml` 在 run metadata 加 `site_roles_not_run`(`<host>:<role>:<component>`,排序,空時省略)與失敗時的 `site_roles_not_run_error`,Components/Hosts、store schema、webhook 都沒變。精靈開頭「全站部署會套用 inventory 裡每一個已經填了機器的角色 group」的說法改成只算 `site.yml` 有匯入的角色。AGENTS.md §5.5 的函式(`componentsForPlaybook`、`optInRolesAssignedInScope`、`resolveDeploymentScope`、`addDependencies`、`effectiveDeploymentLimit`、`effectiveDeploymentTags`/`TagScopes`)沒有修改,選擇、tags、`--limit` argv 與結束碼逐位元不變,由 `TestSiteRolesNotRun_SelectionIsUnchangedByTheAssignments` 與 `TestDeploySiteWideListsRolesSiteYMLDoesNotRun_CLI`(經 cobra,真實 contracts 與 `site.yml`,有指定與沒指定的 ansible-playbook argv、結束碼逐一比對)鎖住。掃描範圍:`cmd/pilot/cmd` 內所有 `componentsForPlaybook`、`optInRolesAssignedInScope`、`siteYMLImportedPlaybooks` 的呼叫點(`deploy.go` 與 `mcp_delivery_tools.go` 的兩個診斷工具);候選元件是 contract 中 role 不是 `all` 且 apply 不在 `site.yml` 的 7 個(`siteYMLStandaloneComponents` 的 key),其中 role 層級沒有 import 元件的 4 個(`agent-controller`、`pilot-access-target-policy`、`freeipa-realm-replacement`、`pilot-gateway-scope`)會被列出,`freeipa-identity`/`freeipa-dns`/`internal-endpoint` 與 `freeipa-server` 共用 role 而不列,`freeipa-ca-trust` 是 role `all` 而不列。修正的點:`deploy.go` 的 `runSiteDeploy`(列出與 ctx 傳遞)與 `executeRecordedDeploymentCore`(metadata 一行)。後續:拓樸圖的「已部署元件」計數仍把這些元件算進去(`deploy_topology_graph.go`,不在本變更範圍);MCP `pilot_delivery_run_get` 沿用 metadata 原樣顯示;`pilot reconcile`/單一元件部署不受影響。公開的 PR 占用 v1.69–v1.75,合併時重新編號 | pilot |
| 2026-12-03 | v1.87 | `restic-backup` 每台主機可以有自己的 repository(kjelly/pilot#473 PR 2;使用者決策 D7:每個 repository 一台 maintainer;D8:預設維持共用,逐台 opt-in)。新變數 `restic_s3_prefix`(預設空字串 = bucket 根目錄,既有部署的 repository、bucket、`s3.json` 與 v1.84 完全相同)。(1) repository 位置與 gate 由單一共用檔 `playbooks/apply/tasks/restic-repositories.yml` 計算,restic-backup、restic-maintenance、seaweedfs-s3 三個 playbook 以 `include_tasks` 取用(§5.7):G1 同一個 repository 的 member 用同一個 `restic_password`、G2 同一個 S3 server 的同一個 bucket 內不得有根目錄 repository 與 prefix 並存或一個 prefix 在另一個之內、G3 prefix 與 bucket 的字元與解析(prefix 會寫進 S3 identity 的 action,所以萬用字元、`.`/`..` 片段、前後斜線一律拒絕;同時設 `restic_repository` 與 `restic_s3_prefix` 也拒絕)、G4 同一把 access key id 只能對應一個 secret;gate 的訊息只列主機名稱。(2) restic-backup 的 Step 2b 對本次 play 內每個不同的 bucket 各建一次(bucket 存在判斷從子字串比對改成整行比對:原本 bucket `ab` 會被當成已存在,因為 `abc` 在清單裡),Step 10a 對本次 play 內每個不同的 repository 各 `restic init` 一次(委派給該 repository 在本次 play 內的第一台 member);`--limit` 只涵蓋自己的 repository;`WARN(restic_no_maintainer)` 改成逐 repository 判斷。(3) restic-maintenance:每個 repository 一台 maintainer(`FATAL(restic_multiple_maintainers)` 只在同一個 repository 有兩台以上時觸發),只維護與自己共用 repository 的 member,`WARN(restic_maintenance_foreign_member)` 移除;contract 的 `hostCardinality` 由 `exactly-one` 改 `one-or-more`。(4) seaweedfs-s3:有 member 設 prefix 或使用不同 key 時,`s3.json` 改成每把 access key 一個 identity(名稱 `restic-<key 的 sha256 前 8 碼>`,不含 key),actions 只有 `Read`/`Write`/`List` 限定在該 key 的 member 的 `<bucket>` 或 `<bucket>/<prefix>/*`,沒有 Admin,內容由資料結構以 `to_nice_json(sort_keys=True)` 產生(key/secret 中的引號與反斜線不會破壞或注入 JSON,同一份 inventory 每次渲染同樣的位元組,不會無謂重啟 gateway);預設(所有 member 同一組 key、都在 bucket 根目錄)維持單一 `pilot` identity,內容逐 byte 不變(`TestRegression_SeaweedS3LegacyKeepsTheSingleAdminIdentity`);同一把 key 用在不同 repository 是它們的聯集,輸出 `WARN(restic_shared_key_across_repositories)`;`s3.json` 內容改變(包含撤銷)會重啟 gateway。(5) 新 spec row restic-backup.md C13(verify-only):prefix repository 的 credential 對鄰居路徑 `<repository>-isolation-probe` 必須得到 `Access Denied`;bucket 根目錄與外部 S3 不適用。SeaweedFS 4.37 實測 `Read|Write|List:<bucket>/<prefix>/*` 能限定在 prefix 內、restic 不需要 Admin;`Access Denied` 的 restic 輸出來自真實擷取(`internal/spec/testdata/restic-s3-isolation/`),`s3.bucket.list` 的格式也是真實擷取。未涵蓋:舊 repository 不會自動搬到新 prefix(需 `restic copy`);共用 key 的聯集只警告不阻擋;「一台 maintainer 管所有 repository」(集中式憑證)不在本 PR。(6) 全新主機的 `--check` 抓到的 bug:restic-backup 把推導出的位置存成 `restic_repository`(操作者的輸入)這個 fact,fact 活過 play,site.yml 後面的 restic-maintenance 與 seaweedfs-s3 把它當成明確設定的 `restic_repository`,與 `restic_s3_prefix` 一起判成 `FATAL(restic_repository_ambiguous)`;每支 playbook 單獨跑的測試抓不到(§4.5 第 2 點同一類)。推導值改存 `restic_repository_effective`(只在 restic-backup 內讀),新增 `TestRegression_ResticSiteRunKeepsRepositoryAnInputNotADerivedFact`(三個 play 的共用計算串在同一次 ansible 執行,突變驗證:改回舊的 set_fact 名稱時因 G3 失敗)。同類掃描:共用檔從 hostvars 讀的 `restic_repository`、`restic_s3_prefix`、`restic_s3_port`、`restic_s3_bucket`、`restic_s3_target_host`、`restic_password`、`restic_aws_*`,三個 playbook 裡只有 `restic_repository` 被 play 以不同的值蓋過(其餘的 set_fact 值與共用檔自己的預設相同)。(7) review 後補(P2):per-repository 模式把其他 S3 使用者的權限全拿掉——legacy 的單一 `pilot` identity(Admin/Read/Write,不限 bucket)同時是 Prometheus(`thanos_aws_*`,bucket `pilot-thanos-metrics`)與 thanos-query 的 identity,`seaweedfs-s3-apply.yml` 是 `s3.json` 唯一的寫入者而 per-repository 模式只從 restic member 推導 identity,所以 gateway 重啟後它們全部 `Access Denied`,apply 全綠(bucket 由 `weed shell` 建,不經 identity;以真實 SeaweedFS 4.37 與 Thanos 0.36.1 容器證實:只有 restic prefix 的 identity 時 Thanos ls/put 被拒,有 `Read|Write|List:pilot-thanos-metrics`〔無 Admin〕時成功)。保守預設(Root 已決定,不重新討論):**fail-closed,不推導聯集 identity**——per-repository 模式下只要有任何非 restic 的 S3 使用者在用這台 S3,就在寫入任何檔案之前 `FATAL(seaweedfs_s3_unmanaged_consumer)`(訊息只列 `主機 (group)`,不含 key 或 secret);「用這台」由共用 task 檔 `playbooks/apply/tasks/seaweedfs-s3-consumers.yml` 的登記表(`prometheus`、`thanos-query`,task 內部資料,不是 inventory 輸入)判斷:endpoint 的主機部分是這台的任一名稱(inventory 對這台的稱呼:inventory 名稱、`ansible_host`、`ipa_client_fqdn`、`<inventory 名稱>.<freeipa_domain>`,加上這個 play 此刻向主機重讀的 FQDN、短名與 IPv4／IPv6 位址;全部小寫;**不讀 `gathering = smart` 的一小時 fact 快取**,見 round 3;無法確認就不算,因為非 alias 的外部 endpoint 合法;loopback endpoint 而 consumer 就是這台機器也算),或 alias 模式(與 consumer 的 `thanos_s3_alias_mode` 一字不差的判斷,不是子字串,#506)——**alias 模式的已登記使用者一律算,不看 `thanos_s3_target_host`**(alias 解析到的 target 可以是這台的任何名稱,gate 列舉不完;consumer 自己的 gate 另外要求 alias 模式的 target 非空,沒有自動偵測 S3 主機的機制,所以多台 S3 的 inventory 與 minimal PoC 在 per-repository 模式下不能讓 Prometheus／Thanos 走 alias);review round 2 發現原本只比對 inventory 名稱與 `ansible_host`、再加上「target 指到別台就不算」,`thanos_s3_target_host=<S3 的 FQDN>` 或 endpoint 用 FQDN／另一個 IP 時整個 gate fail-open(§5.12:gate 比對不到東西),放行案例原本用的不存在 IP 與「這台的另一個名稱」在 gate 看來相同,測不出來,現在放行案例斷言它的值不在這台的名稱集合內;restic 端另把「非自建、但 repository URL 的主機是這台任一名稱」的 member 算進來;**一律視為未涵蓋**,不比對 key。兩個保守預設:沒有 prefix 但有多把 key 的 inventory(base 是 legacy)也一律 FATAL;**legacy 模式完全不動**(`s3.json` 逐 byte 不變、gateway 不重啟、不評估使用者)。一致性(§5.7):`internal/spec/seaweedfs_s3_consumers_registry_test.go` 鎖登記表 ↔ contract bindings(`from: {seaweedfs-s3, s3}` 的 role 集合 = 登記表 ∪ restic-backup)、登記表變數 ↔ contract `groupVars`、登記表預設值 ↔ `prometheus-apply.yml`/`thanos-query-apply.yml` 的 `set_fact` 預設,判斷式副本列入 `aliasModeSites`;行為測試 `seaweedfs_s3_consumers_test.go` 以真實 ansible 驗 15 個觸發案例(含 `--check`、`--tags s3-C1`、restic member 直連、FQDN 與其他位址的名稱)與 5 個不觸發案例(含 #506 的 `thanos-s3-backend.example.net:443`)與 legacy 不變。突變驗證:拿掉 gate 讓 15 個觸發案例因「預期 FATAL」失敗;判斷式改子字串讓 #506 案例與 `TestRegression_S3AliasModeIsOneDefinition` 失敗;登記表刪 thanos-query 讓 thanos-query 案例與登記表一致性測試失敗;gate 移到 render 之後讓 `s3.json` 逐 byte 不變的斷言失敗。同一批 review 另修:`TestGroupVarsEitherOrMirrorsThePlaybookGate/restic-backup` 的 harness 改設 gate 實際讀的 `restic_repository_effective`(空 endpoint 時是含 alias 的預設 repository,所以 restic-backup 不再有「playbook 通過、Go 拒絕」的例外;prometheus/thanos-query 的例外不動);`restic_multiple_maintainers` 與 `restic_no_maintainer` 的逐 repository 語意補上能區分新舊行為的測試(兩個 repository 各一台 maintainer 通過、WARN 只點名沒有 maintainer 的 repository)。未涵蓋(留給後續):為其他 S3 使用者推導 identity 讓 per-repository 模式能與它們共存;restic-backup 的 Step 2b 把 bucket 建在 `groups['seaweedfs-s3'][0]`、不看 `store_host`(多台 gateway 時另一台的 bucket 要自己建);audit-log-forwarding、wazuh-manager、dns 對自己的 S3／服務位址的同型解析(P3);這個 gate 的 VM 實跑由 `docs/evidence/restic-maintenance/issue-473-pr2.md` 記錄,不在這裡寫死 commit。minimal PoC(nexus 同機有 Prometheus 與 thanos-query)在後續完成前不能設 `restic_s3_prefix`,「thanos key 必須等於 restic key」只是 legacy 的規則。**實跑狀態**:本機行為測試與突變驗證完成,最新 candidate 的 VM 實跑結果只看 `docs/evidence/restic-maintenance/issue-473-pr2.md`(本列不寫 commit,避免與 evidence 不同步);以下 `internal/spec` 整包失敗數是 round 1 當時本機的狀態(`internal/spec` 整包在這台主機上有 22 個失敗,全是 Wazuh、apt 與 identity retirement 的測試,因為本機 `python3` 是 3.10 而它們要 3.11 以上;在 `ed237940` 的乾淨 worktree 對其中 5 個代表案例得到同樣的失敗,與本變更無關)。開發階段在 5 台全新 VM(Ubuntu 24.04 的 S3 主機與三個成員、AlmaLinux 9 的一個成員)對**未凍結的 dirty tree** 實跑過,這不是 candidate-bound 的正式 evidence,下面只代表那一次的狀態:`topology up --fresh` 後的 `topology test`(`docs/topologies/restic-per-host-topology.yaml`、`playbooks/test/restic-per-host-chain.yml`)——第一次在 L3(對全新主機的 `--check --diff`)失敗並找到上面 (6) 的 bug,修正後 L1、L3、L4 通過,L5 restic-backup 52/52 與 restic-maintenance 20/20 PASS,L6 `changed=0`;chain 內自帶的斷言在 apply 時都實際執行並通過(每個 repository 的保留數 a=6、b=2、c=3、e=6〔沒有 maintainer〕,共用 repository 內 `foreign-host` 的 6 個快照原樣保留,每個成員的憑證在其他 repository 與 bucket 根目錄都被 `Access Denied`、在自己的 repository 可讀),AlmaLinux 9 成員收到 `WARN(restic_no_maintainer)`。另以 `ansible-playbook` 對同一批 VM 跑過:G1–G4 四個 gate 各讓它真的觸發一次(`restic_password_mismatch`、`restic_s3_key_mismatch`、`restic_repository_unsafe`、`restic_repository_layout`;每台主機 `changed=0`,訊息只列主機名稱);金鑰輪替(只有該成員與 S3 端有變動,舊 key 之後被拒、新 key 可讀自己的 repository 且對鄰居 `Access Denied`);成員從 inventory 的兩個 group 移除(S3 端只剩其餘兩個 identity,該成員的 key 被拒,再加回後 key 恢復、它的 3 個快照都在);預設佈局(同一 bucket、同一組 key、沒有 prefix)四個成員共用一個 repository、S3 端回到單一 `pilot` Admin/Read/Write identity、先前 per-repository 的 identity 被撤掉。沒有實跑的部分:`WARN(restic_shared_key_across_repositories)`(只有本機測試)、舊 repository 搬到新 prefix、以及 candidate-bound 的正式 evidence record(要先有 candidate commit;`docs/evidence/restic-maintenance/LATEST.md` 沒有記錄 PR 2 的 candidate)。 **merge-gate round 5(兩個 P2,同一個 class:收斂一組身分時,等價關係與後續比對的等價關係不同)**:(P2-1)`repo_key`／`store`／`store_id` 以 `_repo | replace(_alias, _canonical)` 作用在整個 URL,bucket 或 prefix 剛好寫成 alias 字串(或 gateway 的位址)時被一起改寫,兩個不同的 repository 得到同一個 key——G1 誤擋合法的獨立密碼,或只有一個 repository 被 `restic init`、被建 bucket、得到 maintainer。(P2-2)Jinja 的 `unique`／`sort`／`groupby` 預設不分大小寫,而 member 以分大小寫的 `equalto` 挑選:只差大小寫的 prefix(`Data`／`data`)、access key id、inventory 名稱(`Web1`／`web1`)各少掉一個,它的 repository 沒有 init、沒有 identity、沒有 WARN,G4 還把只差大小寫的 key id 併成同一把 key 而誤報 `restic_s3_key_mismatch`。兩個根因都是「同一件事寫在好幾個地方」(§5.7):整個 URL 的 `replace` 在 `repo_key`、`store`、`store_id` 各寫一次;`unique` 的預設在十幾個收斂點各自繼承。修法(不是各修一處):解析器把 s3 URL **只切一次**(scheme、authority、其餘),`url_host`、port、`repo_key`、`store`、`store_id`、bucket、prefix 都讀那一次的結果,沒有任何地方對整個 URL 做 `replace`;repository 身分 = (scheme, 正規化後的 authority, 路徑原樣),authority 的正規化只有 host 轉小寫、alias 換成 store 的位址(未解析時用小寫的 target)、IPv6 加方括號、port 照寫;`_parts` 只在 authority 的 host 與 alias 逐字相同時解析(大寫的 alias 仍是 `FATAL(restic_repository_unparsable)`);外部 URL 的 host 也轉小寫(副作用:G1 與 maintainer 閘門會把只差 host 大小寫的兩個外部 repository 當成同一個,已寫進 runbook)。全部收斂點(解析器、`seaweedfs-s3-apply.yml`、`restic-backup-apply.yml`、`seaweedfs-s3-consumers.yml`、`playbooks/test/restic-maintenance-chain.yml`)明寫 `case_sensitive=true`,連原本就正確的幾處也明寫,讓全 repo lint 沒有例外(§4.5 第 20 點)。`repo_key` 只是分組值、不寫進任何檔案;預設佈局(沒有 prefix)的 key 與先前逐 byte 相同,僅有的差別是以大寫寫成的 gateway inventory 名稱與 IPv6 位址。**守衛**:`TestRegression_CollapsingFiltersStateCaseSensitivity`(全 `playbooks/**` YAML 的 `unique`／`groupby` 都要寫 `case_sensitive=`,讀解析後的字串;既有 40 處非本 PR 的列在 ratchet allowlist,過期或處數改變都失敗)與自測 `TestCollapsingFilterLintFires`(六種 YAML 寫法 × 觸發／通過案例);`TestRegression_S3StoreResolutionIsOneDefinition` 擴充為也掃解析器本身:第一個參數帶 alias 的 `replace()`、解析器內多於一次的 s3 URL 切分、以 `replace()` 組 `repo_key`／`store`／`store_id`、解析器以外的 s3 URL 解析,都失敗,`TestS3ResolverRewriteCheckFires` 以真實 YAML 寫法給 75b19de4 的舊文字(觸發)與新文字(通過);75b19de4 的解析器在新 lint 下確實失敗(在 `git archive` 複本驗證)。**測試**(真實 ansible-playbook,各有通過與觸發案例,經解析器與它的每個讀取者:restic-backup 的 init 分組、restic-maintenance 的分組、seaweedfs-s3 的 identity):`internal/spec/restic_repository_identity_test.go` 的 `TestRegression_ResticRepoKeyCanonicalizesOnlyTheAuthority`、`…AliasSpelledPathsAreSeparateRepositories`(prefix 與 bucket 各一種寫成 alias 與位址:兩個 group、兩個 init、兩個 bucket、G1 接受不同密碼;同一個 repository 寫成兩種寫法且兩個密碼仍 `FATAL(restic_password_mismatch)`)、`…MaintainerPerRepositoryWithAliasSpelledPaths`、`…CaseDistinctPrefixesAreSeparateRepositories`(含 G2 `Data` 對 `Data/x` 觸發、`Data` 對 `data/x` 通過)、`TestRegression_SeaweedS3CaseDistinctScopesAndKeys`(只差大小寫的 scope、key id、共用 key 的兩個 scope 與 WARN、兩把只差大小寫的 key 各跨兩個 repository 的 WARN、G4)、`…AuthorityCaseAndBracketsAreCanonical`、`…ResolverListsCaseDistinctInventoryNames`、`…ResolverKeyForGatewayNames`。**突變**(各在 `git archive` 複本實跑,指定的測試因指定的 invariant 失敗):`repo_key` 改回整個 URL 的 `replace` → alias 寫法的 init 分組／maintainer／key 測試失敗;成員清單、group 迴圈、G4、`seaweedfs-s3-apply.yml` 的 actions／scopes／兩個 key 迴圈／WARN 迴圈各自拿掉 `case_sensitive=true` → 對應的測試失敗(`unique` 套在 bucket 上拿掉是等價突變:bucket 一律小寫,G3 保證);拿掉 authority 小寫、拿掉 IPv6 方括號、`_parts` 的 alias 比較改成不分大小寫 → T6 的對應案例失敗;`store`／`store_id` 改回整個 URL 的 `replace` → **只有** `TestRegression_S3StoreResolutionIsOneDefinition` 抓得到(行為相同,所以這條 lint 是它唯一的防線)。**未涵蓋**:`-e restic_s3_target_host=…` 這種 extra var 會蓋掉每台主機自己的 target(Ansible 優先序,既有行為,D6);以 `join(':')` 組合的比對在值含 `:` 時有歧義,只用於比較(D7);`contracts/restic-backup.yaml` 的 `notContains s3-backup-server` 是第三種「自建」的定義(base 就有,D8);prometheus／thanos-query／restic-backup Step 2b 以子字串判斷 bucket 是否已存在(D9)與 Step 2b 的 bucket 委派(D10);其他 playbook 的 40 處 `unique`／`groupby` 沒有逐一審查它們對大小寫的依賴(約三分之一是 `unique | length` 的唯一性 gate,其餘是主機、名稱、命令與雜湊清單的去重),只登記在 allowlist。 **merge-gate round 4(第四次退回 Draft,對 `21ee4d30`;P2:移除最後一個 member 後,它的 identity 靜默留在設定裡,class `state-transition-out-of-a-mode-is-not-rendered`)**:per-repository 模式原本只由 member 決定,最後一個 prefix 或最後一個 member 離開時模式掉回 legacy;legacy 的渲染需要這台 S3 主機自己的 `restic_aws_*`,沒有就整段略過,per-repository 的渲染在 legacy 模式下也略過,所以 `s3.json` 完全不更新:被移走的 identity 仍然有效、apply 全綠、`--check` 預測 `changed=0`(AC6 失效);只剩一把共用 key 時舊的 key 仍有效、且 member 自己的 key 變成 root 範圍而被拒絕;`seaweedfs_s3_config_path` 沒設時預設值也掉成 `''`,容器被重建成沒有 `-s3.config`,等於匿名(SA 在 SeaweedFS 4.37 + restic 0.18.0 實測:`{"identities":[]}` 或 `{}` 會關掉驗證,沒有 credential 且 actions 為空的 identity 則是驗證開著、每把 key 都被拒,名稱 `anonymous` 有特殊語意不能當標記)。修法:per-repository 模式**黏著**,不是補第三個渲染器。(1) 新增兩個 play var(不是 inventory 輸入,§4.5 第 3 點):`seaweedfs_s3_default_config_path`(預設路徑的唯一定義)與 `seaweedfs_s3_managed_marker`(標記 identity 的名稱)。(2) per-repository 的 `s3.json` 最後一個 identity 是標記:沒有 credential、沒有 action,所以不授權任何人,卻讓 `identities` 永遠不空。(3) 新的唯讀 `always` task(`stat`、`slurp`、解析 identity 名稱、assert、決定):檔案內容含帶引號的標記、且解析出的 identity 名稱有標記時 `seaweedfs_s3_file_managed` 為真;沒有標記的檔案(手寫的)從不解析,黏著規則不接管它(沒有 member 需要 per-repository identity 時原樣不動;member 帶 prefix 或用不同 key 時,該路徑本來就由 per-repository 渲染寫入);含標記卻不是合法 JSON 時 `FATAL(seaweedfs_s3_file_unreadable)`,只印原因、不印內容(讀取與解析 task 為 `no_log`)。(4) 模式:原本的條件,或 `file_managed 且這台沒有自己的 restic_aws_*`(單一事實 `seaweedfs_s3_gateway_has_credentials`,legacy 渲染的 `when`、路徑預設值與模式都讀它,不再各抄一份運算式);路徑預設值讀同一個模式,所以 `-s3.config` 與掛載不會消失;「沒有 identity 可渲染」的 `FATAL(seaweedfs_s3_no_identity)` 只在還有 member 時成立(沒有 member 時檔案只剩標記)。legacy 渲染的內容與 AC5 逐 byte 不變。這台自己有 `restic_aws_*` 時不黏著:下一次渲染 legacy 的檔案、標記消失(交還 legacy 的方式;另一個是刪檔並取消設定路徑)。(5) consumer 的 `FATAL(seaweedfs_s3_unmanaged_consumer)` 訊息補上真正的出口(這台自己的 key、或刪檔取消路徑),`WARN(seaweedfs_s3_per_repository_kept)` 說明為什麼還在 per-repository(不含 key)。(6) 讀檔 task 在 `--check` 也跑,所以 `--check` 預測得到變更;`--tags s3-C1` 保留 `-s3.config`,`--tags seaweedfs-s3` 或完整 run 才改寫檔案(既有的 tag 設計)。測試(`internal/spec/seaweedfs_s3_transition_test.go`,真實 ansible-playbook,含 production 的容器 `command`／`volumes` 運算式;標記名稱從 playbook 讀,不手寫第二份):TR 觸發案例(最後一個 member、無路徑、只剩一把 key、member 搬到另一台 gateway、`--check`、`--tags`)與 PS 通過案例(手寫檔案逐 byte 不動、自己有 key 時回到逐 byte 的 legacy、全新主機仍匿名、consumer 訊息),每個觸發案例在 round 3 的 HEAD 都失敗;§5.7:`TestRegression_SeaweedS3ManagedMarkerAndDefaultsHaveOneDefinition`(標記名稱、預設路徑、這台自己的 credential 判斷各只有一份,`TestS3SingleDefinitionLintFires` 證明第二份會被抓);原有四個以 identity 數量斷言的測試改成「有 credential 的 identity 數量加恰好一個標記」。**未涵蓋(刻意)**:(a) legacy 模式下這台自己的 `restic_aws_*` 被拿掉(檔案留著舊的 `pilot` identity 或預設路徑變匿名):base 就有,是產品決策;(b) 檔案已掛進容器、但磁碟上的檔案不見;(c) 把標記手動複製進一個檔案,等於把它交給 pilot 管;(d) maintainer 被拿掉、timer 還在(PR 1／base);(e) 這個 candidate 的 VM 實跑(被移除的 identity 在 apply 後真的被真實 SeaweedFS 拒絕、重跑冪等)由 Root 在凍結 candidate 之後另行產生,本列不宣稱;`seaweedfs_s3_default_config_path` 與 `seaweedfs_s3_managed_marker` 不是 inventory 輸入,在 inventory 設它們沒有效果(play vars 優先),也不被任何 contract 宣告。 | pilot |
| 2026-12-07 | v1.88 | issue #470(class `transient-failure-ends-the-apply-as-partial`;不變量:一台 client 的暫時性失敗,不可在另一次嘗試本來會成功時讓整次 apply 以 PARTIAL 結束):`freeipa-identity-apply.yml` 的 client 端 SSSD sudo 快取更新每台只試一次。成為 root 逾時(ssh plugin 等 2 加 `ansible_ssh_timeout` 秒;ansible-core 2.19 把它當 unreachable,`until`/`retries` 不會重跑)或重啟後 60 秒內 `sudoLastFullRefreshTime` 沒變,都以 `Authorization cache refresh PARTIAL` 結束,要完整重跑才補得回,雖然前面的 FreeIPA 寫入已經成功。修法(輪次,不是 `until`):(1) playbook 以 looped `include_tasks`(`loop_var: ipa_sudo_refresh_round`,輪數 `ipa_identity_sudo_refresh_attempts` 預設 3、範圍 1–10,1 等於舊行為;輪間 `ipa_identity_sudo_refresh_retry_delay` 預設 5 秒、範圍 0–60;超出範圍的值截進範圍,不是數字的值讀成 0,不報錯)每輪執行 `playbooks/apply/tasks/freeipa-identity-sudo-refresh-round.yml`:對還欠一次嘗試的 client 執行 → 分類 → 記錄;FreeIPA 寫入與使用者 reconcile 在輪次之前,不會重做,已完成的 client 不再被連線。一個 looped include 會在第一個被 include 的 task 之前就對所有輪求值自己的 `when`,所以每個輪次檔 task 都以 `ipa_sudo_refresh_plan.todo | length > 0` 在執行時自己守住,只有最後一個 task 改變這個 fact。(2) 分類只讀 Ansible 結果的結構(有沒有 `unreachable`、有沒有 `rc`、helper 的 JSON),不比對訊息文字:原因碼表 `REASONS` 只有一份,在 `playbooks/apply/files/freeipa-sssd-sudo-refresh.py`(client 端回報與 controller 端的 `plan` mode 讀同一份):`none`(`invalid-input`、`tool-missing`、`marker-unreadable`、`expire-failed`、`restart-failed`、`task-failed`〔含被拒的 sudo,沒有 rc〕、`helper-no-output`、`skipped`、`no-result`)不重試並保留原始診斷;`retrigger`(`unreachable`、`task-timeout`、`marker-read-timeout`、`expire-timeout`、`refresh-not-confirmed`)整個重做;`confirm`(`refresh-timeout`、`restart-timeout`:見下面第三輪);另有同一個 helper 檔裡的 `CONFIRM_AGAIN`(`unreachable`、`task-timeout`):確認那一輪本身連不上或逾時時,下一輪仍是帶同樣證據(`before`,以及 `restarted` 或 `issued`,照舊;證據的鍵只有一份 `EVIDENCE_KEYS`)的 `confirm`,不改成再重啟一次,因為刷新有沒有完成仍然未知,而對一台連不上的 client 再重啟也不會成功。(3) `confirm` mode:重啟後刷新沒在時限內出現,下一輪只讀 marker,不再 `sss_cache -E`、不再重啟 SSSD;marker 要同時 `!=` 重啟前記下的值(`before`)與晚於重啟那一秒才算完成(時鐘往回調時,重啟前的舊值可能比重啟時間還新,只有 `before` 擋得住),沒有證據才 `retrigger`。helper 沒有輸出的 task 結果,訊息會附上 Ansible 回報的 `module_stdout`/`module_stderr`(例如 sudo 在 helper 開始前結束時,`Module result deserialization failed` 之外唯一的原因 `sudo: sorry, you are not in the sudoers file`),輪次檔投影給分類器的欄位也包含它們。(4) gate 與 `internal/identityreconcile` 的授權快取觀察讀同一個 fact `ipa_sudo_refresh_plan`:每台 required client 都在 `done` 才算成功並 ack journal 義務;否則保留 FreeIPA 變更與義務,以 PARTIAL 列出未完成的 client、嘗試次數與最後一次的原因。不改 `ansible_ssh_timeout: 5`。shared choke point:Go mixed engine(`cmd/pilot/cmd/reconcile_golang_mixed.go`)與 host decommission 執行同一支 playbook,Go 端沒有 `sss_cache`、重啟 SSSD 或 `sudoLastFullRefreshTime` 的程式(`git grep` cmd、internal 非測試檔,0 筆),所以不需另改。掃描範圍(修正前的 base,`playbooks/**`):`ignore_unreachable` 2 處(sudo 快取更新:修正;SSH 金鑰快取失效:同形狀,separate-defect,kjelly/pilot#526 追蹤,不在這次修正,登記在 allowlist);`delegate_to: "{{ item` 3 處(另一處是 `restic-backup-apply.yml` 的 `restic init`,沒有 `ignore_unreachable`,失敗就中止 run,不吞掉任何結果,false-positive);候選共 3 個,修正 1 個。守衛(`recurrence_risk` yes):全 repo lint `internal/spec/delegated_loop_retry_regression_test.go::TestRegression_TolerantDelegatedLoopsAreRetriedAcrossRounds`——`playbooks/**` 裡有 loop、`delegate_to` 讀 loop 變數(含 `loop_control.loop_var` 改名)、`ignore_unreachable` 不是字面 false 的 task,必須在被 looped include 的 task 檔、且同檔另一個 task 讀它註冊的 `.results`,否則登記在 ratchet allowlist `tolerantDelegatedLoopAllowlist`(附 Issue 編號;目前只有 SSH 金鑰那一筆〔#526〕,過期或沒有 Issue 編號都失敗);`TestTolerantDelegatedLoopLintFires` 以 13 種 YAML 寫法給觸發與通過案例。`guard.negative_control`:在 base 的 `git archive` 複本加入這個測試檔,lint 因 `Refresh SSSD caches on enrolled FreeIPA clients` 失敗(迴圈與 `ignore_unreachable` 在 playbook 本身,沒有輪次檔、沒有分類),SSH 金鑰那一筆因 allowlist 通過。回歸測試(`internal/spec/freeipa_identity_sudo_refresh_retry_regression_test.go`,真實 ansible-playbook 加每台 client 一支假 `sudo`〔`ansible_become_exe` 與 `ansible_local_become_success_timeout: 1`〕,輪次檔與 playbook 的 production task 原樣執行):AC1 一台 client 第一次成為 root 逾時、第二次成功,同一次 apply 成功,只有它被重試,已完成的 client 只被連線一次,FreeIPA 寫入的 stand-in 只跑一次;AC1 control(attempts=1,即 base 行為)得到 PARTIAL;AC2 刷新在第一次等待之後才出現(輪間等待 0 與 3 秒各一),confirm 通過、沒有第二次 `sss_cache -E`、沒有第二次重啟,沒有證據或只有舊實例的寫入時 confirm 後再觸發一次、最後 PARTIAL;AC3 持續逾時有限次後 PARTIAL 並列出該 client,被拒的 sudo 與失敗的 restart 都不重試且保留診斷,journal 義務只在全部完成時才 ack。另有分類器對 ansible-core 2.19.2 實際結果形狀的 14 個案例(成為 root 逾時 `unreachable`、被拒的 sudo〔`failed`,沒有 rc〕、task 逾時、找不到程式、無 JSON 的失敗、輸出在 `module_stderr` 或 `module_stdout` 的程序結束〔逐字取自本機 ansible-core 2.19.2 的假 sudo 實際輸出〕、不認得的原因……)、`TestRegression_IdentitySudoRefreshHelperReasonsAreReadByThePlanner`(對真實 helper 驅動每個 helper 回報的原因碼,要求 `REASONS` 的每一個都被分類器讀到)、`TestRegression_IdentitySudoRefreshConfirmReadsOnly`、跨輪的 `TestRegression_IdentitySudoRefreshPlannerAcrossRounds`。突變(`git archive` 加工作樹的暫存複本實跑,各自讓指定的測試失敗):被拒的 sudo 改成重試(分類器與 AC3 失敗)、`refresh-timeout` 改成 retrigger(分類器與四個 AC2 案例失敗)、已完成的 client 又被連線(AC1、AC2、AC3 與跨輪測試失敗)、輪數被忽略(AC1、AC2、AC3 與 `TaskShape` 失敗)、拿掉 `ignore_unreachable`(AC1、AC1 control、AC3 與 `TaskShape` 失敗)、confirm 改成重啟(`ConfirmReadsOnly` 與 AC2 失敗)、skipped 算完成(分類器失敗)、gate 不看未完成清單(AC3、AC1 control、`Playbook` 與 `TaskShape` 失敗)、拿掉輪次檔的 `ignore_errors`(`TaskShape` 失敗)。`docs/verification/freeipa-identity.md` 只加 v1.24 變更紀錄,沒有改任何 checklist row;`docs/runbooks/freeipa-identity.md` §4.4 與 v1.9。限制:假 `sudo` 只重現成為 root 逾時、被拒與程序結束但沒有 JSON 的結果形狀(`unreachable` 加 `msg`、`failed` 沒有 rc、`failed` 加 rc 與 `module_stdout`/`module_stderr`,逐字取自本機 ansible-core 2.19.2 的實際輸出),真實 ssh 連線路徑的形狀待 Root 在 vm-target 擷取;`ipa_identity_sudo_refresh_attempts` 與 `ipa_identity_sudo_refresh_retry_delay` 不是 inventory 輸入(與 `ipa_identity_sudo_refresh_timeout` 相同,只在 apply 以 `default()` 讀取,不在 contract `groupVars`);vm-target 實跑待 candidate 凍結後由 Root 產生,見 `docs/evidence/freeipa-identity-sudo-cache/LATEST.md` 與 `issue-470.md`。獨立 review round 1 的意見已處理(同一分支的後續 commit,保留 round 1 的行為與測試):(F1)confirm 的 `before` 守衛原本沒有任何測試會因它被拿掉而失敗:`TestRegression_IdentitySudoRefreshConfirmReadsOnly` 新增「重啟前的 marker 等於 `before`、晚於重啟時間」不算完成、「比 `before` 新」才算完成兩案例,e2e 新增「重啟前的 marker 在未來(4000000000)、之後沒有任何刷新」不是刷新(第一輪重啟、第二輪只讀、第三輪再重啟、最後 PARTIAL)與「同樣的 marker、刷新稍後出現」確認通過兩案例;突變(`git archive` 加工作樹的暫存複本):輪次檔永遠送 `'before': none`(e2e 的未來 marker 案例失敗)、`confirm()` 對 `await_refresh` 傳 `None`(`ConfirmReadsOnly` 的時鐘往回調案例與同一個 e2e 案例失敗)。(F2)輪次檔投影加入 `module_stdout`/`module_stderr`,分類器在沒有 stdout 時讀它們並附進訊息(`clip()` 截斷),兩種輸出位置各一個分類器案例與 e2e(假 sudo 先印 become 成功標記再失敗,不重試、gate 訊息含 sudo 的原話);突變(投影拿掉這兩個欄位):兩個 e2e 失敗。(F3)確認那一輪連不上或逾時時繼續確認,不再重啟;分類器 7 個案例(含 confirm 實際執行但沒有證據才 retrigger、被拒絕時停止、最後一次允許的嘗試不再排下一輪)與 e2e 兩個(確認 unreachable 一次、下一次確認成功,SSSD 仍只重啟 1 次、`sss_cache -E` 1 次;確認持續 unreachable 時受嘗試次數限制,從不再重啟,PARTIAL 訊息列出 `unreachable`、`confirm` 與嘗試次數);突變(`CONFIRM_AGAIN = ()`):3 個分類器案例與 2 個 e2e 失敗。代價:確認那一輪沒有跑成會用掉一次嘗試,預設 3 輪時之後「確認有跑但沒證據」的 retrigger 可能沒有輪次可用而 PARTIAL(不會因此多重啟);嘗試次數仍是上限。(F4)`ipa_identity_sudo_refresh_attempts` 與 `ipa_identity_sudo_refresh_retry_delay` 的範圍與截取寫進 `docs/runbooks/freeipa-identity.md` §4.4:`TestRegression_IdentitySudoRefreshOptionsAreClamped` 以真實 ansible-playbook 執行 production 的 resolving task 驗證 9 個案例(未設用預設 3 與 5;範圍內;上界;0 與負數與空值與不是數字都得 1 輪與 0 秒;99 得 10 輪與 60 秒;字串數字照數字讀),突變(輪數或等待的上界改成 1000 與 6000)各自讓 99 案例失敗。(F5)e2e 以 JSON callback 計算「Wait before the next sudo full refresh attempt」實際執行的次數:沒有 client 失敗時 0 次、一台 client 重試一次時恰好 1 次(第一輪前與沒有工作的第三輪都不等);突變:拿掉 `round > 1` 條件、拿掉 `todo | length > 0` 條件各自讓兩個案例失敗。獨立 review round 2(APPROVE)提的小項已處理:(N1)Ansible 以 surrogateescape 解碼 client 的輸出,非 UTF-8 位元組在 `module_stdout`/`module_stderr` 成為 lone surrogate;plan 輸出帶著它時,`Record the sudo full refresh plan` 的 `from_json` 以 `Refusing to deserialize an invalid UTF8 string value` 失敗,具名的 `Authorization cache refresh PARTIAL` 訊息因此遺失(仍然 fail-closed,但診斷不見)。`clip()` 是所有訊息的單一出口,現在把 lone surrogate 換成 `?`(一個換一個,長度不變,前後可讀的文字保留);`encode('utf-8', 'replace')` 在 Python 3.6、3.8、3.9、3.10、3.11、3.12、3.13、3.14 實測結果相同(3.7 沒有可用的直譯器)。新增 `TestRegression_IdentitySudoRefreshPlanNeverPrintsALoneSurrogate`(6 個訊息來源:`module_stderr`、`module_stdout`、`stderr`、沒跑到 helper 的 `msg`、unreachable 的 `msg`、helper 自己 JSON 裡的 `message`;輸出不含 surrogate 跳脫、嚴格讀回、訊息逐字比對)與 e2e 兩個(假 sudo `non-utf8-stderr`/`non-utf8-stdout`:具名 PARTIAL、不重試、journal 仍 pending、訊息保留前後的可讀文字);在修正前的 HEAD 兩個 e2e 以 `Refusing to deserialize an invalid UTF8 string value` 失敗,突變(`git archive` 加工作樹的暫存複本拿掉 `clip()` 的那一行)讓 6 個 helper 案例與兩個 e2e 全部失敗。(N4)runbook §4.4 補最壞執行時間的上界:`attempts × (timeout + 45) + (attempts - 1) × delay`,預設值約 325 秒(task 上限算出的上界,不是實測;第三輪把 30 改成 45,見下面)。獨立 merge review 第三輪(PR #527,P2,SA 獨立確認;同 class:「逾時被當成沒有發生」——有副作用的步驟被自己的 timeout 殺掉,後果被當成什麼都沒做):`restart-timeout` 原本是 `retrigger`,且 `converge()` 在這條路徑丟掉原本的 marker。`systemctl restart sssd` 被 helper 自己的 timeout 殺掉時 systemd 裡的 restart job 仍在跑,新 instance 的 start-up refresh 若在重試之前落地,下一輪再跑一次完整的刷新(兩次重啟),違反 #470 預期行為 2 / AC2(重新觸發之前要先確認已經發出的刷新);重現:timeout 3、client 的 restart job 4 秒後完成,`restart_calls 2`、下一輪的 mode 是 `refresh`。修法(SA 的設計 D,單一定義、沒有 client 端狀態檔):(1) `REASONS["restart-timeout"]` 改為 `confirm`;(2) `converge()` 在發出 `systemctl restart sssd` 之前記下 `issued = time.monotonic_ns() // 1000`(CLOCK_MONOTONIC 微秒,與 systemd 的時間戳同一個時鐘,只為這一步記),重啟逾時的 `Failure` 帶 `before`、`issued`,沒有 `restarted`(它沒有回傳);不為失敗路徑多加任何呼叫(`sssd_state()` 維持原樣,只做復原);(3) `confirm()` 有 `restarted` 時行為不變;只有 `issued` 時每次 poll 呼叫新的 `restart_bound(issued)`:`systemctl show -p ActiveState -p ActiveEnterTimestampMonotonic sssd`(逐一 `-p`、依 key 解析,不用 `--value`)證明發出重啟之後有新 instance 進入 active(`ActiveState == active` 且 `ActiveEnterTimestampMonotonic > issued`),再以 `B = int(time.time() - (now_mono_us - enter_us) / 1e6)`(新 instance 進入 active 的 realtime 秒,找到後固定)當 floor,marker 與 `await_refresh` 同一條規則(`seen != before and seen > B`);沒有證明出新 instance 就 `refresh-not-confirmed`(訊息指明沒有 SSSD instance 在發出重啟之後進入 active),隨後 `retrigger`(重啟根本沒生效時正確地再試一次);`systemctl show` 失敗或逾時與 marker 讀不到一樣是 poll error(繼續 poll、回報最後一個錯誤);確認仍然只讀:只跑 `systemctl show` 與 `ldbsearch`。(4) 證據的鍵只有一份 `EVIDENCE_KEYS = ("before", "restarted", "issued")`,`classify`、`CONFIRM_AGAIN`(沒跑成的確認保留同樣的證據,含 `issued`)與 `plan()` 發出的 todo entry 都讀它;降級規則只有一份 `next_retry(reason, evidence, confirming)`(決定是 confirm、但沒有 epoch 整數的 `restarted` 或 `issued` 時是 `retrigger`),`plan()` 與 `main()` 印出的 `retry` 都呼叫它(原本 `main()` 直接讀 `REASONS`)。(5) 輪次檔把 `'issued': item.issued | default(none)` 與 `before`、`restarted` 一起交給 helper;每台 client 的 task 上限由 `timeout + 30` 改為 `timeout + 45`:逾時的重啟路徑 helper 最壞要 `timeout + 20`(殺掉重啟後,狀態檢查與啟動各最多 10 秒),再加連線最多 5 秒與成為 root 最多 7 秒共 `timeout + 32`,不夠的話 helper 的 JSON(證據)會先被 task 逾時蓋掉;runbook §4.4 的最壞時間算式同步(280 秒變 325 秒),`TestRegression_IdentitySSHCacheSudoRefreshTaskShape` 以 helper 的 `RECOVERY_FLOOR` 與 task 自己的連線設定推出下限,並要求 runbook 的兩個算式用同一個數字。測試(`internal/spec`,fixture 取自真實擷取):`systemctl show` 的輸出格式取自本機實際指令(Ubuntu 26.04.1,systemd 259;active、activating、inactive 各一份,`testdata/sssd-sudo-refresh/README.md` 記錄指令與來源;AlmaLinux 9 與 vm-target 的形式待 Root 實跑時補,不由本輪捏造);假 `systemctl` 新增 `slow-restart`(job 逾時後仍完成,新 instance 這時才進入 active)、`queued-restart`(job 還沒開始,helper 離開之後才完成)、`late-stale-write`(舊 instance 晚到的 marker 寫入)、`show-mode` 與 `active-enter`,真實輸出格式取自上述擷取。`TestRegression_IdentitySudoRefreshRestartTimeoutReportsWhenItWasIssued`(整數 `before`、落在兩次讀 CLOCK_MONOTONIC 之間的 `issued`、沒有 `restarted`;其他失敗不帶證據)、`TestRegression_IdentitySudoRefreshPlannerConfirmsWithIssued`(`EVIDENCE_KEYS`、`next_retry` 12 列含布林/浮點/字串不算 epoch、planner 發出帶 `issued` 的 confirm entry、沒有證據時 retrigger、沒跑成的確認保留 `issued`)、`TestRegression_IdentitySudoRefreshConfirmWithIssuedProvesANewInstance`(新 instance 加晚到的刷新通過;只有舊 instance 的寫入、沒有新 instance 但 marker 變了〔fail-open 的負向對照〕、新 instance 進入 active 早於發出重啟、仍在 activating、SSSD 停止、`systemctl show` 失敗或沒有屬性,都不通過;確認只跑 `systemctl show`)、`TestRegression_IdentitySudoRefreshRestartKilledByTheTimeoutThenConfirmed`(helper 兩步對 slow/queued 通過,對 hang、沒有刷新、只有舊 instance 的寫入、重啟沒生效又有舊 instance 晚到寫入不通過,且從不第二次重啟)、e2e `TestRegression_IdentitySudoRefreshRestartTimeoutIsConfirmedNotRepeated`(真實 ansible-playbook:slow 與 queued 各一,第二輪確認、`restarts client-a:1 client-b:1`、`become client-b:2`、rc 0、journal ack;對照:重啟沒生效、job 完成但沒有刷新、重啟沒生效加舊 instance 晚到寫入、新 instance 只有舊 instance 的 marker,都是第二輪確認不到、第三輪重啟、`client-b:2`、PARTIAL、journal 不 ack);既有測試的 `restart-timeout` 決定由 `retrigger` 改為 `confirm`。突變(工作樹的暫存複本〔rsync,排除 `.git`〕,在 checkout 之外實跑,各自讓指定的測試因指定的原因失敗,13 項全部命中):`REASONS["restart-timeout"]` 改回 `retrigger`(`HelperReasonsAreReadByThePlanner/restart-timeout`、`PlannerConfirmsWithIssued`、`RestartTimeoutReportsWhenItWasIssued`,與 e2e 的六個案例:第二輪不再確認而重啟);`Failure` 不帶 `issued`(`RestartTimeoutReportsWhenItWasIssued`、`RestartKilledByTheTimeoutThenConfirmed` 的 slow/queued、e2e 六個案例:沒有證據降級成 retrigger);`classify` 丟掉 `issued`(`PlannerConfirmsWithIssued` 兩個子測試、`HelperReasons`、e2e);`CONFIRM_AGAIN` 的證據不含 `issued`(`PlannerConfirmsWithIssued/a_confirmation_that_could_not_run_keeps_issued`);`plan()` 的 entry 只帶 `restarted`(`PlannerConfirmsWithIssued`、`HelperReasons`、e2e);輪次檔 stdin 不傳 `issued`(e2e 六個案例,helper 回 `invalid-input`);`restart_bound` 少了 `entered > issued`、只看 active(`ConfirmWithIssuedProvesANewInstance` 的「沒有新 instance 但 marker 變了」與「active 的 instance 早於發出重啟」、`RestartKilledByTheTimeoutThenConfirmed` 的舊 instance 晚到寫入、e2e 的重啟沒生效與晚到寫入兩案:fail-open);`restart_bound` 接受非 active 狀態(`ConfirmWithIssuedProvesANewInstance` 的 activating 與 SSSD 停止);marker 不必晚於新 instance 進入 active 的那一秒(`ConfirmReadsOnly`、`ConfirmWithIssuedProvesANewInstance` 的舊 instance 寫入、`RestartKilledByTheTimeoutThenConfirmed`、e2e 的 stale 案);task 上限餘量改回 30、runbook 算式改回 30(兩者各自讓 `TestRegression_IdentitySSHCacheSudoRefreshTaskShape` 失敗);`next_retry` 拿掉降級(`PlannerConfirmsWithIssued` 的七個無證據案例);確認額外跑 `systemctl is-active`(`ConfirmWithIssuedProvesANewInstance` 的唯讀斷言,全部案例失敗)。同類掃描(§5.10;`playbooks/**`):有計畫/輪次與原因碼表的 helper 只有這一個(`REASONS`、`CONFIRM_AGAIN`、`next_retry` 在別處 0 筆);`retries:`/`until:` 108 處中對有副作用的指令(重啟、啟動、初始化、安裝)重試的只有 `apt-package-install.yml` 的兩個安裝(等 apt lock,安裝本身冪等)與 log-server 的唯讀 rsyslog 檢查;逾時後重做的有副作用步驟另有 `restic init`(`timeout 60`,每次先 `restic snapshots` 探測 repository 是否已存在,冪等)與 SSH 金鑰快取的 `sss_cache -u`(失效是冪等的,沒有重啟),都不是同一類,沒有其他需要修的點。刻意不在這個 PR 修(SA 列為後續):refresh 模式在 helper 中途 unreachable 或 task 逾時時遺失 `issued`/`restarted`(helper 已發出重啟,下一輪卻因沒有證據而再重啟),以及 `refresh-not-confirmed` 之後的 retrigger 不再重讀 marker。實跑:先前 candidate `1e366519` 的 vm-target 紀錄因本輪變更(helper、輪次檔、playbook 註解、測試與文件)失效;新 candidate 的實跑待 Root 產生,紀錄存在之前這裡不宣稱已實跑。 | pilot |
| 2026-12-04 | v1.89 | 支援 ansible-core 2.22(預設仍是 2.19;kjelly/pilot#455,class `masked-output-read-as-value`,接續 #466 的 `ansible-inventory --list` 修正)。起因:2.22 起 Ansible 把每個 vault 解出的值換成 `$REDACTED$`,範圍是所有「顯示」的輸出(PLAY RECAP、task 結果、JSON 與 one-line callback、`ansible-inventory` 的終端機輸出),而且是局部的(`h1` 變 `h$REDACTED$`、`changed=12` 變 `changed=1$REDACTED$`);pilot 從這些輸出讀 count、host 名稱、marker 與 rc,讀到的是 placeholder。以 2.19.15、2.22.0、2.22.1 的真實擷取確認的假 PASS:被遮蔽的 `cmd; echo $?` 退回程序 rc(永遠 0)、被遮蔽的 `skipped=` 被讀成「沒有被跳過」、被遮蔽的 `changed=` 加起來是 0。沒被遮蔽的 channel:`ansible-inventory --output /dev/stdout`(三個版本實測)、`pilot_result` stats 檔、module 寫的檔案。詳見 §4.5 第 21 點。(A) 每個 `ansible-inventory` 啟動都經 `internal/ansible.InventoryArgs`(`--output /dev/stdout`),#466 的 `MaskedCause` 拒絕留作第二道,`ansibleInventoryStarts` 守衛同步。(B1) 讀顯示輸出的點改為 fail closed 並說明原因與處理方式(`ansible.MaskedDisplayCause`/`MaskedRemedy`):`idempotencyChangedCount`(`vm-target test`/`topology test` 的 L6 與 deploy 冪等步驟,回傳 `(int, error)`)、`evidence.ParseRecap`(回傳 `(map, bool, error)`)、repair 的 `parseRecapChanged`(`ReapplyExecuteResult.ChangedNote`、MCP `changed_note` 是新增欄位)與 `previewSkippedCount`、`checkAppliedHosts`、verify 的 rc echo 回退(per-host、one-line、`--probe`)、`pilot hotfix wazuh-agent-skew` 的 marker、`diagnose.DecodeAdHocResult`、per-host verify 的 `decodeAnsibleCallbackSpike`(欄位名稱被遮蔽,見下面 (F));分類但不改:decommission 的兩個 marker 讀取者、`probeHostFacts`、`ParseControllerVerifyDiagnostics`、drift `runProbe`。同類掃描範圍:`cmd/` 與 `internal/` 的 Go code 對 `PLAY RECAP`、recap 欄位、`STDOUT_CALLBACK`/callback 名稱、`ansible.posix.json`、`--one-line`、`PILOT_*` marker、每個 `ansible-inventory` 啟動;候選全部在 `displayedOutputReaders` 分類(refuses/fails-closed/unmasked-channel/not-a-reader/follow-up,每項附理由、必須呼叫的檢查與存在的測試)。新增守衛 `TestRegression_DisplayedOutputReadersAreClassifiedAgainstMasking` 與自測 `TestRegression_DisplayedOutputReaderGuardFiresOnWhatItMustCatch`(§5.7 表)。測試 fixture 是 2.19 與 2.22 的真實擷取(只含 placeholder 與編造的值,秘密 sentinel 由測試在執行時隨機產生,不進任何檔案),每個 reader 有通過與觸發兩種案例。(C) CI 新增 `test-ansible-22`(2.22 lane:Python 3.13、`ansible-core==2.22.*`、斷言 `[core 2.22.`、collections 裝到 `/usr/share/ansible/collections`、同一個 Go test matrix 與 `make test-race`、證據前綴 `go-shard-ansible-22-`)與自己的 result job `go-test-results-ansible-22`;`image` 與 `ci-results` 都 needs 它們;`mcp-remote`、`playbook-lint`、`playbook-integration` 仍在 2.19;`scripts/ci-impact.py` 的 `HEAVY_JOBS` 與 `ci_needs_test.go` 一併更新。(D) 支援的 series 只在 `internal/ansible.SupportedSeries`/`DefaultSeries` 寫一次;`ansible_core_pin_consistency_test.go` 改成 multi-series(image pin 是預設 series、每個非預設 series 剛好一個 lane、非 lane 的 job 不得 pin 別的 series),`ansible_series_lanes_test.go` 鎖 lane 的結構,負向對照各自失敗;`pilot doctor` 對不支援的 series 顯示 WARNING。(E) 本列、§4.5 第 21 點、§5.7 表(multi-series 的工具鏈列、顯示輸出讀取者列)。未涵蓋與後續:(1) 不在本變更:deploy 的 apply/冪等路徑與 `vm-target test` L6 改讀 `pilot_result` stats 檔(B2)(kjelly/pilot#519)——現在它們遇到被遮蔽的 recap 會失敗而不是通過;把預設改成 2.22、pilot-cli image 與 evidence controller image(釘 2.21.5,不遮蔽)、`detection-engine-rollback.yml` 的 pin、`apt_repository` 遷移、`INJECT_FACTS_AS_VARS`。(2) accessgrants 的 `summarizeAnsibleFailure`(被遮蔽時只讓說明文字變短,失敗仍由結束碼決定)、decommission 的 `HOST_INSPECT[...]` 逐欄位讀取與 `ansible --list-hosts`(2.22.1 會被遮蔽,唯一呼叫端沒有 vault 值)是 follow-up(kjelly/pilot#520)。(3) 一個 vault 值剛好是 diff 標記字(例如 `before`)時,2.22.1 印出沒有 diff 也沒有 placeholder 的 task,無法偵測,記在 `renderDiffSummary` 的 doc comment;guard 看不到執行時組出來的字串、template 檔與 Python helper 的輸出,以及不宣告 `plays` 外層的 decoder(`internal/networkcheck/probe.go` 的 `=>` 結果行、`internal/sandbox/ssh.go` 的 slurp `content`:沒有分類,也沒有檢查過遮蔽,follow-up),新寫法靠 review。(4) 行為變更:verify 的 `--host`/per-host/one-line/`--probe` 與 diagnose 對含有 vault 值子字串的輸出,現在回報錯誤而不是拿被遮蔽的文字比對;callback 的 host result 只要有一個 key 含 placeholder(vault 值剛好是 result 欄位名稱的一部分,包括 `start`、`end`、`delta` 這類判決用不到的欄位,因為 2.22 印出的 key 無法分辨是哪個欄位)就拒絕,key 沒被遮蔽、只有時間戳 value 被遮蔽的仍照常判斷。(F) 欄位名稱被遮蔽(merge gate 的 P2 review,範圍比原 finding 大):2.22.0/2.22.1 對 vault 值剛好是 result 欄位名稱(`stdout`、`stderr`、`failed`、`unreachable`、`std`、`out`)的 run,把 JSON result 的 key 與 one-line 的 `(stdout)` 標籤也換成 placeholder(撞名時加 ` (2)`),欄位就從 result 消失;Go 的 typed decode 靜默略過不認得的 key,stdout 變空字串、failed/unreachable 變 false、rc 變 nil,而 (B1) 只看讀出來的欄位值,看不到。實測假 PASS(HEAD `806ec2e1`,2.22.1 擷取):per-host verify 的 `Expected 0` 與 `notContains`(stdout/out/std key)、stderr 的 `notContains`、連不上的主機 `probe_status=ok`(unreachable key)、`chdir` 失敗的 probe(failed key)、one-line 與 `--probe`(`unwrapAdhocOneline` 回空字串,`adHocOutputMasked("")` 為 false)、`diagnose.DecodeAdHocResult`(`err=nil`、`CommandSucceeded()` 為 true,host_health 回報 healthy);`extractAdHocStdout` 會擋下但訊息誤導。修正:共用 `ansible.DecodeResult`/`ErrMaskedResultKey`(只檢查 top-level key,不看 value,避免誤拒被遮蔽的日期),三個 decoder 都經它,`adHocOutputMasked` 檢查 `| rc=N` 之後整段,guard 新增 `json:"plays"` trigger 並分類 `decodeAnsibleCallbackSpike`、`DecodeAdHocResult`、`extractAdHocStdout`。測試 fixture 是 2.19.15 與 2.22.x 的真實擷取(合成的 vault 值、id 前綴換成固定假值、host 換成 `h1`),另有以執行時產生的隨機 vault 密碼、值 `stdout`、真實 `ansible`(`ansible_connection=local`)跑的 `TestLiveVaultValueThatIsAFieldNameDoesNotPassARow`(2.19 期望 FAIL、2.22 期望 `runner_error`;CI 缺工具時失敗不是 skip)。同類掃描:`cmd/` 與 `internal/` 的 `git grep` `json:"plays"`、`ansible.posix.json`、`--one-line`、`(stdout)`,正式程式碼只有這三個 callback decoder 與兩個 one-line 讀取者(`runAnsibleAdHoc`、`Probe`),全部修正;`internal/networkcheck/probe.go` 與 `internal/sandbox/ssh.go` 讀的是 `=>` 結果行與 slurp 的 `content`,不在這次範圍,未分類(follow-up)。未做:per-host verify 與 diagnose 在 decode 成功但 ansible 結束碼非 0 時改判 runner_error 的第二道防線(只抓得到 unreachable/failed key 被遮蔽,抓不到 stdout key 被遮蔽,而 key 規則已涵蓋前者)。2.22 lane 第一次 CI(run 47390063511)只有 `internal/spec` 失敗,兩類,已修:(i) Wazuh/AptExact Python harness 的前置檢查寫死 2.19.x,約 20 個測試在 harness 啟動前失敗;改為跟 `SupportedSeries`,並對 2.22.1 實跑 `-run 'Wazuh|AptExact'` 通過(§4.5 第 22 點);(ii) restic 的 JSON callback reader 讀 loop item 的 `failed`,2.22 不印這個 key(`TestRegression_ResticMaintenanceGates`、`TestRegression_ResticMaintenanceDecommissionVerifiesQuiescenceAfterStop`),改讀 `failed`、沒有時讀 `exception`,新增真實擷取 fixture 與測試(§4.5 第 22 點);(iii) 同一個 class 的第二個欄位:loop item 的 `skipped` 在 2.22 也不印(只有 `skip_reason` 與 `false_condition`),`evalWhen` 把被跳過的 item 讀成有執行(`TestRegression_BucketExistsTestMatchesWholeListingLines`),六個讀 `results[]` 的 `failed`／`skipped` 的 reader 收斂到 `callbackLoopItem`(唯一定義),新增 debug loop 的 2.19.2 與 2.22.1 真實擷取與拿掉 fallback 即失敗的測試(§4.5 第 22 點)。`pilot hotfix wazuh-manager-upgrade` 與 `wazuh-agent-skew` 的 reader(`cmd/pilot/cmd/hotfix_wazuh_manager_upgrade.go`、`internal/hotfix`)也在 (B1) 的範圍:它們讀的 callback、marker 與 recap 經同一組 choke point(`ansible.DecodeResult`、`ansible.RecapMasked`/`LocateRecap`、`ansible.Masked`、`markerLineMasked`),並分類在 `displayedOutputReaders`(§4.5 第 21 點)。**實跑狀態**:本機的單元與整合測試對 2.19.2、2.19.15、2.22.0、2.22.1 的 venv 擷取;target 實跑紀錄是 `docs/evidence/ansible-core-2-22/LATEST.md` 與對照組 `docs/evidence/ansible-core-2-22-control-2-19/LATEST.md`,涵蓋範圍與未涵蓋項目只以那兩份紀錄為準(紀錄隨每個 candidate 重新產生,這裡不寫 commit、tree 或日期);2.22 lane 修正後在真正的 CI 的結果以 PR 的 CI 為準。 | pilot |
| 2026-12-08 | v1.90 | issue #522(#488/PR #498 的同一類,class `confirmed-state-not-rechecked-under-lock`):`pilot hotfix wazuh-agent-skew` 在偵測、操作者確認、移除之間,agent 或 manager 的狀態可能改變,但逐台變更的 play(Play B)信 Play A 的快照(`hotfix_state`、`hotfix_skewed`、`hotfix_residue`),helper 的 `quiesce`/`remove` 在 writer 之內只重新偵測「是不是 actionable」、不比對確認過的內容,manager 端取消登記用的 ID 與 name 也是 Play A 當時讀到的:後來降級成相容、kind 改變、重新 enroll、manager 升版的主機照樣被停掉、取消登記、卸載,結果 marker 也取自快照。修法與 #498 同形(嚴格綁定,不是只擋重大變動):`pilot hotfix` 把確認過的計畫(manager 的主機與版本,以及每台計畫主機的 kind、已安裝版本、enrollment 的 ID 與 name,主機名稱小寫,§5.13)以 JSON object 的 `-e pilot_hotfix_confirmed_plan` 交給 playbook(`internal/hotfix.ConfirmedPlanVar`;不是 inventory 輸入,不得持久化);Play A(唯讀)把偵測到的狀態與它逐項比對,任何不符(含 manager 版本只從 4.14.1 變 4.14.2 這種不影響判定的變動)都在任何變更之前以 typed 文字 `agent state changed since it was confirmed`／`manager release changed since it was confirmed` 拒絕;Play B 不再讀 Play A 的快照,只讀 `hotfix_confirmed`(計畫的條目,沒有計畫的 run〔vm-target〕以 Play A 自己的偵測當確認)與 helper 自己的回報,在 writer claim 之後、第一個變更之前與卸載之前各唯讀重讀一次 manager 版本(`manager-version`,`check_mode: false`,帶齊它保護的每個 row tag,§4.4),在停服務之前重做 manager 登記表比對,`wazuh-agent-hotfix.py` 的 `quiesce`/`remove` 收 `--confirmed-*` 並在 writer 之內重新偵測、比對,不符就在停止或放 hold 之前拒絕,`drop_client_keys` 刪除前比對內容,manager 取消登記只用已比對過的 ID 與 name;沒有確認狀態的變更動作一律拒絕(`REFUSE_NOT_CONFIRMED`)。結果 marker `PILOT_HOTFIX_RESULT` 多 `kind`／`source`／`manager`,取自 helper 在變更當下的回報,`outcome` 字串不變;Go 的 `Summarize` 把 marker 與計畫逐項比對,manager 版本不同、計畫主機被 apply 判成相容、marker 缺 outcome、同一台回報兩種結果,都是 `Mismatched`,`pilot hotfix` 以非 0 結束,不會當成成功。agent-skew 這一半的 #494:`pilot hotfix wazuh-agent-skew` 不再用 `ansibleExtraVarArgs`(它把操作者 vars 檔放在最後,vars 檔可以蓋掉 stage、確認旗標、偵測模式與確認過的計畫),改成 vars 檔在前、pilot 的值在後(`hotfixSkewArgs`,與 `hotfixManagerUpgradeArgs` 同形),以真實 `ansible-playbook` 讀回有效值驗證(`TestHotfixSkewOwnValuesWinOverTheVarsFileUnderRealAnsible`,含相反順序的對照組);`pilot deploy` 與 `ansibleExtraVarArgs` 沒有修改,#494 的 deploy 半邊仍開著(Refs #494)。同類掃描(`git grep` `playbooks/**`、`cmd/`、`internal/` 的 `hotfix_state`、`hotfix_skewed`、`hotfix_residue`、`hotfix_removal`、`confirmed`、`upgrade_only_from`、`ansibleExtraVarArgs`、每個 `hotfixCmd` 子指令):同一個 invariant 範圍內的點全部修正(skew playbook 的 quiesce、deregister include 與 registry-check include、remove、結果 marker,helper 的 quiesce/remove/drop_client_keys,Go 的 `Summarize` 與參數建構);`hotfixCmd` 家族是 skew 與 manager-upgrade 兩個,manager-upgrade 是 #498 的參考機制(`--upgrade-only-from` 在 coordinator 的 writer lock 之內重新比對),沒有修改,只登記進家族守衛;`playbooks/decommission/wazuh-manager-agent-deregister.yml` 的 deregister 是 separate-defect(不同的入口與不同的確認模型,另開 Issue);`wazuh-transaction.py` 沒有修改。守衛(`recurrence_risk` yes):(1) `internal/spec/wazuh_agent_hotfix_snapshot_reads_regression_test.go::TestRegression_HotfixMutatingPlaysNeverReadTheObservationSnapshot`:`playbooks/apply/*-hotfix.yml` 的第一個 play 是唯讀觀察,它 `set_fact` 或 `register` 的每個 fact(扣掉刻意交接的 `hotfix_manager_host`、`hotfix_apply_mode`、`hotfix_confirmed`)就是快照,之後的 play 與它們 include 的 task 檔不得讀(含 block／rescue／always、play vars、include 的 vars;註解不算),快照集合由觀察 play 自己推導,新增的快照 fact 當天就被涵蓋,自測 `TestHotfixSnapshotReadLintFires` 14 種寫法給通過與觸發案例;(2) `cmd/pilot/cmd/hotfix_confirmed_state_family_test.go::TestRegression_EveryHotfixSubcommandBindsTheRunToWhatWasConfirmed`:`pilot hotfix` 的每個子指令要有一列,寫明承載確認狀態的變數、用真實 argv 建構器證明它排在操作者 vars 檔之後、playbook 真的讀它、typed 拒絕文字出現在拒絕的程式與 runbook,新增子指令沒登記、登記了不存在的子指令都失敗,自測 `TestHotfixConfirmedStateGuardFires`;這兩個常數與文字由 `internal/hotfix` 的 `TestConfirmedStateNamesAreTheContractTheFamilyGuardStates` 鎖在同一組字面值。`guard.negative_control`:在 `git archive fcfa01e0` 的暫存複本放入這兩個守衛檔,(1) 因 Play B 與 `wazuh-agent-hotfix-deregister.yml` 讀 `hotfix_state`／`hotfix_residue` 失敗,(2) 因 skew 的確認變數排在 vars 檔之前、playbook 沒有讀它、拒絕文字不在 helper、playbook 與 runbook 失敗;兩個守衛都能在 base 編譯,失敗是行為不是編譯錯誤。回歸測試(真實 `ansible-playbook` 加 fake helper／coordinator,fake 依真實 helper 的契約實作並由 `TestWazuhAgentHotfixFakeAgreesWithTheRealHelper` 鎖與真實 helper 的拒絕文字與接受／拒絕行為一致;Python 另直接測真實 helper):`TestWazuhAgentHotfixPlanMismatchRefusesInPlayABeforeAnyChange`(計畫與現況不符的 10 種,含 residue/skewed 互換〔T1〕)、`TestWazuhAgentHotfixStateThatMovesAfterPlayARefusesBeforeTheFirstChange`(Play A 之後才變的 11 種 × 有無計畫,含 manager 升版〔T4〕、residue 變 skewed〔T5〕、重新 enroll〔T6〕、降級〔T7〕,每種都 `changed=0`、沒有任何主機被動)、`TestWazuhAgentHotfixMatchingPlanIsAcceptedAndBindsEveryCall`、`TestWazuhAgentHotfixHelperIsHandedTheConfirmedEnrollmentNotTheCurrentOne`,及 Go 端 `internal/hotfix` 與 `cmd/pilot/cmd` 的計畫建構、`Summarize`、marker 解析與 argv 順序測試。在 base 的 `git archive` 複本放入新的 spec 測試,上面四個測試在 base 以「run was not refused (rc=0)」與「helper 沒有收到 `--confirmed-*`」失敗(不是編譯錯誤),`TestWazuhAgentHotfixHostThatBecomesNewerAfterPlayAIsNeverTouched` 是 base 與 HEAD 都通過的對照組。11 項突變(`--confirmed-*` 從 quiesce 或 remove 拿掉、卸載前重讀拿掉、Play B 讀快照、helper 的比對或 `drop_client_keys` 的比對拿掉、Play A 的計畫比對或 manager 主機 gate 拿掉、登記表預檢拿掉、`-e` 順序改回、`Summarize` 不記 mismatch)各自讓指定的測試失敗。實跑狀態:本機的行為測試與突變驗證完成;target 實跑的涵蓋範圍與未涵蓋項目只以 `docs/evidence/wazuh-fim-agent-skew-hotfix/LATEST.md` 指向的紀錄為準(紀錄隨每個 candidate 重新產生,這裡不寫 commit、tree 或日期)。已知未涵蓋與後續:(a) 最後一次重讀 manager 版本到真正卸載之間仍有幾秒的時間窗,沒有跨主機鎖(`wazuh-transaction.py` 的 writer 只管單一主機,本變更刻意不修改它);manager 的取消登記發生在兩次重讀之間,若 manager 在這段時間被升版,`remove` 被拒絕但 agent 已停止、已取消登記;重跑會重新偵測,agent 若仍比 manager 新就接續,若升版後已經相容則回報沒有事情要做,agent 維持停止且已取消登記,要靠 `pilot deploy` 重新納管(runbook「確認之後狀態改變」);(b) decommission 的 deregister 是另案;(c) #494 的 deploy 半邊;(d) `internal/hotfix/testdata/ansible-2.22-masked-results.txt` 是 #522 之前的舊形狀,套件索引取不到 ansible-core 2.22 所以沒有重新擷取(拒絕與行的形狀無關,見該目錄 README);(e) playbook 行為測試的 harness 沒有逐次執行的時限:開發中有兩次 `ansible-playbook` 在 worker 消失後無限等待(共用主機上其他 session 同時執行 Ansible 時發生,單獨重跑 11 秒通過),已人工中止,沒有在這個變更裡處理。 | pilot |
| 2026-12-08 | v1.91 | issue #475(class `unit-default-timeout-shorter-than-the-work-it-supervises`;不變量:pilot 啟動或重啟 `wazuh-agent` 的每一處,systemd 給的啟動預算要大於 pilot 自己等它的時間):upstream 的 `wazuh-agent.service` 是 `TimeoutSec=45`(start 與 stop 共用),啟動較慢的主機以 `Result=timeout` 結束,apply 失敗,rescue 又把服務停用。修法:(1) 一個固定的 drop-in `/etc/systemd/system/wazuh-agent.service.d/10-pilot-start-timeout.conf`(只有 `TimeoutStartSec=300`;300 是 `wazuh-transaction.py` 的常數,不是 inventory 變數;`TimeoutStopSec` 不動;排在 `override.conf` 之前所以 operator 的 override 勝出;rollback、`pilot hotfix wazuh-agent-skew` 與 decommission 都不移除它),由 coordinator action `agent-start-budget-ensure` 在 writer lock 之內、任何可能啟動或重啟 agent 的步驟之前寫入;(2) pilot 對 agent 的等待都由同一組常數推導(start 330、restart 375、`SETTLE_WAIT` 465 秒;`audit-whodata.py` 與 task timeout 對齊);(3) spec row C12 驗有效的 `TimeoutStartUSec` 是 `5min`(operator override 蓋掉它時 FAIL)。守衛(`recurrence_risk` yes,`internal/spec/wazuh_agent_start_budget_regression_test.go`,各有通過與觸發的自測):(A) helper 裡每個啟動 agent 的 `timeout=` 都用推導的常數、不得是數字字面值;(B) 每個會啟動 agent 的 play 在第一個啟動 task 之前有 `agent-start-budget-ensure`,tag 涵蓋啟動 task 的每個 tag(`agentStartBudgetAllowlist` 是附 Issue 編號的 ratchet,目前只有 #552);(C) 常數、drop-in、spec、runbook、fixture 與原生擷取一致(預算改了而沒有新的原生擷取會失敗)。`guard.negative_control`:在 `git archive` 的 base 複本放入這些測試,三個守衛與 C12 測試都以行為失敗。測試用 fixture `playbooks/test/fixtures/wazuh-fim-slow-start-fixture.yml`(`present` 慢啟動、`fail` 立即失敗、`absent`,冪等、`--check` 安全)與 `playbooks/test/fixtures/wazuh-version-slow-start-topology.yml`(版本鏈加上這個 fixture,在 `wazuh-fim-apply.yml` 之前)。**沒有修正**:#549(全新安裝啟動失敗後 rollback 的終態,待決定)、#550(hotfix 的 stop 逾時殘留與 manager 重新註冊)、#551(`--check` 預覽看不到 drop-in)、#552(audit-log-forwarding 的 who-data re-arm 重啟 agent 卻不安裝 drop-in;`site.yml` 順序它先於 wazuh-fim);Issue 現場那台約 49 萬個 process 的主機自然變慢的失敗沒有重現,只有「300 秒內的慢啟動」被宣稱修正;`--skip-tags` 單一 row tag 會跳過預算 task(runbook §1.1)。 | pilot |
| 2026-12-08 | v1.92 | 被 SHA-256 釘住的三個 helper(`pilot-siem-relp-check` 的 `service_state()`、`pilot-wazuh-delivery` 的 `check_local`、`pilot-wazuh-heartbeat` 的 `inspect_reader`)讀 rsyslog 啟動時間時用本地時區文字加 `date -d`:uutils `date`(Ubuntu 25.10/26.04 預設)把 `CST` 讀成 US Central,Asia/Taipei 差 14 小時,「設定檔比服務新」的判斷失靈、rsyslog 沒有重啟(kjelly/pilot#534,#408 的呼叫端部分;#536 已修 helper 以外的讀取點)。helper 位元組不動(#502 釘住),改在**呼叫端**:`audit-log-forwarding-apply.yml` Step 9a 與 `log-server-apply.yml` Step 6a 的 UTC 探測移到 `profile.json` 分支之前並以 `TZ=UTC` 執行 `pilot-siem-relp-check pending`,Step 7 的 `receiver` 以 `TZ=UTC` 執行,`tasks/rsyslog-relp-retire.yml` 先確認 UTC 啟動時間可讀(否則在刪金鑰之前失敗)再以 `TZ=UTC` 呼叫 helper,`wazuh-transaction.py` 只在三個呼叫 helper 的地方傳 `env=PINNED_HELPER_ENV`(`Runner.run` 新增可選的 `env`),`pilot-siem-queue-check` 在行程內以 `run_under_utc` 呼叫 `check_config`,spec row audit-log-forwarding C22、log-server C4、wazuh-manager C11 的指令加上 `TZ=UTC`(Expected 不變,各加一行變更紀錄),`scripts/siem-relp-{lifecycle,restore,mtls}-test.py` 的 helper 呼叫加 `env TZ=UTC`。新增全 repo 呼叫端 lint `TestRegression_PinnedStartTimeHelpersAreCalledUnderUTC`(`internal/spec/pinned_helper_callers_utc_regression_test.go`;逐檔處數表,`TestPinnedHelperCallerLintFires` 給觸發與通過案例)與兩個專用斷言(coordinator、queue-check),行為測試以真實 helper 位元組、假 `systemctl`、`TZ=Asia/Taipei` 與 uutils 風格 `date` 驗證;#536 的 allowlist 理由改為引用 #534 與 #502。同類掃描(`playbooks/**`、`scripts/**`、`docs/verification/*.md`、`internal/**` 非測試檔對三個 helper 加讀時間戳模式的呼叫):通用 lint 看到 15 處(3 個 spec row、audit-log-forwarding Step 9a、log-server Step 6a 與 Step 7、retire task、`scripts/` 的 7 處,共 14 處修正,另 1 處是 `pilot-wazuh-delivery` 內部呼叫 `pilot-siem-relp-check sender-config wazuh-sender`,繼承 `local` 模式的環境,登記為例外),行程內的 `pilot-siem-queue-check`(1 處)與 `wazuh-transaction.py`(3 處)由專用測試鎖住,共 19 個候選,全部處理。**未涵蓋**:helper 內部的空時間戳(`date -d ''` = 今天 00:00)只在呼叫端先確認,有一個很小的 TOCTOU 視窗,改 helper 位元組(選項 b)是 #502;AG97 的 `ExecMainStartTimestamp` 是 #535;systemd 239 上被釘住的 helper 自己的 `--timestamp=us` 沒有退路(既有);`wazuh-transaction.py` 的呼叫前檢查沒有做;`scripts/` 的 VM 專用測試沒有在本機執行;實跑紀錄見 `docs/evidence/log-server/LATEST.md`(涵蓋與未涵蓋的範圍以該紀錄為準,這裡不寫 commit)。版本號接在 main 的 v1.91(#475)之後;尚未合併的 `feat/log-server-external-syslog`(PR #518)的列另外占用編號,合併時依實際順序重新編號 | pilot |
| 2026-12-04 | v1.93 | `log-server` 新增選配的外部設備 syslog 接收（防火牆、交換器、NAS 這類不能裝 Pilot agent 的設備;預設關閉;spec `docs/verification/log-server.md` v2.3 新增 C14–C17;設計 `docs/superpowers/specs/2026-12-04-log-server-external-syslog-spec.md`）。獨立 drop-in `20-pilot-network-receiver.conf` 與 `networkReceiver` ruleset,不經 `siemReceiver` 或預設 ruleset(所以不會被 forwarding 規則轉送);只看來源位址決定誰能寫、寫到哪裡(`$fromhost-ip` 精確比對 allowlist,落地 `net-<來源 IP>/network.log`,`secpath-replace` 仍是路徑屬性唯一的 option),訊息自稱的 facility／主機名稱不影響路徑;單一 IPv4 管理位址、TCP 預設開、UDP 選配;只支援 Ubuntu,啟用 RELP 時拒絕(不提供明文例外);EL9 另案。七個 `siem_network_syslog_*` 變數宣告在 contract `groupVars`,預設值由 `always` 的 `set_fact` 補(§4.5 第 3 點),全部檢查在 `tasks/log-server-network-inputs.yml`(平台、RELP、傳輸、埠、位址、allowlist、埠衝突;停用永遠被接受,舊設定不合法也能收掉接收器),都在任何變更之前、帶 `always`。重啟判斷**不**讀 systemd 時間戳(#408 另案):`playbooks/files/pilot-log-server-network-check` 比對上次成功套用的 digest 與 socket 清單(`/var/lib/pilot/log-server/network-syslog-state.json`),驗證 socket 由 rsyslogd 持有、停用或換埠後舊 socket 已消失,通過後才寫紀錄與縮小 AppArmor 授權;同一個 helper 也是 C14–C17 的 row 指令(§5.7:一份邏輯、兩個讀取者)。Step 3b／6a／7b 與 snapshot 迴圈都帶全部 row tag(C1–C17),rescue 沿用既有的通用還原。防火牆步驟 6a/6b 不加外部埠(`TestRegression_LogServerNetworkPortsStayOutOfTheGlobalFirewall`,突變驗證:把埠放進 loop 時失敗)。測試:`internal/spec/log_server_network_receiver_test.go`(production Step 3b 經 Ansible 渲染後交給真的 rsyslogd:allowlist 內的來源 TCP/UDP 落地、不在內的什麼都沒有,拿掉 allowlist 的對照組會落地;偽造 facility／主機名稱／格式只能寫該來源自己的檔案;一則訊息一行;檔案 0640、目錄 0750)、`log_server_network_check_helper_test.go`(假 `ss`,每個檢查都有通過與失敗案例,含生命週期)、`log_server_network_gates_test.go`(38 種輸入的 gate 經 Ansible 實跑);既有的 log-server 測試依新 row、tag、snapshot 集合與預設值更新。正式實跑(`topology test --ephemeral`,兩台全新 Ubuntu 24.04,紀錄見 `docs/evidence/log-server/external-syslog.md`,`LATEST.md` 已指向它;本列不寫 commit,以紀錄為準):對 `d20f55b2` 跑過一次,之後 main 前進兩次(issue #470 的 freeipa-identity 變更,以及 ansible-core 2.22 的 Go 變更,都命中 `rerun_paths`),整合後的 candidate 各重跑一次,每次都是 L1、L3 check-mode、apply、verify **17/17**、第二次 apply **changed=0**,紀錄綁在最後一次整合後的 candidate(以紀錄為準)。失敗路徑在另一組全新節點上手動執行(不是 topology test 鏈的一部分,細節在 record 的手寫段落),**只在 `d20f55b2` 上跑過,沒有在之後的 candidate 重跑**:各份紀錄的 57 個 closure 檔案(路徑與 Git blob id)逐一相同,main 帶進來的檔案不在 closure、不被 log-server 與 audit-log-forwarding 的 playbook 與測試 playbook 引用、拓樸裡也沒有 `freeipa-server` 主機,但 closure 有未解析的輸入,所以這是 closure 加 include 與拓樸的論證,不是機器證明,rescue 與 `kill -9` 兩組尚未在整合後的 candidate 重做:五個拒絕案例(另一程式佔用的 TCP 與 UDP 埠、不是這台的位址、CIDR allowlist、RELP 與接收器並存)各在指名的 gate 失敗,drop-in、紀錄、socket 與 rsyslog 狀態前後相同;gate 通過後 rsyslog 重啟失敗時 rescue 還原(完整與 `--tags C14`);兩次真正的 `kill -9`(drop-in 寫入後、rsyslog 重啟後寫紀錄前),前者重跑收斂,後者重跑被拒絕、依 runbook §5.5 的步驟(刪 drop-in 並重啟 rsyslog)復原後通過;生命週期(換埠且關 UDP、停用、重新啟用)通過。較早的開發階段 VM 實跑抓到 omfile 不繼承 `/etc/rsyslog.conf` 的 `$FileCreateMode`(設備日誌原本 0644／目錄 0700,現在 action 明確設 `fileCreateMode`/`dirCreateMode`/`fileGroup`)。**未涵蓋**:EL9;真正啟用 RELP 的接收器(只驗證了與接收器並存時的拒絕);`site.yml` 全站實跑沒有重做(role 沒變、只多了預設關閉的設定);輪替只驗證一次 `logrotate -f` 後繼續寫入;中斷點只有兩個(drop-in 寫入後、重啟後);#408 未動。獨立 review 後補的接線與邊界(同一 PR):`log_server_network_apply_wiring_test.go` 以真實 Ansible、真實 helper、假 `ss` 與有狀態的假 `systemctl` 執行 production 的 Step 3b/6a/7b,重啟條件的三個新 `or` 項(drop-in 本次有變、本次被移除、紀錄與檔案不一致)各有一個只靠該項才會重啟的案例,另有沒有變就不重啟、verify 失敗時不寫紀錄的案例;`log_server_network_gates_test.go` 補 UDP/TCP 埠衝突、rsyslogd 持有且已記錄(rerun 通過)、rsyslogd 持有但沒有紀錄(拒絕,訊息說的是被中斷的 apply 而不是「請換埠」)與兩種訊息並存;rescue 測試實際斷言 20- drop-in 與 applied-state 檔被還原或移除;C15/C16 在協定沒有設定時也檢查殘留的 rsyslogd socket(紀錄新增 `bind`,停用後保留),C17 另檢查丟棄區塊只有 `stop`;`playbooks/test/log-server-network-syslog-*.yml` 的 `! cmd | grep -q` 在 `set -e` 下永遠不會失敗,已改成明確的 `if`,並由 lint 與實際執行這些 task 的測試鎖住。**仍未涵蓋**:真實 rsyslogd 的 Go harness 只載入 `20-` drop-in(沒有 `10-` 與 forwarding),所以與 `siemReceiver`／forwarding 的隔離只由 C17 的結構檢查證明,沒有在載入全部 drop-in 的 rsyslogd 上實際送訊息驗證;chain playbook 沒有 X3(不轉送)、X4、X10(Loki `host=net-<IP>` label)的檢查;C17 的 `stop` 檢查是文字結構檢查(丟棄區塊、單一 omfile action、結尾 `stop`),不是 rsyslog 的語意求值;`networkReceiver` 與 SIEM 接收端共用主佇列(未授權來源的流量在被丟棄前仍消耗佇列,見 runbook §5.5,沒有 ruleset 層級的佇列或限速);UDP 測試只送一次、不重送。 | pilot |
| 2026-12-10 | v1.94 | `.github/pr-evidence.json` 的 `non_execution_paths` 新增 `internal/spec/testdata/**`,`docs/actual-run-evidence.md` §4 與 `.agents/skills/_shared/target-evidence-reuse.md` 同步。起因:長壽 PR(#532,37 個 commit,連續六次退回 Draft)每輪修正都要對新 candidate 重跑整批 VM 演練;盤點每輪實際改了什麼,其中 `internal/spec/testdata/*_test.py`(Go 測試啟動的 Python harness,一輪約 230 行)落在 `rerun_paths` 的 `internal/**`,所以只改這類測試也被要求重跑 target,而它們由 CI 的 native-tool 測試執行,target run 不讀。**實際效果與限制**:這個 glob 只讓 main 對 `internal/spec/testdata/**` 的變更被長壽 PR 匯入時不必為此重跑 target(純 base import,且在 closure 之外);它不改變 PR 自己編輯這些檔案的規則,那仍然需要新的 candidate 實跑(符合 `non_runtime_path` 的檔案則可走經審核的 `non_execution_changes`),所以它本身不會縮短「自己每一輪都在改這些檔案」的 PR(#532 每輪對自己 harness 測試的編輯不受益)。**範圍刻意只有這一個目錄**:`internal/factcache/factcachetest` 是非測試套件並 `go:embed` 自己的 `testdata/`,`internal/**/testdata/**` 會把 build input 宣告成 non-execution;`internal/spec/testdata/**` 沒有 `go:embed`、沒有非測試程式碼、Makefile 或 playbook 讀它(只有註解提到)。若某份 evidence record 的 closure 列了該目錄下的檔案,仍然要重跑,因為 closure-reach 檢查適用於每個已宣告的 non-execution 路徑,這不是這個 glob 的功能(不主張現有 record 有這種情形)。沒有改動:(1) 純文件早已放寬(最上層與 `docs/` 的 Markdown 是 non-execution,`docs/evidence/**` 是 evidence-only,§1.5 evidence-only commit);(2) `docs/verification/**` 的 spec 編輯仍由 reviewer 判斷(沒有 path glob 分得出「沒改 command/Expected/變數契約」);(3) `playbooks/test/**`(harness playbook 與 fixture)仍屬 `required_paths` 的 `playbooks/**`,gate 規定命中 `required_paths` 的檔案永遠不是 non-execution,放寬它要先改 `required_paths` 的語意,另案;(4) 真正的 runtime 修正(helper、apply playbook、`internal/**` 非測試程式)照舊使 evidence 失效,#532 後幾輪的重跑多數屬於這類。新增 `.agents/skills/issue-to-pr/tests/test_repo_manifest_declarations.py`:對**真實** manifest 檢查宣告的路徑與必須維持 execution 的鄰居,並掃描全 repo 非測試 Go 的 `go:embed`,任何被宣告成 non-execution 的 embed 目標都讓測試失敗(`test_the_embed_guard_fires_on_the_wider_glob` 以較寬的 glob 作負向對照);還原 manifest 改動時 `test_spec_testdata_is_non_execution` 失敗。manifest 讀 base branch,所以這個 glob 在本 PR 合併後才對其他 PR 匯入的 base 變更生效。 | pilot |
| 2026-12-10 | v1.95 | 新增 §4.6:`pilot hotfix` 子指令的目標是完成題目寫明的任務,不要過度設計。起因:`wazuh-manager-migrate`(PR #532)在 37 個 commit、13K 行、連續六次被獨立 review 退回 Draft 之後仍在加新的邊角防護,每輪修正都要對新 candidate 重跑 VM 演練。規則只有六點:只處理題目情境、超出就拒絕並說明;安全只保留保護資料與避免無法回頭的步驟;不新增 inventory 變數、contract、catalog、`site.yml`、狀態檔或共用 helper,除非沒有它無法完成;spec 只寫影響成敗的 acceptance 與會遺失資料的負向演練(寫多少就要實跑多少);review 發現的邊角案例改成拒絕加限制或 follow-up Issue,不加狀態機;PR 大小是範圍的訊號。這是撰寫與 review 的原則,沒有新增機器檢查,也沒有改動任何既有 hotfix 的行為或 gate;已經在 review 中的 #532 不會被這條規則自動縮小,是否縮小要另行決定。 | pilot |
| 2026-12-07 | v1.96 | `pilot hotfix wazuh-manager-migrate`(PR #532)的 merge-gate 修正。(1) `playbooks/apply/wazuh-manager-migrate-hotfix.yml` 的 `hosts:` 由 `-e pilot_migrate_source/target` 組成且沒有預設值,`make playbook-lint`(blocking,不帶 `-e`)的 `--syntax-check` 以 rc=4 失敗,chain 與 after-fixture 同形,`topology test` 的 L1 也是(原本靠 `--skip-lint` 繞過)。三處 `hosts:` 改成 `default('!all')`(不匹配任何主機的 pattern,絕不能換成主機或 group),並在前面新增唯讀的 controller-only play(`hosts: localhost`,一個 `tags: [always]` 的 assert:兩個變數都有定義、是單一 host 名稱〔無 pattern、逗號、萬用字元〕、兩者不同、在 `hostvars`、不是 group 名稱),否則缺 `-e` 時 run 會以 `skipping: no hosts matched` 結束碼 0(§1.3、§5.8)。這個 play 登記在 `everyApplyPlayStageGateAllowlist`(§4.3 唯一的一筆:它不動任何主機)。`TestWazuhManagerMigrateSyntaxChecksWithoutExtraVars`(三個檔案不帶 `-e` 的 syntax-check)、`TestWazuhManagerMigrateHostInputGate`(12 種被拒的輸入結束碼 2、Play A 不啟動;通過的輸入選到的主機集合)。同類掃描:`playbooks/**` 的 templated `hosts:` 沒有 `default(` 的只有這三個檔案的 6 處,其餘已有預設。(2) `internal/hotfix/wazuh_manager_migrate.go` 的 `ParseMigrateObservation`、`parseMigrateAgents`、`ParseMigrateResult`、`ParseRecapHost`、`CheckMigrateRecap` 是讀顯示輸出的 reader(§4.5 第 21 點),原本沒有遮蔽檢查:ansible-core 2.22 遇到 vault 值剛好出現在 marker 名稱、欄位名稱、host 或數量時,marker 被讀成沒有,一個 agent 被跳過、`agents_switched=0` 的搬移會被讀成成功。現在經 `migrateMarkersMasked`(`markerLineMasked`)與 `ansible.RecapMasked`/`LocateRecap` fail closed,套用階段 recap 被遮蔽時的錯誤說明搬移可能已完成、先依 runbook 檢查 A 與 B,不要直接重跑;五個函式登記在 `displayedOutputReaders`;fixture 是以 ansible-core 2.22.1 對 stand-in playbook 產生的輸出(`internal/hotfix/testdata/README.md` 說明,不是 VM 擷取)。(3) `cmd/pilot/cmd/hotfix_wazuh_manager_migrate.go` 刪掉自己判斷 inventory 有沒有某主機的 `snapshotHasHost`,改用 listing guard 認可的 `namesHost`;`runHotfixWazuhManagerMigrate` 的終端輸出登記在 `terminalSinks`。實跑狀態以 `docs/evidence/wazuh-manager-migrate-hotfix/LATEST.md` 為準,本列不寫 commit。 | pilot |
| 2026-12-07 | v1.97 | `pilot hotfix wazuh-manager-migrate`(PR #532)merge-gate 第二輪,class `migration-recovery-acts-on-plan-not-durable-state`:搬移與復原只依「計畫」或這次 run 的記憶體 fact 行動,不依磁碟上的持久狀態,也不依每一步真實的結果。(F1)A 的冷備份容量原本只在 `backup()` 才拒絕,那時 A 已經停了;現在 Play A 以 `migrate_info.root_free_bytes >= need_bytes` 在任何停機之前拒絕(`inspect_source` 回報 `root_free_bytes`),helper 的 `stop-source` 在 writer claim 之下、改動任何東西之前再判斷一次(`source_capacity`,TOCTOU)。(F2)rescue 的順序改為 `stop-target`(移除 B 的 containers 並證明一個都不剩)→ `resume-source`(只在 B 證明停下之後才啟動 A,並驗證三個 container 在跑、manager 回應、indexer health 200,才刪 journal 與冷備份)→ `cleanup-target`;每一步以 rc 加 helper 自己的 JSON(`"stopped"`、`"verified"`、`"changed"`)判斷,不再用 `failed_when: false` 壓平;rescue 只輸出一行 `PILOT_MIGRATE_RESCUE cutover= target_stopped= source_resumed= target_cleaned= claims_kept=`,Go 以 `ParseMigrateRescue`(經 masked-output choke point)讀它,CLI 的失敗文字只說 rescue 實際回報的事(沒有報告、被遮蔽、形狀不認得就是 unknown,不是任何狀態);沒有證明就不動作:保留 claim 與 journal(key-remove 仍執行),claim 只在成功或復原已證明時才釋放(v1.97 原本讀每台主機自己的 `migrate_in_rescue`,對在 rescue 之前就掉線、留著 reset 值的主機並不成立;v1.98 改為只讀 run_once 執行者的 `migrate_release_decision`)。(F3)spec C13 對合法的空 `active_agent_ids` 回 1,改為 Expected 不變(0)、matcher 修正:每個 id 必須是純數字且在 B 上 Active,空清單為真,缺 key 或格式錯誤為假,由真實的 `VerifySpecTool.Probe` 測試鎖住。(F4)cutover 只由 rescue 當下重讀磁碟上的 `migrated-away.json`(yes/no/unknown)決定,移除原本記在這次 run 記憶體的 `migrate_cutover_done`,`resume-source` 在 helper 內第一件事就檢查 AWAY 並拒絕;`finish-source` 把所有檢查與 'retiring' journal 放在 AWAY 寫入之前,AWAY 之後的 journal 失敗只記 `journal_note`、不讓 action 失敗,helper 這一側的 journal 失敗不讓 action 失敗(v1.97 原本接著寫「playbook 的 clear-journal 也不再能在 cutover 之後讓 Play B 失敗」,這句不成立:該 task 與 key-remove 只有 `ignore_unreachable`、沒有 `ignore_errors`,失敗或連不上的主機仍會讓 any_errors_fatal 的 Play B 進 rescue,v1.98 修正),釋放 claim 失敗只由 Play C 的最後一個 fail 回報。(M1)`stop-source` 在冷備份期間把 A 三個 container 的 restart policy 設成 `no`(先把原本的記進 journal,讀回驗證),`resume-source` 依 journal 還原;(M2/M3)CLI 的 Long help 不再承諾 acceptance rollback 與「A 的 container 設定不動」;(M6)`resume-source` 驗證 journal 的 policy 與 container 都在才動作。同類掃描(§5.10):`playbooks/**` 的 rescue 裡 `failed_when: false` 或 `ignore_errors` 卻沒有 `register` 的 task 共 3 筆既有的(dcgm-exporter ROLLBACK、freeipa-nfs-server 的 Reload restored exports、freeipa-realm-replacement 的 restart restored SSSD),登記在新的全 repo lint `TestRegression_RescueTasksThatCannotFailKeepTheirResult` 的 ratchet allowlist(`TestRescueSwallowedResultLintFires` 六個案例;過期的項目讓測試失敗),本 PR 的 rescue 全部都有 register 且被判斷 task 讀取;M4(B 在 pull-images 之後的容量)沒有做。測試:`internal/spec/testdata/wazuh_manager_migrate_test.py`(有狀態的 `StackFake`,54 個案例)、`internal/spec/wazuh_manager_migrate_rescue_test.go`(真實 ansible-playbook 2.19.2 執行 production 的 rescue 與 always,假 helper 與 coordinator 記錄事件順序:唯一安全順序、cutover 後不復原、cutover 未知時不動作、在第一個未證明的步驟停止〔5 個子案例〕、從未 claim 的主機跳過、釋放失敗不讓搬移失敗但會被回報、成功的搬移不走 rescue)、`internal/tools/wazuh_migrate_c13_test.go`、`internal/hotfix` 的 `TestParseMigrateRescue*` 與 `TestMigrateRescueDescribeNeverClaimsAnUnprovenRecovery`、`cmd/pilot/cmd` 的 `TestHotfixMigrateApplyFailureSaysOnlyWhatTheRescueReported`;`TestWazuhManagerMigrateStepOrder` 與原本鎖住「先 resume-source 再 cleanup-target」不安全順序的 `TestWazuhManagerMigrateRescueNeverRestartsASourceThatWasRetired` 改寫成新的不變量。每個新測試都在 HEAD 的 `git archive` 複本上失敗,原因與預期相同(舊順序、舊的記憶體 fact、C13 空清單讀成 1、沒有 `RESUME_WAIT`);突變驗證列在 PR 說明。限制:本機只有 ansible-core 2.19.2,`PILOT_MIGRATE_RESCUE` 沒有 2.22 的擷取(fixture 是 harness 擷取,不是 VM);rescue 在 unreachable 主機上的行為在 v1.97 沒有真實 ansible 的測試(v1.98 補上);未在 vm-target 實跑,A 容量不足、啟動後失敗的順序、B 停不下來、journal 故障、policy 變更故障、空 agent 清單與 M1 的 docker restart 都等 Root 的實機驗證,見 `docs/evidence/wazuh-manager-migrate-hotfix/LATEST.md`,本列不寫 commit。 | pilot |
| 2026-12-08 | v1.98 | `pilot hotfix wazuh-manager-migrate`(PR #532)merge-gate 第三輪,class `bookkeeping-failure-or-unreachable-changes-the-outcome-of-a-finished-step`:切換點之後的善後失敗或主機連不上,改變了一次已完成搬移的結果。不變量:(I1)善後(清 journal、移除金鑰、釋放 claim)不改變搬移的結果,並以結構化 marker 回報;(I2)會動主機的 play 只在前一個 play 於這次 run 證明做完時才執行;(I3)釋放決定只有一個來源;(I4)CLI、run 紀錄、runbook 只說 marker 證明的事;(I5)rescue 或 always 裡沒有任何東西能讓後面必要的 task 被跳過。(R1)`clear-journal` 與 `key-remove` 只有 `ignore_unreachable`,沒有字面的 `ignore_errors: true`:any_errors_fatal 的 Play B 因連不上的主機而結束、所有主機進 rescue(v1.97 說 clear-journal 不再能讓 Play B 失敗,這句不成立,已在 v1.97 列內更正);兩者與 release 現在都有字面 `ignore_errors: true`、`register`,由 `always` 區段的單一判斷(只憑回傳碼 0 為 removed／released／cleared)寫成一行 `PILOT_MIGRATE_CLEANUP`(source/target 的 key、claim、journal)。(N2)Play C 沒有「Play B 完成」的 gate:Play B 因連不上的主機提前結束時下一個 play 仍會執行,agent 的別名會被改到沒有資料的 B;Play B 現在在 finish-source 之後才設 `migrate_move_completed`(`run_once`),Play C 的 pre_task assert 讀它,沒有就拒絕並指名原因。(N1)always 的 release 讀 `hostvars[item].migrate_in_rescue`,對在 rescue 之前掉線的主機讀到 reset 值,在回復沒有被證明時仍嘗試釋放;現在 `migrate_release_decision` 由 run_once 的執行者讀自己的事實決定(單一來源)。(R2)釋放的結果沒有被回報,CLI 說「writer claim 已釋放」:CLI 只讀 `PILOT_MIGRATE_CLEANUP` 說 claim、金鑰、journal 的結果(`claims_kept` 是決定,不是結果),搬移已完成但之後的步驟失敗時(有 RESULT 或 CLEANUP、沒有 RESCUE)說「搬移已完成、不要重跑」與善後哪些項目還留著;payload 新增 `cleanup_*` 與 `move_finished`。(R6b)helper 的 `read_journal` 把讀不到、不是 JSON、不是物件的 journal 當成沒有:現在只在檔案不存在時回空,其餘 `Refused`。(R3)Play A 的容量 gate 以真實 ansible-playbook 鎖住通過(含剛好足夠)與觸發。(R4)runbook §5.1/§5.2 的舊順序與 dev-level 說法改成明確標示不是目前 candidate 的驗收,§5.4 新增 `PILOT_MIGRATE_CLEANUP`。(R6a)v1.96/v1.97 的 evidence 路徑寫成不存在的 `docs/evidence/wazuh-manager-migrate/LATEST.md`,更正為 `wazuh-manager-migrate-hotfix`;v1.97 兩句不成立的敘述已在原列更正。(Reset 結果)Play C 的 agent 結果在 reset 時是 `unknown`(原本一個在證明任何事之前就掉線的 agent 會被讀成 `skipped`),不指向來源的 agent 才記 `skipped`,最後的失敗清單包含 `failed`、`unreachable`、`unknown`。新增 §4.5 第 24 點與全 repo lint `TestRegression_IgnoreUnreachableAlsoIgnoresErrors`(HEAD 上指名 migrate 的兩個 task,修正後 0 筆,無 allowlist)、行為測試 `internal/spec/wazuh_manager_migrate_bookkeeping_test.go`(真實 ansible-playbook 2.19.2、2.20.1、2.22.1;連不上的主機以 ssh 連到關閉的連接埠重現)、`internal/hotfix` 的 CLEANUP 解析與遮蔽 fixture(`ansible-2.19`/`2.22` 的真實擷取與兩個被遮蔽的案例)。同類掃描(§5.10):`playbooks/**` 以結構掃描找到 9 個帶 `ignore_unreachable` 的 task(migrate 7 個、`freeipa-identity-apply.yml` 與它的 sudo refresh 輪次檔各 1 個),修正前只有 migrate 的 clear-journal 與 key-remove 沒有字面 `ignore_errors: true`,其餘 7 個都有。M4(B 在 pull-images 之後的容量)不在這個 PR。(報告說的比 marker 證明的多,同 class 第二次)`PILOT_MIGRATE_CLEANUP` 的 journal 欄位原本在清除任務沒有執行時一律判成 `na`,回復沒有被證實、claim 保留時兩台的 journal 其實都在(A 的 journal 是三個容器原本 restart policy 的唯一記錄),指令卻說「暫時金鑰與 journal 沒有殘留」:現在沒有執行時是 `cleared`(被證明的 rescue 步驟刪的:A 的 `resume-source`、B 的 `cleanup-target`)、`kept`(回復沒有被證實而保留)、`left`(切換已發生卻沒有任何步驟刪掉它)或 `na`(那台主機沒有這個項目),Go 的 `Describe` 逐欄位只說被證明的事(`kept` 說還在、`na` 不說成已完成);逐句稽核過所有說「釋放／清除／保留／已回復」的固定文字(`MigrateRescue.Describe`、`hotfixMigrateRescueGuidance`、成功訊息的「冷備份保留」、playbook rescue 訊息、runbook 與 spec),無依據或依據可能是「沒執行」的都改成只說被證明的事。同一次稽核發現 Play C gate 的失敗訊息寫了 marker 名稱 `PILOT_MIGRATE_RESCUE`,而指令以名稱出現次數對照完整格式的行數,多一個就判成「回報讀不到」,新增全 playbook 的 `TestRegression_WazuhManagerMigrateMarkerNamesAppearOnlyInTheMarkerLines`(marker 名稱只出現在 marker 行首)。runbook §5.3 改成可執行的手動收尾:啟動 A 之前先讀 journal 的 `policies`、啟動後 `docker update --restart=` 還原並用 `docker inspect` 讀回、之後才刪 journal,另補 journal 損毀時的做法(從 A 沒被修改的 compose 取原值,看不到就不猜);§5.4 改成只有 RESULT 為 `outcome=migrated` 才判定搬移已完成。行為測試 `TestRegression_WazuhManagerMigrateCleanupNeverReportsAnUnclearedJournalAsNothingToDo`(真實 ansible-playbook,六種組合)。**實跑狀態**:本機測試與突變驗證完成;§5.3 的手動收尾指令(還原 restart policy、journal 損毀)尚未在 target 實跑;target 實跑由 Root 在凍結 candidate 之後產生,見 `docs/evidence/wazuh-manager-migrate-hotfix/LATEST.md`,本列不寫 commit。 | pilot |
| 2026-12-09 | v1.99 | `pilot hotfix wazuh-manager-migrate`(PR #532)合併 main(#475、#534)之後的整合修正,class `new-guard-on-merge-meets-an-older-branchs-new-start-site`:main 的 #475 守衛 `TestRegression_WazuhAgentStartBudgetPrecedesEveryStartSite` 要求每個會啟動或重啟 `wazuh-agent` 的 task 之前,同一個 play 已有 `agent-start-budget-ensure`;這個 PR 的 Play C 重啟 agent 的 task(`Restart the agent so it reconnects to the target`)是合併前不存在的新啟動點,合併後守衛失敗(獨立 review 抓到;CI 的 spec shard 會紅)。不變量:pilot 啟動或重啟 `wazuh-agent` 的每一處,systemd 給的啟動預算要大於 pilot 等它的時間(v1.91 的不變量),在 #475 之前部署、沒有 `10-pilot-start-timeout.conf` 的 agent 不能在 upstream 的 `TimeoutSec=45` 下被重啟。修法(不是登記 allowlist):Play C 在重啟之前以 `files/wazuh-transaction.py writer-claim --component agent`(`script`,agent 不需要先裝 coordinator)取得該 agent 自己的 host-wide writer claim、執行 `agent-start-budget-ensure`、重啟,再於 block 的 `always` 區段只在 claim 成功時釋放;取不到 claim(這台 agent 上另一個 Wazuh 作業正在進行)或裝不了預算時,agent 不會被重啟,結果標為 failed,整次 run 失敗並指名它(資料已在 B,A 維持停止),不會在短預算下重啟。守衛本身與它的 ratchet allowlist(只剩 #552)沒有修改。同類掃描(`playbooks/**`、`internal/**` 對 `wazuh-agent` 加 `state: restarted`/`started` 或 `systemctl`/`wazuh-control` 啟動):這個 PR 新增的啟動點只有這一個;其他啟動點由 main 的守衛涵蓋且已通過。測試(`internal/spec/wazuh_manager_migrate_bookkeeping_test.go`,真實 `ansible-playbook` 加假 coordinator):乾淨 run 的 agent 事件順序是 claim、start budget、重啟、release,manager 主機的 release 次數與先前相同;新增 `TestRegression_WazuhManagerMigrateAgentIsNeverRestartedWithoutItsStartBudget`(`agent-start-budget-ensure` 失敗、`writer-claim` 失敗兩案例:不重啟、結果 failed、run 失敗、已取得的 claim 仍被釋放、沒取得的不被釋放),突變驗證:把 Play C 換回合併前的版本,乾淨 run 與兩個新案例都失敗。**實跑狀態**:本列的修正在 candidate 凍結之前;target 實跑與 chain 內 agent 的 `TimeoutStartUSec` 讀回見 `docs/evidence/wazuh-manager-migrate-hotfix/LATEST.md`(紀錄隨 candidate 重新產生,本列不寫 commit);chain 的 agent 在 migrate 之前已由新版 wazuh-fim 裝好 drop-in,所以 chain 不重現「沒有 drop-in 的舊 agent」,那個案例只有上面的假 coordinator 測試,沒有 VM 實跑(**未涵蓋**,另在 evidence 的未涵蓋段說明)。 | pilot |
| 2026-12-09 | v1.100 | `pilot hotfix wazuh-manager-migrate`(PR #532)merge-gate P2,class `confirmed-state-not-rechecked-under-lock` 的第三次出現(v1.85、v1.90 之後):`stop-source` 只看容器在跑與容量,不重讀 A 的 native 版本,Play A 與 writer claim 之間完成的受支援升級會讓 migration 用過期的 plan 停止已升級的來源並啟動 B。不變量:操作者確認的、Play A 觀察到的來源狀態,由持鎖的 helper 在 claim 之下、第一個變更之前重讀比對,不符以 typed 文字拒絕(§5.9 第 6 點)。修正:`stop-source --confirmed-version --images` 重讀並比對 A 的 native 版本、三個容器的 image 身分(`Config.Image` 與 `Image`)、host rsyslog reader,並顯式檢查 `migrated-away.json`;`inspect-source` 回報 `images`(`images_arg`/`parse_images` 單一定義),`pull-images` 與 `stop-source` 讀同一個字串;文字 `SOURCE_CHANGED` 單一定義。rescue 沒有改:`stop-source` 在寫 journal 之前拒絕時,`resume-source` 對從未停止的 A 不啟動也不改 policy,結果 `PILOT_MIGRATE_RESCUE cutover=no target_stopped=yes source_resumed=yes target_cleaned=yes claims_kept=no`;CLI 的「A 重新啟動並回應」改成「A 的三個容器在跑、manager 與 indexer 回應」(這類 rescue 是設計上的常見路徑)。守衛:family guard 新增義務(拒絕必須在 `.py` 的持鎖程式碼)與觸發案例;helper 的行為測試(版本 3 種、三個 service × image id／ref、版本讀不到 5 種、缺確認值 8 種、reader、away marker,每個都斷言沒有 `docker update`／`stop`／`start`、沒有 journal、policy 與 running 不變)、playbook 參數契約、claim 之下拒絕後的 rescue、Play A gate 的真實 `ansible-playbook` 測試;突變驗證與修正前缺陷重現見 PR 的驗證紀錄。同類掃描:`stop_source`、`confirmed`、`pilot_migrate_`、`hotfixCmd` 家族,以及 SA 掃描表對 migrate 列出的 17 項狀態(本次修 A 側的 M1、M2、M3、M5)。**未涵蓋**:B 的狀態在 claim 之下不重判(M4,後續工作);版本 `(null)` 的 agent、SIEM pin、compose 位置(P3);比對與第一個變更之間數秒的視窗(docker 沒有鎖,非 pilot 的手動 `docker compose` 擋不住);playbook 的 rescue 訊息文字仍寫「source restarted and proven running and answering」(是 internal/hotfix 的真實擷取 fixture 的一部分,沒有改);VM 實跑待 Root 對凍結的 candidate 產生,這一列不宣稱已實跑 | pilot |
| 2026-12-10 | v1.101 | `pilot hotfix wazuh-manager-migrate`(PR #532)merge-gate P2,class `durable-recovery-record-accepted-although-incomplete`(v1.97 M6 與 runbook §5.3 第 4 點宣稱 `resume-source` 會驗證 journal 的 policies,但 HEAD 只驗證「有記錄的 key」):這次 run 的 source journal 的 `policies` 缺、null、`{}`、只有子集時,`resume-source` 啟動堆疊、只還原有記錄的 policy、刪掉冷備份與 journal 並回報 `verified=True`,沒記錄的容器仍在 `restart=no`(SA 重現:缺／空／null 時三個 policy 都留在 `no`;子集只還原 manager;owner 相符但 `role:'target'` 的 journal 也回報 verified 並刪掉本次 run 的 out 目錄)。唯一寫入 `policies` 的是 `stop_source`(第一個 `docker update` 之前寫齊三個 SERVICES),之後各 phase 由 `journal()` 沿用,所以合法路徑不會產生不完整的 source journal,收緊不影響它們。修正:模組層級 `recorded_policies(mark, owner)` 在 `writer_idle` 之後、任何 docker 呼叫之前判斷:journal 空或屬於別的 owner 回 None(行為與先前相同);owner 相符但 role 不是 source、或 `policies` 不是剛好 manager／indexer／dashboard 且各為完整符合 `POLICY_ARG` 的字串,一律 `Refused`(訊息含 `one usable restart policy`),什麼都不啟動、journal 與冷備份保留;三個 policy 都被更新並讀回。`journal()` 沿用舊 policies 的路徑沒有改。測試:一個既有測試鎖住了缺陷(`test_a_resumed_source_keeps_no_trace…` 用沒有 policies 的 source journal 並期待 verified;補齊 fixture),新增 14 種不完整 journal 與三種非 source journal 的拒絕案例(都斷言沒有任何 docker 呼叫、journal 位元組不變、冷備份仍在、policy 與 running 不變,並走 `main` 確認 typed `refused`)、stop-source 到 backed-up 到 resume 的往返控制,以及原本完全沒有的 `StageVerifyControls`(通過、tar 與 files 各翻一個 byte、manifest 被改、owner 不符、unsafe 名稱、多餘檔案;evidence 曾寫 stage-verify「由 helper 的 unit tests 涵蓋」,但 harness 其實沒有任何 stage_verify 測試)。突變驗證(scratch 複本):舊檢查、拿掉 role 檢查、把檢查移到 start 迴圈之後、stage_verify 各拿掉一個比對,各自讓指定的測試失敗。**未涵蓋(刻意不改,後續)**:沒有 journal 但容器已停止時 `resume-source` 的行為、別的 owner 的 journal 的行為、`inspect_source` 不因殘留 journal 拒絕;`journal` CLI action 沒有被 playbook 或 Go 使用。沒有新的守衛或 lint;§4.5 第 24 點第 (5) 規則的措辭擴大為「讀不到、格式錯誤或記得不完整」,並更正為只有 `resume-source` 驗證 journal 的完整性。同類掃描(§5.10;範圍:`wazuh-manager-migrate.py` 裡讀 journal、`policies`、`migrated-away.json`、writer claim、`migration-result.json` 的全部函式,加 playbook 的 rescue 與 `internal/hotfix`):`read_journal`、`stop_target`、`clear_journal`、`journal()` 沿用、`load_manifest`／`stage_verify`、`write_result` 沒有同類缺陷;候選 3 個(不完整 policies、無 journal 且容器已停止、`inspect_source` 不拒殘留 journal)修正 1 個,另兩個列為後續;`cleanup_target` 的無 journal 分支只刪 staging 就回報 changed,自然路徑碰不到(`restore` 在建 volume 之前先寫 `restoring` journal),列為後續。 | pilot |
| 2026-12-10 | v1.102 | `pilot hotfix wazuh-manager-migrate`(PR #532)獨立 review 的 P2,class `claim-recorded-by-a-task-another-hosts-failure-can-skip`(報告說的比 marker 證明的多,v1.98 的同一類):Play B 是 any_errors_fatal,A 與 B 在**同一個** task 各取一個 host-wide Wazuh writer claim,「這個 play 取得了 claim」(`migrate_writer_claimed`)卻由下一個 task 記錄。claim 只在其中一台失敗時,另一台(已取得 claim)因 any_errors_fatal 不會執行那個記錄 task,直接進 rescue;它的 `migrate_writer_claimed` 仍是 reset 的 false,所以 always 區段的釋放迴圈與 rescue 的守衛都不處理那台,它真實存在的 `writer-active.json` 不被釋放,`PILOT_MIGRATE_CLEANUP` 把它回報成 `na`(沒有 claim)。不變量:一台主機真的持有的 claim 一定被釋放(或如實回報還在),沒有取得的不被釋放,取不到 claim 的 run 以指名主機與原因的失敗結束。修正(playbook `wazuh-manager-migrate-hotfix.yml` Play B):claim task 加字面 `ignore_errors: true` 與 `ignore_unreachable: true`(只 register,不讓 play 結束),記錄 task(`always`)依每台主機自己的 rc 為 0 設 `migrate_writer_claimed`(條件改為 `rc == 0` 且不是 unreachable:連不上的結果沒有 failed key,`is succeeded` 會把它當成功),緊接著一個與 claim 同 tags 的 fail task 讓沒有取得 claim 的主機失敗,訊息指名主機與 coordinator 的 typed 原因(secret-free)。這樣失敗的主機 `migrate_writer_claimed=false`、成功的 true,成功那台進 rescue 後由既有的 always 迴圈釋放,`PILOT_MIGRATE_CLEANUP` 如實回報(`released`／`na`;連不上而 rescue 讀不到 A 的標記時是 `kept`);沒有取得 claim 的主機不會被呼叫 writer-release(不採「兩台都無條件嘗試釋放」)。既有的 rescue 守衛與判斷(只在有 claim 的主機執行對應步驟)沒有改。§4.5 第 24 點補第 (6) 條規則。測試:`internal/spec/wazuh_manager_migrate_claim_failure_test.go`,真實 `ansible-playbook` 跑 production 的 claim、record、fail、stop-source task,再跑 production 的 rescue 與 always,假 coordinator 為每台主機各留一個 claim 檔(重用 rescue 與 bookkeeping 的 harness:`rescueScenario.RealClaims`、`bkScenario.RealClaims`,不複製第二份):兩台都成功的對照、只有 target 失敗(source 釋放、target 不被呼叫 release、claim 檔不留、失敗指名 target 與原因、`PILOT_MIGRATE_CLEANUP source_claim=released target_claim=na`)、只有 source 失敗(鏡像)、兩台都失敗(沒有任何 release、兩個失敗各自指名)、一台連不上(ssh 連到關閉的連接埠;target 的 claim 保留並回報 `kept`,不是 `na`)、claim 與失敗 task 的 tags 相同且 claim 帶 `ignore_errors`。突變驗證(`git archive` 的暫存複本,各自讓指定的測試失敗):claim 改回沒有 `ignore_errors`／`ignore_unreachable` 的舊寫法(重現 review 的症狀:`source_claim=na`、claim 檔留在 source,四個測試失敗)、記錄條件永遠為假(兩台都成功的對照與兩個單台失敗的案例失敗:前者 rescue、後者 claim 沒被釋放)、fail task 永遠不觸發(三個失敗案例,run 沒有失敗)、記錄條件拿掉 rc 檢查(失敗案例沒有失敗)、拿掉 `ignore_unreachable`(連不上的案例:來源被丟掉,搬移繼續,target 的 claim 被回報成 released)、記錄條件改成只看 `is succeeded`(連不上的案例失敗)。同類掃描(§5.10;`playbooks/**`、`scripts/**` 對 `writer-claim` 的呼叫,以及 `any_errors_fatal: true` 的 playbook):`writer-claim` 的呼叫點 6 個(`wazuh-manager-migrate-hotfix.yml` Play B 的 central claim〔修正〕與 Play C 的 agent start-budget claim、`wazuh-fim-agent-skew-hotfix.yml` Play B、`wazuh-manager-apply.yml`、`wazuh-fim-apply.yml`、`playbooks/test/fixtures/wazuh-version-probe.yml`);`any_errors_fatal: true` 的 playbook 只有 migrate 與 skew 兩支。Play C 的 claim 是單一主機的 block,play 不是 any_errors_fatal,記錄緊接在 claim 之後,別台主機的失敗不會讓它被跳過;skew 的 Play B 是 `any_errors_fatal` 加 `serial: 1`,一個 batch 只有一台主機,沒有「另一台已取得 claim 的主機」;其餘三個沒有 any_errors_fatal,一台的失敗只影響那一台。migrate 的其他「兩台一起跑、之後才記錄」的 task(金鑰、stop-state、restore)都只在單一主機執行,記錄與來源在同一台。候選 6 個,修正 1 個,沒有第二處。**未涵蓋**:claim 的 helper 在取得 claim 之後才以非 0 結束(helper 以原子寫入,claim 之後只印一行 JSON,自然路徑碰不到;若發生,claim 不會被記錄也不會被釋放,與修正前相同);連不上的主機的 rescue 行為只有本機 ssh 連到關閉的連接埠的重現;`pilot hotfix` 對全部步驟為 `na` 的 rescue 回報仍說「切換沒有發生,已回復」(沒有東西需要回復,沒有改 Go 的說法);這一個修正沒有在 vm-target 實跑,由 Root 在凍結 candidate 之後演練,evidence 由 Root 寫。 | pilot |
| 2026-12-10 | v1.103 | issue #546(class `just-written-executable-races-fork`):測試寫入一個隨後要執行的檔案時,同一個 Go process 在 open 與 close 之間的任何 fork(例如另一個 parallel 測試啟動指令)都會把那個寫入 descriptor 複製進子行程,子行程在自己的 execve 之前一直持有它,檔案在這段時間算「正被寫入」,對它 exec 失敗成 `fork/exec <tmp>/ctl/rsyslogd: text file busy`(ETXTBSY,golang/go#22315)。兩個 log-server 測試(把 rsyslogd 複製到私有目錄再執行)偶發失敗。實測:一般 `os.WriteFile` 在 fork storm 下約 14%(4207/30926)的執行 ETXTBSY;先寫暫存檔再 rename 一樣會(子行程繼承的是暫存檔的 descriptor);重試只是依賴另一個子行程活多久;整個寫入期間持有 `syscall.ForkLock.RLock()` 則為 0。修法:新增 `internal/execfile.WriteFile`(語意同 `os.WriteFile`,寫入期間持有 `ForkLock` 讀鎖;只寫檔,絕不能包住 exec,否則 fork 等這把鎖、持鎖的 goroutine 等 fork);只給測試與測試支援套件用,沒有任何 binary import 它(`go list -deps ./cmd/...` 驗證)。同類掃描(全 repo 的 `_test.go` 與 `*test` 測試支援套件,`os.WriteFile`/`os.OpenFile` 帶執行權限位元或非常數權限、以及 `os.Chmod`):基底上共 39 個點,30 個改用 `execfile.WriteFile`(`internal/spec` 25 個、`cmd/pilot/cmd` 2 個、`rosteroracletest`、`fakeipatest`、`factcachetest` 各 1 個;其中兩個 log-server 測試的 rsyslogd 複本與守衛沒有列出的第三份〔wazuh alert delivery,循序測試〕收成唯一的 `privateDaemonCopy`);其餘 9 個是 6 筆有理由的 allowlist(目錄的 chmod、不是可執行檔的資料檔、寫入後重設被 umask 修掉的模式)。新增全 repo 守衛 `internal/execfile/guard_test.go::TestRegression_ParallelTestsWriteExecutablesForkSafely`:在可從 `t.Parallel()` 的測試或子測試(同目錄、依名稱的呼叫圖,以及所有測試支援套件)到達的位置,寫可執行檔卻沒用 `execfile.WriteFile` 就失敗;`TestParallelExecWriteLintFires` 以真實 Go 原始碼給觸發與通過案例,`TestParallelExecWriteAllowlistChecks` 鎖 ratchet(過期或處數改變都失敗)。回歸:`TestRegression_WriteFileKeepsForksOutOfTheWriteWindow`(對照組 `os.WriteFile` 必須看到 ETXTBSY,否則測試失敗而不是空過)與 `internal/spec` 的 `TestRegression_PrivateDaemonCopyIsRaceFreeUnderAForkStorm`。**限制**:守衛是啟發式,不是證明——呼叫圖只依名稱、只在同一個套件目錄內(名稱相同的無關函式會被一起判定為可到達而多報;跨套件呼叫、method value、在循序父測試定義而於 parallel 子測試呼叫的 closure、以及循序測試自己啟動的 goroutine 的 fork 不會看到),只認 `os.WriteFile`/`os.OpenFile`/`os.Chmod`(`io.Copy` 到別的方式開啟的檔案、shell 的 `cp`、Python harness 自己的複製不在內),也不禁止在循序測試寫可執行檔。這是只改測試的變更,沒有 target 實跑;CI 工具的調整不在範圍內。 | pilot |
| 2026-12-10 | v1.104 | issue #559(class `cross-component-consumer-unknown-to-exclusion-gate`):log-shipping 以唯讀 bind mount 把 Wazuh logs volume 的 `_data` 掛進 `pilot-promtail`,central 升級的外部存取排除(`Reader.source_users`)把它當成不明 process,preview 與 apply 一律以 `unowned process retains a Wazuh producer source FD` 被拒絕,`pilot hotfix wazuh-manager-upgrade` 在 log-shipping 與 Wazuh 同機時無法進行(兩個角色同機是常態:`log-server` group 為空時 log-shipping 落在 `wazuh-manager` group)。`wazuh-transaction.py` 新增唯一的常數 `KNOWN_OBSERVERS`(owner 決定採方案 b;不是 inventory 輸入,不新增 contract 欄位、catalog 項目或狀態檔):只在 admission 與 preview 接納通過嚴格身分驗證的觀察者(固定錨定名稱、64-hex Id、image 倉庫、非 privileged、唯一重疊 mount 是 owned `_data` 的唯讀 bind、只認容器 init pid 的 exe 與 cgroup、FD 為 `O_RDONLY` 且在 per-mount `ro` 上、掃描前後 inspect 不變);pause、cold_ready、resume 不放寬;preview 不改任何東西;apply 在 `stopping` 的同一次 journal 寫入記下停止意圖,再於 compose stop 之前 `docker stop`;`Central.finish` 是 commit、rollback 與兩個 `--recover` 入口共用的唯一重啟點(同一個容器、已在執行就不 start、驗證它接到目前的 `_data` inode;Id 消失時只有同名、通過同樣檢查、正在執行且已接到目前 `_data` 的恰好一個容器算履行);重啟失敗時保留 journal 與 host writer、以兩個不同的 typed 文字回報(commit 之後與 recovery 之後),已 commit 的升級不會因此回復,`pilot hotfix` 以非 0 結束。原生擷取(Ubuntu 24.04 VM、Docker 29.1.3、Wazuh 4.14.1 加 log-shipping)是 fixture:init pid 就是 promtail、fdinfo flags `02100000`、per-mount `ro`;`docker start` 會把 bind 重新解析到被換掉的目錄(實測);`--filter volume=<名稱>` 不列出這個 bind consumer,所以 `discover()`、`assert_volume_consumers`、`quiesce_for_restore` 沒有放行也沒有看見它(另案 #567)。守衛見 §5.7 表新列(登記 ↔ log-shipping 的一致性、全 repo 掛載者 lint,各自以突變與 base 對照驗證)。同類掃描:`playbooks/apply/**` 對 `/var/ossec/logs` 的 container 掛載,候選只有 log-shipping 的 `pilot-promtail`(已處理);主機 rsyslog reader(`tasks/wazuh-alert-forward.yml`)不是容器,已被既有的 reader 模型涵蓋;`pilot-wazuh-delivery` 的 `docker exec` 屬於 stack 的 cgroup。另案:#567(volume 名稱 filter 看不到 bind consumer)、#568(log-shipping 長期不再掛載 Wazuh volume)、#569(restic 路徑,推論未重現)。**未涵蓋**:Loki 是否完整收到停止期間積壓的告警、重啟後是否出現 429 補送(沒有驗證,runbook 如實說明);升級期間同時對同機執行 log-shipping 的部署(runbook 要求不要做);00:00 UTC 輪替時短暫的 orphan 拒絕(刻意不放寬,稍後重試)。實跑狀態以 `docs/evidence/wazuh-manager/LATEST.md` 指向的紀錄為準(本列不寫 commit)。 | pilot |
| 2026-12-11 | v1.105 | issue #576(`pilot hotfix wazuh-manager-upgrade` 的升級與回復,三個根因;範圍只在 `playbooks/apply/files/wazuh-transaction.py` 的 `Central.wait`、`main()` 的失敗輸出、`Central.recovery_outcome`/`check_agents` 與 `pilot hotfix` 的失敗說明)。(1) class `fixed-wait-shorter-than-the-work-it-supervises`:`Central.wait` 等 central stack 恢復健康只給 420 秒,現場一台 stack 需要 414 秒,健康的升級被判失敗並回復;現在是常數 `CENTRAL_HEALTH_WAIT_SECONDS = 1200`(約現場觀察的三倍,仍遠小於 `pilot hotfix` 單次 ansible 呼叫的 2h),升級切換後、回復還原後與切換前回復三處共用;deadline 在睡眠之前判斷、睡眠不超過剩餘時間,逾時以 `central health wait timed out after 1200 seconds; last probe: <原因>` 拒絕(原本只重丟最後一次檢查的原因,沒有逾時字樣)。(2) class `failure-chain-dropped-at-the-boundary`:`main()` 只印 `str(exc)`,`raise Refused(...) from recovery` 的內層原因(`__cause__`、`__context__`)在輸出裡消失,`central upgrade failed AND recovery failed; persistent journal retained` 之後沒有任何原因;現在 `refusal_text()` 把鏈上的 coordinator typed 拒絕以 ` | caused by: ` 接在後面(最多 4 段、`TYPED_ERROR_LIMIT` 300 字元內等比例縮短、已被前一段引用的文字不重複、cycle 安全),非 typed 的例外只印固定文字 `non-refusal error`,絕不印內容、路徑或值;`typed_error` 本身、輸出欄位(`error`、`error_kind`)與兩個讀取者(playbook rescue 的 `regex_search`、`internal/hotfix.CoordinatorRefusals`)的 pattern 都沒有改,以測試鎖住它們讀得到整串。`pilot hotfix wazuh-manager-upgrade` 的失敗說明依此改為只說 coordinator 證明了的事(`hotfix.ClassifyApplyRecovery`:回報 `previous images, data and availability recovered` 才說已回復,回報 `AND recovery failed` 時說回復也失敗、journal 與 host writer 保留並指向 runbook §5,其餘不下結論),Long help 與計畫畫面由「會回復」改為「會嘗試回復」;措辭由 `internal/spec` 的 `TestRegression_WazuhManagerUpgradeApplyFailureTextsAgree` 對 coordinator 原始碼鎖住。(3) class `recovery-compared-against-a-snapshot-it-does-not-own`:`recovery_outcome` 要求還原後的 registry 與交易開始時的 baseline 完全相同,還原期間才註冊的 agent 讓回復被永久拒絕、journal 停在 `recovering`;現在 baseline 內的每個 agent 仍須原樣存在(不見或版本不同即拒絕並指名 agent ID),baseline 之外的 agent 記錄在結果的 `new_agents`(版本或 `unknown`)而不阻擋,版本讀得到且高於還原後 manager 時以 `restored_baseline_with_newer_agent`、`fleet_compatible=false` 回報,版本讀不到(`unknown`)的同樣不算相容(C12 的 `Central.verify()` 會拒絕這份登記表;merge gate 的 P2 指出原本把它算成相容、回報 `c12_pass=true`),以 `restored_baseline_with_unverified_agent` 與 `fleet_compatible`、`overall_success`、`c12_pass` 全部 false 回報,回復仍完成並釋放 owner,harness 在回復後以 `Central.verify()` 對照收據;`check_agents` 加選用的 `baseline` 參數,其他呼叫端的行為與錯誤文字不變;journal 格式不變,舊格式停在 `recovering` 的 journal 修正後可完成。同類掃描(§5.10;`playbooks/**`、`cmd/`、`internal/`):`Central.wait` 的三個呼叫端(upgrade、`rollback`、`recover_pre_switch`)全部經同一個常數;coordinator 裡 `raise Refused(...) from` 的包裝點 45 個,症狀站點是 `execute` 的兩個(回復失敗、已回復)與 `finish` 的兩個 `ObserverRestartFailed`,其餘多是 `from exc` 包 OSError／ValueError,全部經 `main()` 的 `refusal_text` 這一個出口(行為變更:這些拒絕之後多一段固定的 ` | caused by: non-refusal error`,不印內容);`check_agents` 的呼叫端 5 個,只有 `recovery_outcome` 傳 baseline;Go 端宣稱會回復的文字 4 處(Long help 兩句、計畫畫面、失敗說明),全部修正。**不在這個 Issue**:`wazuh-manager-migrate.py` 的 `RESUME_WAIT`/`wait_indexer`(另一個程式的等待)與以進度而非固定時間判斷健康等待、固定 120 秒的 canary(#579);停在 `recovering` 的 journal 重跑回復仍會再做一次完整冷備份還原(runbook §5.6 警告,目前沒有「只重新驗證」的路徑),以及演練中發現 break-glass 回復被 reader custody 拒絕(#577);live layout 檢查的競態(#578);還原期間 agent 重新註冊的根因(#476);版本 `(null)` 的 agent 的處理。runbook §5.1 的 break-glass 指令補上 `pilot inventory generate --dir`、confirm 旗標與 ControlPath 目錄;新增 §5.6 說明回復也失敗時怎麼讀。**實跑狀態**:本機的 Python harness、Go 單元與一致性測試完成;這個變更改了 `playbooks/apply/files/**`,需要對凍結的 candidate 在 vm-target 實跑(慢啟動的 indexer、回復失敗的輸出、還原期間註冊 agent 的回復),本列不宣稱已實跑,結果以 `docs/evidence/wazuh-manager/LATEST.md` 為準(不寫 commit)。 | pilot |
| 2026-12-12 | v1.106 | issue #577(class `recovery-rerun-repeats-a-completed-destructive-step`;只在 `playbooks/apply/files/wazuh-transaction.py` 的 `Central.rollback`):自動回復在冷備份還原**之後**才失敗(等健康逾時、agent 登記表拒絕、`compose up` 失敗),journal 停在 `recovering`,break-glass 重跑原本把它當成從未還原:停止 stack、移除容器、再還原一次(第一次還原之後寫入的資料被清掉),有 rsyslog reader 時 `Reader.cursor_custody` 才以 `new cursor generation changed before qualified activation` 拒絕,主機永久卡住(破壞性的第二次回復在被拒絕之前就做完了;runbook 原本寫的「被拒絕的重跑沒有改動、`changed=0`」不成立,已更正)。修法:`Central.rollback` 拆成還原舊資料與 `start_restored`,新增唯一的判斷 `Reader.restore_completed(item)`(`reader.restore_plan.epoch` 非空且等於 `reader.data_epoch`,啟用 reader 時另要求 `restore_intent.state == 'restored'`;兩個事實由 `Reader.restored` 在還原完成時一次寫入,不讀 reader phase)。為真時重跑保留 owner、writer、scope 檢查,不停止 observers、不載入 image、不移除容器、不還原,只 `compose up`(冪等)並重做與第一次相同的驗證;已對外啟動的 reader(`READER_RESUMED_PHASES`,由 `READER_TRANSITIONS` 推導)不再 retire 或 resume,只以 `final()` 同一個 boundary 重新證明;驗證失敗在任何破壞性動作之前 typed 拒絕、journal 保留。為假(還原中途被打斷、沒有 `reader` 的舊 journal)行為不變。沒有新旗標、inventory 變數、journal 欄位或 phase,`cursor_custody` 沒有放寬。守衛:`internal/spec/testdata/wazuh_recovery_entry_test.py`(由 `TestWazuhRecoveryEntryAuthority` 執行)對各失敗點有觸發與通過案例、對 production 回復實際經過的每個 post-restore reader phase × 三種 mode 的矩陣(phase 由真實 rollback 記錄,新增 phase 自動涵蓋)、`READER_RESUMED_PHASES` 對 `READER_TRANSITIONS` 的推導比對、判斷式逐一翻轉每個事實的真值表;在 base 的 `git archive` 複本(加只有判斷式沒有接線的 shim)上因「重跑又 stop/remove/restore」與被 reader custody 拒絕而失敗。同類掃描(`wazuh-transaction.py` 所有 `restore` 呼叫與 `CENTRAL_RECOVERY`/`AGENT_RECOVERY` 派發):central 的 `restore-old` 只有 `Central.rollback` 一處(修正);agent 交易的 `restore_state` 也在每次 `recovering` 重跑時再還原、`restored` phase 在所有驗證之後才寫,同 class 但是另一個交易(沒有 reader custody 卡死),本次不修,追蹤在 kjelly/pilot#581。(之後由 v1.109 修正)**未涵蓋**:已被舊版 coordinator 拒絕過一次的 journal(reader 在 `queue-sealed`、`restore_intent.state` 為 `prepared`)仍被同一個文字拒絕、沒有已驗證的出路(測試只鎖「不會更糟」),不要手動改 journal 或刪 `writer-active.json`;`exposure-intent` 且 reader unit 已啟動的 journal 在任何變更之前以 `reader cold authority requires the original stopped invocation` 拒絕;baseline agent 還原後不見的嚴格判斷維持(#576 刻意);混用修正前與修正後的 coordinator 重跑同一份 journal(`never` mode、舊版重跑的第二次還原被打斷)只在原生模型推演過,沒有測試也沒有 target 實跑(runbook §5.6 限制);其餘分支只在 coordinator 的原生測試模型驗證,vm-target 只實跑了 `docker pause` 注入的失敗之後的 break-glass(indexer 仍暫停時重跑拒絕且什麼都沒破壞、unpause 後重跑完成且沒有第二次還原,以及修正前對照組的破壞性重跑),涵蓋與未涵蓋範圍以 `docs/evidence/wazuh-manager/LATEST.md` 為準(本列不寫 commit)。 | pilot |
| 2026-12-13 | v1.107 | issue #578(class `live-consistency-check-refuses-ordinary-churn`;只在 `playbooks/apply/files/wazuh-transaction.py` 的 `ScopeLayout.inspect`):coordinator 在升級開始前、`docker stop` 之前、切換之後與回復時,對**還在執行**的 stack 檢查 live layout,要求整棵樹在走完的那一刻與每個節點被讀到的那一刻完全一致,所以 stack 的任何一個目錄在走訪期間新增、刪除、改名或輪替一個檔案,就以 `live layout directory membership changed during inspection`、`live layout namespace changed during inspection` 或 `complete live layout namespace is unreadable or changed` 拒絕(還有第四種 `live layout symlink target changed during inspection`,issue 本文的清單沒有列出,symlink 在被讀到之後改指向就會觸發);健康的升級因此在 admission、pre-stop 或 post-switch 被拒絕,後兩者還會連帶觸發回復,回復時 `validate_project_scope` 在還在執行的 stack 上又做同一個檢查,所以從程式推得的最壞路徑是 `central upgrade failed AND recovery failed`(這條路徑只由程式與本機 harness 推得,真實主機上沒有觀察到;#576、#577 那兩次主機停在 `recovering` 與它的關係沒有證據,不主張)。這個機制已由本機 harness 與 vm-target 上注入的新增檔案 churn 重現,但 staging 主機上 2/2 失敗(Issue #578 的現場)的實際原因尚未確認:Issue 作者在該主機閒置穩態量到整棵 live 樹約 722 個目錄、7144 個檔案、走訪約 0.1 秒、三次都沒有目錄變動,所以「走訪越長失敗率越高」不成立,現場拒絕的目錄要等修正後的拒絕文字指名才知道;本 PR 對 #578 用 `Refs`(partial),不宣稱已修好現場症狀。**放寬的不變量**:live layout 原本是「整棵樹的快照」,現在只要求「每個目錄在被讀的那一刻自己一致」,整棵樹沒有同時性;沒有任何讀取者依賴同時性(`ReaderSource.groups/current`、`ReaderNamespace.inodes`、agent `managed_files` 只讀個別節點的檔案身分、型別與 symlink 目標,檔案的嚴格內容 hash 仍由 `file_hash` 在讀的當下判斷),停機後的冷備份 `ClosedCapture.take`/`verify`/`relink` **沒有改**,仍然是權威,而且仍對任何變動立即拒絕。修法:`ScopeLayout.inspect(specs, backup, missing=(), *, purpose)` 以每個目錄為單位讀取(列出名稱、讀每個直接子項、再列一次、確認目錄本身還是同一個 inode,不同就只重讀這個目錄,`DIR_ROUNDS` 6 輪、輪間 `DIR_WAIT_FIRST` 0.05 秒起每輪加倍、最後一輪之後不等,一個目錄最多多等 1.55 秒,與 `ReaderSource.FD_ROUNDS`/`FD_WAIT_FIRST` 同一組常數並由測試釘住;剛列出的項目已不存在〔FileNotFoundError〕、路徑上的某一段已不再是目錄〔NotADirectoryError:目錄在父目錄列出之後被換成檔案〕、或 symlink 在 lstat 與 readlink 之間被換成不是 symlink 的東西〔readlink 的 EINVAL,`build()` 轉成 FileNotFoundError〕,這三種都算變動〔`ScopeLayout.CHURN`〕,同樣只重讀那個目錄;其他 OSError〔PermissionError、EIO、其餘 EINVAL 等,即「這個項目讀不了」〕、不支援的特殊檔案、mount 或實體別名、原本不存在的根目錄出現,仍立即拒絕、不重試,文字與先前相同再加上 `[<purpose>]`),整棵樹走完後再檢查每個已記錄的目錄仍是同一個 inode 與型別(`moved_directory`:被換成 symlink 或另一個目錄就不被相信,也不會被跟隨),並讓 `ClosedCapture.close_links`(hardlink 別名數、symlink 目標)對「在不同時刻讀到的目錄之間的關係」重走整棵樹,最多 `WALK_ATTEMPTS` 3 次,仍不一致就以 closure 自己的原文字加 `[<purpose>]` 拒絕(`inspect()` 是唯一加上它的地方);這一點比最初的設計(外部 hardlink 別名與逃出的 symlink 立即拒絕、不重試)多一步:跨目錄的改名或輪替會讓這兩種檢查暫時不一致,立即拒絕會把同一個缺陷留在 closure 上,持久的違規則每次重走都得到同樣的文字,只多花最多 3 倍的走訪時間、不加等待。**每一個**離開 `ScopeLayout.inspect` 的拒絕都說是哪一個檢查放棄的(獨立 review 後補上:原本只有「目錄一直沒有穩定」的三種文字帶 `[<purpose>]`,一般 OSError、closure、mount、實體別名、特殊檔案與「原本不存在的根目錄出現」都沒有,操作者看到 `complete live layout namespace is unreadable or changed` 卻不知道是哪個檢查、哪個目錄;ask 1 只做了一半):`inspect()` 是薄的外層,實際工作在 `read()`,`LayoutRefused`〔`Refused` 的子類,只能攜帶 `ScopeLayout.named`/`unsettled` 組出的文字,由 AST 守衛鎖住〕代表文字已經說了檢查與目錄,其餘的 `Refused` 在外層被改寫成 `<原文字> [<purpose>]`,沒有人替它指出目錄的 `OSError` 是 `UNREADABLE [<purpose>]`;能指出目錄的另帶 `<根目錄>:<目錄>`:特殊檔案(所在目錄,本身是根目錄時就是根目錄)、不可讀的項目或目錄(該目錄)、消失的根目錄、原本不存在卻出現的根目錄;原文字是前綴,所以 playbook rescue 的 regex 與 `internal/hotfix.CoordinatorRefusals` 讀到的只是同一串多了結尾。目錄一直沒有穩定時的拒絕文字是 `<三種開頭之一> [<purpose>] <根目錄>:<目錄> rounds=<輪數>`:`rounds=` 在 MEMBERSHIP 與 UNREADABLE 開頭一律是該目錄的輪數(<=6);NAMESPACE 開頭有兩種單位:在目錄內重讀時是該目錄的輪數(<=6),整棵樹走完後發現已記錄的目錄被換掉時是整棵重走的次數(<=3);`purpose` 必須是封閉集合 `ScopeLayout.PURPOSES` 的成員(12 個,每個呼叫點寫字面值,未知的名稱是 `ValueError`,不是拒絕),根目錄是 Docker volume 名稱、`compose-dir` 或路徑最後一段,目錄相對於根目錄且只留尾端;會出現的是目錄名稱(不是項目名稱;字元限於 `ReaderSource.label` 的字元集並截成 60 字元、保留尾端),目錄裡的項目名稱一個都不印,全文是 typed_error 乾淨字元、至多 300 字元,purpose 在目錄之前,所以 `refusal_text` 對 3 段失敗鏈由後往前截斷時 purpose 仍在;playbook rescue 的 regex 與 `internal/hotfix.CoordinatorRefusals` 都讀整串(`internal/hotfix/testdata/ansible-coordinator-refusal-layout.txt` 是組合的 fixture,不是 VM 擷取)。`TypedErrorContractTests` 的動態訊息登記表新增 8 筆(`ScopeLayout.read`、`inspect`、`walk`、`walk.build`、`walk.visit` 內的 `cls.named(...)`/`cls.unsettled(...)`)並附理由,掃描的名稱也納入 `LayoutRefused`;`LiveLayoutPurposeTests.test_only_named_text_is_raised_as_a_layout_refusal` 要求每個 `LayoutRefused(...)` 的參數都是 `cls.named`/`cls.unsettled`,沒有字面文字,`test_the_layout_refusal_guard_fires_on_what_it_must_catch` 有 7 種觸發案例。第二輪(獨立 review 後)的測試:`LiveLayoutRefusalTests`(12 種拒絕 × 12 個 purpose:特殊檔案、不可讀的項目、EIO 的項目、不可讀的目錄、消失的根目錄、原本不存在的根目錄出現、3 種 closure、mount、source 不存在、沒有目錄可指的 OSError;每個斷言完整文字、乾淨字元、至多 300 字元、不含項目名稱與路徑、沒有等待、至多一次走訪〔closure 恰好 `WALK_ATTEMPTS` 次〕;`test_the_refusal_reaches_main_and_both_consumers_whole` 讓每一種經 `main`、playbook 的 regex 與 Go 的 `coordinatorRefusal` pattern 讀回整串)、`LiveLayoutChurnTests` 新增:目錄在被讀取之前或讀取項目之中被換成檔案(一次:重讀一次、等 0.05 秒,收斂成檔案節點;持續:`UNREADABLE [central-pre-stop] compose-dir:/a-hot rounds=6`)、symlink 被換成檔案(一次與持續)、父目錄之下的子目錄在父目錄被換成檔案後被放掉並重走、「變動與否」的分類(ENOENT、ENOTDIR 重讀,EACCES、EPERM、EIO、EINVAL 立即拒絕並指名目錄,在項目、目錄本身、symlink 目標三個點各驗一次;EINVAL 只有 readlink 算變動)、`moved_directory` 對 NotADirectoryError 與 PermissionError(後者不被吞掉)。測試(`internal/spec/testdata/wazuh_transaction_test.py`,由 `TestWazuhVersionCoordinatorBehavior`、`TestWazuhVersionTransactionBehavior` 執行):`LiveLayoutChurnTests`(真實檔案系統,從走訪內部以確定性的 hook、以及真實背景執行緒持續變動:每個 purpose 在走訪之後讀的目錄被新增/刪除/改名/加子目錄/輪替時不被拒絕;5 種變動 × 每輪是否變動 × 7 種目錄變動〔含 vanish、整個目錄換成另一個 inode〕的重讀與等待排程;三種文字各自在永遠不穩定時被拒絕、有輪數與等待上限、含 purpose 與目錄;typed_error 乾淨且不含項目名稱;3 種 closure 違規以原文字加 `[<purpose>]` 在 `WALK_ATTEMPTS` 次重走、不等待之後拒絕,特殊檔案、nested mount、mount 在走訪中出現、原本不存在的根目錄出現、不可讀的項目都以原文字加 `[<purpose>]`(能指出目錄的另帶目錄)立即拒絕、不再走第二次;目錄被換成指向外面的 symlink 不被跟隨也不被回傳;跨目錄的關係〔symlink 目標後來才出現、hardlink 別名被移除或新增、symlink 改指向〕在第二次走訪中收斂;冷備份在同樣的變動下仍以 `capture metadata changed` 拒絕;靜止的樹的 layout 與 reader 的結果和原本逐項相同;子目錄在父目錄列出之後、被走訪之前消失會被容忍而不記錄(根目錄消失則立即拒絕);已記錄的目錄之後被刪除會觸發第二次走訪、結果沒有過期節點,每次走訪刪一個則以 `rounds=3` 拒絕;跨目錄搬移與檔案被換成新 inode 的行為,見(b))、`LiveLayoutPurposeTests`(對 `ScopeLayout.inspect(` 每個呼叫要求 `purpose=` 字面值且屬於 `PURPOSES`、宣告了卻沒人傳的名稱失敗、`test_the_purpose_guard_fires_on_what_it_must_catch` 有 7 種觸發案例)、`CentralLayoutChurnTests`(`FakeCentral` 加上真實的 pilot-owned layout 與 Docker data root,執行 production 的 `validate_project_scope`:升級提交、升級後失敗與停機前失敗的回復都在 stack 持續變動時成功,永遠不穩定時在 admission 被拒絕並指名目錄)、`CommandLineTests.test_a_live_layout_refusal_keeps_its_purpose_through_the_chain_and_both_consumers_read_it_whole`、Go 的 `TestCoordinatorRefusalsReadALiveLayoutRefusalWhole`;原本的 `test_namespace_rotation_membership_and_missing_nodes_remain_inconclusive`(宣告「變動就必須拒絕」,正是缺陷本身)改寫成三個:一次性變動會收斂、持續變動被具名拒絕、外部別名與一般 OSError 立即拒絕。**負向對照**:在 `git archive 0f942120` 的暫存複本加入這些測試(只加一行 shim 讓 base 接受 `purpose` 關鍵字,所以失敗是行為而不是 API 錯誤):第一批新增的 24 個測試中 21 個在 base 失敗(獨立 review 後補上的 4 個測試在 base 也全部失敗):5 個因 base 沒有新定義(`PURPOSES`、`DIR_ROUNDS`、`root_label`、`UNREADABLE`)而 `AttributeError`,1 個因 `ScopeLayout.PURPOSES is not a literal tuple`(guard 在 base 失敗),其餘 15 個是行為失敗:`Refused: live layout directory membership changed during inspection`(或另兩種開頭)、`CentralLayoutChurnTests` 的升級提交在 admission 被同一個文字拒絕、回復測試的 `previous images, data and availability recovered` 沒有出現(回復被同一個變動拒絕)、沒有 purpose 的拒絕文字、沒有輪數上限與等待排程;改寫的 `LiveLayoutTests` 三個中的兩個與 `TypedErrorContractTests` 的登記表在 base 失敗;在 base 與 HEAD 都通過的是「沒有變」的對照:靜止的樹的 layout 與 reader 結果、立即拒絕的特殊檔案與 mount 與不可讀的項目、guard 的自測,以及改寫後的「外部別名與一般 OSError 立即拒絕」。`wazuh_reader_test.py` 在 base 與 HEAD 都是 53/53。對 HEAD 的單點突變(各自讓指定的測試失敗):拿掉目錄 inode 的重讀、`DIR_ROUNDS` 改 7、最後一輪之後也等、`DIR_WAIT_FIRST` 改 0.5、`PURPOSES` 少一個名稱、文字不含 purpose、拿掉 `moved_directory`、closure 不一致立即相信、`FileNotFoundError` 不重試、任何 OSError 都重試、未知 purpose 被接受、文字印出項目名稱、第二次列出不比對、`WALK_ATTEMPTS` 改 4、冷備份也重試,以及獨立 review 後補上的兩項:父目錄列出之後消失的子目錄改成直接拒絕、已記錄卻已消失的目錄被當成沒移動,共 17 項全部被殺掉。第二輪的單點突變(在 `git archive` 加工作樹的暫存複本實跑 `LiveLayoutChurnTests`、`LiveLayoutRefusalTests`、`LiveLayoutPurposeTests`、`TypedErrorContractTests`、`LiveLayoutTests`,16 項全部被殺掉):外層不替 `Refused` 加 purpose(5 個測試失敗)、不替沒有目錄的 `OSError` 加 purpose(3)、特殊檔案印出項目本身而不是所在目錄(3,含項目名稱不得出現的斷言)、特殊檔案不帶目錄(4)、`NotADirectoryError` 不算變動(5)、readlink 的 EINVAL 不轉成變動(2)、不可讀的目錄被重讀(5)、不可讀的目錄本身不具名(4)、消失的根目錄不具名(5)、原本不存在的根目錄出現不帶目錄(4)、已具名的拒絕再被外層具名一次(13)、`moved_directory` 的 NotADirectoryError 不算移動(1)、字面文字的 `LayoutRefused`(6,守衛與前綴測試)、父目錄迴圈只放掉 FileNotFoundError(2)、readlink 的任何 OSError 都算變動(1)、closure 的最後一次拒絕不經外層具名(5)。**負向對照**(第二輪):把這一輪的測試檔放進 `git archive 528fac99` 的暫存複本(來源不動),239 個測試中 181 FAIL 加 10 ERROR(15 個測試函式,含 12 種拒絕 × 12 個 purpose 的具名測試、一致性守衛與 G2 的分類測試);兩個控制組(持續的變動仍被重讀而不是被具名拒絕、其餘既有測試)在 base 與 HEAD 都通過。同類掃描(§5.10;`git grep -E` 全 `playbooks`、`scripts` 的 `Refused('…(changed during|changed while|changed before|changed after|did not settle|membership|appeared during|unreadable or changed)`):base 52 處、現在 49 處(三個 live layout 開頭改由常數組成);同一個缺陷在範圍內的只有 `ScopeLayout.inspect` 的四種文字,全部經同一個 choke point 修正,15 個呼叫點都加上字面 `purpose`;`ClosedCapture` 的 5 處是停機後的冷備份(刻意嚴格)、reader 的 FD、cursor、frozen source 與 queue 證明、身分與權限檢查、`agent_socket_gate`(#561)與 :2505 附近的拒絕(#562)是不同的缺陷或不是目錄走訪,沒有放寬。第二輪的同類掃描(同一個缺陷在範圍內:`ScopeLayout` 內回報走訪結果的所有 `raise`、`except OSError`、`except FileNotFoundError`,以及 `wazuh-transaction.py` 其他 `except FileNotFoundError`):`ScopeLayout` 內 7 個 `LayoutRefused` 與 `inspect` 的兩個外層改寫涵蓋全部拒絕出口,`except FileNotFoundError` 三處(`visit` 的目錄列出、子目錄迴圈、`moved_directory`)改為 `CHURN`;其餘的 `except FileNotFoundError`(`endpoint_kind`、兩個 component lock、FD 表、probe 目錄的清理與 `present`)不是 live layout 的走訪,語意不同,沒有改。另案(同一類但機制不同,不在這個 Issue):`Transaction.capacity` 以 `du -sx` 量測在執行中的資料樹上的容量、`wazuh-manager-migrate.py` 的 `tree_bytes` 在還在執行的樹上同樣走一次,走訪期間項目消失時 `du` 以非 0 結束(獨立 review 以合成的變動在本機 GNU du 9.7 重現:8 次中 4 次 rc=1),不是 `ScopeLayout` 的檢查,沒有改;追蹤在 kjelly/pilot#584。**未涵蓋**:(a) apply 進行中的走訪時間與目錄變動速度沒有量測(Issue 作者只在 staging 主機閒置穩態量過約 0.1 秒、沒有變動,見上面的說明);整次 inspect 的總等待沒有固定上限(每個目錄至多 1.55 秒,乘以真的一直在變的目錄數與最多 3 次重走),`Reader.cursor(retry=True)` 的 30 秒迴圈只在迭代之間看 deadline,疊在上面最壞約 30 秒加一次完整 inspect 的上限;(b) 放寬的代價:走訪期間在樹外新建、指向樹內檔案的 hardlink 別名不再被**那一次**走訪拒絕(舊的終檢查比對每個 link count),改由下一次 live inspection(停機前一定有一次)與停機後的冷備份拒絕,`test_an_outside_alias_made_after_its_file_was_read_is_left_to_the_next_check_and_the_cold_capture` 鎖住這個行為;目錄被換掉又換回同一個 inode 的 ABA 沒有偵測(與 base 相同);同一類還有兩種,舊碼都拒絕、新碼不拒絕也不重試:檔案或子樹在走訪期間從「尚未讀的目錄」rename 進「已讀過的目錄」(整棵不在這次 layout 內,目錄 inode 沒變),以及檔案在被掃描之後被換成新 inode(layout 仍記錄舊 identity);兩者同樣由下一次 live inspection(停機前一定有一次)與停機後的冷備份兜底,檢查過的消費端:`admission_capture` 沒有讀取者、`ReaderSource` 的 FD 分類在使用時以 inode 重新證明、agent `managed_files` 以嚴格 identity 重驗;但 `ReaderSource.groups`、`ReaderNamespace` 的 inode 集合與 `agent_socket_gate` 把 layout 當成「哪些檔案或 socket 存在」的集合使用,被漏掉的檔案在來源內的路徑上仍然 fail-closed,只有「來源外的 hardlink 別名」與「走訪期間在已讀目錄新建的 socket」會在那一次走訪被略過(由程式推得,沒有端到端重現),同樣由下一次 live inspection 與冷備份兜底;`test_a_file_or_subtree_moved_into_a_directory_already_read_is_left_to_the_next_check_and_the_cold_capture` 與 `test_a_file_replaced_by_a_new_inode_after_its_scan_is_left_to_the_next_check_and_the_cold_capture` 各鎖一種(live 不拒絕、不重走、layout 沒有那個節點或記錄舊 identity,下一次 inspection 看得到真實狀態,同樣的變動加在冷 `ClosedCapture.take` 上仍以 `capture metadata changed` 拒絕,在 base 上 live 會拒絕);(c) 沒有在 VM 或真實 Docker stack 上驗證,target 結果以 `docs/evidence/wazuh-manager/LATEST.md` 為準(本列不寫 commit,也不宣稱已實跑);(d) 另案:殘留的 `central-<owner>` 冷備份讓下一次的容量檢查拒絕,追蹤:kjelly/pilot#583,不在這個 Issue;(e) 項目的 xattr 在 `listxattr` 與 `getxattr` 之間被移除會得到 ENODATA,仍然是立即拒絕(具名,不重試),沒有納入變動,因為真實的變動來源(輪替與新增檔案)不會移除既有檔案的 xattr,沒有觀察到這個案例;`moved_directory` 對 NotADirectoryError 的處理在真實檔案系統上以前序走訪不可能先於 FileNotFoundError 發生,只由直接呼叫它的單元測試涵蓋;一般 OSError 沒有目錄可指的案例(EIO 無法在真實檔案系統產生)以 `mock` 注入;(f) 第三輪(獨立 review 的 P3-1,只改文件與測試,coordinator 位元組沒有動)記錄的限制,記的是現狀,不是宣稱它安全:樹內檔案 `A/f` 有一個持續存在的外部 hardlink 別名(link count 2),而 `A/f` 在「讀完 A」與「讀 B」之間被 rename 成 `B/f` 時,走訪把同一個 inode 記成 `A/f`(讀到時的名字)與 `B/f`(找到時的名字)兩筆,hardlink 群組成員數 2 等於 link count 2,closure 的外部別名檢查看不到那個別名,live inspection 接受;base 因 `membership changed` 拒絕,這是放寬的代價,與 (b) 同一類,但這個別名是持續存在的,不是走訪期間才新建。要走到這裡,同一個檔案必須剛好在 `central-admission` 的那次走訪被跨目錄 rename;之後 `central-pre-stop`(`docker stop` 之前、不會跳過)的走訪面對的是靜止的樹,以 `capture has an uncaptured external hardlink alias [central-pre-stop]` 拒絕,那時什麼都還沒動(除非那次走訪又被同樣的 rename 躲過)。兩次 live inspection 都躲過才會到停機後:冷 `ClosedCapture.take`(嚴格)以 `capture has an uncaptured external hardlink alias` 拒絕,但這時 stack 已經停止,而 `recover_pre_switch` 的第一步 `validate_project_scope` 對同一個持續存在的別名做同一個 closure 的 live inspection(`central-recovery-scope`),同樣拒絕,所以那條路徑結束在 `central upgrade failed AND recovery failed; persistent journal retained`,stack 仍然停止、journal 與 host writer 保留,依 runbook §5.6 處理,不會自動重啟舊 stack(由程式推得,走到停機後的整條路徑沒有端到端重現;`inspect` 與冷 capture 各層的拒絕由測試鎖住)。**範圍(不要把 reader 當成 (f) 的獨立兜底)**:`ReaderSource.groups` 以同一份 layout 依 inode 分組,`descriptor()`/`frozen()` 以活的 FD link count 比對的是那一組的成員數(`len(aliases)`);別名在走訪期間才新建(b)時,link count 比成員數多,這個比對會拒絕,但 (f) 的別名是原本就在的,過期的 `A/f` 記錄讓成員數等於 link count,所以它自己的那次 `reader-source` inspection 若也碰到同樣的 race,這個比對一樣通過;`frozen()` 以 `aliases[0]` 的路徑開檔,路徑已不存在時是例外而不是 `Refused`(同樣 fail-closed,由程式推得,沒有端到端重現)。`LiveLayoutChurnTests.test_a_persistent_outside_alias_hidden_by_a_cross_directory_rename_is_accepted_live_and_refused_by_every_later_check` 鎖住現狀:live inspection 接受、不重走、layout 同時記著 `A/f` 與 `B/f`;之後的 live inspection(`central-pre-stop`、`central-post-switch`)、回復的 scope 檢查(`central-recovery-scope`、`central-pre-switch`)與冷 `ClosedCapture.take`(sealed 與否)對 rename 之後的靜止狀態都以原文字拒絕;沒有 rename 的同一棵樹被 `central-admission` 拒絕並重走 `WALK_ATTEMPTS` 次(對照組,會觸發);冷 capture 遇到同樣的 rename 仍以 `capture metadata changed` 拒絕。把這個行為「修好」(例如 closure 拒絕含已不存在路徑的群組)會讓這個測試失敗,那時要同步改這一段與 runbook 的限制,不是放寬測試;單點突變(`git archive` 暫存複本):外部別名檢查不再拒絕別名、這個「修正」各自讓它失敗。(g) 同一輪的 P3-2:升級失敗而回復也失敗時,失敗鏈有三段(外層、回復的原因、升級的原因)共用 `TYPED_ERROR_LIMIT` 300 字元,兩個原因都是 live layout 拒絕時各約 100 字元:`[<purpose>]` 排在目錄之前,所以一定保留,但目錄與 `rounds=` 可能被縮成 `...`,完整的目錄不在鏈裡,journal 只記 phase、不記拒絕文字;要知道是哪個目錄,依 `[<purpose>]` 判斷是哪一步,再看主機上該 volume 的 `_data` 下近期持續被寫入的目錄,或在 §5.6 判斷可以重跑回復時看同一個檢查再度拒絕的那一次(沒有外層文字,目錄完整)。`CommandLineTests.test_two_layout_causes_in_one_chain_keep_each_purpose_and_cut_only_the_directories` 以 `Central.execute` 實際的 raise 形狀(回復在處理升級失敗時被 raise、外層 `from` 回復)鎖住:兩個 purpose 都在、目錄與 `rounds=` 被縮短、單一段或短外層的拒絕不被縮短;單點突變(每段先到先得、從前面而不是後面縮短)各自讓它失敗;沒有改 `refusal_text`。第二輪同樣沒有在 VM 或真實 Docker stack 上驗證。 | pilot |
| 2026-12-14 | v1.108 | issue #589(class `fixed-bound-below-the-normal-state-it-inspects`;不變量:一個對 live 狀態設的上限,不可低於被檢查系統的正常狀態——健康、預設設定的 process 不因 FD 表的大小被拒絕;被拒絕時指名是哪個 process 與哪一個上限;與 source 相關的 FD 不論在表中哪個位置,分類都與以前相同):`ReaderSource.fds`(`playbooks/apply/files/wazuh-transaction.py`)在分類任何 descriptor 之前,對 `source_users` 掃描的**每一個** process 以 `len(names) > 4096` 拒絕,文字只有 `source FD count exceeds bound`,沒有說是哪個 process,4096 也沒有任何說明。一台 production 的 Wazuh Indexer 開了約 4,550 個 FD(每個開啟的 shard 約 9.5 個,477 個 shard;資料 volume 與 logs volume 在同一個檔案系統(VM 上量到的;production 的 device 配置不在 Issue 內,未知),所以每個 shard 檔案都是「同 device 的一般檔案」),預設設定(每天一個 3 shard 的 index、沒有保留政策)只會越來越多,所以 preview 與 apply 的 admission 一律拒絕,而操作者能做的只有改 Indexer 的資料。**為什麼不用 `Max open files`(RLIMIT)**:表不可能超過 soft limit,上限等於沒有條件(Docker 容器常見約一百萬);**為什麼不只算「相關」的 FD**:相不相關要先讀 fdinfo 並解析整份 mountinfo 才知道,所以 sound 的做法是限制**到達昂貴階段**的 FD 數,不是限制表。**修法**:(1) 兩個命名的 class 常數,各自附推導,不是 inventory 變數也不是可調參數(§4.6),由測試釘住:`FD_EXPENSIVE_BOUND = 16384`(一個 process 每輪通過便宜的前置篩選、需要 fdinfo 與 mount 資料列的 FD 數:單節點 OpenSearch 預設 `cluster.max_shards_per_node` 是 1000〔upstream 預設,沒有在那台主機驗證〕乘上量到的約 9.5 FD/shard 約 9,500,加上 merge 與 translog 的餘裕;每輪讀一次 mount table 後,**與 source 無關但在同一個檔案系統的** FD 每個約 0.07–0.1 ms〔本機量測,16,001 個約 1.2 s〕,16,384 個一輪約 1.2–1.7 s,不超過舊的 per-FD 解析在舊上限 4,096 × 約 0.73 ms 約 3 s 已經接受的量;**與 source 相關的 FD 走 visible 迴圈,每個約 0.9 ms〔本機量測,舊版約 1.6 ms〕,不同 process 的成本加總而沒有總量上限,這個上限不涵蓋它**,這類 process 反正會被 unowned/orphan 拒絕);`FD_TABLE_BOUND = 262144`(`/proc/<pid>/fd` 的項目數,16 倍;不通過篩選的 FD 只要 stat 加 readlink 約 0.011 ms,約 3 s;listing 以 `os.scandir` 逐項讀取,一看到超過就停,最多多讀核心已讀進緩衝的一批〔`/proc/<pid>/fd` 約 1,365 項,一次 32 KiB;本機 strace,上限 100:50,000 項的一般目錄與 20,000 個 FD 的 `/proc/<pid>/fd` 都只有 1 次 `getdents64`,整張讀完分別是 48 與 19 次〕,不是整張表。`Path.iterdir()` 在 CPython 3.11–3.14 會在第一個 yield 之前就 `os.listdir` 整個目錄,所以不能用)。超過任何一個**一律拒絕,不是略過**(沒有分類的 descriptor 無法證明與 source 無關)。(2) 拒絕文字保留固定前綴 `source FD count exceeds bound`(playbook rescue 的 regex 與 `internal/hotfix.CoordinatorRefusals` 讀它),後面接 `pid=… comm=[…] exe=[…] count=N bound=B kind=table|classified`(只含 pid、經 `label()` 縮減的 comm 與 exe、兩個整數與固定字,至多 220 字元;`count` 是掃描停下時的值,即上限加一,不是表的大小);unsettled 的 comm 與 exe 讀取改為與它共用的 `who()`。(3) mountinfo 每輪每個 process 只讀一次(`FdRound`),輪末再讀一次,**這一輪用過的**每個 mount 資料列必須與讀到的完全相同,不同就是「變動的一輪」(同 #326 的等待與重做,用過那個資料列的 FD 號碼列進 unsettled 的 `fds=`),所以過期的資料列只會造成重試、不會造成接受;只比對用過的資料列,與分類無關的 host mount 變動不會造成新的拒絕;表裡沒有的 mount id 立即重讀一次,仍然沒有才是 `source FD mount identity is unknown`(與以前相同的文字)。`descriptor()` 的其餘分類(拒絕、順序、文字)逐字不變,單獨呼叫它仍可(`cycle` 選用)。每個 FD 的 mountinfo 解析約 0.73 ms,每個 FD 約 0.07 到 0.1 ms(每輪讀一次 mountinfo;SA 與 reviewer 對合成 process 的本機量測);只拿掉上限而不改這一點,拒絕只是移到 #326 的 `source FD set changed during bounded classification`(每 2 秒新開一個 descriptor 的 3 次實驗全部)。**同類掃描(§5.10;`playbooks/**` 的 Python helper 與 `internal/**`,以 `len(...)` 對 ≥1024 的字面值比較、且在掃描 /proc 的函式裡)**:候選 `ReaderSource.fds` 的 4096(修正)、`ReaderSource.descriptor` 每個 FD 解析 mountinfo(同一個修正);`playbooks/files/pilot-wazuh-delivery` 的 `PreviewTools.remove` 三處(8192 個 process、一個 process 的 8192 個 FD、一個 cmdline 的 65536 位元組):另一支程式、另一個拒絕(預覽清理,依程式推得拒絕時可能讓 host writer 留下),且 helper 的位元組被 #502 釘住,**是 separate defect**,登記在守衛的 ratchet allowlist,追蹤 kjelly/pilot#593;誤報(列的是 spool、設定或 queue 目錄或解析結果,不是 /proc):`wazuh-transaction.py` 的 2048 與 4096 共 5 處、`pilot-wazuh-heartbeat` 的 2048 一處。**守衛**(`recurrence_risk` yes):`internal/spec/testdata/wazuh_transaction_test.py::ProcLengthBoundGuardTests`——`playbooks/` 下每個 Python helper(`.py`,與沒有副檔名但有 python shebang 的檔案),掃描 /proc 或 FD 目錄(`iterdir`、`listdir`、`scandir`、`glob`、`walk`)的函式裡,任何 `len(...)` 對 ≥1024 的整數字面值的比較都失敗,例外只有上述三處(`<檔案>::<函式>` 與處數,附 #593;處數改變或不再符合都失敗),`test_the_guard_fires_on_what_it_must_catch_and_passes_what_it_must_not` 與 `test_the_ratchet_fails_for_a_new_a_changed_a_stale_and_an_unexplained_entry` 給觸發與通過案例;`FdBoundTests.test_no_function_of_the_class_compares_a_length_with_a_literal_bound`;`ProcFdTableScanTests` 現在以 `ReaderSource.listing` 為唯一的 FD 目錄掃描,並鎖住 `fds()` 只經它讀目錄;`TypedErrorContractTests` 的動態訊息登記表新增兩筆。`guard.negative_control`:在 base 的 `git archive` 唯讀複本放入這些測試,守衛指名 `ReaderSource.fds` 的 `len()` 比較,接受類的測試(5,000 個同 device 的無關 FD、related 的 FD 在 4,096 之後)以 `source FD count exceeds bound` 失敗(行為,不是 AttributeError),orphan 在 4,096 之後被計數拒絕而不是 orphan 文字,mountinfo 讀取次數是 10 與 300 而不是 2。**測試**:synthetic /proc(`FdBoundTests`:接受、related 與 orphan 與 producer 的非 alert log 在舊上限之後的分類不變、兩個上限的計數與命名拒絕、table 讀到上限就停、mountinfo 讀取次數是常數、輪末資料列變動不被接受〔拿掉輪末驗證會 fail open〕、不相關的 mount 變動不重做、miss 重讀、拒絕文字乾淨且兩個 consumer 讀整串)與真實 /proc(`LiveFdBoundTests`:真實 child 持有 5,000、16,384、16,385、34,000 個 descriptor);Go 端 `internal/hotfix` 的 `TestCoordinatorRefusalsReadAnFDBoundRefusalWhole`(fixture 是執行真實的 `exceeds()` 得到的字串組成,不是 VM 擷取);兩個上限同時寫在 runbook、這一列、fixture、fixture README 與 Go 測試,由 `FdBoundTests.test_every_place_that_states_the_two_bounds_states_the_classes_values` 對 `ReaderSource` 的常數比對(§5.7)。**未涵蓋**:production 的 FD 變動速度沒有量測(只在合成與真實 child 上驗證);9.5 FD/shard 是一台 Indexer 的一次量測、1000 shard 是 upstream 預設,不是那台主機的設定,更大的 stack 會再超過 16,384;`FD_TABLE_BOUND` 的真實 /proc 案例需要 262,145 個 FD,改以真實目錄(20,000 與 50,000 個項目,上限降成 100)驗證:對真實 `os.scandir` 的 iterator 只拉取 101 項並關閉它,拒絕時配置的記憶體峰值低於 500,000 bytes(整張讀完約 3 MB 到 13 MB,依 Python 版本);第二個 blocker(`wazuh-csyslogd` 持有已輪替刪除的 `alerts.log`,orphan 規則刻意不放寬)是另一個不變量,追蹤 kjelly/pilot#592;預覽 helper 的 8192 census 追蹤 kjelly/pilot#593;`descriptor()` 在分類中「`source FD changed during classification`」沒有名字也沒有重試(kjelly/pilot#562 第 2 項)不在這次範圍。Refs #326、#562。target 實跑結果以 `docs/evidence/wazuh-manager/LATEST.md` 為準(本列不寫 commit)。 **target 實跑**(兩台拋棄式 Ubuntu 24.04 VM,從 candidate 與 base 各自的 `git archive` 複本執行同一個 pilot binary;紀錄只看 `docs/evidence/wazuh-manager/LATEST.md`):標準鏈(`topology test --ephemeral`,observer 拓樸)L1–L6 通過; 5,000 個同 device 無關 FD 的 host process 與 `docker exec` 進 manager container 的 process,base 預覽以舊文字拒絕、candidate 通過;真實 Indexer(483 shard,5,562 FD,4,944 個同 device 一般檔案)base 拒絕、candidate 預覽通過並完成整次 4.14.1 -> 4.14.11 升級(verify 與第二次 `already-target`); 位置在第 5,003 個的相關 FD(host 上的現行 alerts 檔、host 上與 container 內已刪除的 alerts 檔;container 內持有現行 alerts 檔設計上放行,沒有演練)仍以與小表相同的文字拒絕;17,000 個 FD 時 candidate 以 `kind=classified` 的具名文字拒絕;每 2 秒新增一個 FD 預覽通過,每 0.2 秒新增一個以 #326 的具名文字拒絕;真實 Indexer 在約 2 個 alert/秒下 12/12 預覽通過,約 20 個 alert/秒下的拒絕全是另一個既有檢查(`incomplete native input baseline is not qualified before downtime`),不是 FD 檢查。 **target 上觀察到的限制**:17,000 個 FD 的 arm 重現 #593(預覽清理 helper 的 8192 census 拒絕並留下 host writer 與預覽 scope,base 相同,未修,復原沒有演練);runbook 與 CLI「預覽拒絕沒有變更任何東西」對 FD 超過 8192 的 process 不成立,runbook 已註明。未涵蓋:production 規模與真實資料的 Indexer、`kind=table` 與 `os.scandir` 提前停止在 target 上沒有觸發、時間包絡沒有在 VM 上直接量測、真實 Indexer 的 FD 變動速度只在兩種注入負載下取樣、apply 階段在大表下的掃描、pilot-promtail 持有大表、AlmaLinux 與 ansible-core 2.22。 | pilot |
| 2026-12-14 | v1.109 | issue #581(class `recovery-rerun-repeats-a-completed-destructive-step` 的第二次出現,第一次是 v1.106 的 #577;只在 `playbooks/apply/files/wazuh-transaction.py` 的 agent 交易):`Agent.restore_state` 把 `restored` 寫在 pin、hook、audit、服務、identity 的證明之後,證明失敗時 journal 仍是與還原前逐位元相同的 `recovering`,break-glass 重跑經 `prepare_recovery`(`reinstall: True`)與 playbook 再重新安裝留存的舊套件,`restore_state` 再還原每個封存檔,還原之後 agent 或操作者寫入的東西被清掉(central 有 reader 的 epoch 可判斷,agent 沒有任何持久事實)。不變量:一次回復中,已完成的破壞性步驟(重裝舊套件、還原封存檔)不因其後的證明失敗而重做,判斷只讀持久事實、不讀 phase。修法:`restore_state` 在還原最後一步(`ClosedCapture.relink`)之後、其後的證明之前,寫一次 journal 欄位 `restored_archives`(這次交易各封存檔的 SHA-256,依序);唯一的判斷 `Agent.restore_completed(item)` 只在該欄位恰好等於目前封存檔 SHA-256 清單時為真,缺少、型別不對、為空、不符一律為假,也就是舊行為(完整重裝與完整還原,fail closed)。兩個讀取者:`prepare_recovery`(為真時在停止 agent 之前先確認舊套件仍是 `item['installed']`,否則以既有文字 `old exact package has not been reinstalled` 拒絕;回傳 `reinstall: False`、不呼叫 `authorize_rpm`,仍停止 agent 以便在停止狀態下證明)與 `restore_state`(為真時只略過封存檔還原、`restore_absence` 與 `relink`,其後的證明與 `restore_service` 全部照做)。`wazuh-agent-recover.yml` 本來就以 `.reinstall` 閘控兩個重裝 task、以 `not .restored` 閘控 restore task,所以 playbook、contract、inventory、phase、`apt-exact-stage.py` 都沒改,沒有新增拒絕文字;舊版 coordinator 忽略多出的 key(`active()` 只驗 kind 與 owner,在 BASE 的 `git archive` 複本實測),混用不會讀壞,只是舊版仍會再還原一次。R1 決定:還原完成之後 `check_identity` 失敗(重新註冊或 `client.keys` 被改)時,重跑每次都以 `agent enrollment identity changed` 拒絕並保留資料,不加清掉紀錄的出路(那會把還原之後的所有資料清掉);操作者的手動步驟在 `docs/runbooks/wazuh-fim.md` §7(identity 的出路在 vm-target 的 Ubuntu 24.04 實測一次;套件在兩次嘗試之間被換掉的拒絕〔`old exact package has not been reinstalled`,在停止 agent 之前〕與它的出路在 Ubuntu 24.04 與 AlmaLinux 9 各實測一次;兩者的指令以實測為準)。同類掃描(`wazuh-transaction.py` 的 `self.restore(` 與 `AGENT_RECOVERY`/`CENTRAL_RECOVERY` 派發):13 個候選,修 1 個(`Agent.restore_state` 與 `prepare_recovery` 的 restore-old 分支),已修 1 個(`Central.rollback`,#577),11 個不屬於這個 class(Refs #549、#550、#552、#583、#584、#586)。守衛(`recurrence_risk` yes):`internal/spec/testdata/wazuh_transaction_test.py::RecoveryRestoreJudgmentGuardTests` 對 coordinator 的語法樹要求每個呼叫 `self.restore(` 的方法先呼叫 `restore_completed`(目前 `Central.rollback`、`Agent.restore_state`;`Agent.hook_cleanup` 以理由列為例外:只在 hook 與封存的原始不同時才還原,以內容為守衛),判斷晚於還原、過期的例外都失敗,自測給觸發與通過案例;在 BASE 的 `git archive` 複本它因 `Agent.restore_state restores archives without asking restore_completed` 失敗。行為測試 `AgentRecoveryRerunTests`(Debian、RedHat 與缺席 pin,每個證明失敗點、封存檔被改、套件被換、有無紀錄的 journal)與 `AgentColdRecoveryTests` 的持久化順序斷言(重跑的時間軸也包含 `guard().protect`:舊套件的原生保護在 prepare 與證明兩步都要再設一次);突變驗證 16 項(判斷恆真或恆假、紀錄寫在還原迴圈或 `relink` 之前、兩個讀取者各自忽略紀錄、跳過停止、跳過 identity 證明、拿掉套件預檢、兩個讀取者在已完成的重跑跳過 `protect` 等)在暫存複本各自讓指定的測試失敗。**混用 coordinator 的不安全方向(已知限制,不是修好的)**:紀錄是多出的欄位,舊版 coordinator 忽略它並隨 journal 其餘欄位寫回;journal 已帶紀錄、之後由修正前的 coordinator 跑回復(重新安裝、再還原,還原被打斷、資料樹只還原一半,欄位仍在),再由修正後的 coordinator 重跑,`restore_completed` 仍為真,只還原一半的資料樹會被當成已還原。journal 沒有欄位可分辨,所以舊版 coordinator 碰過帶有紀錄的 journal 就視為未經證明:保留現場、從冷備份手動還原或先詢問(`docs/runbooks/wazuh-fim.md` §7);`AgentRecoveryRerunTests.test_documented_limit_a_record_outlives_an_old_coordinators_interrupted_restore` 記錄這個限制(不是要保留的行為,限制移除時改它),與 #577 在 `docs/runbooks/hotfix-wazuh-manager-upgrade.md` 寫明的同形限制相同。**實跑與未涵蓋**:正式 chain(L1/L3/L4/L5/L6)與失敗路徑(完成還原後的重跑在 Debian 與 AlmaLinux 9 不再重新安裝、不再還原,還原之後寫入的檔案保留;同一個程序以修正前的 coordinator 重現缺陷;還原中途被打斷的重跑照舊完整還原)在 vm-target 實跑,涵蓋範圍、結果與未涵蓋項目(AlmaLinux 9 的中斷還原與 identity 案例、逐一讓 `verify_pin`/`hook_verify`/`audit_check` 失敗、中斷在最後一個封存檔與紀錄寫入之間、混用 coordinator 的不安全方向)只以 `docs/evidence/wazuh-fim/LATEST.md` 指向的紀錄為準,這一列不寫 commit;實跑另發現一個修正前就有的狀態:中斷在 `/var/ossec` 封存檔解開途中時,Debian 的重新安裝以 preinst `exit status 127` 失敗(修正前相同),不在這個修正,追蹤在 kjelly/pilot#590;沒有紀錄的 journal(修正前留下的、還原做到一半被打斷的)維持完整重裝與還原。 | pilot |
| 2026-12-14 | v1.110 | CI 減量第一部分(沿用相同輸入的驗證、2.22 lane 改到每晚):(1) push 到 main 沿用 24 小時內測過**完全相同 tree** 的 PR run(`scripts/ci-validation-reuse.py` 的 `pr_run_of_tree`,receipt 的 tested merge 由 git 重算、tree 必須等於推上 main 的 commit 的 tree;tree 含 `.github/workflows`,所以被沿用的 run 跑的是同一份 workflow),新的 `changes` output `tests_reused=true` 只跳過驗證 job(`scripts/ci-impact.py` 的 `REUSABLE_JOBS`:test、go-test-results、playbook-lint、root-tests、thanos-retention、lint、pilot-mcp-cross、mcp-remote、skills),image 與 promote 照跑;(2) release tag 沿用同一個 commit 7 天內成功的 main push run(或相同 tree 的 PR run),2.22 lane 與 image 照跑,所以 release 仍等 2.22;(3) ansible-core 2.22 lane 只在每晚排程(`schedule`,cron `0 18 * * 0-4` 是 UTC 週日至週四 18:00,即台北時間週一至週五 02:00,GitHub cron 一律是 UTC;`TestCINightlyScheduleIsLocked` 鎖住這一個 trigger 與它的台北時間意義)、workflow_dispatch 與 release tag 上跑(`ciAnsible22Guard`),不在 main push 上跑,2.22 的回歸最晚隔天才發現;排程 run 不建 image、不移動 `:latest`,沿用同一個 commit 先前成功的排程 run(`evidence_only`)。(4) 因為 main push 沿用後沒有 shard artifacts,權重來源與 `Enforce fresh Go shard weights (main only)` 改成也讀排程 run(`REFRESH_EVENTS`)。(5) 實作中由 `TestCISkippedAncestorsDoNotSkipLaterJobs` 抓到:2.22 lane 不在 main push 上跑之後,沒有 status function 的 promote 會被 GitHub 連帶跳過,`:latest` 不再移動;promote 改成 `!failure() && !cancelled() && needs.image.result == 'success' && …`,simulator 的 `needs.<job>.result` 改讀直接 need 的模擬結果(原本一律當成成立,看不出排程 run 上 image 被跳過)。守衛:Go 測試共用的 job 條件常數在 `cmd/pilot/cmd/ci_needs_test.go`(`ciFullGuard`、`ciTestsRunGuard`、`ciSkillsGuard`、`ciAnsible22Events`、`ciAnsible22Guard`、`ciPromoteGuard`);`scripts/tests/test_ci_validation_reuse.py::PushReuseTests`(真實 git 歷史、模擬 GitHub API:tree 不同、receipt 不符、rerun、過期、其他 ref 都跑完整)、`test_ci_impact.py::ResultTests` 的 push 計畫,突變驗證見 PR。未涵蓋:沿用只假設「相同 tree = 相同輸入」,runner image 與外部套件(Galaxy collections 沒有 pin)在兩次 run 之間的變化不在其中,這與既有的 PR 對 PR 沿用相同;排程 run 失敗只會以 GitHub 的通知送給最後修改 cron 的人。 | pilot |
| 2026-12-15 | v1.111 | issue #579(class `fixed-wait-shorter-than-the-work-it-supervises` 的第二次出現,第一次是 #576〔v1.105〕;不變量:pilot 等一個剛啟動的 stack 恢復健康時,等待的終點由「被等的東西有沒有進展」決定,不由一個固定的數字決定,而且沒有進展的等待不會比以前更早放棄)。**問題**:#576 把 `Central.wait` 的固定上限由 420 秒改成 1200 秒,仍是一個固定數字,shard 更多的主機恢復更久;`wazuh-manager-migrate.py` 另有三個固定數字(`resume-source` 的 `RESUME_WAIT` 600 秒,indexer 與 manager 共用;`start-target` 900 秒),而且把「HTTP 200」當成 indexer 就緒(red 的 cluster 也是 200)。**修法**:一段共用的等待程式,在 `wazuh-transaction.py` 與 `wazuh-manager-migrate.py` 之間逐字相同(每個 helper 各自被送到主機,沒有模組可 import;以 `# --- BEGIN shared health wait (kjelly/pilot#579)` 與 `# --- END shared health wait` 標記):`HEALTH_CEILING_SECONDS` = 3600、`HEALTH_STALL_SECONDS` = 1200、`HEALTH_POLL_SECONDS` = 5、`shard_state`、`HealthProgress`、`wait_with_progress`。規則:探測沒有通過時才讀一次 indexer 的 `GET /_cluster/health`;`initializing_shards`、`relocating_shards`、`unassigned_shards` 任一個比到目前為止最少的值更少、或 `active_shards_percent_as_number` 比到目前為止最高的值更高才是進展(第一次可用的樣本只當基準,數字來回不算進展,讀不到或格式不對的樣本不算進展也不改基準);進展把截止時間順延成「進展時間 + 1200 秒」,不論有沒有進展最多 3600 秒;健康時不讀 shard。停滯窗 1200 秒是 #576 之後的固定時間,所以沒有進展的等待不會比以前早結束(再小就是 #576 重現)。只有狀態字(`green`/`yellow`/`red`)與整數、百分比會進拒絕文字:`<label> timed out after N seconds (stalled|ceiling); shards <status> <pct>% init=<n> reloc=<n> unassigned=<n>; last probe: <原因>`(讀不到時是 `shards unknown`;固定前綴 `central health wait timed out after ` 不變,playbook rescue 的 regex 與 `internal/hotfix.CoordinatorRefusals` 都讀整串)。`Central.wait` 的探測不變,另以獨立的 `Central.shard_sample`(不帶 `wait_for_status`、不加 `--fail` 的普通 GET;既有探測 `?wait_for_status=yellow&timeout=20s` 加 `--fail` 在 HTTP 408/503 時沒有 body 可讀)取樣;migrate 的「就緒」改為 `_cluster/health` 回 200 且 status 是 yellow 或 green(`indexer_ready`,唯一的判斷),`wait_indexer`、`wait_manager`、`start_target`、`resume_source` 的事後檢查都走同一個等待;`Central.canary`(120 秒,等一筆 alert 被索引)不是 shard 等待,沒有改。`hotfixMgrUpDefaultTimeout` 由 2h 改為 3h:一次套用呼叫最多等兩次上限(切換後、回復後),2 × 3600 + 約 490 秒 = 7690 秒;migrate 的預設 3h 沒有改(最壞失敗路徑:`start-target` ≤ 3600 + rescue 的 indexer 等待 ≤ 3600 + manager 等待 ≤ 1200 = 8400 秒)。**餘裕**:3h 在 2 × 3600 + 約 490 秒 = 7690 秒之上實際留 3110 秒(約 52 分鐘),測試鎖住的最小餘裕是 30 分鐘(1800 秒);若要一小時的餘裕,2 × 3600 + 490 + 3600 = 11290 秒會超過 3h(10800 秒),需要約 3h08m(實務上 4h)。約 490 秒不是 `docs/evidence/wazuh-manager/issue-576.md` 逐字寫的數字,是由該檔 arm A3 的 2890 秒扣掉兩次完整的 1200 秒等待推得;migrate 的 30 分鐘餘裕同樣是餘裕,不是量測。**同類掃描(§5.10)**:範圍 `playbooks/**` 的所有 Python helper(讀 `_cluster/health` 的函式、輪詢的函式)與 `Central.wait`、`Host.wait_indexer`、`Host.wait_manager`、`Host.start_target`、`resume_source` 的所有等待;候選 5 個,全部改走共用等待(`Central.canary`、`stop_source`、`observe_target` 的迴圈不是 health 等待,沒有改);YAML 的同類:`wazuh-manager-apply.yml` Step 11b(`retries: 60`、`delay: 10` 等 yellow)是同一個 class 的另一個 separate defect,**沒有修**,登記在守衛的 ratchet(附理由),追蹤在 #595(同一份 Issue 另含 Step 11 與 rollback 的 HTTP 層固定重試,守衛只登記含 `_cluster/health` 的 Step 11b,看不到那兩個)。**守衛(`recurrence_risk` yes)**:`internal/spec/testdata/wazuh_health_wait_test.py`(`TestWazuhHealthWaitControls` 執行):`SharedBlockTests` 比對兩份區塊的文字與每個名稱的 `ast.dump`、區塊外沒有同名的第二個定義,`test_the_comparison_fires_on_every_kind_of_drift_it_exists_to_catch` 以改動其中一份的八種寫法(另加兩種區塊外的第二個定義)證明比對會失敗;`HealthWaitGuardTests` 對 `playbooks/` 下每個 Python helper,區塊之外任何讀 `_cluster/health`(或呼叫 `health`/`indexer_state`/`indexer_ready`)又輪詢(迴圈、sleep、或 `time.monotonic()/time.time()` 加數字)的函式失敗,Python 沒有 allowlist;`wait_with_progress` 的呼叫者與標籤是審查過的字面值;YAML 的固定重試(`until` 加 `_cluster/health`)登記 Step 11b、新的一個會失敗、過期的項目會失敗。`internal/spec/wazuh_health_wait_regression_test.go::TestRegression_HealthWaitCeilingFitsTheHotfixTimeouts` 鎖上限與兩個 Go 預設的關係(`TestHealthWaitBudgetFires` 給觸發與通過案例)。**`guard.negative_control`**:在 base(`2cd645b2`)的 `git archive` 複本放入新測試,`HealthWaitGuardTests` 的掃描指名 `Central.wait`、`Host.wait_indexer`、`Host.start_target`(三個手寫的 health 等待)而失敗,呼叫者檢查因沒有任何 `wait_with_progress` 而失敗;只加常數的 shim 後,migrate 的 `HealthWaitControls` 17 個子案例與 recovery-entry 的新進展測試在 base 上以行為失敗(舊的固定時間與舊的訊息,`Refused not raised`、`central health wait timed out after 1200 seconds; last probe: …`)。**測試**(每個都有通過與觸發兩側;`_cluster/health` 的 body 是 OpenSearch 文件的欄位形狀,不是 target 擷取,時鐘是模擬的):進展可延長(unassigned 每 300 秒減少、2000 秒才健康:通過,base 失敗)、沒有進展在 1200 秒失敗並帶 `stalled` 與 shard 段、進展在 1500 秒停止則 2700 秒失敗、一直有進展在 3600 秒以 `ceiling` 失敗而 3500 秒轉 yellow 的對照通過、5/6/5/6 不是進展、503/408/rc 7/非 JSON/bool/負數/NaN/帶文字的 status 都不是進展且不進訊息、健康時 0 次取樣、非 `Refused` 的探測例外立即浮出、既有的慢啟動(430/700/1100 秒)仍通過、兩段與三段的 `refusal_text` 鏈保留 shard 段並由兩個 consumer(playbook regex 與 Go `CoordinatorRefusals`)讀整串;migrate:200 加 red 不是就緒、yellow 與 green 是、`start_target` 在進展中等過 900 秒、`wait_manager` 受 1200 秒無進展上限限制、事後檢查要求至少 yellow。**突變驗證**(`git archive` 的暫存複本,19 項全部被指定的測試殺掉):進展改比上一次樣本、None 算進展、進展不重置停滯時鐘、拿掉上限、停滯窗 600、migrate 就緒退回只看 HTTP 200、只改一份區塊、取樣的 `Refused` 外洩(wait 內與 `Central.shard_sample` 各一)、status 文字進訊息、拿掉 shard 段、通過的探測後還取樣、sleep 不截到期限、第一個樣本算進展、`Central.wait` 忽略取樣、migrate 的 wait 忽略自己那次 GET 的 shard、上限與停滯窗同時時回報 `stalled`、區塊外加手寫 health 等待;Go 的關係測試 5 項(upgrade 預設退回 2h、上限 5400、停滯窗 600、兩份上限不同、migrate 預設 2h)各自失敗。**未涵蓋**:(1) 沒有用真正在恢復中的 indexer 驗證(模擬時鐘與文件形狀的回應);(2) RED cluster 的 `_cluster/health` 實際 HTTP 狀態碼沒有擷取,所以 `wait_indexer` 的 yellow 要求對真實 RED cluster 未經確認(若不是 200,樣本讀不到,等待以沒有進展 fail closed 結束);(3) 沒有量測重啟時間與資料量的關係(#576 只量到一個點,414 秒);(4) shard 欄位形狀取自 OpenSearch `_cluster/health` 文件,不是 target 擷取;(5) `Central.wait` 與非 hotfix 的升級路徑共用(`wazuh-manager-apply.yml`),那條路徑沒有另外演練;(6) 既有的 P3:`pilot deploy` 預設 `--timeout` 30m 比最壞的 A2 路徑短,沒有改;(7) `wazuh-manager-apply.yml` Step 11b 同 class 的固定重試沒有修(登記在守衛,追蹤在 #595,同一份 Issue 另含 Step 11 與 rollback 的 HTTP 層固定重試);(8) target 實跑只有兩條鏈,涵蓋範圍與未涵蓋項目以 `docs/evidence/wazuh-manager/LATEST.md` 與 `docs/evidence/wazuh-manager-migrate-hotfix/LATEST.md` 指向的紀錄為準(本列不寫 commit):觀察者拓樸的全新安裝鏈(改過的 coordinator 仍能安裝、驗證、冪等)與 migrate 鏈(搬移成功完成,其中 `start-target` 走共用等待,沒有進入停滯或上限失敗;探測次數與 shard 取樣結果沒有保存,所以這次執行不證明進展邏輯本身跑過);沒有在 target 上跑過的:`Central.wait` 的升級、回復與 rollback 路徑、`resume-source`、`wait_indexer`/`wait_manager` 對慢速或不健康的 stack、停滯窗與上限、任何 rescue,這一列不宣稱它們經過 target 驗證。 | pilot |
| 2026-12-16 | v1.112 | issue #604(class `live-consistency-check-refuses-ordinary-churn` 的第二次出現,第一次是 #578〔v1.107,live layout〕;不變量:對一個 live process 的 FD 表做的一致性檢查,不得因為**與 source 無關**的日常活動(socket 或 pipe 的開關、FD 號碼被關掉再重開成另一個檔案)而拒絕 admission,拒絕時要說是哪個 process 的哪個 FD;與 source 有關的 FD 持續在變時仍然 fail closed)。**症狀**:`pilot hotfix wazuh-manager-upgrade` 的 admission 被一個與 Wazuh 無關的忙碌 process(Prometheus、`wazuh-modulesd`)隨機拒絕,重跑一次可能就過。**兩個根因,同一個 class**:(1) `ReaderSource.fds` 以「整個 `/proc/<pid>/fd` 的名單前後各讀一次、比較兩份名單」(`after == names`、`set(names) ^ set(after)`)判斷一輪是否穩定,名單裡有 socket、pipe 與不相干的檔案,所以六輪都不穩定就拒絕 `source FD set changed during bounded classification`(Issue 的量測:一個 process 以 0.25 秒間隔取樣 120 次,60 次的名單與前一次不同);(2) `ReaderSource.descriptor` 對同一個項目的兩次讀取不一致(先 stat、再讀 fdinfo,process 在兩次之間把號碼關掉重開成別的檔案)立即拒絕,而且沒有指名 process(#562 第 2 項):`source FD inode/offset metadata differs`、`source FD mount identity is unknown`、`source FD mount device differs from fstat`、`source FD changed during classification`;一個 mount id 在這一輪的 mount table 與 FD 實際的 device 對不上(核心把最小的空 id 再發出去)也是同一種。這個掃描在 admission、預覽、停機後的 pause 與 cold_ready 與 resume 都會執行。**修法**(`playbooks/apply/files/wazuh-transaction.py`;`FD_ROUNDS`、等待排程、`FD_EXPENSIVE_BOUND`、`FD_TABLE_BOUND` 沒有改):(a) 「這個 FD 可能與 source 是同一個檔案嗎」只有一個定義 `ReaderSource.candidate`(一般檔案,且在 source 的 inode 群組、或與 source 同一個檔案系統、或名字在 source 路徑之下),`descriptor()` 的前置篩選與 `fds()` 的判斷共用它;(b) 一輪是兩段:第一段把名單上的每個 FD 交給唯一的決策點 `ReaderSource.judge`,第二段重新列出名單,只對可能與 source 有關的 FD 與第一段無法分類的 FD 再分類,其餘 FD 只重新 stat 一次確認號碼仍是同一個檔案(這是把「關掉再重開成 source 的檔案」的 FD 找出來的唯一手段:兩份名單相同、舊版看不到,見下面 base 漏掉的案例),`ReaderSource.differences` 比的是分類後的**記錄**(device、inode、flags、mount),不是名單,所以無關 FD 的出現、消失與號碼重用不是變動、不等待;(c) `judge` 對 `descriptor()` 的每個拒絕分類:`CONSISTENCY`(四個文字,兩次讀取不一致時才可能是號碼重用)先對項目再 stat 一次,變成另一個檔案或不見了是變動的一輪,仍是同一個檔案才是真的異常;`CHANGED`(描述符自己的欄位前後不同)一律是變動;其餘(`unknown source FD metadata`、`unknown source FD flags`、`orphan or unknown protected source FD`〔#592,刻意不放寬〕、`source FD has an outside hardlink alias`、`native reader has a writable or opaque source FD`、`source FD mount does not expose a closed source alias`、`unknown source FD entry`)是同一份資料上的函式,立即拒絕,文字是原文字加 `: pid=<pid> comm=[<名稱>] exe=[<路徑>] fd=<號碼>`(原文字仍是前綴,整串不超過 300 字元,兩個 consumer〔playbook 的 `regex_search` 與 Go 的 `coordinatorRefusal`〕讀整串);(d) `FdRound.row` 在描述符的 device 與第一次讀到的資料列不同時,強制重讀一次 mount table,第一次讀到的資料列仍列在 `used`,所以靠過期資料列做的判斷是變動的一輪而不是拒絕;(e) `FD_EXPENSIVE_BOUND` 改為**每一段**各算一次(第二段新出現的 FD 不會把剛好在上限的表推過上限)。第二段對每個無關 FD 多一次 stat:本機量測約 0.0053 ms(20,003 個 FD 共 0.106 秒),262,144 個項目約多 1.4 秒。**行為變更**:無關 FD 的變動不再拒絕;`fds=` 清單只列可能與 source 有關的 FD;持續性的拒絕(九種,含 `group()` 的兩種與 `unknown source FD entry`)與一致性文字在項目沒變時,文字多了 process 與 FD;一個在第一次 stat 之前就消失的項目被忽略(決定:沒有任何東西可分類,與整個生命週期都在同一段之內的 FD 一樣是快照語意);base 會漏掉的案例現在會被發現:一個號碼在第一段被判成無關之後換成 source 的檔案(兩份名單相同,base 回傳沒有記錄)。**守衛**(`recurrence_risk` yes):(1) `internal/spec/testdata/wazuh_transaction_test.py::ReaderSourceClassificationGuardTests` 對語法樹要求 `ReaderSource.descriptor`(與它呼叫的 `group`)的每個 `raise Refused` 都在表裡分了類(`PERSISTENT`、`CONSISTENCY`、`exceeds`),新增的拒絕或表裡過期的項目都失敗(守衛只讀 `descriptor` 與 `group`;`MountTable` 的固定文字——`unknown`／`non-canonical`／`empty host mount namespace`、`path has no known enclosing host mount`、`selected path has ambiguous stacked mounts`、`selected path has a non-filesystem mount root`——經 `source_projection`、`mounts.project` 與 `FdRound.read` 也會抵達 `judge`,不在這張表裡,同樣是立即拒絕並指名 process,除非那個描述符依賴的 mount 資料列之後變了,那是變動的一輪);`CONSISTENCY`、`CHANGED`、`COUNT` 與程式裡的常數一致;`judge` 只 raise 指名的文字;`descriptor()` 與 `judge()` 共用 `candidate`、沒有第二份定義;`wazuh_reader_test.py::FdChurnTests.test_judge_applies_the_class_of_every_refusal_descriptor_can_raise` 以同一個表逐個驅動(三種項目狀態:沒變、換成別的檔案、關閉);(2) `ProcListingComparisonGuardTests`(同一個檔案,全 repo 的 `playbooks/**` 的 Python helper,與 `ProcLengthBoundGuardTests` 共用 `helpers()`、`names_proc`、`scans_proc`):一個函式讀一個 /proc 目錄至少兩次,而它「比較兩份名單」(`==`、`!=`、`in`、`-`、`^`、`&`、`|` 或 `.difference` 這類 set 方法,兩邊來自不同的讀取,追蹤賦值、迴圈、comprehension 與 `with ... as`)就失敗;allowlist 是空的;`test_the_guard_fires_on_what_it_must_catch_and_passes_what_it_must_not` 給 11 種觸發與 7 種通過案例。**guard.negative_control**:在 `git archive 0da0d273` 的暫存複本放入這些測試:守衛 (2) 指名 `ReaderSource.fds` 的兩處(`after == names` 與 `set(names) ^ set(after)`,第 2984、2986 行),也是全部 helper 唯一的命中;行為測試在 base 失敗的原因是行為:無關的 socket、pipe 與同檔案系統無關檔案的變動讓表六輪都不穩定(base 以 `source FD set changed during bounded classification` 拒絕),號碼重用被不具名的 `source FD inode/offset metadata differs` 拒絕,被換成 source 檔案的號碼沒有被發現,持續性的拒絕沒有指名 process;另有一批測試在 base 因為沒有 `judge`、`CONSISTENCY`、`CHANGED` 這些新的定義而 `AttributeError`(結構性,不是行為證明)。**突變驗證**(各在工作樹的暫存複本實跑,指定的測試因指定的 invariant 失敗,11 項全部被殺掉):改回名單比較(18 個測試)、第二段不重 stat 無關 FD(2)、消失的相關 FD 當成無關(8)、第二段新出現的號碼不分類(15)、一致性拒絕不看項目有沒有變一律當成變動(8)、不強制重讀 mount table(1)、持續性拒絕不指名(16)、`expensive` 計數不在第二段歸零(3)、過期的資料列不讓一輪成為變動的一輪(7)、`descriptor()` 前置篩選改回自己的一份定義(1,只有守衛 (1) 抓得到)、記錄的比較不含 inode(1)。**同類掃描**(§5.10;`playbooks/**` 的 Python helper 與 `internal/**`,「比較兩次讀取的結果判斷穩定」與「兩次讀取不一致就當異常」兩個形狀):候選與處置:`ReaderSource.fds`、`ReaderSource.descriptor` 的四個一致性拒絕、`FdRound.row` 的 mount id 重用——同一個不變量,在範圍內,全部修正(shared choke point:`judge`,所有 `descriptor()` 的呼叫端都經它);`agent_socket_gate`(#561,整個 process 因一個 FD 消失而被略過,另一個不變量,已在 `ProcFdTableScanTests.ALLOWED`)、`PreviewTools.remove`(#593)、`ScopeLayout`(#578,已修)、`Transaction.capacity` 的 `du`(#584)是別的缺陷,沒有動;`source_users` 對 zombie 的競態與 thread-group leader 的 `exe` 讀不到時被略過兩點(從核心原始碼推得,沒有以 root 在真實主機驗證;各為 kjelly/pilot#605 與 #606)留作 follow-up。**未涵蓋**:沒有 shard 規模的 Indexer、production 的 FD 變動速度與 mount id 重用的實際頻率沒有量測;第二段進行中 pid 被重用只在兩段之間檢查一次(`process()`);不共用 `files_struct` 的 thread group 沒有檢查;沒有在真實 root 環境量測 zombie 的行為;`PILOT_WAZUH_HERMETIC` 之下的 harness 在 `/tmp` 滿的主機要設 `TMPDIR`;target 實跑(vm-target)由 Root 對凍結的 candidate 另行產生,這一列不宣稱已實跑,結果以 `docs/evidence/wazuh-manager/LATEST.md` 指向的紀錄為準。Refs #326、#562、#578、#589、#592、#593 | pilot |
| 2026-12-17 | v1.113 | kjelly/pilot#362 剩下的範圍:`playbooks/site.yml` 依主機角色 import `agent-controller`(`host-monitoring` 之後——它的 `always` gate 要求 host-monitoring 的 textfile 目錄——、`log-shipping` 之後、`os-patch-sla` 之前;import tags `[observability, agent-controller]`,contract `site.tags` 同步成相同,比照 v1.68 對 replica 的作法,不新增 #368 類不一致)。§4.3.1 把 `agent-controller` 從「單獨執行」改為已 import:四點由 `agent-controller` group、第二次 apply `changed=0`(#195)、前置條件不滿足時在任何變更之前明確失敗、不需要額外單次授權滿足。**語意決定(D1)**:契約仍是 `experimental: true`,「inventory 把角色指定給某台主機」就是操作者的明確核准,所以全站部署不帶 `--show-experimental` 也會套用被指定的主機;只有單一元件 `pilot deploy --component agent-controller` 仍受該旗標限制;`deploy.go` 的選擇邏輯(§5.5)沒有修改——`optInRolesAssignedInScope` 本來就不看 `experimental`,新增的是 import 與 `site.tags`。**行為變更**:已經把 `agent-controller` 角色指定給主機的既有 inventory,下一次全站部署就會在那台主機套用它(以前只在部署前後列出「site.yml 不會執行的主機角色」);沒有主機被指定時選擇結果與 ansible-playbook argv 與修改前逐位元相同。**sha 契約(審查後改變,取代最初「不改 required 語意」的決定)**:`agent_controller_artifact_sha256` 改為選填(contract `required: false`、`default: ""`、`validation: "^$|^[a-f0-9]{64}$"`),沒設時 play 讀 `<binary>.sha256` sidecar 開頭的 64 個小寫十六進位字元(`(?=\s|$)` 結尾,65 位數、大寫、非十六進位都算格式錯),比照 detection-engine 與 login-probe;明確設定的 pin 仍受支援,不會被 sidecar 取代,仍嚴格比對。原因:pilot-cli image 內的 binary 以 `-X main.commit=${PILOT_GIT_SHA}` 建置,靜態 pin 在每次 image build 都失效,play 的 always gate 會讓每次 image 升級後的例行全站部署在該主機失敗;sidecar 由 `scripts/build-agent-controller.sh` 與 pilot-cli image 附上。這是 spec 變數契約的改動,不是為了讓 playbook PASS 而放寬 Expected(`docs/verification/agent-controller.md` 新增 §1.5 與 v1.1 change record,C1–C13 不變)。**fail-closed 影響**:它的 gate 標 `always`,任何涵蓋被指定主機的全站 run(包含任何 `--tags`;`--limit` 或其他元件的依賴展開剛好涵蓋它的 run 也一樣;detection-engine 同樣)都會在那台主機檢查,缺必填值、明確 pin 與 binary 不符(訊息印出兩個 SHA256)、沒有 pin 又沒有可用的 sidecar(不存在或格式錯)、沒有 textfile 目錄都會讓那台主機在這個 play 失敗,但不會執行帶 row tag 的變更 task(以真實 `ansible-playbook --list-tasks` 與 `--list-hosts` 鎖住);已知邊角:用 `-e` 傳空的 `agent_controller_artifact_sha256` 時 sidecar 取代不了它(`-e` 優先序高於 set_fact),gate fail closed 並在訊息說明(有測試)。每次全站部署都會選到 Step 6,所以 #395(Step 6 之後失敗時 rescue 仍停用健康的服務)每次全站部署都適用,`apply-*` 備份目錄不會自動清除(已記錄的限制,沒有專屬 Issue);全部寫進 `docs/runbooks/agent-controller.md` §1.1。D3:不修 #395。守衛:`TestSiteYMLHostRolesAreImportedOrStandalone`/`...FailsOnTheBrokenShapes`(`siteYMLStandaloneComponents` 移除 agent-controller;`siteYMLOrderRules` 新增 host-monitoring → agent-controller;import 被移除、搬到 host-monitoring 之前、tags 少元件 ID、stale standalone 各一個觸發案例)、`TestSiteYMLIssue362ImportTagsMatchContractSiteTags`(三個 #362 import 的 contract `site.tags` 與 import tags 相同,含觸發案例);sha 契約由 `cmd/pilot/cmd/agent_controller_artifact_sha_test.go` 鎖住(真實 `ansible-playbook` 執行 play 真正的 artifact gate、真實 sidecar 檔:沒設 pin 且 sidecar 相符、sha256sum 格式、空字串與 null 視為沒設、明確 pin 相符且沒有 sidecar、明確 pin 勝過不一致的 sidecar 為通過;沒有 pin 也沒有 sidecar、sidecar 為空／63 位／65 位／大寫／非 checksum、sidecar 與 binary 不符、明確 pin 與 binary 不符〔訊息含兩個 SHA256〕、明確 pin 格式錯不被好的 sidecar 取代、`-e` 空值、`--tags` 下 gate 仍執行為失敗;preflight 對空 pin 不再報 required、對格式錯的 pin 仍拒絕);行為測試 `cmd/pilot/cmd/site_yml_agent_controller_test.go`:被指定時全站部署選到它(含 `--limit`、`--tags observability`)、沒被指定時選擇與 argv 與「移除 import 與 site.tags 的同一棵 repo」逐位元相同(兩個真實 root 比較,含經 cobra 的 `--preview-only`)、`--limit` 只框其他主機時不選到且真實 Ansible 的 play 在 0 台主機執行/只框該主機時在該主機執行、被依賴拉進來的主機不選到它的變更 task、被指定後 `siteRolesNotRun` 不再列出、經 cobra 的 `--force` 不帶 `--show-experimental` 套用並記錄它而 `--component` 路徑仍拒絕、真實 `ansible-playbook` 對 pilot 算出的 tags 列出 agent-controller 的 play 與 `agent-controller-C4` tag 的 task(不以 task 名稱判斷:detection-engine 有同名的 Step 6)。同類掃描(§5.10;`git grep` 全 repo 的 `site.include`、`siteYMLStandaloneComponents`、`import_playbook`、`--show-experimental`、`agent-controller` 與 `siteRolesNotRun`):候選 = 其餘 `siteYMLStandaloneComponents` 的 6 個元件(`freeipa-dns`、`freeipa-identity`、`freeipa-realm-replacement`、`internal-endpoint`、`pilot-access-target-policy`、`pilot-gateway-scope`),全部仍不符合第 1/3/4 點,維持單獨執行,沒有第二個 role-level 元件可以比照放進來;contract `site.tags` 與 import tags 在其餘元件的不一致是 #368,不在這次範圍。未涵蓋:agent-controller 的 contract 沒有宣告 `host-monitoring` 的 `sameHosts` 依賴(detection-engine 有),所以 `--limit` 只框一台有 agent-controller 但沒有 host-monitoring 的主機時沒有依賴展開,會在 textfile gate 明確失敗(不改契約,追蹤:kjelly/pilot#616);target 實跑由 `docs/evidence/agent-controller/LATEST.md` 指向的紀錄為準(本列不寫 commit)。 | pilot |
| 2026-12-18 | v1.114 | issue #593(class `fixed-bound-below-the-normal-state-it-inspects` 的第二次出現,第一次是 #589〔v1.108〕;不變量:對 live 狀態設的上限,不可低於被檢查系統的正常狀態;被拒絕時指名是哪個 process,真正的 holder、讀不到的 process 與 foreign replacement 仍然 fail closed):`pilot hotfix wazuh-manager-upgrade` 的預覽 scope 清理(`playbooks/files/pilot-wazuh-delivery` 的 `PreviewTools.remove`)有三個寫死的上限——8192 個 process、一個 process 8192 個 descriptor、一個 cmdline 65536 位元組——超過就拒絕,沒有任何 holder 的健康主機也一樣;always-cleanup 因此失敗,`wazuh_preview_settled` 為假,host writer 與預覽 scope 留在主機上,下一次 run 在唯讀偵測被 `another Wazuh writer owns this host` 擋下(v1.108 的 target 實跑在 17,000 個 FD 的 process 上觀察到)。**修法**:(1) `PreviewTools.census` 取代三個上限:`os.scandir` 逐項走 `/proc`、每個 cmdline 以 `names_scope` 每次讀 `CHUNK` 位元組並只保留目前參數的前 `len(scope)+1` 位元組(與「整段 cmdline 以 NUL 切開再比對」同一個判斷,差分測試鎖住)、每個 FD 表也以 `os.scandir` 逐項讀、一看到 holder 就停;沒有任何數量或長度會讓清理拒絕。讀取途中消失的 process(ENOENT/ESRCH)略過,其餘 OSError 一律拒絕並指名(`preview process is unreadable: pid=<pid> processes=<已讀數>`,`PreviewTools.named` 只接整數,不含 cmdline、路徑或 comm);holder 的三種拒絕文字也帶 pid(與 fd)。(2) 這個 helper 的位元組因此從 `87513f32…` 變成 `715c7702…`,而它的 digest 被 #502 釘進舊版 pilot 寫下的 journal 與 replay receipt:coordinator 新增 `HELPER_SUCCESSORS`(唯一定義,字面 dict,「舊 digest 對應目前 digest」一對一,不鏈、不反向、只對指名的 helper)、`helper_pin_accepts`(對一個 pin 的唯一判斷)與 `helper_pin_writable`(新寫入的 reader journal 不得釘住已被取代的 digest);`Reader.verify_tools`、`Reader.observe`(heartbeat 沒有 successor,仍逐位元相同)、`preview_tool`/`preview_argv`(經 `helper_required`,涵蓋 `Reader.local`、`ReplayReceipt.custody` 與 `.operation`)都經它;`preview_tools()` 對 desired 與 staged 位元組的逐位元比對不是 pin,維持不變;journal 與 receipt 保留原 fingerprints,不改寫。heartbeat 與 relp-check 的位元組仍不能動。**守衛**(`recurrence_risk` yes):`internal/spec/testdata/wazuh_transaction_test.py::ProcLengthBoundGuardTests` 的 ratchet allowlist 清空(delivery 的三個上限是最後一筆),`test_the_guard_sees_the_scans_of_the_real_helpers` 改為仍證明 guard 看得到 delivery 的 census 掃描,另以舊三個上限的原文形狀證明 guard 會觸發;`HelperPinGuardTests`(語法樹:`HELPER_SUCCESSORS` 只由 `helper_pin_accepts` 與 `helper_pin_writable` 讀、其餘任何一個對 pin 的比較都不行〔`preview_tools()` 的 3 個 desired 比對登記為附理由的 ratchet〕、capability 的 `tool`/`argv` 只經 `preview_tool`/`preview_argv` 並交 `helper_required`,有觸發與通過案例)與 `HelperPinTests`(每種 pin 形狀與方向);`TypedErrorContractTests` 只准 census 的 4 個審查過的組合文字;`internal/spec/wazuh_journal_pinned_helpers_regression_test.go` 改為「released digest」模型(每個舊版釋出過的 digest 都要有一筆對應目前 digest 的 successor,heartbeat 與 relp-check 不得有 successor,表以語法樹讀、不執行)。**測試**:`wazuh_preview_tools_test.py::PreviewCensusTests`(合成 /proc、真實檔案與 symlink:沒有 holder 時超過舊上限的 process 數、cmdline 長度〔最長 3 MiB〕與 FD 數都不拒絕,每個 process 都被讀;holder 在舊上限之外仍被拒絕並指名,holder 離開後同一個 census 放行;讀不到的 process 指名拒絕、消失的略過;memory 不隨 cmdline 長度成長)與 `PreviewRetainedPinTests`(舊 delivery pin 的 receipt 與 journal 在 preview 被接受,第三個 digest、其他 helper、反方向、鏈式拒絕,receipt 位元組不被改寫)。**guard.negative_control**:在 `git archive 635ed3ce` 的唯讀複本放入新測試檔,新測試所屬的六個類別共 36 個測試,其中 23 個不同的測試方法失敗(含 subtest 共 26 failures、64 errors;`PreviewRetainedPinTests` 的案例在 base 本來就通過,因為 base 追蹤的 delivery 位元組就是舊 pin,只有 `helper_required` 那個測試因函式不存在而失敗),行為上失敗的是 census(`preview process census exceeds bound`、`preview child identity exceeds bound`、`preview descriptor census exceeds bound` 與未指名 pid 的 holder 文字,以及原始 `IsADirectoryError`/`ELOOP`/`ENOTDIR` 外洩),其餘是尚不存在的 `HELPER_SUCCESSORS`/`names_scope` 的結構性失敗;單點突變(在工作樹的暫存複本)共 31 項全部被指定的測試殺掉(獨立 review 後補 4 項:空 cmdline 的 process 略過 cwd 與 fd、`processes=` 固定為 0、任何 per-FD OSError 都略過、舊 delivery digest 對任何 helper 都接受;原 27 項如下):census 12 項(重新加上 process 數上限、`names_scope` 兩處只比對完整相等、讀不到的 process 被略過、一次讀整段 cmdline、不略過自己的 pid、cwd 與開著的成員被忽略、ENOENT 被拒絕、`below` 視窗太短、`named` 印出原始文字、單一 FD 消失被拒絕)、coordinator 12 項(刪除 successor 列、反方向被接受、鏈式、verify_tools 改回逐位元、`preview_tool`/`preview_argv` 繞過 `helper_required`、拿掉新 journal 的寫入守衛、observe 的 heartbeat 改回逐位元、拿掉 digest 格式檢查、`helper_required` 不轉換或全轉換、successor 不分 helper)、真實檔案 3 項(heartbeat、delivery 無 successor 列、relp-check 各改一個位元組,Go 的 pin 測試失敗)。**同類掃描**(§5.10):範圍是 `playbooks/**` 的 Python helper 與 `internal/**`;候選——對 `/proc` 或 FD 目錄寫死的數量或長度比較(`ProcLengthBoundGuardTests` 與 `ProcListingComparisonGuardTests` 全 helper 掃描,修前只有這三處);釘住的 digest 讀取者(`git grep` `checker_sha256`、`request.tools`、`tools.get(`、`checker_hash`、`reader_checker_sha256`),4 個比較點(`Reader.observe`、`Reader.verify_tools`、`preview_tool`、`preview_argv`)改經 `helper_pin_accepts`/`helper_required`,另在 `Reader.admit` 加寫入守衛;`preview_tools()` 的 exact 比對不是 pin,有理由登記。不在這次範圍的同類缺陷:`agent_socket_gate`(#561)、`source_users` 對 zombie 與 thread-group leader 的處理(#605、#606)、`wazuh-csyslogd` 持有已輪替檔案(#592)、`Transaction.capacity` 的 `du`(#584);`pilot-wazuh-delivery` 的 `check_local` 以本地時區讀 rsyslog 啟動時間(#534 的 helper 端選項)沒有動,`cmd/pilot/cmd/hotfix_wazuh_manager_upgrade.go` 的說明文字也沒有動。**未涵蓋與限制**:(a) 讀取時間隨 process 與 FD 總數線性成長,沒有上限,也沒有在大主機上量測;(b) 跨版本方向:這一版接受舊版寫下的 pin,反過來用舊版 checkout 回復這一版寫下的 journal 會被舊版逐位元比對拒絕(讀碼得出,未實跑),runbook §5 寫明 break-glass 用同一版或更新版;(c) 被 holder 或讀不到的 process 拒絕之後,host writer 與預覽 scope 仍留在主機上(設計如此),清除這個狀態的做法沒有演練過;(d) 已經被舊版 helper 的上限拒絕、留下 writer 的主機,沒有自動復原路徑;(e) `pilot-wazuh-delivery` 之後再改位元組,要同時補 `Released` 與每個舊 digest 一筆 successor(Go 測試的失敗文字寫明步驟);(f) 本機 Python 為 3.12(沒有 `os.pidfd_open`),`TestWazuhStartBudgetBehavior` 與 `TestWazuhWhodataEnsureBehavior` 在這台主機上先天失敗(base 相同),改以 Python 3.14 直接執行兩個 harness 驗證通過,CI 的結果以 CI 為準;實跑狀態以 `docs/evidence/wazuh-manager/LATEST.md` 指向的紀錄為準,本列不寫 commit。 |
| 2026-12-18 | v1.115 | kjelly/pilot#75(class `ipa-find-empty-result-misclassified`;不變量:`ipa <x>-find` 的「沒有符合」要與其他所有錯誤分開,沒有符合是空清單、其他一律失敗):`playbooks/check/freeipa-access-drift-probe.yml` 的 `List live HBAC rule names` 與 `List live sudo rule names` 沒有 `failed_when`,而 FreeIPA 4.13.4 在沒有任何符合時以 rc 1 結束(stdout 有 `Number of entries returned 0`、stderr 為空),沒有 sudo rule 的 realm(新 realm 的常態)讓整個 probe 失敗:`pilot access drift`、`pilot identity drift` 沒有結果,`pilot access health` 回報 `unknown`。修法(兩個 task 完全相同,HBAC 有同一個缺陷):argv 加 `--sizelimit=0 --timelimit=0`;`failed_when` 只在「rc 非 0,而且不是 rc 恰好 1、stdout 有獨立一行 `Number of entries returned 0`、stderr 沒有 `ipa: ERROR`」時失敗,或 stderr 有 `Search result has been truncated`(截斷是 rc 0 加警告)時失敗;`LC_ALL: C` 沿用;task 名稱沒改(`probe_failure.go` 的 `probeTaskNames` 與 `TestProbeTaskNamesCoverThePlaybook` 不變),Go 端(`drift.go`)不需改動。同類掃描(§5.10,`git grep` `playbooks/**` 的 `ipa <x>-find` 共 16 個 task,另有 `ipa help` 形式不算):已正確分類的 5 個(`user-find --disabled`、兩個 `service-find`、decommission 的 HBAC 與 sudo 查詢)不動;本次修正 2 個;其餘 9 個列入 allowlist 並附理由(其中 `freeipa-dns-apply.yml` 的 dnsrecord-find 已由 #151 追蹤,`pilot-access-directory-apply.yml` Step 9 的 hostgroup-find 在沒有符合時以 rc 1 讓 apply 失敗、`pilot-access-gateway-apply.yml` Step 3b/3d 的 hostgroup-find 以 `failed_when: false` 把錯誤讀成「沒有殘留成員」、drift probe 的 `*-show` loop 以 `failed_when: false` 把讀取錯誤讀成「不存在」,這三個是 separate-defect,follow-up 是 kjelly/pilot#623(Step 9,未實機確認)、#624(Step 3b/3d)、#625(`*-show` loop))。守衛(`recurrence_risk` yes):§4.5 第 25 點的 `internal/spec/ipa_find_zero_result_regression_test.go::TestRegression_IPAFindTasksClassifyZeroResults`(`TestIPAFindZeroResultLintFires` 20 個 YAML 寫法的觸發與通過案例、`TestIPAFindZeroResultRatchetFires` 的新增、過期與無理由三種 ratchet 狀況)。`guard.negative_control`:在 base `635ed3ce` 的 `git archive` 唯讀複本放入這個測試檔,它剛好指名 `List live HBAC rule names` 與 `List live sudo rule names` 兩個 task,沒有別的。回歸測試(`internal/accessgrants/drift_probe_ipa_find_test.go`,`make identity-secret-test` 以 `TestRegression_IdentitySecretDriftProbe*` 的既有 `-run` 樣式納入,不需要改 Makefile):真實 `ansible-playbook` 跑 production 的 probe,假 `ipa` 只回答兩個 find 的確切 argv、其他呼叫 exit 99,回答一律是 FreeIPA 4.13.4 的真實擷取(`internal/spec/testdata/freeipa-ipa-cli/` 與 `internal/identityreconcile/testdata/hbacrule-find-all-raw.txt`),斷言解析後的 `LiveState`、drift 報告與 health,不是文字:空 sudo 清單(擷取 `sudorule-find-no-rules`)讓 `DriftProbe`、`DriftOnce`、`EvaluateHealth` 都成功、`LiveSudoNames` 是空陣列不是 null、HBAC 清單照常列出四個名稱;錯誤矩陣對 HBAC 與 sudo 兩個 task 各五種答案(真實的沒有 ticket 擷取、footer 在 stdout 但 rc 2、rc 1 但 footer 只在 stderr、真實的截斷擷取、footer 加 `ipa: ERROR`)都讓 probe 失敗、錯誤指名該 task、`access health` 是 `unknown` 且不可達。突變驗證(暫時改 playbook 後還原,`git diff` 只剩預期的修改):拿掉兩個 `failed_when`(空 sudo 清單與兩個截斷案例失敗)、改成 `failed_when: false`(十個矩陣案例全失敗)、拿掉 `rc == 1`(兩個 rc 2 案例失敗)、footer 也在 stderr 搜尋(兩個 footer 在 stderr 的案例失敗)、拿掉截斷子句(兩個截斷案例失敗)、拿掉 `ipa: ERROR` 檢查(兩個 footer 加 `ipa: ERROR` 案例失敗)、HBAC task 沒有 `failed_when`(截斷案例與空 HBAC 清單案例抓到)、sudo task 沒有 `failed_when`(空 sudo 清單與截斷案例抓到);這兩種漏改另由靜態守衛抓到。**真實擷取**:`hbacrule-find-no-rules`(rc 1、stdout 有 footer、stderr 空;帶一個沒有任何規則包含的 criteria,probe 本身不帶 criteria,但沒有符合時的回答形狀相同)與 `sudorule-find-raw-some`(`--raw --sizelimit=0 --timelimit=0` 在有一條 sudo rule 的 realm,rc 0、`cn:` 行)擷取自 FreeIPA 4.13.4 / AlmaLinux 9.8 的拋棄式 vm-target(以該主機的 host keytab 唯讀查詢,沒有改動 realm),測試因此改名為 `TestRegression_IdentitySecretDriftProbeAcceptsAnEmptyHBACListing` 與 `TestRegression_IdentitySecretDriftProbeListsANonEmptySudoRawListing`。**未涵蓋**:HBAC 的非空清單用的是 `--all --raw` 的真實擷取(probe 不帶 `--all`,但解析的 `cn:` 行相同);截斷時 Ansible 的失敗訊息只指名 task、沒有說明是截斷;不帶 criteria 的 HBAC 零筆在實機上跑過(evidence arm E,輸出與擷取的形狀相同),但沒有另存成 fixture,fixture 是帶 criteria 的零筆;target 實跑的涵蓋與未涵蓋範圍只以 `docs/evidence/freeipa-access-drift-probe/issue-75.md`為準(本列不寫 commit)。 | pilot |
| 2026-12-18 | v1.116 | issue #575、PR #611(class `hardcoded-transport-security`):`prometheus-apply.yml`(Sidecar)與 `thanos-query-apply.yml`(Store、Compactor)把 objstore.yml 的 `insecure` 寫死為 `true`,無法連只提供 TLS 的 S3,也沒有信任私有 CA 的方法。新增 `thanos_s3_insecure`(預設 `true`,行為與以前相同)與 `thanos_s3_ca_file`,兩個角色的閘門與渲染逐字相同(contract、example group_vars、閘門、CA 目錄掛載);限制與操作說明見 `docs/verification/prometheus.md` v1.18、`thanos-query.md` v1.6 與兩份 example。**閘門**(全部 `always`、在任何變更之前,訊息列出主機與路徑):`thanos_s3_insecure` 只接受 `true/false/yes/no/on/off/1/0` 或不設(空字串、null、拼錯的值原本被 `| bool` 默默當成 `false`,把明文站台悄悄改成 TLS;寫法比照 `restic-backup-apply.yml` 的 `restic_backup_timer_enabled`);`thanos_s3_ca_file` 需要 `thanos_s3_insecure: false`;CA 以 `stat follow: true` 判斷(EL9 系統 bundle 是 symlink,Thanos 與 `copy remote_src` 也都跟隨),必須是非空一般檔案,且 `grep` 得到 `-----BEGIN CERTIFICATE-----`(DER 與亂碼要在這裡被拒,否則 Thanos 在容器啟動後才以 `unable to use specified CA cert` 失敗);`--check` 預覽時「檔案尚不存在」只印說明並略過(`/etc/ipa/ca.crt` 要等 site.yml 中先跑的 freeipa-client 真正執行才存在,§4.0 round 13 同類:全新主機的預覽),存在卻不合格仍失敗,真正執行一律 fail closed(指向不存在檔案的 symlink 在預覽也視為尚未存在)。**重啟語意**:Thanos 只在啟動時讀 `ca_file`(以 thanosio/thanos:v0.36.1 實測:目錄裡的檔案換掉後,執行中的程序仍用舊 CA,重啟後才生效),而 `tasks/container-file-mount-drift.yml` 跳過目錄掛載,PR 原本以目錄掛載 CA、註解卻說它沒有 inode 問題,CA 輪替因此不會重啟任何容器;prometheus 與 thanos-query 共用 `thanos_config_dir`,同機兩角色時第一支 playbook 已複製新 CA,第二支的 `copy` 回報 ok,Store 與 Compactor 永遠不重啟,而 C9/C8/C14 每次起新程序所以仍然 PASS(§4.5 第 13 點同一類,第二次)。修法:CA 的 sha256 寫成 objstore.yml 的第一行註解 `# pilot: thanos S3 CA sha256 <hex>`(只能是註解,objstore 設定被 Thanos 嚴格解析,多一個欄位就拒絕啟動),objstore.yml 是單檔掛載,drift 檢查涵蓋;沒設 CA 時渲染結果與 #575 之前逐位元相同。**行為變更**:第一次升級套用時,既有 Thanos 容器因新增的 `s3-ca` 掛載被重建一次;不合法的 `thanos_s3_insecure` 現在被拒絕;CA 路徑可以是 symlink。**同類掃描**(§5.10;`playbooks/apply/**` 所有 `docker_container` 的唯讀目錄掛載):9 處(8 個登記項目),新增全 repo lint `TestRegression_DirectoryBindMountsDeclareHowTheirContentRestarts`(`internal/spec/directory_bind_mount_regression_test.go`):每個唯讀目錄掛載必須登記在 `readOnlyDirMountAllowlist`,寫明內容改變如何生效並指向存在的測試;登記表過期或數量不符都失敗,`TestDirectoryBindMountLintFires`/`...AllowlistChecksFire` 以真實 YAML 寫法給觸發與通過案例。9 處:本 PR 的 3 處(指紋在 objstore.yml,對應測試名寫在登記表)、Prometheus 的 file_sd 目標目錄與 basic-auth 密碼目錄(程式自己重讀,不需重啟)、Promtail 的兩個 log 目錄(資料,不是設定)、**Grafana 的兩個 provisioning 目錄**(`dashboard-apply.yml`:Grafana 的 provisioning 是否只在開機時讀、restart 條件只看 render 是否 changed:**尚未實測**,同型缺口的嫌疑,**不在這個 PR 修**,追蹤在 kjelly/pilot#631)。**測試**(真實 `ansible-playbook` 執行兩支 playbook 真正的 gate、install、render task;憑證在測試執行時於暫存目錄產生,不進 repo):`internal/spec/thanos_objstore_tls_ca_regression_test.go`——閘門矩陣(11 種 CA 形式 × 兩個 playbook × 真實/`--check`)、`...CAAbsentIsOnlyAPreviewMatter`、布林矩陣(接受 14 種、拒絕 9 種)、symlink 安裝成一般檔案、沒設 CA 與 #575 之前逐位元相同、兩個 CA 只差指紋一行且兩支 playbook 渲染相同、同機兩角色輪替後 objstore.yml 必須改變,以及 `TestRegression_ThanosCARotationRestartsTheContainerAfterASkippedRun`(真實 Docker 與 thanosio/thanos:v0.36.1:跳過容器 task 的那次 run 輪替 CA,下一次完整 run 重啟 Compactor,CA 沒變則不重啟)。**負向對照**(`git archive 8c819acb` 複本放入新測試):上述除「沒設 CA 與以前相同」(對照組,本來就通過)外全部因行為失敗。突變驗證列在 PR 說明。**未涵蓋**:兩個角色的值跨主機是否一致沒有檢查(#615);容器內解析端點名稱依賴 Docker 繼承主機 resolver,只在 vm-target 的主要演練驗證,沒有針對 resolver 是 127.0.0.53 的主機單獨驗證;`ca_file` 輪替以外的 TLS 設定(`server_name`、client cert)不支援;Grafana 同型缺口見上。實跑狀態以 `docs/evidence/thanos-s3-tls/LATEST.md` 為準(本列不寫 commit):對全新 vm-target 的主鏈 L1、L3、L4、L5、L6 通過;手動做過缺 CA 路徑、錯誤 CA、IP 端點、明文 HTTP、同機兩角色 CA 輪替、跳過容器步驟的 run 之後的完整 run 六個失敗 arm,結果、涵蓋與未涵蓋(單一平台、沒有只靠 DNS 解析端點名稱的主機、沒有與變更前程式碼的 VM 對照、跨主機的值不一致 #615)只以該紀錄為準。 | pilot |
| 2026-12-21 | v1.117 | issue #633 第二部分(class `client-text-evaluated-as-template-on-the-controller`;不變量:遠端 MCP edit session 寫進 Ansible 會載入的檔案的自由文字是資料,deploy node 的 Ansible 不當範本評估,合法的值逐 byte 不變):決定 D1–D4 由 Root 先採保守預設,D-a／D-b／D-c／D-d 已由維護者於 PR #638 留言確認(2026-12-21;typed provenance 的 follow-up 是 issue #644,spec §16 第 28 項)。`internal/ansibleliteral` 是唯一決定「這個字串是否可能是範本」(含 `{` 或以 `#` 開頭,是 Ansible `is_possibly_template` 的上位集合,`TestPossiblyTemplateCoversAnsible` 以語料與 fuzz 對真實 Ansible 2.19 與 2.22 證明)與「雙引號純量與 `!unsafe` 字面值怎麼寫」的地方;唯一的 policy 決定點是 `remoteServeOptions`(`LiteralTrust: Client`),寫入端各一個 choke point:hosts.yml 的 `saveHostsWith`(對磁碟上的檔案當基準逐欄位 `ApplyLiteralPolicy`,`Render`/`Generate`/`Parse` 保留每個欄位的標記)、group_vars 的 `SetValueWith`/`SetListWith`、兩個 manifest 的 `encodeManifestEntry` 與 `CreateMinimalDNSManifestWith`;改變的值才依 trust 決定,沒變的值保留原狀態(已存在的 `!unsafe` 在任何模式下 read-modify-write 都保留),寫入檔案已有的相同值不改任何 byte;自動帶值(`autofillCrossRoleHostVars`)以 Client trust 複製,字面值不會被洗回範本。讀 `ansible-inventory --list` 的 pilot 程式把 `{"__ansible_unsafe": s}` 讀成 `s`(`networkcheck`、`sshdial`、`pilot deploy`、preflight、inspect);`pilot deploy` 以 `-e key=value` 把 provider 位址交給 Ansible 時拒絕範本形狀的字面值。守衛(`recurrence_risk` yes,`cmd/pilot/cmd/edit_literal_guard_test.go`):`TestRegression_EveryEditActionParameterIsClassified`(每個 action 的每個字串參數分類為 client-literal/allowlisted/key-position/remote-unreachable/pilot-only/untrusted-consumer,client-literal 要有真實 Ansible 的證明列 `literalRows`,allowlisted 要有 validator 拒絕範本的證明列 `refusalRows`;`TestClassificationCheckFires` 以假 registry 證明會失敗)、`TestRegression_ManagedFilesAreWrittenOnlyByClassifiedWriters`(三個 package 裡每個寫檔的函式要在 `approvedWriters` 分類,不准手刻雙引號跳脫)、`TestRegression_FilesReadWithFromYAMLAreNeverTagged`(掃 `playbooks/**`:`from_yaml` 讀的檔案〔monitoring〕從不標記,`include_vars` 讀的檔案分類為 client-literal 或 roster)。隔離回歸測試以真實 Ansible 對每個 client-literal 參數寫範本(標記檔不得出現),對照組一為本機 policy 同樣的 scenario(標記必須出現)、對照組二為同樣的檔案拿掉標記(標記必須出現);另有合法值矩陣、標記的 round trip 與 session 內 apply 之後的 `pilot_diagnose_*`。`guard.negative_control`:28 個突變各自讓指定的測試失敗(列在 PR 說明)。**實測發現**:(1) `create_dns_manifest` 的 domain、realm、server 原本由另一個寫入器寫出、沒有經過任何 policy,測試第一次跑就抓到,已改經同一個 policy;(2) `internal/inventory` 的 roster 寫入守衛 `TestRegression_RosterWritersLockCanonicalTarget` 以函式名稱登記例外,改名後要同步。**獨立 review(對 `d3557493`,BLOCKED,三個 P2,以真實 Ansible 2.19.2 與 2.22.1 的標記檔重現)的修正**:(F1)key 位置(主機名稱、extra var／annotation key、role 名稱、group_vars 檔名)是不加引號的 YAML key,標記保護不了:`add_extra_var` 的 Key `adv_x: "{{ lookup('pipe','touch M') }}" #` 讓 hosts.yml 與 `inventory.yml` 出現沒有標記的範本。改成嚴格白名單,兩層各自檢查(`internal/ansibleliteral/names.go` 的 `CheckHostName`／`CheckVarName`／`CheckKey`／`CheckRoleName`／`CheckFileName`:registry 與 TUI 的 validator,以及寫入層 `inventory.CheckNames`〔第三輪改為 `CheckStructure` 加 YAML 安全的 `EncodeKey`,見下〕,由 `Render`、`Generate` 呼叫,`HostVarsFileName` 擋 host_vars 路徑),固定訊息不重複輸入,合法名稱逐 byte 不變;(F2)`resolveGroupHost`、`parseGroupHostFromInventoryList`、`promptAutoHostVar`、全站精靈、`completeDependencyBindingVars` 把 `!unsafe` 字面值取出再交給 `-e key=value`(洗回範本),現在經 `ansibleliteral.VarForEvaluation` 的 choke point,範本形狀的字面值是 `RefusedLiteral`(指名主機與欄位,不印值);(F4)`AutoFillFreeIPAClientRosterHosts` 把字面值寫進 roster 的 `ip_address`(`include_vars` 評估),改經 `Host.AnsibleHostForEvaluation`,roster 不被寫,`autoFillFreeIPAClientHostsIntoRoster` 不再把拒絕當成「警告後繼續」。F2 與 F4 是同一類(§5.10):`hostValueReaders`(`cmd/pilot/cmd/host_value_readers_guard_test.go::TestRegression_EveryReaderOfAHostValueIsClassified`)把 `cmd/` 與 `internal/` 每個讀 host 值的函式(由測試從原始碼推導的集合,不在這裡寫總數;觸發是值的來源原語:Host 欄位與 `Extra`／`Annotations`／`Vars`、`groupvars` 的 `Entries()`、`networkcheck.HostVar`、解碼 workspace 檔案的函式)分類為 evaluated-sink／validated／re-literal／edit-session／model／choke-point／fail-closed／display／dial／path／lint／snapshot／names-only／not-a-value,未分類、過期、或宣稱 evaluated-sink 卻沒呼叫 choke point 都失敗(`TestHostValueReaderGuardFires` 自測)。同一輪另修 merge key:`<<: *common` 原本只帶值不帶標記(review 重現:`x-common: &common {ansible_user: !unsafe "{{ u }}"}` 經 Render／Generate 變成活的範本),`literalBits` 現在沿用 YAML 解碼器的 merge 與 alias 語意讀標記(`TestLiteralTagSurvivesAMergeKey` 與真實 Ansible 的 `TestRegression_ATaggedValueSharedByAMergeKeyIsNotEvaluatedAfterTheInventoryIsRegenerated`,對照組為拿掉標記)。**仍不在這次修正內(如實,見 spec §16 第 28 項)**:client 產生的 snapshot、連線變數本身的語意(ProxyCommand)、`value_env`;`changes --into` 的 diff 會顯示 `!unsafe`,審核者拿掉標記就是授權那個範本;舊版 pilot image 產生 `inventory.yml` 時會丟掉標記。已合併 main 3f46fe18(它帶進 v1.115 與 v1.116),本列因此是 v1.117。 | 第三輪(review of b640cd2c;Root 決定 D-a:不做 typed provenance 重構(follow-up 是 issue #644),修 sink 並把守衛擴到來源原語;D-b:不改 pilot 為操作者的值建 `-e` 的方式;D-d:推導自別的檔案、範本形狀的 domain 一律拒絕;三者與 D-c 已由維護者於 PR #638 留言確認):`pilot host decommission` 把 `ipa_client_fqdn` 與 `freeipa_roster_file` 的 raw 文字洗進 provider 的 `-e`,改經 `Host.ExtraForEvaluation`(字面值 `RefusedLiteral`,`RosterPathFor` 回傳 error,不略過換成別台主機的值),明確的 `ipa_client_fqdn` 要是 canonical FQDN(provider 在 Plan／Execute／查詢入口再檢查);`nfsBootstrapDomain` 以 `yaml.Unmarshal` 讀 `group_vars/freeipa.yml` 丟掉標記,改成保留標記的 `inventory.FreeIPADomain`(`ansibleliteral.CanonicalDomain`／`CanonicalFQDN` 是 DNS 名稱的唯一定義,decommission provider 共用),`RosterHostFQDN` 回傳 error,NFS stub、roster autofill、TUI、completeness 全部傳播拒絕,拒絕時 roster 的 bytes 不變、不留 lock;名稱分兩層(D-c):entry 層(action／MCP／TUI)對新名稱維持嚴格白名單,寫入層(`Render`／`Generate`／host_vars 骨架)用 `ansibleliteral.EncodeKey` 讓舊名稱(`fe80::1`、`web@1`、`web 1`、`資料庫1`)仍可寫(單純名稱逐 byte 不變),只拒絕結構上寫不出的輸入與範本形狀,`inventory lint` 對 Ansible 會讀錯的名稱(glob、範圍、`host:port`)報 error、其餘 warning 附修法,decommission 能 finalize 並移除舊名稱的主機,`host_vars` 找不到或移不掉時 plan 與 receipt 有 warning。守衛(`TestRegression_EveryReaderOfAHostValueIsClassified` 擴充):來源原語觸發、新增 `validated` 類、機械檢查「宣稱不交出值卻拼 `-e`／呼叫會交給 Ansible 的函式」、「宣稱 fail-closed 卻讀 raw」、「path 類回傳 raw 字串沒有說明」;在 b640cd2c 的 `git archive` 複本上指名 `nfsBootstrapDomain`、`FreeIPADomain`、`buildHostDecommissionProviders`、`rosterPathFor`;`completeDependencyBindingVars` 以真實 `ansible-inventory` 經 `prepareReconcileExecutionPlan` 鎖住(第二個迴圈的 error 回傳是等價變異:第一個迴圈已涵蓋同一組 contract);`networkcheck.HostVar` 的文字只供顯示與 pilot 自己撥號。**不涵蓋**:typed provenance、`-e` JSON 的 `__ansible_unsafe` 寫法(D-b 不採用)、由 `freeipa_roster_file`／`*_manifest_file` 指到的從未標記的檔案(例如 monitoring)、連線變數與 ProxyCommand、snapshot(規格 §16 #5)、`value_env`、審核者把標記拿掉、舊 image 丟標記;經呼叫鏈間接交出 host 值的函式,掃描只看函式本身。行為變更:範本形狀的名稱在寫入層被拒絕、error 類舊名稱由 lint 與 `Generate` 明確拒絕、decommission 拒絕非 canonical 的明確 `ipa_client_fqdn`、操作者未標記的範本形狀 `freeipa_domain` 不再被默默寫進 roster 名稱(`validated` 的 DNS 名稱檢查拒絕)。
| 2026-12-28 | v1.118 | issue #457 第 1、5 項(Refs;class `unpinned-network-build-input`:CI 與 delivery image 在每次執行時從網路以名稱解析建置輸入,版本會浮動,來源一壞所有 job 一起失敗)。起因:ci.yml 的四個 job(`test`、`test-ansible-22`、`playbook-lint`、`mcp-remote`)、`detection-engine-rollback.yml` 與 `images/Dockerfile.pilot-cli` 都以名稱 `ansible-galaxy collection install` 從 galaxy.ansible.com 裝 collections;該服務回 503 數小時時它們全部失敗。重試與快取救不了 outage,所以換來源。修法:`images/ansible-collections.lock` 記錄每個 collection 的 release 與 git commit(ansible.posix 2.2.2、community.docker 5.4.2、community.postgresql 5.1.5、community.general 14.1.0,以及 community.docker 與 community.general 共同的依賴 community.library_inventory_filtering_v1 1.1.5;與最近一次綠燈 CI 和已發佈 image 解析到的版本相同,commit 以 `git ls-remote` 對 tag 核對過),`scripts/install-ansible-collections.sh` 是唯一的安裝程式(驗證整份 lock 才呼叫 ansible-galaxy、`--offline`、不用 `--no-deps`、最多 3 次、每次 `timeout --kill-after=30s 180s` 與獨立的 `ANSIBLE_HOME`、結束後以 `MANIFEST.json` 驗證目的地剛好是 lock 的集合與版本),ci.yml 四個步驟、rollback workflow 與 Dockerfile(`COPY` lock 與 script 後對複本執行,獨立的 RUN)都呼叫它,不加 `actions/cache`。**行為變更**:collections 改由 git commit 建出,與 Galaxy 的 tarball 逐檔比對(以已發佈 image 的 Galaxy 層為準:每個檔案的 sha256 與權限)相同,只有 `FILES.json`、`MANIFEST.json` 與 `*.info/GALAXY.yml` 目錄不同;image build 與 CI 現在依賴 github.com 而不是 galaxy.ansible.com;`playbook-lint` 的 collections 從 home 的預設路徑改到 `/usr/share/ansible/collections`,rollback workflow 會裝完整的 lock 而不只是 ansible.posix。同類掃描(§5.10,`git grep` `ansible-galaxy`,範圍 `.github`、`images`、`scripts`、Makefile、文件):7 處 install 指令,改 6 處(ci.yml 4、rollback workflow 1、`Dockerfile.pilot-cli` 1),`images/evidence-controller/Dockerfile` 那一處是離線安裝 sha256 釘住的 tarball,列為有理由的例外;文件只有 `docs/runbooks/freeipa-dns-client.md` 一句過時的做法,已更正。守衛(`recurrence_risk` yes,§5.7 新列,`cmd/pilot/cmd/ansible_collections_installer_test.go`):全 repo 掃描 `.github`、`images`、`scripts`、Makefile 裡任何 installer 以外的 `ansible-galaxy … install` 都失敗(例外只有上述一行,過期的例外也失敗);判斷的是 class,不是幾種寫法:程式名稱之後、`role` 之前出現 `install` 這個字就算,所以包在 `sudo bash -c '…'`、`$(…)`、絕對路徑、加引號的程式名稱、Dockerfile 的 exec 形式,或在子指令之前帶值的 option 之後都找得到,`ansible-galaxy collection list` 與 `role install` 不算(第一版只認前面是空白的 `ansible-galaxy [options] collection install`,審查時發現漏掉 `bash -c` 與絕對路徑,基底版本的守衛反而抓得到;不看的是執行時才組出來的程式名稱與沒有 backslash 的跨行指令);lock 的每個欄位(40 位 commit、`https://github.com/ansible-collections/` 的 URL、每個 collection 一次、必要的 collection 都在)與 CI、Dockerfile、rollback workflow 各自的呼叫;原有的 ansible-core pin、`if:`、順序、`continue-on-error`、`env: PATH` 檢查改為也涵蓋 installer 步驟,原本 `-p` 與 image 相同的檢查改成 installer 的 lock 與目的地;installer 的最壞時間(`MAX_ATTEMPTS × (ATTEMPT_TIMEOUT + KILL_AFTER)` 加上間隔,目前 690 秒)加 3 分鐘餘裕必須在每個呼叫它的 job 的 `timeout-minutes` 之內(`TestInstallerWorstCaseFitsEveryJobBudget`;最小的是 `playbook-lint` 的 15 分鐘,14.5 分鐘,幾乎沒有餘裕:再加一次嘗試或延長任一個常數都要同時調整 job 預算)。負向對照:在 `git archive 8f9ec62c` 的複本放入這些測試,掃描指名 ci.yml 以名稱安裝、Dockerfile 與四個 job 都沒有 installer 呼叫;installer 的測試(`ansible_collections_installer_script_test.go`)以 PATH 上的替身與 `internal/execfile` 寫入的假 `ansible-galaxy`、`timeout`、`sleep` 驗證行為,另有以本機 git repository 與真的 `ansible-galaxy` 2.19 與 2.22 的測試證明缺依賴會失敗並被指名、只存在於預設 collections 路徑的依賴不算(這只在單獨安裝 ansible-core 時成立:社群 `ansible` 套件在 site-packages 內附 collections,那個目錄不受 `ANSIBLE_COLLECTIONS_PATH` 影響,仍會滿足 lock 漏列的依賴,installer 的安裝後檢查只讀目的地所以看不到;CI 與 image 只裝 ansible-core,在 ansible 12.0.0 與 ansible-core 2.19.2 實測);對 script 的 16 個突變(加 `--no-deps`、拿掉驗證、拿掉路徑隔離、不重試或無上限重試、拿掉 time limit 等)各被至少一個測試殺掉。**沒有涵蓋**:`images/evidence-controller/Dockerfile` 仍以 `ADD --checksum=sha256:…` 從 galaxy.ansible.com 下載 ansible.posix 2.1.0 的 tarball(內容釘住,下載仍依賴 Galaxy);pip 輸入沒有完整 pin(`ansible-core` 只釘 series,`pyyaml`、`requests`、`ansible-lint`、`docker`、`psycopg2-binary` 不釘);`ansible-lint` 沒有 pin;github.com 本身不可用時仍會失敗(沒有鏡像);lock 的 commit 是否真的是 release tag 只在更新 lock 時以人工核對,CI 只驗證安裝後的 `MANIFEST.json` 版本;180 秒的單次上限在慢網路上是否夠沒有量測;其餘 Issue 項目 2、3、4、6、7 不在這個變更,其中 3 與 4 只被碰到一部分:`playbook-lint` 的 collections 從 home 的預設路徑搬到系統路徑,rollback workflow 的 installer 呼叫有守衛,但它精確的 `ansible-core==2.19.2` pin 與永遠不會失敗的 ansible-doc 檢查沒有動;installer 的 `timeout --kill-after` 在 uutils 的 `timeout` 上不會對整個 process group 送 SIGKILL(逾時被殺的 `ansible-galaxy` 可能留下 git 子行程),在 CRLF 的 checkout 上 lock 的每一行都帶 `\r`,installer 以結束碼 2 拒絕(沒有處理,也沒有測試涵蓋 uutils)。**不宣稱**:CI 結果、image 在 CI 上的實際建置(完整的 `images/Dockerfile.pilot-cli` 已在本機於 galaxy.ansible.com 回 503 的期間建置成功:image 內 59 個 playbook 通過 syntax-check,JSON callback 在獨立的 `ANSIBLE_HOME` 下載入)。 | pilot |
| 2026-12-28 | v1.119 | issue #660:host-firewall 由 contract 與 inventory 自動產生最低必要放行(`auto-<元件>.<endpoint>` 規則,與操作者政策取聯集),並改為 `pilot reconcile --component host-firewall` 的元件(`pilot deploy` 沒有這個入口,仍不在 `site.yml`;§4.3.1 與 `siteYMLStandaloneComponents` 的理由同步)。contract 新增 `endpoints[].portVar`、`endpoints[].audience`、`connects`,流量表 `playbooks/apply/files/host-firewall-flows.json` 由 `internal/hostfirewall` 產生並有 golden 測試;新增全 repo 守衛(發布的 container port、原生 listener、跨 role 的 group 讀取、port 變數與 playbook 預設值一致)與自測,細節與限制見 `docs/verification/host-firewall.md` v1.1 §1.8。merge gate P1(class:apply playbook 建立的 listener 或跨主機連線沒有宣告,而 criterion 2 的守衛看不到):`pam-oidc-sshd` 的 keycloak-ssh-monitor 監聽 0.0.0.0:7291,Keycloak 以 backchannel logout 回呼,沒有 contract 宣告,只有管理 SSH 的政策會把回呼擋掉。根因是守衛只掃 `docker_container` 的 `ports`(看不到原生 listener)、只讀 `.yml`(不讀 template)、`fileNumbers` 不認 `"7291"` 這種數字字串、`coveredRoles` 把任何依賴(含 `sameHosts`/`planOnly`)當成已宣告的網路連線。修正:新增原生 listener 守衛(`internal/hostfirewall/listeners_test.go`,見 §5.7 表),`coveredRoles` 只算 providerEndpoint 依賴、binding 與 `connects`,`fileNumbers` 認數字字串;宣告 `pam-oidc-sshd` 的 `backchannelLogout`(tcp 7291,`audience: peers`,沒有 `portVar`:`kc_monitor_port` 是 play 變數,不是 inventory 輸入)與 keycloak 的 `connects`(不是依賴:pam-oidc-sshd 已依賴 keycloak,反向依賴會成為部署順序的環)。同一輪掃描找到並宣告三條主機對主機的 ssh:Directory 到 Gateway(`pilot-access-gateway.ssh` 改 `peers-and-users`)、login-probe 到 freeipa-client(新增 `freeipa-client.ssh`)、Gateway 到 pilot-access-target-policy 的 transport(`pilot-access-target-policy.ssh` 改 `peers-and-users`)。掃描結果:原生 listener 只有 7291 沒有宣告;allowlist 兩個檔案共四個 key(internal-endpoint 的 nginx template 的 tcp/80 與 tcp/443,擁有者與宣告者不同且給人連;log-server 外部設備 syslog 的 tcp 與 udp 埠,操作者政策);group 讀取新增兩處:login-probe 讀 freeipa-client(已宣告)、freeipa-ca-trust 讀 freeipa-server(allowlist:controller 側的 `delegate_to`)。沒有改:`kc_monitor_port` 不是 inventory 輸入、keycloak-ssh-monitor 服務仍不由 apply playbook 啟用,也沒有跟隨 `-e kc_monitor_port`、`login_probe_target_group`、`login_probe_ssh_port` 的覆寫(要寫政策規則);外部的 Keycloak(不在 inventory)要寫政策規則。政策檔在 `present` 時必填,政策可以只有一條 `to: [any]` 的管理 SSH 規則。套用前每台目標主機先通過唯讀檢查(playbook 的第一個 play 是 `any_errors_fatal`,第二個 play 的 gate 再確認一次,以每台主機自己的紀錄加兩個清單長度判斷,不隨主機數平方成長),任何一台拒絕或連不上就沒有主機被變更,`state: absent` 也一樣;`rollback_seconds` 範圍與「上一次的變更已確認」也在這組檢查裡(helper 的 `check_change_allowed`,`apply` 自己沒有拒絕,`TestRegression` 以語法樹鎖住)。`peers-and-users` 的 endpoint 只有自動規則放行時,計畫以 `notes` 註記「只有元件連得到、沒有規則讓人連」,不是警告也不失敗。實跑狀態以 `docs/evidence/host-firewall/LATEST.md` 為準。 **merge gate 第三輪(P2-A、P2-B,class `derived-allow-broader-than-the-connection` 與 `explicit-invalid-input-read-as-unset`)**:(1) 自動規則的來源只含真的會連線的主機。contract 新增 `firewall` 區塊(`scope` 為 `role`、`operator`、`group-input`、`login-probe-targets`;`when` 條件的 operator 為 equals、notEquals、empty、nonEmpty,`unsetWhen` 為 `undefined` 或 `empty`,沒設的值就是 playbook 自己的預設),流量表 schema 升到 2;login-probe 到目標的 tcp/22 依 `login_probe_targets`、`login_probe_target_group`、`login_probe_exclude_targets`、`login_probe_ssh_port`、`freeipa_domain`、`login_probe_host` 精確計算,算不出對應 inventory 主機的項目不產生規則並在每台主機的預覽警告(不再開給整個 freeipa-client group);Gateway 到 transport target 的 tcp/22 撤回,scope 為 `operator`,預覽指名缺的規則;tcp 7291 維持 role 對 role(維護者決定,已知殘留見 `docs/verification/host-firewall.md` §1.8)。同輪另收窄 agent-controller webhook、Prometheus 對 host-monitoring 與 dcgm-exporter、dns 對 freeipa-dns-client、freeipa-client 對 replica、log-server 的 syslog 與 RELP、DNS endpoint、session store ingest、Prometheus sidecar,與 freeipa-dns-client 只連 freeipa-server 的 DNS endpoint(表見 verification §1.8 變更紀錄)。(2) 明確但不合法的輸入一律拒絕並指名,不當成沒設:`host_firewall_source_address`、`ansible_host`、port 變數、條件輸入、`host_firewall_rollback_seconds`、`host_firewall_allow_ufw`(`false`、`0`、清單、前後空白);template 與 playbook 對 inventory 的值只測 `is defined`,由 helper 驗證(`TestRegression_HostFirewallRequestPassesInventoryValuesRaw` 鎖住 `default`、`bool`、`int`、`or`,`TestRegression_HostFirewallExplicitInvalidInputsAreRefusedNotReplaced` 以真實 playbook、template、helper 驗證矩陣)。守衛:`internal/hostfirewall` 的 `TestRegression_EveryFlowHasAnExactScopeOrADecision`(每個 flow 要嘛有 firewall 區塊、provider 是 exactly-one,要嘛在 `roleScopeDecisions` 附理由,另鎖「綁定有清單輸入就要有 `when`」與「`*_targets`、`*_target_group`、`*_store_group` 輸入要被 firewall 區塊讀」)、`TestRegression_FirewallUnsetValuesMatchThePlaybooks`(條件的未設值與模式對 playbook 的 `default(x)` 或 `default(x, true)` 文字)、`internal/spec` 的 `TestRegression_FirewallLoginProbeSelectionMatchesTheProbe`(跑真實 login-probe 的 task 與真實 template、helper,逐案比對選到的主機與 port)。未涵蓋:`docs/verification/host-firewall.md` §1.8「不涵蓋」列出的指到 inventory 以外的連線、外部 S3、多台 NFS 或 session store 的每台都放行、dns tier 超過三台、primary 到 replica 的 389、88、464、80、443、消費者 playbook 自己對不合法值的 `default | int` 轉型。實跑狀態以 `docs/evidence/host-firewall/LATEST.md` 為準。 | pilot |
