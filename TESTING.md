# Pilot 測試指南

> 目的：把 pilot 的測試流程記錄成**可重現**的步驟，
> 給未來的自己、CI runner、AI agent 直接照著跑。
>
> （2026-07-17 起退役的是 pilot **runtime 內建**的 LLM agent 面；目前仍以
> Codex/Claude 這類外部 coding agent 依需求撰寫 spec、apply playbook 與測試，
> 再由本文件的確定性流程驗證。舊的 sandbox/docker-exec smoke 流程見 git
> history。）

---

## 0. Repository layout & version control policy

pilot is a generic tool repo. The split between "code in git" and "state on disk" matters:

| Path                          | In git? | Why                                        |
|-------------------------------|---------|--------------------------------------------|
| `docs/verification/*.md`      | yes     | Coding agent 起草、reviewer 確認的 acceptance contract |
| `playbooks/apply/*-apply.yml` | yes     | Coding agent 依已確認 spec 直接撰寫並 peer-review；不是 generator 產物（lockout safety net lives here） |
| `playbooks/verify/*.yml`      | yes     | **Deprecated 2026-07-17** (see its README.md): kept for reference only; do not regenerate or run — acceptance is `pilot verify <spec.md>` |
| `playbooks/generated/*.yml`   | **no**  | Ad-hoc `pilot spec --generate` output (the no-path default); local only |
| `.verification/*.md`         | **no**  | One file per `pilot verify` run; local evidence only |
| `~/.local/share/pilot/history.db` | **no** | SQLite: spec_checkpoints (verify verdicts per spec row) |
| `inventory*.yaml`             | **no**  | Local exec artifact; regenerate via `pilot inventory generate` |
| `*.ndjson`                    | **no**  | Raw verifier output (also covered by `.verification/`) |

The pattern: **specs and playbooks in git, execution state in SQLite, evidence on local disk.**
SQLite only stores *paths and IDs* (e.g. `spec_checkpoints.spec_path = "docs/verification/X.md"`),
never spec content. This way `git clone` + a DB restore is enough to bootstrap any machine.

To wipe all local state without touching git:

```bash
rm -rf .verification/ ~/.local/share/pilot/history.db
```

---

## 1. 測試分層

```bash
# L1 — 完整 Go 單元/整合測試入口（完整套件交給 CI；本地範圍見 §3）
make test

# L2 — 靜態分析
go vet ./...

# L3 — playbook 語法 + lint + 重複 YAML key 檢查（不需要 VM）
make playbook-lint

# L4 — 真實環境端到端：拋棄式 KVM VM 上跑 apply → verify → 冪等
go run ./cmd/pilot vm-target test --name <vm> \
    --playbook playbooks/apply/<x>-apply.yml \
    --spec docs/verification/<x>.md \
    -- -e target_group=all
```

- **TUI 測試**：`edit`/`deploy` 的 Bubble Tea 流程有三層——model 單元測試、
  teatest 整合測試、真實 binary PTY E2E。PTY 測試自行為 subprocess 設定
  `CI=1`，完整測試入口保留呼叫者的環境。
- **完整 normal + race**：`make test-all` 依序執行兩份完整測試，即使帶 `-j`
  也不會重疊；normal 失敗會立即停止。請勿另外同時啟動完整測試或其他大量
  Ansible 測試，以免 subprocess 與 CPU 互相爭用耗盡每套測試的時間預算。
  這個完整入口會清除 `GO_TEST_RUN_REGEX`、`GO_TEST_REPORT_DIR`、`GO_TEST_JSON`
  與 `CI_SHARD_INDEX` 的選擇範圍，包括透過 recursive Make 繼承的命令列變數；
  其他業務環境與工具可用性維持原狀。GNU Make harness 同時鎖住環境變數與
  命令列變數兩條路徑，避免正常測試全跑、race 卻只跑到某個 shard。
- **時間預算**：`make test` 與 `make test-race` 均使用 `-count=1 -timeout 45m`，
  normal 的預設 10 分鐘不足以完成安裝了 Ansible 的本機整合測試；`internal/spec`
  已長到超過原本的 30 分鐘上限（本機約 29.3 分鐘、CI runner 上更久），所以兩者
  都放寬到 45 分鐘，CI 的 `Go test` job 預算隨之是 60 分鐘。測試入口保留呼叫者的環境，不更動工具可用性或跳過條件。
- **race detector**：`make test-race` 執行完整 race suite，CI 跑的就是這個 target。
- **Python callback**：`make test-callback`。
- **CI evidence-only 沿用**：同 repo、同 PR、同實際測試的 base parent，且 24 小時內已有完整成功
  workflow 的 ancestor candidate，才可沿用 Go 與 playbook integration 結果。
  raw candidate 到 PR HEAD 的差異只能是 `docs/evidence/**`，兩次 merge tree 的
  差異也只能是 evidence（或空差異）。schema v2 receipt 記錄 frozen `GITHUB_SHA`
  merge、tree、兩個實際 parent 與成功 run 的 attempt；merge 第二個 parent 必須
  等於當次 PR head，checkout 必須等於 frozen merge。PR event 的原始 base 欄位
  不能代替實際 base parent，移動中的 main ref 也不能代替當次測試輸入。
  程式、依賴、workflow 或實際 base 改動都不沿用。舊 schema、缺少 merge object、沒有 receipt、
  artifact 過期、API 失敗或不明狀態就跑完整 CI；不串接沿用結果。快速驗證仍會
  重跑。這代表沿用既有成功結果，不保證浮動 runner／套件來源此刻完全相同。
  PR 的首次完整驗證與 main／release 發布都照常執行。
- **Playbook runtime suites**：alert rules、identity noop、SSH cache、secret 與
  server pool 分別跑在獨立的 matrix jobs；映像發布仍依賴全部驗證成功。
- **MCP server**（`pilot mcp serve`）：`cmd/pilot/cmd/mcp_edit_tools_test.go` /
  `mcp_test.go` 用真的 MCP client（非 mock handler）對編譯出的 `pilot` binary
  跑 capabilities/inspect/plan/apply 全流程,含 workspace revision 前後比對、
  audit artifact（asciicast + scenario/diff metadata）驗證、secret sentinel
  掃描（確認 vault 值從不外洩到 plan/apply 回傳或 audit 紀錄）。手動驗證：
  `go run ./cmd/pilot mcp serve --dir <workspace> --allow-write` 起一個
  stdio server,再用任一 MCP client 送 tool call。

### 1.1 Go CI 分片、權重與結果核對

分片數與 package 契約的唯一設定是
[ci-go-test-shards.json](scripts/ci-go-test-shards.json)：spec/cmd 的 top-level
shard 數是各自的 `shards`，rest 固定一組；`changes` job 由此產生 matrix 與並行
上限，`python3 scripts/ci-go-test-shards.py matrix` 印出目前實際的 matrix。本文件
刻意不寫死目前的數字（寫死的數字會和設定檔分歧）。分片數不是隨意的值：它和
Makefile 的 `go test -timeout` 是同一個決定記在兩個地方，由
`scripts/tests/test_ci_go_test_shards.py::PlannedBudgetTests`（`make
ci-workflow-test`）用真正的 `partition()`、已提交的權重與 Makefile 的 `-timeout`
檢查：每個 spec/cmd group（包含被改回單一 shard 的）最大的 planned shard 不可超過
`-timeout` 的 75%（`scripts/ci-go-test-shards.py` 的 `PLANNED_SHARE_OF_TIMEOUT`，與 Makefile 的 `-timeout` 讀取函式 `go_test_timeout_seconds` 都只定義在那裡）。權重更新後這個測試變紅，代表該增加 `shards`，不是拉長
`-timeout`；失敗訊息用同一個 `partition()`（`min_shards_within_budget`）算出讓最大
planned shard 回到 75% 以內的最小片數 N，並寫明把該 group 的 `shards` 改成 N。
每個 group 的 `shards` 有上限 `MAX_SHARDS_PER_GROUP`（定義在
`scripts/ci-go-test-shards.py`，`load_config` 用它檢查設定檔；rest 固定一組）：每一片
在兩條 ansible lane 各是一個 Go job，所以需要的片數超過上限時，訊息會說「over the
limit」而不是給出更大的數字，這時先處理測試（哪些測試佔了時間、能否拆開或加速），
確實需要時才在該檔明確調高上限。設定檔裡超過上限的 `shards` 會被 `load_config`
拒絕，訊息指向這個常數，`matrix` 也產生不出來。package selector 使用 race build 的
package 清單，新增 package 自動進入 rest。callback、skill、duplicate-key 與 Go fixture
測試都只在唯一的 rest entry 執行。

[ci-go-test-weights.json](scripts/ci-go-test-weights.json) 保存 top-level 測試的
毫秒權重（每個測試取所有來源 run 的中位數）及每個來源 run 的 candidate、run、
toolchain。來源是 main 上 push 或每晚排程觸發、已完成的 `ci.yml` run 的 shard artifacts（一次
採用的 run 數與規則見下節），或乾淨的完整 baseline 報告。LPT 依耗時降序分派，
相同耗時按測試名稱、相同累積耗時按 shard index 決定；沒有權重的測試使用 1,000 ms
預設權重並列在報告，不需要手動補測試名稱。預設權重只是暫時的估計：新增很多或很
慢的測試而沒有更新權重時，最重的測試會集中到同一個 shard，這就是下節的警告與
main 上的檢查要擋的情況。Example 與 Fuzz seeds 隨其 top-level 項目執行。

以下入口已以實際 GNU Make、Python 與 Go fixture 執行；不啟動大型完整套件：

```bash
make ci-workflow-test
make ci-go-runtime-test
python3 scripts/ci-go-test-shards.py matrix
GO_TEST_PACKAGES=./cmd/pilot/cmd GO_TEST_RUN_REGEX='^TestCIGoShardEvidence$' make test-race
```

`GO_TEST_RUN_REGEX` 是本機指定測試的入口，未設定時維持完整 package 行為；明確
設定成空字串會失敗。CI 則依 discovery/manifest 產生 selector，同時混入本機
selector 與 `CI_SHARD_INDEX` 或報告目錄會拒絕。

每個 CI shard 的 artifact 保存原始 Go JSON、stderr、discovery、完整 partition
與摘要，綁定 revision/tree、run/attempt、工具鏈及設定/權重 hash。
`go-test-results` 重新讀取實際事件，驗證所有預定 tests/packages 恰好出現、每項
有成功或合法 skip 結果，並確認同 group 的完整 partition 一致。缺少 artifact、
混用 run、漏測或重複分派都會阻擋 image/receipt。原有強制 Ansible/root 入口仍
依各自契約驗證，合法的 opt-in skip 保留名稱與原因。

每支持一個非預設的 ansible-core series（目前是 2.22，清單只在
`internal/ansible.SupportedSeries`），CI 多一條同矩陣、同 `make test-race` 的 lane
（`test-ansible-22`，artifact 前綴 `go-shard-ansible-22-<attempt>-<shard>`），並有自己的
核對 job `go-test-results-ansible-22`；`image` 與 `ci-results` 都 needs 它們。這條 lane 只在
每晚的排程 run（cron 為 UTC 週日至週四 18:00，即台北時間週一至週五 02:00）、手動觸發（workflow_dispatch）與 release tag 上跑，
不在 PR 也不在 push 到 main 時跑，所以 2.22 的回歸最晚在隔天的排程 run 被發現，release
tag 的 image 一定等它通過。該 lane 不重複
`test` job 與 Ansible 版本無關的 vet、build、live-driver 步驟，權重只在 `test` 量測與強制。
2.22 lane 讓讀 Ansible 輸出的程式碼在被遮蔽（`$REDACTED$`）的輸出下受測，「秘密不外洩」類
測試以 2.19 lane 為權威（2.22 上 Ansible 自己遮蔽，這類測試可能空洞通過）。

#### 沿用同一份輸入的驗證

`changes` job 的 `scripts/ci-validation-reuse.py` 在下列情況沿用先前已完成的驗證，不重跑：

| 觸發 | 沿用的對象 | 跳過 | 仍然執行 |
|---|---|---|---|
| PR | 同一個 PR 先前的完整 run，兩者之間只差 `docs/evidence/**`（`evidence_only`） | 所有重的 job 與 image | `skills` |
| push 到 main | 24 小時內、測過**完全相同 tree** 的 PR run（`tests_reused`） | Go 測試、lint、playbook lint、root、MCP、`skills` 等驗證 job | image 與 promote |
| release tag | 同一個 commit 7 天內成功的 main push run，或測過相同 tree 的 PR run（`tests_reused`） | 同上 | image 與 2.22 lane |
| 每晚排程 | 同一個 commit 7 天內成功的排程 run（`evidence_only`） | 全部 | 無 |

tree 相同代表 `.github/workflows/ci.yml` 也相同，所以被沿用的 run 跑的就是同一份 workflow、
同一份檔案。找不到可沿用的 run、API 失敗或資料核對不過，一律跑完整驗證；
workflow_dispatch 永遠不沿用。push 到 main 沿用時不產生 shard artifacts，權重改由排程 run
（以及沒有沿用的 main push）量測。

任何一個分片失敗（包括只是 runner 環境問題，例如安裝套件、網路或下載失敗），
重跑要用 GitHub 的「Re-run all jobs」（CLI：`gh run rerun <run-id>`，**不要**加
`--failed`），或推新 commit。只重跑失敗的 job、單一分片，或只重跑
`Verify Go shard execution`，會被這個核對依設計拒絕：artifact 名稱是
`go-shard-<attempt>-<shard>`，`go-test-results` 只下載本次 attempt 的，並要求
下載到的資料夾剛好是完整矩陣、每份 report 的 identity（含 `run_attempt`）一致，
所以舊 attempt 通過的分片不會被拿來湊成結果。這個嚴格度是刻意的，它擋的是
image 發佈。被拒絕時，`Verify actual Go execution` 的錯誤會列出缺少的 artifact
資料夾；它之後的診斷步驟（`ci-go-test-shards.py explain-rerun`，只列出本次 run 的
artifact 清單，不下載舊 attempt 的內容，也不會改變驗證結果）若確認每個缺少的
分片都只有較舊 attempt 的 artifact，會用 annotation
`partial rerun: shards … only have attempt N artifacts` 點名這些分片與 attempt，
並指出上述重跑方式。清單不完整、舊 artifact 已過期或從未上傳、或這是 attempt 1
時，只印不下結論的 notice，不會有 error annotation。列出 artifact 清單的 `gh api`
有 60 秒的時間上限（coreutils `timeout`）；取不到清單、逾時，或 `explain-rerun`
自己失敗時，同樣只印說明原因的 notice，這個步驟仍以 exit 0 結束，不會多出第二個
失敗。

#### 權重過期的偵測與更新

權重是一次量測，不會自己更新；沒有權重的測試越多，partition 越偏。為此
`verify-run` 對每個 spec/cmd group 計算 U：該 group 實際 top-level 測試時間中，
排 partition 時沒有已提交權重的測試所佔的比例（只用已驗證的 manifest 與 report，
名稱必須符合 `Test*`/`Example*`/`Fuzz*`，之後才進入 annotation）。

| 位置 | 條件 | 結果 |
|---|---|---|
| `Verify actual Go execution`（所有 push 與 PR） | U 達 10%，或任一沒有權重的測試跑了 120 秒以上 | 印 `::warning title=Go shard weights are stale::`，列出最重的幾個沒有權重的測試；**不改變驗證結果**，exit code 照舊 |
| `Enforce fresh Go shard weights (main only)`（只在 main 上跑了 Go 測試的 push 與每晚排程 run，排在 summary 上傳之後） | 任一 group 的 U 達 15%（精確比較：14.99% 通過，15.0% 失敗） | 該步驟失敗並指名 group 與 U；summary 仍已上傳 |
| `go-weights-alert` job（`Alert on stale Go shard weights`；main 上的 push 與每晚排程 run，排在 `image` 之後） | 任一 group 的 U 達 10%、任一沒有權重的測試跑了 120 秒以上，或以本次 run 自己的實測當權重重排 partition 後，最大的 planned shard 超過 `-timeout` 的 75% | 開一張（或更新同一張）Issue，內容只有本次 run 已驗證的數字與 `Test*` 名稱；條件都不成立就什麼都不寫 |

警告出現在 `Verify actual Go execution` 的 log 裡，綠燈的 run 沒有人會去看，所以 main
上多了一個 `go-weights-alert` job，把同樣的訊號送到有人看的地方：

- 時機與輸入：只在 `kjelly/pilot` 的 main 上、事件是 push 或每晚排程，而且
  `go-test-results` 有跑（`go-test-results` 沒被略過）時執行；沿用 PR 驗證的 push 與
  沿用較早排程 run 的排程 run 沒有 shard artifacts 與 summary，這個 job 整個略過。它
  放在 `image` 之後（`needs: [go-test-results, image]`、`if: always() && …`），不在
  `image` 或 `CI required checks` 的 needs 內：權重過期的 U 達 15% 時 `go-test-results`
  失敗、`image` 被略過，正是這個 job 最該跑的時候；而它自己失敗（例如 `gh` 沒回應）
  不會擋 `image` 與必要檢查，但這個 job 會是紅的。它只讀 `go-test-results` 上傳的
  summary：`go-test-results` 成功時 summary 一定已經上傳，所以下載不到是錯誤（job 變
  紅），不是「沒事」；只有 `go-test-results` 本身沒成功（shard 驗證失敗，沒有已驗證的
  summary）時，才只印 notice。
- 內容：`scripts/ci-go-test-shards.py alert-stale-weights` 重新檢查 summary 的型別與
  數值、測試名稱必須符合 `Test*`/`Example*`/`Fuzz*`、summary 裡所有 sample 的
  run/attempt/commit 要一致（Issue 內的 run 連結就由它組成，只有這一個來源）；上表三個
  條件都不成立就只印 notice、完全不呼叫 `gh`。「planned shard」是用本次 run 自己的
  top-level 實測時間（與 `weights()` 同一個換算）、依 run 當時的片數與真正的
  `partition()` 重排後最大的那一片，`verify-run` 把它寫在 summary 的
  `freshness.planned_budget`，與 Makefile 的 `-timeout` 比（超過 75% 才算，剛好 75% 不算）。
  Issue 內文只有這些已驗證的數字，並說明兩件事：下一次 run 會覆寫內文，要補充請留言；
  修正可能已經在每週的 `Refresh Go shard weights` workflow 發佈的 `ci/go-weights-*` branch
  上，可以直接從那個 branch 開 PR。
- 去重：先確認 `tests-ci` 與 `P3` 兩個 label 都存在（缺任何一個就什麼都不寫），再用
  分頁的 REST 列出所有 open issue（不用 search），只認「不是 PR、open、標題完全相同、
  作者是 `github-actions[bot]`」的 Issue；有的話更新編號最小的那一張內文（多於一張時
  印警告），沒有就建立並帶兩個 label。建立或更新的回應就是整張 Issue，會與寫入的內容
  逐項比對（URL、狀態、標題、作者、內文，建立時還有兩個 label）；不符、`gh` 失敗或逾時
  （每次呼叫都有時間上限）都是失敗（exit 1），不會被當成已送達。CI 不會關閉 Issue，也
  不會移除任何 label（人工改過的 label 不會被改回去）；Issue 關閉後，下一次還有問題的
  run 會開新的一張。
- 權限：只有這個 job 有 `issues: write`（job 層級的 `permissions`，另有 `contents:
  read`）；workflow 層級的 `permissions` 維持唯讀。同一時間只有一個 alert job
  （`concurrency` 的 `queue: max`，等待中的不會被取消），避免兩個 run 同時各建一張。
- 限制：Issue 的列表在寫入之後可能晚幾秒才看得到新的 Issue，兩個 alert job 若在幾秒
  內先後結束，仍可能各建一張，這時依 job 的警告關閉較大編號的那張即可；這個 job 只讀
  `test` job 的 summary，不為 `test-ansible-22` lane 發訊號（權重只在 `test` job 量測）。
  alert job 失敗會讓那次 main run 的結論變成 failure（不改變 `image`、`promote` 與
  `CI required checks`），而 `scripts/ci-validation-reuse.py` 對 release tag 與每晚排程
  run 只沿用結論為 success 的 run，所以送不出 Issue 的那次 run 不會被沿用，要重跑才行。
  重跑：summary 的 artifact 名稱含上傳當時的 attempt（`go-shards-summary-<attempt>`），
  而 `Re-run failed jobs`（例如 flaky 的 `lint` 或 `image`）會在新的 attempt 重跑這個
  job，`go-test-results` 卻保持原本的成功。所以 artifact 名稱由 `go-test-results` 以
  job output `summary_artifact` 交給這個 job（job output 在部分重跑時仍保留），下載用它，
  只有 output 是空的才退回目前 attempt 的名稱；部分重跑因此讀到當初真正上傳的 summary，
  `Re-run all jobs` 則讀新 attempt 的。artifact 只保留 7 天（`retention-days: 7`），
  過期後重跑找不到它，job 會再度以「summary 遺失」變紅，那一次 run 的檢查補不回來，
  下一次 main push 或每晚排程 run 會再檢查。

PR 只會看到警告：PR 若沒有碰 Go 測試，不該被要求更新權重，而權重過期真正傷害的
是 main 上之後每一次 run 的分片。比較是精確的（不先四捨五入），沒有任何依日期的
過期規則，只看資料。main 上的這個失敗不是測試壞了：它表示至少一個 group 有 15% 以上的
測試時間是在沒有已提交權重的情況下排進 partition 的（沒有權重的測試都被當成 1,000 ms
排進 partition，實際很重的測試可能因此排到同一片，那一片逼近 `-timeout`），失敗的是
`Enforce fresh Go shard weights` 步驟，所有 shard 的測試結果本身仍已核對並上傳。看到警告
或 main 上的失敗時：

```bash
make ci-go-weights-refresh                                   # 最近 5 次已完成、shard artifacts 通過核對的 main push 或排程 CI run；可用的不到 3 次就失敗
make ci-go-weights-refresh GO_WEIGHTS_RUNS=7 GO_WEIGHTS_MIN_RUNS=4
python3 scripts/ci-go-test-shards.py refresh-weights --run <run-id> --run <run-id> --run <run-id>   # 指定 run，可重現
```

它需要已登入的 `gh`，每個 `gh` 呼叫都有時間上限；下載失敗、下載不完整或可用的 run
少於下限都是明確的失敗，權重檔保持原樣。只採用 `kjelly/pilot` 的 `ci.yml` 在
`main` 上 push 或排程觸發、已完成（結論是 success 或 failure；取消、逾時、略過等其他結論
一律不採用）的 run（不信任 API 的篩選：event、branch、status、conclusion、
workflow 路徑、head repository 與 sha 都再檢查一次），每個 run 的 shard artifacts 要
通過與 `verify-run` 相同、不依賴目前 checkout 的核對（沿用 PR 驗證的 main push 沒有 shard
artifacts，會被當成不可用的 run 略過並列出）（每份 report 都是成功的、同
run/attempt/identity、每個 group 的 shards 齊全且互不重複、重新讀 raw events、
partition 符合自己的 manifest）。

為什麼失敗的 run 也可以當來源：run 的結論不能決定它的量測能不能用，shard artifacts
的核對才能。`Enforce fresh Go shard weights (main only)` 在權重過期時讓 main 的 run
變紅，而這種 run 的每個分片都已通過、量測完整，正是更新權重該用的資料；若只認成功
的 run，這個檢查一觸發，更新就失去最新的來源，而且新的 push 一樣會被它擋成紅燈。
run 是否被採用只看它的 spec 與 cmd 分片 artifacts 能不能通過核對：不論 run 是因為
enforce、`pilot-cli image` job 或其他與 Go 測試無關的原因變紅，只要每個 spec 與 cmd
分片都成功，就會被採用。spec 或 cmd 有分片失敗（該分片的 report 不是成功的）或缺
artifact 的 run，核對會拒絕整個 run，更新印出原因並改用下一個 run，不會把失敗分片的
量測帶進權重。rest 分片沒有權重，artifact 不會被下載，它的結果不影響是否採用。

[每週更新權重](.github/workflows/ci-go-weights.yml) 在台北時間週五 06:17 執行，
也可在 Actions 選 main 手動觸發。它沿用上述來源驗證與中位數計算，接著執行
`make ci-workflow-test`。驗證失敗時不發布。權重有變時，以檔案內容雜湊命名
`ci/go-weights-…` 分支，同一份結果重跑會沿用分支。從該次執行的 Summary
開啟比較頁，確認只更新權重後建立 PR，通過完整 CI 並合併後才生效。
若已有更新的候選分支，請只採用最新一份。

main 變紅時的處理步驟：

1. 跑 `make ci-go-weights-refresh`，確認輸出採用的 run 與略過的 run（及原因）。
2. 檢查 `scripts/ci-go-test-weights.json` 的變更，當一般變更提交並跑完整 CI；提交前
   也跑 `make ci-workflow-test`（planned-budget 測試用新權重重算最大 shard）。
   新權重通常比舊的更接近實際耗時，所以 planned-budget 在這一步變紅是預期內的：
   依它的訊息把 `scripts/ci-go-test-shards.json` 對應 group 的 `shards` 增加到訊息指
   定的片數，與權重放在同一個變更（不是拉長 `-timeout`）；訊息說超過上限時，依上文
   先處理測試或明確調高 `MAX_SHARDS_PER_GROUP`。權重來源 run 的片數不必等於目前的
   設定：每個 run 依它自己的 manifest 核對，改片數後仍能更新權重。
3. Actions artifact 只保留 7 天，過期的 run 會被略過並印出原因，所以要在權重警告或
   main 失敗出現後趁 artifacts 還在時更新。main 超過 7 天沒有新的 push，artifacts
   都過期而可用的 run 不到下限時，對 main 最新的那次 run 用「Re-run all jobs」
   （`gh run rerun <run-id>`，不要加 `--failed`；見上節）重跑出新一輪 artifacts，
   等它跑完再回到步驟 1。

`weights` 操作（`python3 scripts/ci-go-test-shards.py weights --output <file>
<report.json>…`）是同一條路徑的底層：接受乾淨的 baseline 報告，或一個以上完整 run 的
全部 shard 報告（spec 與 cmd 的每個 shard 都要在），不接受局部 shard 或 dirty
candidate。工具先重新核對 raw events 才產生權重檔。`summarize` 可合併同 run/attempt
的 Actions job/run metadata，區分排隊、準備、build、test、post-test 與 runner 分鐘；
未取得的資料保留為缺失。

分片不能再以改回單一 shard 作為回滾：把 spec 或 cmd 的 `shards` 改為 1 只在該 group
全部測試的總耗時仍在 planned-budget 的上限內才成立，而 `PlannedBudgetTests` 會用
目前的權重拒絕超過上限的設定（兩個 group 的總耗時現在都已超過）。若要退回導入前
工具，須將 matrix、Makefile、結果 job、image dependencies 與對應契約測試一起還原。
導入期間的完整/分片對照由 `compare` 操作核對同一 candidate 的 top-level、
subtest verdict 與 skip 原因；完整對照 jobs 是暫時驗收成本，收斂時移除。

## 2. Pre-requisites

```bash
make test-prereq     # go / docker / ansible 一鍵檢查
./pilot doctor       # ansible 工具鏈 + vm-target（KVM/virt-customize）前置
```

## 3. 交付前 SOP checklist

本地驗證依 [共用驗證流程](.agents/skills/_shared/local-validation.md) 建立本次
candidate 的測試計畫：只跑受影響的 regression 與必要的 runtime checks，包含
shared helper 的 importers。`cmd/pilot/cmd` 與 `internal/spec` 是大型套件，必須
明確選擇 regression，不能因為修改其中一個測試就重跑整包。完整 normal/race
套件由 CI 負責；使用者明確要求或 CI 不可用時才在本地擴大，並記錄理由。
角色檔案檢查與實際啟動確認也使用同一份流程，避免到昂貴驗證階段才發現角色不可用。

```bash
go build ./...                      # 1) 編譯
go vet ./...                        # 2) 靜態分析
# 3) 執行本次 candidate 測試計畫選定的 regression，完整套件結果由 CI 確認
make playbook-lint                  # 4) playbook 有動的話
# 5) spec/playbook 有動的話：vm-target test 真跑一輪（見 AGENTS.md §1.4）
```

以上 5 項是底線，一定要過。踩到下表任一種情境時**額外**做對應那一項——
這張表是 2026-09 兩週 22 個 fix commit 回顧後整理的高風險清單，細節見
AGENTS.md 對應章節。「自動化程度」欄老實標出哪些是一個指令就能查、哪些
仍要人判斷：

| 你動到的東西 | 指令 | 自動化程度 |
|---|---|---|
| `playbooks/apply/*.yml` 裡任何 `tags: [always]` 的 task | `go test ./internal/spec/ -run TestRegression_AlwaysTaggedTasksHaveAllPrerequisitesAlways -v`（全 repo 靜態掃描，`CI=1 go test ./...` 已經跑得到，不用另外加） | **多數情況全自動**。它只做靜態 data-flow 分析，看不穿 `include_tasks`/role 邊界（跨檔案讀變數）——這種情況要手動對「空 `--tags`」與「單一元件 tag」各跑一次 `ansible-playbook --check --diff`（AGENTS.md §4.4） |
| `cmd/pilot/cmd/deploy.go` 的 `--limit`/依賴展開/`effectiveDeploymentTags` | 1) `go test ./cmd/pilot/cmd/ -run TestResolveDeploymentScope -v` 先確認既有場景沒回歸；2) 針對這次改動手寫一個新的跨兩跳依賴 regression test；3) `go run ./cmd/pilot vm-target topology test --topology <多跳依賴topology.yaml> --ephemeral -- -e target_group=all --limit <部分host>` | **半自動**。第 1 步是指令；第 2、3 步要自己準備案例與 topology，無法一鍵生成（AGENTS.md §5.5） |
| 解析 `ipa`/`dig`/`docker` 等外部 CLI 輸出的程式碼或 task | 沒有指令能自動判斷「fixture 是不是真的擷取的」；手動 SSH 進 vm-target 跑一次真實指令，把 stdout **和** stderr 存下來，再對照程式裡的 fixture/regex | **純手動判斷**。檢查重點：訊息在哪個串流、換行是否為字面 `\n`、單位是否一致（AGENTS.md §5.6） |
| 新增/改一個 gate/探測 task | `make poc-checkmode-test VAULT=<path>`（預設跑 minimal-poc topology + `site.yml`；用 `TOPOLOGY=`/`PLAYBOOK=` 覆寫成你要測的那支） | **全自動**，一鍵指令（AGENTS.md §4.0 round-13） |
| 改到測試共用的 package-level 變數（如 `dataDir`） | `go test ./cmd/pilot/cmd/ -run <你的新測試> -v` 單獨跑一次，再 `CI=1 go test ./cmd/pilot/cmd/... -v` 整包跑一次——兩次結果不一致就是有殘留 state | **指令現成，但要記得手動跑兩次比對**；CI 預設只跑整包，不會主動幫你做這個對照 |

## 4. 相關檔案

- 硬規則（actual-run、spec↔inventory 對齊）：[AGENTS.md](./AGENTS.md)
- Playbook 開發心法（L1–L8 測試金字塔）：[docs/ansible-playbook-development.md](./docs/ansible-playbook-development.md)
- vm-target / docker-target 用法：`docs/runbooks/vm-target.md`、`docs/runbooks/docker-target.md`
