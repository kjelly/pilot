# Issue #453 — Go spec shard 權重與分片數驗收

本紀錄是 sanitized 摘要，不含原始 stdout/stderr、artifact 檔名或路徑。它只描述被測 candidate、
實測數字與限制；candidate 之後若有任何會影響執行結果的修改，本紀錄即失效。

## Candidate

| 項目 | 值 |
|---|---|
| base（`main`） | `fca418ef9faf978a102f6529f1b5131a294b9483` |
| 被測 candidate（HEAD） | `45f55e37a71038ceaf65fca82e321388b3173bd2` |
| tested tree | `d9d9cb49a8e000b8c2fcb388ec5b7a52e76a9d1f` |
| candidate 的 commits | `60d9550e`（權重改由 shard 報告產生、`refresh-weights`、過期權重 guard、spec 拆 3 shard）、`49924d8f`（過期權重 guard 不擋自己的修復路徑）、`45f55e37`（註解與測試文字修正） |
| 權重檔 SHA-256 | `da6064df634777088206f8c385c18f672582429acfafb12300bc8019575496e7` |
| 權重來源（`main` push run） | 46749755606、46773637723、46806710035、47033685975、47070730250（各 attempt 1） |

本 candidate 沒有改 `playbooks/**`、`contracts/**`、spec、inventory 或 deploy 流程，
所以 `actual-run`（vm-target / docker-target 實跑）不適用；驗證對象是 CI 的 Go 分片工具與它的
workflow 接線，證據是下面的測試、真實 CI 報告上的重算與負向對照。

## 根因與修正摘要

1. 權重檔是一次性量測，之後沒有人能重新產生：舊的 `weights` 只吃單一份乾淨的完整 baseline
   報告，吃不了 CI 每次 run 都會產生的 shard 報告。
2. 沒有任何東西會在權重過期時發出聲音：未知權重的測試一律以 1000 ms 估算，spec 實測時間
   在 5 次 `main` run 約 3,600–5,400 秒，估算卻遠小於實際。
3. 規劃上，spec 在 2 個 shard 下，最重的 shard 達 `go test -timeout 45m`（2700 s）的 96.3%（用 committed weights
   與 `partition()` 算出；Issue 留言量到的實測是 2582.6 s，95.7%）。

修正：`weights` 改為接受「完整 run 的 shard 報告集合」（`complete_run_set` 驗證，多個 run 取每個
test 的中位數）、新增 `refresh-weights`（從 `main` 最近的 push run 取 artifact，驗證後原子寫檔）、
新增過期權重偵測（PR 上只警告，`main` push 上超過門檻才失敗）、spec 由 2 改 3 shard。

## 實測數字

### 規劃預算（committed weights + 真實 `partition()`，`go test` 上限 2700 s）

| 群組 | tests | 總計 | 1 shard | 2 shards | 3 shards |
|---|---:|---:|---:|---:|---:|
| spec | 752 | 5198 s | 192.5% | 2599 s（96.3%） | 1733 s（64.2%） |
| cmd | 1755 | 2443 s | 90.5% | 1222 s（45.2%） | 30.2% |

正式配置：spec 3、cmd 2、rest 1。

### 未知權重占比（U = 實測 top-level 時間中，沒有 committed weight 的比例）

對 10 個有 shard 報告的 `main` push run 重算（只計 top-level test；spec 欄位只看兩個 shard 報告都在的 7 個 run，
只有單一 shard 報告的 run 不列入判斷，cmd 欄位用全部 10 個）：

| 權重 | spec U | cmd U |
|---|---:|---:|
| base 的權重檔 | 59.0%–62.9%（兩個 shard 都在的 run） | 57.8%–64.3% |
| 本 candidate 的權重檔，來源 run | 0.0% | 0.0% |
| 本 candidate 的權重檔，未納入來源的較新 run（47101401747，spec 比來源多 9 個新 test） | 5.3%（9 個未知 test） | 0.0% |

最後一列低於 PR 警告門檻（10%）與 `main` 強制門檻（20%），也說明門檻能容納一般的新增 test。
對 base 時代的真實資料（run 47070730250）重算，U(spec) 62.0%、U(cmd) 63.9%，
`enforce-freshness` 以 exit 1 結束：guard 在 base 的狀態下會觸發。

## 本機驗證（SHA-bound receipt，皆在 `45f55e37` 上取得，結果 pass）

| receipt | 指令 | 範圍 |
|---|---|---|
| ci-workflow-test | `make ci-workflow-test` | CI 影響範圍、candidate 重用與分片工具三組 Python 測試；分片工具那組有 178 個測試（`weights`、`refresh-weights`、guard、規劃預算） |
| ci-go-runtime-test | `make ci-go-runtime-test` | 6 個測試，用真實 `-race` 測試 binary 驗證 shard 執行與 `verify-run` |
| go-cmd | `go test -count=1 -timeout 10m -run '^(TestCI\|TestAnsible\|TestRootOnly)' ./cmd/pilot/cmd` | workflow / Makefile / 工具鏈一致性（含新增的 enforce step 鎖定與真實 `bash -e` 執行） |
| go-providers | `go test -count=1 -timeout 10m ./internal/decommission/providers` | 與被改共用路徑相鄰的套件 |
| go-spec | `go test -count=1 -timeout 10m -run '<CI 相關的 8 個 regression>' ./internal/spec` | CI 接線相關的 spec regression |
| skill-test | `make skill-test` | repo 內 skill 測試 |
| lint | `gofmt -l cmd/pilot/cmd`（無輸出）+ `golangci-lint run --new-from-rev=<base>` + 三個 Python 檔 `ast.parse` | 只涵蓋本分支新增的問題（見限制） |
| static-analysis | `go vet ./cmd/pilot/cmd/` | |

完整 `go test ./...` 與 `-race` 由 CI 的 `Go test` job 負責，未在本機執行。

## 負向對照

1. 舊的 `weights` 吃不了 shard 報告：把 base 的 `scripts/` 以 `git archive` 取出到暫存目錄，對 run 47070730250 的
   四份真實 shard 報告（spec 2、cmd 2）執行 `weights`，以 exit 2 結束，訊息
   `weights require a clean, full baseline`。同一組輸入在 candidate 上成功，得到 spec 752、cmd 1755 個 test，
   來源為單一 run（47070730250，attempt 1）。
2. 規劃預算：`PlannedBudgetTests.test_fewer_shards_than_the_weights_need_are_caught` 對 spec 設為 2 或 1 個 shard、
   cmd 設為 1 個 shard 時，各自以對應的群組失敗並指名最重的 shard；committed 的 spec 3、cmd 2 通過。
3. 過期權重 guard 在 base 權重與真實資料上觸發（見上，exit 1）；在 candidate 權重上不觸發。
4. 同一個 guard 在 candidate 上對「失敗但 artifact 完整的 `main` run」仍能產生新權重
   （`select_runs` 以 artifact 驗證判斷 run 可用性，不以 run conclusion 判斷），避免
   「guard 讓 `main` 變紅 → 紅色 run 又不能當來源」的死結；對應測試涵蓋 `success` 與 `failure` 通過、
   `cancelled` / `timed_out` / `skipped` 不計。

## 獨立 review 紀錄

| 輪次 | 對象 | 結果 |
|---|---|---|
| 1 | `60d9550e` | 一個阻擋性發現（F1：過期權重 guard 讓 `main` 變紅，而 `refresh-weights` 又只接受成功的 run，無法自救）；另有 F2、F4、F5a 與 P4 備註 |
| 2 | `49924d8f` | F1、F2、F4、F5a 已解決；剩 D1、D2 兩個 P4 文字／斷言備註 |
| 3 | `45f55e37`（只含 D1/D2 的微幅差異） | APPROVE_WITH_NOTES，無新發現 |

未處理、已列入 PR 說明的 P4：F3（`weights` 的輸入收窄：需要完整的 spec + cmd shard 集合，且 `load_weights` 拒絕重複的
source）、F5b（20% 強制門檻同時適用於 cmd）、F5c（`gh_call` 在 Ctrl-C 時不會殺掉 `gh`）、F5d（極深 JSON 的
`RecursionError` 在 refresh 路徑沒有捕捉）、F5e（`AGENTS.md` §5.7 一致性表未新增這一列，刻意避免與其他 PR 衝突）。

## 失敗路徑

- 開發中對 `60d9550e` 的 guard 設計被獨立 review 判定會擋住自己的修復路徑（F1），於 `49924d8f` 修正；
  這個缺陷只存在於 candidate 的第一個 commit，尚未推送。
- `main` 在權重過期（U ≥ 20%）時會**刻意**變紅，這是 guard 的設計；復原步驟（refresh、commit 權重與
  `make ci-workflow-test`、artifact 超過 7 天時 Re-run all jobs）寫在 `TESTING.md` §1.1。

## GitHub CI 實測（本 PR 的 run，HEAD `adc29c7c`）

來源是 `ci.yml` 的 `pull_request` run 47153285780（attempt 1）。它測的是 merge ref `b477375d`，也就是
`adc29c7c` 併入當時的 `main`（`4e8c2601`，比 base 多 2 個 commit：`Makefile` 與 `cmd/pilot/cmd/ci_make_help_claims_test.go`）
的結果，所以 tree 不等於上面的 tested tree；程式、測試、設定與 workflow 在 `45f55e37` 之後沒有再改動
（之後的 commit 只動 `docs/evidence/ci-go-test-shards/`）。

該 run 結論為成功：6 個 Go job（`spec-1-of-3`、`spec-2-of-3`、`spec-3-of-3`、`cmd-1-of-2`、
`cmd-2-of-2`、`rest`）與 `Verify Go shard execution` 都通過；run 的 `go-shards-summary` 與各 shard 的 `events.jsonl`
是這節數字的來源（只引用數字，不附檔案）。

| 群組／shard | 規劃（committed weights） | 實測 top-level 加總 | package `Elapsed` | 占 `-timeout 45m`（2700 s） |
|---|---:|---:|---:|---:|
| spec 1/3 | 1732.6 s | 1161.9 s | 1087.5 s | 40.3% |
| spec 2/3 | 1732.6 s | 1106.9 s | 1131.6 s | 41.9% |
| spec 3/3 | 1732.6 s | 1377.1 s | 1409.8 s | 52.2% |
| cmd 1/2 | 1224.0 s | 1256.8 s | 1296.7 s | 48.0% |
| cmd 2/2 | 1224.0 s | 1253.0 s | 1384.4 s | 51.3% |

- 未知權重占比：spec 0.0%（752 個測試都有權重），cmd 0.02%（5 個測試沒有權重，都是權重來源 run 之後才新增的 CI 測試——一個來自本 PR，四個來自較新的 `main`，因為
  `pull_request` run 測的是併入當時 `main` 的 merge ref——合計 0.59 s）。
  兩者都遠低於 10% 警告門檻，沒有 `Go shard weights are stale` 的警告（job 上另有一則與本變更無關的 GitHub
  Node.js 20 deprecation 提示）。
- spec 套件 `Elapsed` 最大值 1409.8 s，是 `-timeout` 的 52.2%；base 的 2 個 shard 在同類 `main` run 上量到 2696.8 s
  （run 47033685975）與 2582.6 s（Issue 留言的 run）。
- 實測比規劃低（spec 規劃每個 shard 1732.6 s，實測 1087–1410 s）：五個權重來源 run 裡，`TestWazuhSelectionTaskGraph`
  與 `TestWazuhPreviewToolsBehavior` 都在同一個 spec shard，這次被分到不同 shard（事實）；推測是兩者同時跑時互相競爭
  CPU，讓權重偏保守，下一次更新權重時會縮小（推論，沒有直接量測，runner 速度等其他因素也可能有影響）。spec 三個 shard 的實測仍有 1.3 倍的落差（1087.5 s 對 1409.8 s），
  這是單一 run 的觀察，不調整分片。
- job 的牆鐘時間：spec 約 19.5／20.4／25.2 分鐘，cmd 約 24.0／25.5 分鐘，rest 約 13.8 分鐘；
  `Verify Go shard execution` 約 40 秒。

## 未涵蓋範圍與解讀限制

- **只有一次 3-shard 的 CI 實測。** 上面的「GitHub CI 實測」是本 PR 的單一 run，不是統計結論；shard 之間
  的實測時間仍有落差（見該節），要等 `main` 上累積更多 run 才看得出常態。`enforce-freshness` step 依設計只在
  `main` push 執行，PR 上被跳過，所以它在真實 `main` run 上的行為要等合併後的第一次 `main` run 才能觀察。
- lint receipt 以 `--new-from-rev=<base>` 限縮：整包 `golangci-lint` 在本機 v2.15.0（CI 釘 v2.12.1）
  對兩個本分支沒改過的檔案有既有問題（`mcp_serve_transport_test.go` 的 errcheck、`edit_workspace_apply_test.go` 的 gofmt），
  base 與 HEAD 結果相同。
- 5 次 run 的中位數是這次的權重母體；之後新增 test 會逐漸累積未知比例，由 guard 與
  `make ci-go-weights-refresh` 負責。
- 沒有調整 `-timeout 45m`、job `timeout-minutes: 60` 與 1000 ms 預設值；`test` job 的預算下限一致性是另案
  （#513）。
- 相關 Issue（僅 `Refs`）：#432、#486。
