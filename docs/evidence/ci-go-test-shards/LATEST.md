# Go CI 分片最新驗收

#453 驗收狀態：**驗收通過**（2026-12-04 UTC）。Issue #453 驗收時的正式配置是 spec 3 + cmd 2 + rest 1；
shard 權重改由 `main` run 的 shard 報告重新產生，權重過期時 PR 會警告、`main` 會失敗。

**配置變更（Issue #547）**：自 #547 起 spec 為 4 片（cmd 2 + rest 1 不變；目前配置以
`scripts/ci-go-test-shards.json` 為準）。重新產生權重後，3 片的最大 planned shard 超過
`go test -timeout` 的 75%，所以增加到 4 片。這一段只記配置的變更，不是新的 CI 實跑結果：
下方的 candidate、tree 與實測數字都是 #453 當時 3 片的紀錄。

最新 candidate：`45f55e37a71038ceaf65fca82e321388b3173bd2`（Issue #453）；
tree：`d9d9cb49a8e000b8c2fcb388ec5b7a52e76a9d1f`。
本機 receipt 八項皆通過；本 PR 的 GitHub CI run 也通過：6 個 Go job 與 `Verify Go shard execution` 成功，
spec 3 個 shard 的 package `Elapsed` 最大 1409.8 s（`go test -timeout 45m` 的 52.2%；base 的 2 個 shard 曾量到
2696.8 s），未知權重占比 spec 0.0%、cmd 0.02%。這是單一 run；`main` 上的 `enforce-freshness` step 要合併後才會第一次執行。

候選、實測數據、負向對照與限制見 [Issue #453 驗收紀錄](issue-453.md)。

前一輪（spec 2 + cmd 2 + rest 1，2026-11-03 通過）的導入驗收、完整/分片對照與實際失敗閘門見
[PR #231 驗收紀錄](pr-231.md)；那份紀錄描述的是歷史 candidate，不是目前配置。
