# Go CI 分片最新驗收

目前狀態：**本機驗收通過，GitHub CI 實測待補**（2026-12-04 UTC）。正式配置 spec 3 + cmd 2 + rest 1；
shard 權重改由 `main` run 的 shard 報告重新產生，權重過期時 PR 會警告、`main` 會失敗。

最新 candidate：`45f55e37a71038ceaf65fca82e321388b3173bd2`（Issue #453）；
tree：`d9d9cb49a8e000b8c2fcb388ec5b7a52e76a9d1f`。
本機 receipt 八項（分片工具單元測試、真實 race binary 執行測試、CI 一致性 regression、lint、static analysis
等）皆通過；spec 在 3 個 shard 下的規劃最大 shard 為 `go test -timeout 45m` 的 64.2%（2 個 shard 為 96.3%）。
3 個 shard 還沒有在真實 GitHub CI 上跑過，實測數字等該 PR 的 CI run 之後補在
[Issue #453 驗收紀錄](issue-453.md)。

候選、實測數據、負向對照與限制見 [Issue #453 驗收紀錄](issue-453.md)。

前一輪（spec 2 + cmd 2 + rest 1，2026-11-03 通過）的導入驗收、完整/分片對照與實際失敗閘門見
[PR #231 驗收紀錄](pr-231.md)；那份紀錄描述的是歷史 candidate，不是目前配置。
