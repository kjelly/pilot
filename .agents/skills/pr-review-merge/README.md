# pr-review-merge — Cross-platform GitHub PR Review & Merge Skill

**目標：**使用 `gh` 對非草稿（Ready）PR 做獨立 Code Review；符合品質門檻者直接合併，有明確阻擋項目的 PR 留下原因並轉 Draft；狀態不明或 CI/核准尚未完成則保留 Ready (`WAITING`)。

支援 **Codex CLI / Claude Code / Google Antigravity CLI (`agy`) / Antigravity IDE**。Skill 共用 `SKILL.md`、GitHub 安全腳本、JSON Evidence Contract，各工具有原生 Subagent 定義。

## 安裝（repo 內建，不另外安裝）

這個 skill 是 pilot repository 專用，沒有全域安裝與安裝腳本。canonical 內容就是
`.agents/skills/pr-review-merge/`（Codex 與 agy 直接讀這裡）；Claude Code 透過
`.claude/skills/pr-review-merge` 與 `.claude/agents/prm-*.md` 的 symlink 讀同一份，
Codex 的角色定義是 `.codex/agents/prm-*.toml` 的位元組副本。
`cmd/pilot/cmd/agent_skill_consistency_test.go` 鎖住這些連結與副本，
`make skill-test` 跑 `tests/`。改角色 prompt 時三個平台副本與 `.codex/agents` 要一起改，
測試會擋漏改。模型只釘在角色定義檔，orchestrator 用當前 session 的模型。

要求：`bash`、`python3 >= 3.10`、`gh`、`git`，以及具必要權限的 `gh auth login`。
執行 `gh auth status` 確認授權。

## 使用

每次只處理一個 PR。多個或全部項目先列候選並請使用者選一個，不自動處理下一個。
依 checkout 契約（`.agents/skills/_shared/single-item-checkout.md`，以 repo 根目錄路徑引用；Claude Code 經 `.claude/skills/pr-review-merge` symlink 讀本 skill，相對的 `../_shared` 連結不會解析）先做 snapshot，再選定 PR，最後用 `checkout_preflight.py` 以完整 SHA 在目前乾淨 checkout 精確 land 該 PR 的原始 head branch（不以名稱 checkout、不建立 per-PR worktrees），之後才審查與測試。

**Codex CLI**

```text
$pr-review-merge 審查 kjelly/pilot 單一非 Draft PR #123；合格則 merge，不合格轉 Draft 並留言。
```

**Claude Code / agy CLI / Antigravity IDE**

```text
/pr-review-merge 審查 kjelly/pilot 單一非 Draft PR #123；合格則 merge，不合格轉 Draft 並留言。
```

指定 PR：

```text
/pr-review-merge 審查 kjelly/pilot #42
```

**參數及預設策略：**只處理選定的單一 PR，由獨立 Reviewer 審查，完成或受阻後停止，不自動處理下一項。預設 merge commit（本 repo 慣例；`apply_decision.py --method` 預設 `merge`）、禁止管理員繞過/Auto-merge/刪除分支（GitHub 的 deleteBranchOnMerge 會自己刪）。CI Pending、等待 Approval 或 Merge Queue 為 `WAITING`，不自動轉 Draft；`CHANGES_REQUESTED`（等原 reviewer 重新審查）、Reviewer 確認與本 PR 無關而失敗的 check、沒有新證據就重提已被反駁的 finding，也是 `WAITING`，否則 pr-ready 會再把它轉回 Ready。重大安全/資料毀損風險若需要額外人類簽核，亦保持 WAITING。只有人能處理的 `WAITING`（gate 結果 `person_handoff: true`：要求修改、必要的 approval、沒有新證據就重提的 finding、reviewer 確認無關的失敗、base 的 merge queue／required checks 沒有結果／已設 auto-merge、GitHub 截斷的比較、reviewer 陳述的未解 dependency、actual-run record 在 HEAD 的已提交狀態有誤）由 actor（`--execute`）留言列出原因與判斷時的 HEAD，並加上 `needs-person` label（同一個 HEAD 與同一組原因只做一次，`scripts/needs_person.py`）。證據或審查面的等待（review 過期、缺證據、`NEEDS_MORE_EVIDENCE`、coverage 不全、`target_validation` 缺漏等，下一次 `pr-review-merge` 就能補齊）不加 label，PR 維持可被列出；`wait_kind: person` 只是 merge train 的 catch-all，不代表要人處理。`DRAFT`、`ENQUEUED` 與沒有 hand-off 的 `WAITING` 會移除它。`list_ready.py` 在 HEAD 還是留言所記的那個時略過該 PR，HEAD 變了就再列出。label 需先在 repo 建立；留言或加 label 失敗只是 warning，結果仍是 `WAITING`。

**Ready signal：**Ready 只代表 `isDraft=false`，不代表有人驗證過。`pr-ready` 的 `pr_gate.py --ready` 與 `issue-to-pr` 的 `mark_ready.py` 在 post-action verification 之後為 PR 簽上 Ready signal：label `pr-ready-verified`，加上一則以 marker 行結尾、寫明已驗證 HEAD 與已驗證的那一次 Ready transition 的留言（`<!-- pr-ready:verified head=<sha> ready=<id> by=<producer> -->`，`ready=` 是 `ready_for_review` 事件的 id），兩者都由 `gh` 登入的帳號在該 PR 最後一次 Draft → Ready 之後寫入（`../_shared/scripts/ready_signal.py`，判斷函式 `ready_signal.assess`）。`apply_decision.py`、`review_gate.py`（直接執行時）、`list_ready.py` 與 `scripts/pr_loop.py` 只處理 signal 有效的 Ready PR；手動按 Ready、繞過 gate 直接 `gh pr ready`、一開始就建立成 Ready（`create_pr.py --ready`）、在 signal 機制上線前就已經是 Ready、簽完之後又 push、簽完之後又被轉 Draft 再轉 Ready（即使 HEAD 沒變，`stale-epoch`）、或 signal 由別的帳號寫的 PR，都不會被處理，**也不會被寫入任何東西**：`list_ready.py` 把它列在 `excluded` 並寫明原因；actor 回報 `WAITING`（`wait_kind: transient`，無 hand-off），不轉 Draft（即使 gate 判 `DRAFT`）、不留言、不加 `needs-person` 或 `merge-queue`。signal 記的是較早的 HEAD 時，若 `review_covers` 判定新 HEAD 涵蓋它，也就是 pure base import（merge train 的整合 commit、人手動把 base 併進來），或只動到 base manifest `evidence_only_paths` 的 delta（例如 `docs/evidence/` 的 sanitized record），actor 仍接受（`list_ready.py` 標 `stale_ready_signal: true`）；改到 PR 自己其他檔案的 push 不涵蓋，要轉回 Draft 再跑 pr-ready，`pr_loop.py` 與 `mark_ready.py` 一律不接受。這只適用於同一次 Ready 之內：signal 記的是較早的 Ready transition 時（`stale-epoch`），比對 HEAD 之前就拒絕，不看 `review_covers`；merge train 的整合 commit 不會產生 Ready 事件，所以 signal 的 transition 仍然吻合。merge train 不需要 signal：它信任 actor 排入時保存的 entry（見 [Merge train](references/merge-train.md)），所以在這項檢查之前就已排入的 PR 照常合併。actor 或 train 轉 Draft、並確認 Draft 後會移除這個 label（失敗只是 warning／log）。**補救：**由人把 PR 轉回 Draft，再跑 pr-ready（Ready 的 PR 無法原地補簽；也可以人工補簽，見 [pr-ready README 的「Ready signal」](../pr-ready/README.md#ready-signal)）。label 需先由 maintainer 在 repo 建立一次（任何程式碼都不會建立、修改或刪除 label），而且產生 signal 的工具與本 skill 必須用同一個 GitHub 帳號。

**與 main 對齊：**gate 獨立讀取遠端 base branch（本 repo 為 `main`），要求即時 tip 是 PR HEAD 的祖先，並核對 PR 的 `baseRefOid`。即使沒有衝突、Base SHA 相同，HEAD 未包含最新 main 仍須先留言列出 HEAD/Base/live-base SHA 與修正步驟，再轉 Draft，交由 `pr-ready` 合併最新 base、重跑相關驗證/CI 與獨立審查。不需等完整 semantic review；讀取失敗、祖先關係未知或確認期間 SHA 變動仍是 WAITING。PR HEAD 與 main 不必是同一個 commit。

**Actual-run 紀錄：**base branch 的 `.github/pr-evidence.json` 要求 `actual-run` 紀錄時，`review_gate.py` 以 GitHub API 在 PR 的 **base SHA** 讀這份 manifest（不讀 head，PR 不能放寬自己的要求），並檢查 reviewer evidence 的 `target_validation`：缺少或格式錯、`blocked`、PR 改到 manifest `required_paths`（`playbooks/**`、`contracts/**`）卻寫 `not-needed`、或 `required` 卻沒有 HEAD 上已提交且寫明 tested revision 的 `docs/evidence/**` 紀錄（tested revision 等於 HEAD，或是 HEAD 的祖先且之後只改 evidence-only 檔案；帶 reviewer 審過的 `target_reuse` 時，candidate 已含 base 後只改 manifest 宣告為 non-execution 的 test 或文件、以及該 reuse 之後只多一個純 non-execution 匯入的 merge train 整合 commit，也算涵蓋），一律 `WAITING`，不會 merge。manifest 格式、glob 與 evidence-only delta 規則沿用 issue-to-pr 的 `scripts/repo_evidence.py`（依路徑載入）。缺紀錄本身轉 Draft 仍需 reviewer 開 blocking `P1` finding。例外是 gate 自己判斷的一種：HEAD 落後即時 main、merge train 會整合它、`target_validation` 為 `required`，而 main 帶進既非 evidence-only 也不在 `non_execution_paths` 的檔案（如 `contracts/**`、Go 程式碼）時，整合後紀錄必然不再涵蓋 HEAD，train 第 5 步會轉 Draft，gate 便提前判 `DRAFT` 並附上給 `pr-ready` 的步驟（結果中的 `train_import_rerun`）。reviewer 判斷依賴未解決、但 `pr-ready` 能在這個分支上處理時，在 `dependencies.branch_repair` 寫原因與步驟，gate 也判 `DRAFT`。

**秘密掃描：**`review_gate.py` 與 `apply_decision.py` 的 `--worktree`（本機含該 PR commit 的 checkout，PR 的 head 不在時先 `git fetch`）讓 gate 用 PR 的 `baseRefOid..headRefOid`（以 SHA 指定，與目前 checkout 的 HEAD 無關）掃描**每一個 commit** 的新增行、commit message 與路徑（共用 `_shared/scripts/secret_scan.py`，規則見 `.agents/skills/_shared/committed-secrets.md`）。任何 commit 有發現就是 `DRAFT`（即使 HEAD 已移除值），留言要 Root 停下並交由使用者決定撤銷/輪替與歷史處理，沒有 override，補一個清除 commit 也不算數；留言與所有輸出只有類別、檔案與 commit，絕不含值。無法掃描（沒給 `--worktree`、commit 不在本機、scanner 載入失敗、`--secret-file` 不可用）是 `WAITING`，不會在未掃描的情況下合併。`--secret-file FILE`（須在 repo 之外，一行一個值，每個至少 8 bytes）可加入已知的秘密值。

## 內部安全檢查（供 Agent 呼叫）

`$SNAP` 是 checkout 契約取得的 snapshot 目錄；腳本從那裡執行，不從目前切到的 branch 執行。

```bash
# 列出完整（跨分頁）Ready PR 候選清單，供使用者選一個（列出不等於授權處理）
python3 "$SNAP/.agents/skills/pr-review-merge/scripts/list_ready.py" --repo OWNER/REPO

# Reviewer 綁定 HEAD/Base SHA 的證據檔產生後，進行唯讀 Quality Gate
python3 "$SNAP/.agents/skills/pr-review-merge/scripts/review_gate.py" --repo OWNER/REPO --pr 123 --evidence /safe/state/123/review.json --worktree "$REPO_ROOT"

# 乾跑（不變更 GitHub）
python3 "$SNAP/.agents/skills/pr-review-merge/scripts/apply_decision.py" --repo OWNER/REPO --pr 123 --evidence /safe/state/123/review.json --worktree "$REPO_ROOT"

# 真正執行：僅在通過 live gate 時才排入 merge train 或降草稿
python3 "$SNAP/.agents/skills/pr-review-merge/scripts/apply_decision.py" --repo OWNER/REPO --pr 123 --evidence /safe/state/123/review.json --worktree "$REPO_ROOT" --execute
```

執行 actor 前，先依 shared checkout 契約完成起始分支/SHA 的安全復原；復原失敗就保持 PR 狀態不變。復原成功後用已保存的 PR HEAD/Base 和 checkout 外的 evidence 重跑 live gate，再執行 actor；不得用復原後的本地 HEAD 取代被審查的 candidate，也不得在 PR 狀態變更後才切回分支。

`apply_decision.py` 不會相信先前的 gate 結果，會在 mutation 前重新檢查 HEAD/Base 與 GitHub API 狀態，並使用同一 repository 的跨程序寫入鎖（POSIX `flock`）。MERGE 決定時 actor 不直接合併：它保存 evidence、加上 `merge-queue` label（`ENQUEUED`），由 `scripts/merge_train.py` 這個唯一的 consumer 依 label 加上的時間依序處理：HEAD 不含最新 base 且可乾淨合併、兩邊沒有改到同一檔案時，先把 live base tip 合併進 PR 分支並推上去，等該 HEAD 的 CI，再重跑 gate、以 `gh pr merge --match-head-commit` 合併並遠端驗證 `state == MERGED`。見 [Merge train](references/merge-train.md)（kjelly/pilot#307）。Draft 先留言具體 blocking findings 才執行 `gh pr ready --undo`。`--draft-only`（預設關閉；`scripts/pr_loop.py` 一律帶它）把 actor 限制在 Draft：live gate 決定 DRAFT 以外的任何結果時完全不寫入（不加 `merge-queue` label、不做 `needs-person` hand-off、不留言），並像 dry run 一樣回報（`DRY_RUN_MERGE`，或原樣的 `WAITING`）。

**重要限制：**程式可強制校對 SHA、CI、threads、規則、PR 狀態與 Evidence Schema，但**無法機械證明 Reviewer 真實獨立、分析完整或程式邏輯完全正確**。Agent 必須確實調用獨立 reviewer 並提供可追溯證據。不可單憑 `Review PASS` 字串進行 Merge。

## 測試

```bash
python3 -m unittest discover -s tests -v
```

測試使用模擬 `gh`，**不碰真實 GitHub**；contents/compare API 的回應取自 `tests/fixtures/github_api.json`（對 kjelly/pilot 唯讀 `gh api` 的實際擷取）。`apply_decision.py` 的寫入鎖在測試中指向每個測試自己的暫存 `PRM_STATE_DIR`，不碰 `~/.cache/pr-review-merge`，兩個同時跑的 `make skill-test` 不會互搶。必須在自己的 repository 上做一次 end-to-end 驗證，才能確認平台版本、GitHub 權限、branch rules 和 Agent subagent runtime 均正常。

## 與其他 Skill 的關係

- `issue-to-pr`：Issue → 建立 Ready PR。
- `pr-review-merge`：Ready PR → `ENQUEUED`（merge train 之後 `MERGED`）/ `DRAFT-BLOCKED` / `WAITING`。
- `pr-ready`：修復 Draft PR → Ready PR。

所有規則及契約見 [SKILL.md](SKILL.md)、[Quality Gate](references/quality-gate.md)、[Evidence Contract](references/evidence-contract.md) 及 [Platforms](references/platforms.md)。

## 參考規格

- [GitHub CLI PR merge](https://cli.github.com/manual/gh_pr_merge)
- [GitHub CLI PR ready](https://cli.github.com/manual/gh_pr_ready)
- [GitHub CLI PR checks](https://cli.github.com/manual/gh_pr_checks)
- [GitHub REST branch rules](https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch)
- [Codex agents](https://learn.chatgpt.com/docs/agent-configuration/subagents)
- [Antigravity skills](https://www.antigravity.google/docs/skills)
