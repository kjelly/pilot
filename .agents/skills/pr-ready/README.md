# pr-ready — Codex / Claude Code / agy 通用 GitHub Draft PR 修復 Skill

這是 **Skill + 原生 subagents + fail-closed Quality Gate**，不是會獨立執行的排程 daemon。呼叫 Skill 的 Agent 需要實際具備 Git、GitHub CLI、Python 與必要的網路權限，才能執行修復、驗證、push、Ready transition。未達品質門檻時不得轉 Ready；絕不自動 merge 或繞過 branch protection。

Ready 前不必包含最新 `main`（kjelly/pilot#307）：gate 獨立讀取遠端 base tip，用 merge gate 的同一套判斷分類。HEAD 已包含它，或尚未包含但 GitHub 的試合併乾淨、兩邊沒有改到同一個檔案時可以 Ready，之後由 `pr-review-merge` 的 merge train 把最新 base 合併進來、等 CI 再合併。試合併衝突或兩邊改到同一檔案時，先將已確認的最新 base 合併到原 PR 分支，再跑相關驗證/CI 與新的獨立審查。GitHub 尚未算出 mergeability 時等待；讀取失敗或無法分類時維持 Draft。

## 安裝（repo 內建，不另外安裝）

這個 skill 是 pilot repository 專用，沒有全域安裝與安裝腳本。canonical 內容就是
`.agents/skills/pr-ready/`（Codex 與 agy 直接讀這裡）；Claude Code 透過
`.claude/skills/pr-ready` 與 `.claude/agents/pr-*.md` 的 symlink 讀同一份，
Codex 的角色定義是 `.codex/agents/pr-*.toml` 的位元組副本。
`cmd/pilot/cmd/agent_skill_consistency_test.go` 鎖住這些連結與副本，`make skill-test` 跑 `tests/`。
改角色 prompt 時三個平台副本與 `.codex/agents` 要一起改，測試會擋漏改。
模型只釘在角色定義檔（見 SKILL.md 的 Project runtime configuration），orchestrator 用當前 session 的模型。

前置：`git`、`gh`（執行 `gh auth login`）、`python3`，以及你要使用的 CLI（Codex CLI / Claude Code / agy）。

| 平台 | Skill | 原生 agents |
|---|---|---|
| Codex | `.agents/skills/pr-ready` | `.codex/agents/pr-*.toml`（副本） |
| Claude Code | `.claude/skills/pr-ready`（symlink） | `.claude/agents/pr-*.md`（symlink） |
| agy CLI / App / IDE | `.agents/skills/pr-ready` | `platforms/agy/agents/`（要用 agy 時複製到 `.agents/agents/`，並把 `/.agents/agents/` 寫進 `$(git rev-parse --git-path info/exclude)`，原因見 checkout 契約） |

共用 `SKILL.md`、`scripts/`、`references/`，不用每個平台維護三套 prompt。

## 呼叫方式

在已登入 GitHub、擁有 repo 原始碼的工作目錄啟動任一 CLI：

**Codex CLI**

```text
$pr-ready 處理 https://github.com/OWNER/REPO/pull/123
$pr-ready 處理目前 branch 對應的單一 Draft PR
```

**Claude Code**

```text
/pr-ready 處理 https://github.com/OWNER/REPO/pull/123
```

**Antigravity CLI（agy）**

```text
/pr-ready 處理 https://github.com/OWNER/REPO/pull/123
```

若 Skill 沒有顯示，重新啟動 CLI；Codex 可使用 `/skills`，Claude Code 透過 `/` 查看命令選單，agy 使用 `/skills` 查看。

## 流程

1. 每次只處理一個 PR；多個或全部項目先請使用者選一個。主 Agent 先依 checkout 契約（`.agents/skills/_shared/single-item-checkout.md`，以 repo 根目錄路徑引用；Claude Code 經 `.claude/skills/pr-ready` symlink 讀本 skill，相對的 `../_shared` 連結不會解析）先做 snapshot，再選定 PR 與蒐集證據規則，最後用 `checkout_preflight.py` 以完整 SHA 在目前乾淨 checkout 精確 land 該 PR 的原始 head branch（不以名稱 checkout、不建立 per-PR worktrees），之後才分析 PR/CI/Issue/review。
2. 每則 review 意見（人、bot 或之前的自動審查）都先當成待驗證的主張分類（`valid`/`invalid`/`needs_evidence`/`nonblocking`），只有成立的才交給 Coder。不成立的意見不改 code：獨立 Reviewer 在看不到主 Agent 結論的情況下確認後，主 Agent 在 GitHub 回覆反證，記錄在 evidence 的 `disputed_review_comments`（見 `references/review-comments.md`）。同一主張沒有新證據又被提出時交給人決定，不再來回修改或回覆。
3. SA 判斷根因與架構；Coder 修復並測試；Reviewer 在**獨立 context** 進行審查。Coder 的本機測試只跑 diff 觸及的 package 與新增的 regression，全套 `go test ./...` 交給 CI 的 `Go test` job（SKILL.md「Pilot: cycle-time rules」）；skill 變更時 Coder 只跑它改到的 skill 的測試；plan 把 `make skill-test` 縮到變更碰得到的 suites 並印出每個的理由（沒有任何 suite 讀的路徑、刪除、改名、類型變更或 derivation 失敗則選全部，所以只動 Go、playbook 或文件的變更也計畫完整的 `make skill-test`；只有空 diff 沒有），那個 planned `make skill-test` 只在 committed HEAD 上以 receipt 跑一次（CI 在變更的路徑是某個 skill suite 讀得到的路徑時才跑完整的 `make skill-test`，其餘變更略過）。每個 commit 讀過新增的行、掃過秘密之後先 push，再派 Reviewer 並跑 receipts，讓 CI 與它們同時進行（Draft 不會被 pr-review-merge 與 merge train 處理；真實擷取的輸出等審查後才 push；cycle-time rule 9）。已知要改的請求（審查意見、失敗的 check、`valid` 的留言、使用者對這個 PR 的要求）一輪交給一個 Coder（rule 10）。
4. 若 Reviewer 提出 P0/P1/P2，回交 Coder 修復；連續 3 次有效修正未收斂則 SA 再評估。Reviewer 只剩 P3/P4 時這一輪就結束：主 Agent 回覆並 resolve thread、記進 PR body 或 follow-up issue，不再派 Coder。
5. push 與 evidence 準備好後，主 Agent 保持 session 執行 `pr_gate.py --wait --ready --restore-sha "$START_SHA" --restore-branch="$START_BRANCH"` 持續等待 CI；每次重新確認 HEAD、review/evidence 未變與所有 gate。CI 完成後自動 final PR-branch preflight → 復原起始 branch/SHA → 重查 remote/pins → Ready → post-action verification；復原失敗不改 PR 狀態，Ready 後不再切分支。START_SHA 使用起始 branch 當下 tip；若起始為 detached HEAD，使用記錄的 SHA 並省略 --restore-branch。pending 本身不結束 invocation；只有明確 timeout、取消、runtime 限制或真正 blocker 才 checkpoint。僅在同一個最新 commit SHA 上，確認 acceptance criteria、測試、lint、static analysis、required CI、review threads（每個都已 resolve，P3/P4 也一樣，否則 pr-review-merge 會再轉回 Draft）及衝突後，才執行 `gh pr ready`；post-action verification 通過後 gate 再為這個 Ready PR 簽上 Ready signal（見下方「Ready signal」），讀回為有效才回報 `READY`。
6. 不可更新、無法修復或無法驗證的 PR 保持 Draft，輸出 DRAFT-BLOCKED 與 blocker。Ready 之後 signal 沒寫成或讀不回來也是 DRAFT-BLOCKED，但這時 PR 已經是 Ready（沒有 signal，自動化不會處理它）：先由人把它轉回 Draft，再重跑 pr-ready。

## Quality Gate 腳本（可單獨使用）

每個 PR 的狀態放在 `.pr-ready/<N>/`（N 為 PR 編號；同一個 checkout 會依序服務不同 PR）。已存在 `.pr-ready/<N>/evidence.json`（格式見 `references/evidence-schema.md`）時，在已切到原 PR head branch 的目前 checkout 執行（`$SNAP` 是 checkout 契約取得的 snapshot 目錄；單獨使用時可改用 `.agents/skills/pr-ready` 的實體路徑）：

```bash
python3 "$SNAP/.agents/skills/pr-ready/scripts/pr_gate.py" \
  --repo OWNER/REPO --pr 123 \
  --evidence .pr-ready/123/evidence.json --worktree .

# push、review 與 evidence 準備好後的預設流程；保持 session 等到自動 Ready：
python3 "$SNAP/.agents/skills/pr-ready/scripts/pr_gate.py" \
  --repo OWNER/REPO --pr 123 \
  --evidence .pr-ready/123/evidence.json --worktree . --wait --ready --restore-sha "$START_SHA" --restore-branch="$START_BRANCH"
```

- `WAITING-CI`：其他 gate 通過，保持 session 等待 CI；每 30 秒重新驗證 pins 與全部 gate。`--poll-interval` 上限 60 秒。
- `WAIT-INTERRUPTED`：明確 `--wait-timeout` 或 SIGINT/SIGTERM 中斷；預設無 timeout。狀態保存在 `.pr-ready/N/wait-status.json`，不覆寫 Root checkpoint；`ready_invoked` 表示是否已嘗試 Ready，若為 true 必須重查遠端狀態。
- `--worktree` 為必填：`pr_gate.py` 用 PR 的 `baseRefOid..headRefOid`（以 SHA 指定，不看目前 checkout 的 HEAD）掃描**每一個 commit** 的新增行、commit message 與路徑，是否含秘密（共用 `_shared/scripts/secret_scan.py`，規則見 `.agents/skills/_shared/committed-secrets.md`）。任何一個 commit 有發現就是 `DRAFT-BLOCKED`，沒有 override：後續 commit 把值換成 placeholder 也不能清除，必須停下來回報使用者。`--wait` 期間同一組 base/head 只掃一次。`--secret-file FILE`（須在 repo 之外，一行一個值，每個至少 8 bytes）可加入已知的秘密值；輸出只有類別、檔案與 commit，絕不含值。
- `GATE-PASS`：門檻檢查通過，**尚未變更 PR 狀態**。
- `READY`：GitHub 已確認從 Draft 改為 Ready、HEAD 未變，且 Ready signal 已寫入並讀回為有效（結果的 `ready_signal` 欄位：`label`、`head_sha`、`producer`）。
- `DRAFT-BLOCKED`：資料不足或至少一項品質門檻不合格（exit code 2）。`--ready` 時 repo 沒有 `pr-ready-verified` label、Ready 前清不掉殘留的 label，也是這個狀態（尚未呼叫 Ready，PR 仍是 Draft）；Ready 與 post-action verification 都成功、但 signal 沒寫成或讀不回來時，錯誤訊息是 `Ready invoked and verified, but the pr-ready-verified signal was not confirmed`（`--wait` 時 `ready_invoked` 為 true），PR 已經是 Ready。
- `receipt_reuse`：receipt 或獨立 review 的 SHA 是 HEAD 的祖先、且中間只改了 base branch `.github/pr-evidence.json` 的 `evidence_only_paths`（例如 `docs/evidence/**` 的 evidence commit）時，gate 自己跑 `git diff` 判斷後接受，並在這個欄位列出；base branch 從 `refs/remotes/<--base-remote>/<base>` 讀（預設 `origin`），本機沒有 fetch 到就回到嚴格的 HEAD 綁定。其他任何 delta 都要重跑。

驗證命令可由 `scripts/run_check.py` 執行並產生 SHA-bound receipt；腳本不會自動編造 acceptance criteria / reviewer 結論。`gh pr checks --required` 和 GraphQL reviewThreads 資訊不可存取時採 **fail-closed**；branch 沒有 required checks 時 `--required` 以 exit 1、stdout 為空、stderr 恰為 `no required checks reported on the '<branch>' branch` 結束，gate 只在這個完全吻合的情況視為 0 個 required checks，其餘 checks 仍須全部通過；stdout 有 JSON 就一律照 JSON 判斷（名稱含這段文字的 required check 失敗仍然是失敗），訊息混在其他輸出、大小寫不同或其他 exit status 一律 fail-closed。wait 模式一律讀取完整 review/comment body 與 edit metadata，新增或修改就停下交給 Root triage；非 wait 模式 evidence 有 `disputed_review_comments` 時，gate 另外讀取 PR 的 conversation comments 與 reviews，確認被反駁的意見與回覆都在這個 PR 上、回覆在意見之後、inline 回覆在同一個 thread 且仍是最新一則、其他回覆內含原意見的 URL；反駁本身對不對由獨立 Reviewer 判斷，gate 判斷不了。

## Ready signal

`pr-review-merge` 與 `scripts/pr_loop.py` 只處理帶有 Ready signal（`.agents/skills/_shared/scripts/ready_signal.py`）的 Ready PR：label `pr-ready-verified`，加上一則以 `## Ready for Review: verified` 開頭、以 marker 行結尾（只有這種結構的留言算，marker 只讀最後一行）、寫明已驗證 HEAD 與已驗證的那一次 Ready transition 的留言，兩者都由 `gh` 登入的帳號在該 PR 最後一次 Draft → Ready 之後寫入。只有 `isDraft=false` 不夠：手動按 Ready、或繞過本 gate 直接 `gh pr ready` 的 PR 沒有 signal，會被忽略（`list_ready.py` 列在 `excluded`，actor 不寫入任何東西，runner 停在 `unverified`）。

- **產生：**`pr_gate.py --ready`（以及 issue-to-pr 的 `mark_ready.py`）。流程與失敗行為見 SKILL.md「The Ready signal」：輪詢 CI 之前先確認 label 存在，`gh pr ready` 之前先移除殘留的舊 label 並記下 Draft 上已有的 Ready／Draft 事件（baseline），post-action verification 成功後才找出被驗證的那一次 Ready transition，依序寫留言、加 label（commit point）並讀回。
- **前置條件：**repo 必須先有 `pr-ready-verified` label，由 maintainer 建立一次；任何程式碼都不會建立、修改或刪除 label。
- **同一個 GitHub 帳號：**產生 signal 的工具與讀它的工具（`pr-review-merge`、`pr_loop.py`）必須用同一個帳號登入 `gh`；label 或留言是別的帳號寫的一律不採信。
- **綁定 HEAD 與 Ready transition：**marker 的格式固定為 `<!-- pr-ready:verified head=<完整 40 字元小寫 SHA> ready=<十進位 id> by=<pr-ready|issue-to-pr|maintainer> -->`，`ready=` 是被驗證的那一次 Ready transition（`ready_for_review` timeline 事件）的 id，沒有 `ready=` 的 marker 一律不算 marker。signal 只在這個事件仍是 PR 最後一次 Ready transition 時有效，而且比對 HEAD 之前先比對它：之後又有人把 PR 轉 Draft 再轉 Ready（即使 HEAD 沒變），signal 變成 `stale-epoch`，任何情況都不沿用。同一次 Ready 之內，push 之後 HEAD 與 marker 不同，signal 變成 stale；`pr-review-merge` 的 actor 在 `review_covers` 判定目前 HEAD 涵蓋 marker 的 HEAD 時仍接受：pure base import（merge train 的整合 commit，或人手動 merge base），或只動到 base manifest `evidence_only_paths` 的 delta（例如 `docs/evidence/` 的 sanitized record）；改到 PR 自己其他檔案的 push 不涵蓋，要轉回 Draft 再跑 pr-ready。`pr_loop.py` 與 `mark_ready.py` 一律不接受。轉回 Draft 會結束 signal（actor 與 merge train 轉 Draft 後會移除 label）。`gh pr ready` 與寫 signal 之間若 PR 又經過一次 Draft → Ready，生產者無法分辨哪一次是它驗證的，什麼都不寫（`DRAFT-BLOCKED`），要由人轉回 Draft 再跑 pr-ready。
- **補救：**signal 缺少或過期一律是：由人把 PR 轉回 Draft，再跑 pr-ready。`pr_gate.py` 拒絕不是 Draft 的 PR，Ready 的 PR 無法原地補簽。
- **一開始就是 Ready 的 PR：**`issue-to-pr` 的 `create_pr.py --ready`（只在使用者明確要求時）建立的 PR 沒有 Draft → Ready 事件，永遠不會有有效的 signal，自動化會忽略它；要處理就先轉成 Draft。
- **`--wait` 的 pin：**固定 PR 的 title、body、HEAD、head/base branch 名稱與 review/留言內容，不包含 label；label 的檢查由 gate 自己做（上述三個步驟）。
- **人工補簽（例如 signal 機制上線前就已經是 Ready 的 PR，或上述中斷之後的補救）：**用與自動化相同的帳號，依下列順序做：(1) 讀完整 timeline（`gh_runtime.timeline_events`），呼叫 `a = ready_signal.assess(head, labels, events, viewer)`，`head` 是你確認過的 PR HEAD；`a.state` 是 `inconsistent` 就停下來（PR 在最後一次 Ready 之後被轉回 Draft，或 label 與 timeline 對不上），否則 `rid = a.ready_event`（PR 最後一次 `ready_for_review` 事件的 id；`None` 表示 PR 從來沒有經過 Draft → Ready，無法補簽）。(2) 先在 PR 留一則以 marker 結尾的留言：內容用 `ready_signal.marker_comment(head, "maintainer", rid)` 產生，第一行是 `## Ready for Review: verified`（改寫內容時第一行與最後一行都不能動；只有這種結構的留言算），最後一行是 `<!-- pr-ready:verified head=<完整 40 字元 SHA，小寫> ready=<rid> by=maintainer -->`。(3) PR 上若已有舊 label，先移除並確認已移除，最後才加 label：順序不能反，label 必須在留言之後加，才是 Ready 之後的新事件。(4) 再 assess 一次，必須是 `valid` 且 `marker_ready == rid`。(2) 到 (3) 之間若有人把 PR 轉 Draft 再轉 Ready，這則留言只是無效的簽章（`stale-epoch`），從 (1) 重做。

## 本機測試

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile scripts/*.py
```

wait 模式也會固定 evidence JSON 與引用的本機 report/log/artifact（PR 自己 commit 的檔案固定為它在 PR head 的 Git blob，復原起始 branch 後仍以同一事實驗證；未被 Git 追蹤的 `.pr-ready` 檔案固定 bytes）、PR HEAD/base/branch、fetched base policy ref、title/body；任何變動均停止。同時查詢完整 current-HEAD Actions runs，workflow 尚未完成（即使可見 checks 全綠、dependent jobs 還沒建立）仍等待；new run/rerun 不得遮掉之前 active run/attempt，API/metadata 不完整則阻擋，確定空清單支援無 Actions 的 repo。歷史 terminal workflow 結論只證明已結束，仍以 current checks/exemption 決定品質。pending exemption 仍持續等待；真正的 non-CI blocker、未知 metadata/API error 則立即停止。主 Agent 必須持續監看 attached process，不可把 local attestations 搬進 GitHub Actions 或背景放著就結束。

純單元測試不會連接 GitHub，亦不會更動任何真實 PR。需在實際 repo/authenticated `gh` 環境驗證 end-to-end。

## 外部規格

- [OpenAI / Codex skills](https://learn.chatgpt.com/docs/build-skills)
- [OpenAI / Codex subagents](https://learn.chatgpt.com/docs/agent-configuration/subagents)
- [Claude Code skills](https://code.claude.com/docs/en/skills)
- [Claude Code subagents](https://code.claude.com/docs/en/sub-agents)
- [Antigravity skills](https://antigravity.google/docs/skills)
- [Antigravity custom subagents](https://antigravity.google/docs/subagents)
- [GitHub CLI PR checks](https://cli.github.com/manual/gh_pr_checks)
