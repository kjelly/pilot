# Verification Spec — wazuh-manager-migrate-hotfix（`pilot hotfix wazuh-manager-migrate`）

> 版本：v0.2（matcher 已以 `pilot verify` 對真實 VM 逐列驗過 pass 與 trigger 兩種狀態；實跑日期、tested revision 與 verdict 只記在 evidence，操作流程與踩過的雷見 runbook）
> 對齊規範：`docs/verification/wazuh-manager.md`（單節點 Docker 部署的驗收契約，C1、C2、C3、C12 是本 spec 的事後驗收子集）、
> `docs/verification/wazuh-fim-agent-skew-hotfix.md`（hotfix 的流程、stage gate 與 fail-closed 寫法的範本）。
> 維護者：sre

## Acceptance contract

### 需求（Requirement Brief）

使用者原話：「新增 hotfix 指令，作用是將 wazuh manager 服務從 A 主機變到 B 主機，服務可以中斷，但是不要遺失資料。」

使用者確認的設計決定（2026-12-07）：

| 決定 | 內容 |
|------|------|
| 搬移方式 | **冷備份串流**：停 A 的三個容器 → 把全部 persistent volume 與 `/opt/pilot/wazuh-docker` 打成帶 sha256 的冷備份 → 傳到 B 還原 → 在 B 啟動並驗證。不用 restic，不用 Wazuh cluster 或 indexer snapshot，也不重新註冊 agent（會丟掉 agent ID 與歷史關聯） |
| 傳輸 | **A 直接傳到 B**（A 對 B 以本次 run 才存在的暫時金鑰 ssh），不經 controller |
| Agent | 納入 hotfix 最後一步：B 驗證通過後，以新的 `wazuh_manager_host` 重跑 `wazuh-fim`，agent 沿用原本 `client.keys` |
| A 的收尾 | 容器停止並保留全部資料與冷備份；**inventory 不由 hotfix 修改**，結尾明確要求操作者把 `wazuh-manager` group 從 A 換成 B |

### 資料保證的範圍（寫明，不是遺漏）

「不遺失資料」定義為：**A 在停機那一刻已經持有的資料**（manager 的 etc／queue／logs／全部 agent 登記與 `client.keys`、indexer 的全部索引、憑證與 compose）在 B 上逐位元組等價，並且 A 上的原始資料全程不被修改、搬完後仍保留。

**不在保證內**：停機期間 agent 仍在送出的事件。agent 端有自己的送出緩衝，緩衝滿了之後的事件會被 agent 丟掉；hotfix 無法讓這段期間的事件進入 manager。計畫畫面必須說明這一點。

### 指令

`pilot hotfix wazuh-manager-migrate --from <A 的 inventory 名稱> --to <B 的 inventory 名稱>`

旗標與 `pilot deploy` 相同語意：`--dir`、`-i/--inventory`、`--timeout`、`--stage`、`--staging-attested-within-hours`、`--force`、`--preview-only`。inventory 解析、stage／confirm gate 重用 deploy 的同一份實作。`--limit` **不支援**（來源與目標由 `--from`／`--to` 指定，沒有「限縮」的意義）。`--from` 與 `--to` 都必填且必須是不同的 inventory 主機。

**v1 刻意不支援**：`--actions`／`--presentation`／`--trace-out`、`--component`、`--action`（理由同 `wazuh-agent-skew`）；A 已有主機 rsyslog reader 的 manager（見 §5，一律拒絕）；多於一台的 `wazuh-manager`。

### 流程

1. **偵測（唯讀，不需 stage 確認）**
   - A：必須是 inventory `wazuh-manager` group **唯一**的一台，且就是 `--from`。以既有 `wazuh-transaction.py manager-version` 讀原生版本 V（4.14.x）。沒有任何進行中的 Wazuh writer 或未完成 journal（helper 自己讀 `/var/backups/pilot/wazuh` 的 marker，與 agent-skew 同寫法）。三個容器（`single-node-wazuh.{manager,indexer,dashboard}-1`）都在。A 沒有主機 rsyslog reader（有就以 typed 原因拒絕）。
   - B：必須是 inventory 內的另一台主機，在 `docker` group（docker／compose 已就緒），**不在** `wazuh-manager` group，**完全沒有** Wazuh 中央元件的痕跡（沒有 `single-node` compose project 的容器或 volume、沒有 `/opt/pilot/wazuh-docker`、沒有 writer marker）。OS family 與 A 相同、x86_64、Docker 的 data-root 可用空間足以容納「冷備份一份 + 還原後的資料」。
   - 版本與映像：B 能取得與 A **完全相同的 image 身分**（記錄 A 上三個 image 的 ID／digest；B 上 pull 後必須相同）。取不到或不同就拒絕，不改用別的 tag。
   - 容量：A 的備份暫存與 B 的 staging 都套用「大小 × 1.2 + 1 GiB」規則（與 coordinator 的 `capacity` 相同公式，helper 內獨立實作並以測試鎖住兩邊一致）。
2. **計畫**：印出 `A／B／V／資料量／image 身分／停機的服務清單`，並明確寫：(a) 中央停止接收與查詢事件直到切換完成；(b) 停機期間 agent 的事件不在保證內；(c) 搬完 A 上資料保留、容器停止，inventory 要由操作者修改，沒改之前**不要**對 A 跑 `pilot deploy`（見 §5）。
3. **確認**：互動預設 No；`--force` 略過；`--preview-only` 只做 1–2（結束碼 0）。stage 提示沿用 deploy 的 `promptStageDecision`／`--stage`。
4. **套用（一次 `ansible-playbook`；Play A 唯讀判定、Play B 逐步變更）**
   - Play A（A 與 B，`any_errors_fatal`，**唯讀**）：重新偵測，並在任何變更之前做完所有拒絕判斷（stage／confirm、兩台各自的環境 group cross-check、prod attestation、B 全新判定、image 可取得性、容量、writer 閒置）。任何一台失敗，整次在 Play B 之前結束。
   - Play B（順序即保證）：
     ① 兩台各取得 host-wide Wazuh writer（`writer-claim`，之後每個變更動作以 `--owner` 驗證）；
     ② 在 B 預先 pull 並確認 image 身分（A 還在跑，這一步不造成停機）；
     ③ `stop-source` 在 writer 之下、**第一個變更之前**（寫 journal、改重啟政策、停止任何容器之前）把操作者確認過、Play A 觀察到的來源狀態重讀一次並逐項比對：A 的原生版本、三個容器各自的 image 身分（`Config.Image` 與 `Image`，與 ② pull 用的同一個字串）、沒有主機 rsyslog reader、沒有 `migrated-away.json`；任何一項與確認過的不同，整次以 `its state changed after the plan was shown`（或該項既有的拒絕文字）拒絕，A 完全沒有被動，rescue 走既有路徑（沒有 journal，所以 `resume-source` 不啟動任何東西、不改任何 policy）。再判斷一次 A 的冷備份容量（Play A 判斷過，資料量可能在兩者之間成長，不夠就拒絕，A 完全沒有被動；容量排在身分檢查之前，因為 `du` 可能要數分鐘，這樣讀到身分之後到動手之間的視窗最短）；之後才記錄三個容器的重啟政策並全部改成 `no`（官方 compose 是 `restart: always`，不改的話冷備份期間 docker 重啟會把 A 的 stack 帶回來），確認改成功才**依序**停止 A 的 manager → dashboard，等 manager 內的 filebeat 送完（觀察 indexer 的 `wazuh-alerts-*` 文件數連續兩次不變），**此時**記錄 indexer 的文件數與各索引 health，再停 indexer；全部 persistent volume 只在三個容器都停止後才讀；
     ④ 在 A 建立冷備份：每個 volume 與 `/opt/pilot/wazuh-docker` 的 tar（`--acls --xattrs --numeric-owner --sparse`），產生 `(path, size, mode, sha256)` 的檔案清單與整體 sha256；
     ⑤ 以暫時金鑰從 A 傳到 B（金鑰只存在於本次 run：B 的 `authorized_keys` 條目帶 `restrict,from=<A 位址>` 與標記字串，A 的私鑰在 `always` 區段刪除）；B 上重算 sha256，不符就拒絕並走失敗處理；
     ⑥ 在 B 還原（volume 名稱、owner、權限、xattr 與 A 相同）、重建 compose project，啟動三個容器；
     ⑦ 驗證 B：三個容器 running、原生版本等於 V、`central-verify`（與 `wazuh-manager.md` C12 同一個檢查）、`client.keys` 的 sha256 與 A 相同、agent 登記數與 A 相同、indexer 的文件數不小於 ③ 記錄的數字、還原後的檔案清單與 A 的清單逐筆相同；
     ⑧ 驗證全部通過、A 收尾之後才進入 Agent 切換（Play C）：只對 `wazuh-fim` group 裡 `/etc/hosts` 的 manager 別名目前指向 A 位址的 agent，把別名改指 B，先以該 agent 自己的 writer claim 確保 `wazuh-agent.service` 的啟動預算 drop-in（wazuh-fim C12），再重啟 `wazuh-agent`（取不到 claim 或裝不了預算時不重啟，該 agent 標為 failed）；等切換前在 A 上為 Active 的 agent 在 B 變成 Active；
     ⑨ 收尾：在 A 留下 `migrated-away.json`（記錄 B、時間與 V）、A 的容器維持停止，刪除 B 上的 staging 冷備份（A 上的保留）、移除兩邊的暫時金鑰、釋放兩台的 writer。
   - **失敗處理（不是 rollback 的承諾，是順序與證明的承諾）**：「切換有沒有發生」只由 A 上的 `migrated-away.json` 決定（rescue 執行當下重新讀這個檔案，不是 run 記住的旗標；讀不到就是「不知道」）。沒有這個檔案時：先移除 B 的容器並證明一個都不剩，才重新啟動 A 的三個容器；再證明 A 的三個容器都在 running、manager 回應、indexer 的 `_cluster/health` 至少是 yellow（red 或讀不到 status 都不算）、重啟政策已依 journal 還原，才清除 B 上本次建立的東西並釋放 writer。任何一步沒有被證明（回傳碼加上 helper 自己的回答，不是「這個 task 跑過了」），後面的步驟都不做，兩台的 writer claim 保留，只移除暫時金鑰；journal 只在它對應的步驟被證明時才被刪（A 的隨 `resume-source`、B 的隨 `cleanup-target`），沒被證明的步驟留下的 journal 還在（A 的 journal 是三個容器原本 restart policy 的唯一記錄，手動收尾要先讀它，見 runbook §5.3）。有這個檔案時（切換已發生）：**不**啟動 A（會造成兩個 manager 同時持有同一份 `client.keys`），也不再把任何 bookkeeping 失敗當成需要回復的失敗；agent 切換之後的失敗只回報哪些 agent 已切換、哪些還沒，並要求依 runbook 重跑 agent 切換。讀不到標記時：什麼都不啟動、不移除，claim 與 journal 保留。rescue 只印一行 `PILOT_MIGRATE_RESCUE`（cutover、target_stopped、source_resumed、target_cleaned、claims_kept），指令據此告訴操作者兩台主機的狀態，沒有這一行或讀不到就說「不知道」。切換之後的善後（清 journal、移除暫時金鑰、釋放 writer）是 bookkeeping：失敗或那台主機連不上都不會讓搬移進入 rescue、也不會跳過其他主機上的善後或 agent 切換；結果由 `always` 區段最後一行 `PILOT_MIGRATE_CLEANUP`（各項 `removed`／`released`／`cleared`／`kept`／`na`／`left`；journal 的清除任務沒有執行時不回報 `na`：被證明的 rescue 步驟刪掉的是 `cleared`、回復沒有被證明而保留的是 `kept`、切換已發生卻沒有任何步驟刪掉的是 `left`）如實回報，最後一個 play 指名還留著的主機並讓整次 run 失敗（搬移本身已完成）。claim 有沒有釋放只看這一行，不由 rescue 的 `claims_kept`（決定）推論；釋放的決定只由 rescue 的 run_once 執行者的事實做出，不讀可能在 rescue 之前就掉線的主機的事實。Play C（agent）只在 Play B 證明切換點已過（`migrated-away.json` 已寫成）時才動 agent，否則拒絕並指名原因。controller 被殺或逾時：writer marker 與暫時金鑰會留著，`inspect` 看到會拒絕，要依 runbook 手動收尾。
5. **結果**：印 `A 已停止並保留資料／B 已驗證／N 個 agent 已切換／M 個未連線（切換前就不是 Active）`，並明確印出「請把 `wazuh-manager` group 從 A 換成 B」。結果取自套用當下重新讀到的 marker，不是偵測階段的快照；A、B 任何一個沒被回報完成就是失敗。

### Fail-closed 清單（全部在任何變更之前拒絕，並指名原因）

- `wazuh-manager` group 不是恰好一台，或那一台不是 `--from`；`--to` 不存在、等於 `--from`、不在 `docker` group、或已在 `wazuh-manager` group；
- A：已有 `migrated-away.json`（已經搬走過）；原生版本讀不到或不是 `4.14.x`；有 writer 或未完成 journal；三個容器不齊；有主機 rsyslog reader；登記表有版本 `(null)` 的 agent（與升級 hotfix 相同的理由：#476 的缺列狀態，搬過去只是把問題搬過去）；
- B：有任何 Wazuh 中央元件痕跡；OS family 或架構與 A 不同；取得的 image 身分與 A 不同；容量不足；
- 兩台之一的環境 group 與 `--stage` 不一致，或缺少 staging／prod 確認、prod attestation；
- A 無法 ssh 到 B（在變更前以不改任何東西的連線探測確認，探測用的也是暫時金鑰，同樣會被清除）。

### 與既有元件的邊界

- **不是 `wazuh-manager-upgrade`**：不改版本；B 的版本必須等於 A 的。要升級先走 `pilot hotfix wazuh-manager-upgrade`，再搬。
- **不是 decommission**：不 deregister 任何 agent，不動 `client.keys` 內容。
- **不修改 `wazuh-transaction.py`**：只以既有的 `manager-version`、`writer-claim`、`writer-release`、`central-verify` 呼叫它；冷備份、傳輸與還原由專用 helper `wazuh-manager-migrate.py` 完成。與 coordinator 重複的常數（備份根目錄、compose project 名稱 `single-node`、volume 擁有權判斷、容量公式）由 regression test 鎖成一致（AGENTS.md §5.7）。
- **A 之後被 `pilot deploy` 重新套用 → 兩個 manager 持有同一份 `client.keys`（split-brain）**：這是本功能最大的後續風險。`migrated-away.json` 存在時，`wazuh-manager-apply.yml` 必須 fail closed（見「已確認的設計決定」#1）。

## 1. 目標系統

| 項目 | 值 |
|------|----|
| Hostname / Inventory group | 來源 A：`wazuh-manager`（唯一一台，= `--from`）；目標 B：`docker`、不在 `wazuh-manager`（= `--to`）；agent：`wazuh-fim`（只在 Agent 切換步驟被動到） |
| OS / version | Ubuntu 22.04／24.04 與 AlmaLinux 9；x86_64；A、B 必須同 OS family |
| 角色 | 一次性、day-2、opt-in 的環境修正；沒有 contract、不進 `site.yml`、不是 component（內部入口 playbook，§4.0） |
| 套用範圍 | A：三個容器的停止、`/var/backups/pilot/wazuh` 的暫存冷備份與 `migrated-away.json`；B：docker volume、`/opt/pilot/wazuh-docker`、compose project、`/var/backups/pilot/wazuh` 的 staging；agent：`wazuh-fim` 的 manager 位址別名 |
| 風險等級 | High（服務中斷；兩台同時持有同一份 `client.keys` 的 split-brain 風險；9 GB 等級資料搬移） |

> **驗收對象**：C1–C7、C12、C13 驗 **B**；C8–C10 驗 **A**；C11 兩台都要跑。`pilot verify` 對一個 group 一律跑全部 row，所以每一列自己讀結果 marker 的 `role`：不屬於這台主機的列回 0（不適用），沒有 marker 的主機（根本沒搬過）回 1，因此不論 `-l` 指向 A、B 或兩台，結果都不會因為「列放錯主機」而假失敗或假通過。
> 事實來源是 AGENTS.md §0.1：A、B 的名稱來自你實際執行的 inventory，不是 spec 猜的；結果 marker 才是「這次實際搬了誰」的依據。

## 1.5 依賴變數契約

| 變數名稱 | 說明/用途 | 是否必填 | 預設值 |
|---------|----------|---------|--------|
| `pilot_migrate_source` | A 的 inventory 名稱（`pilot hotfix` 以 `--from` 帶入） | 是 | 無 |
| `pilot_migrate_target` | B 的 inventory 名稱（`pilot hotfix` 以 `--to` 帶入） | 是 | 無 |
| `pilot_migrate_mode` | `apply`（預設）或 `observe`（只跑 Play A 的唯讀偵測，`pilot hotfix` 用它產生計畫）；其他值被拒絕 | 否 | `apply` |
| `pilot_migrate_confirmed_version` | 操作者在計畫畫面確認過的 A 的 manager 原生版本（`pilot hotfix` 單次以 `-e` 帶入、不持久化）；Play A 與 `stop-source`（在 writer 之下、第一個變更之前重讀 A 的原生版本）都拿 A 的實際版本與它比對，不同就整次拒絕，避免確認之後 A 被改動（TOCTOU）。沒有給時（vm-target 的 chain 不經 `pilot hotfix`）以 Play A 自己觀察到的版本當確認值，與 skew hotfix 相同 | 套用時是 | 無 |
| `stage`、`confirm_staging`、`confirm_prod`、`staging_attested_within_hours` | 同 §4.3 的 stage gate | 視 stage | `sandbox`／`false`／`false`／`168` |

`pilot_migrate_source`／`pilot_migrate_target` 在 `hosts:` 以 `default('!all')` 讀取（讓不帶 `-e` 的 `--syntax-check` 通過），所以 playbook 的第一個 play 是只在 controller 上、唯讀的 gate：兩者都要給、各是單一 inventory host 名稱（不是 pattern 或 group）、互不相同，否則結束碼 2、沒有任何主機被動到。

本 playbook **不**新增任何 inventory 輸入：A 與 B 之外的一切（版本、image 身分、volume 清單、位址）都從主機實際狀態讀取（§5.9），所以沒有 contract `groupVars`、也沒有 `group_vars/*.example.yml`。`wazuh_manager_host` 是 `wazuh-fim` 既有的輸入，由 hotfix 在 ⑧ 以 `-e` 單次帶入，不持久化。

## 2. Checklist

> matcher 已對真實 VM 上的 `pilot verify` 驗過：每一列都分別看過 pass 與會被故意製造的 FAIL 狀態（見 evidence 與 runbook §5）。寫法一律用「正邏輯 + `echo 0/1`」，缺工具時回 1；Command 裡不能有 `{{ }}`（Ansible ad-hoc 會把它當 Jinja 展開）。

| ID  | Category | Check | Expected | Command |
|-----|----------|-------|----------|---------|
| C1 | container | B 上 `single-node-wazuh.manager-1`、`.indexer-1`、`.dashboard-1` 三個容器都是 running | 0 | sh -c 'r=$(sed -n "s/.*\"role\": *\"\([a-z]*\)\".*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); test "$r" = source && { echo 0; exit 0; }; test "$r" = target || { echo 1; exit 0; }; command -v docker >/dev/null 2>&1 || { echo 1; exit 0; }; n=0; for c in manager indexer dashboard; do test -n "$(docker ps -q --filter "name=^single-node-wazuh.$c-1$" --filter status=running 2>/dev/null)" && n=$((n+1)); done; test "$n" = 3 && echo 0 || echo 1' |
| C2 | version | B 的 manager 原生版本等於結果 marker 記錄的來源版本 V | 0 | sh -c 'r=$(sed -n "s/.*\"role\": *\"\([a-z]*\)\".*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); test "$r" = source && { echo 0; exit 0; }; test "$r" = target || { echo 1; exit 0; }; test -x /usr/local/sbin/pilot-wazuh-transaction || { echo 1; exit 0; }; want=$(sed -n "s/.*\"version\": *\"\([^\"]*\)\".*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); got=$(/usr/local/sbin/pilot-wazuh-transaction manager-version 2>/dev/null | sed -n "s/.*\"version\": *\"\([^\"]*\)\".*/\1/p"); test -n "$want" && test "$want" = "$got" && echo 0 || echo 1' |
| C3 | functional | `central-verify` 通過（與 `wazuh-manager.md` C12 同一個檢查：已註冊 agent 不高於 manager、沒有未完成交易、daemon 與 indexer API 健康） | 0 | sh -c 'r=$(sed -n "s/.*\"role\": *\"\([a-z]*\)\".*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); test "$r" = source && { echo 0; exit 0; }; test "$r" = target || { echo 1; exit 0; }; test -x /usr/local/sbin/pilot-wazuh-transaction && /usr/local/sbin/pilot-wazuh-transaction central-verify >/dev/null 2>&1 && echo 0 || echo 1' |
| C4 | integrity | B 的 `client.keys` sha256 等於 marker 記錄的 A 的值（agent 沿用原 enrollment 的前提） | 0 | sh -c 'r=$(sed -n "s/.*\"role\": *\"\([a-z]*\)\".*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); test "$r" = source && { echo 0; exit 0; }; test "$r" = target || { echo 1; exit 0; }; want=$(sed -n "s/.*\"client_keys_sha256\": *\"\([0-9a-f]*\)\".*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); got=$(docker exec single-node-wazuh.manager-1 sha256sum /var/ossec/etc/client.keys 2>/dev/null | cut -d" " -f1); test -n "$want" && test "$want" = "$got" && echo 0 || echo 1' |
| C5 | integrity | B 上 manager 的 agent 登記筆數等於 marker 記錄的 A 的筆數（`agent_control -l` 的實際輸出，不是 `client.keys` 行數） | 0 | sh -c 'r=$(sed -n "s/.*\"role\": *\"\([a-z]*\)\".*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); test "$r" = source && { echo 0; exit 0; }; test "$r" = target || { echo 1; exit 0; }; want=$(sed -n "s/.*\"agent_count\": *\([0-9]*\).*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); got=$(docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_control -l 2>/dev/null | grep -c "^   ID:"); test -n "$want" && test "$want" = "$got" && echo 0 || echo 1' |
| C6 | integrity | B 的 indexer 的 `wazuh-alerts-*` 文件總數不小於 marker 記錄的 A 在停機時的數字（索引資料搬完整；只許更多不許更少，因為 B 啟動後可能已有新事件） | 0 | sh -c 'r=$(sed -n "s/.*\"role\": *\"\([a-z]*\)\".*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); test "$r" = source && { echo 0; exit 0; }; test "$r" = target || { echo 1; exit 0; }; want=$(sed -n "s/.*\"alerts_docs\": *\([0-9]*\).*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); got=$(docker exec single-node-wazuh.indexer-1 curl -sk --cacert /usr/share/wazuh-indexer/config/certs/root-ca.pem --cert /usr/share/wazuh-indexer/config/certs/admin.pem --key /usr/share/wazuh-indexer/config/certs/admin-key.pem https://wazuh.indexer:9200/wazuh-alerts-*/_count 2>/dev/null | sed -n "s/.*\"count\": *\([0-9]*\).*/\1/p"); test -n "$want" && test -n "$got" && test "$got" -ge "$want" && echo 0 || echo 1' |
| C7 | integrity | B 上還原後的檔案清單（path、size、mode、sha256）與 A 的冷備份清單逐筆相同，marker 記錄 `manifest_mismatches` 為 0 | 0 | sh -c 'r=$(sed -n "s/.*\"role\": *\"\([a-z]*\)\".*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); test "$r" = source && { echo 0; exit 0; }; test "$r" = target || { echo 1; exit 0; }; n=$(sed -n "s/.*\"manifest_mismatches\": *\([0-9]*\).*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); test "$n" = 0 && echo 0 || echo 1' |
| C8 | source | A 上三個容器都**不是** running，且重啟政策都是 `no`（官方 compose 是 `restart: always`，不改的話 A 重開機或 docker 重啟就會把 manager 帶回來，與 B 同時持有同一份 `client.keys`） | 0 | sh -c 'r=$(sed -n "s/.*\"role\": *\"\([a-z]*\)\".*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); test "$r" = target && { echo 0; exit 0; }; test "$r" = source || { echo 1; exit 0; }; command -v docker >/dev/null 2>&1 || { echo 1; exit 0; }; bad=0; for c in manager indexer dashboard; do name=single-node-wazuh.$c-1; docker inspect "$name" >/dev/null 2>&1 || continue; test -z "$(docker ps -q --filter "name=^$name$" --filter status=running 2>/dev/null)" || bad=$((bad+1)); docker inspect "$name" 2>/dev/null | grep -A1 "\"RestartPolicy\"" | grep -q "\"Name\": \"no\"" || bad=$((bad+1)); done; test "$bad" = 0 && echo 0 || echo 1' |
| C9 | retention | A 上 persistent volume 全部仍在，數量等於 marker 記錄的搬移前數量（A 的資料保留作為回復點） | 0 | sh -c 'r=$(sed -n "s/.*\"role\": *\"\([a-z]*\)\".*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); test "$r" = target && { echo 0; exit 0; }; test "$r" = source || { echo 1; exit 0; }; want=$(sed -n "s/.*\"volumes\": *\([0-9]*\).*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); got=$(docker volume ls -q --filter label=com.docker.compose.project=single-node | wc -l); test -n "$want" && test "$want" = "$got" && echo 0 || echo 1' |
| C10 | guard | A 上 `migrated-away.json` 存在（`wazuh-manager-apply.yml` 以它拒絕重新套用，避免 split-brain；見「已確認的設計決定」#1） | 0 | sh -c 'r=$(sed -n "s/.*\"role\": *\"\([a-z]*\)\".*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); test "$r" = target && { echo 0; exit 0; }; test "$r" = source || { echo 1; exit 0; }; test -s /var/backups/pilot/wazuh/migrated-away.json && echo 0 || echo 1' |
| C11 | transaction | 兩台都：writer 已釋放（沒有 `writer-active.json`）、暫時傳輸金鑰已移除（`authorized_keys` 沒有標記字串 `pilot-wazuh-migrate`，也沒有殘留的私鑰檔） | 0 | sh -c 'test -e /var/backups/pilot/wazuh/writer-active.json && { echo 1; exit 0; }; grep -qs "pilot-wazuh-migrate" /root/.ssh/authorized_keys && { echo 1; exit 0; }; ls /var/backups/pilot/wazuh/migrate-key-* >/dev/null 2>&1 && echo 1 || echo 0' |
| C12 | functional | B 上 agent 連線埠 1514／1515 與 API 55000 都在 listen；**沒有 `ss` 或 `ss` 失敗回 1** | 0 | sh -c 'r=$(sed -n "s/.*\"role\": *\"\([a-z]*\)\".*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); test "$r" = source && { echo 0; exit 0; }; test "$r" = target || { echo 1; exit 0; }; command -v ss >/dev/null 2>&1 || { echo 1; exit 0; }; out=$(ss -ltn 2>/dev/null) || { echo 1; exit 0; }; for p in 1514 1515 55000; do printf "%s\n" "$out" | grep -q ":$p " || { echo 1; exit 0; }; done; echo 0' |
| C13 | agents | 搬移前在 A 上為 Active 的 agent，在 B 上每一個都已回到 Active（最多等 120 秒；清單來自 marker 的 `active_agent_ids`，搬移前就不是 Active 的不列入）。清單合法地為空（搬移前沒有任何 Active 的 agent）時沒有東西要等，回 0；欄位不存在、格式不是 id 清單、或任何 id 不是純數字時回 1 | 0 | sh -c 'r=$(sed -n "s/.*\"role\": *\"\([a-z]*\)\".*/\1/p" /var/backups/pilot/wazuh/migration-result.json 2>/dev/null); test "$r" = source && { echo 0; exit 0; }; test "$r" = target || { echo 1; exit 0; }; f=/var/backups/pilot/wazuh/migration-result.json; grep -q "\"active_agent_ids\": *\[[^]]*\]" $f 2>/dev/null || { echo 1; exit 0; }; ids=$(sed -n "s/.*\"active_agent_ids\": *\[\([^]]*\)\].*/\1/p" $f 2>/dev/null | tr -d "\" "  | tr "," " "); for id in $ids; do case "$id" in *[!0-9]*) echo 1; exit 0;; esac; done; i=0; while test $i -lt 24; do bad=0; for id in $ids; do docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_control -i "$id" 2>/dev/null | grep -q "Status: *Active" || bad=1; done; test "$bad" = 0 && { echo 0; exit 0; }; i=$((i+1)); sleep 5; done; echo 1' |

> C1–C7、C12、C13 只對 B 有內容；C8–C10 只對 A；C11 對兩台各跑一次。對另一台主機這些列回 0 是「不適用」，不是「通過」：判斷依據是該主機自己 marker 的 `role`，沒有 marker 就回 1。行為上刻意用「正邏輯 + `echo 0/1`」，避免反邏輯 grep 在 ansible ad-hoc 下被判為 FAILED（`docs/verification-spec-template.md` 陷阱 1）。
> C2、C4–C7、C9、C13 讀 `migration-result.json` 的「期望值」，是因為「A 當時有多少」只有搬移當下才能量到；但「B 現在有多少」每一列都是**現場重新讀**（容器、indexer API、`agent_control`），不是 helper 剛寫下的結果，避免 spec 與實作由同一個 agent 寫出相同盲點（AGENTS.md §0.2）。

## 3. 證據收集

- 工具：`pilot verify docs/verification/wazuh-manager-migrate-hotfix.md -i <inventory> -l <B>`（C1–C7、C11–C13）、`-l <A>`（C8–C11）。
- 實跑：`pilot vm-target topology test --ephemeral` 對 `docs/topologies/wazuh-manager-migrate-topology.yaml`（A、B、agent 三台；實作階段才建立）執行，內含製造資料的 fixture（足以讓 indexer 與 agent 登記有可比對的內容）。
- 原始輸出：gitignored `.verification/` 或 pilot evidence store；不貼完整 transcript。
- Sanitized 摘要：`docs/evidence/wazuh-manager-migrate-hotfix/<change>.md`；runbook §0.5 連到最新一份。
- Row 數：13（等於 checklist row 數）。

## 4. PASS / FAIL 規則

- C1–C13 依 §1 的驗收對象全部 `pass` → hotfix 結束狀態 **PASS**。
- 另需 target 實跑證明的負向案例（不是 checklist row，但屬驗收）：
  1. **資料保留**：搬移後 A 的 volume 內容與搬移前逐位元組相同（以搬移前的檔案清單比對）。
  2. **傳輸損毀**：在 B 收到的冷備份動一個位元組，整次在 ⑥ 之前失敗，A 自動回到停機前狀態、B 被清乾淨、agent 未切換。
  3. **B 不是全新**：B 先放一個 `single-node` volume，整次在 Play B 之前被拒絕，A **完全沒有**被停。
  4. **image 身分不同**：讓 B 取得不同 digest 的 image，整次在停止 A 之前被拒絕（image 身分在 Play B 的步驟 ② 以 B 實際 pull 後的 ID 比對，不是 Play A 的唯讀判定）：A 的三個容器全程未停，B 與兩邊的暫時金鑰、journal 都被清乾淨。
  5. **A 有 writer**：製造 `writer-active.json`，整次在 Play B 之前被拒絕。
  6. **⑧ 之後失敗不啟動 A**：Agent 切換中途失敗，A 仍是停止的，輸出列出已切換與未切換的 agent。
  7. **重跑**：搬完之後再執行同一個指令，Play A 的 gate 看到 A 已有 `migrated-away.json`，以指名該檔案與下一步的訊息拒絕，不改動任何東西。
  8. **split-brain 防護**：搬完之後對 A 跑 `wazuh-manager-apply.yml`，被 `migrated-away.json` 擋下，三個容器維持停止。
  9. **A 的容量不足**：讓 A 的 `/var/backups/pilot/wazuh` 所在檔案系統的剩餘空間小於冷備份需要的量，整次在 Play A 被拒絕（訊息 `insufficient backup capacity before downtime`），A 的三個容器全程未停、重啟政策未改；另在停機前一刻讓空間不夠（writer 之下的再判斷）同樣在任何變更之前拒絕，A 沒有 journal。
  10. **停機後、切換前失敗且 B 的容器停不掉**：A 維持停止，兩台的 writer claim 與 journal 保留，輸出為 `PILOT_MIGRATE_RESCUE … target_stopped=no source_resumed=no … claims_kept=yes` 與 `PILOT_MIGRATE_CLEANUP … source_journal=kept target_journal=kept`，指令說回復沒有全部證實、journal 還在、不要重跑，且不說任何「沒有殘留」「已清除」「已釋放」。
  11. **回復過程中 journal 或重啟政策還原失敗**：A 沒有被證明回復，不清 B、不釋放 claim。journal 缺任何一個容器的原重啟政策（`policies` 不是剛好 manager、indexer、dashboard 各一個可用值，或這次 run 的 journal 不是 source journal）時，`resume-source` 在啟動任何容器之前拒絕：A 沒有被證明回復，B 不清，claim 保留，journal 與冷備份保留。
  12. **切換之後的 bookkeeping 失敗**：`migrated-away.json` 寫成之後 journal 清除、暫時金鑰移除或 writer 釋放失敗（回傳碼非 0，或那台主機連不上），不進 rescue、不啟動 A、不執行任何切換前的回復；其他主機上的善後與 agent 切換照常完成；`PILOT_MIGRATE_CLEANUP` 對沒做完的項目回報 `left`，最後一個 play 指名那台主機與項目並讓 run 失敗（不是綠燈）。
  13. **沒有 Active agent 的搬移**：搬移前 A 沒有任何 Active 的 agent，marker 的 `active_agent_ids` 是 `[]`，C13 回 0（沒有東西要等）；欄位不存在或含非數字的 id 時回 1。
  14. **搬移沒有完成時不動 agent**：Play B 在切換點之前被截斷（例如來源主機連不上，any_errors_fatal 下連不上的主機不會讓後面的 play 停下），Play C 拒絕（`The stack move did not finish in this run`），沒有任何 agent 的別名被改、`wazuh-agent` 沒被重啟、沒有 claim 被釋放。
  15. **釋放決定不讀沒被 rescue 到的主機**：rescue 前就掉線的主機保留 reset 時的事實；回復沒有被證明時（例如 B 連不上而移除不了 B 的容器）兩台的 claim 都保留（`PILOT_MIGRATE_CLEANUP … source_claim=kept target_claim=kept`），沒有任何 `writer-release`。
  16. **連不上的 agent 主機被指名**：`wazuh-fim` 的 agent 主機在證明任何事之前掉線，結果是 `unknown` 而不是 `skipped`：最後的失敗訊息列出它；別名不指向 A 的 agent 是 `skipped` 且不被列出。
  17. **claim 之後 A 的狀態改變**：Play A 與操作者確認之後、`stop-source` 之前，A 的狀態變了（受支援的 manager 升級在這段時間完成〔版本分支〕，或三個容器之一的 image 被換成別的 ref 或 id〔image 分支〕）。兩個分支結果相同：整次在 `stop-source` 的第一個變更之前被拒絕，輸出含 typed 文字 `its state changed after the plan was shown` 與兩個值（版本分支是 A 現在的版本與確認的版本；image 分支是 service、現在的 ref 與 id）與 `Nothing on the source was changed`；A 的三個容器的 StartedAt 與之前相同、restart policy 都還是 `always`、沒有 `migration-active.json` 與 `migrate-out-*`、A 上沒有任何 `docker update`／`stop`；rescue 印 `PILOT_MIGRATE_RESCUE cutover=no target_stopped=yes source_resumed=yes target_cleaned=yes claims_kept=no`，兩台的 claim 都已釋放，run 失敗。（Play A 的版本 gate 擋的是 Play A 之前就變了的版本；這一案擋的是 Play A 之後、claim 之後才變的，兩者都要。B 端 ⑦ 的版本比對保留，作為最後一道，只在停機與還原之後才拒絕。）

## 5. 例外與已知偏差

| ID | 例外內容 | 適用環境 | 期限 |
|----|---------|---------|------|
| — | 停機期間 agent 的事件不在資料保證內（agent 緩衝滿了之後被 agent 丟棄） | 所有環境 | 永久（設計如此） |
| — | A 已有主機 rsyslog reader（`wazuh-alert-delivery` 的 host-rsyslog 轉送）的 manager 一律拒絕：reader 的 offset／queue 狀態不在 volume 內，搬移會重送或漏送告警。只用 container 內建 `<syslog_output>` 的 manager（含目前正式環境）不受影響 | 所有環境 | 待有需求再開 |
| — | 不支援 airgap：B 必須能取得與 A 相同身分的三個官方 image | 所有環境 | 待有需求再開（可改用 `docker save`／`load`） |
| — | v1 只支援單一 `wazuh-manager` 與單節點 Docker 部署 | 所有環境 | 待有多 manager 需求再開 |
| — | controller 被殺或逾時：writer marker 與暫時金鑰會留著，由 runbook 的手動收尾處理 | 所有環境 | 永久 |
| M4 | B 的「全新」、port 與容量只在 Play A 判斷一次，claim 之後不在 B 上重判（`inspect-target` 沒有在 writer 之下再跑）。視窗內被人為改動時的傷害：B 多出 `single-node` 的 volume 或容量不夠時，`restore` 才拒絕（A 已經停機，白白停機，rescue 之後 A 回復）；B 多出 project 容器時 `stop-target` 拒絕，A 維持停止、claim 保留，要依 runbook 手動收尾。理由：B 不是操作者確認的狀態，也不受 A 的升級影響，只有人為改動才會發生；A 的狀態（版本、image、reader、away marker）已在 `stop-source` 於 claim 之下重讀，這是同一個 class 的另一半，列為後續工作 | 所有環境 | 後續工作 |

## 已確認的設計決定（2026-12-07，原待確認項）

| # | 決定 | 影響 |
|---|------|------|
| 1 | **加 split-brain gate**：`wazuh-manager-apply.yml` 在 stage gate 之後加一道 `tags: [always]` 的 fail-closed gate，`/var/backups/pilot/wazuh/migrated-away.json` 存在就拒絕，訊息指向 runbook 與「請先把 inventory 換成新的 manager」 | 動到一支既有 playbook：它的 spec（`wazuh-manager.md`）要同步變更紀錄、regression test 要鎖住 gate 的觸發與不觸發，並以 §4 負向案例 8 實跑一次 |
| 2 | **暫時金鑰**：A 在本次 run 內產生金鑰，公鑰以 `restrict,from=<A 位址>` 加進 B 的 root `authorized_keys`，傳完即移除；不建立 A→B 的長期信任 | C11 檢查兩台都沒有殘留；失敗與 `always` 區段都要清除 |
| 3 | **B 自行 pull image**：v1 只支援 B 能 pull 到與 A 相同身分的三個官方 image；取不到或身分不同就拒絕 | 不做 `docker save`／`load`；airgap 列為 §5 的已知偏差 |
| 4 | **Agent 切換只改 `wazuh-fim` 的 manager 位址別名**（`/etc/hosts` pin 與 `<address>`）；其他可能直連 A 的消費者只在結果裡列出，請操作者自行檢查 | 不盤點其他元件對 manager 位址的引用 |

## 變更紀錄

| 日期 | PR | 驗收語意變更 |
|------|----|--------------|
| 2026-12-07 | — | 初版草稿：`pilot hotfix wazuh-manager-migrate` 的 acceptance contract（尚未實跑、matcher 尚未 probe） |
| 2026-12-07 | — | 記錄使用者對四個待確認項的決定（split-brain gate、暫時金鑰、B 自行 pull、agent 只改別名）；checklist row 與 Expected 沒有變動 |
| 2026-12-07 | — | 變數契約對齊 playbook（移除 `target_group`、`pilot_migrate_switch_agents`，新增 `pilot_migrate_confirmed_version`）；C6 改用 `/usr/share/wazuh-indexer/config/certs/` 與 `https://wazuh.indexer:9200`（對齊 `wazuh-manager.md` C13）；C8 同時要求重啟政策為 `no`；C1–C13 加上依 marker `role` 的適用判斷（不屬於這台的列回 0、沒有 marker 回 1），讓 `pilot verify` 對任何 group 都能一次跑完全部 row。Expected 仍然都是 0 |
| 2026-12-07 | — | 實跑後修正四列 matcher（`pilot verify` 對真實 VM 的 probe 抓到）：C1／C8 不能含 `{{ }}`（Ansible ad-hoc 會當模板展開而失敗，改用 `docker ps --filter` 與 `docker inspect \| grep`）；C2 把 coordinator 的 `{"version": "x"}` 取出版本再比對（原本拿整段 JSON 與純版本字串比，永遠不相等）；C13 的 `Status:` 後面是多個空白。流程文字對齊實作：⑧ 是別名切換；image 身分在停止 A 之前的 Play B ② 比對；Play A 新增「來源已搬走過」的明確 gate。Expected 仍然都是 0 |
| 2026-12-07 | — | playbook 結構對齊：新增第一個唯讀 controller-only 的 host 輸入 gate play，`hosts:` 改以 `default('!all')` 讀 `pilot_migrate_source/target`，不帶 `-e` 的語法檢查可通過；checklist row 與 Expected 沒有變動 |
| 2026-12-07 | — | 修正 C13 的 matcher（Expected 仍是 0）：`active_agent_ids` 合法地為空（搬移前沒有 Active 的 agent）時原本因 `test -n "$ids"` 回 1，與「清單來自搬移前 Active 的 agent」的驗收語意不符；現在先以欄位存在與格式判斷（缺欄位、格式不對、非數字 id 回 1），空清單回 0。同步流程文字：③ 加入停機前的容量再判斷與重啟政策改 `no`、失敗處理改成「以 `migrated-away.json` 決定切換、先證明 B 停止再啟動 A、證明 A 回復再清 B、未證明就保留 claim 與 journal」，並新增 §4 負向案例 9–13。其餘 row 與 Expected 沒有變動 |
| 2026-12-08 | #532 | 收緊（不放寬）：切換點之後的善後失敗或主機連不上不得改變已完成搬移的結果（§4 案例 12 加上連不上的主機與善後結果的回報）；Play C 只在 Play B 證明切換點已過時才動 agent（新增案例 14）；釋放決定只由 rescue 的 run_once 執行者做出（案例 15）；連不上的 agent 主機被指名（案例 16）。checklist row 與 Expected 沒有變動 |
| 2026-12-08 | #532 | 收緊（不放寬）：`PILOT_MIGRATE_CLEANUP` 的 journal 欄位在清除任務沒有執行時不再回報 `na`（`kept`／`cleared`／`left`），報告不再說比 marker 證明的更多；playbook 印出的文字不再提到 marker 名稱（指令以名稱計數解析）。checklist row 與 Expected 沒有變動 |
| 2026-12-09 | — | 合併 main 後（#475 的 `agent-start-budget-ensure` 守衛 `TestRegression_WazuhAgentStartBudgetPrecedesEveryStartSite` 指名 Play C 的 agent 重啟）：重啟之前先取得該 agent 的 writer claim 並確保啟動預算 drop-in，重啟後釋放；沒有 checklist row、command、Expected 或變數契約變更 |
| 2026-12-09 | #532 | 收緊（不放寬）：`stop-source` 在 writer 之下、第一個變更之前重讀 A 的原生版本、三個容器的 image 身分、主機 rsyslog reader 與 `migrated-away.json`，與操作者確認的（`pilot_migrate_confirmed_version`、Play A 記錄的 `migrate_info.images` 的同一個字串）逐項比對，不符以 `its state changed after the plan was shown` 在任何變更之前拒絕（新增 §4 案例 17）；Play A 的版本 gate 保留，B 端的版本 gate 保留。§5 新增 M4（B 的狀態在 claim 之下不重判，後續工作）。沒有 checklist row、command、Expected 或變數契約的名稱變更 |
| 2026-12-10 | #532 | 收緊（不放寬）：`resume-source` 只接受這次 run 的 source journal 剛好記錄 manager、indexer、dashboard 各一個可用重啟政策；缺任何一個（缺、null、空、子集、多出未知服務、值不可用）或 journal 不是 source journal 時，在啟動任何容器、更新任何政策之前拒絕，journal 與冷備份保留（§4 案例 11 加上這一項）。原本只檢查「有記錄的 key」，缺的容器會被留在 `restart=no` 卻回報已證實回復。checklist row、command 與 Expected 沒有變動 |
| 2026-12-15 | #579 | 收緊（不放寬）：helper 等剛啟動的 stack 的四處（`resume-source` 等 indexer、等 manager 與還原 restart policy 之後的檢查，`start-target` 等還原後的 B）改用與 `wazuh-transaction.py` 逐字相同的共用等待程式：「indexer 就緒」由只要 HTTP 200 改為 `_cluster/health` 回 200 且 status 是 yellow 或 green；截止時間跟著 shard 進展走（沒有進展 1200 秒放棄、最多 3600 秒），取代原本固定的 600 秒（`resume-source`）與 900 秒（`start-target`）；manager 的等待受 1200 秒無進展上限限制。不改任何 checklist row、Expected 或變數契約；預設 `--timeout` 3h 沒有改（最壞失敗路徑的等待 3600 + 3600 + 1200 秒仍在其內，見 runbook §5.5）。**未涵蓋**：沒有用真正在恢復中的 indexer 驗證（模擬時鐘與 OpenSearch 文件形狀的回應）；red cluster 的 `_cluster/health` 實際 HTTP 狀態碼沒有擷取；冷備份、傳輸與還原本身的時間沒有量；target 實跑（migrate 鏈）搬移成功完成，其中 `start-target` 走共用等待，沒有進入停滯或上限失敗，探測次數與 shard 取樣結果沒有保存；`resume-source`、慢速或不健康的 stack 的等待、停滯窗與上限、rescue 沒有在 target 上跑過，涵蓋範圍以 `docs/evidence/wazuh-manager-migrate-hotfix/LATEST.md` 指向的紀錄為準。 |
