# Runbook — `pilot hotfix wazuh-agent-skew`：移除版本比 manager 新的 Wazuh agent

## 0. 一句話目標

部分主機的 Wazuh agent 版本比 Wazuh manager 新時，`pilot deploy` 無法重新安裝那些主機
（`wazuh-fim-apply.yml` 對 agent 版本 > manager 版本一律拒絕，沒有降級路徑）。這個指令把那些主機整理回
「沒有 agent」，之後用 `pilot deploy` 重新安裝即可，版本取 `wazuh_version`，未設定時為 manager 的版本。
驗收契約：[wazuh-fim-agent-skew-hotfix.md](../verification/wazuh-fim-agent-skew-hotfix.md)。

> 驗收證據：[最新 evidence](../evidence/wazuh-fim-agent-skew-hotfix/LATEST.md)（tested revision、tree、verdict、失敗路徑與未涵蓋範圍都在那裡）。

## 0.5 目前有效的事實快照

| 項目 | 內容 |
|------|------|
| 目標環境 | `pilot vm-target topology`，[wazuh-agent-skew-topology.yaml](../topologies/wazuh-agent-skew-topology.yaml)：4 台拋棄式 KVM VM（manager、相容 agent、Ubuntu 24.04 skewed agent、AlmaLinux 9.8 skewed agent） |
| inventory 事實 | `ansible-inventory --graph` 讀到：`wazuh-manager`＝`wsk-manager`；`wazuh-fim`＝`wsk-ok`、`wsk-deb`、`wsk-el`；`wazuh-skewed`＝`wsk-deb`、`wsk-el`。對齊決定 **A**：provision 這份宣告的拓樸，不從 spec 推測 |
| 製造 skew | [wazuh-agent-skew-fixtures.yml](../../playbooks/test/fixtures/wazuh-agent-skew-fixtures.yml)：用 pilot 自己的 playbook 部署 manager（4.14.1）與三台 agent，再 [wazuh-agent-skew-make-skew.yml](../../playbooks/test/fixtures/wazuh-agent-skew-make-skew.yml) 把 `wazuh-skewed` 兩台升到 4.14.9（套件在 pilot 之外被換掉，pilot 的 hold 改指向它） |
| 偵測到的狀態（真實輸出） | manager 4.14.1；`wsk-deb` 4.14.9-1、`wsk-el` 4.14.9-1（都是 skewed，都已向 manager 註冊）；`wsk-ok` 4.14.1-1（相容） |
| 對齊 | 用到的 vault／外部 state：無（只需要 `-e stage=sandbox`） |

正式實跑（candidate 綁定的 `vm-target topology test`，結果見上面連結的 evidence）：L1 syntax、L3 `--check --diff`、snapshot、L4 套用、
L5 驗收（skewed 兩台與 manager 各一份，全部 PASS）、L6 冪等 `changed=0`。鏈外另跑的 arm（下面四條是對 [pr-331.md](../evidence/wazuh-fim-agent-skew-hotfix/pr-331.md) 的 candidate `2db490d3` 跑的，早於 #522 對 Play B 與 helper 的修改，**沒有**對 #522 的 candidate 重跑；#522 的 candidate 另有它自己的競態 arm，見 [LATEST.md](../evidence/wazuh-fim-agent-skew-hotfix/LATEST.md) 指向的紀錄）：

- `--preview-only`：只印計畫，什麼都沒變。
- 某台有進行中的 Wazuh writer：在偵測階段整次拒絕、結束碼 1，其他主機與 manager 登記完全沒動。
- 真正的 `--force`：兩台 skewed 被移除，版本相容的主機完全沒動；重跑一次什麼都不做。
- hotfix 之後 `pilot deploy --component wazuh-fim --limit <被移除的主機> --force`：成功，兩台裝回與 manager 相同的版本，
  hold／versionlock 重建，向 manager 重新註冊為 Active。

## 1. 為什麼不是 `host decommission`

`wazuh-agent-decommission.yml` 只停服務並刪 `client.keys`，**保留套件與 hold**（讓 FIM 設定留著給未來重新註冊）。
所以 `wazuh-fim-apply.yml` 對那台主機仍然看到 V > M 而拒絕。hotfix 把套件、hold／versionlock、manager 登記與
遺留的 audit plugin 一起清掉，兩者互不呼叫。

## 2. 用法

```bash
# 只看計畫（唯讀，不會問 stage，不變更任何東西）
pilot hotfix wazuh-agent-skew --dir <workspace> -i inventory.yml --preview-only

# 互動：印出計畫 → 選 stage → 確認（預設 No）→ 套用
pilot hotfix wazuh-agent-skew --dir <workspace> -i inventory.yml

# 非互動：採用預設值並略過確認；staging／prod 必須明示
pilot hotfix wazuh-agent-skew --dir <workspace> -i inventory.yml --force [--stage staging|prod ...]
```

`pilot hotfix` 會把你確認過的**計畫**交給套用的 `ansible-playbook`：確認過的主機清單（`-e '{"pilot_hotfix_confirmed_hosts": [...]}'`）
與確認過的狀態（`-e '{"pilot_hotfix_confirmed_plan": {...}}'`：manager 的主機與版本，以及每台計畫主機的 kind、已安裝版本、
enrollment 的 ID 與 name；主機名稱一律小寫）。套用時 playbook 以它為準，狀態與它不同就拒絕（見下面「確認之後狀態改變」）。
playbook 本身是內部入口，不給 operator 直接跑；直接用 `ansible-playbook` 只在 vm-target 驗收或診斷時，沒有確認清單、
也沒有計畫與確認提示，這時以 playbook 自己的偵測當確認。

**`-e` 的順序**：`pilot hotfix wazuh-agent-skew` 仍會載入你的 vars 檔（`-e @file`，`--force` 自動採用 `.vault/main.yaml`），
但 pilot 自己的值（stage 與確認旗標、確認過的主機清單與計畫，以及只有偵測那一次（確認之前，含 `--preview-only`）才帶的偵測模式）放在它**之後**；Ansible 以最後一個 `-e`
為準，所以 vars 檔不能把 stage 改成別的、把確認旗標設成 true，或替換你確認過的計畫（target 實跑：vars 檔設了 `stage: staging`、
`confirm_prod: true` 與假的確認計畫，pilot 的值勝出）。這是 issue #494 的 agent-skew 這一半；
`pilot deploy` 的 `-e` 順序沒有改（vars 檔仍在最後，另案處理）。

**已知限制（base 與本變更相同，target 實跑發現）**：套用那次執行不傳 `pilot_hotfix_mode`，所以 vars 檔若寫了
`pilot_hotfix_mode: observe`，套用會變成唯讀觀察，pilot 回報這些主機沒有完成並以非 0 結束（fail closed，沒有任何變更）。
vars 檔因此**可以**把一次套用變成唯讀，但不能反過來把唯讀預覽變成套用。這一點由 kjelly/pilot#540 追蹤。

旗標與 `pilot deploy` 同語意：`--dir`、`-i/--inventory`、`--timeout`、`--limit`、`--stage`、
`--staging-attested-within-hours`、`--force`、`--preview-only`。`--limit` 只限縮要偵測與處理的 agent 主機，
manager 一律會被讀取。完成後：

```bash
pilot deploy --dir <workspace> -i inventory.yml --component wazuh-fim --limit <被移除的主機>
```

### 它會做什麼、不會做什麼

1. **唯讀偵測**：`wazuh-manager` group 必須恰好一台；讀它的原生版本 M，與每台 `wazuh-fim` 主機實際安裝的 agent
   版本比。版本比較**只在** `playbooks/apply/files/wazuh-agent-hotfix.py inspect` 做一次，嚴格大於 M 才算 skewed；
   Go 只讀 playbook 印出的 marker。版本相容或沒裝 agent 的主機一律不動。
   另有一種**residue** 主機：沒有 agent 套件、但套件遺留的 audit plugin 還在跑（上一次移除在卸載之後才失敗）；定義只有這一個
   （沒有套件**且** audit plugin 孤立），只有套件不在或殘留 `client.keys` 的主機**不是** residue、不會被動。
   residue 主機在計畫裡的動作是「清除遺留的 audit plugin（套件已不在）」，只重啟 auditd，不會被說成 skewed。
2. **整次 fail closed，而且拒絕都在變更之前**：M 讀不到、版本無法解析、套件狀態未知、有進行中的 Wazuh writer 或未完成
   journal、pilot 的 hold 檔內容不是 pilot 自己寫的格式……任何一台無法判定，整次在變更任何主機之前拒絕並指名原因。
   同一個階段（Play A，唯讀）還做完所有「不需要先變更才能判斷」的拒絕，因為逐台變更的 play 是 `serial: 1`，放在那裡的檢查對
   第二台會在第一台已被卸載之後才執行：stage／confirm、主機與 manager 的環境 group、prod attestation、你確認過的主機清單
   （計畫確認之後才變成 actionable 的主機會被拒絕，重新 plan 即可）、**偵測到的狀態與你確認過的計畫逐項比對**
   （manager 主機與版本、每台主機的 kind、已安裝版本、enrollment；任何不同都拒絕，見「確認之後狀態改變」）、manager 登記表與主機 `client.keys` 的比對
   （記錄的 ID 下是別的 name，或記錄的 name 以另一個 ID 登記，都拒絕，不猜；登記表比對也在偵測階段做，所以
   `--preview-only` 看得到）。逐台變更的 play 在取消登記之前再比對一次，因為兩者之間登記表可能變。
   **硬性依賴**：每台 skewed 主機要有 `ss`（判斷 audit plugin 有沒有孤立），EL 還要有 auditd 套件的 legacy restart
   action（`/usr/libexec/initscripts/legacy-actions/auditd/restart`）；沒有就在套件還裝著時拒絕，不會等卸載之後才發現。
3. **逐台變更**（`serial: 1`，第一個失敗就停）：取得 Wazuh writer → **重讀 manager 版本、再比對 manager 登記表**（第一個變更之前）→
   停 agent（helper 在 writer 之內重新偵測這台主機，與你確認過的狀態不同就在停任何東西之前拒絕）→ 在 manager 依**你確認過的
   ID 與名稱**取消登記（名稱對不上就拒絕，不猜）→ **再重讀一次 manager 版本** → 解除 pilot 的 hold／versionlock → 移除
   `client.keys`（刪除前再比對內容）→ **卸載套件（最後一個會讓主機看起來沒事的步驟）** → 讓 auditd 放掉遺留的 audit plugin →
   事後驗證 → 釋放 writer。逐台變更的 play 不讀偵測階段的快照，只讀你確認過的狀態與 helper 自己的回報。
4. **沒有 rollback**（套件卸載無法放回原位），但每一步冪等，順序讓卸載之前與之後的失敗都留在重跑接得上的狀態：
   卸載是唯一讓「agent 比 manager 新」不再成立的步驟，所以卸載之前的每一步（停服務、取消登記、解除 hold、移除
   `client.keys`）被中斷後，套件仍在、主機仍會被選到；卸載之後唯一可能殘留的是 audit plugin，也就是上面的 residue 主機，
   重跑同樣會選到。**重跑同一個指令即可接續。** 不在這個保證內的兩件事見下一節。
5. 在 manager 上刪除登記、卸載套件**不可復原**；確認提示明說這點。

### 確認之後狀態改變

偵測、確認與真正移除之間有時間差：agent 可能被降級或升級、重新 enroll，manager 可能被升版或改了登記。套用時每一處比對不符，
都以固定的 typed 文字在**變更該主機的任何東西之前**拒絕，該主機 `changed=0`，結束碼非 0（唯一的例外是下面「剩餘時間窗」的最後一段）；處理方式都是**重新跑
`pilot hotfix wazuh-agent-skew`**（重新偵測、重新 plan、重新確認）。

| 訊息（固定文字） | 意思 |
|---|---|
| `agent state changed since it was confirmed`（後面可能接 `: …` 或 `(kind)` 等） | 這台主機現在的狀態與你確認的不同：變成相容（不再比 manager 新）、kind 改變（skewed 與 residue 互換）、已安裝版本改變、enrollment 的 ID 或 name 改變／出現／消失，或計畫沒有列出這台但它現在需要處理。helper 的拒絕在括號裡指名是哪一項（`(kind)`、`(installed version)`、`(enrollment)`），不印值 |
| `manager release changed since it was confirmed`（後面可能接 `: …` 或 `(release)`） | manager 的原生版本或解析到的 manager 主機與計畫不同。**即使這個變動對這台 agent 的判定沒有影響（例如 4.14.1 變 4.14.2）也拒絕**：確認的是一個具體的版本，不是「大概相容」 |

結束時 `pilot hotfix` 的輸出會多一段「這是「確認計畫之後狀態改變了」的拒絕」。`pilot hotfix wazuh-agent-skew` 對它啟動的每一次
`ansible-playbook`（偵測與套用）固定輸出格式（`ANSIBLE_STDOUT_CALLBACK=default`、`ANSIBLE_CALLBACK_RESULT_FORMAT=json`，不上色），
不受你的 shell 或 `ansible.cfg` 影響。**只有在能證明**時才保證沒有任何主機被動到：輸出是固定的預設格式、沒有被遮蔽、只出現唯讀 play 的
橫幅（一個，且名稱是唯讀 play 的）、typed 拒絕文字出現在它與 `PLAY RECAP` 之間，而且 `PLAY RECAP` 存在（證明 run 走到結尾、輸出沒有被截斷）。
這時訊息說明沒有任何主機被動到，並提示重新執行同一個指令。其他一切——逐台變更的 play 已開始、輸出被截斷或是空的、被 Ansible 遮蔽、
橫幅不認得、拒絕文字只在 stderr——都**不保證**被拒絕的那台沒被動到（輸出只能判斷 play，不能判斷停在哪一步，沒有橫幅也不代表沒有開始逐台變更），
訊息假設它可能已被停止並停用、甚至已在 manager 取消登記，並說明重跑只在它仍比 manager 新時才會接續，manager 升版後它已相容時重跑
不會接續，要用 `pilot deploy` 重新納管（見下面「剩餘時間窗」）。 結果 marker
（`PILOT_HOTFIX_RESULT … kind= source= manager= registration=`）由 helper 在變更當下回報，Go 與你確認過的計畫逐項比對；
marker 與計畫不同、計畫主機被判成相容、marker 缺 outcome，都以非 0 結束，不會當成成功。

**剩餘時間窗（縮小，不是消除）**：逐台變更的 play 在**停 agent 之前**與**移除之前**各重讀一次 manager 的版本；最後一次重讀到真正卸載
之間只剩幾秒（helper 重新偵測、解除 hold、刪 `client.keys`、卸載），這段沒有跨主機的鎖——`wazuh-transaction.py` 的 writer
只管單一主機，沒有擋住 manager 在這幾秒內被升版（本變更刻意不修改它；manager 端的跨主機鎖是後續）。另外有一個已知的順序：
manager 的取消登記發生在兩次重讀**之間**，所以若 manager 恰好在停 agent 與取消登記的這段時間被升版，第二次重讀會讓 `remove`
被拒絕，但此時 agent 已被停止、已取消登記（套件仍在）。重跑同一個指令會重新偵測：如果 manager 升版之後這台 agent 已經相容
（例如 manager 從 4.14.1 升到 4.14.11），重跑只會回報沒有事情要做，**不會接續**，這台 agent 維持停止且已取消登記，要執行
`pilot deploy` 重新納管；如果它仍然比 manager 新，重跑會重新 plan 並接續，行為與「中斷之後」相同。
本節描述的是程式與 playbook 的行為與本機測試涵蓋的範圍；對 vm-target 的實跑只以 evidence 連結（第 0 節）所列的紀錄為準，
這裡不重述結果。

### 中斷之後

先重跑同一個指令（`--preview-only` 先看計畫也可以）；計畫會列出還在的 skewed 主機，以及卸載之後才失敗的 residue 主機。
下面兩種情況不會自己接續：

- **writer marker 殘留**：controller 被殺掉或逾時，逐台變更 play 的 `always` 區段來不及釋放 Wazuh writer，
  `/var/backups/pilot/wazuh/writer-active.json` 留著，之後 `inspect` 會以
  `a Wazuh writer or unfinished transaction is active on this host (writer-active.json)` 拒絕整次 run。
  `wazuh-transaction.py` 的設計是 marker 不會逾時或以 pid 推斷作廢，只能明確釋放。處理：先確認那台主機上沒有 pilot 或
  Wazuh 的 run 還在進行（沒有 `ansible`／`wazuh-agent-hotfix.py`／`wazuh-transaction.py` 程序，也沒有別的 session 在
  操作），再讀 marker（`component` 應為 `agent`、`mode` 為 `apply`，`owner` 是 32 位十六進位），確定是這次 hotfix 留下的才手動
  移除它；`agent-active.json`／`central-active.json` 是未完成的 transaction journal，不是 hotfix 的東西，要走既有的
  recovery，不要刪。**這段手動復原在 target 上實跑過（purge 期間 `SIGKILL` controller：下一次 run 指名拒絕、依上面的檢查移除 marker、重跑完成，見 [pr-331.md](../evidence/wazuh-fim-agent-skew-hotfix/pr-331.md)，candidate `2db490d3`，早於 #522，沒有對 #522 的 candidate 重跑），也有本機單元／整合測試涵蓋（marker 被拒絕、`always` 區段釋放）。**
- **卸載本身被殺掉**：dpkg／rpm 可能留下半移除的套件狀態，`inspect` 會以 `unknown agent package state` 按名拒絕；
  要先用該平台的套件管理員把 `wazuh-agent` 收尾成「已安裝」或「已移除」其中一個明確的狀態，再重跑。這一段同樣沒有在
  target 上實跑，所以這裡不列指令。

### 範圍與限制

- 只支援單一 `wazuh-manager` 主機。
- 不支援 `--actions`／`--presentation`／`--trace-out`（它們綁在 edit scenario schema 的 `deploy`／`reconcile` action 上）。
- 互動的確認提示（預設 No）：「拒絕就什麼都不做」由單元測試以預設值驅動器涵蓋，也在真實終端機（PTY）實跑過（#522 的 candidate 也驅動過預設 No 與答 Yes）：預設 No 不動任何主機、答 Yes 才移除；`--stage staging` 在 manager 也屬 staging 的 inventory 實跑過（[pr-331.md](../evidence/wazuh-fim-agent-skew-hotfix/pr-331.md)，早於 #522，沒有重跑），prod 的核准路徑沒有實機驗證。
- 只處理 `wazuh-fim` group 的主機；agent 被安裝在 group 之外的主機不在偵測範圍。

## 3. 為什麼 spec 有 8 個 row、為什麼 C6 長那樣

- `pilot verify` 對一個 group 一律跑**全部** row，無法只對 manager 指定某一列。所以 C6（manager 的
  `central-verify`）在沒有 manager stack 的主機上回 0（無事可查），要用 `-l <wazuh-manager 主機>` 驗。
- C1–C5、C7、C8 驗的是「被移除的主機」的結束狀態，要用 `-l <被移除的主機>`（本次是 group `wazuh-skewed`）；對版本相容
  而保留 agent 的主機，C1 本來就不該成立。

## 4. 重跑這份驗證

```bash
pilot vm-target topology up --fresh --topology docs/topologies/wazuh-agent-skew-topology.yaml
pilot vm-target topology inventory --topology docs/topologies/wazuh-agent-skew-topology.yaml --out tmp/wsk.inv.yaml
ansible-playbook -i tmp/wsk.inv.yaml playbooks/test/fixtures/wazuh-agent-skew-fixtures.yml -e stage=sandbox
pilot vm-target topology test --topology docs/topologies/wazuh-agent-skew-topology.yaml \
    --playbook playbooks/apply/wazuh-fim-agent-skew-hotfix.yml \
    --verify docs/verification/wazuh-fim-agent-skew-hotfix.md=wazuh-skewed \
    --verify docs/verification/wazuh-fim-agent-skew-hotfix.md=wazuh-manager \
    --verify-timeout 40 -- -e stage=sandbox
pilot vm-target topology down --topology docs/topologies/wazuh-agent-skew-topology.yaml
```

fixture 的前三步（docker、manager、agent）只能跑一次：一旦有主機比 manager 新，`wazuh-manager-apply.yml` 與
`wazuh-fim-apply.yml` 都會拒絕（這正是 hotfix 要解的狀況，也是這個情境的自然驗證）；之後要重做 skew 只跑
`wazuh-agent-skew-make-skew.yml`，或 `topology rollback` 回 `topology test` 建立的 `pre-test-*` snapshot。

## 5. 踩過的雷

每一條都是實跑才現形，而且在當時所有單元測試都綠燈。

1. **helper 被自己的 writer claim 擋住。** 第一版的 `inspect` 把「Wazuh writer 閒置」當前置條件，但變更動作是在 playbook
   自己取得 writer 之後才執行，所以第一次實跑就在 quiesce 失敗（`writer-active.json`）。
   修法：變更動作帶 `--owner`，只接受恰好屬於這次 run 的 writer marker（別人的、central 的、journal、沒有 marker 都拒絕）；
   唯讀的 `inspect` 仍拒絕任何 marker。
2. **`pilot verify --local` 的 matcher 陷阱：缺 binary 也 PASS。** `sh -c '<不存在的指令> … && echo 0 || echo 1'` 在
   `--local` 下，shell 自己印的 `not found` 併在 `echo` 前面，輸出不是單獨一個整數，`rc-from-stdout` 抽不出來，退回程序 rc
   （永遠 0），於是缺少 coordinator 的 manager 也 PASS。`pilot verify --local --probe` 可以重現。**範圍要說窄**：inventory 路徑
   （`ansible --one-line`，ansible-core 2.20.1，輸出 `(stdout) 1 (stderr) …`）實測不受影響，`extractRC` 讀得到 `1`；
   `wazuh-manager.md` C11/C12、`wazuh-fim.md` C10、`wazuh-alert-delivery.md` C1 是同形寫法。#332 之後修正了 runner：local
   路徑改成只從 stdout 讀這個整數，stderr 不再影響；更舊的 pilot 仍有這個陷阱。
   本 spec 的 C6 加 `test -x` 與 `2>&1`，並由 regression test 對每個 row 鎖「輸出只有單獨的 0 或 1」，C6 另外對「有 manager stack 但沒有
   coordinator」鎖必須 FAIL。
3. **套件移除會遺留 audit plugin 的 listener（Debian 與 EL 都是）。** 移除套件刪掉 `/etc/audit/plugins.d/af_wazuh.conf` 與
   `/var/ossec`，但 auditd 仍留著它啟動的 `audisp-af_unix`，listener 綁在已被刪除的路徑（`ss -xl` 仍列出，`ls` 看不到檔案）。
   重新安裝後 EL 的 `pilot deploy` 在 who-data 步驟以 `external audit endpoint did not appear after reloading the audit
   daemon` 失敗；Debian 的 apply 沒有那一步，所以會靜默退回 real-time。**較輕的做法都試過、都不行**：對 auditd 送 `SIGHUP` 讓
   dispatcher 退出（`After reconfigure, there are no active plugins, exiting`），之後 pilot 自己的那次 `SIGHUP` 只印出
   `initialized with 1 active plugins` 卻不啟動 plugin；殺掉 plugin 行程則被 auditd 重生到 `exceeded max_restarts`。
   有效的是重啟 auditd（EL 用 auditd 套件自己的 `legacy-actions/auditd/restart`，因為 `systemctl restart` 被 `RefuseManualStop`
   擋；Debian 用 `systemctl restart auditd`），之後的 `pilot deploy` 才成功。代價：auditd 約停一秒，期間 kernel audit 事件排隊。
   只在偵測到遺留 listener 時才做。
4. **`pilot verify` 對一個 group 跑全部 row。** 第一版 C6 在 agent 主機上也跑（而且正確地 FAIL）。見 §3。
5. **Debian 用 purge，不用 remove。** `wazuh-transaction.py` 的 `Agent.installed()` 把 `deinstall ok config-files` 當成
   `unknown agent package state` 拒絕，`remove` 會讓之後的 `pilot deploy` 被擋。這一點是讀程式碼得出，**沒有單獨在實機重現**；
   實機上 purge 之後 `dpkg-query` 回「no packages found」，之後的 deploy 成功。
6. **fixture：Debian 升級會停在 conffile 提示。** 非互動 stdin 下 dpkg 在 `wazuh-agent.service` 的提示卡住、套件半設定；
   fixture 改用 `--force-confold`。這只影響測試 fixture，不影響 hotfix。
7. **共用主機的 SQLite 鎖。** 別的 session 同時使用 pilot 的歷史資料庫時，`topology test` 的 verify 步驟會因
   `database is locked (SQLITE_BUSY)` 失敗並 rollback；與本變更無關，重跑即可。
8. **失敗訊息看不到原因。** ansible 的失敗摘要只有 `non-zero return code`，真正的 typed 拒絕原因在 helper 的 stdout 裡；
   現在 CLI 會從失敗輸出撈出來印成「原因：…」（`internal/hotfix.Refusals`，用真實擷取當 fixture）。
9. **EL 的 who-data 步驟有既有的重啟 race（不是這個變更造成，但會影響「hotfix 之後重裝」）。** Wazuh 自己的 `restart.sh`
   （註冊後收到第一份 shared config 時重啟 agent）可能和 pilot 的 `systemctl restart wazuh-agent` 重疊，留下一個在 audit
   endpoint 出現**之前**就啟動的 `wazuh-syscheckd`（journal：`remains running after unit stopped`、`already running`），
   於是舊版 coordinator 以 `native Wazuh audit stream or watches did not appear after restarting the agent` 在約 60 秒後讓
   apply 失敗。在 pilot 自己的一般 `wazuh-fim-apply.yml`（還沒有 hotfix 參與）也發生過一次，同一台主機重跑即通過。
   根因由 Issue #330 處理，修在 coordinator 的 `agent-whodata-ensure`（不是 hotfix 的 workaround）：重啟前等 agent 服務沒有進行中的
   reload/restart（有上限，逾時則不重啟）；之後若 agent 只有一個 syscheckd、而且是在 endpoint 之後啟動的（例如 Wazuh 自己的
   reload 啟動的），不重啟也不殺它，給它時限就緒，時限內沒就緒才（再確認一次 settle 後）重啟一次；其餘情形直接重啟一次，並把
   失敗拆成各自固定訊息（`docs/verification/wazuh-fim.md` §2 Step 11a）。實跑的觀察與其限制（機制未證明的相關性）見
   `docs/runbooks/wazuh-fim.md` §5.2 與 [LATEST.md](../evidence/wazuh-fim/LATEST.md) 列出此變更時所指的 sanitized record。若
   hotfix 之後的重裝在 EL 卡在這一步，**直接重跑 `pilot deploy` 仍是恢復方式**。
