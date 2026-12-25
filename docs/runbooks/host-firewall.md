# Runbook — host-firewall

## 0. 目標

依一份 YAML 政策管理 Ubuntu 主機的 inbound 防火牆,不把自己鎖在外面,移除後不留殘留。

## 0.5 目前有效的事實快照

目標是拋棄式 vm-target(Ubuntu 24.04),inventory 為單一主機。測試版本、verify 數字、失敗情境與
未涵蓋範圍見 [最新驗證](../evidence/host-firewall/LATEST.md)。尚未在任何實體主機執行。

## 1. 使用

1. 複製 `docs/examples/host-firewall-policy.example.yml`,改成實際位址與服務。
2. inventory 加 `host-firewall` group;`group_vars/host-firewall.yml` 設 `host_firewall_policy_file`。
3. 先預覽,檢查 `management`、`rules`、`warnings`、`removed_but_still_allowed`:
   `ansible-playbook -i <inventory> playbooks/apply/host-firewall-apply.yml --check`
4. 確認主機上所有需要的服務都列在政策裡(預設拒絕),再套用。一次先做一台(`--limit`)。
   ufw 啟用中的主機會被拒絕:停用 ufw,或在政策列齊服務後設 `host_firewall_allow_ufw: true`
   (之後 `ufw status` 列出的放行不再代表實際可連)。
5. production 加 `-e stage=prod -e confirm_prod=true`。

## 2. 出事時

- 套用後 SSH 連不上:什麼都不要做,等 `host_firewall_rollback_seconds` 秒,主機會還原。
- 重開機也會回到上一次**確認過**的規則。
- 由 console 手動解除:`iptables -D INPUT -j PILOT-FW-IN`;有 Docker 時再
  `iptables -D DOCKER-USER -j PILOT-FW-DOCKER`。chain 本身留著,下一次套用會重新掛上。
- 還原(逾時或重開機)重播的是套用前**實際**的狀態,包含每個 chain 有沒有掛上、掛在第幾條:
  console 解除後未確認的套用,時間到會回到「chain 還在、沒有掛上」,不會自行重新掛上。
- 還原腳本結尾會讀回整張 iptables 表核對:`pilot-host-firewall.service`(或 rollback 的 transient unit)失敗代表
  讀不到、表格不完整或與擷取不符,INPUT 的還原仍已盡力完成;用 `iptables -S` 檢查實際狀態,不要把 unit 失敗當成沒事。
- `iptables -S` 讀不到,或 iptables-nft 因不相容的 base chain(例如 priority 不是 iptables 管理的)印出
  `# Table filter contains incompatible base-chains` 而只列出部分內容時,計畫、套用、確認一律拒絕,
  沒有任何變更。先用 `nft list ruleset` 處理該 base chain,再重新套用。
- 重開機時 Docker 沒有起來(`DOCKER-USER` 不存在):不建立 `PILOT-FW-DOCKER`,`pilot-host-firewall.service`
  回報失敗;INPUT 的規則照常還原。Docker 回來後重新套用即可(計畫結果會是 changed)。
- 停用:`-e host_firewall_state=absent`。同樣經過「排定還原 → 新連線確認」。
- 確認那一步回報失敗(磁碟寫滿、讀不到表格、新連線被擋)時,先預覽判斷主機實際狀態:
  `ansible-playbook -i <inventory> playbooks/apply/host-firewall-apply.yml --check --limit <host>`。
  `changed=false` 代表這次變更已經生效(已確認,timer 不會撤銷,重開機也是這個狀態);
  `changed=true` 代表尚未確認,時間到會還原(或已還原),重開機回到上一次確認的狀態。
  不要手動修改或刪除 `/var/lib/pilot/host-firewall/` 裡的任何檔案。
- 狀態目錄 `/var/lib/pilot/host-firewall/`:每個變更一個 `v.<id>/`(還原腳本、待確認內容;確認時再寫開機腳本與
  確認紀錄),`current` 指向已確認的版本,`pending` 指向等待確認的版本。`current` 切換的那一刻就是確認,
  開機與計畫只看它;舊版本與中斷留下的暫存內容由下一次套用清掉。

## 3. 上線前演練

| 情境 | 預期 |
|------|------|
| 政策沒放行目前的 SSH | 拒絕,沒有任何變更 |
| 套用後新 SSH 連不上 | 時間到自動還原 |
| 用舊連線確認 | 拒絕,時間到還原 |
| 未確認時重開機 | 回到套用前 |
| 刪一條規則再套用 | 新連線被擋 |
| `absent` 跑兩次 | chain、unit、helper、狀態檔消失,第二次 `changed=0` |
| 確認時寫入失敗(狀態目錄寫滿)或確認程序被 kill,切換 `current` 之前 | 時間到還原;重開機仍是套用前 |
| 確認程序在切換 `current` 之後被 kill | timer 不撤銷;重開機是新狀態;`--check` 回 `changed=false` |

## 4. 踩過的雷

| 症狀 | 根因 | 修法 |
|------|------|------|
| 新版 helper 有 bug 擋掉 SSH,時間到後仍連不上 | 自動還原用**新版** helper 重新編譯舊政策,同一個 bug 一起重現;開機還原也一樣 | 還原與開機只逐字重播套用前擷取的 iptables 規則 |
| 重開機後規則有回來,unit 卻是 `failed` | 重播腳本最後一個指令在沒有 `DOCKER-USER` 時回傳非 0 | 重播腳本自己記錄 status,只有真的還原失敗才非 0 |
| 政策正確卻一律「沒有放行 SSH」 | 目的位址存成不帶 `/32` 的字串,preflight 比對不到(往安全方向失敗) | 目的位址一律 `/32` |
| console 解除後,下一次套用沒確認,時間到主機反而比套用前更嚴 | 還原只重播 chain 內容,一律重新掛上 INPUT 第一位 | 還原一併重播擷取到的掛載位置與數量;沒掛上的維持沒掛上 |
| Docker 停掉或移除後,每次計畫、套用、移除都被拒絕 | 重播先建立 `PILOT-FW-DOCKER` 才掛上 `DOCKER-USER`,後者不存在;`iptables -S DOCKER-USER` 失敗就中止 | 讀不到父 chain 視為沒有掛載;重播先確認父 chain,不在就不建立並回報失敗 |
| 全新主機上 `iptables` 查詢失敗,套用回報成功,INPUT 卻沒有保護 | 把任何查詢失敗當成「chain 不存在」,跳過主機規則 | 只讀一次整表並嚴格解析,失敗或不完整即拒絕;套用與確認都讀回核對 |
| ufw 啟用且預設拒絕,Docker 發布的 port 仍可連 | Docker 走 `DOCKER-USER`/FORWARD,不經 ufw 的 INPUT 規則 | pilot 另管 `PILOT-FW-DOCKER` |
| 確認時磁碟寫滿,timer 還原了規則,重開機後卻出現未確認的規則 | 確認先覆寫 `boot.sh`、再更新 `committed.json`,兩個檔案之間失敗時,重開機讀到舊紀錄加新腳本 | 每個變更一個版本目錄,先寫完再切 `current` 指標;所有寫入先同步檔案與目錄,timer 與開機都只看 `current` |
