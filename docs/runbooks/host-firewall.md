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
- 由 console 手動解除:`iptables -D INPUT -j PILOT-FW-IN`。
- 停用:`-e host_firewall_state=absent`。同樣經過「排定還原 → 新連線確認」。

## 3. 上線前演練

| 情境 | 預期 |
|------|------|
| 政策沒放行目前的 SSH | 拒絕,沒有任何變更 |
| 套用後新 SSH 連不上 | 時間到自動還原 |
| 用舊連線確認 | 拒絕,時間到還原 |
| 未確認時重開機 | 回到套用前 |
| 刪一條規則再套用 | 新連線被擋 |
| `absent` 跑兩次 | chain、unit、helper、狀態檔消失,第二次 `changed=0` |

## 4. 踩過的雷

| 症狀 | 根因 | 修法 |
|------|------|------|
| 新版 helper 有 bug 擋掉 SSH,時間到後仍連不上 | 自動還原用**新版** helper 重新編譯舊政策,同一個 bug 一起重現;開機還原也一樣 | 還原與開機只逐字重播套用前擷取的 iptables 規則 |
| 重開機後規則有回來,unit 卻是 `failed` | 重播腳本最後一個指令在沒有 `DOCKER-USER` 時回傳非 0 | 重播腳本自己記錄 status,只有真的還原失敗才非 0 |
| 政策正確卻一律「沒有放行 SSH」 | 目的位址存成不帶 `/32` 的字串,preflight 比對不到(往安全方向失敗) | 目的位址一律 `/32` |
| ufw 啟用且預設拒絕,Docker 發布的 port 仍可連 | Docker 走 `DOCKER-USER`/FORWARD,不經 ufw 的 INPUT 規則 | pilot 另管 `PILOT-FW-DOCKER` |
