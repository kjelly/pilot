# Runbook — ntp-client

## 0. 目標

讓受管主機的時間跟隨本站的 NTP server（inventory 的 `ntp` group），連不上時不留下沒有時間來源的主機。

## 0.5 目前有效的事實快照

| 項目 | 內容 |
|------|------|
| 目標環境 | 拋棄式 vm-target：一台 NTP server（Ubuntu 24.04）、兩台 client（Ubuntu 24.04、AlmaLinux 9），`docs/topologies/ntp-client-topology.yaml` |
| inventory | `ntp`: `ntpc-srv`；`ntp-client`: `ntpc-deb`、`ntpc-el` |
| 外部 state | 不需要 vault；server 要能連到公開 NTP |
| 對齊決定 | spec §1 的 group 與拓樸一致（AGENTS.md §2.1 不需要 A/B） |
| 結果 | tested revision、verdict、失敗情境與未涵蓋範圍見 [最新驗證](../evidence/ntp-client/LATEST.md) |

尚未在任何實體主機執行。

## 1. 設計

- server 是既有的 `ntp` role（`core-infra-provider-apply.yml -e infra_role=ntp`）；這個 role 只管使用端。
- 使用端一律用 chrony：Ubuntu 與 EL9 只要維護一套。Ubuntu 安裝 chrony 時會移除 `systemd-timesyncd`。
- `chrony.conf` 整份改寫：發行版預設檔列了公開 pool，留著的話主機不會只跟隨本站的 server。
- 來源位址取 `ntp` group 主機的 `ansible_host`；client 走別的網路時設 `ntp_client_servers`。

## 2. 使用

1. inventory 把提供時間的主機放進 `ntp`，其他主機放進 `ntp-client`（`pilot edit` 可改）。
   同一台不能兩個都是；FreeIPA server／replica 也不能放進 `ntp-client`。
2. client 不在 `10.0.0.0/8` 或 `192.168.0.0/16` 時，在 `group_vars/ntp.yml` 設 `ntp_allow_networks`
   （取代預設值，要列齊），並先套用 server。
3. 網路要放行 client 到 server 的 UDP 123。server 有套用 `host-firewall` 時，政策也要加這一條。
4. 預覽、套用、驗證：

   ```bash
   ansible-playbook -i <inventory> playbooks/apply/ntp-client-apply.yml --check --diff
   ansible-playbook -i <inventory> playbooks/apply/ntp-client-apply.yml
   pilot verify docs/verification/ntp-client.md -i <inventory> -l ntp-client --timeout 30
   ```

   全站部署（`playbooks/site.yml`）會在 `ntp` 之後自動套用到 `ntp-client` 主機。

時鐘偏差超過 1 秒的主機，套用時系統時間會直接跳動；上面有對時間敏感的服務時，先看 `chronyc tracking`
或 `timedatectl` 再決定時段。

NTP server 建議 1 台或 3 台以上：只有 2 台而彼此時間不一致時，chrony 無法判斷誰對，可能兩台都不跟隨。

## 3. 出事時

| 症狀 | 原因與處理 |
|------|------------|
| apply 失敗，訊息是 `does not follow [...]` | 主機約一分鐘內沒有跟上任何一台 server，原本的 `chrony.conf` 已還原並重啟。檢查 server 的 chrony、UDP 123、`ntp_allow_networks`；在 client 上可用 `chronyc sources` 看 |
| `Gate G1` | 主機同時在 `ntp` 或 FreeIPA server／replica group，從 `ntp-client` 移除 |
| `Gate G3` | `ntp` group 是空的又沒設 `ntp_client_servers`，或清單裡有格式錯誤、重複、loopback |
| verify C5 FAIL | server 停了或被擋；主機還在用自己的時鐘走，修好 server 後會自己恢復，不必重跑 apply |

**停用**：把主機移出 `ntp-client` 不會改動主機。要回到原本的設定，在主機上把
`<chrony.conf>.pre-ntp-client.bak` 複製回 `chrony.conf`（Ubuntu 是 `/etc/chrony/chrony.conf`，EL9 是
`/etc/chrony.conf`），再重啟 `chronyd`。

## 4. 踩過的雷

| 症狀 | 根因 | 修法 |
|------|------|------|
| `chronyc sources` 還顯示 `^*`，server 其實已經停了 | chrony 失去回應後仍保留選定的來源一段時間，`*` 不代表現在連得到 | spec C5 與 apply 另外檢查 reach 的最後一位（最近 3 次輪詢），並設 `maxpoll 6` 讓輪詢間隔不超過 64 秒 |
| `chrony.conf` 正確，主機卻跟隨別的來源 | 檔案寫好之後沒有重啟（前一次執行中斷，或只跑部分 `--tags`） | apply 與 spec C4 比對執行中 chronyd 的來源，不同就重啟／FAIL |
| `systemctl is-enabled chronyd` 在 Ubuntu 印 `alias`，不是 `enabled` | Ubuntu 的 unit 是 `chrony.service`，`chronyd.service` 是別名 | spec C2 看 rc，不比對文字 |
