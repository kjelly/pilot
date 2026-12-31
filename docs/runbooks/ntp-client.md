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
- apply 與驗收讀同一份「期望的 server 清單」：spec C3、C5 的 row 開頭是和 apply 逐字相同的 Jinja，`pilot verify -i`
  由 Ansible 依 inventory 算出清單再交給 shell，所以 verify 要用與 apply 同一份 inventory。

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

   `ntp_client_servers` 要寫在 inventory 的變數裡（例如 `group_vars/ntp-client.yml`）。只在 apply 用
   `-e ntp_client_servers=...` 給的值，verify 看不到：它的期望清單退回 `ntp` group，與主機實際設定不同時 C3、C5 會 FAIL。
   `pilot verify --local` 沒有 inventory，C3、C5 一律 FAIL（這兩列需要 inventory 才算得出期望清單）。

時鐘偏差超過 1 秒的主機，套用時系統時間會直接跳動；上面有對時間敏感的服務時，先看 `chronyc tracking`
或 `timedatectl` 再決定時段。

NTP server 建議 1 台或 3 台以上：只有 2 台而彼此時間不一致時，chrony 無法判斷誰對，可能兩台都不跟隨。

## 3. 出事時

| 症狀 | 原因與處理 |
|------|------------|
| apply 失敗，訊息是 `does not follow [...]`，後面是 `Check that the server is running, that UDP 123 is open ...` | chronyd 有回應，但約一分鐘內沒有跟上任何一台 server；若這次改過 `chrony.conf`，原本的已還原並重啟。檢查 server 的 chrony、UDP 123、`ntp_allow_networks`；在 client 上可用 `chronyc sources` 看 |
| apply 失敗，訊息是 `chronyd on this host did not answer chronyc (rc=1: 506 Cannot talk to daemon)` | client 自己的 chronyd 起不來或沒有回應，與 server 無關：在 client 上看 `systemctl status chrony`（EL 是 `chronyd`）與 `journalctl -u chrony`。訊息會說這次有沒有重啟過它（`This run restarted ...`）與 `chrony.conf` 有沒有還原 |
| `Gate G1` | 主機同時在 `ntp` 或 FreeIPA server／replica group，從 `ntp-client` 移除 |
| `Gate G3` | `ntp` group 是空的又沒設 `ntp_client_servers`，或清單裡有格式錯誤、重複、loopback |
| `Gate G4`，訊息是 `chrony is not installed and this run does not install it` | 主機沒有 chrony，而這次的 `--tags` 或 `--skip-tags` 沒有選到 C1：不帶 `--tags` 重跑，或把 C1 加進 `--tags`。沒有東西被改動 |
| `Gate G4`，訊息是 `chrony is installed but its configuration file was removed` | 套件在，設定檔不見了。先移除套件（Ubuntu：`apt-get purge chrony`，`/etc/chrony` 會一起刪掉；EL：`dnf remove chrony`），再不帶 `--tags` 重跑 apply，C1 會連同設定檔裝回來。Ubuntu 上 `apt-get install --reinstall` 不會補回被刪的 `chrony.conf`。gate 擋下時沒有東西被改動 |
| `Gate G5`，訊息是 `... is not what this playbook writes ... Include C3, or run without --tags` | 只選了 C4、C5 或 C6，而 `chrony.conf` 不是 C3 會寫的內容（發行版預設檔、被人改過、或期望清單改了還沒套用）：把 C3 加進 `--tags`，或不帶 `--tags`。沒有重啟任何東西 |
| apply 失敗，訊息是 `chronyd follows <來源>, which is not one of [...]` | chronyd 跟隨的來源不在期望清單裡，通常是只選了 C5 而沒有 C4，chronyd 還在跑舊設定：把 C4 加進 `--tags`，或不帶 `--tags`。期望的 server 仍被選為來源但停止回應時不是這個訊息，是上面的 `Check that the server is running` |
| verify C3 FAIL | `chrony.conf` 的 `server` 行與期望清單不同：被人改過，或 `ntp_client_servers`／`ntp` group 改了還沒重新 apply，或 verify 用的 inventory 與 apply 不是同一份（`-e ntp_client_servers` 只給了 apply）。確認 inventory 後重跑 apply |
| verify C5 FAIL | server 停了或被擋，主機還在用自己的時鐘走，修好 server 後會自己恢復，不必重跑 apply；或跟隨的來源不在期望清單裡（先看 C3、C4，再重跑 apply） |

Gate G1–G3 檢查的是輸入，標 `always`：任何涵蓋這台主機的 run 都會在它停下來，與 tag 無關（含 `site.yml` 的 `--tags`）。
G4、G5 帶 C2–C6 的 tag，所以 `--skip-tags C2`…`C6` 會連它們一起略過，行為與加 gate 之前相同；支援的略過只有 `--skip-tags C1`。

**停用**：把主機移出 `ntp-client` 不會改動主機。要回到原本的設定，在主機上把
`<chrony.conf>.pre-ntp-client.bak` 複製回 `chrony.conf`（Ubuntu 是 `/etc/chrony/chrony.conf`，EL9 是
`/etc/chrony.conf`），再重啟 `chronyd`。

## 4. 踩過的雷

| 症狀 | 根因 | 修法 |
|------|------|------|
| `chronyc sources` 還顯示 `^*`，server 其實已經停了 | chrony 失去回應後仍保留選定的來源一段時間，`*` 不代表現在連得到 | spec C5 與 apply 另外檢查 reach 的最後一位（最近 3 次輪詢），並設 `maxpoll 6` 讓輪詢間隔不超過 64 秒 |
| `chrony.conf` 正確，主機卻跟隨別的來源 | 檔案寫好之後沒有重啟（前一次執行中斷，或只跑部分 `--tags`） | apply 與 spec C4 比對執行中 chronyd 的來源，不同就重啟／FAIL |
| chronyd 停了的主機，`--tags C3`、`--tags C4` 或 `--check` 的 apply 在重啟判斷出 template error | 停掉的 chronyd 讓 `chronyc` 在 **stdout** 印 `506 Cannot talk to daemon` 並以 1 結束（chrony 4.5、4.8 實測），不是來源清單，原本的條件把它當成 CSV 解析而出錯 | 重啟與否改由獨立的 `NTP client — decide whether chrony runs this configuration` 判斷：檔案改了、`chronyc` 非 0 或有不是來源的輸出、執行中的來源與期望清單不同，任一個成立就重啟；預覽時 C2 已經預告要啟動的主機不另外預告重啟 |
| verify C3、C5 通過，主機卻跟隨不是期望清單裡的 server | 舊版 C3 只要求有 `server` 行、C5 只要求有 `*` 來源，與期望清單沒有比對 | C3、C5 與 apply 用同一份推導比對期望清單（spec v1.1） |
| 帶 `--tags` 的 run（`site.yml --tags freeipa` 也是）在沒有 chrony 的主機失敗：`File not found` 讀 `chrony.conf`；fact 快取是冷的時候 `Gate G2` 讀到未定義的 fact；`--tags C2`…`C6` 預覽卻預告會安裝 chrony；`--tags C4` 對發行版預設檔每次都重啟、`--tags C5` 對沒有跟隨期望 server 的主機通過 | task 讀了這次選到的 tag 沒有建立的狀態（檔案、fact、C3 寫的內容），而 ansible-core 不會把帶 tag 的 play 的 fact gathering 標成 `always` | 讀狀態的 task 標 `always`、讀檔案先判斷存在、fact 由 `always` 的 setup 取得；需要前置的 tag 由 `Gate G4`、`Gate G5` 檢查，不符就拒絕並指名要加的 tag |
| `systemctl is-enabled chronyd` 在 Ubuntu 印 `alias`，不是 `enabled` | Ubuntu 的 unit 是 `chrony.service`，`chronyd.service` 是別名 | spec C2 看 rc，不比對文字 |
