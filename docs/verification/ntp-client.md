# Verification Spec — ntp-client

> 版本：v1.1
> 對齊規範：pilot 通用基礎設施**使用端**規範（受管主機的時間來源是本站的 NTP server）
> 維護者：sre
> 提供者健康見 [`core-infra-provider.md`](./core-infra-provider.md)；操作步驟見
> [`../runbooks/ntp-client.md`](../runbooks/ntp-client.md)。

## 1. 目標系統

| 項目 | 值 |
|------|----|
| Inventory group | `ntp-client`（測試拓樸：`docs/topologies/ntp-client-topology.yaml`） |
| OS / version | Ubuntu 24.04、AlmaLinux 9 |
| 角色 | 由 chrony 跟隨 `ntp` group 的主機 |
| 風險等級 | Medium（整份改寫 `chrony.conf`；啟動後前三次更新、偏差超過 1 秒時會直接跳動系統時間） |

拒絕套用：同時在 `ntp`、`freeipa-server`、`freeipa-server-replica` group 的主機。前者會失去自己的上游，
後兩者的 chrony 由 FreeIPA installer 設定。`freeipa-client` 以 `--no-ntp` 納管，可以同時是 `ntp-client`。

## 1.5 依賴變數契約

| 變數名稱 | 說明/用途 | 是否必填 |
|---------|----------|---------|
| `ntp_client_servers` | NTP server 清單（IP 或主機名稱）；沒設時用 `ntp` group 每台主機的 `ansible_host` | 否 |

`ntp` group 是空的又沒設 `ntp_client_servers` 時，在任何變更之前失敗。

C3、C5 要和「期望的 server 清單」比對，這份清單就是 apply 用的那一份（`ntp_client_servers`，沒設時是 `ntp`
group 每台主機的 `ansible_host`），由 row 指令裡的 Jinja 在 `pilot verify -i` 執行時由 Ansible 依 inventory 算出，
所以：

- verify 要用與 apply **同一份 inventory**。`ntp_client_servers` 寫在 `group_vars/ntp-client.yml` 之類的 inventory
  變數裡；只在 apply 用 `-e ntp_client_servers=...` 給的值，verify 看不到：期望清單退回 `ntp` group，與主機實際設定不同時 C3、C5 FAIL。
- 沒有 inventory（`pilot verify --local`）時 Jinja 不會被展開，C3、C5 一律印 1。
- 清單裡有 G3 允許字元（英數字、`.`、`:`、`-`）以外的值時 C3、C5 印 1：值只經環境變數交給 shell，不會成為 shell 指令。
- 推導的文字與 apply 的 `NTP client — resolve the servers` 逐字相同，由
  `internal/spec/ntp_client_rows_regression_test.go::TestRegression_NTPClientDesiredListHasOneDefinition` 鎖住。

## 2. Checklist

| ID | Category | Check | Expected | Command |
|----|----------|-------|----------|---------|
| C1 | package | chrony 已安裝 | 0 | sh -c '{ dpkg-query -W -f="\${Status}" chrony 2>/dev/null | grep -q "install ok installed" || rpm -q chrony >/dev/null 2>&1; } && echo 0 || echo 1' |
| C2 | service | chronyd 正在執行，且開機會啟動 | 0 | sh -c 'systemctl is-active -q chronyd && systemctl is-enabled -q chronyd && echo 0 || echo 1' |
| C3 | config | `chrony.conf` 由 pilot 管理，`server` 正好是期望的清單（`ntp_client_servers`，沒設時是 `ntp` group 每台主機的 `ansible_host`），沒有其他來源 | 0 | w='{%- set given = ntp_client_servers | default([], true) -%} {%- if given is string -%} {%- set given = given | regex_replace("[,\s]+", " ") | trim | split(" ") -%} {%- endif -%} {%- set derived = [] -%} {%- for h in groups.get("ntp", []) -%} {%- set _ = derived.append(hostvars[h].ansible_host | default(h, true)) -%} {%- endfor -%} {%- set servers = (given if given | length > 0 else derived) | map("string") | map("trim") | list -%}{{ servers | join(" ") if servers | reject("match", "^[A-Za-z0-9]([A-Za-z0-9.:-]*[A-Za-z0-9])?$") | list | length == 0 else "" }}' sh -c 'case "$w" in "") echo 1; exit;; *[!A-Za-z0-9.:\ -]*) echo 1; exit;; esac; f=/etc/chrony/chrony.conf; test -f $f || f=/etc/chrony.conf; want=$(printf "%s\n" $w | sort); got=$(sed -n "s/^server \([^ ]*\) .*/\1/p" $f | sort); grep -q "^# Managed by pilot: ntp-client" $f && test "$want" = "$got" && ! grep -qE "^(pool|peer|refclock|sourcedir|confdir|include|local|allow)" $f && echo 0 || echo 1' |
| C4 | config | 執行中的 chronyd 用的來源與 `chrony.conf` 相同（檔案改了卻沒重啟會 FAIL） | 0 | sh -c 'f=/etc/chrony/chrony.conf; test -f $f || f=/etc/chrony.conf; want=$(sed -n "s/^server \([^ ]*\) .*/\1/p" $f | sort); got=$(chronyc -c -N sources -a | cut -d, -f3 | sort); test -n "$want" && test "$want" = "$got" && echo 0 || echo 1' |
| C5 | sync | 目前跟隨期望清單裡的一台 server（`*`），而且最近 3 次輪詢至少有一次得到回應 | 0 | w='{%- set given = ntp_client_servers | default([], true) -%} {%- if given is string -%} {%- set given = given | regex_replace("[,\s]+", " ") | trim | split(" ") -%} {%- endif -%} {%- set derived = [] -%} {%- for h in groups.get("ntp", []) -%} {%- set _ = derived.append(hostvars[h].ansible_host | default(h, true)) -%} {%- endfor -%} {%- set servers = (given if given | length > 0 else derived) | map("string") | map("trim") | list -%}{{ servers | join(" ") if servers | reject("match", "^[A-Za-z0-9]([A-Za-z0-9.:-]*[A-Za-z0-9])?$") | list | length == 0 else "" }}' sh -c 'case "$w" in "") echo 1; exit;; *[!A-Za-z0-9.:\ -]*) echo 1; exit;; esac; sel=$(chronyc -c -N sources | grep -E "^.,[*],[^,]+,[0-9]+,[0-9]+,[0-7]*[1-7]," | cut -d, -f3); for s in $w; do test -n "$sel" && test "$s" = "$sel" && echo 0 && exit; done; echo 1' |
| C6 | sync | 已同步，剩餘修正量 ≤ 100 ms | 0 | sh -c 'chronyc waitsync 3 0.1 0 3 >/dev/null 2>&1 && echo 0 || echo 1' |

> C3 要求 `chrony.conf` 的 `server` 行與期望清單完全相同（不多不少），C4 要求執行中的 chronyd 用的來源與檔案相同，
> C5 要求被跟隨的來源屬於期望清單，所以 C3、C4、C5 都通過代表「正在跟隨指定的 server」；只改了檔案、只改了 inventory
> 的 `ntp_client_servers` 卻沒重新 apply，或 chronyd 還在跟隨舊來源，都會讓其中一列 FAIL。
> `chronyc -c sources` 第 6 欄 reach 是八進位的位移暫存器，最後一位涵蓋最近 3 次輪詢；設定
> `maxpoll 6`（64 秒），所以 server 停掉後約 5 分鐘內 C5 會變成 FAIL。

## 3. 證據收集

- 工具：`pilot verify docs/verification/ntp-client.md -i <inventory> -l ntp-client --timeout 30`
  （C6 自己最多等 9 秒）
- 原始輸出：gitignored `.verification/`
- Sanitized 摘要：[最新驗證](../evidence/ntp-client/LATEST.md)
- Row 數：6

## 4. PASS / FAIL 規則

- C1–C6 全部 `status=pass` → **PASS**
- 任一 fail → **FAIL**：
  - C3 fail → `chrony.conf` 被改過、不是 pilot 管理，或與期望清單不同：先確認 verify 的 inventory 與 apply 是同一份
    （`ntp_client_servers` 只給 apply 的 `-e` 時 verify 看不到），再重跑 apply
  - C4 fail → 設定檔改了卻沒有重啟，或 chronyd 沒有在跑：重跑 apply
  - C5 fail → server 沒有回應（檢查 server 是否在跑、UDP 123、server 端的 `ntp_allow_networks`），或跟隨的來源不在
    期望清單裡（先看 C3、C4）
  - C6 fail → 還在修正時間，或沒有同步；先看 C5，再看 `chronyc tracking`

## 5. 例外與已知偏差

| ID | 例外內容 | 適用環境 | 期限 |
|----|---------|---------|------|
| — | `core-infra.md` C4／C5 檢查 `systemd-timesyncd`；Ubuntu 安裝 chrony 會移除它，所以 `ntp-client` 主機在那兩列會 FAIL，時間同步以本 spec 為準 | Ubuntu | 永久 |
| — | server 失去上游時會以自己的時鐘（`local stratum 3`）繼續服務，client 仍然 PASS；server 的準確度由 `core-infra-provider.md` 檢查 | 全部 | 永久 |

## 6. Playbook 對應

`playbooks/apply/ntp-client-apply.yml`

| Spec ID | Apply task |
|---------|------------|
| C1 | `NTP client — install chrony (Ubuntu)`／`(EL)` |
| C2 | `NTP client — enable and start chrony` |
| C3 | `NTP client — write chrony.conf` |
| C4 | `NTP client — decide whether chrony runs this configuration`、`NTP client — restart chrony when it does not run this configuration` |
| C5、C6 | `NTP client — wait until the host follows one of the servers`：被跟隨（`*`）且 reach 最後一位非 0 的來源必須在期望清單裡 |
| （選 tag 的前置） | `Gate G4: chrony is installed and has its configuration file`（帶 C2–C6 任一個 tag 時）：沒有 chrony 設定檔就拒絕，沒有 chrony 時指名 C1。`Gate G5: the restart decision and the wait act on the configuration C3 writes`（帶 C3–C6 任一個 tag 時）：這次沒有選 C3、而設定檔又不是 C3 會寫的內容就拒絕 |

伺服器清單的推導（C3、C5 的期望值）：`NTP client — resolve the servers`。

`NTP client — gather facts`、兩個 stat 與讀設定檔的 slurp 標 `always`（slurp 只在檔案存在時執行），所以 `site.yml`
帶 tag 匯入、`--tags`、`--skip-tags C1` 的 run 讀到的狀態都是這次 run 自己讀的。沒有 chrony 的主機在 `--check` 預覽時，只有選到
C1（含不帶 `--tags`）才預告安裝並結束預覽，其他選擇照 apply 一樣由 G4 拒絕。

## 變更紀錄

| 日期 | PR | 驗收語意變更 |
|------|----|--------------|
| 2026-12-28 | feat/ntp-client | 初版 |
| 2026-12-31 | feat/ntp-client | v1.1：C3 比對 `server` 行與期望清單（原本只要有 `server` 行）、C5 比對被跟隨的來源屬於期望清單（原本任何 `*` 來源都通過）；期望清單由 row 內的 Jinja 依 inventory 算出，沒有 inventory 時印 1；C4 與 Expected 不變，仍是 6 列；apply 加上 G4、G5 與 `always` 的 fact 與狀態讀取，帶 `--tags` 的 run 不再讀這次沒有建立的狀態（見 §6）；C1–C6 的 Expected 與列數不變 |
