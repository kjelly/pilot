# Verification Spec — ntp-client

> 版本：v1.0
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

## 2. Checklist

| ID | Category | Check | Expected | Command |
|----|----------|-------|----------|---------|
| C1 | package | chrony 已安裝 | 0 | sh -c '{ dpkg-query -W -f="\${Status}" chrony 2>/dev/null | grep -q "install ok installed" || rpm -q chrony >/dev/null 2>&1; } && echo 0 || echo 1' |
| C2 | service | chronyd 正在執行，且開機會啟動 | 0 | sh -c 'systemctl is-active -q chronyd && systemctl is-enabled -q chronyd && echo 0 || echo 1' |
| C3 | config | `chrony.conf` 由 pilot 管理，來源只有 `server` 行（沒有公開 pool、DHCP 或其他目錄帶入的來源） | 0 | sh -c 'f=/etc/chrony/chrony.conf; test -f $f || f=/etc/chrony.conf; grep -q "^# Managed by pilot: ntp-client" $f && grep -q "^server " $f && ! grep -qE "^(pool|peer|refclock|sourcedir|confdir|include|local|allow)" $f && echo 0 || echo 1' |
| C4 | config | 執行中的 chronyd 用的來源與 `chrony.conf` 相同（檔案改了卻沒重啟會 FAIL） | 0 | sh -c 'f=/etc/chrony/chrony.conf; test -f $f || f=/etc/chrony.conf; want=$(sed -n "s/^server \([^ ]*\) .*/\1/p" $f | sort); got=$(chronyc -c -N sources -a | cut -d, -f3 | sort); test -n "$want" && test "$want" = "$got" && echo 0 || echo 1' |
| C5 | sync | 目前跟隨其中一台 server（`*`），而且最近 3 次輪詢至少有一次得到回應 | 0 | sh -c 'chronyc -c -N sources | grep -qE "^.,[*],[^,]+,[0-9]+,[0-9]+,[0-7]*[1-7]," && echo 0 || echo 1' |
| C6 | sync | 已同步，剩餘修正量 ≤ 100 ms | 0 | sh -c 'chronyc waitsync 3 0.1 0 3 >/dev/null 2>&1 && echo 0 || echo 1' |

> C5 的來源名稱由 C4 保證等於設定檔的 server，所以 C4 與 C5 都通過代表「正在跟隨指定的 server」。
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
  - C3／C4 fail → 設定被改過或沒有重啟：重跑 apply
  - C5 fail → server 沒有回應：檢查 server 是否在跑、UDP 123、server 端的 `ntp_allow_networks`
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
| C4 | `NTP client — restart chrony when it does not run this configuration` |
| C5、C6 | `NTP client — wait until the host follows one of the servers` |

## 變更紀錄

| 日期 | PR | 驗收語意變更 |
|------|----|--------------|
| 2026-12-28 | feat/ntp-client | 初版 |
