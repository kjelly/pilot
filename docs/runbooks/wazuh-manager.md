# Runbook — Wazuh manager and central alert delivery

## 0. Goal

Deploy the official Wazuh single-node Docker stack on Ubuntu 24.04, and optionally
send its real JSON alerts to the central log-server over host rsyslog TCP or
RELP/mTLS. The acceptance contracts are [manager](../verification/wazuh-manager.md)
and [real alert delivery](../verification/wazuh-alert-delivery.md).

## 0.5 Current facts and evidence

Current immutable revision, tree, target facts, verdicts and failure-path coverage
are recorded in the [current evidence](../evidence/wazuh-manager/LATEST.md).

The dedicated reference topology is
[wazuh-alert-delivery-topology.yaml](../topologies/wazuh-alert-delivery-topology.yaml):
one Ubuntu manager in `docker` / `wazuh-manager` and one receiver in `log-server` /
`audit-log-forwarding`. Read the actual rendered inventory before each run. The
alignment decision is A: provision this declared disposable topology; never infer
host membership from the spec alone. The manager requires 4 vCPU / 8GiB RAM /
60GiB disk; the receiver requires 2 vCPU / 2GiB RAM / 20GiB disk.

TCP mode needs no forwarding secrets. RELP mode requires CA, client/server
certificates and private keys from private deployment inputs, explicit peer DNS
names, and matching sender/receiver ports. Never print secret values.

The evidence record preserves the actual rendered inventory and alignment facts;
this runbook keeps the supported operating contract.

The Indexer heap setting `wazuh_indexer_heap_mb` and spec row C13 (Issue #505): the current summary is in
section 5.8 and the sanitized record is linked from [LATEST.md](../evidence/wazuh-manager/LATEST.md). What
that run did not cover (production-scale breaker behaviour, vulnerability indexing under load, hypervisor
storage) is listed in section 5.8; it is not claimed anywhere.

## 1. Delivery behavior

The actual Docker `/var/ossec/logs` mount Source supplies
`alerts/alerts.json` to host rsyslog imfile. A dedicated local5/tag/ruleset forwards
only that input to the selected destination. The receiver writes JSON records to
`<siem_log_root>/<manager hostname>/wazuh-alerts.log`, under the existing retention
policy. Network input remains in its isolated receiver ruleset, preventing
colocated senders from forwarding their own received messages indefinitely.

The manager's optional destination follows the shared `siem_forward_host` contract:
an inventory log-server supplies the default. Without a destination and without
that dependency, the local manager/indexer/dashboard remain usable and the
managed forwarding reader is disabled. The previous managed UDP `syslog_output`
is removed on migration or disable; operator-owned outputs are preserved.

TCP uses `siem_forward_port` / `siem_receiver_tcp_port` (default 514). RELP uses
`siem_relp_port` (default 20514) with mandatory mTLS. A RELP-enabled receiver binds
its legacy TCP listener to loopback, so remote senders must select RELP. No
outbound Wazuh UDP514 path or new UDP firewall opening is used.

## 2. Apply and verify

The integrated test wrapper is
[playbooks/test/wazuh-alert-delivery.yml](../../playbooks/test/wazuh-alert-delivery.yml).
It installs manager Docker, the receiver, receiver audit/auth self-forwarding,
Wazuh manager, and the real-alert diagnostic fixture. Use an immutable candidate
and the sanctioned fresh topology test chain for check/apply/verify/idempotency.
The chain verifies manager, receiver and cross-host delivery specs on their
actual inventory groups; its immutable result is linked above.

C1–C9 prove the local Wazuh stack; C10/C11 prove the local loaded forwarding
configuration and source readability. **C11 alone is insufficient proof of
delivery.** The controller fixture creates a fresh receiver nonce challenge,
emits a real manager alert, and confirms that it exists in alerts.json. The
receiver delivery spec then waits for that exact nonce in the actual JSON output
file. It consumes the challenge whether the trial passes or fails. Each normal,
blocked or recovery trial needs a new challenge. No target-to-target SSH trust or
controller-generated PASS receipt is used.

## 3. Recovery and limitations

Version contract (Issue #244, part A): the manager apply and C12 fail closed, with a typed reason
naming the agent ID, when the registry holds an agent that never connected
(`agent_control -i` shows `Client version: (null)`), an agent on a pre-4.14 release, or an agent newer
than the manager. Remove the offender with `manage_agents -r <ID>` inside the manager container, or
upgrade the manager out of band to at least the newest agent; this is the accepted fail-closed skew
behaviour. A stopped or partial existing stack is also refused (start or repair it first). The apt hold
and preference protect the agent against ordinary updaters and pilot's own runs, not against an explicit
`apt-get install wazuh-agent=<version>`.

The apply snapshots managed configuration and narrow ACLs before mutation. The
ACL transaction records object identities in a private transient `/run` journal.
Rescue restores ACLs on the captured objects, cleans transaction-inherited grants
on new date directories/files, and preserves their data. Replacement identities
or conflicting concurrent ACL changes fail recovery explicitly and retain the
journal for inspection; an old ACL is never applied to a replacement object.
Configuration recovery reloads the affected services. Topology test
also snapshots and rolls back its own disposable targets on failure. Inspect the
original failed task and verify service availability after any recovery.

The reader uses execute-only traversal ACLs on required Docker ancestors, read
access to the alert file, inherited ACLs for rotation, and an exact-source
AppArmor grant. It never makes Docker directories world-readable. Forwarding on
SELinux is currently rejected rather than relabelling the Docker data tree;
standalone manager deployment remains available.

The reader keeps independent offsets and a bounded 256MiB disk-assisted queue.
First installation can replay the current alert file. TCP can lose in-flight
messages or duplicate the last message after reconnect; select RELP when
acknowledged authenticated transport is required. Neither mode promises survival
of queue exhaustion or arbitrary abrupt host loss.

Enabled RELP uses a fixed five-second native heartbeat through the same Wazuh
action and queue; the receiver drops only its reserved whole-message marker.
This keeps sparse output progressing after receiver restart. It adds 12 messages
per minute to the existing queue budget and does not extend its outage capacity.
An operator-owned immark module prevents enabling this integration; pilot fails
before changing Wazuh/TLS configuration. Service socket activation can invalidate
stop/start assumptions, so loaded configuration is established by validated
restart and effective module/thread checks.

Keep adequate disk space: Wazuh can stop generating alerts when Docker data fills
while containers remain running. Official image default credentials must be
rotated before production. Manager configuration injection requires container
recreation; the official initialization path is unsafe to assume on a plain
restart.

### 3.1 Controlled upgrade of the central stack

An existing stack changes release only through the coordinator's controlled upgrade (cold backup of every
persistent volume, switch, verification, rollback). The supported transitions are listed once, in the
coordinator's `CENTRAL_TRANSITIONS`, and repeated here and in the spec:

| 來源 | 目標 | 入口 |
|------|------|------|
| 4.14.1 | 4.14.9 | 直接以 `ansible-playbook` 帶單次 `-e wazuh_upgrade=true`（既有入口，已有 candidate evidence） |
| 4.14.1 | 4.14.11 | `pilot hotfix wazuh-manager-upgrade`（目標與授權由 pilot 固定帶入） |

The single-use authorization must never be an inventory or contract variable, and `pilot deploy` has no entry of
its own for it (its generic `-e` and vars-file inputs would pass whatever an operator wrote there, so keep it out
of vars files too). For 4.14.1 to 4.14.11 (the fix for the authd registration
race of #476) run the hotfix, see [hotfix-wazuh-manager-upgrade](hotfix-wazuh-manager-upgrade.md): it observes the
manager, previews the upgrade with `--check --diff`, asks for confirmation, applies, and reads the native release
back. Its fixed input includes the rsyslog acknowledgement, so running it confirms the shared-rsyslog downtime and
possible replay for a manager that already has a host reader; it never migrates or changes forwarding settings.

Before upgrading, the manager registry must hold no agent whose version is `(null)` (never connected), pre-4.14 or
newer than the target (see section 3). After the upgrade, set `wazuh_docker_version` of the manager group to
`4.14.11` with a configuration change; otherwise a later ordinary deployment is refused at wazuh-manager by the
downgrade protection. Each attempt keeps a cold backup under `/var/backups/pilot/wazuh` that is never cleaned
automatically (spec section 2, known limitation). An interrupted upgrade leaves a journal that blocks ordinary runs;
it is recovered only with the break-glass parameters of the spec, on the deployment host.

When log-shipping runs on the same host, its `pilot-promtail` container reads the Wazuh logs volume. The coordinator
admits that one container as a known read-only observer (the built-in `KNOWN_OBSERVERS` constant, not an inventory
input), stops it before the stack and restarts the same container at the end of every terminal path; it reads no
Wazuh alerts meanwhile, and completeness at Loki after the restart is not verified. See
[hotfix-wazuh-manager-upgrade](hotfix-wazuh-manager-upgrade.md) (section 2, the refusals in section 3, and
section 5.5 for a failed restart).

## 4. 版本交易與 rsyslog 資格化（Issue #491）

中央版本交易會暫停共用的 rsyslog，並把保留的 cursor／queue 交給**同一個 native rsyslog** 日後重播。因此交易在
停機前先資格化這個 rsyslog；契約見 [wazuh-manager spec](../verification/wazuh-manager.md) 的「rsyslog build 的資格化」。
這一節寫操作者需要知道的規則與處置，不累積執行紀錄：最多附一兩句目前有效的實跑摘要，真實主機上的 probe 與真實 SRU 交易的日期、
revision 與完整結果以 [current evidence](../evidence/wazuh-manager/LATEST.md) 為準。

### 4.1 合格的 build 是「系列＋套件完整性＋行為」，不是 hash 清單

- 合格範圍很窄，不是「任何 rsyslog」：Ubuntu 24.04、套件 `rsyslog` 版本 `8.2312.0-3ubuntu<N>`（SRU 會帶 `.<M>`）、amd64、
  classic linked-list queue、tcp transport。仍不支援 `queue.diskqueuetype`。其他一律在任何停機或 mutation 之前被拒絕。
- 被治理的檔案（rsyslogd、`imfile.so` 與其他經 omfwd／imfile 載入的 rsyslog 模組；reader 啟動前會執行或讀取的
  `rsyslog.service`、`reload-apparmor-profile`、`dash`、`aa-status`、`apparmor_parser`、`parser.conf`）必須是各自
  Ubuntu 套件出貨的檔案：由該套件擁有、沒有被別的套件 divert、root 擁有、不可被他人寫入、單一 hard link、內容 md5 與套件的
  checksum 清單相符，且 `dpkg --verify` 沒有回報它們。
- admission 另外跑一次行為 probe（約十秒）：用一個私有的 rsyslogd 實際驗證「寫入 queue、停止、再啟動後每筆訊息恰好重播一次、
  cursor 不變」。probe 不碰 production reader 的 process、spool 與 port；中途被中斷（例如 coordinator 被 SIGKILL）時，殘留的 probe transient unit 最多再存活
  `RuntimeMaxSec=300` 秒，這段期間下一次 admission 以 `unknown additional native reader invocation` 拒絕（fail closed：不停機、不碰 Wazuh stack 與 reader；playbook 仍會先冪等地重新複製 coordinator 與 helper 檔案），
  等幾分鐘再重試即可；unit 結束後，下一次 admission 的 sweep 會清掉殘留（`/var/spool/rsyslog` 與 `/etc/rsyslog.d` 兩處名稱以
  `pilot-wazuh-probe-` 開頭的目錄）。
- probe 執行時 kernel log 會出現 AppArmor `DENIED` 行，每個 probe rsyslogd 啟動約 3 行（`profile="rsyslogd"`、`comm="in:imfile"`，open `/`、`/var/`、`/var/spool/`）。
  production reader 每次（重新）啟動也有 3 行（同樣的 profile 與 comm，open `/`、`/var/`、`/var/lib/`，pid 是 production rsyslog 的 MainPID），
  所以 reader 已啟用時，一次版本交易通常多出 9 行（兩個 probe 加上 production reader 的重新啟動）；reader 已停用、有保留資料（probe 會執行）時沒有 imfile，只有兩個 probe 的 6 行；已停用且沒有保留資料時不跑 probe，不會多出任何一行。它們不影響 probe 或 reader 的結果，不需要處理。
- probe 的權限邊界：coordinator 以 root 執行，但 `/var/spool/rsyslog` 與交出之後的 probe 私有目錄屬於私有 rsyslogd 降權後的 `syslog` 帳號，
  那個帳號隨時能改名、替換（symlink、FIFO、它自己的目錄）或刪除那裡的任何名稱。所以 probe 只做三件事：(1) 設定檔放在 root 控制的
  `/etc/rsyslog.d/pilot-wazuh-probe-<id>/probe.conf`，`-N1` 與兩次啟動（都以 root 讀設定，之後才降權）只讀它，而且在任何指令、
  任何目錄建立之前先確認 `/etc/rsyslog.d` 與每一層上層目錄由 root 擁有、群組與其他人不可寫、不是 symlink（唯一的例外：帶 sticky bit、
  群組或其他人可寫的上層目錄，例如 `/tmp`，而且只有在路徑上的下一層也由 root 擁有時才接受；`/etc/rsyslog.d` 本身沒有例外，實際主機的 `/`
  與 `/etc` 也不會用到這個例外）；(2) spool 內 root 的每一次
  寫入都經由已開啟的目錄描述子，並在把私有目錄交給 `syslog` 之前完成（交出是最後一次寫入），來源檔只在寫入當下量測一次，之後不再開啟；
  (3) 交出之後 root 只讀（不跟隨 symlink、不等待 FIFO、有上限）與移除（同樣在描述子之下、不跟隨、有深度與項目數上限）。
  probe 自己的接收端（本機隨機 port，任何本機使用者都找得到）也有上限：資料總量上限由 probe 送出的內容推導（`LINES × (WIDTH + FRAME) × COPIES`，
  約 100 KiB，是正常流量的二十倍以上，讓重複重播的 rsyslogd 仍被計數並由 judge 以「恰好一次」拒絕），整個接收期間累計接受的連線最多 4 條（已關閉的連線也算，不是同時連線數）；超過任一個就以固定字面值拒絕，而且接收端的 thread 與 socket 一律關閉。
  cursor 的內容也是外來輸入：巢狀深度超過 JSON parser 上限的檔案（遠小於大小上限）與其他無法解析的內容一樣，當作不是 cursor。
  已知限制：被入侵的 `syslog` 帳號仍能偽造私有 rsyslogd 回報的內容（它本來就控制 production reader 的 spool），所以 probe 的判定
  不是對抗那個帳號的證據；它做不到的是經由 probe 對 probe 自己物件以外的東西造成 root 的效果、讓 root 的 rsyslogd 讀到它改過的設定，
  或讓 coordinator 卡住或耗盡資源。
- FIM 可能會看到 probe：manager 本身跑在容器裡，它自己的 syscheck 看不到主機的 `/etc`；但同一台主機若也套用了 `wazuh-fim`
  （`wazuh_fim_directories` 預設含 `/etc`，開 who-data），主機的 FIM 會看到 `/etc/rsyslog.d`。每次 admission 都會在 `/etc/rsyslog.d` 下建立
  `pilot-wazuh-probe-<id>/probe.conf`，並在 probe 結束時移除（被中斷時，殘留 unit 結束後由下一次 admission 的 sweep 移除），所以在這種主機上每次 admission 會
  留下成對的新增與刪除事件。這是預期的，不是設定被竄改；名稱前綴 `pilot-wazuh-probe-` 可用來辨認。

### 4.2 什麼時候會資格化

| reader 狀態 | 資格化 | 原因 |
|-------------|--------|------|
| 從未設定 | 不資格化 | 沒有 engine 保留的資料 |
| 已停用、沒有保留 cursor／queue | 不資格化 | 同上；一般 enable／migration 路徑維持原樣 |
| 已停用、保留 cursor 或 queue | 資格化 | 日後重播這些資料的是這個 build |
| 已啟用 | 資格化 | 同上，另要求 live process 映射的 `imfile.so` 與磁碟上的一致 |

「保留 cursor」以 reader spool 裡的 `state/` 目錄是否存在判斷，不看裡面有沒有 cursor 檔：只刪掉 cursor 檔、留下空的 `state/`，
版本交易仍會跑 probe（保守的方向：多跑一次 probe，不會漏掉資格化）；`state/` 與 queue 檔（spool 裡名稱以 `wazuh_alerts` 開頭的檔案）都不存在時才不資格化。

`--check`／preview 只做靜態檢查（系列與套件完整性），不啟動 probe，也不改變 Wazuh stack、reader 或套件（preview 仍可能建立 writer／lock 與執行 metadata，見 spec）；probe 只在真正的 admission 執行一次。

### 4.3 套件更新（SRU）

- **兩次交易之間**：Ubuntu 的 rsyslog／apparmor／dash 安全更新不需要任何動作。系列不變、套件完整性成立、probe 通過，
  下一次 admission 就自動資格化新 build；不必擷取新 hash，也不必改 pilot。
- **交易進行中**：admission 記錄了當時 build 的 identity。交易途中 build 改變（常見原因是 unattended-upgrades 在交易期間
  安裝了更新）時，下一個 boundary 以 `native reader software/engine changed before an effect`（rsyslog）或
  `reader prestart execution/input authority changed`（apparmor／dash／unit）fail closed，不會自動重新資格化。處置：
  沒有 hold 時，交易途中換版之後**沒有可靠的續行路徑**：apt 通常已經點名不到被取代的版本；即使用快取的 `.deb` 裝回 admission 時的版本，
  prestart 成員的 inode 與 ctime 已經改變，recovery 入口仍以 `reader prestart execution/input authority changed` 拒絕（在拋棄式 target 上實跑過）。
  已經發生時，保留 journal 與 `/var/backups/pilot/wazuh` 的備份，不要手動改 journal，回報並人工處理（kjelly/pilot#493 追蹤）。
  可靠的作法是下面的預防。
- **交易進行中不要重啟或停止 rsyslog**（`systemctl restart rsyslog`、`systemctl stop rsyslog`，以及其他會讓 rsyslogd 換成新行程的人工維護）：
  交易自己負責暫停與重新啟動 reader。reader 在 admission 之後、交易第一次暫停它之前被重啟，前進的路徑以
  `reader invocation changed outside a recorded exposure` 拒絕並取消交易（不放寬），recovery 的結果取決於當時 reader 的狀態：
  - **reader 在運作**（`rsyslog.service` 與 `syslog.socket` 都是 active、沒有進行中的 job）：recovery 等 unit 穩定（最多 30 秒），
    在同一個 static unit policy、executable、argv、hash、uid／gid、MAC 與 boot 都沒變的條件下採用新的 invocation
    （journal 的 `reader.external_invocations` 記下前後的 pid／啟動時間／invocation id），還原舊 stack，交易以
    `central upgrade failed; previous images, data and availability recovered` 結束，journal 清掉。recovery 不停止也不啟動 reader，
    queue 與 cursor 不動。新 invocation 若不是同一個 executable／policy（例如重啟之間套件更新了），改以
    `recovery reader differs from the admitted native policy` 或 `adopted reader differs from admitted executable/privileges/MAC`，或 `reader invocation changed during re-admission` 拒絕，journal 保留；**這幾種拒絕發生在還原舊 stack 之前**
    （recovery 還沒有執行 compose up），central stack 維持拒絕當下的狀態：producer 已停止的階段是停止的，更早的階段可能仍在運行或只停了一部分。
    先不要假設已回到升級前的狀態，處置見 4.5。
  - **reader 沒有在運作**（inactive、failed，或 30 秒後仍在啟動／停止中）：recovery **不**替它啟動，也不採用任何東西；它先還原舊 stack
    與 producer，再以 `reader stopped outside the transaction before any reader effect; producers restored, start the reader and rerun recovery`
    拒絕，journal 與 writer 保留。自動的失敗路徑（升級指令本身）只會顯示外層的
    `central upgrade failed AND recovery failed; persistent journal retained`，後面接著 ` | caused by: ` 與內層原因（回復失敗的原因，再接一開始升級失敗的原因；
    內層若不是 coordinator 自己的 typed 拒絕，只顯示 `non-refusal error`），所以看到這句時先以 root 讀 `/var/backups/pilot/wazuh/central-active.json` 的 `reader.phase`（`admitted`、`producer-stop-intent`、`producers-stopped` 之一）與
    `systemctl is-active rsyslog.service syslog.socket`。處置：自己啟動 rsyslog（`systemctl start rsyslog.service`），確認 `rsyslog.service` 與
    `syslog.socket` 都是 active，再用同一個 owner 以明示 recovery 重跑（`-e wazuh_recover=true -e wazuh_writer_resume_owner=<owner>
    -e wazuh_confirm_previous_operation_stopped=true`）；這次 recovery 直接顯示內層訊息，成功後採用新的 invocation。
    不要手動改 journal。
- **預防**：版本交易期間，以 apt 的 hold 機制 hold `rsyslog`、`apparmor`、`dash` 三個套件，並暫停 unattended-upgrades 與
  apt-daily 計時器，交易結束後再解除。套件資格化接受被 hold 的狀態（`hi`）。下面兩個區塊以 root 在 bash 中執行；
  直接貼進互動式 root shell 或當 script 跑都可以，拒絕時只結束區塊自己的 subshell（exit 1），不會登出。交易前記錄的現況寫在
  root 專用的 `/root/pilot-wazuh-hold-record`（mode `0600`），解除區塊只讀這個檔案，所以兩個區塊不必在同一個 shell 或同一條連線裡執行。

  交易前：先確認沒有 apt 正在安裝，記錄現況，再 hold 並暫停。`apt-daily.service` 或 `apt-daily-upgrade.service` 為 active、
  dpkg lock 被持有（`fuser` 只要看到有 process 開著 `/var/lib/dpkg/lock-frontend` 就算，即使它沒有持鎖；這是保守的方向）、`fuser`／`apt-mark`／`systemctl` 不存在、`/var/lib/dpkg/lock-frontend` 不存在（無法判斷 lock），以及記錄檔已經存在
  （代表上一次的 hold 沒有解除），都會在任何變更之前拒絕。拒絕時先等它結束、補裝 `psmisc`，或處理掉上一次的 hold 再開始：

  ```bash
  (
    # root, bash. Every refusal below exits this subshell with 1 before anything is changed.
    umask 077
    record=/root/pilot-wazuh-hold-record
    # 0. a record that is still there belongs to a hold that was never released
    [ ! -e "$record" ] || { echo "$record exists: release (or inspect and remove) the earlier hold first" >&2; exit 1; }
    for c in apt-mark systemctl fuser; do
      command -v "$c" >/dev/null || { echo "$c is missing (fuser: apt-get install psmisc): cannot continue" >&2; exit 1; }
    done
    # 1. nothing may be installing right now
    for u in apt-daily.service apt-daily-upgrade.service; do
      s=$(systemctl is-active "$u")
      echo "$u: $s"
      case $s in active|activating|reloading|deactivating) echo "$u is running: wait for it to finish" >&2; exit 1 ;; esac
    done
    [ -e /var/lib/dpkg/lock-frontend ] || { echo "/var/lib/dpkg/lock-frontend is missing: cannot check the dpkg lock" >&2; exit 1; }
    if fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1; then echo "dpkg lock is held: wait for the installer to finish" >&2; exit 1; fi
    echo "dpkg lock: not held"
    # 2. record what is there now (the release step restores only this record)
    held_before=$(apt-mark showhold) || { echo "apt-mark showhold failed" >&2; exit 1; }
    units_before=$(for u in unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer; do
      systemctl is-enabled --quiet "$u" && echo "$u"; done)
    { echo "pilot-wazuh-hold-record v1"
      printf '%s\n' "$held_before" | sed '/^$/d; s/^/hold /'
      printf '%s\n' "$units_before" | sed '/^$/d; s/^/unit /'
      echo end; } > "$record" || { echo "cannot write $record" >&2; exit 1; }
    echo "recorded in $record:"; cat "$record"
    # 3. hold the three governed packages and pause the unattended installers
    apt-mark hold rsyslog apparmor dash || exit 1
    systemctl disable --now unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer || exit 1
  )
  ```

  交易後：**只有交易已經結束時才執行**——交易成功完成，或交易失敗後已用同一個 owner 完成 recovery、journal 已清除
  （`/usr/local/sbin/pilot-wazuh-transaction writer-inspect` 顯示 `"journals": []`）。recovery 以 `-e wazuh_recover=true -e wazuh_writer_resume_owner=<writer-inspect 顯示的 owner> -e wazuh_confirm_previous_operation_stopped=true`
  重跑同一個 playbook（不帶這三個旗標時，交易以 `another Wazuh writer owns this host; inspect and explicitly resume if interrupted` 拒絕）。
  交易失敗而 journal 還在時，先完成 recovery，
  不要先解除 hold：解除之後 unattended-upgrades 可能更新 rsyslog／apparmor／dash，recovery 會以
  `reader prestart execution/input authority changed` 拒絕，而且沒有可行的處置（見上）。區塊只解除記錄中原本沒有的 hold、
  只重新啟用記錄中原本啟用的 unit，成功後移除記錄檔；記錄檔不存在或不完整時以訊息拒絕（exit 1），不解除任何東西。
  不要憑記憶手動 `apt-mark unhold`：那會把操作者原本就 hold 的套件一併解除。

  ```bash
  (
    # root, bash. Run it only when the version transaction is over: finished, or failed and recovered (journal cleared).
    record=/root/pilot-wazuh-hold-record
    for c in apt-mark systemctl; do
      command -v "$c" >/dev/null || { echo "$c is missing: cannot restore the recorded state" >&2; exit 1; }
    done
    # no record, no release: nothing is unheld from memory or guesswork
    [ -f "$record" ] || { echo "$record is missing: nothing recorded, nothing released" >&2; exit 1; }
    [ "$(head -n1 "$record")" = "pilot-wazuh-hold-record v1" ] && [ "$(tail -n1 "$record")" = end ] ||
      { echo "$record is incomplete or not a hold record: nothing released" >&2; exit 1; }
    # release only the holds that were not there before
    for p in rsyslog apparmor dash; do
      grep -qxF "hold $p" "$record" || apt-mark unhold "$p" || { echo "cannot unhold $p" >&2; exit 1; }
    done
    # re-enable only the units that were enabled before
    units=$(for u in unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer; do
      grep -qxF "unit $u" "$record" && echo "$u"; done)
    [ -z "$units" ] || systemctl enable --now $units || { echo "cannot re-enable: $units" >&2; exit 1; }
    rm -f "$record" && echo "released; $record removed"
  )
  ```

  實跑摘要：在拋棄式 Ubuntu 24.04.4 target 上，hold 期間 `apt-get -y install rsyslog=<較新版>` 因
  `E: Held packages were changed and -y was used without --allow-change-held-packages` 失敗、交易照常完成；解除後只還原交易前記錄的狀態
  （交易前已 hold 的 `dash` 仍被 hold）。tested revision、日期與完整結果見 [current evidence](../evidence/wazuh-manager/LATEST.md)。

### 4.4 要資格化一個新系列

新的 rsyslog 系列（例如 Adiscon 8.2610：cursor schema 與 queue 檔案都已改變，目前 probe 以固定字面值拒絕它）
**不是放寬 `RsyslogBuild.REVISION` 的 pattern 就能支援**。步驟：在一台拋棄式 target 上對該系列實際跑同一個 probe，
把真實擷取（套件 dpkg 事實與 probe 觀察）放進 `internal/spec/testdata/native-captures/`；
確認 probe judge 在該擷取上通過、在 negative control 上失敗；再同時更新 `RsyslogBuild` 的系列與 revision 範圍、
`wazuh_rsyslog_qualification_test.py` 的案例與 wazuh-manager spec。不得手寫擷取內容代替真實輸出。

### 4.5 拒絕訊息與處置

所有訊息都是固定字面值，出現在 `error_kind=refused` 的 typed 結果中。下表只列與 rsyslog 資格化直接相關者。

| 訊息 | 意義 | 處置 |
|------|------|------|
| `reader rsyslog series or Ubuntu revision has not been qualified` | 套件版本不是 `8.2312.0-3ubuntu<N>` | 換回受支援的 Ubuntu 套件；新系列依 4.4 另案資格化 |
| `reader native software identity differs from qualification` | `rsyslogd -v` 的系列與套件不符（只在套件完整性判斷通過之後才執行 `rsyslogd -v`，被判定不是套件檔案的 `rsyslogd` 不會被執行） | 同上；檢查 `/usr/sbin/rsyslogd` 是否為套件的檔案 |
| `reader governed package is not cleanly installed` | 被治理的套件不是 installed／hold 狀態（半設定、已移除） | 先修復 dpkg 狀態，再重裝該套件 |
| `reader governed package architecture is not qualified` | 套件不是 amd64 | 不支援；勿在此主機啟用 forwarding 版本交易 |
| `reader governed file is not owned by an installed package` | 檔案不屬於任何已安裝套件 | 以套件重裝該檔案 |
| `reader governed file is owned by an unexpected package` | 路徑由預期以外的套件擁有 | 檢查是哪個套件，移除衝突 |
| `reader governed file is diverted by another package` | 另一個套件以 dpkg-divert 接管該路徑 | 移除 diversion；不然此主機不在支援範圍 |
| `reader governed file is missing or has an unsafe type, owner or link count` | 檔案缺失、被 symlink 取代、非 root 擁有、可被他人寫入或有多個 hard link | 重裝套件還原檔案屬性 |
| `reader governed file has no package checksum` | 套件的 md5sums（套件出貨的檔案）或 `dpkg-query -W -f='${Conffiles}'`（conffile，例如 `/etc/apparmor/parser.conf`，不在 md5sums 裡）沒有這個檔案已安裝版本的 md5。Conffiles 行只有 `<路徑> <md5>` 兩欄才算；帶 `obsolete`（md5 是舊版的、套件已不擁有該檔）或 `newconffile remove-on-upgrade`（沒有 md5）旗標的行不算，因為 `dpkg --verify` 對還原成 `obsolete` md5 的檔案不會回報 | 重裝套件；不會被略過 |
| `reader governed file does not match its package checksum` | 檔案內容與套件的 checksum 不同 | 重裝套件；若是本地刻意修改，不在支援範圍 |
| `reader package verification reports a governed file as changed` | `dpkg --verify` 回報被治理的檔案已改 | 同上 |
| `reader package verification output is not understood` | `dpkg --verify` 的輸出格式不認得 | 回報；不要放寬判斷 |
| `reader behavior probe configuration was rejected by rsyslogd` | 這個 build 不接受 production 的屬性 | 回報（此 build 不能重播） |
| `reader behavior probe did not start` / `could not listen on its private port` / `port is not free` | probe 的 unit 或私有 port 起不來 | 檢查 systemd 與本機 port，重試 |
| `reader behavior probe needs the syslog account` | 主機沒有 `syslog` 帳號 | 不支援 |
| `reader behavior probe spool is not available` / `found foreign residue in the spool or the configuration directory` | `/var/spool/rsyslog` 不可用，或 `/var/spool/rsyslog`、`/etc/rsyslog.d` 裡有名稱以 `pilot-wazuh-probe-` 開頭、卻不是 probe 留下的東西（symlink、一般檔案、擁有者不是 root 的設定目錄），或其中一個目錄的名稱多到超過 sweep 願意列出的 4096 個（任何一次 probe 都不會留下這麼多）。sweep 只把它列出，不跟隨、不刪除 | 檢查目錄擁有者與內容；不要手動刪不認得的檔案（確認是 `syslog` 帳號放的 symlink 或檔案後，只刪那個名稱）。名稱超過 4096 個時，先查明是什麼程式在那裡大量建立檔案，處理後再重試 |
| `reader behavior probe configuration directory is not root controlled` | `/etc/rsyslog.d`（或它的任一層上層目錄）不屬於 root、群組或其他人可寫、是 symlink，或 probe 要建立的設定目錄不是剛建出來的空目錄。probe 的 `-N1` 與兩次啟動以 root 讀這份設定，不能經由 `syslog` 帳號或其他人能改名的路徑讀它，所以在任何指令、任何目錄建立之前就拒絕 | 修正 `/etc/rsyslog.d` 與上層目錄的擁有者與權限（root、`0755`）後重試；不要放寬判斷 |
| `reader behavior probe private directory changed before it was handed over` | probe 在 `/var/spool/rsyslog` 建立私有目錄後、交給 `syslog` 帳號之前，那個名稱被換成別的東西（symlink、FIFO、對方自己的目錄），或建立時已存在、不是空的 root 目錄。probe 在這一步只經由已開啟的目錄描述子操作，不會寫進被換掉的東西，也不會阻塞 | 檢查 `/var/spool/rsyslog` 的擁有者與是否有別的程序在寫入；下一次 admission 的 sweep 會清掉殘留 |
| `reader behavior probe process is not observable` | 讀不到 probe process 的 maps／exe／AppArmor 狀態 | 重試；重複發生則回報 |
| `reader behavior probe ran an unexpected executable or AppArmor profile` | probe 不是 `/usr/sbin/rsyslogd`，或 AppArmor profile 不是 enforce | 修復 AppArmor 狀態後重試 |
| `reader behavior probe loaded modules other than the package checked set` | probe 載入了不受套件檢查的模組 | 檢查 rsyslog 模組目錄是否多了檔案 |
| `reader behavior probe input never reached a complete end position` | probe 讀不到檔尾 | 重試；重複發生則回報 |
| `reader behavior probe cursor is not the qualified native format` / `cursor name is not the qualified native identifier` | cursor 格式或名稱與 coordinator 不同，或 cursor 不是一般檔案、超過上限、內容無法解析（含巢狀深度超過 JSON parser 上限；probe 以 root 讀取 `syslog` 帳號寫的檔案，不跟隨 symlink，FIFO、目錄、裝置一律當作不是一般檔案） | 這個 build 的格式已變，不支援，勿繼續；回報 |
| `reader behavior probe queue is not the qualified classic file family` | queue 檔案家族不是 classic，或其中的檔案不是一般檔案（symlink、FIFO、目錄；讀取同樣不跟隨 symlink） | 同上 |
| `reader behavior probe changed its cursor across a restart` / `did not replay each queued message exactly once` / `left queue files after the replay` | 此 build 不能證明重啟後恰好一次重播 | 不支援，勿繼續；回報 |
| `reader behavior probe receiver got more than the probe sent` | probe 的私有接收端收到的資料超過 probe 自己的 rsyslogd 該送的量（總量上限見 4.1），或整個接收期間累計接受的連線超過 4 條。預期正常的 rsyslogd 只開一條連線、送六行（8.2312 上的實際連線數與位元組數以 target evidence 為準）；超過代表別的程式（`syslog` 帳號或任何本機使用者）連上了這個臨時 port，或這個 build 重播的次數遠超過一次。接收端在拒絕前已關閉所有連線與 thread | 重試一次；重複發生就檢查本機有沒有程式在掃 loopback port，仍無法解釋則回報（此 build 不能證明恰好一次重播） |
| `reader behavior probe residue could not be removed` | probe 的清理有一步失敗（停止 unit、reset-failed、移除 `/var/spool/rsyslog/pilot-wazuh-probe-*` 或 `/etc/rsyslog.d/pilot-wazuh-probe-*`、列出殘留），或回報兩個目錄、unit 之一還在。每一步都會嘗試，一個 `systemctl stop` 或 `reset-failed` 失敗不會讓另一個 unit 或任一個私有目錄留下；全部試過後才回報這個訊息。移除一律在已開啟的目錄描述子之下進行，不跟隨 symlink、不等待 FIFO，目錄深度與項目數有上限，超過上限的留作殘留。probe 本身因別的原因被拒絕時，操作者看到的仍是那個原因 | 下一次 admission 會在 coordinator lock 內清掃兩個目錄；仍殘留則手動確認 `pilot-wazuh-probe-*` 的 unit 與兩個目錄 |
| `reader behavior probe observations are malformed` | 內部錯誤 | 回報 |
| `loaded imfile module differs from qualified on-disk identity` | 已啟用的 reader：執行中的 rsyslogd 載入的 `imfile.so` 與磁碟上的不同（套件已更新但 rsyslog 尚未重啟） | 在交易之外重啟 rsyslog 後重試 |
| `actual native reader queue engine has not been qualified` | transport 不是 tcp，或設定了 `queue.diskqueuetype` | 不支援這個設定 |
| `native reader software/engine changed before an effect` | 交易途中 rsyslog 的 build 改變 | 見 4.3 |
| `reader prestart execution/input authority changed` | 交易途中 apparmor／dash／unit 等 prestart 成員改變 | 見 4.3 |
| `reader prestart differs from authenticated Ubuntu member` | prestart 成員的屬主或權限不是套件預設 | 重裝該套件 |
| `reader invocation changed outside a recorded exposure` | 交易在 admission 之後、第一次暫停 reader 之前，rsyslog 被交易之外重啟（新的 invocation）。前進的路徑拒絕並取消交易，不放寬 | 見 4.3「交易進行中不要重啟或停止 rsyslog」；reader 在運作時 recovery 會採用新的 invocation，不需要手動處理 |
| `reader stopped outside the transaction before any reader effect; producers restored, start the reader and rerun recovery` | 取消一個尚未對 reader 做任何事的交易時，`rsyslog.service` 或 `syslog.socket` 不是 active（被人停止、crash，或 30 秒後仍在轉換）。recovery 已還原舊 stack 與 producer，**沒有**替 reader 啟動，journal 與 writer 保留。自動路徑只顯示外層的 `central upgrade failed AND recovery failed; persistent journal retained` | 啟動 rsyslog 並確認兩個 unit 都是 active，再以同一個 owner 明示 recovery 重跑（見 4.3）；不要手動改 journal |
| `recovery reader differs from the admitted native policy` | 重啟後的 reader 的 static native policy 與 admission 記錄的不同（unit 屬性、unit／drop-in 檔案、prestart 成員或 boot 任一項改變）；取消不採用它。舊 stack **尚未還原**（recovery 還沒有執行 compose up，stack 維持拒絕當下的狀態，可能是停止、部分停止或仍在運行），journal 與 writer 保留 | 把 unit policy 改回 admission 當時的樣子（或確認變更是預期的，之後重新開始交易），重啟 rsyslog，再以同一個 owner 明示 recovery 重跑（recovery 成功時才會還原 stack） |
| `adopted reader differs from admitted executable/privileges/MAC` | 重啟後的 reader 的 executable、argv、executable hash、uid／gid、AppArmor profile 或 boot 與 admission 記錄的不同；取消不採用它。舊 stack **尚未還原**（recovery 還沒有執行 compose up，stack 維持拒絕當下的狀態，可能是停止、部分停止或仍在運行），journal 與 writer 保留。常見原因：rsyslog 套件在交易期間被更新（重啟之後跑的是新的執行檔，hash 不同），或 unit 被改成另一個帳號、argv 或 AppArmor profile，或主機重開機（boot 不同） | 先確認這個變更是不是預期的（`dpkg -l rsyslog`、`systemctl cat rsyslog.service`、`aa-status`）。不是預期的：讓 reader 回到 admission 當時的執行檔與身分，重啟 rsyslog，以同一個 owner 明示 recovery 重跑（見 4.3）。是套件更新而無法回到原版本：沒有可靠的續行路徑，見 4.3「交易進行中」的說明（kjelly/pilot#493 追蹤）；保留 journal 與 `/var/backups/pilot/wazuh` 的備份，不要手動改 journal，回報後人工處理 |
| `reader invocation changed during re-admission` | recovery 讀到 reader 的 invocation 之後、重新 admission 之前，rsyslog 又被重啟了一次；沒有採用任何東西，舊 stack **尚未還原**（recovery 還沒有執行 compose up，stack 維持拒絕當下的狀態，可能是停止、部分停止或仍在運行），journal 與 writer 保留 | 等 rsyslog 穩定後以同一個 owner 明示 recovery 重跑 |

## 5. Indexer JVM heap（Issue #505）

官方 single-node bundle 把 indexer 寫死為 `OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g`，三個服務都沒有 `mem_limit`。資料量成長後，
OpenSearch 的 parent circuit breaker（heap 的 95%；1 GiB heap 時約 973 MiB）會拒絕 vulnerability index 的 bulk request，
弱點資料因此停在舊狀態（Issue #505 的症狀）。`wazuh_indexer_heap_mb` 讓每台主機自己決定 heap。這一節是操作契約；接受條件在
[spec](../verification/wazuh-manager.md) 的 §1.5 與 C13。target 實跑的摘要見 5.8，完整紀錄見 [LATEST.md](../evidence/wazuh-manager/LATEST.md)。

### 5.1 沒設定與設定的差別

| 狀態 | pilot 做什麼 |
|------|--------------|
| 沒設定（未出現、空字串或 null；預設） | 完全不管理：Compose 檔不讀不改、indexer 不重建、沿用官方的 `1g`。既有主機的行為與升級前相同；snapshot 的檔案清單也不變 |
| 設定一個值 | 這個 role 擁有作用中 Compose 檔裡 indexer 的那一行 heap 設定：驗證 → 改寫 → 讀回生效值 → 必要時只重建 indexer → 等 cluster 可用 → 確認 JVM 實際 heap |

在 group_vars 設定（範例檔 `group_vars/wazuh-manager.example.yml` 只放註解，不放生效的 key）：

```yaml
wazuh_indexer_heap_mb: 4096
```

`4096` 只是示範值，不是建議值；怎麼選見 5.2。

### 5.2 容量規劃與餘裕

heap 只是這台主機記憶體需求的一部分。Lucene 經 filesystem cache 讀 segment；manager（analysisd、wazuh-db、vulnerability detection）、
dashboard、Docker 與同機的其他 role 也要 RAM。heap 吃掉主機的記憶體時，breaker 拒絕會變成 swap 或 OOM kill。規劃時用：

`MemTotal >= heap + manager + dashboard + OS 與 Docker + 同機其他 role + filesystem cache`

其中除了 heap 以外的各項要**在實際主機上量**（見 5.8 的量測項目），這份 runbook 不提供沒有量測依據的數字。pilot 只對 `MemTotal`
（`ansible_memtotal_mb`；比標稱容量略小，#257）設兩道護欄，它們是上限，不是建議值：

| 條件 | 結果 |
|------|------|
| heap > `MemTotal` 的 75% | 拒絕，在任何變更前失敗 |
| heap > `MemTotal` 的 50%（且 ≤ 75%） | 套用，但印出 `WARN(wazuh_indexer_heap_over_half)` |
| 取不到 `ansible_memtotal_mb` | 拒絕（fail closed）；play 必須蒐集 facts |
| heap < 1024 或 > 31744 | 拒絕；超過 31744 MiB（31 GiB）JVM 會失去 compressed object pointers |
| heap 不是 16 的倍數 | 拒絕；JVM 會把 heap 向上對齊到 region 大小，實際生效值與渲染值不同（見 5.3） |

因為 `MemTotal` 比標稱容量略小，標稱 8 GiB 的主機上，剛好是標稱容量一半的 4096 會觸發 50% 警告。專用的 indexer 主機維持在 50% 以下；
與 manager、dashboard 同機（本 role 的預設拓樸）時要留更多，實際值以 5.8 在目標主機上的量測決定。

### 5.3 輸入格式

只接受 1024 到 31744 之間、**16 的倍數**的十進位整數 MiB（整數，或只含數字的字串）：`4096`、`5008` 可以；`4g`、`4096m`、`4096.0`、`04096`、`-4096`、`0`、`true`、
`5001` 都在任何 docker 指令之前被拒絕。YAML 的 `0x1000`、`010` 在 Ansible 讀到時已是另一個數字，請寫十進位。N 能被 1024 整除時渲染成
`-Xms<N/1024>g -Xmx<N/1024>g`，否則 `-Xms<N>m -Xmx<N>m`；初始與最大值永遠相同（`1024` 渲染成與官方逐字相同的 `1g`）。

為什麼是 16 的倍數：JVM（G1）把 `-Xms`／`-Xmx` 向上對齊到 heap region 大小的倍數，這個範圍內最大 16 MiB。不對齊的值不是被拒絕，而是實際
跑出較大的 heap，與渲染的值不同；apply 在 indexer 重建之後的生效值檢查（Step 11d）要求 JVM 的 heap 與渲染值逐位元組相等，因此會失敗並
觸發 rescue 再重建一次。為了不在重建之後才發現，入口直接拒絕。在 wazuh-indexer 4.14.1 實測：請求 `5001` MiB，JVM 回報
`heap_init_in_bytes` 與 `heap_max_in_bytes` 都是 5247074304，即 5004 MiB；請求 `5008` 則剛好是 5251268608（5008 MiB），`4096` 剛好是 4294967296。
拒絕訊息會列出往下與往上最近的合法值，例如 `5001` 的訊息是 `The nearest valid values to 5001 are 4992 and 5008.`

### 5.4 套用時發生什麼

1. **驗證**（`always`，任何 mutation 之前，`--check` 也執行）：格式、範圍、16 的倍數、headroom。
2. **讀**（`--check` 也執行）：確認作用中的 `docker-compose.yml` 裡 `OPENSEARCH_JAVA_OPTS` 恰好出現一次，且是
   `- "OPENSEARCH_JAVA_OPTS=-Xms<n><g|m> -Xmx<n><g|m>"` 這種清單項目，沒有其他 JVM 選項，而且就是 `docker compose config` 對
   `wazuh.indexer` 解析出的值。不符合（缺少、重複、map 語法、額外選項、寫在 indexer 以外的 service）一律 fail closed，檔案不變，
   訊息會指出是哪一種。處置：把那一行還原成官方格式後重跑；或不設定 `wazuh_indexer_heap_mb`，由操作者自己管理。
3. **`--check`**：只印出預覽，例如 `Indexer heap preview: -Xms1g -Xmx1g -> -Xms4g -Xmx4g; the indexer container will be recreated by compose up (its data volume is kept).`，
   不改檔、不印 diff（Compose 檔含帳密）。全新主機（bundle 尚未解開）只說明會渲染什麼。
4. **改寫**：只取代那一行（`ansible.builtin.replace`，改寫的檔案是作用中的主檔，不用 `docker-compose.override.yml`），再用
   `docker compose config` 讀回生效值，必須等於期望值。改寫與讀回的 task 都是 `no_log` 且不印 diff。
5. **重建**：Step 8 的 compose up 依 config hash 只重建 indexer；named volume 與既有資料保留，manager 與 dashboard 不動。
6. **等待與確認**：最長約 10 分鐘（60 次，每次間隔 10 秒）等 cluster health 至少 yellow（單節點的 replica shard 無法配置，yellow 是正常狀態）；
   再讀 `_nodes/_local/jvm`，要求 JVM 的初始 heap 與最大 heap 都等於設定值、且使用 compressed object pointers。這兩次呼叫用 admin client
   certificate，不讀、不傳密碼。
7. **同一個值第二次套用**：改寫不變、config hash 不變、indexer 不重建，`changed=0`。

重建 indexer 會中斷該次重啟期間的索引與查詢；資料量大時 shard 復原需要時間。

### 5.5 失敗與回復

同一次 apply 失敗時，既有的 rescue 把 Compose 檔還原成這次 run 之前的內容，之後只重建這次 run 真的動過的容器：

- **indexer**：這次 run 已改寫 heap（Step 7b changed；改寫本身失敗代表檔案沒變，不算）**且** Step 8 的 compose up 已動過（changed 或 failed，
  因為失敗的 compose up 可能已經停掉舊容器，與 AGENTS.md §4.5 第 19 點一致）時，才只重建 indexer，讓執行中的容器與還原後的檔案一致，再等
  indexer 的 HTTPS API 回 401。改寫之後、Step 8 之前失敗，或 heap 沒變的 run，indexer 沒被動過，不重建。沒設定 heap 的主機不會走到這兩步。
- **manager**：只在這次 run 動過 Manager 設定（Step 7 或 7a 改了設定檔，或 Step 9a 重建過 manager）時才重建並等 1514；Step 9 只讀 live 設定，
  不算動過。只改 heap 的 run 失敗不會中斷 manager 的收件與分析。

Step 11b 的 yellow 等待也只在這次 run 的 Step 8 有變更（重建過 indexer）時執行；沒重建 indexer 的 run 遇到 cluster 因無關原因變紅，不會讓 apply 進 rescue；
這種 run 裡這個 role 不檢查 cluster 顏色（C13 只讀 JVM 的 heap 欄位），red 要由操作者用 5.8 的 `_cluster/health` 量測指令自己看。Step 11c／11d 每次管理 heap 的完整 apply 都執行。
回復後仍要檢查 indexer 與整體服務是否健康。這條路徑的 target 實跑狀態見 5.8。

### 5.6 與受控升級的關係

- 受控升級（第 3.1 節；`pilot hotfix wazuh-manager-upgrade` 與 4.14.1 → 4.14.9 的既有入口）只改寫三個 image selector，heap 那一行原樣保留。
- coordinator 要求目前渲染的 Compose 與執行中的容器一致。先改了 heap、卻還沒重建 indexer 時，升級會以
  `rendered Compose control differs from the running container` 拒絕：**先用一般 apply 完成 heap 變更，再升級**。
- 升級完成後，作用中的 Compose 目錄可能仍是舊版目錄（例如 `wazuh-docker-4.14.1`）。heap 的讀與改寫依 coordinator 回報的作用中目錄進行，
  不假設目錄名稱。version-only 或升級 run 在 heap 的 task 之前就結束，不會碰 heap。
- heap 是 inventory 的值：升級之後仍照 inventory 渲染；要改 heap，改 inventory 並重新套用，不要手動編輯 Compose 檔。

### 5.7 回到官方預設

從一個設定值回到官方預設：把 `wazuh_indexer_heap_mb` 設為 `1024`（渲染成官方的 `1g`，之後仍由這個 role 管理）。**移除這個 key 不會還原**：
沒設定代表「不管理」，Compose 檔保持上次渲染的值。

### 5.8 target 驗證與量測

目前有效的摘要（一次性 vm-target：Ubuntu 24.04、manager 12 GiB／4 vCPU，另一台 receiver；Wazuh 4.14.1 single-node，Compose 內三個官方
容器）。完整的機器結果在 [LATEST.md](../evidence/wazuh-manager/LATEST.md) 連到的紀錄；這一節只留目前仍會影響操作的事實。

已在 target 上實際觸發並讀回：

- 全新主機、`wazuh_indexer_heap_mb=4096`：`--check --diff`、apply、驗收（C1–C13）、第二次 apply `changed=0` 都通過；indexer 實際 JVM 的
  `heap_init_in_bytes` 與 `heap_max_in_bytes` 都是 4294967296，`using_compressed_ordinary_object_pointers` 是字串 `"true"`，parent breaker
  上限 4080218931 位元組（約為 heap 的 0.95 倍）。
- 4096 → 3072：只有 indexer 容器被重建；manager 與 dashboard 的容器 id 與啟動時間不變，named volume 的建立時間不變，alerts 索引的
  uuid 與文件數不變，改動前取得的代表性文件仍可用 id 取回，cluster 維持 green；生效 heap 變成 3221225472，breaker 上限 3060164198。
- 同一個值再套一次、完全不設定：`changed=0`，indexer 容器 id 與 Compose 檔的 SHA-256 都不變。
- 拒絕案例（都在任何 docker 指令之前被拒，容器與 Compose 檔不變）：`"4g"`、`0`、`1023`、`31745`、`"04096"`、`4096.5`、`true`，以及超過
  MemTotal 75% 的 `10000`（這台主機 MemTotal 11961 MiB）。
- 不是 16 的倍數的值（用入口收緊**之前**的版本觀察，那時任何 1024–31744 的整數都放行）：請求 `5001` 時入口通過、indexer 被重建，
  Step 11d 失敗，訊息是 `The Indexer JVM does not run with the rendered heap of 5001 MiB: heap_init_in_bytes=5247074304, heap_max_in_bytes=5247074304, compressed oops=true.`
  （5247074304 位元組是 5004 MiB）；rescue 之後 indexer 回到 `-Xms4g -Xmx4g`、cluster green。另在 target 上手動改 Compose 檔的 heap 行、只重建 indexer，再讀同一組欄位：
  `5008` 剛好是 5251268608 位元組（5008 MiB），parent breaker 上限 4988705177；`5001` 是 5247074304、breaker 上限 4984720588，`tripped` 都是 0。
  入口因此改成只接受 16 的倍數（5.3）；新規則已在 target 上以 candidate 驗證：`5001`、`1025`、`31743`、`4097`、`8500` 都在任何 docker 指令之前被拒（結束碼 2、`changed=0`），indexer 容器 id、啟動時間與 Compose 檔 SHA-256 前後相同，訊息列出最近的合法值；`5008` 被接受、只重建 indexer，再套用一次 `changed=0`（見 `../evidence/wazuh-manager/LATEST.md`）。
- 失敗回復（5.5）：在 Step 11c 讀 JVM 的那一次呼叫注入失敗（只擋 `_nodes/_local/jvm`，其餘照常），apply 結束碼 2；rescue 把 Compose 檔還原
  成改動前的內容（SHA-256 與改動前相同）、重建 indexer，生效 heap 回到 3 GiB，volume 與文件完整，cluster green。
- 與受控升級的銜接（5.6）：heap 為 3072 時，`pilot hotfix wazuh-manager-upgrade` 的預覽通過、實際升級 4.14.1 → 4.14.11 成功；之後
  Compose 的 `OPENSEARCH_JAVA_OPTS` 仍是 `-Xms3g -Xmx3g`、三個 image 為 4.14.11、生效 heap 仍是 3 GiB，volume 與文件完整。升級後帶
  `-e wazuh_docker_version=4.14.11 -e wazuh_indexer_heap_mb=3072` 的一般 apply 連跑兩次都是 `changed=0`，indexer 沒有被重建。

量測指令（在 manager 主機上以 root 執行；admin 憑證已在 indexer 容器內，不需要密碼）。下面的指令逐字在上述 target 跑過：

```bash
idx() {
  docker exec single-node-wazuh.indexer-1 curl --fail --silent --show-error --max-time 30 \
    --cacert /usr/share/wazuh-indexer/config/certs/root-ca.pem \
    --cert /usr/share/wazuh-indexer/config/certs/admin.pem \
    --key /usr/share/wazuh-indexer/config/certs/admin-key.pem "$@"
}
# 生效 heap：initial 與 maximum 要相等，壓縮指標要是 "true"
idx 'https://wazuh.indexer:9200/_nodes/_local/jvm?filter_path=nodes.*.jvm.mem.heap_init_in_bytes,nodes.*.jvm.mem.heap_max_in_bytes,nodes.*.jvm.using_compressed_ordinary_object_pointers'
# readiness
idx 'https://wazuh.indexer:9200/_cluster/health?filter_path=status,number_of_nodes,unassigned_shards'
# parent circuit breaker：上限、目前估計值、累計跳脫次數（tripped 在觀察窗內不應增加）
idx 'https://wazuh.indexer:9200/_nodes/_local/stats/breaker?filter_path=nodes.*.breakers.parent.limit_size_in_bytes,nodes.*.breakers.parent.estimated_size_in_bytes,nodes.*.breakers.parent.tripped'
# vulnerability index 的文件數與大小（隔一段時間重跑，看 docs.count 是否成長）
idx 'https://wazuh.indexer:9200/_cat/indices/wazuh-states-vulnerabilities-*?h=index,docs.count,store.size'
# manager 的 vulnerability queue（KiB）
docker exec single-node-wazuh.manager-1 du -sk /var/ossec/queue/vd
# guest 磁碟 I/O：與上面分開記錄，才分得出儲存層的影響
cat /proc/pressure/io
iostat -dx 1 2          # 第一份報告是開機以來的平均，讀第二份（w_await 是寫入等待毫秒）
pidstat -d -C 'java|wazuh' 1 2
```

這一輪的觀察（非代表性負載，只證明指令可用與量到的形狀）：閒置時 heap 使用約 15%，parent breaker 的 `tripped` 為 0，vulnerability queue 約
10 GiB（10745732 KiB，CVE feed 解壓後）。升級後數分鐘內 `/proc/pressure/io` 的 `some avg60` 約 13–25，之後的 1 秒取樣磁碟幾乎閒置。

**沒有涵蓋，也不宣稱已驗證**：

- 正式環境規模的 breaker 行為：事故主機在 1 GiB heap 下 24 分鐘 79 次 breaker 拒絕、單次 vulnerability bulk request 約 149 MiB。這個 target 的
  breaker `tripped` 在整段期間都是 0，沒有重現，也沒有證明 4 GiB 在該資料量下不再跳脫；這要在正式主機上用上面的指令觀察。
- vulnerability indexing 在負載下的進度：這個拓樸沒有 agent 回報套件清冊，`wazuh-states-vulnerabilities-*` 的 `docs.count` 一直是 0，所以
  「indexing 進度」沒有被施壓過；只證明指令存在並能讀到 index。
- guest 與 hypervisor 儲存層的貢獻：只量了 guest 內的 I/O，hypervisor 層不在 guest 內可驗證的範圍。
- Step 11b 的等待上限（60 次、每次 10 秒）對大型資料量是否足夠：這個 target 的資料量很小，indexer 很快回到 green，沒有驗證到上限。

實跑後，只把目前有效的摘要與 evidence 連結補進本節與 §0.5；完整輸出留在 evidence。
