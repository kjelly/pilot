# internal/hotfix/testdata：每個 fixture 的來源

這些檔案是解析器與 CLI 測試吃的 Ansible 輸出。能原樣擷取的都是真實輸出，不是手寫的猜測格式（AGENTS.md §5.6）；
唯一不是原樣擷取的一個檔案，來源寫在下面。檔案內容不重新排版（`.gitattributes` 對這個目錄關閉 whitespace 檢查，
PLAY RECAP 行尾的空白與結尾的空行是原始輸出的一部分）。

## `pilot hotfix wazuh-manager-upgrade`（issue #488）

| 檔案 | 來源 |
|------|------|
| `ansible-adhoc-manager-version.json` | **真實擷取**：在 vm-target 的真實 Wazuh 4.14.1 manager 上，以 candidate commit 的 coordinator 實際執行的輸出（2026-12-02）。指令是 `ansible -b -m ansible.builtin.command -a "/usr/local/sbin/pilot-wazuh-transaction manager-version"`，callback 是 `ansible.posix.json`（與 hotfix 觀察用的環境變數相同）。已去識別：主機名改為 `mgr-1`。 |
| `ansible-coordinator-refusal.txt` | **真實擷取**：同一台 manager 上，`wazuh-manager-apply.yml` 在 coordinator 拒絕沒有授權的 4.14.1 → 4.14.11 時的輸出節錄（2026-12-02）：從「Disclose the typed coordinator refusal…」任務印出的 `Wazuh coordinator refusal: central refused: …` 訊息起，到後面真實的 FAILED 與 PLAY RECAP。已去識別：主機名與路徑。 |
| `ansible-coordinator-refusal-recovered.txt`、`ansible-coordinator-refusal-recovery-failed.txt` | **組合，不是 VM 擷取**：版面逐字取自上一個真實擷取（`ansible-coordinator-refusal.txt`），只把「Disclose the typed coordinator refusal…」那一行的訊息換成 coordinator 的 `refusal_text()`（`playbooks/apply/files/wazuh-transaction.py`）對真實的 `Refused` 鏈所印的字串：`central upgrade failed; previous images, data and availability recovered | caused by: …`，以及 `central upgrade failed AND recovery failed; persistent journal retained | caused by: … | caused by: …`（內層是 coordinator 原始碼裡的固定字面值）。issue #579 起，`ansible-coordinator-refusal-recovery-failed.txt` 的第二段是共用的 health wait 的訊息 `central health wait timed out after 1200 seconds (stalled); shards red 29.4% init=0 reloc=0 unassigned=24; last probe: indexer health failed`：這個字串是**執行真實的 `wait_with_progress` 與 `refusal_text()`**（模擬時鐘、沒有任何 shard 進展的 `_cluster/health`）得到的，shard 的數字是編造的，用的是 OpenSearch cluster health 文件的欄位形狀，不是從任何主機擷取。訊息格式由 `internal/spec` 的 Python harness 對真實的 `main()` 與真實 Ansible 抽取 task 鎖住，這裡只用來驗證 Go 端怎麼讀它。回復失敗的真實 VM 擷取尚未取得。 |
| `ansible-coordinator-refusal-layout.txt` | **組合，不是 VM 擷取**（issue #578）：版面逐字取自 `ansible-coordinator-refusal-recovery-failed.txt`，只把「Disclose the typed coordinator refusal…」那一行的訊息換成 coordinator 的 `refusal_text()`（`playbooks/apply/files/wazuh-transaction.py`）對「回復失敗、原因是 live layout 的某個目錄一直沒有穩定下來」所印的字串：`… | caused by: live layout directory membership changed during inspection [central-recovery-scope] single-node_wazuh-indexer-data:/nodes/0/indices rounds=6`。訊息格式由 `internal/spec` 的 Python harness 對真實的 `ScopeLayout.unsettled` 與真實的 `main()` 鎖住（`test_a_live_layout_refusal_keeps_its_purpose_through_the_chain_and_both_consumers_read_it_whole`），這裡只用來驗證 Go 端怎麼讀它。沒有在真實主機上擷取。 |
| `ansible-coordinator-refusal-fd-bound.txt` | **組合，不是 VM 擷取**（issue #589）：版面逐字取自 `ansible-coordinator-refusal-layout.txt`（同樣取自 `ansible-coordinator-refusal-recovery-failed.txt`），只把「Disclose the typed coordinator refusal…」那一行的訊息換成 coordinator 的 `ReaderSource.exceeds()`（`playbooks/apply/files/wazuh-transaction.py`）實際印出的字串：`source FD count exceeds bound: pid=3812 comm=[java] exe=[/usr/share/wazuh-indexer/jdk/bin/java] count=16385 bound=16384 kind=classified`。這個字串是**執行真實的 `exceeds()`**（以 `internal/spec` 的 Python harness 的 synthetic /proc 建立一個 pid、comm 與 exe 如上的 process）得到的，pid 與 comm、exe 是編造的，不是從任何主機擷取。訊息格式由 `internal/spec` 的 Python harness 鎖住（`FdBoundTests.test_the_refusal_is_typed_clean_bounded_and_read_whole_by_both_consumers`），這裡只用來驗證 Go 端怎麼讀它。沒有在真實主機上擷取。 |
| `ansible-coordinator-refusal-fd-named.txt` | **組合，不是 VM 擷取**（issue #604）：版面逐字取自 `ansible-coordinator-refusal-fd-bound.txt`，只把「Disclose the typed coordinator refusal…」那一行的訊息換成 coordinator 的 `ReaderSource.named()`（`playbooks/apply/files/wazuh-transaction.py`）實際印出的字串：`orphan or unknown protected source FD: pid=3812 comm=[java] exe=[/usr/share/wazuh-indexer/jdk/bin/java] fd=187`。這個字串是**執行真實的 `named()`**（以 `internal/spec` 的 Python harness 的 `native_model.process` 建立 pid、comm 與 exe 如上的 process）得到的，pid、comm、exe 與 fd 編號都是編造的，不是從任何主機擷取。訊息格式由 `internal/spec` 的 Python harness 鎖住（`FdChurnTests.test_the_named_refusal_is_typed_clean_bounded_and_read_whole_by_both_consumers`），這裡只用來驗證 Go 端怎麼讀它。沒有在真實主機上擷取。 |
| `ansible-adhoc-manager-version-refused.json` | **組合**：真實的 `ansible.posix.json` ad-hoc callback 結構（對本機測試主機執行一個失敗的指令、結束碼 1 得到的真實輸出），指令印出的是 coordinator 的 typed 拒絕 JSON 形狀 `{"error": …, "error_kind": "refused"}`。訊息文字取自 coordinator 原始碼 `Transaction.idle()` 的固定字面值，**不是**在真實 manager 上擷取的；形狀與 `ansible-failed-typed-refusal.txt` 的真實擷取一致。 |
| `ansible-adhoc-unreachable.json` | 真實的 Ansible 輸出：對一個連線被拒絕的本機測試主機（loopback，不是 Wazuh manager）執行同一個 ad-hoc 指令。 |
| `ansible-adhoc-no-hosts.json` | 真實的 Ansible 輸出：ad-hoc 指令的主機樣式沒有比對到任何主機（`No hosts matched`）。 |
| `ansible-version-only-outcome-upgraded.txt`、`ansible-version-only-outcome-already-target.txt`、`ansible-version-only-outcome-planned-upgrade.txt` | **真實的 Ansible 渲染，不是 VM 擷取**：用真實的 `ansible-playbook`（`--check --diff` 用於 planned-upgrade）執行 `wazuh-manager-apply.yml` 的「Disclose the version-only outcome for the hotfix」task（逐字複製），輸入是 coordinator 結果的 stand-in（`outcome`、`source`、`version` 三個欄位的 JSON），所以 marker 那一行是 Ansible 對 production 範本的真實渲染；coordinator 本身的真實輸出不在這裡（Docker 模型跑不了真的升級，VM 擷取由 target run 負責）。 |
| `ansible-recap-manager.txt`、`ansible-recap-no-hosts.txt` | 真實的 `ansible-playbook` 輸出：對本機測試 inventory 跑一個最小 playbook，一次主機被處理、一次 `skipping: no hosts matched`（結束碼 0 但 PLAY RECAP 沒有主機）。 |

## `pilot hotfix wazuh-agent-skew`

`ansible-debug-markers.txt`、`ansible-failed-typed-refusal.txt` 是那個 hotfix 的真實擷取，見它的測試與
`docs/verification/wazuh-fim-agent-skew-hotfix.md`。

`ansible-skew-apply-failed-before-removal-play.txt`、`ansible-skew-apply-failed-in-removal-play.txt`（issue #522 review）：
**真實的 `ansible-playbook` 渲染，不是 VM 擷取**：一個替身 playbook 帶有正式 playbook 的兩個 play 名稱與失敗任務名稱，
第一個在唯讀 play 的 gate 失敗（逐台變更的 play 沒有開始），第二個在逐台變更的 play 的移除任務以 typed 拒絕 `manager release changed since it was confirmed`
失敗並走到 rescue；`Origin:` 的路徑換成固定路徑。用來鎖定 CLI 依逐台變更 play 的橫幅區分兩種提示
（`TestHotfixSkewSaysWhatAStateChangedRefusalLeftBehind`）；helper 在真實 VM 上的拒絕文字來源見 `docs/verification/wazuh-fim-agent-skew-hotfix.md`。

`ansible-skew-apply-failed-before-removal-play-json-callback.json`、`ansible-skew-apply-failed-in-removal-play-json-callback.json`、
`ansible-skew-apply-failed-before-removal-play-minimal-callback.txt`、`ansible-skew-apply-failed-in-removal-play-minimal-callback.txt`
（issue #522 merge-gate round 2）：**真實的 `ansible-playbook` 渲染（ansible-core 2.19.2，不是 VM 擷取）**，與上面兩個預設格式的 fixture 同一組替身 playbook
（正式的兩個 play 名稱與失敗任務名稱；唯讀 play 的 assert gate 失敗，或逐台變更 play 的移除任務以 typed 拒絕失敗並走到 rescue），
分別以 `ANSIBLE_STDOUT_CALLBACK=ansible.posix.json`（`-json-callback`）與 `minimal`（`-minimal-callback`）執行。這兩種格式沒有 `PLAY [` 橫幅，
「沒有逐台變更 play 的橫幅」因此不能當成沒有開始逐台變更的證據：`RefusedBeforeRemovalPlay` 對它們一律回傳 false
（`TestRefusedBeforeRemovalPlayNeedsPositiveEvidence`、`TestHotfixSkewSaysWhatAStateChangedRefusalLeftBehind`）。替身 playbook 的路徑
換成 `/srv/pilot/wazuh-fim-agent-skew-hotfix.yml`，時間戳與 id 是原始輸出，沒有秘密。

## ansible-core 2.22 的遮蔽輸出（issue #455，`pilot hotfix wazuh-manager-upgrade` 與其測試）

`ansible-2.22-*` 的下列檔案是**真實的 ansible-core 2.22.1 輸出**（2026-12-07，本機 `ansible` / `ansible-playbook`，inventory 是
`mgr-1 ansible_connection=local`，`--vault-password-file` 加一個只含一個**自創**值的 vault vars 檔；vault 密碼與值只存在於暫存目錄，
不進 repo）。被測物是 Ansible 的顯示輸出，所以這裡的 coordinator 是 stand-in（一支印出 `{"version": "4.14.1"}` 或 typed 拒絕 JSON 的
腳本，路徑已改寫成 `/usr/local/sbin/pilot-wazuh-transaction`；不是 VM 上真實 manager 的擷取），playbook 的 marker task 是
`wazuh-manager-apply.yml` 的 "Disclose the version-only outcome for the hotfix" 逐字複製、輸入是 coordinator 結果的 stand-in
（與上面 `ansible-version-only-outcome-*.txt` 同樣的做法）。vault 值決定被遮蔽的是什麼：

| 檔案 | vault 值 | 被遮蔽的內容 |
|------|----------|--------------|
| `ansible-2.22-masked-adhoc-version.json` | `4` | 回報的版本（`<遮蔽>.1<遮蔽>.1`，仍是合法 JSON）與時間戳 |
| `ansible-2.22-masked-adhoc-rc.json` | `0` | `rc`、stats 的計數（未加引號的遮蔽，JSON 不合法） |
| `ansible-2.22-masked-adhoc-key-stdout.json` | `stdout` | 結果的欄位名稱 `stdout`／`stdout_lines`（欄位不見了） |
| `ansible-2.22-masked-adhoc-key-failed.json` | `failed` | 失敗結果的欄位名稱 `failed` |
| `ansible-2.22-masked-adhoc-host.json` | `mgr` | 結果的主機 key（`<遮蔽>-1`） |
| `ansible-2.22-masked-adhoc-refusal-text.json` | `central` | 失敗指令的 typed 拒絕文字 |
| `ansible-2.22-masked-outcome-target.txt` | `11` | marker 的 `target=4.14.<遮蔽>` |
| `ansible-2.22-masked-outcome-outcome.txt` | `upgraded` | marker 的 `outcome=<遮蔽>` |
| `ansible-2.22-masked-manager-host.txt` | `mgr` | PLAY RECAP 與 task 行的主機名稱（marker 行完整） |
| `ansible-2.22-masked-recap-banner.txt` | `PLAY` | PLAY RECAP 的標題本身（`<遮蔽> RECAP`） |
| `ansible-2.22-masked-recap-changed12.txt` | `2` | 12 個 changed task 的 recap：`ok=1<遮蔽> changed=1<遮蔽>` |
| `ansible-2.22-masked-recap-changed0.txt` | `0` | `changed=0` 變成 `changed=<遮蔽>`（連同後面各欄） |
| `ansible-2.22-adhoc-manager-version-unmasked.json`、`ansible-2.22-adhoc-typed-refusal-unmasked.json`、`ansible-2.22-hotfix-outcome-unmasked.txt`、`ansible-2.22-hotfix-recap-changed12-unmasked.txt` | 無 | 同一個 stand-in 在沒有 vault 值時的輸出，是測試的通過對照組 |

`ansible-2.22-masked-markers.txt`、`ansible-2.22-masked-results.txt` 是 `pilot hotfix wazuh-agent-skew` 的 2.22 擷取。
`ansible-2.22-masked-results.txt` 的 result 行是 issue #522 之前的舊形狀（`residue=… registration=…`，沒有 `kind`／`source`／`manager`）：
目前的套件索引取不到 ansible-core 2.22，這個檔案沒有重新擷取。它只證明「任何帶遮蔽字串的 `PILOT_HOTFIX_` 行都被拒絕」，
這個拒絕與行的形狀無關，所以仍然成立；去掉遮蔽字串後的舊形狀文字會被當成缺欄位的 result 行拒絕
（`TestParseResultsRefusesAMaskedRun`），可讀的對照組是 `ansible-debug-markers.txt`（`TestParseResults`）。要更新它需要在
有 ansible-core 2.22 的環境重跑，不要手改。

唯一**不是**擷取的是 `TestParseCentralOutcomeRefusesAMaskedMarker` 的 "a masked marker name" 案例：對真實的
`ansible-2.22-hotfix-outcome-unmasked.txt` 套用 2.22 的替換方式（vault 值 `PILOT` 的每個出現處換成遮蔽字串，即子字串替換）
在測試執行時組出來，因為 marker 的名稱本身被遮蔽時 playbook 的輸出就是那個形狀；它是推導，不是擷取。

## `pilot hotfix wazuh-manager-migrate`

| 檔案 | 來源 |
|------|------|
| `migrate-run-markers.txt` | **真實擷取**：`wazuh-manager-migrate-hotfix.yml` 在 vm-target 三台全新 VM（Ubuntu 24.04：來源 manager、目標 docker host、一個 agent）上成功套用的 `ansible-playbook` 輸出，節錄四個 `PILOT_MIGRATE_*` 的 debug 區塊與最後的 PLAY RECAP（2026-12-07；主機名稱是拋棄式 VM，沒有秘密或位址）。 |

### ansible-core 2.22 的遮蔽輸出（`pilot hotfix wazuh-manager-migrate` 的 reader）

| 檔案 | 來源 |
|------|------|
| `ansible-2.22-masked-migrate-*.txt`（`agent`、`prefix`、`name`、`counts`、`hosts`、`field`、`agent-skipped`） | **stand-in 擷取，不是 VM 擷取**：用 ansible-core 2.22.1 對一支 stand-in playbook 實際執行並節錄四個 `PILOT_MIGRATE_*` 的 `debug` 區塊與 PLAY RECAP；stand-in 逐字使用 production marker 的 `msg` 範本，輸入（主機名稱 `wmg-*`、版本、位元組數、agent 名稱）是編造的，每個檔案各用一個編造的 vault 值（`AGENT`、`PILOT`、`MIGRATE`、`1`、`wmg`、`host`）讓 2.22 把它出現的位置換成 `$REDACTED$`（marker 的 agent 名稱、前綴、名稱、數量、host、欄位名稱各一）。`-agent-skipped` 以 `migrate_agent_outcome=skipped migrate_switched=0` 產生：沒有遮蔽檢查時，舊的 parser 會把它讀成「沒有 agent 的成功搬移」。vault 密碼與加密檔不在 repo。 |
| `ansible-2.22-migrate-markers-unmasked.txt` | 同一支 stand-in、同一個 2.22.1，vault 值是不與任何 marker 文字重疊的 `zzzq`：沒有任何東西被遮蔽，是「通過」的對照組。 |
| `ansible-2.19-migrate-rescue-marker.txt` | **本機擷取，不是 VM 擷取**：ansible-core 2.19.2 對 `internal/spec/wazuh_manager_migrate_rescue_test.go` 的 harness 實際執行 production 的 rescue 任務（兩台 local 主機、假的 helper）所印出的 `PILOT_MIGRATE_RESCUE` debug 區塊與其後的說明區塊；其他欄位組合只改欄位的值，由測試以同樣的 debug 外框組出。沒有秘密。 |
| `ansible-2.19-migrate-cleanup-marker.txt`、`ansible-2.22-migrate-cleanup-marker.txt` | **本機擷取，不是 VM 擷取**：ansible-core 2.19.2 與 2.22.1 對一支只含兩個 task 的 stand-in（先設 `migrate_cleanup`，再逐字執行 production 的 `Report what the bookkeeping left behind` debug task）實際印出的 `PILOT_MIGRATE_CLEANUP` 區塊；欄位的值是編造的（`left` 與 `removed` 等混合），沒有秘密。 |
| `ansible-2.22-masked-migrate-cleanup-value.txt`、`ansible-2.22-masked-migrate-cleanup-field.txt` | **本機擷取，不是 VM 擷取**：同一個 stand-in 在 ansible-core 2.22.1 下，帶一個加密的 vars 檔（編造的 vault 值 `left`、`target_key`；vault 密碼與加密檔不在 repo）：值被遮蔽時兩個 `*_key`/`*_claim` 變成 `$REDACTED$`（task 名稱的 `left` 也被換掉），欄位名稱被遮蔽時 `target_key=` 變成 `$REDACTED$=`。 |
| `ansible-2.19-migrate-cleanup-kept-marker.txt`、`ansible-2.22-migrate-cleanup-kept-marker.txt`、`ansible-2.22-masked-migrate-cleanup-kept-value.txt` | **本機擷取，不是 VM 擷取**：與上面兩列同一種 stand-in（先設 `migrate_cleanup`，再逐字執行 production 的 `Report what the bookkeeping left behind` debug task），欄位值是回復沒有被證明時 rescue 保留 claim 與 journal 的組合（`source_claim=kept`、`source_journal=kept` 等，編造的組合，不是某次 run 的結果）；2.22.1 的遮蔽案例帶一個加密的 vars 檔（編造的 vault 值 `kept`；vault 密碼與加密檔不在 repo），所有 `kept` 都變成 `$REDACTED$`。 |

